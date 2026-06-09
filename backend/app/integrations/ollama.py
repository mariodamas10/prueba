from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from typing import Generic, TypeVar
from urllib import error, request

from pydantic import BaseModel, ValidationError


logger = logging.getLogger(__name__)

StructuredOutput = TypeVar("StructuredOutput", bound=BaseModel)


class OllamaError(RuntimeError):
    pass


@dataclass(frozen=True)
class OllamaGeneration(Generic[StructuredOutput]):
    content: StructuredOutput
    input_tokens: int | None
    output_tokens: int | None
    total_duration_ms: int | None


class OllamaClient:
    def __init__(self, *, base_url: str, timeout_seconds: float) -> None:
        self.base_url = base_url.rstrip("/")
        self.timeout_seconds = timeout_seconds

    def generate(
        self,
        *,
        model: str,
        system_prompt: str,
        user_prompt: str,
        output_model: type[StructuredOutput],
        keep_alive: str,
        context_window: int,
        max_output_tokens: int,
    ) -> OllamaGeneration[StructuredOutput]:
        output_schema = _ollama_output_schema(output_model)
        payload = {
            "model": model,
            "stream": False,
            "think": False,
            "keep_alive": keep_alive,
            "format": output_schema,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "options": {
                "temperature": 0,
                "num_ctx": context_window,
                "num_predict": max_output_tokens,
            },
        }
        api_request = request.Request(
            f"{self.base_url}/api/chat",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with request.urlopen(api_request, timeout=self.timeout_seconds) as response:
                response_payload = json.loads(response.read().decode("utf-8"))
        except error.HTTPError as exc:
            detail = exc.read().decode("utf-8", errors="replace")[:500]
            raise OllamaError(f"Ollama returned HTTP {exc.code}: {detail}") from exc
        except (error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            raise OllamaError(f"Ollama request failed: {exc}") from exc

        try:
            raw_content = response_payload["message"]["content"]
            content = output_model.model_validate_json(
                _normalize_structured_content(raw_content)
            )
        except ValidationError as exc:
            issues = ", ".join(
                f"{'.'.join(str(part) for part in issue['loc'])} ({issue['type']})"
                for issue in exc.errors(include_url=False)
            )
            logger.warning("Ollama response failed contract validation: %s", issues)
            raise OllamaError(
                f"Ollama response failed contract validation: {issues}"
            ) from exc
        except (KeyError, TypeError, ValueError) as exc:
            logger.warning(
                "Ollama returned an invalid structured response: %s: %s",
                type(exc).__name__,
                exc,
            )
            raise OllamaError("Ollama returned an invalid structured response") from exc

        duration_ns = response_payload.get("total_duration")
        return OllamaGeneration(
            content=content,
            input_tokens=_optional_int(response_payload.get("prompt_eval_count")),
            output_tokens=_optional_int(response_payload.get("eval_count")),
            total_duration_ms=int(duration_ns / 1_000_000) if isinstance(duration_ns, int) else None,
        )


def _optional_int(value: object) -> int | None:
    return value if isinstance(value, int) else None


def _ollama_output_schema(output_model: type[BaseModel]) -> dict:
    """Build a grammar-friendly schema while Pydantic keeps final validation strict."""
    schema = output_model.model_json_schema()
    _remove_generation_limits(schema)
    return schema


def _remove_generation_limits(value: object) -> None:
    if isinstance(value, dict):
        for keyword in ("minLength", "maxLength", "maxItems"):
            value.pop(keyword, None)
        for child in value.values():
            _remove_generation_limits(child)
    elif isinstance(value, list):
        for child in value:
            _remove_generation_limits(child)


def _normalize_structured_content(value: object) -> str:
    """Accept strict JSON plus the harmless wrappers commonly emitted by LLMs."""
    if not isinstance(value, str):
        raise TypeError("Ollama message content must be a string")

    content = value.strip()
    if content.startswith("```"):
        first_line, separator, remainder = content.partition("\n")
        if not separator or first_line.lower() not in {"```", "```json"}:
            raise ValueError("Unsupported structured response wrapper")
        if not remainder.endswith("```"):
            raise ValueError("Unclosed structured response wrapper")
        content = remainder[:-3].strip()
    else:
        first_line, separator, remainder = content.partition("\n")
        if separator and first_line.strip().lower() == "json":
            content = remainder.strip()

    if not content.startswith("{") or not content.endswith("}"):
        raise ValueError("Structured response is not a JSON object")
    return content
