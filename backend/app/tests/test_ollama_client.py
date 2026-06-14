import json

import pytest
from pydantic import BaseModel, ConfigDict

from app.integrations.ollama import OllamaClient, OllamaError, _ollama_output_schema
from app.schemas.ai import AiMitigationContent


class AlternativeStructuredContent(BaseModel):
    model_config = ConfigDict(extra="forbid")

    classification: str
    confidence: str
    summary: str
    nvd_applicability: str
    component_identity_assessment: str
    product_presence_assessment: str
    supporting_evidence: list[str]
    uncertainties: list[str]
    analyst_checks: list[str]


class _Response:
    def __init__(
        self,
        wrapper: str = "plain",
        *,
        content_overrides: dict | None = None,
    ) -> None:
        self.wrapper = wrapper
        self.content_overrides = content_overrides or {}

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return None

    def read(self) -> bytes:
        content = {
            "problem_summary": "Se desreferencia un puntero potencialmente nulo.",
            "security_impact": "Puede provocar una denegación de servicio.",
            "risk_status": "conditional",
            "mitigation_steps": ["Validar el puntero antes de utilizarlo."],
            "functional_tradeoffs": ["La función debe definir cómo propaga el error."],
            "secure_example": "if (ptr == NULL) { return ERROR; }",
            "assumptions": ["El llamador admite propagar un error."],
            "verification_steps": ["Añadir una prueba con entrada nula."],
            "confidence": "medium",
        }
        content.update(self.content_overrides)
        serialized = json.dumps(content)
        if self.wrapper == "language-line":
            serialized = f"json\n{serialized}"
        elif self.wrapper == "code-fence":
            serialized = f"```json\n{serialized}\n```"
        return json.dumps(
            {
                "message": {"content": serialized},
                "prompt_eval_count": 120,
                "eval_count": 80,
                "total_duration": 2_500_000_000,
            }
        ).encode()


def test_ollama_client_validates_structured_output(monkeypatch) -> None:
    monkeypatch.setattr("app.integrations.ollama.request.urlopen", lambda *_args, **_kwargs: _Response())

    result = OllamaClient(base_url="http://ollama:11434", timeout_seconds=5).generate(
        model="qwen2.5-coder:3b",
        system_prompt="system",
        user_prompt="user",
        output_model=AiMitigationContent,
        keep_alive="2m",
        context_window=4096,
        max_output_tokens=700,
    )

    assert result.content.confidence == "medium"
    assert result.content.risk_status == "conditional"
    assert result.input_tokens == 120
    assert result.output_tokens == 80
    assert result.total_duration_ms == 2500


def test_ollama_client_accepts_common_json_wrappers(monkeypatch) -> None:
    responses = iter([_Response("language-line"), _Response("code-fence")])
    monkeypatch.setattr(
        "app.integrations.ollama.request.urlopen",
        lambda *_args, **_kwargs: next(responses),
    )
    client = OllamaClient(base_url="http://ollama:11434", timeout_seconds=5)

    for _ in range(2):
        result = client.generate(
            model="qwen2.5-coder:3b",
            system_prompt="system",
            user_prompt="user",
            output_model=AiMitigationContent,
            keep_alive="2m",
            context_window=4096,
            max_output_tokens=700,
        )
        assert result.content.confidence == "medium"


def test_ollama_client_accepts_a_different_structured_contract(monkeypatch) -> None:
    triage_content = {
        "classification": "needs_review",
        "confidence": "low",
        "summary": "La versión no está respaldada por evidencia suficiente.",
        "nvd_applicability": "La aplicabilidad NVD está incompleta.",
        "component_identity_assessment": "La identidad no tiene respaldo independiente.",
        "product_presence_assessment": "La presencia sólo consta en el inventario.",
        "supporting_evidence": ["El componente aparece en el inventario."],
        "uncertainties": ["No consta inclusion en runtime."],
        "analyst_checks": ["Confirmar la version incluida en el artefacto final."],
    }
    response = _Response(content_overrides=triage_content)
    response.content_overrides = triage_content

    def read_triage() -> bytes:
        return json.dumps(
            {
                "message": {"content": json.dumps(triage_content)},
                "prompt_eval_count": 50,
                "eval_count": 40,
            }
        ).encode()

    response.read = read_triage
    monkeypatch.setattr(
        "app.integrations.ollama.request.urlopen",
        lambda *_args, **_kwargs: response,
    )

    result = OllamaClient(base_url="http://ollama:11434", timeout_seconds=5).generate(
        model="qwen2.5-coder:3b",
        system_prompt="system",
        user_prompt="user",
        output_model=AlternativeStructuredContent,
        keep_alive="2m",
        context_window=4096,
        max_output_tokens=700,
    )

    assert result.content.classification == "needs_review"
    assert result.content.analyst_checks


def test_ollama_schema_avoids_large_grammar_repetitions() -> None:
    schema = _ollama_output_schema(AiMitigationContent)
    schema_text = json.dumps(schema)

    for keyword in ("minLength", "maxLength", "maxItems"):
        assert f'"{keyword}"' not in schema_text
    properties = schema["properties"]
    assert properties["mitigation_steps"]["minItems"] == 1
    assert properties["verification_steps"]["minItems"] == 1
    assert "minItems" not in properties["functional_tradeoffs"]
    assert '"additionalProperties": false' in schema_text
    assert '"confidence"' in schema_text
    for field in ("risk_status", "functional_tradeoffs"):
        assert f'"{field}"' in schema_text
    assert '"evidence"' not in schema_text
    assert '"preconditions"' not in schema_text


def test_ollama_client_reports_contract_fields_without_response_content(
    monkeypatch,
    caplog,
) -> None:
    response = _Response(content_overrides={"mitigation_steps": []})
    monkeypatch.setattr(
        "app.integrations.ollama.request.urlopen",
        lambda *_args, **_kwargs: response,
    )

    with pytest.raises(
        OllamaError,
        match=r"mitigation_steps \(too_short\)",
    ):
        OllamaClient(base_url="http://ollama:11434", timeout_seconds=5).generate(
            model="qwen2.5-coder:3b",
            system_prompt="system",
            user_prompt="sensitive source content",
            output_model=AiMitigationContent,
            keep_alive="2m",
            context_window=4096,
            max_output_tokens=700,
        )

    assert "mitigation_steps (too_short)" in caplog.text
    assert "sensitive source content" not in caplog.text
