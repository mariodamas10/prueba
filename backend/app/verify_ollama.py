"""Verify that the configured local Ollama service contains the selected model."""

import json
import sys
from urllib import error, request

from app.core.config import get_settings


def main() -> int:
    settings = get_settings()
    if not settings.ai_enabled:
        print("[ERROR] AI integration is disabled")
        return 1

    url = f"{(settings.ollama_base_url or '').rstrip('/')}/api/tags"
    try:
        with request.urlopen(url, timeout=10) as response:
            payload = json.loads(response.read().decode("utf-8"))
    except (error.URLError, TimeoutError, json.JSONDecodeError) as exc:
        print(f"[ERROR] Ollama verification failed: {exc}")
        return 1

    configured = settings.ollama_model or ""
    names = {
        str(model.get("name") or "")
        for model in payload.get("models", [])
        if isinstance(model, dict)
    }
    if configured not in names and f"{configured}:latest" not in names:
        print(f"[ERROR] Configured model is not installed: {configured}")
        print("[INFO] Available models: " + (", ".join(sorted(names)) or "none"))
        return 1

    print(f"[OK] Ollama is reachable and model is installed: {configured}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
