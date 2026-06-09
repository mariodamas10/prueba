from datetime import datetime
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.schemas.ai import AiMitigationContent, AiRecommendationRead
from app.services.ai_recommendation_service import SYSTEM_PROMPT


def test_recommendation_rejects_obsolete_contract() -> None:
    with pytest.raises(ValidationError):
        AiMitigationContent.model_validate(
            {
                "problem_summary": "Problema heredado.",
                "security_impact": "Impacto heredado.",
                "mitigation_steps": ["Revisar el hallazgo."],
                "secure_example": None,
                "assumptions": [],
                "verification_steps": ["Validar manualmente."],
                "confidence": "low",
            }
        )


def test_public_recommendation_hides_internal_generation_metadata() -> None:
    recommendation = AiRecommendationRead.model_validate(
        {
            "id": uuid4(),
            "finding_id": uuid4(),
            "location_id": uuid4(),
            "model_name": "qwen2.5-coder:3b",
            "prompt_version": "sast-cpp-v2",
            "source_sha256": "a" * 64,
            "commit_sha": "abc123",
            "recommendation": {
                "problem_summary": "Problema.",
                "security_impact": "Impacto condicionado.",
                "risk_status": "conditional",
                "mitigation_steps": ["Usar una alternativa reentrante."],
                "functional_tradeoffs": ["Preservar la semántica original."],
                "secure_example": None,
                "assumptions": [],
                "verification_steps": ["Probar concurrencia."],
                "confidence": "medium",
            },
            "input_tokens": 100,
            "output_tokens": 50,
            "total_duration_ms": 1000,
            "created_at": datetime(2026, 6, 8),
        }
    ).model_dump()

    assert "prompt_version" not in recommendation
    assert "source_sha256" not in recommendation
    assert "input_tokens" not in recommendation
    assert "output_tokens" not in recommendation


def test_recommendation_accepts_no_functional_tradeoffs() -> None:
    recommendation = AiMitigationContent.model_validate(
        {
            "problem_summary": "El fragmento requiere una comprobación adicional.",
            "security_impact": "El impacto depende del contexto de ejecución.",
            "risk_status": "conditional",
            "mitigation_steps": ["Comprobar el valor antes de utilizarlo."],
            "secure_example": None,
            "assumptions": [],
            "verification_steps": ["Ejecutar una prueba con el valor límite."],
            "confidence": "medium",
        }
    )

    assert recommendation.functional_tradeoffs == []


def test_system_prompt_requires_grounded_and_semantics_aware_analysis() -> None:
    assert "Do not invent attack classes" in SYSTEM_PROMPT
    assert "repeating the same claim across fields" in SYSTEM_PROMPT
    assert "insufficient_context" in SYSTEM_PROMPT
    assert "different semantics as a drop-in replacement" in SYSTEM_PROMPT
    assert "functional_tradeoffs" in SYSTEM_PROMPT
    assert "Never return either of these arrays empty" in SYSTEM_PROMPT
