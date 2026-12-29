"""Agent 5: Security Explanation Agent — synthesizes ML results + RAG guidance via LLM or fallback."""

from __future__ import annotations

from typing import Any, Dict

from app.services.llm_service import LLMAnalystService


class SecurityExplanationAgent:
    agent_id = "agent_5_security_explanation"
    name = "Security Explanation Agent"

    def __init__(self, llm_service: LLMAnalystService) -> None:
        self.llm_service = llm_service

    def run(
        self,
        detection_result: Dict[str, Any],
        feature_result: Dict[str, Any],
        rag_result: Dict[str, Any],
    ) -> Dict[str, Any]:
        exp = self.llm_service.generate_security_explanation(
            input_type=detection_result["input_type"],
            prediction=detection_result["prediction"],
            risk_score=detection_result["risk_score"],
            confidence=detection_result["confidence"],
            model_name=detection_result["model_name"],
            indicators=feature_result["indicators"],
            rag_context=rag_result["retrieved_chunks"],
        )
        return {
            "agent": self.name,
            "status": "ok",
            "provider_used": exp["provider_used"],
            "summary": exp["summary"],
            "why_flagged": exp["why_flagged"],
            "what_to_avoid": exp["what_to_avoid"],
            "recommendations": exp["recommendations"],
        }
