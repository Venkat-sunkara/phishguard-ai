"""Agent 6: Report Generation Agent — builds the final structured security analysis report JSON."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List


class ReportGenerationAgent:
    agent_id = "agent_6_report_generation"
    name = "Report Generation Agent"

    def run(
        self,
        input_result: Dict[str, Any],
        detection_result: Dict[str, Any],
        feature_result: Dict[str, Any],
        rag_result: Dict[str, Any],
        explanation_result: Dict[str, Any],
        agent_trace: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        risk = detection_result["risk_score"]
        if risk >= 75:
            risk_level = "Critical"
        elif risk >= 65:
            risk_level = "High"
        elif risk >= 35:
            risk_level = "Medium"
        else:
            risk_level = "Low"

        return {
            "report_id": f"PG-{uuid.uuid4().hex[:10].upper()}",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "input_type": input_result["detected_type"],
            "extracted_entities": input_result["extracted_entities"],
            # Clearly separated ML Prediction section
            "ml_assessment": {
                "prediction": detection_result["prediction"],
                "risk_score": detection_result["risk_score"],
                "risk_level": risk_level,
                "confidence": detection_result["confidence"],
                "phishing_probability": detection_result["phishing_probability"],
                "model_name": detection_result["model_name"],
            },
            "features": detection_result["features"],
            "metadata": detection_result["metadata"],
            "indicators": feature_result["indicators"],
            # Clearly separated RAG Knowledge Guidance section
            "rag_guidance": {
                "query_used": rag_result["query_used"],
                "vector_backend": rag_result["vector_backend"],
                "sources": rag_result["retrieved_chunks"],
            },
            # Clearly separated AI Explanation & Recommendations section
            "explanation": {
                "provider_used": explanation_result["provider_used"],
                "summary": explanation_result["summary"],
                "why_flagged": explanation_result["why_flagged"],
                "what_to_avoid": explanation_result["what_to_avoid"],
                "recommendations": explanation_result["recommendations"],
            },
            "agent_trace": agent_trace,
        }
