"""Agent 2: Threat Detection Agent — executes the appropriate trained ML classifier."""

from __future__ import annotations

from typing import Any, Dict

from app.services.ml_service import MLDetectionService


class ThreatDetectionAgent:
    agent_id = "agent_2_threat_detection"
    name = "Threat Detection Agent"

    def __init__(self, ml_service: MLDetectionService) -> None:
        self.ml_service = ml_service

    def run(self, input_result: Dict[str, Any]) -> Dict[str, Any]:
        input_type = input_result["detected_type"]
        norm = input_result["normalized_input"]

        if input_type == "url":
            ml_out = self.ml_service.predict_url(norm["url"])
        elif input_type == "email":
            ml_out = self.ml_service.predict_email(norm.get("subject", ""), norm.get("body", ""))
        else:
            ml_out = self.ml_service.predict_sms(norm.get("body", ""))

        return {
            "agent": self.name,
            "status": "ok",
            "input_type": input_type,
            "model_name": ml_out["model_name"],
            "prediction": ml_out["prediction"],
            "risk_score": ml_out["risk_score"],
            "confidence": ml_out["confidence"],
            "phishing_probability": ml_out["phishing_probability"],
            "features": ml_out["features"],
            "metadata": ml_out["metadata"],
        }
