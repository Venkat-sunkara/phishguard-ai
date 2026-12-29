"""ML model loader and inference service for URL, Email, and SMS phishing detection."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

import joblib
import pandas as pd

from app.ml.text_features import TEXT_SIGNAL_NAMES, extract_text_signals, preprocess_text
from app.ml.url_features import URL_FEATURE_NAMES, extract_url_features


class MLDetectionService:
    def __init__(self, models_dir: Path) -> None:
        self.models_dir = Path(models_dir)
        self.artifacts: Dict[str, Dict[str, Any]] = {}
        self.metrics_report: Dict[str, Any] = {}
        self.load_all()

    def load_all(self) -> None:
        self.artifacts.clear()
        for task in ("url", "email", "sms"):
            path = self.models_dir / f"{task}_best_model.joblib"
            if path.exists():
                self.artifacts[task] = joblib.load(path)
        metrics_path = self.models_dir / "model_metrics.json"
        if metrics_path.exists():
            self.metrics_report = json.loads(metrics_path.read_text(encoding="utf-8"))

    def is_ready(self) -> bool:
        return all(t in self.artifacts for t in ("url", "email", "sms"))

    @staticmethod
    def _probability_to_verdict(phish_prob: float) -> tuple[str, float, float]:
        """Map phishing probability to 3-class verdict, 0-100 risk score, and confidence."""
        risk_score = round(max(0.0, min(100.0, phish_prob * 100.0)), 2)
        if phish_prob >= 0.65:
            return "Phishing", risk_score, round(phish_prob, 4)
        if phish_prob >= 0.35:
            return "Suspicious", risk_score, round(1.0 - abs(phish_prob - 0.5) * 2.0, 4)
        return "Legitimate", risk_score, round(1.0 - phish_prob, 4)

    def predict_url(self, raw_url: str) -> Dict[str, Any]:
        if "url" not in self.artifacts:
            raise RuntimeError("URL ML model is not loaded. Run backend/app/ml/train_models.py.")
        features, meta = extract_url_features(raw_url)
        bundle = self.artifacts["url"]
        model = bundle["model"]
        X = pd.DataFrame([features])[URL_FEATURE_NAMES]
        phish_prob = float(model.predict_proba(X)[0][1])

        # Guardrail: suspicious static indicators (typosquatting / IP / brand-in-subdomain / @ trick)
        # gently elevate borderline scores into Suspicious so obvious tricks aren't masked.
        if (
            features["brand_typosquat_score"] >= 0.85
            or features["has_at_symbol"] > 0
            or (features["has_ip_address"] > 0 and features["suspicious_keyword_count"] >= 1)
        ) and phish_prob < 0.65:
            phish_prob = max(phish_prob, 0.72)
        elif features["is_shortened"] > 0 and phish_prob < 0.42:
            phish_prob = max(phish_prob, 0.45)

        prediction, risk_score, confidence = self._probability_to_verdict(phish_prob)
        return {
            "task_type": "url",
            "model_name": bundle["algorithm_name"],
            "phishing_probability": round(phish_prob, 4),
            "prediction": prediction,
            "risk_score": risk_score,
            "confidence": confidence,
            "features": features,
            "metadata": meta,
        }

    def predict_email(self, subject: str, body: str) -> Dict[str, Any]:
        if "email" not in self.artifacts:
            raise RuntimeError("Email ML model is not loaded. Run backend/app/ml/train_models.py.")
        signals, details = extract_text_signals(subject, body, input_type="email")
        combined = f"{subject} {body}".strip()
        row = dict(signals)
        row["clean_text"] = preprocess_text(combined)
        X = pd.DataFrame([row])[TEXT_SIGNAL_NAMES + ["clean_text"]]

        bundle = self.artifacts["email"]
        phish_prob = float(bundle["model"].predict_proba(X)[0][1])

        # Embedded high-risk URL elevates borderline email probability
        if signals["suspicious_url_count"] >= 1 and signals["urgency_hits"] + signals["threat_hits"] + signals["credential_hits"] >= 1:
            phish_prob = max(phish_prob, 0.68)

        prediction, risk_score, confidence = self._probability_to_verdict(phish_prob)
        return {
            "task_type": "email",
            "model_name": bundle["algorithm_name"],
            "phishing_probability": round(phish_prob, 4),
            "prediction": prediction,
            "risk_score": risk_score,
            "confidence": confidence,
            "features": signals,
            "metadata": details,
        }

    def predict_sms(self, message: str) -> Dict[str, Any]:
        if "sms" not in self.artifacts:
            raise RuntimeError("SMS ML model is not loaded. Run backend/app/ml/train_models.py.")
        signals, details = extract_text_signals("", message, input_type="sms")
        row = dict(signals)
        row["clean_text"] = preprocess_text(message)
        X = pd.DataFrame([row])[TEXT_SIGNAL_NAMES + ["clean_text"]]

        bundle = self.artifacts["sms"]
        phish_prob = float(bundle["model"].predict_proba(X)[0][1])

        if signals["asks_to_share_code"] >= 1:
            phish_prob = max(phish_prob, 0.78)
        elif signals["suspicious_url_count"] >= 1 and (signals["otp_bank_hits"] + signals["prize_hits"] + signals["urgency_hits"] >= 1):
            phish_prob = max(phish_prob, 0.70)

        prediction, risk_score, confidence = self._probability_to_verdict(phish_prob)
        return {
            "task_type": "sms",
            "model_name": bundle["algorithm_name"],
            "phishing_probability": round(phish_prob, 4),
            "prediction": prediction,
            "risk_score": risk_score,
            "confidence": confidence,
            "features": signals,
            "metadata": details,
        }
