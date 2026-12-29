"""SQLAlchemy ORM models for PhishGuard AI (MySQL & SQLite compatible)."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from werkzeug.security import check_password_hash, generate_password_hash

from app.extensions import db


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class User(db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(180), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(30), nullable=False, default="user")

    # Privacy controls
    save_raw_content = db.Column(db.Boolean, nullable=False, default=False)
    privacy_mask_content = db.Column(db.Boolean, nullable=False, default=True)

    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow)

    scans = db.relationship("ScanHistory", backref="user", lazy="dynamic", cascade="all, delete-orphan")
    bulk_jobs = db.relationship("BulkScanJob", backref="user", lazy="dynamic", cascade="all, delete-orphan")

    def set_password(self, raw_password: str) -> None:
        self.password_hash = generate_password_hash(raw_password)

    def check_password(self, raw_password: str) -> bool:
        return check_password_hash(self.password_hash, raw_password)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "full_name": self.full_name,
            "email": self.email,
            "role": self.role,
            "save_raw_content": self.save_raw_content,
            "privacy_mask_content": self.privacy_mask_content,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class ScanHistory(db.Model):
    __tablename__ = "scan_history"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    input_type = db.Column(db.String(20), nullable=False, index=True)  # email, sms, url
    input_preview = db.Column(db.String(500), nullable=False)
    input_hash = db.Column(db.String(64), nullable=False, index=True)
    content_stored = db.Column(db.Boolean, nullable=False, default=False)
    raw_content = db.Column(db.Text, nullable=True)

    prediction = db.Column(db.String(20), nullable=False, index=True)  # Phishing, Suspicious, Legitimate
    risk_score = db.Column(db.Float, nullable=False)
    confidence = db.Column(db.Float, nullable=False)
    model_name = db.Column(db.String(100), nullable=False)

    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)

    result = db.relationship("DetectionResult", backref="scan", uselist=False, cascade="all, delete-orphan")

    def to_dict(self, include_details: bool = False) -> dict:
        data = {
            "id": self.id,
            "user_id": self.user_id,
            "input_type": self.input_type,
            "input_preview": self.input_preview,
            "input_hash": self.input_hash,
            "content_stored": self.content_stored,
            "prediction": self.prediction,
            "risk_score": round(float(self.risk_score), 2),
            "confidence": round(float(self.confidence), 4),
            "model_name": self.model_name,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
        if include_details and self.result:
            data["detection_result"] = self.result.to_dict()
        return data


class DetectionResult(db.Model):
    __tablename__ = "detection_results"

    id = db.Column(db.Integer, primary_key=True)
    scan_id = db.Column(db.Integer, db.ForeignKey("scan_history.id"), unique=True, nullable=False, index=True)

    explanation_summary = db.Column(db.Text, nullable=False)
    indicators_json = db.Column(db.Text, nullable=False, default="[]")
    features_json = db.Column(db.Text, nullable=False, default="{}")
    rag_context_json = db.Column(db.Text, nullable=False, default="[]")
    agent_trace_json = db.Column(db.Text, nullable=False, default="[]")
    recommendations_json = db.Column(db.Text, nullable=False, default="[]")
    llm_provider_used = db.Column(db.String(60), nullable=False, default="rule_based_fallback")

    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "scan_id": self.scan_id,
            "explanation_summary": self.explanation_summary,
            "indicators": json.loads(self.indicators_json or "[]"),
            "features": json.loads(self.features_json or "{}"),
            "rag_context": json.loads(self.rag_context_json or "[]"),
            "agent_trace": json.loads(self.agent_trace_json or "[]"),
            "recommendations": json.loads(self.recommendations_json or "[]"),
            "llm_provider_used": self.llm_provider_used,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class ModelInfo(db.Model):
    __tablename__ = "model_info"

    id = db.Column(db.Integer, primary_key=True)
    model_key = db.Column(db.String(100), unique=True, nullable=False, index=True)
    task_type = db.Column(db.String(20), nullable=False, index=True)  # url, email, sms
    algorithm_name = db.Column(db.String(100), nullable=False)
    version = db.Column(db.String(30), nullable=False, default="1.0.0")
    is_active = db.Column(db.Boolean, nullable=False, default=False)

    accuracy = db.Column(db.Float, nullable=False)
    precision_score = db.Column(db.Float, nullable=False)
    recall_score = db.Column(db.Float, nullable=False)
    f1_score = db.Column(db.Float, nullable=False)
    roc_auc = db.Column(db.Float, nullable=False)
    confusion_matrix_json = db.Column(db.Text, nullable=False, default="[]")
    metrics_json = db.Column(db.Text, nullable=False, default="{}")
    artifact_path = db.Column(db.String(255), nullable=True)

    trained_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow)

    def to_dict(self) -> dict:
        extra = json.loads(self.metrics_json or "{}")
        return {
            "id": self.id,
            "model_key": self.model_key,
            "task_type": self.task_type,
            "algorithm_name": self.algorithm_name,
            "version": self.version,
            "is_active": self.is_active,
            "accuracy": self.accuracy,
            "precision": self.precision_score,
            "recall": self.recall_score,
            "f1_score": self.f1_score,
            "roc_auc": self.roc_auc,
            "confusion_matrix": json.loads(self.confusion_matrix_json or "[]"),
            "cv_f1_mean": extra.get("cv_f1_mean"),
            "cv_f1_std": extra.get("cv_f1_std"),
            "train_samples": extra.get("train_samples"),
            "test_samples": extra.get("test_samples"),
            "top_features": extra.get("top_features", []),
            "artifact_path": self.artifact_path,
            "trained_at": self.trained_at.isoformat() if self.trained_at else None,
        }


class BulkScanJob(db.Model):
    __tablename__ = "bulk_scan_jobs"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    filename = db.Column(db.String(255), nullable=False)
    total_rows = db.Column(db.Integer, nullable=False, default=0)
    valid_rows = db.Column(db.Integer, nullable=False, default=0)
    invalid_rows = db.Column(db.Integer, nullable=False, default=0)
    duplicate_rows = db.Column(db.Integer, nullable=False, default=0)
    phishing_count = db.Column(db.Integer, nullable=False, default=0)
    suspicious_count = db.Column(db.Integer, nullable=False, default=0)
    legitimate_count = db.Column(db.Integer, nullable=False, default=0)
    status = db.Column(db.String(30), nullable=False, default="completed")
    result_csv_path = db.Column(db.String(500), nullable=True)
    summary_json = db.Column(db.Text, nullable=False, default="{}")

    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, index=True)
    completed_at = db.Column(db.DateTime(timezone=True), nullable=True)

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "user_id": self.user_id,
            "filename": self.filename,
            "total_rows": self.total_rows,
            "valid_rows": self.valid_rows,
            "invalid_rows": self.invalid_rows,
            "duplicate_rows": self.duplicate_rows,
            "phishing_count": self.phishing_count,
            "suspicious_count": self.suspicious_count,
            "legitimate_count": self.legitimate_count,
            "status": self.status,
            "summary": json.loads(self.summary_json or "{}"),
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "completed_at": self.completed_at.isoformat() if self.completed_at else None,
        }
