"""Flask application factory for PhishGuard AI."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from flask import Flask, jsonify
from flask_cors import CORS

from app.agents import PhishGuardOrchestrator
from app.config import Config
from app.extensions import db, limiter
from app.models import ModelInfo, User
from app.rag.rag_engine import CybersecurityRAG
from app.routes.analyst import analyst_bp
from app.routes.auth import auth_bp
from app.routes.bulk import bulk_bp
from app.routes.dashboard import dashboard_bp
from app.routes.scan import scan_bp
from app.services.llm_service import LLMAnalystService
from app.services.ml_service import MLDetectionService


def _sync_models_to_db(ml_service: MLDetectionService) -> None:
    report = ml_service.metrics_report
    if not report:
        return
    trained_at_raw = report.get("trained_at")
    try:
        trained_at = datetime.fromisoformat(trained_at_raw) if trained_at_raw else datetime.now(timezone.utc)
    except Exception:
        trained_at = datetime.now(timezone.utc)

    version = report.get("version", "1.0.0")
    for task_type, task_data in report.get("tasks", {}).items():
        selected = task_data.get("selected_model")
        for m in task_data.get("models", []):
            key = f"{task_type}::{m['algorithm_name'].lower().replace(' ', '_')}"
            record = ModelInfo.query.filter_by(model_key=key).first()
            if not record:
                record = ModelInfo(model_key=key, task_type=task_type, algorithm_name=m["algorithm_name"])
                db.session.add(record)
            record.version = version
            record.is_active = m["algorithm_name"] == selected
            record.accuracy = float(m["accuracy"])
            record.precision_score = float(m["precision"])
            record.recall_score = float(m["recall"])
            record.f1_score = float(m["f1_score"])
            record.roc_auc = float(m["roc_auc"])
            record.confusion_matrix_json = json.dumps(m.get("confusion_matrix", []))
            record.metrics_json = json.dumps({
                "cv_f1_mean": m.get("cv_f1_mean"),
                "cv_f1_std": m.get("cv_f1_std"),
                "train_samples": m.get("train_samples"),
                "test_samples": m.get("test_samples"),
                "top_features": m.get("top_features", []),
            })
            record.artifact_path = task_data.get("artifact_path") if record.is_active else None
            record.trained_at = trained_at
    db.session.commit()


def _seed_demo_user(app: Flask) -> None:
    if not app.config.get("SEED_DEMO_USER"):
        return
    email = app.config["DEMO_USER_EMAIL"].lower()
    if not User.query.filter_by(email=email).first():
        demo = User(
            full_name="Security Analyst",
            email=email,
            role="analyst",
            save_raw_content=False,
            privacy_mask_content=True,
        )
        demo.set_password(app.config["DEMO_USER_PASSWORD"])
        db.session.add(demo)
        db.session.commit()


def create_app(config_class: type[Config] = Config) -> Flask:
    app = Flask(__name__)
    app.config.from_object(config_class)
    app.config["DB_ENGINE_NAME"] = config_class().db_engine_name if callable(config_class) else "SQLite"

    CORS(
        app,
        resources={r"/api/*": {"origins": app.config["CORS_ORIGINS"]}},
        supports_credentials=True,
    )

    db.init_app(app)
    limiter.init_app(app)

    # Initialize ML, RAG, LLM & controlled 6-Agent Orchestrator
    ml_service = MLDetectionService(app.config["MODELS_DIR"])
    rag_engine = CybersecurityRAG(
        kb_dir=app.config["KB_DIR"],
        index_dir=app.config["RAG_INDEX_DIR"],
        chunk_size=app.config["RAG_CHUNK_SIZE"],
        chunk_overlap=app.config["RAG_CHUNK_OVERLAP"],
    )
    rag_engine.build_index(force=False)
    llm_service = LLMAnalystService(
        provider=app.config["LLM_PROVIDER"],
        api_key=app.config["LLM_API_KEY"],
        model=app.config["LLM_MODEL"],
        base_url=app.config["LLM_BASE_URL"],
        timeout=app.config["LLM_TIMEOUT_SECONDS"],
    )
    orchestrator = PhishGuardOrchestrator(
        ml_service=ml_service,
        rag_engine=rag_engine,
        llm_service=llm_service,
        rag_top_k=app.config["RAG_TOP_K"],
    )

    app.extensions["ml_service"] = ml_service
    app.extensions["rag_engine"] = rag_engine
    app.extensions["llm_service"] = llm_service
    app.extensions["orchestrator"] = orchestrator

    # Register blueprints
    app.register_blueprint(auth_bp)
    app.register_blueprint(scan_bp)
    app.register_blueprint(bulk_bp)
    app.register_blueprint(dashboard_bp)
    app.register_blueprint(analyst_bp)

    # Error handlers
    @app.errorhandler(404)
    def not_found(_e):
        return jsonify({"error": "Endpoint not found."}), 404

    @app.errorhandler(413)
    def too_large(_e):
        return jsonify({"error": f"Upload exceeds {app.config['MAX_UPLOAD_MB']} MB limit."}), 413

    @app.errorhandler(429)
    def rate_limited(_e):
        return jsonify({"error": "Rate limit exceeded. Please try again shortly."}), 429

    @app.errorhandler(500)
    def server_error(_e):
        return jsonify({"error": "An internal server error occurred."}), 500

    with app.app_context():
        db.create_all()
        _sync_models_to_db(ml_service)
        _seed_demo_user(app)

    return app
