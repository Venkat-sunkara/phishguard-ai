"""Dashboard statistics, ML model analytics, and system health endpoints."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta, timezone

from flask import Blueprint, current_app, g, jsonify
from sqlalchemy import func

from app.extensions import db
from app.models import ModelInfo, ScanHistory
from app.utils.security import auth_required

dashboard_bp = Blueprint("dashboard", __name__, url_prefix="/api")


@dashboard_bp.get("/health")
def health():
    ml_service = current_app.extensions["ml_service"]
    rag_engine = current_app.extensions["rag_engine"]
    llm_service = current_app.extensions["llm_service"]
    return jsonify({
        "status": "ok",
        "service": "PhishGuard AI Backend",
        "database_engine": current_app.config.get("DB_ENGINE_NAME", "SQLite"),
        "ml_models_ready": ml_service.is_ready(),
        "rag": rag_engine.status(),
        "llm": llm_service.status(),
    }), 200


@dashboard_bp.get("/dashboard/stats")
@auth_required
def dashboard_stats():
    user_id = g.current_user.id
    base_q = ScanHistory.query.filter_by(user_id=user_id)

    total_scans = base_q.count()
    phishing_count = base_q.filter_by(prediction="Phishing").count()
    suspicious_count = base_q.filter_by(prediction="Suspicious").count()
    legitimate_count = base_q.filter_by(prediction="Legitimate").count()

    avg_risk = (
        db.session.query(func.avg(ScanHistory.risk_score))
        .filter_by(user_id=user_id)
        .scalar()
    )

    type_rows = (
        db.session.query(ScanHistory.input_type, func.count(ScanHistory.id))
        .filter_by(user_id=user_id)
        .group_by(ScanHistory.input_type)
        .all()
    )
    by_type_map = {"email": 0, "sms": 0, "url": 0}
    for t, cnt in type_rows:
        by_type_map[t] = int(cnt)

    # Last 7 days scanning activity from actual DB timestamps
    today = datetime.now(timezone.utc).date()
    days = [today - timedelta(days=i) for i in range(6, -1, -1)]
    week_start = datetime.combine(days[0], datetime.min.time(), tzinfo=timezone.utc)
    recent_week_scans = (
        ScanHistory.query.filter(
            ScanHistory.user_id == user_id,
            ScanHistory.created_at >= week_start,
        ).all()
    )
    daily_buckets = defaultdict(lambda: {"phishing": 0, "suspicious": 0, "legitimate": 0, "total": 0})
    for s in recent_week_scans:
        dt = s.created_at.date() if s.created_at else today
        key = dt.isoformat()
        daily_buckets[key]["total"] += 1
        pred_key = s.prediction.lower()
        if pred_key in daily_buckets[key]:
            daily_buckets[key][pred_key] += 1

    weekly_activity = [
        {
            "date": d.isoformat(),
            "label": d.strftime("%a"),
            **daily_buckets[d.isoformat()],
        }
        for d in days
    ]

    recent_scans = [
        s.to_dict()
        for s in base_q.order_by(ScanHistory.created_at.desc()).limit(8).all()
    ]
    recent_alerts = [
        s.to_dict(include_details=True)
        for s in base_q.filter(ScanHistory.prediction.in_(["Phishing", "Suspicious"]))
        .order_by(ScanHistory.created_at.desc())
        .limit(5)
        .all()
    ]

    return jsonify({
        "totals": {
            "total_scans": total_scans,
            "phishing": phishing_count,
            "suspicious": suspicious_count,
            "legitimate": legitimate_count,
            "avg_risk_score": round(float(avg_risk or 0.0), 1),
        },
        "threat_distribution": [
            {"name": "Phishing", "value": phishing_count},
            {"name": "Suspicious", "value": suspicious_count},
            {"name": "Legitimate", "value": legitimate_count},
        ],
        "detection_by_type": [
            {"name": "Email", "count": by_type_map["email"]},
            {"name": "SMS", "count": by_type_map["sms"]},
            {"name": "URL", "count": by_type_map["url"]},
        ],
        "weekly_activity": weekly_activity,
        "recent_scans": recent_scans,
        "recent_alerts": recent_alerts,
    }), 200


@dashboard_bp.get("/models/metrics")
@auth_required
def model_metrics():
    ml_service = current_app.extensions["ml_service"]
    db_models = ModelInfo.query.order_by(ModelInfo.task_type, ModelInfo.f1_score.desc()).all()
    return jsonify({
        "metrics_report": ml_service.metrics_report,
        "models": [m.to_dict() for m in db_models],
    }), 200
