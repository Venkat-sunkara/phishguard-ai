"""Scanning routes: Email, SMS, URL, and Scan History CRUD."""

from __future__ import annotations

import json
from flask import Blueprint, current_app, g, jsonify, request

from app.extensions import db, limiter
from app.ml.url_features import is_valid_url_syntax
from app.models import DetectionResult, ScanHistory, User
from app.utils.security import auth_required, mask_sensitive_content, sha256_hash

scan_bp = Blueprint("scan", __name__, url_prefix="/api/scan")


def _persist_scan(user: User, input_type: str, raw_text: str, report: dict) -> ScanHistory:
    ml = report["ml_assessment"]
    exp = report["explanation"]
    rag = report["rag_guidance"]

    preview = (
        mask_sensitive_content(raw_text, input_type=input_type)
        if user.privacy_mask_content
        else raw_text[:480].strip()
    )

    scan = ScanHistory(
        user_id=user.id,
        input_type=input_type,
        input_preview=preview,
        input_hash=sha256_hash(raw_text),
        content_stored=bool(user.save_raw_content),
        raw_content=raw_text if user.save_raw_content else None,
        prediction=ml["prediction"],
        risk_score=ml["risk_score"],
        confidence=ml["confidence"],
        model_name=ml["model_name"],
    )
    db.session.add(scan)
    db.session.flush()

    det = DetectionResult(
        scan_id=scan.id,
        explanation_summary=exp["summary"],
        indicators_json=json.dumps(report["indicators"]),
        features_json=json.dumps(report["features"]),
        rag_context_json=json.dumps(rag["sources"]),
        agent_trace_json=json.dumps(report["agent_trace"]),
        recommendations_json=json.dumps(exp["recommendations"]),
        llm_provider_used=exp["provider_used"],
    )
    db.session.add(det)
    db.session.commit()
    return scan


@scan_bp.post("/email")
@auth_required
@limiter.limit("60 per minute")
def scan_email():
    data = request.get_json(silent=True) or {}
    subject = str(data.get("subject") or "").strip()
    body = str(data.get("body") or data.get("content") or "").strip()

    if not subject and not body:
        return jsonify({"error": "Please provide an email subject or body."}), 400
    if len(subject) > 500 or len(body) > 25000:
        return jsonify({"error": "Email exceeds maximum allowed length."}), 400

    orchestrator = current_app.extensions["orchestrator"]
    report = orchestrator.analyze({"input_type": "email", "subject": subject, "body": body})
    combined = f"Subject: {subject}\n{body}".strip() if subject else body
    scan = _persist_scan(g.current_user, "email", combined, report)
    return jsonify({"scan_id": scan.id, "scan": scan.to_dict(), "report": report}), 200


@scan_bp.post("/sms")
@auth_required
@limiter.limit("60 per minute")
def scan_sms():
    data = request.get_json(silent=True) or {}
    message = str(data.get("message") or data.get("body") or "").strip()

    if not message:
        return jsonify({"error": "Please enter an SMS message to analyze."}), 400
    if len(message) > 3000:
        return jsonify({"error": "SMS message exceeds maximum allowed length (3000 chars)."}), 400

    orchestrator = current_app.extensions["orchestrator"]
    report = orchestrator.analyze({"input_type": "sms", "message": message})
    scan = _persist_scan(g.current_user, "sms", message, report)
    return jsonify({"scan_id": scan.id, "scan": scan.to_dict(), "report": report}), 200


@scan_bp.post("/url")
@auth_required
@limiter.limit("60 per minute")
def scan_url():
    data = request.get_json(silent=True) or {}
    url = str(data.get("url") or "").strip()

    if not is_valid_url_syntax(url):
        return jsonify({"error": "Please enter a valid URL (e.g., https://example.com/login)."}), 400

    orchestrator = current_app.extensions["orchestrator"]
    report = orchestrator.analyze({"input_type": "url", "url": url})
    scan = _persist_scan(g.current_user, "url", url, report)
    return jsonify({"scan_id": scan.id, "scan": scan.to_dict(), "report": report}), 200


@scan_bp.get("/history")
@auth_required
def scan_history():
    user: User = g.current_user
    input_type = request.args.get("input_type", "").strip().lower()
    prediction = request.args.get("prediction", "").strip()
    search = request.args.get("q", "").strip()
    page = max(int(request.args.get("page", 1) or 1), 1)
    per_page = min(max(int(request.args.get("per_page", 15) or 15), 1), 100)

    query = ScanHistory.query.filter_by(user_id=user.id)
    if input_type in {"email", "sms", "url"}:
        query = query.filter_by(input_type=input_type)
    if prediction in {"Phishing", "Suspicious", "Legitimate"}:
        query = query.filter_by(prediction=prediction)
    if search:
        query = query.filter(ScanHistory.input_preview.ilike(f"%{search}%"))

    pagination = query.order_by(ScanHistory.created_at.desc()).paginate(
        page=page, per_page=per_page, error_out=False
    )
    return jsonify({
        "items": [s.to_dict(include_details=True) for s in pagination.items],
        "page": pagination.page,
        "per_page": pagination.per_page,
        "total": pagination.total,
        "pages": pagination.pages,
    }), 200


@scan_bp.get("/history/<int:scan_id>")
@auth_required
def get_scan_detail(scan_id: int):
    scan = ScanHistory.query.filter_by(id=scan_id, user_id=g.current_user.id).first()
    if not scan:
        return jsonify({"error": "Scan record not found."}), 404
    return jsonify({"scan": scan.to_dict(include_details=True)}), 200


@scan_bp.delete("/history/<int:scan_id>")
@auth_required
def delete_scan(scan_id: int):
    scan = ScanHistory.query.filter_by(id=scan_id, user_id=g.current_user.id).first()
    if not scan:
        return jsonify({"error": "Scan record not found."}), 404
    db.session.delete(scan)
    db.session.commit()
    return jsonify({"message": "Scan deleted."}), 200
