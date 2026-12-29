"""AI Security Analyst & RAG knowledge base routes."""

from __future__ import annotations

from flask import Blueprint, current_app, g, jsonify, request

from app.extensions import limiter
from app.models import ScanHistory
from app.utils.security import auth_required

analyst_bp = Blueprint("analyst", __name__, url_prefix="/api/analyst")


@analyst_bp.post("/ask")
@auth_required
@limiter.limit("30 per minute")
def ask_analyst():
    data = request.get_json(silent=True) or {}
    question = str(data.get("question") or "").strip()
    scan_id = data.get("scan_id")

    if not question or len(question) < 3:
        return jsonify({"error": "Please enter a cybersecurity question."}), 400
    if len(question) > 1500:
        return jsonify({"error": "Question exceeds maximum allowed length."}), 400

    rag_engine = current_app.extensions["rag_engine"]
    llm_service = current_app.extensions["llm_service"]

    scan_context = None
    search_query = question
    if scan_id is not None:
        scan = ScanHistory.query.filter_by(id=int(scan_id), user_id=g.current_user.id).first()
        if scan:
            summary = scan.result.explanation_summary if scan.result else ""
            scan_context = {
                "id": scan.id,
                "input_type": scan.input_type,
                "input_preview": scan.input_preview,
                "prediction": scan.prediction,
                "risk_score": scan.risk_score,
                "model_name": scan.model_name,
                "explanation_summary": summary,
            }
            search_query = f"{question} {scan.input_type} {scan.prediction} phishing"

    top_k = current_app.config.get("RAG_TOP_K", 4)
    chunks = rag_engine.search(search_query, top_k=top_k)
    reply = llm_service.answer_analyst_question(question, chunks, scan_context=scan_context)

    return jsonify({
        "question": question,
        "answer": reply["answer"],
        "mode": reply["mode"],
        "provider_used": reply["provider_used"],
        "attached_scan": scan_context,
        "retrieved_sources": chunks,
        "vector_backend": rag_engine.backend_name,
    }), 200


@analyst_bp.get("/knowledge-base")
@auth_required
def knowledge_base():
    rag_engine = current_app.extensions["rag_engine"]
    return jsonify({
        "status": rag_engine.status(),
        "documents": rag_engine.list_documents(),
    }), 200


@analyst_bp.get("/status")
@auth_required
def analyst_status():
    return jsonify({
        "llm": current_app.extensions["llm_service"].status(),
        "rag": current_app.extensions["rag_engine"].status(),
        "database_engine": current_app.config.get("DB_ENGINE_NAME", "SQLite"),
    }), 200
