"""Bulk URL CSV upload, validation, batch inference, and downloadable report routes."""

from __future__ import annotations

import csv
import io
import json
import uuid
from datetime import datetime, timezone
from pathlib import Path

from flask import Blueprint, current_app, g, jsonify, request, send_file
from werkzeug.utils import secure_filename

from app.extensions import db, limiter
from app.ml.url_features import is_valid_url_syntax
from app.models import BulkScanJob, DetectionResult, ScanHistory
from app.utils.security import auth_required, sha256_hash

bulk_bp = Blueprint("bulk", __name__, url_prefix="/api/bulk")


def _detect_url_column(fieldnames: list[str] | None, rows: list[list[str]]) -> tuple[int, bool]:
    """Return (column_index, has_header)."""
    if fieldnames:
        lower_fields = [f.strip().lower() for f in fieldnames]
        for candidate in ("url", "urls", "link", "website", "domain", "target"):
            if candidate in lower_fields:
                return lower_fields.index(candidate), True
        # Check if first row looks like a URL (no header CSV)
        if any(is_valid_url_syntax(f.strip()) for f in fieldnames):
            return 0, False
    if rows:
        for idx, val in enumerate(rows[0]):
            if is_valid_url_syntax((val or "").strip()):
                return idx, False
    return 0, True


@bulk_bp.post("/urls")
@auth_required
@limiter.limit("20 per minute")
def bulk_scan_urls():
    if "file" not in request.files:
        return jsonify({"error": "No CSV file uploaded. Use form field 'file'."}), 400
    uploaded = request.files["file"]
    if not uploaded or not uploaded.filename:
        return jsonify({"error": "Empty filename."}), 400

    filename = secure_filename(uploaded.filename)
    if not filename.lower().endswith(".csv"):
        return jsonify({"error": "Only .csv files are allowed."}), 400

    raw_bytes = uploaded.read()
    max_bytes = current_app.config["MAX_UPLOAD_MB"] * 1024 * 1024
    if len(raw_bytes) == 0:
        return jsonify({"error": "Uploaded CSV file is empty."}), 400
    if len(raw_bytes) > max_bytes:
        return jsonify({"error": f"CSV exceeds maximum size limit of {current_app.config['MAX_UPLOAD_MB']} MB."}), 400

    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        try:
            text = raw_bytes.decode("latin-1")
        except Exception:
            return jsonify({"error": "Could not decode CSV text encoding."}), 400

    reader = list(csv.reader(io.StringIO(text)))
    if not reader:
        return jsonify({"error": "No rows found in CSV."}), 400

    max_urls = int(current_app.config["MAX_BULK_URLS"])
    col_idx, has_header = _detect_url_column(reader[0], reader)
    data_rows = reader[1:] if has_header else reader

    if not data_rows:
        return jsonify({"error": "CSV contains no URL rows to scan."}), 400
    if len(data_rows) > max_urls:
        return jsonify({"error": f"CSV exceeds maximum row limit of {max_urls} URLs."}), 400

    ml_service = current_app.extensions["ml_service"]
    seen = set()
    invalid_rows = 0
    duplicate_rows = 0
    phishing_count = 0
    suspicious_count = 0
    legitimate_count = 0
    results = []

    for row_num, row in enumerate(data_rows, start=2 if has_header else 1):
        raw_url = row[col_idx].strip() if col_idx < len(row) else ""
        if not raw_url:
            invalid_rows += 1
            results.append({
                "row": row_num,
                "url": "",
                "status": "invalid",
                "prediction": "Invalid",
                "risk_score": None,
                "confidence": None,
                "reason": "Empty URL cell",
            })
            continue

        norm_key = raw_url.lower()
        if norm_key in seen:
            duplicate_rows += 1
            results.append({
                "row": row_num,
                "url": raw_url,
                "status": "duplicate",
                "prediction": "Duplicate",
                "risk_score": None,
                "confidence": None,
                "reason": "Duplicate URL skipped",
            })
            continue

        if not is_valid_url_syntax(raw_url):
            invalid_rows += 1
            results.append({
                "row": row_num,
                "url": raw_url,
                "status": "invalid",
                "prediction": "Invalid",
                "risk_score": None,
                "confidence": None,
                "reason": "Malformed URL syntax",
            })
            continue

        seen.add(norm_key)
        pred = ml_service.predict_url(raw_url)
        verdict = pred["prediction"]
        if verdict == "Phishing":
            phishing_count += 1
        elif verdict == "Suspicious":
            suspicious_count += 1
        else:
            legitimate_count += 1

        meta = pred["metadata"]
        feats = pred["features"]
        reasons = []
        if feats.get("brand_in_subdomain_or_path", 0) > 0:
            reasons.append(f"Brand '{meta.get('impersonated_brand')}' in subdomain/path")
        if feats.get("brand_typosquat_score", 0) >= 0.78:
            reasons.append(f"Typosquatting '{meta.get('impersonated_brand')}'")
        if feats.get("has_ip_address", 0) > 0:
            reasons.append("Raw IP host")
        if feats.get("is_shortened", 0) > 0:
            reasons.append("URL shortener")
        if feats.get("has_suspicious_tld", 0) > 0:
            reasons.append(f"Suspicious TLD .{meta.get('tld')}")
        if feats.get("has_at_symbol", 0) > 0:
            reasons.append("Contains '@'")
        if feats.get("suspicious_keyword_count", 0) >= 2:
            reasons.append("Multiple auth/urgency keywords")

        results.append({
            "row": row_num,
            "url": raw_url,
            "status": "scanned",
            "prediction": verdict,
            "risk_score": pred["risk_score"],
            "confidence": pred["confidence"],
            "uses_https": bool(feats.get("uses_https", 0)),
            "registered_domain": meta.get("registered_domain"),
            "reason": "; ".join(reasons) if reasons else "No major static phishing triggers",
        })

        # Also persist concise scan_history row for dashboard analytics accuracy
        scan = ScanHistory(
            user_id=g.current_user.id,
            input_type="url",
            input_preview=raw_url[:480],
            input_hash=sha256_hash(raw_url),
            content_stored=bool(g.current_user.save_raw_content),
            raw_content=raw_url if g.current_user.save_raw_content else None,
            prediction=verdict,
            risk_score=pred["risk_score"],
            confidence=pred["confidence"],
            model_name=pred["model_name"],
        )
        db.session.add(scan)
        db.session.flush()
        db.session.add(
            DetectionResult(
                scan_id=scan.id,
                explanation_summary=f"Bulk URL scan ({filename}): {verdict} ({pred['risk_score']}/100). " + ("; ".join(reasons) if reasons else "Low static risk."),
                indicators_json=json.dumps([]),
                features_json=json.dumps(feats),
                rag_context_json=json.dumps([]),
                agent_trace_json=json.dumps([]),
                recommendations_json=json.dumps([]),
                llm_provider_used="bulk_ml_batch",
            )
        )

    valid_rows = phishing_count + suspicious_count + legitimate_count

    # Write downloadable result CSV
    out_dir: Path = current_app.config["BULK_RESULTS_DIR"]
    out_dir.mkdir(parents=True, exist_ok=True)
    out_file = out_dir / f"bulk_{uuid.uuid4().hex[:12]}.csv"
    with out_file.open("w", newline="", encoding="utf-8") as fp:
        writer = csv.DictWriter(
            fp,
            fieldnames=["row", "url", "status", "prediction", "risk_score", "confidence", "uses_https", "registered_domain", "reason"],
        )
        writer.writeheader()
        for r in results:
            writer.writerow({k: r.get(k, "") for k in writer.fieldnames})

    job = BulkScanJob(
        user_id=g.current_user.id,
        filename=filename,
        total_rows=len(data_rows),
        valid_rows=valid_rows,
        invalid_rows=invalid_rows,
        duplicate_rows=duplicate_rows,
        phishing_count=phishing_count,
        suspicious_count=suspicious_count,
        legitimate_count=legitimate_count,
        status="completed",
        result_csv_path=str(out_file),
        summary_json=json.dumps({"results_preview_count": min(len(results), 200)}),
        completed_at=datetime.now(timezone.utc),
    )
    db.session.add(job)
    db.session.commit()

    return jsonify({"job": job.to_dict(), "results": results}), 200


@bulk_bp.get("/jobs")
@auth_required
def list_bulk_jobs():
    jobs = (
        BulkScanJob.query.filter_by(user_id=g.current_user.id)
        .order_by(BulkScanJob.created_at.desc())
        .limit(30)
        .all()
    )
    return jsonify({"jobs": [j.to_dict() for j in jobs]}), 200


@bulk_bp.get("/jobs/<int:job_id>/download")
@auth_required
def download_bulk_csv(job_id: int):
    job = BulkScanJob.query.filter_by(id=job_id, user_id=g.current_user.id).first()
    if not job or not job.result_csv_path:
        return jsonify({"error": "Bulk scan report not found."}), 404
    csv_path = Path(job.result_csv_path)
    if not csv_path.exists():
        return jsonify({"error": "Generated CSV file is no longer available on disk."}), 404
    return send_file(
        csv_path,
        mimetype="text/csv",
        as_attachment=True,
        download_name=f"phishguard_results_{job.id}.csv",
    )
