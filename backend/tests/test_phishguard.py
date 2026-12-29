"""Comprehensive automated test suite for PhishGuard AI."""

from __future__ import annotations

import io
import sys
from pathlib import Path

import pytest

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app import create_app
from app.config import TestConfig
from app.extensions import db
from app.ml.text_features import extract_text_signals
from app.ml.url_features import extract_url_features, is_valid_url_syntax
from app.models import BulkScanJob, ScanHistory, User


@pytest.fixture()
def app():
    application = create_app(TestConfig)
    with application.app_context():
        db.create_all()
        yield application
        db.session.remove()
        db.drop_all()


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def auth_headers(client):
    res = client.post(
        "/api/auth/register",
        json={
            "full_name": "Test Analyst",
            "email": "tester@phishguard.ai",
            "password": "Password123",
        },
    )
    assert res.status_code == 201
    token = res.get_json()["token"]
    return {"Authorization": f"Bearer {token}"}


# ---------------------------------------------------------------------------
# 1. Feature Extraction Tests
# ---------------------------------------------------------------------------

def test_url_feature_extraction_phishing_https():
    url = "https://paypal.com.security-verify.x9ab2.xyz/login?session=8a9c31f0"
    feats, meta = extract_url_features(url)
    assert feats["uses_https"] == 1.0
    assert feats["brand_in_subdomain_or_path"] == 1.0
    assert feats["has_suspicious_tld"] == 1.0
    assert feats["subdomain_count"] >= 2
    assert meta["impersonated_brand"] == "paypal"
    assert "does NOT verify" in meta["https_note"]


def test_url_feature_extraction_ip_and_typosquat():
    ip_feats, _ = extract_url_features("http://185.120.44.91/microsoft/login.php")
    assert ip_feats["has_ip_address"] == 1.0
    assert ip_feats["suspicious_keyword_count"] >= 1

    typo_feats, typo_meta = extract_url_features("https://paypa1-secure.top/verify")
    assert typo_feats["brand_typosquat_score"] >= 0.85
    assert typo_meta["impersonated_brand"] == "paypal"


def test_url_syntax_validation():
    assert is_valid_url_syntax("https://github.com/python")
    assert is_valid_url_syntax("example.com/path")
    assert not is_valid_url_syntax("not a url")
    assert not is_valid_url_syntax("")
    assert not is_valid_url_syntax("ftp://example.com/file")


def test_text_signal_extraction():
    sigs, meta = extract_text_signals(
        "URGENT: Account suspended",
        "Dear Customer, share the OTP code or click https://bit.ly/3x9Abc immediately!",
        input_type="email",
    )
    assert sigs["urgency_hits"] >= 1
    assert sigs["threat_hits"] >= 1
    assert sigs["asks_to_share_code"] == 1.0
    assert sigs["shortened_url_count"] == 1.0
    assert meta["generic_greeting"] is True


# ---------------------------------------------------------------------------
# 2. Authentication & Database Tests
# ---------------------------------------------------------------------------

def test_auth_lifecycle_and_password_hashing(client, app):
    reg = client.post(
        "/api/auth/register",
        json={"full_name": "Alice Security", "email": "alice@example.com", "password": "StrongPassword9"},
    )
    assert reg.status_code == 201

    with app.app_context():
        user = User.query.filter_by(email="alice@example.com").first()
        assert user is not None
        assert user.password_hash != "StrongPassword9"
        assert user.check_password("StrongPassword9")

    # Duplicate rejected
    dup = client.post(
        "/api/auth/register",
        json={"full_name": "Alice Dup", "email": "alice@example.com", "password": "StrongPassword9"},
    )
    assert dup.status_code == 409

    # Wrong password rejected
    bad_login = client.post("/api/auth/login", json={"email": "alice@example.com", "password": "WrongPassword1"})
    assert bad_login.status_code == 401

    # Protected route without token rejected
    unauth = client.get("/api/dashboard/stats")
    assert unauth.status_code == 401

    # Settings update
    token = reg.get_json()["token"]
    upd = client.put(
        "/api/auth/settings",
        headers={"Authorization": f"Bearer {token}"},
        json={"privacy_mask_content": True, "save_raw_content": False},
    )
    assert upd.status_code == 200
    assert upd.get_json()["user"]["save_raw_content"] is False


# ---------------------------------------------------------------------------
# 3. Scanning, ML Prediction, RAG & 6-Agent Workflow Tests
# ---------------------------------------------------------------------------

def test_health_endpoint(client):
    res = client.get("/api/health")
    assert res.status_code == 200
    data = res.get_json()
    assert data["status"] == "ok"
    assert data["ml_models_ready"] is True
    assert data["rag"]["chunk_count"] > 0


def test_url_scan_and_agent_trace(client, auth_headers):
    res = client.post(
        "/api/scan/url",
        headers=auth_headers,
        json={"url": "https://paypal.com.security-verify.x9ab2.xyz/login?session=8a9c31f0"},
    )
    assert res.status_code == 200
    body = res.get_json()
    report = body["report"]
    assert report["ml_assessment"]["prediction"] in ("Phishing", "Suspicious")
    assert len(report["agent_trace"]) == 6
    assert len(report["rag_guidance"]["sources"]) >= 1
    assert "explanation" in report and report["explanation"]["recommendations"]

    # Legitimate URL
    legit = client.post(
        "/api/scan/url",
        headers=auth_headers,
        json={"url": "https://github.com/scikit-learn/scikit-learn"},
    )
    assert legit.status_code == 200
    assert legit.get_json()["report"]["ml_assessment"]["prediction"] == "Legitimate"


def test_email_and_sms_scans_with_privacy(client, auth_headers, app):
    email_res = client.post(
        "/api/scan/email",
        headers=auth_headers,
        json={
            "subject": "URGENT: Your PayPal account has been suspended",
            "body": "Dear Customer, verify your account within 24 hours at https://paypal-secure-ab12.xyz/verify",
        },
    )
    assert email_res.status_code == 200
    assert email_res.get_json()["report"]["ml_assessment"]["prediction"] in ("Phishing", "Suspicious")

    sms_phish = client.post(
        "/api/scan/sms",
        headers=auth_headers,
        json={"message": "Hi, I sent Rs.15000 by mistake. Please reply with your 6-digit OTP 482913 immediately!"},
    )
    assert sms_phish.status_code == 200
    assert sms_phish.get_json()["report"]["ml_assessment"]["prediction"] == "Phishing"

    # Privacy check: raw content not stored by default & OTP masked in preview
    with app.app_context():
        latest = ScanHistory.query.order_by(ScanHistory.id.desc()).first()
        assert latest is not None
        assert latest.raw_content is None
        assert "482913" not in latest.input_preview

    sms_legit = client.post(
        "/api/scan/sms",
        headers=auth_headers,
        json={"message": "Your OTP for HDFC login is 482913. Valid 5 mins. Do NOT share this OTP with anyone."},
    )
    assert sms_legit.status_code == 200
    assert sms_legit.get_json()["report"]["ml_assessment"]["prediction"] == "Legitimate"


# ---------------------------------------------------------------------------
# 4. Bulk CSV Processing & Download Tests
# ---------------------------------------------------------------------------

def test_bulk_csv_upload_and_download(client, auth_headers, app):
    csv_content = (
        "url\n"
        "https://github.com/python/cpython\n"
        "https://paypa1-secure.top/verify\n"
        "http://192.168.10.22/chase/login.php\n"
        "https://github.com/python/cpython\n"  # duplicate
        "not-a-valid-url\n"                    # invalid
    )
    res = client.post(
        "/api/bulk/urls",
        headers=auth_headers,
        data={"file": (io.BytesIO(csv_content.encode("utf-8")), "test_urls.csv")},
        content_type="multipart/form-data",
    )
    assert res.status_code == 200
    data = res.get_json()
    job = data["job"]
    assert job["total_rows"] == 5
    assert job["valid_rows"] == 3
    assert job["duplicate_rows"] == 1
    assert job["invalid_rows"] == 1
    assert job["phishing_count"] >= 2

    dl = client.get(f"/api/bulk/jobs/{job['id']}/download", headers=auth_headers)
    assert dl.status_code == 200
    assert "text/csv" in dl.content_type
    assert b"prediction,risk_score" in dl.data
    dl.close()

    # Clean up generated temp CSV
    with app.app_context():
        db_job = db.session.get(BulkScanJob, job["id"])
        if db_job and db_job.result_csv_path:
            Path(db_job.result_csv_path).unlink(missing_ok=True)


def test_bulk_csv_rejects_non_csv(client, auth_headers):
    res = client.post(
        "/api/bulk/urls",
        headers=auth_headers,
        data={"file": (io.BytesIO(b"hello"), "malware.exe")},
        content_type="multipart/form-data",
    )
    assert res.status_code == 400


# ---------------------------------------------------------------------------
# 5. Dashboard, History, Analytics & AI Analyst RAG Tests
# ---------------------------------------------------------------------------

def test_dashboard_history_models_and_analyst(client, auth_headers):
    s = client.post("/api/scan/url", headers=auth_headers, json={"url": "https://paypa1-secure.top/login"})
    scan_id = s.get_json()["scan_id"]

    dash = client.get("/api/dashboard/stats", headers=auth_headers)
    assert dash.status_code == 200
    assert dash.get_json()["totals"]["total_scans"] == 1

    metrics = client.get("/api/models/metrics", headers=auth_headers)
    assert metrics.status_code == 200
    assert "url" in metrics.get_json()["metrics_report"]["tasks"]

    kb = client.get("/api/analyst/knowledge-base", headers=auth_headers)
    assert kb.status_code == 200
    assert len(kb.get_json()["documents"]) == 6

    ask = client.post(
        "/api/analyst/ask",
        headers=auth_headers,
        json={"question": "Why does HTTPS not guarantee a website is safe?", "scan_id": scan_id},
    )
    assert ask.status_code == 200
    ans = ask.get_json()
    assert len(ans["retrieved_sources"]) >= 1
    assert ans["attached_scan"]["id"] == scan_id

    hist = client.get("/api/scan/history", headers=auth_headers)
    assert hist.status_code == 200
    assert hist.get_json()["total"] == 1

    dele = client.delete(f"/api/scan/history/{scan_id}", headers=auth_headers)
    assert dele.status_code == 200
    assert client.get("/api/scan/history", headers=auth_headers).get_json()["total"] == 0
