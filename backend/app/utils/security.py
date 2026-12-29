"""Security helpers: JWT authentication, privacy masking, hashing, and validation."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta, timezone
from functools import wraps
from typing import Callable

import jwt
from flask import current_app, g, jsonify, request

from app.extensions import db
from app.models import User


def create_access_token(user: User) -> str:
    now = datetime.now(timezone.utc)
    payload = {
        "sub": str(user.id),
        "email": user.email,
        "role": user.role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=current_app.config["JWT_EXPIRES_HOURS"])).timestamp()),
    }
    return jwt.encode(payload, current_app.config["JWT_SECRET_KEY"], algorithm="HS256")


def decode_access_token(token: str) -> dict:
    return jwt.decode(token, current_app.config["JWT_SECRET_KEY"], algorithms=["HS256"])


def auth_required(fn: Callable) -> Callable:
    """Protect Flask endpoints with Bearer JWT authentication."""

    @wraps(fn)
    def wrapper(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return jsonify({"error": "Authentication token missing or invalid."}), 401
        token = auth_header[len("Bearer "):].strip()
        try:
            payload = decode_access_token(token)
            user_id = int(payload["sub"])
        except jwt.ExpiredSignatureError:
            return jsonify({"error": "Session expired. Please sign in again."}), 401
        except Exception:
            return jsonify({"error": "Invalid authentication token."}), 401

        user = db.session.get(User, user_id)
        if not user:
            return jsonify({"error": "User account not found."}), 401
        g.current_user = user
        return fn(*args, **kwargs)

    return wrapper


def sha256_hash(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8", errors="ignore")).hexdigest()


def mask_sensitive_content(text: str, input_type: str = "email", max_len: int = 180) -> str:
    """Redact emails, card/OTP numbers, and long numeric tokens from stored previews."""
    cleaned = re.sub(r"\s+", " ", (text or "").strip())
    if input_type in ("email", "sms"):
        # Mask email addresses
        cleaned = re.sub(
            r"([a-zA-Z0-9._%+-])[a-zA-Z0-9._%+-]*@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})",
            r"\1***@\2",
            cleaned,
        )
        # Mask 4-16 digit numeric sequences (OTPs, account numbers, cards)
        cleaned = re.sub(r"\b\d{4,16}\b", lambda m: "*" * max(len(m.group(0)) - 2, 2) + m.group(0)[-2:], cleaned)
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3] + "..."
    return cleaned


def validate_email_format(email: str) -> bool:
    if not email or len(email) > 180:
        return False
    return bool(re.match(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", email.strip()))


def validate_password_strength(password: str) -> tuple[bool, str]:
    if not password or len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password):
        return False, "Password must include both letters and numbers."
    return True, ""
