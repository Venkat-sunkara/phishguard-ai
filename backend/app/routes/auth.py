"""Authentication and user profile/privacy settings routes."""

from __future__ import annotations

from flask import Blueprint, g, jsonify, request

from app.extensions import db, limiter
from app.models import User
from app.utils.security import (
    auth_required,
    create_access_token,
    validate_email_format,
    validate_password_strength,
)

auth_bp = Blueprint("auth", __name__, url_prefix="/api/auth")


@auth_bp.post("/register")
@limiter.limit("20 per minute")
def register():
    data = request.get_json(silent=True) or {}
    full_name = str(data.get("full_name") or "").strip()
    email = str(data.get("email") or "").strip().lower()
    password = str(data.get("password") or "")

    if len(full_name) < 2 or len(full_name) > 120:
        return jsonify({"error": "Full name must be between 2 and 120 characters."}), 400
    if not validate_email_format(email):
        return jsonify({"error": "Please enter a valid email address."}), 400
    ok, msg = validate_password_strength(password)
    if not ok:
        return jsonify({"error": msg}), 400

    if User.query.filter_by(email=email).first():
        return jsonify({"error": "An account with this email already exists."}), 409

    user = User(full_name=full_name, email=email, role="user")
    user.set_password(password)
    db.session.add(user)
    db.session.commit()

    token = create_access_token(user)
    return jsonify({"token": token, "user": user.to_dict()}), 201


@auth_bp.post("/login")
@limiter.limit("20 per minute")
def login():
    data = request.get_json(silent=True) or {}
    email = str(data.get("email") or "").strip().lower()
    password = str(data.get("password") or "")

    if not email or not password:
        return jsonify({"error": "Email and password are required."}), 400

    user = User.query.filter_by(email=email).first()
    if not user or not user.check_password(password):
        return jsonify({"error": "Invalid email or password."}), 401

    token = create_access_token(user)
    return jsonify({"token": token, "user": user.to_dict()}), 200


@auth_bp.get("/me")
@auth_required
def me():
    return jsonify({"user": g.current_user.to_dict()}), 200


@auth_bp.put("/settings")
@auth_required
def update_settings():
    data = request.get_json(silent=True) or {}
    user: User = g.current_user

    if "full_name" in data:
        name = str(data["full_name"]).strip()
        if len(name) < 2 or len(name) > 120:
            return jsonify({"error": "Full name must be between 2 and 120 characters."}), 400
        user.full_name = name

    if "save_raw_content" in data:
        user.save_raw_content = bool(data["save_raw_content"])
    if "privacy_mask_content" in data:
        user.privacy_mask_content = bool(data["privacy_mask_content"])

    db.session.commit()
    return jsonify({"message": "Settings updated successfully.", "user": user.to_dict()}), 200
