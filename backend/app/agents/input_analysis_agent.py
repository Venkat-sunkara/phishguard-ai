"""Agent 1: Input Analysis Agent — validates, normalizes, and classifies input type safely."""

from __future__ import annotations

import re
from typing import Any, Dict

from app.ml.text_features import PHONE_REGEX, extract_urls_from_text
from app.ml.url_features import is_valid_url_syntax, normalize_url_string


class InputAnalysisAgent:
    agent_id = "agent_1_input_analysis"
    name = "Input Analysis Agent"

    def run(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        declared_type = (payload.get("input_type") or "").strip().lower()
        subject = (payload.get("subject") or "").strip()
        body = (payload.get("body") or payload.get("message") or "").strip()
        raw_url = (payload.get("url") or "").strip()

        if declared_type in {"email", "sms", "url"}:
            detected_type = declared_type
        elif raw_url or (not subject and is_valid_url_syntax(body)):
            detected_type = "url"
            raw_url = raw_url or body
        elif subject:
            detected_type = "email"
        elif len(body) <= 320 and not re.search(r"\n\s*\n", body):
            detected_type = "sms"
        else:
            detected_type = "email"

        if detected_type == "url":
            candidate = raw_url or body
            if not is_valid_url_syntax(candidate):
                raise ValueError("Invalid URL syntax provided.")
            normalized = normalize_url_string(candidate)
            return {
                "agent": self.name,
                "status": "ok",
                "detected_type": "url",
                "normalized_input": {"url": normalized, "original_url": candidate},
                "extracted_entities": {"urls": [normalized], "phones": []},
                "stats": {"char_length": len(candidate)},
            }

        combined = f"{subject}\n{body}".strip()
        if not combined:
            raise ValueError(f"Empty {detected_type} content provided.")

        urls = extract_urls_from_text(combined)
        phones = PHONE_REGEX.findall(combined)
        return {
            "agent": self.name,
            "status": "ok",
            "detected_type": detected_type,
            "normalized_input": {"subject": subject, "body": body},
            "extracted_entities": {"urls": urls, "phones": phones[:10]},
            "stats": {"char_length": len(combined), "word_count": len(combined.split()), "url_count": len(urls)},
        }
