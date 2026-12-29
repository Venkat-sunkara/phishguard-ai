"""
Configurable LLM Security Analyst service with guaranteed rule-based fallback.
Never exposes API keys to the frontend. Supports: none, openai, gemini, openai_compatible.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List


class LLMAnalystService:
    def __init__(
        self,
        provider: str = "none",
        api_key: str = "",
        model: str = "gpt-4o-mini",
        base_url: str = "",
        timeout: int = 20,
    ) -> None:
        self.provider = (provider or "none").strip().lower()
        self.api_key = (api_key or "").strip()
        self.model = (model or "gpt-4o-mini").strip()
        self.base_url = (base_url or "").strip()
        self.timeout = timeout

    @property
    def is_llm_configured(self) -> bool:
        if self.provider == "none" or not self.api_key:
            return False
        if self.provider == "openai_compatible" and not self.base_url:
            return False
        return self.provider in {"openai", "gemini", "openai_compatible"}

    def status(self) -> Dict[str, Any]:
        return {
            "provider": self.provider,
            "model": self.model if self.is_llm_configured else "rule_based_fallback",
            "llm_enabled": self.is_llm_configured,
            "mode": "llm" if self.is_llm_configured else "rule_based_fallback",
        }

    def _call_llm(self, system_prompt: str, user_prompt: str) -> str | None:
        if not self.is_llm_configured:
            return None
        try:
            if self.provider in {"openai", "openai_compatible"}:
                from openai import OpenAI

                kwargs: Dict[str, Any] = {"api_key": self.api_key, "timeout": self.timeout}
                if self.provider == "openai_compatible" and self.base_url:
                    kwargs["base_url"] = self.base_url
                client = OpenAI(**kwargs)
                resp = client.chat.completions.create(
                    model=self.model,
                    messages=[
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                    temperature=0.25,
                    max_tokens=700,
                )
                return resp.choices[0].message.content or None

            if self.provider == "gemini":
                import google.generativeai as genai

                genai.configure(api_key=self.api_key)
                gem_model = genai.GenerativeModel(
                    model_name=self.model or "gemini-2.0-flash",
                    system_instruction=system_prompt,
                )
                resp = gem_model.generate_content(user_prompt)
                return resp.text or None
        except Exception:
            return None
        return None

    def generate_security_explanation(
        self,
        input_type: str,
        prediction: str,
        risk_score: float,
        confidence: float,
        model_name: str,
        indicators: List[Dict[str, Any]],
        rag_context: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        """Generate structured security explanation + precautions (LLM or rule-based fallback)."""
        rag_snippets = "\n\n".join(
            f"[{i+1}] Source: {c['title']} — {c['section']} (similarity {c['similarity_score']})\n{c['content']}"
            for i, c in enumerate(rag_context)
        )
        indicator_text = "\n".join(
            f"- [{ind['severity'].upper()}] {ind['label']}: {ind['detail']}"
            for ind in indicators
        ) or "- No high-risk heuristic indicators triggered."

        system_prompt = (
            "You are PhishGuard AI Security Analyst. Explain phishing scan findings clearly, "
            "concisely, and objectively. ALWAYS distinguish between (1) the ML model's prediction "
            "and triggered indicators, and (2) general cybersecurity guidance retrieved from the RAG knowledge base. "
            "Return valid JSON with keys: summary (string), why_flagged (array of strings), "
            "what_to_avoid (array of strings), recommendations (array of strings)."
        )
        user_prompt = (
            f"Input Type: {input_type.upper()}\n"
            f"ML Model ({model_name}) Verdict: {prediction} (Risk Score: {risk_score}/100, Confidence: {confidence:.2%})\n\n"
            f"Detected Indicators:\n{indicator_text}\n\n"
            f"Retrieved RAG Knowledge Base Guidance:\n{rag_snippets or 'None retrieved.'}"
        )

        raw = self._call_llm(system_prompt, user_prompt)
        if raw:
            try:
                # Strip markdown code fences if present
                cleaned = raw.strip()
                if cleaned.startswith("```"):
                    cleaned = cleaned.split("\n", 1)[1].rsplit("```", 1)[0].strip()
                parsed = json.loads(cleaned)
                if isinstance(parsed, dict) and parsed.get("summary"):
                    return {
                        "summary": str(parsed["summary"]),
                        "why_flagged": list(parsed.get("why_flagged", [])),
                        "what_to_avoid": list(parsed.get("what_to_avoid", [])),
                        "recommendations": list(parsed.get("recommendations", [])),
                        "provider_used": f"{self.provider}:{self.model}",
                    }
            except Exception:
                # Even if JSON formatting fails, preserve the LLM summary cleanly
                fallback = self._rule_based_explanation(input_type, prediction, risk_score, model_name, indicators, rag_context)
                fallback["summary"] = raw.strip()[:1200]
                fallback["provider_used"] = f"{self.provider}:{self.model}"
                return fallback

        return self._rule_based_explanation(input_type, prediction, risk_score, model_name, indicators, rag_context)

    @staticmethod
    def _rule_based_explanation(
        input_type: str,
        prediction: str,
        risk_score: float,
        model_name: str,
        indicators: List[Dict[str, Any]],
        rag_context: List[Dict[str, Any]],
    ) -> Dict[str, Any]:
        high_inds = [i for i in indicators if i.get("severity") in ("high", "critical")]
        med_inds = [i for i in indicators if i.get("severity") == "medium"]
        label_type = input_type.upper()

        if prediction == "Phishing":
            summary = (
                f"The {model_name} classifier flagged this {label_type} as Phishing with a risk score of "
                f"{risk_score:.1f}/100. {len(high_inds)} high-severity indicator(s) and {len(med_inds)} "
                f"medium-severity indicator(s) align strongly with known {label_type.lower()} attack patterns."
            )
            what_to_avoid = [
                f"Do not click any links or call phone numbers contained in this {label_type.lower()}.",
                "Do not enter passwords, OTPs, PINs, card numbers, or KYC documents.",
                "Do not download, open, or install unexpected attachments or APK files.",
                "Do not reply to the sender—replying can confirm your account is active.",
            ]
            recommendations = [
                "Verify the claim independently using the organization's official app or a saved bookmark.",
                "Report the message/URL to your IT security team, email provider, or mobile carrier.",
                "If credentials or payment info were already shared, change passwords immediately and contact your bank.",
                "Enable phishing-resistant MFA (passkeys/FIDO2 or authenticator app) on affected accounts.",
            ]
        elif prediction == "Suspicious":
            summary = (
                f"The {model_name} classifier rated this {label_type} as Suspicious (risk score: {risk_score:.1f}/100). "
                f"It exhibits ambiguous signals ({len(indicators)} indicator(s) noted) that warrant manual verification "
                "before trusting or interacting with it."
            )
            what_to_avoid = [
                "Avoid clicking embedded links until you verify the true registered domain.",
                "Do not share OTPs, credentials, or payment confirmations in response to this item.",
                "Avoid making urgent financial decisions based solely on this message.",
            ]
            recommendations = [
                "Inspect the true sender address or domain right-to-left (immediately before the first '/').",
                "Cross-check the request through a separate, known-good communication channel.",
                "Use a password manager—it will refuse to autofill on mismatched lookalike domains.",
            ]
        else:
            summary = (
                f"The {model_name} classifier assessed this {label_type} as Legitimate with a low risk score of "
                f"{risk_score:.1f}/100. No strong phishing signatures were detected by static ML and heuristic analysis."
            )
            what_to_avoid = [
                "Do not assume HTTPS alone guarantees safety—always verify unfamiliar domains.",
                "Do not share sensitive credentials or OTPs even if a message appears routine.",
            ]
            recommendations = [
                "Continue practicing safe browsing hygiene by using bookmarks for banking and work logins.",
                "Stay alert for unexpected attachments, payment changes, or follow-up requests.",
                "Remember that automated static analysis complements—but does not replace—human judgment.",
            ]

        why_flagged = [f"[{i['severity'].upper()}] {i['label']}: {i['detail']}" for i in indicators[:6]]
        if rag_context:
            top_doc = rag_context[0]
            why_flagged.append(
                f"Related RAG Knowledge ({top_doc['title']} — {top_doc['section']}): "
                f"{top_doc['content'][:180].strip()}..."
            )

        return {
            "summary": summary,
            "why_flagged": why_flagged,
            "what_to_avoid": what_to_avoid,
            "recommendations": recommendations,
            "provider_used": "rule_based_fallback",
        }

    def answer_analyst_question(
        self,
        question: str,
        rag_context: List[Dict[str, Any]],
        scan_context: Dict[str, Any] | None = None,
    ) -> Dict[str, Any]:
        """Interactive Q&A grounded in RAG knowledge base and optional scan record."""
        rag_text = "\n\n".join(
            f"[Doc {i+1}] {c['title']} ({c['section']}, score={c['similarity_score']}):\n{c['content']}"
            for i, c in enumerate(rag_context)
        )
        scan_str = ""
        if scan_context:
            scan_str = (
                f"\nAttached Scan Result:\n"
                f"- Type: {scan_context.get('input_type')}\n"
                f"- Preview: {scan_context.get('input_preview')}\n"
                f"- ML Verdict: {scan_context.get('prediction')} (Risk: {scan_context.get('risk_score')}/100, Model: {scan_context.get('model_name')})\n"
                f"- Summary: {scan_context.get('explanation_summary', '')}\n"
            )

        system_prompt = (
            "You are PhishGuard AI Security Analyst. Answer the user's cybersecurity question accurately, "
            "grounding your guidance in the provided RAG excerpts and any attached scan context. "
            "Clearly label what comes from the ML scan vs. retrieved knowledge base guidance."
        )
        user_prompt = f"Question: {question}\n{scan_str}\n\nRetrieved Cybersecurity Knowledge:\n{rag_text or 'No closely matching KB docs.'}"

        raw = self._call_llm(system_prompt, user_prompt)
        if raw:
            return {
                "answer": raw.strip(),
                "provider_used": f"{self.provider}:{self.model}",
                "mode": "llm",
            }

        # Deterministic grounded RAG response when LLM API key is absent
        parts = []
        if scan_context:
            parts.append(
                f"**Attached ML Scan Assessment** ({scan_context.get('model_name', 'ML Model')}): "
                f"This {str(scan_context.get('input_type', '')).upper()} was classified as "
                f"**{scan_context.get('prediction')}** with a risk score of **{scan_context.get('risk_score')}/100**. "
                f"{scan_context.get('explanation_summary', '')}"
            )

        if rag_context:
            parts.append("**Retrieved Cybersecurity Guidance (RAG Knowledge Base):**")
            for idx, chunk in enumerate(rag_context[:3], start=1):
                parts.append(
                    f"{idx}. *{chunk['title']} — {chunk['section']}* (relevance: {chunk['similarity_score']:.2f}): "
                    f"{chunk['content'][:380].strip()}"
                )
        else:
            parts.append(
                "I could not find a strongly matching passage in the local cybersecurity knowledge base for that exact query. "
                "Try asking about phishing emails, smishing/OTP scams, HTTPS misconceptions, URL spoofing, social engineering, or safe browsing."
            )

        parts.append(
            "\n*Note: Response generated via offline RAG retrieval + rule-based synthesis (`LLM_PROVIDER=none`). "
            "Add `LLM_PROVIDER` and `LLM_API_KEY` in `.env` to enable live LLM generation.*"
        )
        return {
            "answer": "\n\n".join(parts),
            "provider_used": "rule_based_fallback",
            "mode": "rule_based_fallback",
        }
