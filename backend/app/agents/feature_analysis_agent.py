"""Agent 3: Feature Analysis Agent — interprets suspicious patterns & static model signals."""

from __future__ import annotations

from typing import Any, Dict, List


class FeatureAnalysisAgent:
    agent_id = "agent_3_feature_analysis"
    name = "Feature Analysis Agent"

    def run(self, detection_result: Dict[str, Any]) -> Dict[str, Any]:
        input_type = detection_result["input_type"]
        feats = detection_result["features"]
        meta = detection_result["metadata"]

        if input_type == "url":
            indicators = self._analyze_url(feats, meta)
        else:
            indicators = self._analyze_text(input_type, feats, meta)

        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        indicators.sort(key=lambda x: severity_order.get(x["severity"], 5))

        query_terms = [input_type, detection_result["prediction"].lower()]
        for ind in indicators[:5]:
            query_terms.append(ind["category"])
        rag_query = " ".join(dict.fromkeys(query_terms))

        return {
            "agent": self.name,
            "status": "ok",
            "indicator_count": len(indicators),
            "high_severity_count": sum(1 for i in indicators if i["severity"] in ("critical", "high")),
            "indicators": indicators,
            "suggested_rag_query": rag_query,
        }

    @staticmethod
    def _analyze_url(feats: Dict[str, Any], meta: Dict[str, Any]) -> List[Dict[str, str]]:
        inds: List[Dict[str, str]] = []
        brand = meta.get("impersonated_brand")

        if feats.get("has_ip_address", 0) > 0:
            inds.append({
                "category": "url ip address",
                "severity": "high",
                "label": "Raw IP Address Host",
                "detail": f"URL connects directly to IP '{meta.get('host')}' instead of a verified domain name.",
            })
        if feats.get("brand_in_subdomain_or_path", 0) > 0:
            inds.append({
                "category": "subdomain brand spoofing",
                "severity": "critical",
                "label": "Brand Name in Subdomain/Path",
                "detail": f"References '{brand}' outside its official domain; controlling domain is '{meta.get('registered_domain')}'.",
            })
        if feats.get("brand_typosquat_score", 0) >= 0.78:
            inds.append({
                "category": "typosquatting lookalike domain",
                "severity": "critical",
                "label": "Potential Brand Typosquatting",
                "detail": f"Domain '{meta.get('registered_domain')}' strongly resembles '{brand}' (similarity {feats['brand_typosquat_score']:.2f}).",
            })
        if feats.get("has_at_symbol", 0) > 0:
            inds.append({
                "category": "url at symbol redirect",
                "severity": "high",
                "label": "Embedded '@' Authority Trick",
                "detail": "Contains '@', which can disguise the true destination host in browsers.",
            })
        if feats.get("has_punycode", 0) > 0:
            inds.append({
                "category": "punycode homograph attack",
                "severity": "high",
                "label": "Punycode / IDN Domain",
                "detail": "Uses 'xn--' encoded characters, commonly abused for visual homograph spoofing.",
            })
        if feats.get("is_shortened", 0) > 0:
            inds.append({
                "category": "url shortener obfuscation",
                "severity": "medium",
                "label": "URL Shortener Detected",
                "detail": f"Shortener domain '{meta.get('registered_domain')}' obscures the true destination URL.",
            })
        if feats.get("has_suspicious_tld", 0) > 0:
            inds.append({
                "category": "suspicious tld",
                "severity": "medium",
                "label": "Abuse-Prone Top-Level Domain",
                "detail": f"Top-level domain '.{meta.get('tld')}' is frequently associated with disposable phishing campaigns.",
            })
        if feats.get("has_double_slash_redirect", 0) > 0:
            inds.append({
                "category": "open redirect double slash",
                "severity": "medium",
                "label": "Double-Slash Redirect Pattern",
                "detail": "Extra '//' in the URL path can signal an open redirect forwarding victims elsewhere.",
            })
        if feats.get("has_non_standard_port", 0) > 0:
            inds.append({
                "category": "non standard port",
                "severity": "medium",
                "label": "Non-Standard Port",
                "detail": f"Uses port :{meta.get('port')} rather than standard web ports 80/443.",
            })
        if feats.get("subdomain_count", 0) >= 2:
            inds.append({
                "category": "excessive subdomains",
                "severity": "medium",
                "label": "Multiple Subdomains",
                "detail": f"Contains {int(feats['subdomain_count'])} subdomain levels, often used to push the real domain out of view.",
            })
        if feats.get("suspicious_keyword_count", 0) >= 2:
            hits = ", ".join(meta.get("keyword_hits", [])[:5])
            inds.append({
                "category": "url auth keywords",
                "severity": "medium",
                "label": "Multiple Sensitive Keywords",
                "detail": f"Contains {int(feats['suspicious_keyword_count'])} auth/urgency keywords: {hits}.",
            })
        if feats.get("host_entropy", 0) >= 3.8:
            inds.append({
                "category": "high entropy domain",
                "severity": "medium",
                "label": "High Hostname Entropy",
                "detail": f"Shannon entropy of {feats['host_entropy']:.2f} suggests a randomly generated or obfuscated hostname.",
            })
        if feats.get("url_length", 0) >= 75:
            inds.append({
                "category": "long obfuscated url",
                "severity": "low",
                "label": "Unusually Long URL",
                "detail": f"Length is {int(feats['url_length'])} characters, which can obscure suspicious parameters on mobile screens.",
            })

        # Explicitly educate about HTTPS misconception
        if feats.get("uses_https", 0) > 0:
            inds.append({
                "category": "https does not equal safe",
                "severity": "info",
                "label": "HTTPS Present (Encryption Only)",
                "detail": "HTTPS only encrypts traffic in transit—many modern phishing sites also use valid TLS certificates.",
            })
        else:
            inds.append({
                "category": "unencrypted http",
                "severity": "medium",
                "label": "Unencrypted HTTP Scheme",
                "detail": "Uses plaintext HTTP without TLS encryption; never submit credentials over HTTP.",
            })
        return inds

    @staticmethod
    def _analyze_text(input_type: str, feats: Dict[str, Any], meta: Dict[str, Any]) -> List[Dict[str, str]]:
        inds: List[Dict[str, str]] = []

        if meta.get("asks_to_share_code"):
            inds.append({
                "category": "otp theft sms scam",
                "severity": "critical",
                "label": "Requests OTP / Secret Code",
                "detail": "Explicitly asks to share, reply with, or forward a passcode/OTP—legitimate institutions never do this.",
            })
        if meta.get("suspicious_urls"):
            sample_doms = ", ".join({u["domain"] for u in meta["suspicious_urls"][:3]})
            inds.append({
                "category": "url security phishing links",
                "severity": "high",
                "label": "Suspicious Embedded URL(s)",
                "detail": f"Found {len(meta['suspicious_urls'])} risky link(s) pointing to: {sample_doms}.",
            })
        elif feats.get("shortened_url_count", 0) > 0:
            inds.append({
                "category": "url shortener obfuscation",
                "severity": "medium",
                "label": "Shortened Link Detected",
                "detail": "Message contains a URL shortener that masks the real destination domain.",
            })
        if meta.get("threat_phrases"):
            inds.append({
                "category": "social engineering fear threat",
                "severity": "high",
                "label": "Fear / Account Threat Language",
                "detail": f"Uses threatening phrasing: {', '.join(meta['threat_phrases'][:4])}.",
            })
        if meta.get("urgency_phrases"):
            inds.append({
                "category": "social engineering urgency pressure",
                "severity": "medium",
                "label": "Urgency & Time Pressure",
                "detail": f"Attempts to rush action using: {', '.join(meta['urgency_phrases'][:4])}.",
            })
        if meta.get("credential_phrases"):
            inds.append({
                "category": "credential harvesting phishing",
                "severity": "high",
                "label": "Credential Verification Prompt",
                "detail": f"Prompts account/credential action: {', '.join(meta['credential_phrases'][:4])}.",
            })
        if meta.get("prize_phrases"):
            inds.append({
                "category": "prize lottery cashback scam",
                "severity": "high",
                "label": "Prize / Lottery / Reward Lure",
                "detail": f"Contains giveaway/lure language: {', '.join(meta['prize_phrases'][:4])}.",
            })
        if meta.get("otp_bank_phrases"):
            sev = "medium" if (meta.get("suspicious_urls") or meta.get("urgency_phrases") or meta.get("asks_to_share_code")) else "info"
            inds.append({
                "category": "banking kyc otp sms",
                "severity": sev,
                "label": "Financial / Banking / OTP Terms",
                "detail": f"Mentions sensitive financial terms: {', '.join(meta['otp_bank_phrases'][:4])}.",
            })
        if meta.get("impersonated_brands"):
            inds.append({
                "category": "brand impersonation spoofing",
                "severity": "medium" if feats.get("suspicious_url_count", 0) > 0 or feats.get("threat_hits", 0) > 0 else "info",
                "label": "Brand / Authority Reference",
                "detail": f"References trusted entity/role: {', '.join(meta['impersonated_brands'][:4])}.",
            })
        if meta.get("generic_greeting"):
            inds.append({
                "category": "email spoofing generic greeting",
                "severity": "low",
                "label": "Generic Salutation",
                "detail": "Uses an impersonal greeting (e.g., 'Dear Customer') typical of bulk phishing campaigns.",
            })
        if feats.get("exclamation_count", 0) >= 2:
            inds.append({
                "category": "social engineering urgency",
                "severity": "low",
                "label": "Excessive Exclamation Marks",
                "detail": f"Contains {int(feats['exclamation_count'])} exclamation marks to heighten emotional urgency.",
            })
        return inds
