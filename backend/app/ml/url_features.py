"""
Static lexical and structural URL feature extraction for PhishGuard AI.
SECURITY: This module NEVER visits, resolves, fetches, or executes submitted URLs.
"""

from __future__ import annotations

import ipaddress
import math
import re
from collections import Counter
from typing import Dict, List, Tuple
from urllib.parse import parse_qs, urlparse

try:
    import tldextract
    _TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())  # offline bundled PSL only
except Exception:
    _TLD_EXTRACTOR = None

try:
    from rapidfuzz import fuzz
except Exception:
    fuzz = None

URL_SHORTENERS = frozenset({
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly",
    "adf.ly", "tiny.cc", "rb.gy", "shorturl.at", "cutt.ly", "rebrand.ly",
    "soo.gd", "s2r.co", "clck.ru", "lnkd.in", "bit.do", "mcaf.ee", "su.pr",
    "v.gd", "x.co", "tr.im", "u.to", "qr.ae", "1url.com",
})

SUSPICIOUS_TLDS = frozenset({
    "tk", "ml", "ga", "cf", "gq", "xyz", "top", "buzz", "click", "loan",
    "work", "surf", "rest", "icu", "cam", "support", "zip", "mov", "quest",
    "sbs", "cfd", "shop", "online", "site", "website", "space", "fun", "live",
    "monster", "cyou", "vip", "info", "ru", "cn", "pw", "cc", "ws",
})

SUSPICIOUS_KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification", "update", "secure",
    "security", "account", "banking", "bank", "confirm", "password", "passwd",
    "credential", "wallet", "kyc", "suspend", "suspended", "unlock", "alert",
    "billing", "invoice", "refund", "payment", "pay", "auth", "authenticate",
    "webscr", "recover", "recovery", "reset", "claim", "prize", "bonus", "gift",
    "free", "winner", "urgent", "expire", "expired", "otp", "token", "submit",
]

PROTECTED_BRANDS = [
    "paypal", "apple", "microsoft", "google", "amazon", "netflix", "facebook",
    "instagram", "linkedin", "chase", "bankofamerica", "wellsfargo", "citibank",
    "hdfcbank", "icicibank", "sbi", "axisbank", "paytm", "phonepe", "dropbox",
    "docusign", "adobe", "stripe", "coinbase", "binance", "github", "office365",
    "outlook", "yahoo", "dhl", "fedex", "ups", "usps", "steam", "whatsapp",
]

TRUSTED_BRAND_DOMAINS = {
    "paypal": {"paypal.com", "paypal.me"},
    "apple": {"apple.com", "icloud.com"},
    "microsoft": {"microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com"},
    "google": {"google.com", "google.co.in", "accounts.google.com", "youtube.com", "gmail.com"},
    "amazon": {"amazon.com", "amazon.in", "amazon.co.uk", "aws.amazon.com"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com", "meta.com"},
    "instagram": {"instagram.com"},
    "linkedin": {"linkedin.com"},
    "chase": {"chase.com"},
    "bankofamerica": {"bankofamerica.com"},
    "wellsfargo": {"wellsfargo.com"},
    "citibank": {"citi.com", "citibank.com"},
    "hdfcbank": {"hdfcbank.com"},
    "icicibank": {"icicibank.com"},
    "sbi": {"onlinesbi.sbi", "sbi.co.in"},
    "axisbank": {"axisbank.com"},
    "paytm": {"paytm.com"},
    "phonepe": {"phonepe.com"},
    "dropbox": {"dropbox.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "adobe": {"adobe.com"},
    "stripe": {"stripe.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "github": {"github.com"},
    "office365": {"office.com", "microsoftonline.com"},
    "outlook": {"outlook.com", "live.com"},
    "yahoo": {"yahoo.com"},
    "dhl": {"dhl.com"},
    "fedex": {"fedex.com"},
    "ups": {"ups.com"},
    "usps": {"usps.com"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "whatsapp": {"whatsapp.com"},
}

URL_FEATURE_NAMES: List[str] = [
    "url_length",
    "host_length",
    "path_length",
    "query_length",
    "dot_count",
    "hyphen_count",
    "underscore_count",
    "slash_count",
    "special_char_count",
    "digit_count",
    "digit_ratio",
    "uses_https",
    "uses_http",
    "has_ip_address",
    "subdomain_count",
    "is_shortened",
    "has_suspicious_tld",
    "suspicious_keyword_count",
    "brand_in_subdomain_or_path",
    "brand_typosquat_score",
    "has_at_symbol",
    "has_double_slash_redirect",
    "has_punycode",
    "has_non_standard_port",
    "host_entropy",
    "query_param_count",
]


def normalize_url_string(raw_url: str) -> str:
    """Safely normalize URL string without making any network call."""
    url = (raw_url or "").strip()
    if not url:
        return ""
    # Strip surrounding angle brackets or quotes commonly found in raw text
    url = url.strip("<>\"'")
    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", url):
        url = "http://" + url
    return url


def is_valid_url_syntax(raw_url: str) -> bool:
    """Strict syntax check for URL input validation (offline)."""
    if not raw_url or not isinstance(raw_url, str):
        return False
    candidate = raw_url.strip()
    if len(candidate) < 4 or len(candidate) > 2048:
        return False
    if any(ch.isspace() for ch in candidate):
        return False
    normalized = normalize_url_string(candidate)
    try:
        parsed = urlparse(normalized)
    except Exception:
        return False
    if parsed.scheme.lower() not in {"http", "https"}:
        return False
    host = parsed.hostname or ""
    if not host or "." not in host:
        # Allow IPv6 literals if valid
        try:
            ipaddress.ip_address(host)
            return True
        except ValueError:
            return False
    if host.startswith(".") or host.endswith("."):
        return False
    return True


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 4)


def _extract_domain_parts(host: str) -> Tuple[str, str, str]:
    """Returns (subdomain, registered_domain, tld_suffix) offline."""
    host_l = (host or "").lower().rstrip(".")
    if not host_l:
        return "", "", ""
    if _TLD_EXTRACTOR is not None:
        ext = _TLD_EXTRACTOR(host_l)
        registered = f"{ext.domain}.{ext.suffix}" if ext.domain and ext.suffix else ext.domain or host_l
        return ext.subdomain or "", registered, ext.suffix or ""
    parts = host_l.split(".")
    if len(parts) >= 2:
        registered = ".".join(parts[-2:])
        subdomain = ".".join(parts[:-2])
        suffix = parts[-1]
        return subdomain, registered, suffix
    return "", host_l, ""


def _check_ip_host(host: str) -> int:
    if not host:
        return 0
    try:
        ipaddress.ip_address(host)
        return 1
    except ValueError:
        pass
    # Hex or decimal obfuscated IPv4 check (e.g. 0x7f.0.0.1)
    if re.match(r"^(0x[0-9a-fA-F]+|\d+)(\.(0x[0-9a-fA-F]+|\d+)){3}$", host):
        return 1
    return 0


def _normalize_homoglyphs(text: str) -> str:
    return (
        text.lower()
        .replace("0", "o")
        .replace("1", "l")
        .replace("3", "e")
        .replace("4", "a")
        .replace("5", "s")
        .replace("rn", "m")
        .replace("vv", "w")
    )


def _detect_brand_impersonation(
    subdomain: str, registered_domain: str, path: str
) -> Tuple[int, float, str | None]:
    """Checks for brand names misused in subdomains/paths or typosquatted domains."""
    domain_label = registered_domain.split(".")[0].lower() if registered_domain else ""
    normalized_label = _normalize_homoglyphs(domain_label)
    sub_l = subdomain.lower()
    path_l = path.lower()

    impersonated_brand = None
    brand_in_sub_or_path = 0
    max_typo_score = 0.0

    for brand in PROTECTED_BRANDS:
        trusted = TRUSTED_BRAND_DOMAINS.get(brand, set())
        if registered_domain.lower() in trusted:
            return 0, 0.0, None

        # Check brand appearing in subdomain or path when registered domain is NOT official
        if brand in sub_l or (len(brand) >= 5 and f"/{brand}" in path_l):
            brand_in_sub_or_path = 1
            impersonated_brand = brand

        # Check brand inside compound hyphenated/suffixed fake domain (e.g. paypal-secure-login.xyz)
        if brand in normalized_label and registered_domain.lower() not in trusted:
            if len(domain_label) > len(brand):
                max_typo_score = max(max_typo_score, 0.92)
                impersonated_brand = impersonated_brand or brand
            elif domain_label != brand:
                # Direct homoglyph substitution like paypa1, g00gle, arnazon
                max_typo_score = max(max_typo_score, 0.98)
                impersonated_brand = impersonated_brand or brand

        # Fuzzy typosquatting similarity on domain label
        if len(domain_label) >= 4 and len(brand) >= 4 and domain_label != brand:
            if fuzz is not None:
                sim = fuzz.ratio(normalized_label, brand) / 100.0
            else:
                sim = 0.0
            if 0.78 <= sim < 1.0:
                if sim > max_typo_score:
                    max_typo_score = round(sim, 4)
                    impersonated_brand = impersonated_brand or brand

    return brand_in_sub_or_path, round(max_typo_score, 4), impersonated_brand


def extract_url_features(raw_url: str) -> Tuple[Dict[str, float], Dict[str, object]]:
    """
    Extract static lexical/structural URL features and rich metadata.
    Returns (numeric_features_dict, metadata_dict).
    """
    original = (raw_url or "").strip()
    normalized = normalize_url_string(original)
    parsed = urlparse(normalized)

    scheme = parsed.scheme.lower()
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""
    port = parsed.port

    has_ip = _check_ip_host(host)
    if has_ip:
        subdomain, registered_domain, tld = "", host, ""
    else:
        subdomain, registered_domain, tld = _extract_domain_parts(host)

    subdomain_parts = [p for p in subdomain.split(".") if p and p != "www"]
    subdomain_count = len(subdomain_parts)

    url_lower = normalized.lower()
    full_no_scheme = re.sub(r"^https?://", "", url_lower)
    digit_count = sum(c.isdigit() for c in full_no_scheme)
    special_chars = re.findall(r"[^a-zA-Z0-9./:?=&_-]", normalized)
    keyword_hits = [kw for kw in SUSPICIOUS_KEYWORDS if kw in url_lower]

    brand_in_sub_or_path, typo_score, impersonated_brand = _detect_brand_impersonation(
        subdomain, registered_domain, path
    )

    is_shortened = 1 if registered_domain in URL_SHORTENERS or host in URL_SHORTENERS else 0
    has_suspicious_tld = 1 if tld.split(".")[-1] in SUSPICIOUS_TLDS else 0
    has_at = 1 if "@" in original else 0
    has_double_slash = 1 if "//" in path else 0
    has_punycode = 1 if "xn--" in host else 0
    non_standard_port = 1 if (port is not None and port not in (80, 443)) else 0
    host_entropy = shannon_entropy(host.replace(".", ""))
    query_param_count = len(parse_qs(query, keep_blank_values=True))

    features: Dict[str, float] = {
        "url_length": float(len(normalized)),
        "host_length": float(len(host)),
        "path_length": float(len(path)),
        "query_length": float(len(query)),
        "dot_count": float(full_no_scheme.count(".")),
        "hyphen_count": float(full_no_scheme.count("-")),
        "underscore_count": float(full_no_scheme.count("_")),
        "slash_count": float(path.count("/")),
        "special_char_count": float(len(special_chars) + normalized.count("%")),
        "digit_count": float(digit_count),
        "digit_ratio": round(digit_count / max(len(full_no_scheme), 1), 4),
        "uses_https": 1.0 if scheme == "https" else 0.0,
        "uses_http": 1.0 if scheme == "http" else 0.0,
        "has_ip_address": float(has_ip),
        "subdomain_count": float(subdomain_count),
        "is_shortened": float(is_shortened),
        "has_suspicious_tld": float(has_suspicious_tld),
        "suspicious_keyword_count": float(len(keyword_hits)),
        "brand_in_subdomain_or_path": float(brand_in_sub_or_path),
        "brand_typosquat_score": float(typo_score),
        "has_at_symbol": float(has_at),
        "has_double_slash_redirect": float(has_double_slash),
        "has_punycode": float(has_punycode),
        "has_non_standard_port": float(non_standard_port),
        "host_entropy": float(host_entropy),
        "query_param_count": float(query_param_count),
    }

    metadata: Dict[str, object] = {
        "normalized_url": normalized,
        "scheme": scheme,
        "host": host,
        "registered_domain": registered_domain,
        "subdomain": subdomain,
        "tld": tld,
        "path": path,
        "port": port,
        "keyword_hits": keyword_hits,
        "impersonated_brand": impersonated_brand,
        "is_trusted_brand_domain": any(
            registered_domain in doms for doms in TRUSTED_BRAND_DOMAINS.values()
        ),
        "https_note": (
            "HTTPS only encrypts transit traffic; it does NOT verify site legitimacy."
            if scheme == "https"
            else "Unencrypted HTTP connection exposes submitted data in plaintext."
        ),
    }

    return features, metadata


def features_to_vector(features: Dict[str, float]) -> List[float]:
    return [float(features.get(name, 0.0)) for name in URL_FEATURE_NAMES]
