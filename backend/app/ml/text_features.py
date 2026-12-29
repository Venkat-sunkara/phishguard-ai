"""
NLP preprocessing and behavioral signal extraction for Email & SMS phishing detection.
Uses NLTK when corpora are available with a fast offline regex fallback.
"""

from __future__ import annotations

import re
from typing import Dict, List

from .url_features import URL_SHORTENERS, extract_url_features, is_valid_url_syntax

# Minimal curated stopword list so preprocessing works reliably offline without downloads
_FALLBACK_STOPWORDS = frozenset({
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "has",
    "he", "in", "is", "it", "its", "of", "on", "that", "the", "to", "was",
    "were", "will", "with", "this", "these", "those", "have", "had", "been",
    "i", "me", "my", "we", "our", "you", "your", "they", "their", "them",
})

try:
    from nltk.corpus import stopwords as _nltk_stopwords
    _STOPWORDS = frozenset(_nltk_stopwords.words("english"))
except Exception:
    _STOPWORDS = _FALLBACK_STOPWORDS

URL_REGEX = re.compile(
    r"(?:https?://[^\s<>\"')]+)|(?:www\.[^\s<>\"')]+)|(?:\b[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+\.(?:com|net|org|in|co|io|xyz|top|tk|ml|ga|cf|gq|click|info|biz|ru|cn|online|site|shop|zip|link|ly|cc|ws|vip|icu|sbs|cfd|support)(?:/[^\s<>\"')]*)?)",
    re.IGNORECASE,
)

PHONE_REGEX = re.compile(r"(?:\+?\d[\d\s\-()]{7,}\d)")
CURRENCY_REGEX = re.compile(r"(?:[$£€₹]\s?\d[\d,]*(?:\.\d+)?|\b\d[\d,]*\s?(?:usd|inr|eur|gbp|rs|dollars|rupees)\b)", re.IGNORECASE)

URGENCY_PATTERNS = [
    r"\burgent(?:ly)?\b", r"\bimmediate(?:ly)?\b", r"\bact now\b",
    r"\bwithin\s+\d+\s*(?:hours?|hrs?|minutes?|mins?|days?)\b",
    r"\bfinal\s+(?:notice|warning|reminder)\b", r"\bexpires?\s+(?:today|soon|tonight|in\s+\d+)\b",
    r"\btime[- ]sensitive\b", r"\blast chance\b", r"\bright away\b",
    r"\bdo not delay\b", r"\brespond immediately\b",
]

THREAT_PATTERNS = [
    r"\bsuspend(?:ed|ing)?\b", r"\bterminat(?:e|ed|ion)\b", r"\bdeactivat(?:e|ed|ion)\b",
    r"\bblocked?\b", r"\blocked?\b", r"\bfrozen\b", r"\brestricted\b",
    r"\blegal action\b", r"\bpenalty\b", r"\bcompromis(?:e|ed)\b",
    r"\bunauthorized\s+(?:login|access|transaction|activity|charge)\b",
    r"\bsecurity\s+breach\b", r"\bpermanently\s+(?:closed|deleted|disabled)\b",
    r"\bdisconnect(?:ed|ion)?\b",
]

CREDENTIAL_PATTERNS = [
    r"\bverify\s+your\s+(?:account|identity|email|details|info|login)\b",
    r"\bconfirm\s+your\s+(?:password|identity|account|billing|card)\b",
    r"\breset\s+your\s+password\b", r"\bupdate\s+(?:your\s+)?(?:payment|billing|kyc|account)\b",
    r"\bclick\s+(?:here|below|the\s+link)\b", r"\blog\s*in\s+to\s+(?:verify|confirm|restore|secure)\b",
    r"\benter\s+your\s+(?:pin|password|otp|cvv|credentials)\b",
    r"\bsign\s*in\s+immediately\b", r"\bre-?activate\b",
]

OTP_BANK_PATTERNS = [
    r"\botp\b", r"\bone[- ]time\s+(?:password|passcode|pin)\b", r"\bkyc\b",
    r"\bdebit\s+card\b", r"\bcredit\s+card\b", r"\bbank\s+account\b",
    r"\bupi\b", r"\bnet\s*banking\b", r"\bcvv\b", r"\bpin\b",
    r"\bshare\s+(?:the\s+)?(?:code|otp)\b", r"\bforward\s+(?:the\s+)?(?:code|otp)\b",
    r"\brefund\b", r"\bwire\s+transfer\b", r"\bgift\s+card\b", r"\binvoice\b",
    r"\bcrypto\b", r"\bwallet\b",
]

PRIZE_LOTTERY_PATTERNS = [
    r"\bwon\b", r"\bwinner\b", r"\blottery\b", r"\bjackpot\b",
    r"\bprize\b", r"\bcashback\b", r"\breward\b", r"\bcongratulations\b",
    r"\bclaim\s+(?:now|your|free)\b", r"\bfree\s+(?:gift|iphone|voucher|money|bonus)\b",
    r"\bselected\s+(?:for|to\s+win)\b", r"\bprocessing\s+fee\b",
]

IMPERSONATION_BRANDS = [
    "paypal", "amazon", "microsoft", "apple", "google", "netflix", "bank of america",
    "chase", "wells fargo", "citibank", "hdfc", "icici", "sbi", "axis bank",
    "paytm", "phonepe", "dhl", "fedex", "ups", "usps", "irs", "income tax",
    "it helpdesk", "it support", "hr department", "payroll", "ceo", "cfo",
    "docusign", "office 365", "outlook", "coinbase", "whatsapp", "telegram",
]

TEXT_SIGNAL_NAMES: List[str] = [
    "char_length",
    "word_count",
    "uppercase_ratio",
    "exclamation_count",
    "question_count",
    "url_count",
    "suspicious_url_count",
    "shortened_url_count",
    "phone_count",
    "currency_mention_count",
    "urgency_hits",
    "threat_hits",
    "credential_hits",
    "otp_bank_hits",
    "prize_hits",
    "impersonation_hits",
    "generic_greeting",
    "asks_to_share_code",
]


def extract_urls_from_text(text: str) -> List[str]:
    if not text:
        return []
    raw_matches = URL_REGEX.findall(text)
    seen = set()
    cleaned = []
    for match in raw_matches:
        url = match.rstrip(".,;:!?)")
        if url and url.lower() not in seen and is_valid_url_syntax(url):
            seen.add(url.lower())
            cleaned.append(url)
    return cleaned


def preprocess_text(text: str) -> str:
    """Normalize text for TF-IDF vectorization without losing phishing cue tokens."""
    if not text:
        return ""
    out = text.lower()
    out = URL_REGEX.sub(" __url__ ", out)
    out = CURRENCY_REGEX.sub(" __money__ ", out)
    out = PHONE_REGEX.sub(" __phone__ ", out)
    out = re.sub(r"[^a-z0-9_\s!?$]", " ", out)
    tokens = [tok for tok in out.split() if tok not in _STOPWORDS and len(tok) > 1]
    return " ".join(tokens)


def _count_pattern_hits(text_lower: str, patterns: List[str]) -> List[str]:
    matched = []
    for pat in patterns:
        m = re.search(pat, text_lower, re.IGNORECASE)
        if m:
            matched.append(m.group(0))
    return matched


def extract_text_signals(subject: str, body: str, input_type: str = "email") -> tuple[Dict[str, float], Dict[str, object]]:
    """Extract numeric behavioral features and human-readable matched patterns."""
    full_text = f"{subject}\n{body}".strip() if subject else (body or "").strip()
    lower = full_text.lower()
    alpha_chars = [c for c in full_text if c.isalpha()]
    upper_chars = [c for c in alpha_chars if c.isupper()]

    urls = extract_urls_from_text(full_text)
    suspicious_urls = []
    shortened_count = 0
    for u in urls:
        u_feats, u_meta = extract_url_features(u)
        if u_meta["registered_domain"] in URL_SHORTENERS or u_feats["is_shortened"] > 0:
            shortened_count += 1
        if (
            u_feats["has_ip_address"] > 0
            or u_feats["has_suspicious_tld"] > 0
            or u_feats["brand_in_subdomain_or_path"] > 0
            or u_feats["brand_typosquat_score"] >= 0.78
            or u_feats["is_shortened"] > 0
            or u_feats["has_at_symbol"] > 0
            or u_feats["suspicious_keyword_count"] >= 2
            or (not u_meta["is_trusted_brand_domain"] and u_feats["subdomain_count"] >= 2)
        ):
            suspicious_urls.append({"url": u, "domain": u_meta["registered_domain"], "impersonated_brand": u_meta["impersonated_brand"]})

    urgency_hits = _count_pattern_hits(lower, URGENCY_PATTERNS)
    threat_hits = _count_pattern_hits(lower, THREAT_PATTERNS)
    credential_hits = _count_pattern_hits(lower, CREDENTIAL_PATTERNS)
    otp_bank_hits = _count_pattern_hits(lower, OTP_BANK_PATTERNS)
    prize_hits = _count_pattern_hits(lower, PRIZE_LOTTERY_PATTERNS)
    impersonation_hits = [b for b in IMPERSONATION_BRANDS if b in lower]

    generic_greeting = 1 if re.search(r"\bdear\s+(?:customer|user|client|member|account\s+holder|sir/madam|valued\s+customer)\b", lower) else 0
    # Ignore negated safety warnings like "do NOT share this OTP with anyone" or "never share your code"
    asks_to_share_code = 0
    for m in re.finditer(r"(?:share|send|forward|reply\s+with|read\s+out|provide).{0,25}(?:otp|code|pin|password|cvv)", lower):
        prefix = lower[max(0, m.start() - 18) : m.start()]
        if not re.search(r"\b(?:do\s+not|don't|dont|never|not\s+to)\s*$", prefix):
            asks_to_share_code = 1
            break

    signals: Dict[str, float] = {
        "char_length": float(len(full_text)),
        "word_count": float(len(full_text.split())),
        "uppercase_ratio": round(len(upper_chars) / max(len(alpha_chars), 1), 4),
        "exclamation_count": float(full_text.count("!")),
        "question_count": float(full_text.count("?")),
        "url_count": float(len(urls)),
        "suspicious_url_count": float(len(suspicious_urls)),
        "shortened_url_count": float(shortened_count),
        "phone_count": float(len(PHONE_REGEX.findall(full_text))),
        "currency_mention_count": float(len(CURRENCY_REGEX.findall(full_text))),
        "urgency_hits": float(len(urgency_hits)),
        "threat_hits": float(len(threat_hits)),
        "credential_hits": float(len(credential_hits)),
        "otp_bank_hits": float(len(otp_bank_hits)),
        "prize_hits": float(len(prize_hits)),
        "impersonation_hits": float(len(impersonation_hits)),
        "generic_greeting": float(generic_greeting),
        "asks_to_share_code": float(asks_to_share_code),
    }

    details: Dict[str, object] = {
        "input_type": input_type,
        "urls_found": urls,
        "suspicious_urls": suspicious_urls,
        "urgency_phrases": urgency_hits,
        "threat_phrases": threat_hits,
        "credential_phrases": credential_hits,
        "otp_bank_phrases": otp_bank_hits,
        "prize_phrases": prize_hits,
        "impersonated_brands": impersonation_hits,
        "generic_greeting": bool(generic_greeting),
        "asks_to_share_code": bool(asks_to_share_code),
    }

    return signals, details


def signals_to_vector(signals: Dict[str, float]) -> List[float]:
    return [float(signals.get(name, 0.0)) for name in TEXT_SIGNAL_NAMES]
