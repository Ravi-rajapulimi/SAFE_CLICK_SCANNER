"""
utils/feature_extractor.py – URL Feature Extraction (v2)
Safe Click Scanner | Quantum Defenders

Extracts 30+ heuristic features from a URL string used by the ML model.
No network requests are made; analysis is purely structural.
"""

import re
import math
import ipaddress
import unicodedata
from urllib.parse import urlparse, unquote
from collections import Counter

import tldextract


# ─── Constants ────────────────────────────────────────────────────────────────

SUSPICIOUS_KEYWORDS: list[str] = [
    "login", "signin", "verify", "secure", "account", "update", "confirm",
    "banking", "paypal", "password", "credential", "wallet", "auth", "free",
    "click", "bonus", "prize", "winner", "lucky", "limited", "offer",
    "urgent", "alert", "suspend", "unusual", "validate", "recover", "unlock",
    "support", "helpdesk", "reset", "billing", "invoice", "payment", "apple",
    "microsoft", "google", "amazon", "facebook", "instagram", "netflix",
]

BRAND_KEYWORDS: list[str] = [
    "paypal", "apple", "microsoft", "google", "amazon", "facebook",
    "instagram", "netflix", "ebay", "dropbox", "linkedin", "twitter",
    "wellsfargo", "chase", "bankofamerica", "citibank", "hsbc",
]

URL_SHORTENERS: set[str] = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "bitly.com", "rb.gy", "cutt.ly", "short.io",
}

LEGITIMATE_TLDS: set[str] = {
    "com", "org", "net", "edu", "gov", "io", "co", "uk", "de",
    "fr", "jp", "au", "ca", "in", "us",
}

DANGEROUS_EXTENSIONS: set[str] = {
    ".exe", ".bat", ".cmd", ".vbs", ".ps1", ".msi", ".jar",
    ".scr", ".pif", ".com", ".hta", ".dll", ".zip", ".rar",
}


# ─── Private Helpers ──────────────────────────────────────────────────────────

def _entropy(text: str) -> float:
    """
    Compute Shannon entropy of a string.

    Higher values indicate more random / obfuscated content.

    Args:
        text: Input string.

    Returns:
        Entropy as a float (0.0 for empty strings).
    """
    if not text:
        return 0.0
    freq   = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in freq.values())


def _is_ip_address(hostname: str) -> int:
    """
    Return 1 if *hostname* is a bare IPv4 or IPv6 address, else 0.

    Args:
        hostname: Hostname portion of the URL.

    Returns:
        1 if IP address, 0 otherwise.
    """
    if not hostname:
        return 0
    # Strip brackets for IPv6 (e.g. [::1])
    clean = hostname.strip("[]")
    try:
        ipaddress.ip_address(clean)
        return 1
    except ValueError:
        return 0


def _count_unicode_chars(text: str) -> int:
    """
    Count non-ASCII Unicode characters that may indicate homograph attacks.

    Args:
        text: URL string.

    Returns:
        Count of non-ASCII characters.
    """
    return sum(1 for ch in text if ord(ch) > 127)


def _has_encoded_chars(text: str) -> int:
    """
    Detect percent-encoded characters (e.g. %20, %2F) used to obfuscate URLs.

    Args:
        text: URL string.

    Returns:
        1 if percent-encoding is present, else 0.
    """
    return 1 if re.search(r"%[0-9A-Fa-f]{2}", text) else 0


def _directory_depth(path: str) -> int:
    """
    Calculate path directory depth by counting non-empty path segments.

    Args:
        path: URL path string.

    Returns:
        Integer depth count.
    """
    segments = [s for s in path.split("/") if s]
    return len(segments)


def _file_extension_risk(path: str) -> int:
    """
    Return 1 if the URL path ends with a dangerous file extension.

    Args:
        path: URL path string (lowercased).

    Returns:
        1 if dangerous extension found, else 0.
    """
    path_lower = path.lower()
    return int(any(path_lower.endswith(ext) for ext in DANGEROUS_EXTENSIONS))


# ─── Public API ───────────────────────────────────────────────────────────────

def extract_features(url: str) -> dict:
    """
    Extract 30+ heuristic features from a URL string.

    Args:
        url: Raw URL string (may or may not include scheme).

    Returns:
        Ordered dictionary mapping feature names to numeric values.
        Binary features use 0/1; numeric features use int or float.
    """
    # ── Normalise ─────────────────────────────────────────────────────────────
    url = url.strip()
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed    = urlparse(url)
    ext       = tldextract.extract(url)
    domain    = ext.domain or ""
    suffix    = ext.suffix or ""
    subdomain = ext.subdomain or ""
    full_url  = url.lower()
    path      = parsed.path or ""
    hostname  = (parsed.hostname or "").lower()

    features: dict[str, float | int] = {}

    # ── 1. URL Length ─────────────────────────────────────────────────────────
    features["url_length"] = len(url)

    # ── 2. Hostname Length ────────────────────────────────────────────────────
    features["hostname_length"] = len(hostname)

    # ── 3. Path Length ────────────────────────────────────────────────────────
    features["path_length"] = len(path)

    # ── 4. Number of Dots ─────────────────────────────────────────────────────
    features["num_dots"] = url.count(".")

    # ── 5. Number of Hyphens ──────────────────────────────────────────────────
    features["num_hyphens"] = url.count("-")

    # ── 6. Number of Underscores ──────────────────────────────────────────────
    features["num_underscores"] = url.count("_")

    # ── 7. Number of Slashes ──────────────────────────────────────────────────
    features["num_slashes"] = url.count("/")

    # ── 8. Number of Digits ───────────────────────────────────────────────────
    features["num_digits"] = sum(c.isdigit() for c in url)

    # ── 9. Digit Ratio ────────────────────────────────────────────────────────
    features["digit_ratio"] = round(features["num_digits"] / max(len(url), 1), 4)

    # ── 10. Special Character Count ───────────────────────────────────────────
    features["num_special_chars"] = len(
        re.findall(r'[@!#$%^&*()+=\[\]{};\'\":,<>?|`~\\]', url)
    )

    # ── 11. Number of Query Parameters ────────────────────────────────────────
    features["num_params"] = len(parsed.query.split("&")) if parsed.query else 0

    # ── 12. HTTPS ─────────────────────────────────────────────────────────────
    features["uses_https"] = 1 if parsed.scheme == "https" else 0

    # ── 13. IP Address Usage ──────────────────────────────────────────────────
    features["uses_ip_address"] = _is_ip_address(hostname)

    # ── 14. @ Symbol (common phishing trick to confuse browsers) ──────────────
    features["has_at_symbol"] = 1 if "@" in url else 0

    # ── 15. Double Slash in Path ──────────────────────────────────────────────
    features["has_double_slash"] = 1 if "//" in path else 0

    # ── 16. Subdomain Depth ───────────────────────────────────────────────────
    features["subdomain_depth"] = len(subdomain.split(".")) if subdomain else 0

    # ── 17. Domain Length ─────────────────────────────────────────────────────
    features["domain_length"] = len(domain)

    # ── 18. Suspicious Keyword Count ──────────────────────────────────────────
    features["num_suspicious_keywords"] = sum(
        1 for kw in SUSPICIOUS_KEYWORDS if kw in full_url
    )

    # ── 19. Has Suspicious Keywords (binary) ──────────────────────────────────
    features["has_suspicious_keywords"] = int(features["num_suspicious_keywords"] > 0)

    # ── 20. Legitimate TLD ────────────────────────────────────────────────────
    features["legitimate_tld"] = 1 if suffix in LEGITIMATE_TLDS else 0

    # ── 21. Domain Entropy ────────────────────────────────────────────────────
    features["domain_entropy"] = round(_entropy(domain), 4)

    # ── 22. URL Entropy (overall) ─────────────────────────────────────────────
    features["url_entropy"] = round(_entropy(url), 4)

    # ── 23. Hostname/URL Ratio ────────────────────────────────────────────────
    features["hostname_ratio"] = round(len(hostname) / max(len(url), 1), 4)

    # ── 24. Has Port ──────────────────────────────────────────────────────────
    features["has_port"] = 1 if parsed.port else 0

    # ── 25. Redirect Indicator (multiple http occurrences) ────────────────────
    features["has_redirect"] = 1 if full_url.count("http") > 1 else 0

    # ── 26. URL Shortener ─────────────────────────────────────────────────────
    features["is_url_shortener"] = int(hostname in URL_SHORTENERS)

    # ── 27. Brand Impersonation Keywords ──────────────────────────────────────
    features["has_brand_keyword"] = int(
        any(brand in full_url for brand in BRAND_KEYWORDS)
    )
    features["num_brand_keywords"] = sum(
        1 for brand in BRAND_KEYWORDS if brand in full_url
    )

    # ── 28. Unicode / Homograph Characters ────────────────────────────────────
    features["unicode_char_count"] = _count_unicode_chars(url)

    # ── 29. Percent-Encoded Characters ────────────────────────────────────────
    features["has_encoded_chars"] = _has_encoded_chars(url)

    # ── 30. Directory Depth ───────────────────────────────────────────────────
    features["directory_depth"] = _directory_depth(path)

    # ── 31. Dangerous File Extension ──────────────────────────────────────────
    features["has_dangerous_extension"] = _file_extension_risk(path)

    # ── 32. Typosquatting Indicator (hyphen-separated brand name) ─────────────
    features["has_typosquatting"] = int(
        any(f"-{brand}" in full_url or f"{brand}-" in full_url
            for brand in BRAND_KEYWORDS)
    )

    # ── 33. Computed Risk Score (heuristic, 0–100) ────────────────────────────
    risk = 0
    risk += (1 - features["uses_https"])             * 20
    risk += features["uses_ip_address"]              * 30
    risk += features["has_at_symbol"]                * 20
    risk += min(features["num_suspicious_keywords"]  *  8, 24)
    risk += features["has_redirect"]                 * 15
    risk += features["is_url_shortener"]             * 10
    risk += features["has_brand_keyword"]            * 12
    risk += features["unicode_char_count"]           *  5
    risk += features["has_encoded_chars"]            *  8
    risk += features["has_dangerous_extension"]      * 20
    risk += features["has_typosquatting"]            * 15
    risk += min(features["subdomain_depth"]          *  5, 15)
    features["heuristic_risk_score"] = min(int(risk), 100)

    return features


def get_feature_vector(url: str) -> list[float]:
    """
    Return an ordered list of feature values for ML inference.

    The order matches the column order used during model training.

    Args:
        url: URL string.

    Returns:
        List of numeric feature values.
    """
    return list(extract_features(url).values())


def get_risk_factors(url: str) -> list[str]:
    """
    Build a human-readable list of risk explanations for a URL.

    Args:
        url: URL string (with or without scheme).

    Returns:
        List of strings, each describing one risk factor detected.
        Returns a single positive message if no issues are found.
    """
    features = extract_features(url)
    reasons: list[str] = []

    if features["uses_ip_address"]:
        reasons.append("⚠️  Uses a raw IP address instead of a domain name")
    if not features["uses_https"]:
        reasons.append("⚠️  Does not use HTTPS — connection is insecure")
    if features["has_at_symbol"]:
        reasons.append("⚠️  Contains @ symbol — may redirect to a different host")
    if features["has_double_slash"]:
        reasons.append("⚠️  Double slash detected in path — possible URL redirection")
    if features["has_redirect"]:
        reasons.append("⚠️  Multiple HTTP occurrences — possible chained redirect")
    if features["url_length"] > 75:
        reasons.append(f"⚠️  Unusually long URL ({features['url_length']} chars)")
    if features["domain_entropy"] > 3.5:
        reasons.append(
            f"⚠️  High domain entropy ({features['domain_entropy']:.2f}) — "
            "domain may be auto-generated"
        )
    if features["num_hyphens"] > 3:
        reasons.append(f"⚠️  Excessive hyphens ({features['num_hyphens']})")
    if features["subdomain_depth"] > 2:
        reasons.append(f"⚠️  Deep subdomain nesting ({features['subdomain_depth']} levels)")
    if features["num_suspicious_keywords"] > 0:
        reasons.append(
            f"⚠️  Contains {features['num_suspicious_keywords']} suspicious keyword(s) "
            "(login, verify, secure, etc.)"
        )
    if features["num_special_chars"] > 5:
        reasons.append(f"⚠️  High special character count ({features['num_special_chars']})")
    if features["has_port"]:
        reasons.append("⚠️  Non-standard port specified in URL")
    if not features["legitimate_tld"]:
        reasons.append("⚠️  Uncommon or suspicious top-level domain")
    if features["is_url_shortener"]:
        reasons.append("⚠️  URL shortener detected — true destination is hidden")
    if features["has_brand_keyword"] and not features["legitimate_tld"]:
        reasons.append("⚠️  Brand name used in suspicious domain — possible impersonation")
    if features["unicode_char_count"] > 0:
        reasons.append(
            f"⚠️  {features['unicode_char_count']} non-ASCII Unicode character(s) — "
            "possible homograph attack"
        )
    if features["has_encoded_chars"]:
        reasons.append("⚠️  Percent-encoded characters detected — URL may be obfuscated")
    if features["has_dangerous_extension"]:
        reasons.append("⚠️  URL points to a potentially dangerous file type")
    if features["has_typosquatting"]:
        reasons.append("⚠️  Possible typosquatting — brand name with hyphens detected")

    if not reasons:
        reasons.append("✅  No obvious suspicious patterns detected in this URL")

    return reasons


def get_url_summary(url: str) -> dict:
    """
    Return a lightweight human-readable summary of URL metadata.

    Args:
        url: URL string.

    Returns:
        Dict with keys: risk_score, label, features_count, top_risk.
    """
    features = extract_features(url)
    risk     = features["heuristic_risk_score"]
    reasons  = get_risk_factors(url)

    if risk < 30:
        label = "safe"
    elif risk < 60:
        label = "suspicious"
    else:
        label = "phishing"

    return {
        "risk_score":     risk,
        "label":          label,
        "features_count": len(features),
        "top_risk":       reasons[0] if reasons[0].startswith("⚠️") else None,
    }
