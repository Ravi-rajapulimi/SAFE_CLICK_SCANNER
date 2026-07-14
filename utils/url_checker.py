"""
utils/url_checker.py – URL Validation, Sanitisation & Metadata (v2)
Safe Click Scanner | Quantum Defenders
"""

import re
import socket
from urllib.parse import urlparse

import validators
import tldextract

from utils.logger import setup_logger

log = setup_logger("url_checker")

# ─── Invisible / control Unicode characters that should be stripped ───────────
_INVISIBLE_CHARS_RE = re.compile(
    r"[\u0000-\u001F\u007F\u00A0\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]"
)

# ─── Known URL-shortener hostnames ────────────────────────────────────────────
_SHORTENERS: set[str] = {
    "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "rb.gy", "cutt.ly", "short.io", "bitly.com",
}


def sanitize_url(url: str) -> str:
    """
    Sanitise a raw user-supplied URL string.

    Steps:
    1. Strip leading/trailing whitespace.
    2. Remove invisible / zero-width Unicode control characters.
    3. Collapse multiple spaces into one.

    Args:
        url: Raw URL string from user input.

    Returns:
        Cleaned URL string ready for validation.
    """
    url = url.strip()
    url = _INVISIBLE_CHARS_RE.sub("", url)
    url = re.sub(r"\s+", "", url)  # Remove any embedded whitespace
    return url


def is_valid_url(url: str) -> tuple[bool, str]:
    """
    Validate the syntactic structure of a URL.

    Checks:
    - Not empty.
    - Not excessively long (>2048 characters).
    - Passes ``validators.url()`` structural check.
    - Has a parseable hostname.

    Args:
        url: Sanitised URL string (may lack scheme).

    Returns:
        Tuple (is_valid: bool, reason: str).
        ``reason`` is empty when valid.
    """
    if not url:
        return False, "Please enter a URL."

    if len(url) > 2048:
        return False, "URL is too long (maximum 2048 characters)."

    # Prepend scheme if missing so validators can parse it
    check_url = url if url.startswith(("http://", "https://")) else "http://" + url

    if not validators.url(check_url):
        return False, (
            "The URL format is invalid. "
            "Please enter a full URL, e.g. https://example.com"
        )

    parsed = urlparse(check_url)
    if not parsed.hostname:
        return False, "Could not extract a hostname from the URL."

    return True, ""


def resolve_domain(url: str, timeout: int = 3) -> tuple[bool, str | None]:
    """
    Attempt DNS resolution for the URL's hostname.

    Used optionally to confirm the domain is reachable; not required for
    the ML prediction pipeline.

    Args:
        url:     URL string (with or without scheme).
        timeout: DNS timeout in seconds.

    Returns:
        Tuple (resolved: bool, ip_address: str | None).
    """
    check_url = url if url.startswith(("http://", "https://")) else "http://" + url
    hostname  = urlparse(check_url).hostname

    if not hostname:
        return False, None

    # Strip port suffix if present
    hostname = hostname.split(":")[0]

    old_timeout = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(timeout)
        ip = socket.gethostbyname(hostname)
        log.debug("DNS resolved  %s → %s", hostname, ip)
        return True, ip
    except (socket.gaierror, OSError) as exc:
        log.debug("DNS failed    %s: %s", hostname, exc)
        return False, None
    finally:
        socket.setdefaulttimeout(old_timeout)


def get_url_metadata(url: str) -> dict:
    """
    Parse and return human-readable metadata extracted from a URL.

    Args:
        url: URL string (with or without scheme).

    Returns:
        Dict with keys: scheme, domain, subdomain, tld, path,
        query, port, hostname, is_shortener.
    """
    check_url = url if url.startswith(("http://", "https://")) else "http://" + url
    parsed    = urlparse(check_url)
    ext       = tldextract.extract(check_url)
    hostname  = parsed.hostname or "—"

    return {
        "scheme":       parsed.scheme.upper(),
        "domain":       ext.domain or "—",
        "subdomain":    ext.subdomain or "—",
        "tld":          ext.suffix  or "—",
        "path":         parsed.path or "/",
        "query":        parsed.query or "—",
        "port":         str(parsed.port) if parsed.port else "default",
        "hostname":     hostname,
        "is_shortener": hostname in _SHORTENERS,
        "fragment":     parsed.fragment or "—",
    }


def parse_browser(user_agent: str) -> str:
    """
    Extract a simplified browser name from the User-Agent header string.

    Args:
        user_agent: HTTP User-Agent string.

    Returns:
        Short browser name string (e.g. 'Chrome', 'Firefox', 'Unknown').
    """
    ua = (user_agent or "").lower()
    if "edg" in ua:
        return "Edge"
    if "chrome" in ua and "safari" in ua:
        return "Chrome"
    if "firefox" in ua:
        return "Firefox"
    if "safari" in ua:
        return "Safari"
    if "opera" in ua or "opr" in ua:
        return "Opera"
    if "msie" in ua or "trident" in ua:
        return "IE"
    if "curl" in ua:
        return "cURL"
    if "python" in ua or "requests" in ua:
        return "API Client"
    return "Unknown"
