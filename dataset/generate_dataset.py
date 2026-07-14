"""
dataset/generate_dataset.py – Synthetic URL Dataset Generator (v2)
Safe Click Scanner | Quantum Defenders

Generates a balanced CSV dataset of labelled URLs for training the ML model.
Each class contains 600 samples (2 400 total) with realistic patterns.

Labels:
    0 = safe
    1 = phishing
    2 = suspicious
    3 = malware
"""

import csv
import os
import random
from pathlib import Path


# ─── Seed for reproducibility ────────────────────────────────────────────────
random.seed(2026)

# ─── Vocabulary ───────────────────────────────────────────────────────────────
SAFE_DOMAINS = [
    "google", "github", "amazon", "microsoft", "stackoverflow", "wikipedia",
    "youtube", "linkedin", "twitter", "facebook", "apple", "netflix",
    "reddit", "bbc", "nytimes", "medium", "cloudflare", "stripe",
    "dropbox", "notion", "slack", "zoom", "heroku", "vercel",
]
SAFE_TLDS  = [".com", ".org", ".net", ".io", ".edu", ".gov", ".co.uk", ".dev"]
SAFE_PATHS = [
    "/", "/about", "/contact", "/docs", "/blog", "/pricing",
    "/api/v1/status", "/search?q=python", "/products/new", "/login",
    "/dashboard", "/user/settings", "/help/faq",
]

PHISHING_BRANDS = [
    "paypal", "apple", "microsoft", "amazon", "google", "facebook",
    "netflix", "ebay", "wellsfargo", "chase", "bankofamerica",
]
PHISHING_KEYWORDS = ["login", "verify", "secure", "account", "update", "confirm", "auth"]
PHISHING_TLDS     = [".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".info", ".biz"]

SUSPICIOUS_WORDS = [
    "free", "prize", "winner", "click", "bonus", "offer", "limited",
    "deal", "reward", "cheap", "discount", "promo", "100percent",
]
SUSPICIOUS_TLDS  = [".club", ".online", ".site", ".website", ".space", ".pro"]

MALWARE_EXT  = [".exe", ".zip", ".rar", ".msi", ".bat", ".cmd", ".vbs", ".ps1"]
MALWARE_WORDS = ["crack", "keygen", "patch", "hack", "tool", "cheat", "bypass"]


def _rand_str(length: int = 8) -> str:
    """Random lowercase alphanumeric string of given length."""
    return "".join(random.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=length))


def _rand_ip() -> str:
    """Random private or routable IPv4 address string."""
    first = random.choice([10, 172, 192, 185, 103])
    return f"{first}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"


# ─── URL Generators ───────────────────────────────────────────────────────────

def _safe_url() -> str:
    domain = random.choice(SAFE_DOMAINS)
    tld    = random.choice(SAFE_TLDS)
    path   = random.choice(SAFE_PATHS)
    scheme = random.choices(["https", "http"], weights=[95, 5])[0]
    return f"{scheme}://www.{domain}{tld}{path}"


def _phishing_url() -> str:
    brand   = random.choice(PHISHING_BRANDS)
    keyword = random.choice(PHISHING_KEYWORDS)
    tld     = random.choice(PHISHING_TLDS)

    variant = random.randint(0, 5)
    if variant == 0:
        # brand-keyword.badtld
        host = f"{brand}-{keyword}{tld}"
    elif variant == 1:
        # keyword-brand.badtld/login
        host = f"{keyword}-{brand}{tld}"
    elif variant == 2:
        # IP address
        ip = _rand_ip()
        return f"http://{ip}/{brand}/{keyword}.php?session={_rand_str(12)}"
    elif variant == 3:
        # brand.randomstring.badtld
        host = f"{brand}.{_rand_str(8)}{tld}"
    elif variant == 4:
        # Very long URL with many parameters
        host = f"{keyword}-{brand}{tld}"
        return (
            f"http://{host}/verify?token={_rand_str(20)}"
            f"&redirect=http%3A%2F%2F{_rand_str(6)}.com"
            f"&session={_rand_str(16)}"
        )
    else:
        host = f"secure-{brand}-{keyword}{tld}"

    path = f"/{random.choice(['login','signin','verify','account','update'])}.php"
    return f"http://{host}{path}"


def _suspicious_url() -> str:
    word   = random.choice(SUSPICIOUS_WORDS)
    tld    = random.choice(SUSPICIOUS_TLDS)
    suffix = _rand_str(5)

    variant = random.randint(0, 3)
    if variant == 0:
        return f"http://{word}-{suffix}{tld}/offer?id={_rand_str(8)}"
    elif variant == 1:
        return f"http://www.{word}{suffix}{tld}/free-download"
    elif variant == 2:
        return f"http://{_rand_str(6)}.{word}{tld}/click?ref={_rand_str(6)}"
    else:
        return f"http://{word}.{suffix}.{random.choice(['com','net'])}/promo/{_rand_str(4)}"


def _malware_url() -> str:
    word    = random.choice(MALWARE_WORDS)
    ext     = random.choice(MALWARE_EXT)
    variant = random.randint(0, 3)

    if variant == 0:
        return f"http://{_rand_str(8)}.{random.choice(['ru','cn','xyz','online'])}/{word}{ext}"
    elif variant == 1:
        ip = _rand_ip()
        return f"http://{ip}/{word}/{_rand_str(6)}{ext}"
    elif variant == 2:
        return f"http://download-{word}.{random.choice(['xyz','online','site'])}/{_rand_str(10)}{ext}"
    else:
        return f"http://{_rand_str(5)}.{_rand_str(5)}.ru/files/{word}-setup{ext}"


# ─── Public Generator ─────────────────────────────────────────────────────────

GENERATORS = [_safe_url, _phishing_url, _suspicious_url, _malware_url]


def generate_dataset(output_path: str, samples_per_class: int = 600) -> None:
    """
    Generate a labelled URL dataset and write it to a CSV file.

    Args:
        output_path:       Absolute path of the output CSV file.
        samples_per_class: Number of URLs to generate per class (0–3).
                           Total rows = 4 × samples_per_class.
    """
    Path(output_path).parent.mkdir(parents=True, exist_ok=True)

    rows: list[dict] = []
    for label, generator in enumerate(GENERATORS):
        for _ in range(samples_per_class):
            rows.append({"url": generator(), "label": label})

    # Shuffle to avoid class ordering bias during training
    random.shuffle(rows)

    with open(output_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["url", "label"])
        writer.writeheader()
        writer.writerows(rows)

    total = len(rows)
    print(f"[+] Dataset generated: {total} URLs -> {output_path}")
    print(f"    {samples_per_class} per class x 4 classes = {total} total")


if __name__ == "__main__":
    import sys
    path = sys.argv[1] if len(sys.argv) > 1 else "dataset/urls.csv"
    generate_dataset(path, samples_per_class=600)
