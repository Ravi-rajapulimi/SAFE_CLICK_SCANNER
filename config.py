"""
config.py - Application Configuration
Safe Click Scanner | Quantum Defenders

Centralised configuration with environment-variable overrides.
"""

import os
from pathlib import Path

# ─── Base Directory ───────────────────────────────────────────────────────────
BASE_DIR = Path(__file__).resolve().parent


class Config:
    """Base configuration shared across all environments."""

    # ── Flask Core ────────────────────────────────────────────────────────────
    SECRET_KEY   = os.environ.get("SECRET_KEY", "quantum_defenders_safe_click_2026_@#!")
    DEBUG        = False
    TESTING      = False
    # CSRF protection (used by Flask-WTF if enabled)
    WTF_CSRF_ENABLED     = True
    WTF_CSRF_TIME_LIMIT  = 3600  # 1 hour

    # ── Session ───────────────────────────────────────────────────────────────
    SESSION_COOKIE_HTTPONLY  = True
    SESSION_COOKIE_SAMESITE  = "Lax"
    SESSION_COOKIE_SECURE    = False   # Set True in production (HTTPS)

    # ── Database ──────────────────────────────────────────────────────────────
    DATABASE_DIR  = BASE_DIR / "database"
    DATABASE_PATH = DATABASE_DIR / "scanner.db"

    # ── ML Model ──────────────────────────────────────────────────────────────
    MODEL_DIR        = BASE_DIR / "model"
    MODEL_PATH       = MODEL_DIR / "url_model.pkl"
    VECTORIZER_PATH  = MODEL_DIR / "vectorizer.pkl"
    MODEL_META_PATH  = MODEL_DIR / "model_meta.json"

    # ── Dataset ───────────────────────────────────────────────────────────────
    DATASET_DIR  = BASE_DIR / "dataset"
    DATASET_PATH = DATASET_DIR / "urls.csv"

    # ── Logging ───────────────────────────────────────────────────────────────
    LOG_DIR   = BASE_DIR / "logs"
    LOG_FILE  = LOG_DIR / "scanner.log"
    LOG_LEVEL = os.environ.get("LOG_LEVEL", "INFO")

    # ── Rate Limiting ─────────────────────────────────────────────────────────
    RATE_LIMIT         = "30 per minute"
    RATE_LIMIT_STORAGE = "memory://"

    # ── Pagination ────────────────────────────────────────────────────────────
    RECORDS_PER_PAGE = 15

    # ── ML Confidence Thresholds ──────────────────────────────────────────────
    #   Confidence for the *safe* class
    SAFE_THRESHOLD       = 0.70   # >= 70 % confidence → safe
    SUSPICIOUS_THRESHOLD = 0.50   # 50–70 % → suspicious; < 50 % → phishing/malware

    # ── Request Timeouts ──────────────────────────────────────────────────────
    REQUEST_TIMEOUT = 5  # seconds for outbound HTTP (if used)

    # ── Application Metadata ──────────────────────────────────────────────────
    APP_NAME   = "Safe Click Scanner"
    TEAM_NAME  = "Quantum Defenders"
    APP_VERSION = "2.0.0"

    # Convert Path objects to str for libraries that expect strings
    @classmethod
    def ensure_dirs(cls) -> None:
        """Create all required application directories."""
        for d in (cls.DATABASE_DIR, cls.MODEL_DIR, cls.DATASET_DIR, cls.LOG_DIR):
            Path(d).mkdir(parents=True, exist_ok=True)


class DevelopmentConfig(Config):
    """Development-specific settings: debug enabled."""
    DEBUG = True
    LOG_LEVEL = "DEBUG"


class ProductionConfig(Config):
    """Production settings: strict security, no debug."""
    DEBUG                    = False
    SESSION_COOKIE_SECURE    = True
    WTF_CSRF_ENABLED         = True


class TestingConfig(Config):
    """Testing settings: CSRF disabled for test client simplicity."""
    TESTING          = True
    DEBUG            = True
    WTF_CSRF_ENABLED = False
    DATABASE_PATH    = BASE_DIR / "database" / "test_scanner.db"


# ─── Active Configuration ─────────────────────────────────────────────────────
_env_map = {
    "development": DevelopmentConfig,
    "production":  ProductionConfig,
    "testing":     TestingConfig,
}

_env  = os.environ.get("FLASK_ENV", "development").lower()
config = _env_map.get(_env, DevelopmentConfig)()
