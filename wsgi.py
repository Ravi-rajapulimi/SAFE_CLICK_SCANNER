"""
wsgi.py – Production WSGI Entry Point (v2)
Safe Click Scanner | Quantum Defenders

Usage (Gunicorn):
    gunicorn -w 4 -b 0.0.0.0:5000 wsgi:application

Usage (Waitress – Windows-compatible):
    waitress-serve --host=0.0.0.0 --port=5000 wsgi:application
"""

import os
import sys
from pathlib import Path

# Ensure project root is on the Python path
sys.path.insert(0, str(Path(__file__).resolve().parent))

from app import app, load_model
from utils.database import init_db
from utils.logger import setup_logger
from config import config

# ─── Startup ──────────────────────────────────────────────────────────────────
log = setup_logger("wsgi", str(config.LOG_FILE), config.LOG_LEVEL)

config.ensure_dirs()
init_db()
load_model()

log.info(
    "Safe Click Scanner v%s ready — WSGI mode (debug=%s)",
    config.APP_VERSION, config.DEBUG,
)

# WSGI-compatible application reference
application = app

if __name__ == "__main__":
    application.run(host="0.0.0.0", port=5000, debug=config.DEBUG)
