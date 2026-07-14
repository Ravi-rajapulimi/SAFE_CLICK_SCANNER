"""
utils/logger.py – Centralised Logging Setup (v2)
Safe Click Scanner | Quantum Defenders

Provides a factory function that returns a logger with both a
rotating file handler and a formatted console handler.
"""

import logging
import os
from logging.handlers import RotatingFileHandler
from pathlib import Path


def setup_logger(
    name:      str,
    log_file:  str  | None = None,
    level:     str         = "INFO",
    max_bytes: int         = 5 * 1024 * 1024,   # 5 MB per file
    backup_count: int      = 5,
) -> logging.Logger:
    """
    Create or retrieve a named logger with rotating-file and console handlers.

    Idempotent — if the logger already has handlers it is returned unchanged,
    so this function is safe to call multiple times with the same ``name``.

    Args:
        name:         Logger name (appears in every log line).
        log_file:     Absolute path to the log file.  If *None* or the
                      parent directory cannot be created, file logging is
                      skipped and only the console handler is attached.
        level:        Logging level string: DEBUG, INFO, WARNING, ERROR.
        max_bytes:    Maximum size of a single log file before rotation.
        backup_count: Number of rotated backup files to keep.

    Returns:
        Configured :class:`logging.Logger` instance.
    """
    logger = logging.getLogger(name)

    # Avoid adding duplicate handlers when called more than once
    if logger.handlers:
        return logger

    numeric_level = getattr(logging, level.upper(), logging.INFO)
    logger.setLevel(numeric_level)

    # ── Formatter ──────────────────────────────────────────────────────────
    fmt = logging.Formatter(
        fmt     = "[%(asctime)s] %(levelname)-8s %(name)s – %(message)s",
        datefmt = "%Y-%m-%d %H:%M:%S",
    )

    # ── Console Handler ────────────────────────────────────────────────────
    console_handler = logging.StreamHandler()
    console_handler.setFormatter(fmt)
    console_handler.setLevel(numeric_level)
    logger.addHandler(console_handler)

    # ── Rotating File Handler ──────────────────────────────────────────────
    if log_file:
        try:
            Path(log_file).parent.mkdir(parents=True, exist_ok=True)
            file_handler = RotatingFileHandler(
                filename     = log_file,
                maxBytes     = max_bytes,
                backupCount  = backup_count,
                encoding     = "utf-8",
            )
            file_handler.setFormatter(fmt)
            file_handler.setLevel(numeric_level)
            logger.addHandler(file_handler)
        except OSError as exc:
            logger.warning("Could not create log file '%s': %s", log_file, exc)

    return logger
