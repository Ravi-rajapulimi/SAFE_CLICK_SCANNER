"""
app.py – Safe Click Scanner Flask Application (v2)
Safe Click Scanner | Quantum Defenders

Production-quality Flask app with:
- Clean separation of concerns (prediction logic isolated from routes)
- Rate limiting, input sanitisation, XSS protection
- REST JSON API with proper HTTP status codes
- Centralised error handling and structured logging
- Blueprint-ready architecture
"""

import os
import csv
import json
import io
import re
import joblib
from datetime import datetime
from pathlib import Path

from flask import (
    Flask, render_template, request, jsonify,
    redirect, url_for, flash, Response, abort, g,
)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from markupsafe import escape

from config import config
from utils.logger import setup_logger
from utils.database import (
    init_db, insert_scan, get_history, get_dashboard_stats,
    delete_scan, get_all_for_export, get_scan_by_id,
)
from utils.url_checker import is_valid_url, sanitize_url, get_url_metadata, parse_browser
from utils.feature_extractor import extract_features, get_risk_factors

# ─── App Initialisation ───────────────────────────────────────────────────────
app = Flask(__name__)
app.secret_key = config.SECRET_KEY

# Security headers
app.config["SESSION_COOKIE_HTTPONLY"]  = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

log = setup_logger("safe_click", str(config.LOG_FILE), config.LOG_LEVEL)

# ─── Rate Limiter ─────────────────────────────────────────────────────────────
limiter = Limiter(
    app         = app,
    key_func    = get_remote_address,
    default_limits = ["500 per day", "100 per hour"],
    storage_uri = "memory://",
)

# ─── Global ML State ──────────────────────────────────────────────────────────
_model      = None
_vectorizer = None
_model_meta: dict = {}


def load_model() -> None:
    """
    Load the trained ML model and TF-IDF vectorizer from disk.

    Sets module-level ``_model``, ``_vectorizer``, and ``_model_meta``.
    Logs a warning if the model file is absent (prediction falls back to
    heuristics until the model is trained).
    """
    global _model, _vectorizer, _model_meta

    model_path = Path(config.MODEL_PATH)
    vec_path   = Path(config.VECTORIZER_PATH)
    meta_path  = Path(config.MODEL_META_PATH)

    if not model_path.exists():
        log.warning(
            "Model not found at '%s'. "
            "Run:  python model/train_model.py",
            model_path,
        )
        return

    try:
        _model      = joblib.load(str(model_path))
        _vectorizer = joblib.load(str(vec_path))
        if meta_path.exists():
            with open(str(meta_path), encoding="utf-8") as f:
                _model_meta = json.load(f)
        log.info(
            "Model loaded — algorithm: %s  accuracy: %s%%",
            _model_meta.get("best_model", "unknown"),
            _model_meta.get("accuracy", "?"),
        )
    except Exception as exc:
        log.error("Failed to load model: %s", exc, exc_info=True)


# ─── Prediction Constants ─────────────────────────────────────────────────────
_LABEL_MAP: dict[int, dict] = {
    0: {"label": "safe",       "display": "Safe",       "color": "success",
        "icon": "shield-check",           "risk": 5,  "risk_level": "low"},
    1: {"label": "phishing",   "display": "Phishing",   "color": "danger",
        "icon": "fish",                   "risk": 95, "risk_level": "critical"},
    2: {"label": "suspicious", "display": "Suspicious", "color": "warning",
        "icon": "exclamation-triangle",   "risk": 60, "risk_level": "medium"},
    3: {"label": "malware",    "display": "Malware",    "color": "danger",
        "icon": "bug",                    "risk": 98, "risk_level": "critical"},
}

_RISK_LEVEL_MAP: dict[str, str] = {
    "safe":       "low",
    "suspicious": "medium",
    "phishing":   "high",
    "malware":    "critical",
}


# ─── Prediction Logic ─────────────────────────────────────────────────────────

def predict_url(url: str) -> dict:
    """
    Classify a URL using the loaded ML model.

    Falls back to a lightweight heuristic scorer when the model is
    unavailable (e.g. before ``train_model.py`` has been run).

    Args:
        url: Normalised URL string (must include scheme).

    Returns:
        Dict with keys: prediction, display, color, icon, confidence,
        risk_score, risk_level, all_proba.
    """
    if _model is None or _vectorizer is None:
        return _heuristic_predict(url)

    try:
        vec        = _vectorizer.transform([url])
        proba      = _model.predict_proba(vec)[0]
        pred_class = int(proba.argmax())
        confidence = float(proba.max())
        info       = _LABEL_MAP.get(pred_class, _LABEL_MAP[0])

        return {
            "prediction": info["label"],
            "display":    info["display"],
            "color":      info["color"],
            "icon":       info["icon"],
            "confidence": round(confidence * 100, 2),
            "risk_score": info["risk"],
            "risk_level": info["risk_level"],
            "all_proba":  {
                _LABEL_MAP[i]["label"]: round(float(p) * 100, 2)
                for i, p in enumerate(proba)
            },
        }
    except Exception as exc:
        log.error("Prediction error for '%s': %s", url, exc, exc_info=True)
        return _heuristic_predict(url)


def _heuristic_predict(url: str) -> dict:
    """
    Rule-based fallback prediction when the ML model is not loaded.

    Scores the URL using feature thresholds and maps the score to a label.

    Args:
        url: URL string.

    Returns:
        Same dict schema as :func:`predict_url`.
    """
    features = extract_features(url)
    score    = features.get("heuristic_risk_score", 0)

    if score < 30:
        label, color, icon, risk, risk_level = \
            "safe",       "success", "shield-check",         max(score, 5),  "low"
    elif score < 60:
        label, color, icon, risk, risk_level = \
            "suspicious", "warning", "exclamation-triangle", score,          "medium"
    elif score < 80:
        label, color, icon, risk, risk_level = \
            "phishing",   "danger",  "fish",                 score,          "high"
    else:
        label, color, icon, risk, risk_level = \
            "malware",    "danger",  "bug",                  score,          "critical"

    confidence = max(round(100 - score * 0.5, 2), 50.0)

    return {
        "prediction": label,
        "display":    label.capitalize(),
        "color":      color,
        "icon":       icon,
        "confidence": confidence,
        "risk_score": risk,
        "risk_level": risk_level,
        "all_proba":  {},
    }


def _get_client_ip() -> str:
    """
    Extract the true client IP, respecting X-Forwarded-For proxy header.

    Returns:
        IP address string.
    """
    forwarded = request.environ.get("HTTP_X_FORWARDED_FOR", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.remote_addr or "unknown"


# ─── Context Processor ────────────────────────────────────────────────────────

@app.context_processor
def inject_globals() -> dict:
    """Inject variables available in every Jinja2 template."""
    return {
        "year":        datetime.utcnow().year,
        "model_meta":  _model_meta,
        "app_name":    config.APP_NAME,
        "team_name":   config.TEAM_NAME,
        "app_version": config.APP_VERSION,
        "model_ready": _model is not None,
    }


# ═══════════════════════════════════════════════════════════════════════════════
#  PAGE ROUTES
# ═══════════════════════════════════════════════════════════════════════════════

@app.route("/")
def index():
    """Home page with URL scanner form."""
    return render_template("index.html")


@app.route("/about")
def about():
    """About the project page."""
    return render_template("about.html")


@app.route("/contact")
def contact():
    """Contact / team page."""
    return render_template("contact.html")


@app.route("/dashboard")
def dashboard():
    """Analytics dashboard with charts and stats."""
    stats = get_dashboard_stats()
    return render_template("dashboard.html", stats=stats)


@app.route("/history")
def history():
    """Paginated scan history with search and filter."""
    page      = max(1, int(request.args.get("page", 1)))
    search    = request.args.get("search", "").strip()
    filter_by = request.args.get("filter", "").strip()
    sort_by   = request.args.get("sort", "timestamp")
    sort_dir  = request.args.get("dir", "DESC")

    data = get_history(
        page      = page,
        search    = search,
        filter_by = filter_by,
        sort_by   = sort_by,
        sort_dir  = sort_dir,
    )
    return render_template(
        "history.html",
        **data,
        search    = search,
        filter_by = filter_by,
        sort_by   = sort_by,
        sort_dir  = sort_dir,
    )


@app.route("/result/<int:record_id>")
def view_result(record_id: int):
    """View a specific historical scan result by record ID."""
    record = get_scan_by_id(record_id)
    if not record:
        abort(404)
    return render_template("result_view.html", record=record)


# ─── Scan Action ──────────────────────────────────────────────────────────────

@app.route("/scan", methods=["POST"])
@limiter.limit("30 per minute")
def scan():
    """
    Process a URL scan form submission.

    Validates → extracts features → ML prediction → store → render result.
    """
    raw_url = sanitize_url(request.form.get("url", ""))

    valid, reason = is_valid_url(raw_url)
    if not valid:
        flash(reason, "danger")
        return redirect(url_for("index"))

    # Normalise scheme
    url = raw_url if raw_url.startswith(("http://", "https://")) else "http://" + raw_url

    result   = predict_url(url)
    features = extract_features(url)
    reasons  = get_risk_factors(url)
    metadata = get_url_metadata(url)

    ip_addr    = _get_client_ip()
    user_agent = request.headers.get("User-Agent", "")
    browser    = parse_browser(user_agent)

    record_id = insert_scan(
        url           = url,
        prediction    = result["prediction"],
        confidence    = result["confidence"] / 100,
        risk_level    = result.get("risk_level", "unknown"),
        ip_address    = ip_addr,
        user_agent    = user_agent[:500],        # Truncate long UAs
        browser       = browser,
        features_json = json.dumps(features),
    )

    log.info(
        "SCAN #%d | %-12s | confidence=%5.1f%% | %s",
        record_id, result["prediction"].upper(), result["confidence"], url,
    )

    return render_template(
        "result.html",
        url       = url,
        result    = result,
        features  = features,
        reasons   = reasons,
        metadata  = metadata,
        record_id = record_id,
    )


@app.route("/history/delete/<int:record_id>", methods=["POST"])
def delete_record(record_id: int):
    """Delete a history record and redirect back."""
    if delete_scan(record_id):
        flash(f"Record #{record_id} deleted.", "success")
    else:
        flash("Record not found.", "warning")
    return redirect(url_for("history"))


# ═══════════════════════════════════════════════════════════════════════════════
#  REST API ROUTES
# ═══════════════════════════════════════════════════════════════════════════════

@app.route("/api/predict", methods=["POST"])
@limiter.limit("30 per minute")
def api_predict():
    """
    REST API — Predict URL threat level.

    Request Body (JSON):
        {"url": "https://example.com"}

    Response (JSON):
        {id, url, result, features, reasons, timestamp}

    Status Codes:
        200 – Prediction successful.
        400 – Missing URL field.
        422 – Invalid URL format.
        429 – Rate limit exceeded.
    """
    data = request.get_json(silent=True) or {}
    raw_url = sanitize_url(str(data.get("url", "")).strip())

    if not raw_url:
        return jsonify({"error": "URL is required.", "code": 400}), 400

    valid, reason = is_valid_url(raw_url)
    if not valid:
        return jsonify({"error": reason, "code": 422}), 422

    url      = raw_url if raw_url.startswith(("http://", "https://")) else "http://" + raw_url
    result   = predict_url(url)
    features = extract_features(url)
    reasons  = get_risk_factors(url)

    ip_addr    = _get_client_ip()
    user_agent = request.headers.get("User-Agent", "")
    browser    = parse_browser(user_agent)

    record_id = insert_scan(
        url           = url,
        prediction    = result["prediction"],
        confidence    = result["confidence"] / 100,
        risk_level    = result.get("risk_level", "unknown"),
        ip_address    = ip_addr,
        user_agent    = user_agent[:500],
        browser       = browser,
        features_json = json.dumps(features),
    )

    return jsonify({
        "id":        record_id,
        "url":       url,
        "result":    result,
        "features":  features,
        "reasons":   reasons,
        "timestamp": datetime.utcnow().isoformat() + "Z",
        "model":     _model_meta.get("best_model", "heuristic"),
    }), 200


@app.route("/api/history", methods=["GET"])
def api_history():
    """
    REST API — Paginated scan history.

    Query Parameters:
        page (int)     – Page number (default: 1).
        search (str)   – URL substring filter.
        filter (str)   – Category filter (safe/suspicious/phishing/malware).
        sort (str)     – Column to sort by (default: timestamp).
        dir (str)      – Sort direction ASC|DESC (default: DESC).
    """
    page      = max(1, int(request.args.get("page", 1)))
    search    = request.args.get("search", "").strip()
    filter_by = request.args.get("filter", "").strip()
    sort_by   = request.args.get("sort", "timestamp")
    sort_dir  = request.args.get("dir", "DESC")

    data = get_history(
        page=page, search=search, filter_by=filter_by,
        sort_by=sort_by, sort_dir=sort_dir,
    )
    return jsonify(data), 200


@app.route("/api/dashboard", methods=["GET"])
def api_dashboard():
    """REST API — Dashboard statistics and chart data."""
    return jsonify(get_dashboard_stats()), 200


@app.route("/api/history/<int:record_id>", methods=["DELETE"])
def api_delete(record_id: int):
    """
    REST API — Delete a scan record by ID.

    Status Codes:
        200 – Deleted.
        404 – Not found.
    """
    if delete_scan(record_id):
        log.info("API: deleted scan record #%d", record_id)
        return jsonify({"success": True,  "message": f"Record #{record_id} deleted."}), 200
    return jsonify({"success": False, "message": "Record not found."}), 404


@app.route("/api/scan/<int:record_id>", methods=["GET"])
def api_get_scan(record_id: int):
    """REST API — Retrieve a single scan record by ID."""
    record = get_scan_by_id(record_id)
    if record:
        return jsonify(record), 200
    return jsonify({"error": "Record not found."}), 404


@app.route("/api/download", methods=["GET"])
def api_download():
    """
    REST API — Download all scan history as a CSV file.

    Returns:
        HTTP response with content-type text/csv and attachment header.
    """
    records  = get_all_for_export()
    fields   = ["id", "url", "prediction", "confidence", "risk_level",
                 "ip_address", "user_agent", "browser", "status", "timestamp"]
    output   = io.StringIO()
    writer   = csv.DictWriter(output, fieldnames=fields, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(records)

    filename = f"safe_click_history_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.csv"
    return Response(
        output.getvalue(),
        mimetype = "text/csv",
        headers  = {"Content-Disposition": f"attachment; filename={filename}"},
    )


@app.route("/api/model", methods=["GET"])
def api_model_info():
    """REST API — Return current ML model metadata."""
    return jsonify({
        "loaded":    _model is not None,
        "metadata":  _model_meta,
    }), 200


# ═══════════════════════════════════════════════════════════════════════════════
#  ERROR HANDLERS
# ═══════════════════════════════════════════════════════════════════════════════

def _error_response(code: int, message: str):
    """Return JSON for API requests, HTML for browser requests."""
    if request.is_json or request.path.startswith("/api/"):
        return jsonify({"error": message, "code": code}), code
    return render_template("error.html", code=code, message=message), code


@app.errorhandler(400)
def bad_request(e):
    return _error_response(400, "Bad request.")

@app.errorhandler(404)
def not_found(e):
    return _error_response(404, "Page not found.")

@app.errorhandler(405)
def method_not_allowed(e):
    return _error_response(405, "Method not allowed.")

@app.errorhandler(429)
def rate_limited(e):
    return _error_response(429, "Too many requests — please slow down.")

@app.errorhandler(500)
def server_error(e):
    log.error("Internal server error: %s", e, exc_info=True)
    return _error_response(500, "Internal server error. Please try again.")


# ─── Startup ──────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    config.ensure_dirs()
    init_db()
    load_model()

    log.info(
        "Safe Click Scanner v%s starting — debug=%s",
        config.APP_VERSION, config.DEBUG,
    )
    app.run(host="0.0.0.0", port=5000, debug=config.DEBUG)
