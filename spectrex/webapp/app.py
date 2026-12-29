from __future__ import annotations

import os
import secrets
from pathlib import Path

from flask import Flask, Response
from flask_wtf.csrf import CSRFProtect

from spectrex.webapp.database import get_db_path, init_db

csrf = CSRFProtect()


def _get_or_create_secret(data_dir: str) -> str:
    env_secret = os.environ.get("SPECTREX_SECRET")
    if env_secret:
        return env_secret
    secret_file = Path(data_dir) / ".secret_key"
    if secret_file.exists():
        return secret_file.read_text().strip()
    key = secrets.token_hex(32)
    secret_file.parent.mkdir(parents=True, exist_ok=True)
    secret_file.write_text(key)
    return key


def create_app(data_dir: str = "spectrex_data") -> Flask:
    app = Flask(
        __name__,
        template_folder=str(Path(__file__).parent / "templates"),
        static_folder=str(Path(__file__).parent / "static"),
    )
    app.secret_key = _get_or_create_secret(data_dir)

    app.config["DATA_DIR"] = data_dir
    app.config["OUTPUT_DIR"] = os.path.join(data_dir, "scans")
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
    app.config["SESSION_COOKIE_SECURE"] = os.environ.get("SPECTREX_HTTPS", "").lower() == "true"
    app.config["MAX_CONTENT_LENGTH"] = 10 * 1024 * 1024

    db_path = get_db_path(data_dir)
    init_db(db_path)
    app.config["DB_PATH"] = str(db_path)

    Path(app.config["OUTPUT_DIR"]).mkdir(parents=True, exist_ok=True)

    csrf.init_app(app)

    from spectrex.webapp.auth import auth_bp
    from spectrex.webapp.views import views_bp
    from spectrex.webapp.admin import admin_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(views_bp)
    app.register_blueprint(admin_bp, url_prefix="/admin")

    @app.after_request
    def set_security_headers(response: Response) -> Response:
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "geolocation=(), camera=(), microphone=()"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://unpkg.com; "
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com; "
            "img-src 'self' data:; "
            "connect-src 'self'"
        )
        return response

    return app
