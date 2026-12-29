from __future__ import annotations

import os
from pathlib import Path

from flask import Flask

from reconx.webapp.database import get_db_path, init_db


def create_app(data_dir: str = "reconx_data") -> Flask:
    app = Flask(
        __name__,
        template_folder=str(Path(__file__).parent / "templates"),
        static_folder=str(Path(__file__).parent / "static"),
    )
    app.secret_key = os.environ.get("RECONX_SECRET", "reconx-secret-change-me")
    app.config["DATA_DIR"] = data_dir
    app.config["OUTPUT_DIR"] = os.path.join(data_dir, "scans")

    db_path = get_db_path(data_dir)
    init_db(db_path)
    app.config["DB_PATH"] = str(db_path)

    Path(app.config["OUTPUT_DIR"]).mkdir(parents=True, exist_ok=True)

    from reconx.webapp.auth import auth_bp
    from reconx.webapp.views import views_bp
    from reconx.webapp.admin import admin_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(views_bp)
    app.register_blueprint(admin_bp, url_prefix="/admin")

    return app
