from __future__ import annotations

import json
from pathlib import Path

from flask import Flask, render_template, jsonify, request


def create_app(data_dir: str = "spectrex_output") -> Flask:
    app = Flask(
        __name__,
        template_folder=str(Path(__file__).parent / "templates"),
        static_folder=str(Path(__file__).parent / "static"),
    )
    app.config["DATA_DIR"] = Path(data_dir)

    @app.route("/")
    def index():
        scans = _load_scans(app.config["DATA_DIR"])
        return render_template("index.html", scans=scans)

    @app.route("/scan/<filename>")
    def scan_detail(filename):
        path = app.config["DATA_DIR"] / filename
        if not path.exists():
            return "Scan not found", 404
        data = json.loads(path.read_text())
        return render_template("scan.html", scan=data, filename=filename)

    @app.route("/api/scans")
    def api_scans():
        scans = _load_scans(app.config["DATA_DIR"])
        return jsonify(scans)

    @app.route("/api/scan/<filename>")
    def api_scan(filename):
        path = app.config["DATA_DIR"] / filename
        if not path.exists():
            return jsonify({"error": "not found"}), 404
        return jsonify(json.loads(path.read_text()))

    return app


def _load_scans(data_dir: Path) -> list[dict]:
    scans = []
    if not data_dir.exists():
        return scans
    for f in sorted(data_dir.glob("*_report.json"), reverse=True):
        try:
            data = json.loads(f.read_text())
            scans.append({
                "filename": f.name,
                "target": data.get("target", "unknown"),
                "date": data.get("scan_date", "")[:19],
                "modules": data.get("modules_run", []),
                "duration": data.get("scan_duration_seconds", 0),
            })
        except (json.JSONDecodeError, KeyError):
            pass
    return scans
