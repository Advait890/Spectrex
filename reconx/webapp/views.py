from __future__ import annotations

import json
from pathlib import Path

from flask import (
    Blueprint, current_app, jsonify, redirect, render_template,
    request, send_file, session, url_for,
)

from reconx.core.config import ScanConfig
from reconx.webapp.auth import admin_required, login_required
from reconx.webapp.database import (
    create_scan, delete_scan, get_scan, get_scan_stats, list_scans,
)
from reconx.webapp.scan_manager import scan_manager

views_bp = Blueprint("views", __name__)

ALL_MODULES = [
    {"id": "subdomains", "name": "Subdomain Enumeration", "desc": "Subfinder, CT logs & DNS brute-force", "cat": "discovery"},
    {"id": "http-probe", "name": "HTTP Probe", "desc": "Check live hosts and status codes", "cat": "discovery"},
    {"id": "ports", "name": "Port Scanner", "desc": "TCP connect scan with banner grabbing", "cat": "scanning"},
    {"id": "ssl", "name": "SSL/TLS Analysis", "desc": "Certificate & protocol vulnerability scan", "cat": "scanning"},
    {"id": "crawl", "name": "Web Crawler", "desc": "BFS crawl for links, forms, emails, JS files", "cat": "discovery"},
    {"id": "js-recon", "name": "JS Recon", "desc": "Extract secrets, endpoints, vulnerable libs", "cat": "analysis"},
    {"id": "dns", "name": "DNS Recon", "desc": "Full DNS record enumeration & misconfiguration", "cat": "discovery"},
    {"id": "headers", "name": "Security Headers", "desc": "Analyze security headers and CORS", "cat": "analysis"},
    {"id": "tech", "name": "Tech Detection", "desc": "Identify CMS, frameworks, CDN", "cat": "analysis"},
    {"id": "wayback", "name": "Wayback Machine", "desc": "Historical URL discovery", "cat": "discovery"},
    {"id": "whois", "name": "WHOIS Lookup", "desc": "Domain registration information", "cat": "discovery"},
    {"id": "takeover", "name": "Subdomain Takeover", "desc": "CNAME-based takeover detection", "cat": "vulnerability"},
    {"id": "fuzz", "name": "Directory Fuzzer", "desc": "Discover hidden paths and directories", "cat": "discovery"},
    {"id": "sensitive", "name": "Sensitive Files", "desc": "Find exposed config, backup, debug files", "cat": "vulnerability"},
    {"id": "waf", "name": "WAF Detection", "desc": "Detect and fingerprint WAF/CDN", "cat": "analysis"},
    {"id": "vhosts", "name": "Virtual Hosts", "desc": "Discover virtual hosts on target IP", "cat": "discovery"},
    {"id": "cloud", "name": "Cloud Assets", "desc": "Find S3, Azure, GCP storage buckets", "cat": "vulnerability"},
]


@views_bp.route("/")
@login_required
def dashboard():
    db_path = current_app.config["DB_PATH"]
    is_admin = session.get("role") == "admin"
    user_id = None if is_admin else session["user_id"]
    stats = get_scan_stats(db_path, user_id)
    scans = list_scans(db_path, user_id, limit=20)
    return render_template(
        "dashboard.html", stats=stats, scans=scans,
        username=session["username"], role=session["role"],
    )


@views_bp.route("/scan/new", methods=["GET", "POST"])
@login_required
def new_scan():
    if request.method == "POST":
        target = request.form.get("target", "").strip()
        if not target:
            return render_template("new_scan.html", modules=ALL_MODULES,
                                   error="Target is required", role=session["role"])

        selected = request.form.getlist("modules")
        if not selected:
            selected = ["all"]

        threads = int(request.form.get("threads", 30))
        timeout = int(request.form.get("timeout", 10))
        rate_limit = float(request.form.get("rate_limit", 0))
        port_range = request.form.get("port_range", "top1000")

        scan_id = scan_manager.new_id()

        wordlist_path = None
        wl_file = request.files.get("wordlist")
        if wl_file and wl_file.filename:
            upload_dir = Path(current_app.config["OUTPUT_DIR"]) / "wordlists"
            upload_dir.mkdir(parents=True, exist_ok=True)
            safe_name = f"{scan_id}_{Path(wl_file.filename).name}"
            wl_dest = upload_dir / safe_name
            wl_file.save(str(wl_dest))
            wordlist_path = str(wl_dest)

        config = ScanConfig(
            target=target,
            modules=selected,
            threads=threads,
            timeout=timeout,
            rate_limit=rate_limit,
            port_range=port_range,
            output_dir=current_app.config["OUTPUT_DIR"],
            wordlist_path=wordlist_path,
        )
        db_path = current_app.config["DB_PATH"]
        config_dict = {
            "target": target, "modules": selected, "threads": threads,
            "timeout": timeout, "rate_limit": rate_limit, "port_range": port_range,
        }
        create_scan(db_path, scan_id, session["user_id"], target,
                     ",".join(selected), json.dumps(config_dict))
        scan_manager.start(scan_id, config, db_path)

        return redirect(url_for("views.scan_detail", scan_id=scan_id))

    return render_template("new_scan.html", modules=ALL_MODULES,
                           error=None, role=session["role"])


@views_bp.route("/scan/<scan_id>")
@login_required
def scan_detail(scan_id):
    db_path = current_app.config["DB_PATH"]
    scan = get_scan(db_path, scan_id)
    if not scan:
        return redirect(url_for("views.dashboard"))

    is_admin = session.get("role") == "admin"
    if not is_admin and scan["user_id"] != session["user_id"]:
        return redirect(url_for("views.dashboard"))

    report_data = None
    if scan["status"] == "completed" and scan.get("result_path"):
        rp = Path(scan["result_path"])
        if rp.exists():
            report_data = json.loads(rp.read_text())

    return render_template(
        "scan_detail.html", scan=scan, report=report_data,
        role=session["role"],
    )


@views_bp.route("/api/scan/<scan_id>/status")
@login_required
def scan_status_api(scan_id):
    live = scan_manager.get_status(scan_id)
    if live["status"] != "unknown":
        return jsonify(live)
    db_path = current_app.config["DB_PATH"]
    scan = get_scan(db_path, scan_id)
    if scan:
        return jsonify({"status": scan["status"]})
    return jsonify({"status": "not_found"}), 404


@views_bp.route("/scan/<scan_id>/delete", methods=["POST"])
@login_required
def scan_delete(scan_id):
    db_path = current_app.config["DB_PATH"]
    scan = get_scan(db_path, scan_id)
    if not scan:
        return redirect(url_for("views.dashboard"))
    is_admin = session.get("role") == "admin"
    if not is_admin and scan["user_id"] != session["user_id"]:
        return redirect(url_for("views.dashboard"))

    if scan.get("result_path"):
        rp = Path(scan["result_path"])
        base = rp.stem
        for ext in (".json", ".html", ".pdf"):
            f = rp.parent / (base + ext)
            if f.exists():
                f.unlink()

    delete_scan(db_path, scan_id)
    return redirect(url_for("views.dashboard"))


@views_bp.route("/scan/<scan_id>/download/<fmt>")
@login_required
def scan_download(scan_id, fmt):
    db_path = current_app.config["DB_PATH"]
    scan = get_scan(db_path, scan_id)
    if not scan or not scan.get("result_path"):
        return redirect(url_for("views.dashboard"))

    is_admin = session.get("role") == "admin"
    if not is_admin and scan["user_id"] != session["user_id"]:
        return redirect(url_for("views.dashboard"))

    rp = Path(scan["result_path"])
    ext_map = {"json": ".json", "html": ".html", "pdf": ".pdf"}
    ext = ext_map.get(fmt, ".json")
    file_path = rp.parent / (rp.stem + ext)

    if not file_path.exists():
        return redirect(url_for("views.scan_detail", scan_id=scan_id))

    return send_file(str(file_path.resolve()), as_attachment=True)
