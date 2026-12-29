from __future__ import annotations

import re
import time
from collections import defaultdict
from functools import wraps

from flask import (
    Blueprint, abort, current_app, flash, redirect, render_template,
    request, session, url_for,
)

from spectrex.webapp.database import authenticate, change_password, get_user, set_password_changed

auth_bp = Blueprint("auth", __name__)

_login_attempts: dict[str, list[float]] = defaultdict(list)
_MAX_ATTEMPTS = 5
_WINDOW = 60


def _validate_password(password: str) -> str | None:
    if len(password) < 8:
        return "Password must be at least 8 characters"
    if not re.search(r"[A-Z]", password):
        return "Password must contain at least one uppercase letter"
    if not re.search(r"[a-z]", password):
        return "Password must contain at least one lowercase letter"
    if not re.search(r"[0-9]", password):
        return "Password must contain at least one digit"
    return None


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("auth.login"))
        if session.get("must_change_password") and request.endpoint != "auth.force_change_password":
            return redirect(url_for("auth.force_change_password"))
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("auth.login"))
        if session.get("role") != "admin":
            abort(403)
        return f(*args, **kwargs)
    return decorated


@auth_bp.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect(url_for("views.dashboard"))

    error = None
    if request.method == "POST":
        ip = request.remote_addr or "unknown"
        now = time.time()
        _login_attempts[ip] = [t for t in _login_attempts[ip] if now - t < _WINDOW]
        if len(_login_attempts[ip]) >= _MAX_ATTEMPTS:
            error = f"Too many login attempts. Try again in {_WINDOW} seconds."
            return render_template("login.html", error=error)

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        db_path = current_app.config["DB_PATH"]

        user = authenticate(db_path, username, password)
        if user:
            _login_attempts[ip].clear()
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            if not user.get("password_changed"):
                session["must_change_password"] = True
            return redirect(url_for("views.dashboard"))
        _login_attempts[ip].append(now)
        error = "Invalid username or password"

    return render_template("login.html", error=error)


@auth_bp.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("auth.login"))


@auth_bp.route("/change-password", methods=["GET", "POST"])
@login_required
def force_change_password():
    db_path = current_app.config["DB_PATH"]
    user = get_user(db_path, session["user_id"])
    error = None

    if request.method == "POST":
        new_pass = request.form.get("new_password", "")
        confirm = request.form.get("confirm_password", "")
        pw_error = _validate_password(new_pass)
        if pw_error:
            error = pw_error
        elif new_pass != confirm:
            error = "Passwords do not match"
        else:
            change_password(db_path, session["user_id"], new_pass)
            set_password_changed(db_path, session["user_id"])
            session.pop("must_change_password", None)
            return redirect(url_for("views.dashboard"))

    return render_template("force_change_password.html", user=user, error=error, role=session.get("role"))


@auth_bp.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    db_path = current_app.config["DB_PATH"]
    user = get_user(db_path, session["user_id"])
    error = None
    success = None

    if request.method == "POST":
        current_pass = request.form.get("current_password", "")
        new_pass = request.form.get("new_password", "")
        confirm = request.form.get("confirm_password", "")

        verified = authenticate(db_path, user["username"], current_pass)
        if not verified:
            error = "Current password is incorrect"
        else:
            pw_error = _validate_password(new_pass)
            if pw_error:
                error = pw_error
            elif new_pass != confirm:
                error = "Passwords do not match"
            else:
                change_password(db_path, session["user_id"], new_pass)
                set_password_changed(db_path, session["user_id"])
                success = "Password changed successfully"

    return render_template("profile.html", user=user, error=error, success=success)
