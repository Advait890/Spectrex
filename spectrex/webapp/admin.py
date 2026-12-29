from __future__ import annotations

from flask import (
    Blueprint, current_app, flash, redirect, render_template,
    request, session, url_for,
)

from spectrex.webapp.auth import admin_required
from spectrex.webapp.database import (
    create_user, delete_user, list_users, update_user_role,
)

admin_bp = Blueprint("admin", __name__)


@admin_bp.route("/users")
@admin_required
def users():
    db_path = current_app.config["DB_PATH"]
    all_users = list_users(db_path)
    return render_template("admin_users.html", users=all_users, role=session["role"])


@admin_bp.route("/users/add", methods=["GET", "POST"])
@admin_required
def add_user():
    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        role = request.form.get("role", "user")
        if not username or not password:
            error = "Username and password are required"
        elif len(password) < 4:
            error = "Password must be at least 4 characters"
        elif role not in ("admin", "user"):
            error = "Invalid role"
        else:
            db_path = current_app.config["DB_PATH"]
            if create_user(db_path, username, password, role):
                return redirect(url_for("admin.users"))
            error = "Username already exists"
    return render_template("admin_add_user.html", error=error, role=session["role"])


@admin_bp.route("/users/<int:user_id>/delete", methods=["POST"])
@admin_required
def remove_user(user_id):
    db_path = current_app.config["DB_PATH"]
    delete_user(db_path, user_id)
    return redirect(url_for("admin.users"))


@admin_bp.route("/users/<int:user_id>/role", methods=["POST"])
@admin_required
def change_role(user_id):
    new_role = request.form.get("role", "user")
    if new_role in ("admin", "user"):
        db_path = current_app.config["DB_PATH"]
        update_user_role(db_path, user_id, new_role)
    return redirect(url_for("admin.users"))
