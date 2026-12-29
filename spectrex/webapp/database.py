from __future__ import annotations

import sqlite3
from pathlib import Path

from werkzeug.security import check_password_hash, generate_password_hash

DB_NAME = "spectrex.db"


def get_db_path(data_dir: str = "spectrex_data") -> Path:
    p = Path(data_dir)
    p.mkdir(parents=True, exist_ok=True)
    return p / DB_NAME


def get_connection(db_path: str | Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def init_db(db_path: str | Path):
    conn = get_connection(db_path)
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'user',
            is_active INTEGER NOT NULL DEFAULT 1,
            password_changed INTEGER NOT NULL DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS scans (
            id TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            target TEXT NOT NULL,
            modules TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            config_json TEXT,
            started_at TIMESTAMP,
            completed_at TIMESTAMP,
            result_path TEXT,
            error_message TEXT,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );
    """)
    # Migrate: add password_changed column if missing
    cols = [r[1] for r in conn.execute("PRAGMA table_info(users)").fetchall()]
    if "password_changed" not in cols:
        conn.execute("ALTER TABLE users ADD COLUMN password_changed INTEGER NOT NULL DEFAULT 0")

    admin = conn.execute("SELECT id FROM users WHERE username = 'admin'").fetchone()
    if not admin:
        conn.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            ("admin", generate_password_hash("admin"), "admin"),
        )
    conn.commit()
    conn.close()


# ── User operations ──────────────────────────────────────────

def authenticate(db_path, username: str, password: str) -> dict | None:
    conn = get_connection(db_path)
    row = conn.execute(
        "SELECT * FROM users WHERE username = ? AND is_active = 1", (username,)
    ).fetchone()
    conn.close()
    if row and check_password_hash(row["password_hash"], password):
        return dict(row)
    return None


def get_user(db_path, user_id: int) -> dict | None:
    conn = get_connection(db_path)
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    return dict(row) if row else None


def list_users(db_path) -> list[dict]:
    conn = get_connection(db_path)
    rows = conn.execute("SELECT * FROM users ORDER BY created_at DESC").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def create_user(db_path, username: str, password: str, role: str = "user") -> bool:
    conn = get_connection(db_path)
    try:
        conn.execute(
            "INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
            (username, generate_password_hash(password), role),
        )
        conn.commit()
        return True
    except sqlite3.IntegrityError:
        return False
    finally:
        conn.close()


def delete_user(db_path, user_id: int):
    conn = get_connection(db_path)
    conn.execute("DELETE FROM users WHERE id = ? AND username != 'admin'", (user_id,))
    conn.commit()
    conn.close()


def update_user_role(db_path, user_id: int, role: str):
    conn = get_connection(db_path)
    conn.execute("UPDATE users SET role = ? WHERE id = ?", (role, user_id))
    conn.commit()
    conn.close()


def change_password(db_path, user_id: int, new_password: str, mark_changed: bool = False):
    conn = get_connection(db_path)
    conn.execute(
        "UPDATE users SET password_hash = ? WHERE id = ?",
        (generate_password_hash(new_password), user_id),
    )
    if mark_changed:
        conn.execute("UPDATE users SET password_changed = 1 WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()


def set_password_changed(db_path, user_id: int):
    conn = get_connection(db_path)
    conn.execute("UPDATE users SET password_changed = 1 WHERE id = ?", (user_id,))
    conn.commit()
    conn.close()


# ── Scan operations ──────────────────────────────────────────

def create_scan(db_path, scan_id: str, user_id: int, target: str,
                modules: str, config_json: str):
    conn = get_connection(db_path)
    conn.execute(
        "INSERT INTO scans (id, user_id, target, modules, status, config_json, started_at) "
        "VALUES (?, ?, ?, ?, 'running', ?, datetime('now'))",
        (scan_id, user_id, target, modules, config_json),
    )
    conn.commit()
    conn.close()


def update_scan_status(db_path, scan_id: str, status: str,
                       result_path: str | None = None,
                       error_message: str | None = None):
    conn = get_connection(db_path)
    if status in ("completed", "failed"):
        conn.execute(
            "UPDATE scans SET status = ?, completed_at = datetime('now'), "
            "result_path = ?, error_message = ? WHERE id = ?",
            (status, result_path, error_message, scan_id),
        )
    else:
        conn.execute(
            "UPDATE scans SET status = ? WHERE id = ?", (status, scan_id)
        )
    conn.commit()
    conn.close()


def get_scan(db_path, scan_id: str) -> dict | None:
    conn = get_connection(db_path)
    row = conn.execute(
        "SELECT s.*, u.username FROM scans s "
        "JOIN users u ON s.user_id = u.id WHERE s.id = ?",
        (scan_id,),
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def list_scans(db_path, user_id: int | None = None, limit: int = 50) -> list[dict]:
    conn = get_connection(db_path)
    if user_id:
        rows = conn.execute(
            "SELECT s.*, u.username FROM scans s "
            "JOIN users u ON s.user_id = u.id "
            "WHERE s.user_id = ? ORDER BY s.started_at DESC LIMIT ?",
            (user_id, limit),
        ).fetchall()
    else:
        rows = conn.execute(
            "SELECT s.*, u.username FROM scans s "
            "JOIN users u ON s.user_id = u.id "
            "ORDER BY s.started_at DESC LIMIT ?",
            (limit,),
        ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def delete_scan(db_path, scan_id: str):
    conn = get_connection(db_path)
    conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
    conn.commit()
    conn.close()


def get_scan_stats(db_path, user_id: int | None = None) -> dict:
    conn = get_connection(db_path)
    where = "WHERE user_id = ?" if user_id else ""
    params: tuple = (user_id,) if user_id else ()
    total = conn.execute(f"SELECT COUNT(*) FROM scans {where}", params).fetchone()[0]
    running = conn.execute(
        f"SELECT COUNT(*) FROM scans {where} {'AND' if where else 'WHERE'} status = 'running'",
        params,
    ).fetchone()[0]
    completed = conn.execute(
        f"SELECT COUNT(*) FROM scans {where} {'AND' if where else 'WHERE'} status = 'completed'",
        params,
    ).fetchone()[0]
    failed = conn.execute(
        f"SELECT COUNT(*) FROM scans {where} {'AND' if where else 'WHERE'} status = 'failed'",
        params,
    ).fetchone()[0]
    conn.close()
    return {"total": total, "running": running, "completed": completed, "failed": failed}
