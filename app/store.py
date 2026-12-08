from __future__ import annotations

import hashlib
import os
import secrets
import sqlite3
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app.security import decrypt_json, encrypt_json
from app.telemetry import telemetry_sources

HUNT_POSTURE_STATUSES = {
    "not_assessed", "not_implemented", "planned",
    "partially_implemented", "largely_implemented", "implemented",
}


def data_dir() -> Path:
    path = Path(os.environ.get("THV_DATA_DIR", "./data")).expanduser().resolve()
    path.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(path, 0o700)
    return path


def database_path() -> Path:
    return data_dir() / "threatvision.sqlite3"


def connect() -> sqlite3.Connection:
    path = database_path()
    prior_umask = os.umask(0o077) if os.name != "nt" else None
    try:
        db = sqlite3.connect(path, timeout=10)
    finally:
        if prior_umask is not None:
            os.umask(prior_umask)
    if os.name != "nt" and path.exists():
        os.chmod(path, 0o600)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    db.execute("PRAGMA busy_timeout = 10000")
    return db


def initialize() -> None:
    with connect() as db:
        db.execute("PRAGMA journal_mode = WAL")
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS tenants (
                id TEXT PRIMARY KEY,
                slug TEXT NOT NULL UNIQUE,
                name TEXT NOT NULL,
                default_threat_profile_ciphertext TEXT,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                username TEXT NOT NULL UNIQUE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'analyst',
                active INTEGER NOT NULL DEFAULT 1,
                created_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sessions (
                token_hash TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                platform_context_tenant_id TEXT REFERENCES tenants(id) ON DELETE SET NULL,
                platform_context_project_id TEXT,
                csrf_token TEXT NOT NULL,
                expires_at INTEGER NOT NULL,
                created_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
            CREATE TABLE IF NOT EXISTS platform_access_events (
                id TEXT PRIMARY KEY,
                actor_user_id TEXT NOT NULL,
                actor_username TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                project_id TEXT,
                action TEXT NOT NULL CHECK(action IN ('opened', 'closed')),
                occurred_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS platform_access_events_recent
                ON platform_access_events(occurred_at DESC);
            CREATE TABLE IF NOT EXISTS projects (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                name_ciphertext TEXT NOT NULL,
                business_context_ciphertext TEXT NOT NULL,
                source_name_ciphertext TEXT NOT NULL,
                architecture_ciphertext TEXT,
                threat_profile_ciphertext TEXT,
                threat_model_ciphertext TEXT,
                control_assessment_ciphertext TEXT,
                findings_ciphertext TEXT,
                telemetry_review_ciphertext TEXT,
                hunt_posture_ciphertext TEXT,
                catalog_digest TEXT NOT NULL DEFAULT '',
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS projects_tenant_updated ON projects(tenant_id, updated_at DESC);
            CREATE TABLE IF NOT EXISTS catalog_snapshots (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                source_url TEXT NOT NULL,
                retrieved_at TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                object_count INTEGER NOT NULL,
                last_checked_at TEXT NOT NULL,
                UNIQUE(kind, sha256)
            );
            CREATE TABLE IF NOT EXISTS active_catalogs (
                kind TEXT PRIMARY KEY,
                snapshot_id TEXT NOT NULL REFERENCES catalog_snapshots(id),
                activated_at INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS workspace_reference_notes (
                id TEXT PRIMARY KEY,
                tenant_id TEXT NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
                created_by_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
                payload_ciphertext TEXT NOT NULL,
                created_at INTEGER NOT NULL,
                updated_at INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS workspace_reference_notes_tenant
                ON workspace_reference_notes(tenant_id, updated_at DESC);
            CREATE TABLE IF NOT EXISTS login_rate_limits (
                key_hash TEXT PRIMARY KEY,
                window_started INTEGER NOT NULL,
                failures INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS login_rate_limits_window ON login_rate_limits(window_started);
            CREATE TABLE IF NOT EXISTS action_rate_limits (
                key_hash TEXT PRIMARY KEY,
                window_started INTEGER NOT NULL,
                actions INTEGER NOT NULL
            );
            CREATE INDEX IF NOT EXISTS action_rate_limits_window ON action_rate_limits(window_started);
            CREATE TABLE IF NOT EXISTS app_settings (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );
            """
        )
        user_columns = {row["name"] for row in db.execute("PRAGMA table_info(users)").fetchall()}
        if "active" not in user_columns:
            db.execute("ALTER TABLE users ADD COLUMN active INTEGER NOT NULL DEFAULT 1")
        session_columns = {row["name"] for row in db.execute("PRAGMA table_info(sessions)").fetchall()}
        if "platform_context_tenant_id" not in session_columns:
            db.execute("ALTER TABLE sessions ADD COLUMN platform_context_tenant_id TEXT REFERENCES tenants(id) ON DELETE SET NULL")
        if "platform_context_project_id" not in session_columns:
            db.execute("ALTER TABLE sessions ADD COLUMN platform_context_project_id TEXT")
        project_columns = {row["name"] for row in db.execute("PRAGMA table_info(projects)").fetchall()}
        if "threat_profile_ciphertext" not in project_columns:
            db.execute("ALTER TABLE projects ADD COLUMN threat_profile_ciphertext TEXT")
        if "threat_model_ciphertext" not in project_columns:
            db.execute("ALTER TABLE projects ADD COLUMN threat_model_ciphertext TEXT")
        if "control_assessment_ciphertext" not in project_columns:
            db.execute("ALTER TABLE projects ADD COLUMN control_assessment_ciphertext TEXT")
        if "telemetry_review_ciphertext" not in project_columns:
            db.execute("ALTER TABLE projects ADD COLUMN telemetry_review_ciphertext TEXT")
        if "hunt_posture_ciphertext" not in project_columns:
            db.execute("ALTER TABLE projects ADD COLUMN hunt_posture_ciphertext TEXT")
        tenant_columns = {row["name"] for row in db.execute("PRAGMA table_info(tenants)").fetchall()}
        if "default_threat_profile_ciphertext" not in tenant_columns:
            db.execute("ALTER TABLE tenants ADD COLUMN default_threat_profile_ciphertext TEXT")
        platform_default = db.execute(
            """SELECT u.id FROM app_settings s JOIN users u ON u.id=s.value
               WHERE s.key='platform_default_admin_id' AND u.role='platform_admin' AND u.active=1"""
        ).fetchone()
        if not platform_default:
            first_admin = db.execute(
                "SELECT id FROM users WHERE role='platform_admin' AND active=1 ORDER BY created_at, id LIMIT 1"
            ).fetchone()
            if first_admin:
                db.execute(
                    """INSERT INTO app_settings(key, value) VALUES ('platform_default_admin_id', ?)
                       ON CONFLICT(key) DO UPDATE SET value=excluded.value""",
                    (first_admin["id"],),
                )
            else:
                db.execute("DELETE FROM app_settings WHERE key='platform_default_admin_id'")


def record_catalog_snapshot(
    kind: str, source_url: str, retrieved_at: str, sha256: str, object_count: int
) -> dict[str, Any]:
    if len(sha256) != 64 or any(char not in "0123456789abcdef" for char in sha256):
        raise ValueError("Catalog digest must be a 64-character SHA-256 value.")
    snapshot_id = f"{kind}:{sha256}"
    now = int(time.time())
    with connect() as db:
        db.execute(
            """INSERT INTO catalog_snapshots
               (id, kind, source_url, retrieved_at, sha256, object_count, last_checked_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(kind, sha256) DO UPDATE SET last_checked_at=excluded.last_checked_at""",
            (snapshot_id, kind, source_url, retrieved_at, sha256, object_count, retrieved_at),
        )
        row = db.execute(
            "SELECT id FROM catalog_snapshots WHERE kind=? AND sha256=?", (kind, sha256)
        ).fetchone()
        snapshot_id = row["id"]
        db.execute(
            """INSERT INTO active_catalogs(kind, snapshot_id, activated_at) VALUES (?, ?, ?)
               ON CONFLICT(kind) DO UPDATE SET snapshot_id=excluded.snapshot_id,
                   activated_at=excluded.activated_at""",
            (kind, snapshot_id, now),
        )
        recorded = db.execute(
            "SELECT * FROM catalog_snapshots WHERE id=?", (snapshot_id,)
        ).fetchone()
    return dict(recorded)


def get_catalog_snapshot(kind: str, sha256: str | None = None) -> dict[str, Any] | None:
    with connect() as db:
        if sha256:
            row = db.execute(
                "SELECT * FROM catalog_snapshots WHERE kind=? AND sha256=?", (kind, sha256)
            ).fetchone()
        else:
            row = db.execute(
                """SELECT c.* FROM active_catalogs a
                   JOIN catalog_snapshots c ON c.id=a.snapshot_id WHERE a.kind=?""",
                (kind,),
            ).fetchone()
    return dict(row) if row else None


def list_catalog_snapshots(kind: str) -> list[dict[str, Any]]:
    with connect() as db:
        rows = db.execute(
            """SELECT c.*, CASE WHEN a.snapshot_id=c.id THEN 1 ELSE 0 END AS active
               FROM catalog_snapshots c LEFT JOIN active_catalogs a ON a.kind=c.kind
               WHERE c.kind=? ORDER BY c.retrieved_at DESC""",
            (kind,),
        ).fetchall()
    return [dict(row) for row in rows]


def list_workspace_reference_notes(tenant_id: str) -> list[dict[str, Any]]:
    with connect() as db:
        rows = db.execute(
            """SELECT id, created_by_user_id, payload_ciphertext, created_at, updated_at
               FROM workspace_reference_notes WHERE tenant_id=? ORDER BY updated_at DESC LIMIT 500""",
            (tenant_id,),
        ).fetchall()
    notes = []
    for row in rows:
        note = decrypt_json(row["payload_ciphertext"], {})
        if isinstance(note, dict):
            note.update({key: row[key] for key in ("id", "created_by_user_id", "created_at", "updated_at")})
            notes.append(note)
    return notes


def create_workspace_reference_note(
    tenant_id: str, user_id: str, username: str, fields: dict[str, str]
) -> str:
    note_id = str(uuid.uuid4())
    now = int(time.time())
    payload = {**fields, "created_by": username}
    with connect() as db:
        db.execute(
            """INSERT INTO workspace_reference_notes
               (id, tenant_id, created_by_user_id, payload_ciphertext, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?)""",
            (note_id, tenant_id, user_id, encrypt_json(payload), now, now),
        )
    return note_id


def update_workspace_reference_note(
    note_id: str, tenant_id: str, user_id: str, can_manage: bool, fields: dict[str, str]
) -> bool:
    with connect() as db:
        query = """SELECT payload_ciphertext FROM workspace_reference_notes
                   WHERE id=? AND tenant_id=?"""
        row = db.execute(query, (note_id, tenant_id)).fetchone()
        if not row:
            return False
        current = decrypt_json(row["payload_ciphertext"], {})
        if isinstance(current, dict) and current.get("created_by"):
            fields = {**fields, "created_by": current["created_by"]}
        changed = db.execute(
            """UPDATE workspace_reference_notes SET payload_ciphertext=?, updated_at=?
               WHERE id=? AND tenant_id=? AND (?=1 OR created_by_user_id=?)""",
            (encrypt_json(fields), int(time.time()), note_id, tenant_id, int(can_manage), user_id),
        )
    return changed.rowcount == 1


def delete_workspace_reference_note(
    note_id: str, tenant_id: str, user_id: str, can_manage: bool
) -> bool:
    with connect() as db:
        cur = db.execute(
            """DELETE FROM workspace_reference_notes
               WHERE id=? AND tenant_id=? AND (?=1 OR created_by_user_id=?)""",
            (note_id, tenant_id, int(can_manage), user_id),
        )
    return cur.rowcount == 1


def create_tenant(slug: str, name: str, username: str, password_hash: str) -> str:
    tenant_id = str(uuid.uuid4())
    user_id = str(uuid.uuid4())
    now = int(time.time())
    with connect() as db:
        db.execute("INSERT INTO tenants(id, slug, name, created_at) VALUES (?, ?, ?, ?)",
                   (tenant_id, slug, name, now))
        db.execute(
            "INSERT INTO users(id, tenant_id, username, password_hash, role, created_at) VALUES (?, ?, ?, ?, 'admin', ?)",
            (user_id, tenant_id, username, password_hash, now),
        )
    return tenant_id


def create_user(tenant_id: str, username: str, password_hash: str, role: str = "analyst") -> str:
    if role not in {"admin", "analyst"}:
        raise ValueError("Role must be admin or analyst.")
    user_id = str(uuid.uuid4())
    with connect() as db:
        db.execute(
            "INSERT INTO users(id, tenant_id, username, password_hash, role, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (user_id, tenant_id, username, password_hash, role, int(time.time())),
        )
    return user_id


def create_platform_admin(tenant_id: str, username: str, password_hash: str) -> str:
    user_id = str(uuid.uuid4())
    with connect() as db:
        db.execute(
            """INSERT INTO users(id, tenant_id, username, password_hash, role, active, created_at)
               VALUES (?, ?, ?, ?, 'platform_admin', 1, ?)""",
            (user_id, tenant_id, username, password_hash, int(time.time())),
        )
        db.execute(
            """INSERT OR IGNORE INTO app_settings(key, value)
               VALUES ('platform_default_admin_id', ?)""",
            (user_id,),
        )
    return user_id


def grant_platform_admin(username: str) -> bool:
    with connect() as db:
        user = db.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()
        if not user:
            return False
        db.execute("UPDATE users SET role='platform_admin' WHERE id=?", (user["id"],))
        db.execute("DELETE FROM sessions WHERE user_id=?", (user["id"],))
        db.execute(
            """INSERT OR IGNORE INTO app_settings(key, value)
               VALUES ('platform_default_admin_id', ?)""",
            (user["id"],),
        )
    return True


def list_tenants_with_users() -> list[dict[str, Any]]:
    with connect() as db:
        tenants = db.execute(
            "SELECT id, slug, name, created_at FROM tenants ORDER BY name COLLATE NOCASE"
        ).fetchall()
        default_admin = db.execute(
            "SELECT value FROM app_settings WHERE key='platform_default_admin_id'"
        ).fetchone()
        users = db.execute(
            """SELECT id, tenant_id, username, role, active, created_at
               FROM users WHERE role != 'platform_admin'
               ORDER BY username COLLATE NOCASE"""
        ).fetchall()
    tenants_by_id = {row["id"]: {**dict(row), "users": []} for row in tenants}
    for row in users:
        tenant = tenants_by_id.get(row["tenant_id"])
        if tenant:
            user = dict(row)
            user["is_default"] = bool(default_admin and row["id"] == default_admin["value"])
            tenant["users"].append(user)
    return list(tenants_by_id.values())


def list_platform_admins() -> list[dict[str, Any]]:
    with connect() as db:
        rows = db.execute(
            """SELECT u.id, u.username, u.active, u.created_at,
                      t.name AS tenant_name
               FROM users u LEFT JOIN tenants t ON t.id=u.tenant_id
               WHERE u.role='platform_admin'
               ORDER BY u.created_at, u.id"""
        ).fetchall()
    default_admin_id = get_default_platform_admin_id()
    admins = [dict(row) for row in rows]
    for admin in admins:
        admin["is_default"] = admin["id"] == default_admin_id
    return admins


def get_default_platform_admin_id() -> str | None:
    with connect() as db:
        row = db.execute(
            "SELECT value FROM app_settings WHERE key='platform_default_admin_id'"
        ).fetchone()
    return row["value"] if row else None


def set_default_platform_admin(user_id: str) -> bool:
    with connect() as db:
        user = db.execute(
            "SELECT id FROM users WHERE id=? AND role='platform_admin' AND active=1",
            (user_id,),
        ).fetchone()
        if not user:
            return False
        db.execute(
            """INSERT INTO app_settings(key, value) VALUES ('platform_default_admin_id', ?)
               ON CONFLICT(key) DO UPDATE SET value=excluded.value""",
            (user_id,),
        )
    return True


def list_workspace_analysts(tenant_id: str) -> list[dict[str, Any]]:
    with connect() as db:
        rows = db.execute(
            """SELECT id, username, active, created_at FROM users
               WHERE tenant_id=? AND role='analyst' ORDER BY username COLLATE NOCASE""",
            (tenant_id,),
        ).fetchall()
    return [dict(row) for row in rows]


def update_user_role(user_id: str, role: str) -> bool:
    if role not in {"admin", "analyst"}:
        raise ValueError("Role must be admin or analyst.")
    with connect() as db:
        cur = db.execute(
            "UPDATE users SET role=? WHERE id=? AND role != 'platform_admin'",
            (role, user_id),
        )
        if cur.rowcount:
            db.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
    return cur.rowcount == 1


def update_user_status(user_id: str, active: bool) -> bool:
    with connect() as db:
        cur = db.execute(
            """UPDATE users SET active=? WHERE id=? AND role != 'platform_admin'
               AND (?=1 OR id != COALESCE(
                   (SELECT value FROM app_settings WHERE key='platform_default_admin_id'), ''
               ))""",
            (1 if active else 0, user_id, 1 if active else 0),
        )
        if cur.rowcount and not active:
            db.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
    return cur.rowcount == 1


def update_managed_user_password(user_id: str, password_hash: str) -> bool:
    with connect() as db:
        cur = db.execute(
            "UPDATE users SET password_hash=? WHERE id=? AND role != 'platform_admin'",
            (password_hash, user_id),
        )
        if cur.rowcount:
            db.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
    return cur.rowcount == 1


def delete_managed_user(user_id: str) -> bool:
    with connect() as db:
        cur = db.execute(
            """DELETE FROM users WHERE id=? AND role != 'platform_admin'
               AND id != COALESCE(
                   (SELECT value FROM app_settings WHERE key='platform_default_admin_id'), ''
               )""",
            (user_id,),
        )
    return cur.rowcount == 1


def update_platform_admin_password(user_id: str, password_hash: str) -> bool:
    with connect() as db:
        cur = db.execute(
            "UPDATE users SET password_hash=? WHERE id=? AND role='platform_admin'",
            (password_hash, user_id),
        )
        if cur.rowcount:
            db.execute("DELETE FROM sessions WHERE user_id=?", (user_id,))
    return cur.rowcount == 1


def delete_platform_admin(user_id: str) -> bool:
    with connect() as db:
        cur = db.execute(
            """DELETE FROM users
               WHERE id=? AND role='platform_admin'
                 AND id != COALESCE(
                   (SELECT value FROM app_settings WHERE key='platform_default_admin_id'), ''
                 )
                 AND (SELECT COUNT(*) FROM users WHERE role='platform_admin') > 1""",
            (user_id,),
        )
    return cur.rowcount == 1


def update_workspace_analyst_status(tenant_id: str, user_id: str, active: bool) -> bool:
    with connect() as db:
        cur = db.execute(
            "UPDATE users SET active=? WHERE id=? AND tenant_id=? AND role='analyst'",
            (1 if active else 0, user_id, tenant_id),
        )
        if cur.rowcount and not active:
            db.execute("DELETE FROM sessions WHERE user_id=? AND tenant_id=?", (user_id, tenant_id))
    return cur.rowcount == 1


def reset_workspace_analyst_password(tenant_id: str, user_id: str, password_hash: str) -> bool:
    with connect() as db:
        cur = db.execute(
            "UPDATE users SET password_hash=? WHERE id=? AND tenant_id=? AND role='analyst'",
            (password_hash, user_id, tenant_id),
        )
        if cur.rowcount:
            db.execute("DELETE FROM sessions WHERE user_id=? AND tenant_id=?", (user_id, tenant_id))
    return cur.rowcount == 1


def update_password(username: str, password_hash: str) -> bool:
    with connect() as db:
        user = db.execute("SELECT id FROM users WHERE username=?", (username,)).fetchone()
        if not user:
            return False
        db.execute("UPDATE users SET password_hash=? WHERE id=?", (password_hash, user["id"]))
        db.execute("DELETE FROM sessions WHERE user_id=?", (user["id"],))
    return True


def get_tenant(tenant_slug: str) -> dict[str, Any] | None:
    with connect() as db:
        row = db.execute("SELECT id, slug, name FROM tenants WHERE slug=?", (tenant_slug,)).fetchone()
    return dict(row) if row else None


def get_tenant_by_id(tenant_id: str) -> dict[str, Any] | None:
    with connect() as db:
        row = db.execute("SELECT id, slug, name FROM tenants WHERE id=?", (tenant_id,)).fetchone()
    return dict(row) if row else None


def create_session(user_id: str, tenant_id: str, token: str, csrf_token: str, expires_at: int) -> None:
    now = int(time.time())
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with connect() as db:
        db.execute("DELETE FROM sessions WHERE expires_at <= ?", (now,))
        db.execute(
            "INSERT INTO sessions(token_hash, user_id, tenant_id, csrf_token, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (token_hash, user_id, tenant_id, csrf_token, expires_at, now),
        )


def get_session(token: str) -> dict[str, Any] | None:
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    now = int(time.time())
    with connect() as db:
        row = db.execute(
            """SELECT s.user_id, s.tenant_id AS account_tenant_id,
                      CASE WHEN u.role='platform_admin' AND ct.id IS NOT NULL THEN ct.id ELSE s.tenant_id END AS tenant_id,
                      CASE WHEN u.role='platform_admin' AND ct.id IS NOT NULL THEN ct.name ELSE t.name END AS tenant_name,
                      CASE WHEN u.role='platform_admin' AND ct.id IS NOT NULL THEN ct.slug ELSE t.slug END AS tenant_slug,
                      CASE WHEN u.role='platform_admin' AND ct.id IS NOT NULL THEN s.platform_context_tenant_id ELSE NULL END AS platform_context_tenant_id,
                      CASE WHEN u.role='platform_admin' AND ct.id IS NOT NULL THEN s.platform_context_project_id ELSE NULL END AS platform_context_project_id,
                      CASE WHEN u.role='platform_admin' AND ct.id IS NOT NULL THEN cp.name_ciphertext ELSE NULL END AS platform_context_project_name_ciphertext,
                      s.csrf_token, s.expires_at,
                      u.username, u.role
               FROM sessions s JOIN users u ON u.id=s.user_id
               JOIN tenants t ON t.id=s.tenant_id
               LEFT JOIN tenants ct ON ct.id=s.platform_context_tenant_id
               LEFT JOIN projects cp ON cp.id=s.platform_context_project_id AND cp.tenant_id=ct.id
               WHERE s.token_hash=? AND s.expires_at>? AND u.active=1""",
            (token_hash, now),
        ).fetchone()
    if not row:
        return None
    session = dict(row)
    session["platform_context_project_name"] = decrypt_json(
        session.pop("platform_context_project_name_ciphertext"), ""
    )
    return session


def set_platform_customer_context(token: str, tenant_id: str, project_id: str) -> bool:
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with connect() as db:
        cur = db.execute(
            """UPDATE sessions SET platform_context_tenant_id=?, platform_context_project_id=?
               WHERE token_hash=? AND expires_at>? AND user_id IN
                 (SELECT id FROM users WHERE role='platform_admin' AND active=1)
                 AND EXISTS (SELECT 1 FROM projects WHERE id=? AND tenant_id=?)""",
            (tenant_id, project_id, token_hash, int(time.time()), project_id, tenant_id),
        )
    return cur.rowcount == 1


def clear_platform_customer_context(token: str) -> tuple[str | None, str | None]:
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with connect() as db:
        row = db.execute(
            """SELECT s.platform_context_tenant_id, s.platform_context_project_id
               FROM sessions s JOIN users u ON u.id=s.user_id
               WHERE s.token_hash=? AND u.role='platform_admin' AND u.active=1""",
            (token_hash,),
        ).fetchone()
        if not row:
            return None, None
        db.execute(
            "UPDATE sessions SET platform_context_tenant_id=NULL, platform_context_project_id=NULL WHERE token_hash=?",
            (token_hash,),
        )
    return row["platform_context_tenant_id"], row["platform_context_project_id"]


def record_platform_access_event(
    actor_user_id: str, actor_username: str, tenant_id: str, project_id: str | None, action: str
) -> None:
    if action not in {"opened", "closed"}:
        raise ValueError("Unsupported platform access event.")
    with connect() as db:
        db.execute(
            """INSERT INTO platform_access_events
               (id, actor_user_id, actor_username, tenant_id, project_id, action, occurred_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (str(uuid.uuid4()), actor_user_id, actor_username[:64], tenant_id, project_id, action, int(time.time())),
        )


def list_platform_access_events(limit: int = 20) -> list[dict[str, Any]]:
    limit = max(1, min(int(limit), 100))
    with connect() as db:
        rows = db.execute(
            """SELECT e.actor_username, e.tenant_id, e.project_id, e.action, e.occurred_at,
                      t.name AS tenant_name, t.slug AS tenant_slug
               FROM platform_access_events e LEFT JOIN tenants t ON t.id=e.tenant_id
               ORDER BY e.occurred_at DESC LIMIT ?""",
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def delete_session(token: str) -> None:
    token_hash = hashlib.sha256(token.encode("utf-8")).hexdigest()
    with connect() as db:
        db.execute("DELETE FROM sessions WHERE token_hash=?", (token_hash,))


def get_user(username: str) -> dict[str, Any] | None:
    with connect() as db:
        row = db.execute(
            "SELECT id, tenant_id, username, password_hash, role, active FROM users WHERE username=?",
            (username,),
        ).fetchone()
    return dict(row) if row else None


def create_project(tenant_id: str, name: str) -> str:
    project_id = str(uuid.uuid4())
    now = int(time.time())
    with connect() as db:
        tenant = db.execute(
            "SELECT default_threat_profile_ciphertext FROM tenants WHERE id=?", (tenant_id,)
        ).fetchone()
        default_profile = decrypt_json(tenant["default_threat_profile_ciphertext"], {}) if tenant else {}
        if not isinstance(default_profile, dict):
            default_profile = {}
        if default_profile:
            default_profile["workspace_default_applied"] = True
        default_profile_ciphertext = encrypt_json(default_profile) if default_profile else None
        db.execute(
            """INSERT INTO projects(id, tenant_id, name_ciphertext, business_context_ciphertext,
               source_name_ciphertext, threat_profile_ciphertext, created_at, updated_at)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (project_id, tenant_id, encrypt_json(name), encrypt_json(""), encrypt_json(""), default_profile_ciphertext, now, now),
        )
    return project_id


def save_default_threat_profile(tenant_id: str, profile: dict[str, Any]) -> bool:
    with connect() as db:
        cur = db.execute(
            "UPDATE tenants SET default_threat_profile_ciphertext=? WHERE id=?",
            (encrypt_json(profile), tenant_id),
        )
    return cur.rowcount == 1


def get_default_threat_profile(tenant_id: str) -> dict[str, Any]:
    with connect() as db:
        row = db.execute(
            "SELECT default_threat_profile_ciphertext FROM tenants WHERE id=?", (tenant_id,)
        ).fetchone()
    return decrypt_json(row["default_threat_profile_ciphertext"], {}) if row else {}


def list_projects(tenant_id: str) -> list[dict[str, Any]]:
    with connect() as db:
        rows = db.execute(
            """SELECT id, name_ciphertext, source_name_ciphertext, created_at, updated_at,
                      CASE WHEN architecture_ciphertext IS NULL THEN 0 ELSE 1 END AS has_architecture,
                      CASE WHEN findings_ciphertext IS NULL THEN 0 ELSE 1 END AS has_findings
               FROM projects WHERE tenant_id=? ORDER BY updated_at DESC""",
            (tenant_id,),
        ).fetchall()
    projects = []
    for row in rows:
        item = dict(row)
        item["name"] = decrypt_json(item.pop("name_ciphertext"), "")
        item["source_name"] = decrypt_json(item.pop("source_name_ciphertext"), "")
        projects.append(item)
    return projects


def get_project(project_id: str, tenant_id: str) -> dict[str, Any] | None:
    with connect() as db:
        row = db.execute(
            "SELECT p.*, t.name AS tenant_name FROM projects p JOIN tenants t ON t.id=p.tenant_id WHERE p.id=? AND p.tenant_id=?",
            (project_id, tenant_id),
        ).fetchone()
    if not row:
        return None
    project = dict(row)
    project["name"] = decrypt_json(project.pop("name_ciphertext"), "")
    project["business_context"] = decrypt_json(project.pop("business_context_ciphertext"), "")
    project["source_name"] = decrypt_json(project.pop("source_name_ciphertext"), "")
    project["architecture"] = decrypt_json(project.pop("architecture_ciphertext"), {"components": [], "flows": []})
    profile_ciphertext = project.pop("threat_profile_ciphertext")
    project["threat_profile"] = decrypt_json(profile_ciphertext, {})
    project["threat_model"] = decrypt_json(project.pop("threat_model_ciphertext"), None)
    project["control_assessment"] = decrypt_json(project.pop("control_assessment_ciphertext"), {})
    findings_ciphertext = project.pop("findings_ciphertext")
    project["findings"] = decrypt_json(findings_ciphertext, None)
    project["hunt_revision"] = _hunt_revision(findings_ciphertext)
    project["war_room_revision"] = _war_room_revision(profile_ciphertext, findings_ciphertext)
    project["telemetry_reviews"] = decrypt_json(project.pop("telemetry_review_ciphertext"), {})
    project["hunt_posture"] = decrypt_json(project.pop("hunt_posture_ciphertext"), {})
    return project


def project_belongs_to_tenant(project_id: str, tenant_id: str) -> bool:
    with connect() as db:
        return db.execute(
            "SELECT 1 FROM projects WHERE id=? AND tenant_id=?",
            (project_id, tenant_id),
        ).fetchone() is not None


def save_architecture(
    project_id: str,
    tenant_id: str,
    architecture: dict[str, Any],
    source_name: str | None = None,
    business_context: str | None = None,
) -> bool:
    now = int(time.time())
    with connect() as db:
        current = db.execute(
            """SELECT architecture_ciphertext, source_name_ciphertext, business_context_ciphertext
               FROM projects WHERE id=? AND tenant_id=?""",
            (project_id, tenant_id),
        ).fetchone()
        if not current:
            return False
        same_architecture = decrypt_json(current["architecture_ciphertext"], {"components": [], "flows": []}) == architecture
        same_source = source_name is None or decrypt_json(current["source_name_ciphertext"], "") == source_name[:255]
        same_context = business_context is None or decrypt_json(current["business_context_ciphertext"], "") == business_context[:4000]
        if same_architecture and same_source and same_context:
            return True
        fields = [
            "architecture_ciphertext=?", "threat_model_ciphertext=NULL", "findings_ciphertext=NULL",
            "telemetry_review_ciphertext=NULL", "hunt_posture_ciphertext=NULL", "updated_at=?",
        ]
        values: list[Any] = [encrypt_json(architecture), now]
        if source_name is not None:
            fields.append("source_name_ciphertext=?")
            values.append(encrypt_json(source_name[:255]))
        if business_context is not None:
            fields.append("business_context_ciphertext=?")
            values.append(encrypt_json(business_context[:4000]))
        values.extend([project_id, tenant_id])
        cur = db.execute(f"UPDATE projects SET {', '.join(fields)} WHERE id=? AND tenant_id=?", values)
    return cur.rowcount == 1


def save_threat_profile(project_id: str, tenant_id: str, profile: dict[str, Any]) -> bool:
    now = int(time.time())
    with connect() as db:
        current = db.execute(
            "SELECT threat_profile_ciphertext FROM projects WHERE id=? AND tenant_id=?",
            (project_id, tenant_id),
        ).fetchone()
        if not current:
            return False
        if decrypt_json(current["threat_profile_ciphertext"], {}) == profile:
            return True
        cur = db.execute(
            """UPDATE projects SET threat_profile_ciphertext=?, threat_model_ciphertext=NULL, findings_ciphertext=NULL,
               hunt_posture_ciphertext=NULL,
               catalog_digest='', updated_at=? WHERE id=? AND tenant_id=?""",
            (encrypt_json(profile), now, project_id, tenant_id),
        )
    return cur.rowcount == 1


def save_threat_model(
    project_id: str, tenant_id: str, threat_model: dict[str, Any], *, previous: dict[str, Any] | None = None
) -> bool:
    now = int(time.time())
    encrypted = encrypt_json(threat_model)
    with connect() as db:
        if previous is None:
            cur = db.execute(
                """UPDATE projects SET threat_model_ciphertext=?, updated_at=?
                   WHERE id=? AND tenant_id=?""",
                (encrypted, now, project_id, tenant_id),
            )
        else:
            current = db.execute(
                "SELECT threat_model_ciphertext FROM projects WHERE id=? AND tenant_id=?",
                (project_id, tenant_id),
            ).fetchone()
            if not current or decrypt_json(current["threat_model_ciphertext"], None) != previous:
                return False
            cur = db.execute(
                """UPDATE projects SET threat_model_ciphertext=?, updated_at=?
                   WHERE id=? AND tenant_id=? AND threat_model_ciphertext=?""",
                (encrypted, now, project_id, tenant_id, current["threat_model_ciphertext"]),
            )
    return cur.rowcount == 1


def save_control_assessment(project_id: str, tenant_id: str, assessment: dict[str, Any]) -> bool:
    now = int(time.time())
    with connect() as db:
        cur = db.execute(
            "UPDATE projects SET control_assessment_ciphertext=?, updated_at=? WHERE id=? AND tenant_id=?",
            (encrypt_json(assessment), now, project_id, tenant_id),
        )
    return cur.rowcount == 1


def _hunt_revision(ciphertext: str | None) -> str:
    return hashlib.sha256(ciphertext.encode("ascii")).hexdigest() if ciphertext else ""


def _war_room_revision(profile_ciphertext: str | None, findings_ciphertext: str | None) -> str:
    payload = f"{profile_ciphertext or ''}\0{findings_ciphertext or ''}".encode("ascii")
    return hashlib.sha256(payload).hexdigest()


def save_telemetry_review(
    project_id: str,
    tenant_id: str,
    source_id: str,
    review: dict[str, Any],
    hunt_revision: str,
    source_revision: str,
) -> bool:
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        current = db.execute(
            "SELECT findings_ciphertext, telemetry_review_ciphertext FROM projects WHERE id=? AND tenant_id=?",
            (project_id, tenant_id),
        ).fetchone()
        if not current or not hunt_revision or _hunt_revision(current["findings_ciphertext"]) != hunt_revision:
            return False
        reviews = decrypt_json(current["telemetry_review_ciphertext"], {})
        if reviews.get(source_id, {}).get("revision", "") != source_revision:
            return False
        reviews[source_id] = {**review, "revision": secrets.token_hex(16)}
        db.execute(
            "UPDATE projects SET telemetry_review_ciphertext=?, updated_at=? WHERE id=? AND tenant_id=?",
            (encrypt_json(reviews), int(time.time()), project_id, tenant_id),
        )
    return True


def save_hunt_posture(
    project_id: str,
    tenant_id: str,
    kind: str,
    values: dict[str, str],
    hunt_revision: str,
) -> bool:
    if kind not in {"mitigations", "detections"} or len(values) > 5000:
        return False
    cleaned: dict[str, str] = {}
    for key, status in values.items():
        key = str(key).strip()
        status = str(status).strip()
        if not key or len(key) > 220 or status not in HUNT_POSTURE_STATUSES:
            return False
        cleaned[key] = status
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        current = db.execute(
            "SELECT threat_profile_ciphertext, findings_ciphertext, hunt_posture_ciphertext FROM projects WHERE id=? AND tenant_id=?",
            (project_id, tenant_id),
        ).fetchone()
        if not current or not hunt_revision or _war_room_revision(
            current["threat_profile_ciphertext"], current["findings_ciphertext"]
        ) != hunt_revision:
            return False
        saved = decrypt_json(current["hunt_posture_ciphertext"], {})
        if saved.get("revision") != hunt_revision:
            saved = {"revision": hunt_revision, "mitigations": {}, "detections": {}}
        saved[kind] = {**(saved.get(kind) or {}), **cleaned}
        saved["updated_at"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
        db.execute(
            "UPDATE projects SET hunt_posture_ciphertext=?, updated_at=? WHERE id=? AND tenant_id=?",
            (encrypt_json(saved), int(time.time()), project_id, tenant_id),
        )
    return True


def save_findings(project_id: str, tenant_id: str, findings: dict[str, Any], catalog_digest: str) -> bool:
    now = int(time.time())
    encrypted = encrypt_json(findings)
    sources = telemetry_sources(findings)
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute(
            "SELECT telemetry_review_ciphertext FROM projects WHERE id=? AND tenant_id=?",
            (project_id, tenant_id),
        ).fetchone()
        if not row:
            return False
        reviews = decrypt_json(row["telemetry_review_ciphertext"], {})
        matching_reviews = {source_id: review for source_id, review in reviews.items() if source_id in sources}
        ciphertext = encrypt_json(matching_reviews) if matching_reviews else None
        cur = db.execute(
            """UPDATE projects SET findings_ciphertext=?, telemetry_review_ciphertext=?, hunt_posture_ciphertext=NULL,
               catalog_digest=?, updated_at=?
               WHERE id=? AND tenant_id=?""",
            (encrypted, ciphertext, catalog_digest[:128], now, project_id, tenant_id),
        )
    return cur.rowcount == 1


def remove_project(project_id: str, tenant_id: str) -> bool:
    with connect() as db:
        cur = db.execute("DELETE FROM projects WHERE id=? AND tenant_id=?", (project_id, tenant_id))
    return cur.rowcount == 1


def new_token() -> str:
    return secrets.token_urlsafe(32)


def login_rate_limit_failures(key_hash: str, window_seconds: int = 900) -> int:
    cutoff = int(time.time()) - window_seconds
    with connect() as db:
        row = db.execute(
            "SELECT window_started, failures FROM login_rate_limits WHERE key_hash=?",
            (key_hash,),
        ).fetchone()
    if not row or row["window_started"] < cutoff:
        return 0
    return int(row["failures"])


def record_login_failure(key_hash: str, window_seconds: int = 900) -> None:
    now = int(time.time())
    cutoff = now - window_seconds
    with connect() as db:
        db.execute("DELETE FROM login_rate_limits WHERE window_started < ?", (cutoff,))
        db.execute(
            """INSERT INTO login_rate_limits(key_hash, window_started, failures) VALUES (?, ?, 1)
               ON CONFLICT(key_hash) DO UPDATE SET
                   failures=CASE WHEN login_rate_limits.window_started < ? THEN 1
                                 ELSE login_rate_limits.failures + 1 END,
                   window_started=CASE WHEN login_rate_limits.window_started < ? THEN excluded.window_started
                                       ELSE login_rate_limits.window_started END""",
            (key_hash, now, cutoff, cutoff),
        )
        row_count = db.execute("SELECT COUNT(*) FROM login_rate_limits").fetchone()[0]
        if row_count > 50_000:
            db.execute(
                """DELETE FROM login_rate_limits WHERE key_hash IN
                   (SELECT key_hash FROM login_rate_limits ORDER BY window_started ASC LIMIT ?)""",
                (row_count - 50_000,),
            )


def clear_login_failures(key_hash: str) -> None:
    with connect() as db:
        db.execute("DELETE FROM login_rate_limits WHERE key_hash=?", (key_hash,))


def consume_action_limit(key: str, max_actions: int, window_seconds: int) -> bool:
    key_hash = hashlib.sha256(key.encode("utf-8", "replace")).hexdigest()
    now = int(time.time())
    cutoff = now - window_seconds
    with connect() as db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute(
            "SELECT window_started, actions FROM action_rate_limits WHERE key_hash=?", (key_hash,)
        ).fetchone()
        if not row or row["window_started"] < cutoff:
            db.execute(
                "INSERT INTO action_rate_limits(key_hash, window_started, actions) VALUES (?, ?, 1) "
                "ON CONFLICT(key_hash) DO UPDATE SET window_started=excluded.window_started, actions=1",
                (key_hash, now),
            )
            allowed = True
        elif int(row["actions"]) >= max_actions:
            allowed = False
        else:
            db.execute("UPDATE action_rate_limits SET actions=actions+1 WHERE key_hash=?", (key_hash,))
            allowed = True
        db.execute("DELETE FROM action_rate_limits WHERE window_started < ?", (cutoff,))
        count = db.execute("SELECT COUNT(*) FROM action_rate_limits").fetchone()[0]
        if count > 50_000:
            db.execute(
                "DELETE FROM action_rate_limits WHERE key_hash IN "
                "(SELECT key_hash FROM action_rate_limits ORDER BY window_started ASC LIMIT ?)",
                (count - 50_000,),
            )
    return allowed
