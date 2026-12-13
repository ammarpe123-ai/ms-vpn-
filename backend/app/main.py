from __future__ import annotations

import hashlib
import hmac
import os
import sqlite3
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

Role = Literal["OWNER", "ADMIN", "USER"]


class ServerInput(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    protocol: str = Field(min_length=2, max_length=32)
    region: str = Field(min_length=2, max_length=80)
    config: str = Field(min_length=1, max_length=65536)
    # Free/paid classification is derived from the admin allocation policy and
    # is deliberately not accepted from the client.
    enabled: bool = True


class ServerOutput(BaseModel):
    id: int
    name: str
    protocol: str
    region: str
    is_free: bool
    enabled: bool


class SubscriptionInput(BaseModel):
    active: bool
    # Unix timestamp in seconds; null means manually granted without expiry.
    expires_at: int | None = None


class AllocationInput(BaseModel):
    free_percent: int = Field(ge=0, le=100)


def create_app(
    db_path: str | Path | None = None,
    tokens: dict[str, str] | None = None,
    user_tokens: dict[str, str] | None = None,
) -> FastAPI:
    database = str(db_path or os.getenv("DATABASE_PATH", "data/customer_vpn.sqlite3"))
    configured_user_tokens = user_tokens or {}
    if not configured_user_tokens:
        import json
        try:
            raw_user_tokens = json.loads(os.getenv("USER_TOKENS_JSON", "{}"))
            if isinstance(raw_user_tokens, dict):
                configured_user_tokens = {
                    str(token): str(user_id)
                    for token, user_id in raw_user_tokens.items()
                    if token and user_id
                }
        except (TypeError, ValueError):
            configured_user_tokens = {}

    configured_tokens = tokens or {
        "OWNER": os.getenv("OWNER_TOKEN", ""),
        "ADMIN": os.getenv("ADMIN_TOKEN", ""),
        "USER": os.getenv("USER_TOKEN", ""),
    }

    def connect() -> sqlite3.Connection:
        Path(database).parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(database, timeout=10, isolation_level=None)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA journal_mode=WAL")
        return conn

    @contextmanager
    def database_connection():
        db = connect()
        try:
            yield db
        finally:
            db.close()

    def initialize() -> None:
        with database_connection() as db:
            db.executescript(
                """
                CREATE TABLE IF NOT EXISTS servers (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    protocol TEXT NOT NULL,
                    region TEXT NOT NULL,
                    config TEXT NOT NULL,
                    is_free INTEGER NOT NULL DEFAULT 0,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    created_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS sessions (
                    id TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL,
                    started_at INTEGER NOT NULL,
                    ended_at INTEGER,
                    free_access INTEGER NOT NULL DEFAULT 1,
                    last_heartbeat_at INTEGER
                );
                CREATE INDEX IF NOT EXISTS idx_sessions_user_active
                    ON sessions(user_id, ended_at);
                CREATE TABLE IF NOT EXISTS user_subscriptions (
                    user_id TEXT PRIMARY KEY,
                    active INTEGER NOT NULL DEFAULT 0,
                    expires_at INTEGER,
                    updated_at INTEGER NOT NULL
                );
                CREATE TABLE IF NOT EXISTS app_settings (
                    setting_key TEXT PRIMARY KEY,
                    setting_value TEXT NOT NULL,
                    updated_at INTEGER NOT NULL
                );
                INSERT OR IGNORE INTO app_settings(setting_key,setting_value,updated_at)
                    VALUES('free_server_percent','20',0);
                """
            )
            # Migrate databases created before heartbeat leases were introduced.
            columns = {row["name"] for row in db.execute("PRAGMA table_info(sessions)").fetchall()}
            if "last_heartbeat_at" not in columns:
                db.execute("ALTER TABLE sessions ADD COLUMN last_heartbeat_at INTEGER")

    def apply_server_allocation(db: sqlite3.Connection, free_percent: int) -> dict[str, int]:
        """Assign the configured share to enabled servers in stable ID order."""
        rows = db.execute(
            "SELECT id FROM servers WHERE enabled=1 ORDER BY id ASC"
        ).fetchall()
        total = len(rows)
        free_count = (total * free_percent + 99) // 100
        free_ids = {row["id"] for row in rows[:free_count]}
        db.execute(
            "UPDATE servers SET is_free=CASE WHEN enabled=1 AND id IN ("
            + (",".join("?" for _ in free_ids) if free_ids else "NULL")
            + ") THEN 1 ELSE 0 END",
            tuple(free_ids),
        )
        return {"total": total, "free": free_count, "paid": total - free_count,
                "free_percent": free_percent}


    def allocation_summary(db: sqlite3.Connection) -> dict[str, int]:
        row = db.execute(
            "SELECT setting_value FROM app_settings WHERE setting_key='free_server_percent'"
        ).fetchone()
        percent = int(row["setting_value"]) if row else 20
        counts = db.execute(
            "SELECT COUNT(*) AS total, SUM(CASE WHEN is_free=1 THEN 1 ELSE 0 END) AS free "
            "FROM servers WHERE enabled=1"
        ).fetchone()
        total = int(counts["total"] or 0)
        free = int(counts["free"] or 0)
        return {"total": total, "free": free, "paid": total - free, "free_percent": percent}


    app = FastAPI(title="Customer VPN API", version="0.2.0")
    admin_dir = Path(__file__).resolve().parent.parent / "admin"
    if admin_dir.is_dir():
        app.mount("/admin", StaticFiles(directory=str(admin_dir), html=True), name="admin")

    @app.on_event("startup")
    def startup() -> None:
        initialize()

    def current_role(authorization: str | None = Header(default=None)) -> Role:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="Bearer token required")
        supplied = authorization[7:]
        if not supplied:
            raise HTTPException(status_code=401, detail="Bearer token required")
        for role, token in configured_tokens.items():
            if token and hmac.compare_digest(supplied, token):
                return role  # type: ignore[return-value]
        # Individually provisioned customer tokens are also USER credentials
        # for the server catalogue and config endpoints. Their identity remains
        # resolved separately by current_user_id for session accounting.
        for token in configured_user_tokens:
            if hmac.compare_digest(supplied, token):
                return "USER"
        raise HTTPException(status_code=401, detail="Invalid token")

    def current_user_id(authorization: str | None = Header(default=None)) -> str:
        if not authorization or not authorization.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="Bearer token required")
        supplied = authorization[7:]
        for token, user_id in configured_user_tokens.items():
            if hmac.compare_digest(supplied, token):
                return user_id
        raise HTTPException(status_code=401, detail="User token is not individually provisioned")

    def optional_user_id(authorization: str | None = Header(default=None)) -> str | None:
        if not authorization or not authorization.startswith("Bearer "):
            return None
        supplied = authorization[7:]
        for token, user_id in configured_user_tokens.items():
            if hmac.compare_digest(supplied, token):
                return user_id
        return None

    def require_admin(role: Role = Depends(current_role)) -> Role:
        if role not in ("OWNER", "ADMIN"):
            raise HTTPException(status_code=403, detail="Administrator permission required")
        return role

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/v1/admin/allocation")
    def get_allocation(role: Role = Depends(require_admin)) -> dict[str, int]:
        with database_connection() as db:
            return allocation_summary(db)


    @app.put("/v1/admin/allocation")
    def update_allocation(
        payload: AllocationInput,
        role: Role = Depends(require_admin),
    ) -> dict[str, int]:
        now = int(time.time())
        with database_connection() as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "INSERT INTO app_settings(setting_key,setting_value,updated_at) VALUES('free_server_percent',?,?) "
                "ON CONFLICT(setting_key) DO UPDATE SET setting_value=excluded.setting_value,updated_at=excluded.updated_at",
                (str(payload.free_percent), now),
            )
            result = apply_server_allocation(db, payload.free_percent)
            db.commit()
            return result


    @app.get("/v1/servers", response_model=list[ServerOutput])
    def list_servers(role: Role = Depends(current_role)) -> list[dict]:
        with database_connection() as db:
            rows = db.execute(
                "SELECT id,name,protocol,region,is_free,enabled FROM servers WHERE enabled=1 ORDER BY id"
            ).fetchall()
        return [dict(row) for row in rows]

    @app.get("/v1/admin/servers", response_model=list[ServerOutput])
    def list_all_servers(role: Role = Depends(require_admin)) -> list[dict]:
        # Admins need disabled servers to re-enable them; customers never see
        # this endpoint and never see disabled rows through /v1/servers.
        with database_connection() as db:
            rows = db.execute(
                "SELECT id,name,protocol,region,is_free,enabled FROM servers ORDER BY id"
            ).fetchall()
        return [dict(row) for row in rows]

    @app.get("/v1/servers/{server_id}/config")
    def get_server_config(
        server_id: int,
        response: Response,
        role: Role = Depends(current_role),
        user_id: str | None = Depends(optional_user_id),
    ) -> dict[str, str]:
        # Configs are intentionally excluded from catalogue responses and only
        # delivered on an authenticated, explicit request for an enabled server.
        #
        # Server visibility, allocation, and entitlement are read in one
        # transaction. Reading them separately allowed a disable or expiry to
        # land between the checks (TOCTOU) and deliver a config that was no
        # longer authorized.
        with database_connection() as db:
            db.execute("BEGIN")
            row = db.execute(
                """
                SELECT s.config AS config,
                       s.is_free AS is_free,
                       us.active AS subscription_active,
                       us.expires_at AS subscription_expires_at
                FROM servers AS s
                LEFT JOIN user_subscriptions AS us ON us.user_id = ?
                WHERE s.id = ? AND s.enabled = 1
                """,
                (user_id, server_id),
            ).fetchone()
            db.commit()
        if not row:
            raise HTTPException(status_code=404, detail="Server not found")
        # Every customer config request must resolve to an individually
        # provisioned account, including free servers. A shared USER role
        # credential may browse the catalogue but must never retrieve configs.
        if role == "USER" and not user_id:
            raise HTTPException(status_code=403, detail="Individual customer account required")
        # Paid configs additionally require an active server-side entitlement.
        # Admins can inspect configs for operational management.
        if role == "USER" and not row["is_free"]:
            expires_at = row["subscription_expires_at"]
            entitled = bool(row["subscription_active"]) and (
                expires_at is None or expires_at > int(time.time())
            )
            if not entitled:
                raise HTTPException(status_code=403, detail="Active subscription required")
        # Sensitive connection material must not be cached by proxies or the
        # device HTTP stack.
        response.headers["Cache-Control"] = "no-store"
        response.headers["Pragma"] = "no-cache"
        return {"config": row["config"]}

    @app.post("/v1/admin/users/{user_id}/subscription")
    def set_user_subscription(
        user_id: str,
        payload: SubscriptionInput,
        role: Role = Depends(require_admin),
    ) -> dict[str, int | bool | str | None]:
        if not user_id.strip() or len(user_id) > 128:
            raise HTTPException(status_code=422, detail="Invalid user ID")
        now = int(time.time())
        if payload.expires_at is not None and payload.expires_at <= now and payload.active:
            raise HTTPException(status_code=422, detail="Active subscription expiry must be in the future")
        with database_connection() as db:
            db.execute(
                """INSERT INTO user_subscriptions(user_id,active,expires_at,updated_at)
                   VALUES(?,?,?,?)
                   ON CONFLICT(user_id) DO UPDATE SET
                   active=excluded.active, expires_at=excluded.expires_at,
                   updated_at=excluded.updated_at""",
                (user_id, int(payload.active), payload.expires_at, now),
            )
        return {"user_id": user_id, "active": payload.active, "expires_at": payload.expires_at}

    @app.post("/v1/admin/servers", response_model=ServerOutput, status_code=201)
    def create_server(payload: ServerInput, role: Role = Depends(require_admin)) -> dict:
        now = int(time.time())
        with database_connection() as db:
            db.execute("BEGIN IMMEDIATE")
            cursor = db.execute(
                """INSERT INTO servers(name,protocol,region,config,is_free,enabled,created_at)
                   VALUES(?,?,?,?,?,?,?)""",
                (payload.name, payload.protocol.lower(), payload.region, payload.config,
                 0, int(payload.enabled), now),
            )
            settings = db.execute(
                "SELECT setting_value FROM app_settings WHERE setting_key='free_server_percent'"
            ).fetchone()
            apply_server_allocation(db, int(settings["setting_value"]) if settings else 20)
            row = db.execute(
                "SELECT id,name,protocol,region,is_free,enabled FROM servers WHERE id=?",
                (cursor.lastrowid,),
            ).fetchone()
            db.commit()
        return dict(row)

    @app.patch("/v1/admin/servers/{server_id}/enabled")
    def set_server_enabled(
        server_id: int,
        enabled: bool,
        role: Role = Depends(require_admin),
    ) -> dict[str, bool]:
        with database_connection() as db:
            db.execute("BEGIN IMMEDIATE")
            cursor = db.execute("UPDATE servers SET enabled=? WHERE id=?", (int(enabled), server_id))
            if cursor.rowcount == 0:
                db.rollback()
                raise HTTPException(status_code=404, detail="Server not found")
            settings = db.execute(
                "SELECT setting_value FROM app_settings WHERE setting_key='free_server_percent'"
            ).fetchone()
            apply_server_allocation(db, int(settings["setting_value"]) if settings else 20)
            db.commit()
        return {"enabled": enabled}

    def has_active_subscription(db: sqlite3.Connection, user_id: str, now: int) -> bool:
        subscription = db.execute(
            "SELECT active,expires_at FROM user_subscriptions WHERE user_id=?",
            (user_id,),
        ).fetchone()
        return bool(
            subscription
            and subscription["active"]
            and (subscription["expires_at"] is None or subscription["expires_at"] > now)
        )

    @app.post("/v1/sessions/start")
    def start_session(
        user_id: str = Depends(current_user_id),
    ) -> dict:
        now = int(time.time())
        session_id = hashlib.sha256(f"{user_id}:{now}:{time.time_ns()}".encode()).hexdigest()
        with database_connection() as db:
            db.execute("BEGIN IMMEDIATE")
            subscribed = has_active_subscription(db, user_id, now)
            used_row = db.execute(
                "SELECT COALESCE(SUM(ended_at-started_at),0) AS used FROM sessions WHERE user_id=? AND ended_at IS NOT NULL AND free_access=1",
                (user_id,),
            ).fetchone()
            used_seconds = max(0, int(used_row["used"] or 0))
            active = db.execute(
                "SELECT id,started_at,free_access,last_heartbeat_at FROM sessions WHERE user_id=? AND ended_at IS NULL ORDER BY started_at DESC LIMIT 1",
                (user_id,),
            ).fetchone()
            # One live device session per account. Reclaim a crashed client only
            # after its heartbeat lease expires, closing its old accounting row.
            if active:
                last_seen = active["last_heartbeat_at"] or active["started_at"]
                if now - last_seen > 120:
                    db.execute("UPDATE sessions SET ended_at=? WHERE id=?", (now, active["id"]))
                    active = None
                    # The stale lease has now become a completed session. Re-read
                    # cumulative free usage so a crashed client cannot obtain a
                    # fresh 90-minute allowance by reconnecting after lease expiry.
                    used_row = db.execute(
                        "SELECT COALESCE(SUM(ended_at-started_at),0) AS used "
                        "FROM sessions WHERE user_id=? AND ended_at IS NOT NULL AND free_access=1",
                        (user_id,),
                    ).fetchone()
                    used_seconds = max(0, int(used_row["used"] or 0))
                else:
                    db.rollback()
                    raise HTTPException(status_code=409, detail="An active VPN session already exists")
            if active:
                if subscribed and active["free_access"]:
                    db.execute("UPDATE sessions SET free_access=0 WHERE id=?", (active["id"],))
                    db.commit()
                    return {"session_id": active["id"], "remaining_seconds": 5400}
                if not active["free_access"]:
                    if not subscribed:
                        db.execute("UPDATE sessions SET ended_at=? WHERE id=?", (now, active["id"]))
                        db.commit()
                        raise HTTPException(status_code=403, detail="Subscription expired")
                    db.commit()
                    return {"session_id": active["id"], "remaining_seconds": 5400}
                elapsed = max(0, now - active["started_at"])
                remaining = 5400 - used_seconds - elapsed
                if remaining <= 0:
                    db.execute("UPDATE sessions SET ended_at=? WHERE id=?", (now, active["id"]))
                    db.commit()
                    raise HTTPException(status_code=403, detail="Free allowance expired")
                db.commit()
                return {"session_id": active["id"], "remaining_seconds": remaining}
            remaining = 5400 if subscribed else 5400 - used_seconds
            if remaining <= 0:
                db.commit()
                raise HTTPException(status_code=403, detail="Free allowance expired")
            db.execute(
                "INSERT INTO sessions(id,user_id,started_at,free_access,last_heartbeat_at) VALUES(?,?,?,?,?)",
                (session_id, user_id, now, 0 if subscribed else 1, now),
            )
            db.commit()
        return {"session_id": session_id, "remaining_seconds": remaining}

    @app.post("/v1/sessions/{session_id}/heartbeat")
    def heartbeat(
        session_id: str,
        user_id: str = Depends(current_user_id),
    ) -> dict:
        now = int(time.time())
        with database_connection() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT user_id,started_at,ended_at,free_access,last_heartbeat_at FROM sessions WHERE id=?",
                (session_id,),
            ).fetchone()
            if not row or row["user_id"] != user_id:
                db.rollback()
                raise HTTPException(status_code=404, detail="Session not found")
            if row["ended_at"] is not None:
                db.rollback()
                raise HTTPException(status_code=403, detail="Session is closed")
            last_seen = row["last_heartbeat_at"] or row["started_at"]
            if now - last_seen > 120:
                db.execute("UPDATE sessions SET ended_at=? WHERE id=?", (now, session_id))
                db.commit()
                raise HTTPException(status_code=403, detail="Session lease expired")
            db.execute("UPDATE sessions SET last_heartbeat_at=? WHERE id=?", (now, session_id))
            if not row["free_access"]:
                if not has_active_subscription(db, user_id, now):
                    db.execute("UPDATE sessions SET ended_at=? WHERE id=?", (now, session_id))
                    db.commit()
                    raise HTTPException(status_code=403, detail="Subscription expired")
                db.commit()
                return {"active": True, "remaining_seconds": 5400}
            if has_active_subscription(db, user_id, now):
                db.execute("UPDATE sessions SET free_access=0 WHERE id=?", (session_id,))
                db.commit()
                return {"active": True, "remaining_seconds": 5400}
            used_row = db.execute(
                "SELECT COALESCE(SUM(ended_at-started_at),0) AS used FROM sessions WHERE user_id=? AND ended_at IS NOT NULL AND free_access=1",
                (user_id,),
            ).fetchone()
            used_seconds = max(0, int(used_row["used"] or 0))
            remaining = 5400 - used_seconds - max(0, now - row["started_at"])
            if remaining <= 0:
                db.execute("UPDATE sessions SET ended_at=? WHERE id=?", (now, session_id))
                db.commit()
                raise HTTPException(status_code=403, detail="Free allowance expired")
            db.commit()
        return {"active": True, "remaining_seconds": remaining}

    @app.post("/v1/sessions/{session_id}/stop")
    def stop_session(
        session_id: str,
        user_id: str = Depends(current_user_id),
    ) -> dict[str, bool]:
        with database_connection() as db:
            cursor = db.execute(
                "UPDATE sessions SET ended_at=? WHERE id=? AND user_id=? AND ended_at IS NULL",
                (int(time.time()), session_id, user_id),
            )
            if cursor.rowcount == 0:
                raise HTTPException(status_code=404, detail="Active session not found")
        return {"stopped": True}

    # Initialize eagerly as well as on startup so test clients and simple WSGI
    # runners never observe an uninitialized schema.
    initialize()
    with database_connection() as db:
        setting = db.execute(
            "SELECT setting_value FROM app_settings WHERE setting_key='free_server_percent'"
        ).fetchone()
        apply_server_allocation(db, int(setting["setting_value"]) if setting else 20)
    return app


app = create_app()
