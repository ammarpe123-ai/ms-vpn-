from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from collections import defaultdict, deque
from contextlib import asynccontextmanager, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, Response
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

from .config_security import ConfigSecurityError, require_android_vpn_config

Role = Literal["OWNER", "ADMIN", "USER"]
ManagedRole = Literal["ADMIN", "USER"]

# Server-authoritative cumulative free-use allowance: 90 minutes.
FREE_ALLOWANCE_SECONDS = 5400

SCHEMA_VERSION = 2
DEFAULT_RATE_LIMIT_PER_MINUTE = 1200
AUTH_FAILURE_LIMIT_PER_MINUTE = 20
MAX_TOKEN_LIFETIME_SECONDS = 366 * 24 * 60 * 60

# Client-generated correlation value for the egress probe. It is not a credential.
EGRESS_NONCE_PATTERN = re.compile(r"[A-Za-z0-9_-]{1,64}")
PRINCIPAL_ID_PATTERN = re.compile(r"[A-Za-z0-9._-]{1,128}")


@dataclass(frozen=True)
class Principal:
    role: Role
    user_id: str | None
    source: str


class SlidingWindowRateLimiter:
    """Small single-process limiter for a single-instance SQLite deployment."""

    def __init__(self) -> None:
        self._events: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str, limit: int, window_seconds: int = 60) -> None:
        now = time.monotonic()
        with self._lock:
            events = self._events[key]
            cutoff = now - window_seconds
            while events and events[0] <= cutoff:
                events.popleft()
            if len(events) >= limit:
                retry_after = max(1, int(window_seconds - (now - events[0])))
                raise HTTPException(
                    status_code=429,
                    detail="Rate limit exceeded",
                    headers={"Retry-After": str(retry_after)},
                )
            events.append(now)
            if len(self._events) > 10_000:
                for stale_key in [k for k, q in self._events.items() if not q]:
                    self._events.pop(stale_key, None)


def hash_token(token: str) -> str:
    # Tokens are high-entropy random values, so a fast digest is sufficient for
    # lookup while avoiding storage of the raw bearer token.
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class ServerInput(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    protocol: str = Field(min_length=2, max_length=32)
    region: str = Field(min_length=2, max_length=80)
    config: str = Field(min_length=1, max_length=65536)
    is_free: bool = False
    enabled: bool = True

    @field_validator("name", "protocol", "region")
    @classmethod
    def strip_required_text(cls, value: str) -> str:
        value = value.strip()
        if not value:
            raise ValueError("must not be blank")
        return value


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
    expires_at: int | None = Field(default=None, ge=0, le=4_102_444_800)


class AllocationInput(BaseModel):
    free_percent: int = Field(ge=0, le=100)


class TokenCreateInput(BaseModel):
    principal_id: str = Field(min_length=1, max_length=128)
    role: ManagedRole = "USER"
    label: str = Field(default="", max_length=80)
    expires_at: int | None = Field(default=None, ge=0, le=4_102_444_800)

    @field_validator("principal_id")
    @classmethod
    def validate_principal_id(cls, value: str) -> str:
        value = value.strip()
        if not PRINCIPAL_ID_PATTERN.fullmatch(value):
            raise ValueError("invalid principal id")
        return value


class TokenOutput(BaseModel):
    id: int
    principal_id: str
    role: str
    label: str
    created_at: int
    expires_at: int | None
    active: bool


class TokenCreatedOutput(TokenOutput):
    token: str


class AuditEventOutput(BaseModel):
    id: int
    at: int
    actor: str
    action: str
    target: str
    detail: dict


class AccountStatusOutput(BaseModel):
    subscription_active: bool
    subscription_expires_at: int | None
    free_seconds_remaining: int
    free_limit_seconds: int
    active_session: bool
    remaining_seconds: int
    server_time: int


def create_app(
    db_path: str | Path | None = None,
    tokens: dict[str, str] | None = None,
    user_tokens: dict[str, str] | None = None,
    trusted_proxy_hops: int | None = None,
    rate_limit_per_minute: int | None = None,
) -> FastAPI:
    database = str(db_path or os.getenv("DATABASE_PATH", "data/customer_vpn.sqlite3"))
    configured_user_tokens = user_tokens if user_tokens is not None else {}
    if user_tokens is None:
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

    configured_tokens = tokens if tokens is not None else {
        "OWNER": os.getenv("OWNER_TOKEN", ""),
        "ADMIN": os.getenv("ADMIN_TOKEN", ""),
        "USER": os.getenv("USER_TOKEN", ""),
    }

    # A credential must map to exactly one principal/role. Overlapping tokens
    # could silently grant an administrator role to a customer credential.
    active_role_tokens = [token for token in configured_tokens.values() if token]
    active_user_tokens = [token for token in configured_user_tokens if token]
    if len(active_role_tokens) != len(set(active_role_tokens)):
        raise ValueError("Administrator role tokens must be unique")
    if set(active_role_tokens).intersection(active_user_tokens):
        raise ValueError("Role tokens and customer tokens must be distinct")

    if trusted_proxy_hops is None:
        try:
            trusted_proxy_hops = int(os.getenv("TRUSTED_PROXY_HOPS", "0"))
        except ValueError:
            trusted_proxy_hops = 0
    # 0 keeps X-Forwarded-For untrusted, which is the only safe default. A value
    # is only correct when exactly that many proxies are guaranteed to append to
    # the header before this app sees it.
    trusted_proxy_hops = max(0, min(trusted_proxy_hops, 8))

    if rate_limit_per_minute is None:
        try:
            rate_limit_per_minute = int(
                os.getenv("RATE_LIMIT_PER_MINUTE", str(DEFAULT_RATE_LIMIT_PER_MINUTE))
            )
        except ValueError:
            rate_limit_per_minute = DEFAULT_RATE_LIMIT_PER_MINUTE
    rate_limit_per_minute = max(30, min(rate_limit_per_minute, 100_000))
    admin_rate_limit_per_minute = max(20, rate_limit_per_minute // 4)
    rate_limiter = SlidingWindowRateLimiter()

    def observed_client_ip(request: Request) -> str:
        forwarded = request.headers.get("x-forwarded-for")
        if trusted_proxy_hops and forwarded:
            hops = [part.strip() for part in forwarded.split(",") if part.strip()]
            if len(hops) >= trusted_proxy_hops:
                return hops[-trusted_proxy_hops]
        return request.client.host if request.client else ""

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
                    last_heartbeat_at INTEGER,
                    server_id INTEGER REFERENCES servers(id)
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
                CREATE TABLE IF NOT EXISTS api_tokens (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    token_hash TEXT NOT NULL UNIQUE,
                    principal_id TEXT NOT NULL,
                    role TEXT NOT NULL CHECK(role IN ('ADMIN','USER')),
                    label TEXT NOT NULL DEFAULT '',
                    active INTEGER NOT NULL DEFAULT 1,
                    created_at INTEGER NOT NULL,
                    expires_at INTEGER
                );
                CREATE INDEX IF NOT EXISTS idx_api_tokens_principal
                    ON api_tokens(principal_id, active);
                CREATE TABLE IF NOT EXISTS audit_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    at INTEGER NOT NULL,
                    actor TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target TEXT NOT NULL,
                    detail_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_audit_events_at ON audit_events(at DESC);
                CREATE TABLE IF NOT EXISTS schema_meta (
                    meta_key TEXT PRIMARY KEY,
                    meta_value TEXT NOT NULL
                );
                INSERT OR IGNORE INTO app_settings(setting_key,setting_value,updated_at)
                    VALUES('free_server_percent','20',0);
                """
            )
            db.execute(
                "INSERT OR REPLACE INTO schema_meta(meta_key,meta_value) VALUES('schema_version',?)",
                (str(SCHEMA_VERSION),),
            )
            # Migrate databases created before heartbeat leases were introduced.
            columns = {row["name"] for row in db.execute("PRAGMA table_info(sessions)").fetchall()}
            if "last_heartbeat_at" not in columns:
                db.execute("ALTER TABLE sessions ADD COLUMN last_heartbeat_at INTEGER")
            if "server_id" not in columns:
                db.execute("ALTER TABLE sessions ADD COLUMN server_id INTEGER REFERENCES servers(id)")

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


    @asynccontextmanager
    async def lifespan(_: FastAPI):
        initialize()
        yield

    app = FastAPI(title="MS VPN API", version="0.4.0", lifespan=lifespan)
    admin_dir = Path(__file__).resolve().parent.parent / "admin"
    if admin_dir.is_dir():
        app.mount("/admin", StaticFiles(directory=str(admin_dir), html=True), name="admin")

    @app.middleware("http")
    async def apply_rate_limit(request: Request, call_next):
        path = request.url.path
        if path.startswith("/v1/"):
            limit = (
                admin_rate_limit_per_minute
                if path.startswith("/v1/admin")
                else rate_limit_per_minute
            )
            try:
                rate_limiter.check(
                    f"http:{'admin' if limit == admin_rate_limit_per_minute else 'api'}:"
                    f"{observed_client_ip(request)}",
                    limit,
                )
            except HTTPException as error:
                return JSONResponse(
                    status_code=error.status_code,
                    content={"detail": error.detail},
                    headers=error.headers,
                )
        return await call_next(request)

    def record_audit(
        db: sqlite3.Connection,
        actor: str,
        action: str,
        target: str,
        detail: dict | None = None,
    ) -> None:
        forbidden = {"token", "config", "authorization", "password", "secret", "key"}
        safe_detail: dict[str, str | int | bool | None] = {}
        for raw_key, value in (detail or {}).items():
            key = str(raw_key)[:64]
            if key.lower() in forbidden:
                continue
            if isinstance(value, (str, int, bool)) or value is None:
                safe_detail[key] = value[:256] if isinstance(value, str) else value
        db.execute(
            "INSERT INTO audit_events(at,actor,action,target,detail_json) VALUES(?,?,?,?,?)",
            (
                int(time.time()),
                actor[:128],
                action[:64],
                target[:128],
                json.dumps(safe_detail, ensure_ascii=False, separators=(",", ":"))[:4096],
            ),
        )

    def actor_name(principal: Principal) -> str:
        return principal.user_id or principal.role.lower()

    def valid_session_id(session_id: str) -> bool:
        # Current IDs are 32-byte URL-safe random tokens (43 chars). Accept
        # legacy SHA-256 hex IDs so existing sessions survive an app upgrade.
        return bool(
            re.fullmatch(r"[A-Za-z0-9_-]{43}", session_id)
            or re.fullmatch(r"[a-f0-9]{64}", session_id)
        )

    def reject_bad_auth(request: Request) -> None:
        # Count only failed authentication attempts. A successful request must
        # not consume the stricter credential-guessing budget.
        try:
            rate_limiter.check(
                f"authfail:{observed_client_ip(request)}",
                AUTH_FAILURE_LIMIT_PER_MINUTE,
            )
        except HTTPException:
            raise
        raise HTTPException(status_code=401, detail="Invalid or missing bearer token")

    def authenticate(
        request: Request,
        authorization: str | None = Header(default=None),
    ) -> Principal:
        if not authorization or not authorization.startswith("Bearer "):
            reject_bad_auth(request)
        supplied = authorization[7:]
        if not supplied:
            reject_bad_auth(request)

        # Environment credentials remain for local bootstrap and backward
        # compatibility. Production deployments should provision database-backed
        # per-principal tokens and leave shared USER_TOKEN unset.
        for role, token in configured_tokens.items():
            if token and hmac.compare_digest(supplied, token):
                return Principal(role, None, "environment-role")  # type: ignore[arg-type]
        for token, user_id in configured_user_tokens.items():
            if hmac.compare_digest(supplied, token):
                return Principal("USER", user_id, "environment-user")

        now = int(time.time())
        with database_connection() as db:
            row = db.execute(
                "SELECT principal_id,role,expires_at,active FROM api_tokens WHERE token_hash=?",
                (hash_token(supplied),),
            ).fetchone()
        if row and row["active"] and (row["expires_at"] is None or row["expires_at"] > now):
            return Principal(row["role"], row["principal_id"], "database")
        reject_bad_auth(request)
        raise AssertionError("unreachable")

    def current_principal(
        principal: Principal = Depends(authenticate),
    ) -> Principal:
        return principal

    def current_role(principal: Principal = Depends(current_principal)) -> Role:
        return principal.role

    def current_user_id(principal: Principal = Depends(current_principal)) -> str:
        if principal.role != "USER" or not principal.user_id:
            raise HTTPException(
                status_code=401,
                detail="User token is not individually provisioned",
            )
        return principal.user_id

    def optional_user_id(principal: Principal = Depends(current_principal)) -> str | None:
        return principal.user_id if principal.role == "USER" else None

    def require_admin(role: Role = Depends(current_role)) -> Role:
        if role not in ("OWNER", "ADMIN"):
            raise HTTPException(status_code=403, detail="Administrator permission required")
        return role

    def monotonic_user_time(db: sqlite3.Connection, user_id: str) -> int:
        # Wall-clock corrections must never move a customer's quota timeline
        # backwards. Persisted session timestamps provide a per-user high-water
        # mark that survives process restarts and host clock rollback.
        row = db.execute(
            "SELECT MAX(value) AS high_water FROM ("
            "SELECT started_at AS value FROM sessions WHERE user_id=? "
            "UNION ALL SELECT last_heartbeat_at AS value FROM sessions WHERE user_id=? "
            "UNION ALL SELECT ended_at AS value FROM sessions WHERE user_id=?"
            ")",
            (user_id, user_id, user_id),
        ).fetchone()
        high_water = int(row["high_water"] or 0)
        return max(int(time.time()), high_water)

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/health/ready")
    def health_ready(response: Response) -> dict[str, str | int]:
        try:
            with database_connection() as db:
                db.execute("SELECT 1").fetchone()
                row = db.execute(
                    "SELECT meta_value FROM schema_meta WHERE meta_key='schema_version'"
                ).fetchone()
            return {
                "status": "ready",
                "database": "ok",
                "schema_version": int(row["meta_value"]) if row else 0,
            }
        except (sqlite3.Error, ValueError):
            response.status_code = 503
            return {"status": "not_ready", "database": "unavailable", "schema_version": 0}

    @app.get("/v1/connectivity/probe")
    def connectivity_probe(role: Role = Depends(current_role)) -> dict[str, bool]:
        # Minimal authenticated liveness target for the Android reachability
        # probe. It returns no configuration, session, or identity data, so a
        # success cannot leak customer material. It proves only that an
        # authenticated request reached this backend; it says nothing about the
        # VPN data plane or proxy egress.
        return {"reachable": True}

    @app.get("/v1/connectivity/egress")
    def connectivity_egress(
        request: Request,
        nonce: str = Query(min_length=1, max_length=64),
        role: Role = Depends(current_role),
    ) -> dict[str, str]:
        # Echoes the caller's nonce and the source address this server observed.
        # The client compares that address with a direct (VPN-bypassing) request:
        # equal addresses mean the probe did not leave through a different egress.
        # No config, session, or identity data is returned.
        if not EGRESS_NONCE_PATTERN.fullmatch(nonce):
            raise HTTPException(status_code=422, detail="Invalid nonce")
        return {"nonce": nonce, "observed_ip": observed_client_ip(request)}

    @app.get("/v1/account/status", response_model=AccountStatusOutput)
    def account_status(
        response: Response,
        user_id: str = Depends(current_user_id),
    ) -> dict:
        # Account and allowance state are per-customer and must not be cached by
        # HTTP clients or intermediary proxies.
        response.headers["Cache-Control"] = "no-store"
        with database_connection() as db:
            db.execute("BEGIN")
            now = monotonic_user_time(db, user_id)
            subscription = db.execute(
                "SELECT active,expires_at FROM user_subscriptions WHERE user_id=?",
                (user_id,),
            ).fetchone()
            subscription_active = has_active_subscription(db, user_id, now)
            subscription_expires_at = (
                int(subscription["expires_at"])
                if subscription and subscription["expires_at"] is not None
                else None
            )
            used_row = db.execute(
                "SELECT COALESCE(SUM(ended_at-started_at),0) AS used "
                "FROM sessions WHERE user_id=? AND ended_at IS NOT NULL AND free_access=1",
                (user_id,),
            ).fetchone()
            used_seconds = max(0, int(used_row["used"] or 0))
            active = db.execute(
                "SELECT started_at,free_access FROM sessions "
                "WHERE user_id=? AND ended_at IS NULL ORDER BY started_at DESC LIMIT 1",
                (user_id,),
            ).fetchone()
            if active and active["free_access"]:
                used_seconds += max(0, now - int(active["started_at"]))
            free_remaining = max(0, FREE_ALLOWANCE_SECONDS - used_seconds)
            if subscription_active:
                remaining = FREE_ALLOWANCE_SECONDS
            elif active and not active["free_access"]:
                # A paid session whose entitlement lapsed is already unusable;
                # the next heartbeat closes it.
                remaining = 0
            else:
                remaining = free_remaining
            db.commit()
        return {
            "subscription_active": subscription_active,
            "subscription_expires_at": subscription_expires_at,
            "free_seconds_remaining": free_remaining,
            "free_limit_seconds": FREE_ALLOWANCE_SECONDS,
            "active_session": active is not None,
            "remaining_seconds": remaining,
            "server_time": now,
        }

    @app.post("/v1/admin/tokens", response_model=TokenCreatedOutput, status_code=201)
    def create_token(
        payload: TokenCreateInput,
        response: Response,
        principal: Principal = Depends(current_principal),
    ) -> dict:
        if principal.role != "OWNER":
            raise HTTPException(status_code=403, detail="Owner permission required")
        now = int(time.time())
        if payload.expires_at is not None and payload.expires_at <= now:
            raise HTTPException(status_code=422, detail="Token expiry must be in the future")
        if payload.expires_at is not None and payload.expires_at > now + MAX_TOKEN_LIFETIME_SECONDS:
            raise HTTPException(status_code=422, detail="Token expiry is too far in the future")
        raw_token = secrets.token_urlsafe(32)
        with database_connection() as db:
            db.execute("BEGIN IMMEDIATE")
            cursor = db.execute(
                "INSERT INTO api_tokens(token_hash,principal_id,role,label,active,created_at,expires_at) "
                "VALUES(?,?,?,?,?,?,?)",
                (
                    hash_token(raw_token),
                    payload.principal_id,
                    payload.role,
                    payload.label.strip(),
                    1,
                    now,
                    payload.expires_at,
                ),
            )
            row = db.execute(
                "SELECT id,principal_id,role,label,created_at,expires_at,active "
                "FROM api_tokens WHERE id=?",
                (cursor.lastrowid,),
            ).fetchone()
            record_audit(
                db,
                actor_name(principal),
                "token.create",
                f"token:{cursor.lastrowid}",
                {"principal_id": payload.principal_id, "role": payload.role},
            )
            db.commit()
        response.headers["Cache-Control"] = "no-store"
        result = dict(row)
        result["active"] = bool(result["active"])
        result["token"] = raw_token
        return result

    @app.get("/v1/admin/tokens", response_model=list[TokenOutput])
    def list_tokens(principal: Principal = Depends(current_principal)) -> list[dict]:
        if principal.role != "OWNER":
            raise HTTPException(status_code=403, detail="Owner permission required")
        with database_connection() as db:
            rows = db.execute(
                "SELECT id,principal_id,role,label,created_at,expires_at,active "
                "FROM api_tokens ORDER BY id DESC"
            ).fetchall()
        return [
            {**dict(row), "active": bool(row["active"])}
            for row in rows
        ]

    @app.post("/v1/admin/tokens/{token_id}/revoke")
    def revoke_token(
        token_id: int,
        principal: Principal = Depends(current_principal),
    ) -> dict[str, bool]:
        if principal.role != "OWNER":
            raise HTTPException(status_code=403, detail="Owner permission required")
        with database_connection() as db:
            db.execute("BEGIN IMMEDIATE")
            cursor = db.execute(
                "UPDATE api_tokens SET active=0 WHERE id=? AND active=1",
                (token_id,),
            )
            if cursor.rowcount == 0:
                db.rollback()
                raise HTTPException(status_code=404, detail="Active token not found")
            record_audit(db, actor_name(principal), "token.revoke", f"token:{token_id}")
            db.commit()
        return {"revoked": True}

    @app.get("/v1/admin/audit", response_model=list[AuditEventOutput])
    def list_audit(
        limit: int = Query(default=50, ge=1, le=200),
        role: Role = Depends(require_admin),
    ) -> list[dict]:
        with database_connection() as db:
            rows = db.execute(
                "SELECT id,at,actor,action,target,detail_json "
                "FROM audit_events ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        events = []
        for row in rows:
            try:
                detail = json.loads(row["detail_json"])
            except (TypeError, ValueError):
                detail = {}
            events.append({
                "id": row["id"],
                "at": row["at"],
                "actor": row["actor"],
                "action": row["action"],
                "target": row["target"],
                "detail": detail if isinstance(detail, dict) else {},
            })
        return events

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
            record_audit(
                db,
                role.lower(),
                "allocation.update",
                "free_server_percent",
                {"free_percent": payload.free_percent},
            )
            db.commit()
            return result


    @app.get("/v1/servers", response_model=list[ServerOutput])
    def list_servers(role: Role = Depends(current_role)) -> list[dict]:
        with database_connection() as db:
            rows = db.execute(
                "SELECT id,name,protocol,region,is_free,enabled FROM servers WHERE enabled=1 ORDER BY id"
            ).fetchall()
        return [dict(row) for row in rows]

    @app.get("/v1/servers/{server_id}/config")
    def get_server_config(
        server_id: int,
        response: Response,
        role: Role = Depends(current_role),
        user_id: str | None = Depends(optional_user_id),
    ) -> dict[str, str]:
        # Read server state and entitlement from one SQLite snapshot. This
        # prevents an allocation/disable update between separate reads from
        # changing the authorization decision for the config being returned.
        with database_connection() as db:
            db.execute("BEGIN")
            row = db.execute(
                "SELECT config,is_free FROM servers WHERE id=? AND enabled=1",
                (server_id,),
            ).fetchone()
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
                subscription = db.execute(
                    "SELECT active,expires_at FROM user_subscriptions WHERE user_id=?",
                    (user_id,),
                ).fetchone()
                now = int(time.time())
                if not subscription or not subscription["active"] or (
                    subscription["expires_at"] is not None
                    and subscription["expires_at"] <= now
                ):
                    raise HTTPException(status_code=403, detail="Active subscription required")

            db.commit()
            # Refuse configs the Android VPN service cannot start, including
            # legacy rows stored before Android-shape validation existed.
            try:
                require_android_vpn_config(row["config"])
            except ConfigSecurityError as error:
                raise HTTPException(status_code=422, detail=str(error)) from None
            # Connection configurations contain private credentials and must not
            # be retained by HTTP caches, reverse proxies, or intermediary clients.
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
            record_audit(
                db,
                role.lower(),
                "subscription.update",
                f"user:{user_id}",
                {"active": payload.active, "expires_at": payload.expires_at},
            )
        return {"user_id": user_id, "active": payload.active, "expires_at": payload.expires_at}

    @app.get("/v1/admin/servers", response_model=list[ServerOutput])
    def list_all_servers(role: Role = Depends(require_admin)) -> list[dict]:
        # Admins need disabled rows too, otherwise a disabled server cannot be
        # discovered and re-enabled from the management interface.
        with database_connection() as db:
            rows = db.execute(
                "SELECT id,name,protocol,region,is_free,enabled FROM servers ORDER BY id"
            ).fetchall()
        return [dict(row) for row in rows]

    @app.post("/v1/admin/servers", response_model=ServerOutput, status_code=201)
    def create_server(payload: ServerInput, role: Role = Depends(require_admin)) -> dict:
        protocol = payload.protocol.strip().lower()
        if protocol not in {"vless", "trojan", "vmess", "shadowsocks", "shadowtls"}:
            raise HTTPException(status_code=422, detail="Unsupported managed server protocol")
        try:
            parsed_config = json.loads(payload.config)
        except (TypeError, ValueError):
            raise HTTPException(status_code=422, detail="Invalid managed server config") from None
        if not isinstance(parsed_config, dict):
            raise HTTPException(status_code=422, detail="Invalid managed server config")
        outbounds = parsed_config.get("outbounds")
        if not isinstance(outbounds, list):
            raise HTTPException(status_code=422, detail="Invalid managed server config")
        outbound_types = {
            item.get("type", "").lower()
            for item in outbounds
            if isinstance(item, dict) and isinstance(item.get("type"), str)
        }
        if protocol not in outbound_types:
            raise HTTPException(
                status_code=422,
                detail="Server protocol label does not match its sing-box outbounds",
            )
        try:
            require_android_vpn_config(payload.config)
        except ConfigSecurityError as error:
            raise HTTPException(status_code=422, detail=str(error)) from None
        now = int(time.time())
        with database_connection() as db:
            db.execute("BEGIN IMMEDIATE")
            cursor = db.execute(
                """INSERT INTO servers(name,protocol,region,config,is_free,enabled,created_at)
                   VALUES(?,?,?,?,?,?,?)""",
                (payload.name, protocol, payload.region, payload.config,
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
            record_audit(
                db,
                role.lower(),
                "server.create",
                f"server:{cursor.lastrowid}",
                {"protocol": protocol, "region": payload.region, "enabled": payload.enabled},
            )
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
            if not enabled:
                now = int(time.time())
                db.execute(
                    "UPDATE sessions SET ended_at=MAX(started_at,COALESCE(last_heartbeat_at,started_at),?) "
                    "WHERE server_id=? AND ended_at IS NULL",
                    (now, server_id),
                )
            settings = db.execute(
                "SELECT setting_value FROM app_settings WHERE setting_key='free_server_percent'"
            ).fetchone()
            apply_server_allocation(db, int(settings["setting_value"]) if settings else 20)
            record_audit(
                db,
                role.lower(),
                "server.enabled",
                f"server:{server_id}",
                {"enabled": enabled},
            )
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
        server_id: int | None = Query(default=None, gt=0),
        user_id: str = Depends(current_user_id),
    ) -> dict:
        # Session identifiers are opaque bearer-like references; generate
        # them with a CSPRNG rather than hashing predictable timestamps/user IDs.
        session_id = secrets.token_urlsafe(32)
        with database_connection() as db:
            db.execute("BEGIN IMMEDIATE")
            now = monotonic_user_time(db, user_id)
            subscribed = has_active_subscription(db, user_id, now)
            used_row = db.execute(
                "SELECT COALESCE(SUM(ended_at-started_at),0) AS used FROM sessions WHERE user_id=? AND ended_at IS NOT NULL AND free_access=1",
                (user_id,),
            ).fetchone()
            used_seconds = max(0, int(used_row["used"] or 0))
            if server_id is not None:
                server = db.execute(
                    "SELECT enabled FROM servers WHERE id=?", (server_id,)
                ).fetchone()
                if server is None or not server["enabled"]:
                    db.rollback()
                    raise HTTPException(status_code=404, detail="Server not found or disabled")
            active = db.execute(
                "SELECT id,started_at,free_access,last_heartbeat_at,server_id FROM sessions "
                "WHERE user_id=? AND ended_at IS NULL ORDER BY started_at DESC LIMIT 1",
                (user_id,),
            ).fetchone()
            # One live device session per account. Reclaim a crashed client only
            # after its heartbeat lease expires, closing its old accounting row.
            if active and server_id is not None and active["server_id"] != server_id:
                db.execute(
                    "UPDATE sessions SET ended_at=MAX(started_at,COALESCE(last_heartbeat_at,started_at),?) WHERE id=?",
                    (now, active["id"]),
                )
                active = None
                used_row = db.execute(
                    "SELECT COALESCE(SUM(ended_at-started_at),0) AS used FROM sessions "
                    "WHERE user_id=? AND ended_at IS NOT NULL AND free_access=1",
                    (user_id,),
                ).fetchone()
                used_seconds = max(0, int(used_row["used"] or 0))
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
                "INSERT INTO sessions(id,user_id,started_at,free_access,last_heartbeat_at,server_id) VALUES(?,?,?,?,?,?)",
                (session_id, user_id, now, 0 if subscribed else 1, now, server_id),
            )
            record_audit(
                db,
                user_id,
                "session.start",
                "session",
                {"server_id": server_id, "free_access": not subscribed},
            )
            db.commit()
        return {"session_id": session_id, "remaining_seconds": remaining}

    @app.post("/v1/sessions/{session_id}/heartbeat")
    def heartbeat(
        session_id: str,
        user_id: str = Depends(current_user_id),
    ) -> dict:
        if not valid_session_id(session_id):
            raise HTTPException(status_code=404, detail="Session not found")
        with database_connection() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT user_id,started_at,ended_at,free_access,last_heartbeat_at,server_id FROM sessions WHERE id=?",
                (session_id,),
            ).fetchone()
            if not row or row["user_id"] != user_id:
                db.rollback()
                raise HTTPException(status_code=404, detail="Session not found")
            if row["ended_at"] is not None:
                db.rollback()
                raise HTTPException(status_code=403, detail="Session is closed")
            now = max(
                int(time.time()),
                int(row["started_at"]),
                int(row["last_heartbeat_at"] or row["started_at"]),
            )
            last_seen = row["last_heartbeat_at"] or row["started_at"]
            if row["server_id"] is not None:
                server = db.execute(
                    "SELECT enabled FROM servers WHERE id=?", (row["server_id"],)
                ).fetchone()
                if server is None or not server["enabled"]:
                    db.execute(
                        "UPDATE sessions SET ended_at=MAX(started_at,COALESCE(last_heartbeat_at,started_at),?) WHERE id=?",
                        (now, session_id),
                    )
                    db.commit()
                    raise HTTPException(status_code=403, detail="Server is disabled")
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
        if not valid_session_id(session_id):
            raise HTTPException(status_code=404, detail="Active session not found")
        with database_connection() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute(
                "SELECT started_at,last_heartbeat_at FROM sessions "
                "WHERE id=? AND user_id=? AND ended_at IS NULL",
                (session_id, user_id),
            ).fetchone()
            if row is None:
                db.rollback()
                raise HTTPException(status_code=404, detail="Active session not found")
            now = max(
                int(time.time()),
                int(row["started_at"]),
                int(row["last_heartbeat_at"] or row["started_at"]),
            )
            db.execute(
                "UPDATE sessions SET ended_at=? WHERE id=? AND user_id=? AND ended_at IS NULL",
                (now, session_id, user_id),
            )
            record_audit(
                db,
                user_id,
                "session.stop",
                "session",
            )
            db.commit()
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
