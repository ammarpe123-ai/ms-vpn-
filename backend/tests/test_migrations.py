import sqlite3

from fastapi.testclient import TestClient

from app.main import create_app


def test_legacy_sessions_table_is_migrated_in_place(tmp_path):
    db_path = tmp_path / "legacy.sqlite3"
    with sqlite3.connect(db_path) as db:
        # Pre-heartbeat schema: no last_heartbeat_at and no server_id.
        db.executescript(
            """
            CREATE TABLE sessions (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                started_at INTEGER NOT NULL,
                ended_at INTEGER,
                free_access INTEGER NOT NULL DEFAULT 1
            );
            INSERT INTO sessions(id,user_id,started_at,ended_at,free_access)
                VALUES('legacy-session','customer-1',100,200,1);
            """
        )

    app = create_app(
        db_path,
        {"OWNER": "owner-secret", "ADMIN": "admin-secret", "USER": "catalogue-secret"},
        {"customer-secret": "customer-1"},
    )

    with sqlite3.connect(db_path) as db:
        columns = {row[1] for row in db.execute("PRAGMA table_info(sessions)")}
        assert {"last_heartbeat_at", "server_id"} <= columns
        row = db.execute(
            "SELECT id,started_at,ended_at,last_heartbeat_at,server_id "
            "FROM sessions WHERE id='legacy-session'"
        ).fetchone()
        assert row == ("legacy-session", 100, 200, None, None)
        version = db.execute(
            "SELECT meta_value FROM schema_meta WHERE meta_key='schema_version'"
        ).fetchone()
        assert version == ("2",)

    client = TestClient(app)
    response = client.get("/health/ready")
    assert response.status_code == 200
    assert response.json() == {"status": "ready", "database": "ok", "schema_version": 2}
