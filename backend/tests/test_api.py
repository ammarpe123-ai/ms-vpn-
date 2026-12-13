import time
import sqlite3
from concurrent.futures import ThreadPoolExecutor

from fastapi.testclient import TestClient

from app.main import create_app


def client(tmp_path):
    app = create_app(
        tmp_path / "test.sqlite3",
        {"OWNER": "owner-secret", "ADMIN": "admin-secret", "USER": "user-secret"},
        {"user-secret": "test-user", "other-user-secret": "someone-else"},
    )
    return TestClient(app)


def headers(token="user-secret", user_id=None):
    # Identity is bound to the bearer token; client-supplied user IDs are ignored.
    return {"Authorization": f"Bearer {token}"}


def test_health_and_authentication(tmp_path):
    c = client(tmp_path)
    assert c.get("/health").json() == {"status": "ok"}
    assert c.get("/v1/servers").status_code == 401


def test_user_cannot_create_or_mutate_servers(tmp_path):
    c = client(tmp_path)
    payload = {
        "name": "Test edge",
        "protocol": "vless",
        "region": "test",
        "config": "secret-config",
        "is_free": True,
    }
    assert c.post("/v1/admin/servers", json=payload, headers=headers()).status_code == 403
    created = c.post(
        "/v1/admin/servers", json=payload, headers=headers("admin-secret")
    )
    assert created.status_code == 201
    server_id = created.json()["id"]
    assert c.patch(
        f"/v1/admin/servers/{server_id}/enabled?enabled=false",
        headers=headers(),
    ).status_code == 403
    listed = c.get("/v1/servers", headers=headers()).json()
    assert len(listed) == 1
    assert "config" not in listed[0]


def test_admin_can_disable_server(tmp_path):
    c = client(tmp_path)
    payload = {"name": "Edge", "protocol": "vless", "region": "EU", "config": "secret"}
    created = c.post("/v1/admin/servers", json=payload, headers=headers("owner-secret"))
    server_id = created.json()["id"]
    response = c.patch(
        f"/v1/admin/servers/{server_id}/enabled?enabled=false",
        headers=headers("owner-secret"),
    )
    assert response.status_code == 200
    assert c.get("/v1/servers", headers=headers()).json() == []


def test_free_session_is_server_timed_and_user_scoped(tmp_path):
    c = client(tmp_path)
    started = c.post("/v1/sessions/start", headers=headers())
    assert started.status_code == 200
    session_id = started.json()["session_id"]
    assert started.json()["remaining_seconds"] == 5400
    assert c.post(
        f"/v1/sessions/{session_id}/heartbeat",
        headers=headers("other-user-secret"),
    ).status_code == 404
    assert c.post(
        f"/v1/sessions/{session_id}/heartbeat", headers=headers()
    ).json()["active"] is True
    assert c.post(
        f"/v1/sessions/{session_id}/stop", headers=headers()
    ).json()["stopped"] is True
    assert c.post(
        f"/v1/sessions/{session_id}/heartbeat", headers=headers()
    ).status_code == 403


def test_config_is_separate_from_catalogue_and_requires_auth(tmp_path):
    c = client(tmp_path)
    payload = {
        "name": "Private edge",
        "protocol": "vless",
        "region": "EU",
        "config": '{"outbounds":[]}',
        "is_free": True,
    }
    created = c.post(
        "/v1/admin/servers", json=payload, headers=headers("admin-secret")
    )
    server_id = created.json()["id"]
    catalogue = c.get("/v1/servers", headers=headers()).json()
    assert "config" not in catalogue[0]
    assert c.get(f"/v1/servers/{server_id}/config").status_code == 401
    delivered = c.get(
        f"/v1/servers/{server_id}/config", headers=headers()
    )
    assert delivered.status_code == 200
    assert delivered.json()["config"] == payload["config"]


def test_shared_user_role_token_cannot_retrieve_free_server_config(tmp_path):
    app = create_app(
        tmp_path / "shared-user.sqlite3",
        {"OWNER": "owner-secret", "ADMIN": "admin-secret", "USER": "shared-user-secret"},
        {},
    )
    c = TestClient(app)
    created = c.post(
        "/v1/admin/servers",
        json={
            "name": "Free edge",
            "protocol": "vless",
            "region": "test",
            "config": '{"outbounds":[]}',
        },
        headers=headers("admin-secret"),
    )
    assert created.status_code == 201
    endpoint = f"/v1/servers/{created.json()['id']}/config"

    # A shared role credential may list public metadata but cannot fetch
    # a free server's private connection configuration.
    assert c.get("/v1/servers", headers=headers("shared-user-secret")).status_code == 200
    denied = c.get(endpoint, headers=headers("shared-user-secret"))
    assert denied.status_code == 403
    assert denied.json()["detail"] == "Individual customer account required"


def test_admin_panel_is_served(tmp_path):
    c = client(tmp_path)
    response = c.get("/admin/")
    assert response.status_code == 200
    assert "Customer VPN" in response.text


def test_free_allowance_is_cumulative_across_stopped_sessions(tmp_path):
    db_path = tmp_path / "test.sqlite3"
    app = create_app(
        db_path,
        {"OWNER": "owner-secret", "ADMIN": "admin-secret", "USER": "user-secret"},
        {"user-secret": "test-user", "other-user-secret": "someone-else"},
    )
    c = TestClient(app)
    first = c.post("/v1/sessions/start", headers=headers()).json()
    with sqlite3.connect(db_path) as db:
        db.execute(
            "UPDATE sessions SET started_at=? WHERE id=?",
            (int(time.time()) - 3000, first["session_id"]),
        )
    assert c.post(
        f"/v1/sessions/{first['session_id']}/stop", headers=headers()
    ).status_code == 200

    second = c.post("/v1/sessions/start", headers=headers())
    assert second.status_code == 200
    assert second.json()["remaining_seconds"] <= 2400
    assert second.json()["remaining_seconds"] >= 2398

    with sqlite3.connect(db_path) as db:
        db.execute(
            "UPDATE sessions SET started_at=? WHERE id=?",
            (int(time.time()) - 2405, second.json()["session_id"]),
        )
    expired = c.post(
        f"/v1/sessions/{second.json()['session_id']}/heartbeat",
        headers=headers(),
    )
    assert expired.status_code == 403


def test_account_cannot_open_two_concurrent_vpn_sessions(tmp_path):
    c = client(tmp_path)
    first = c.post("/v1/sessions/start", headers=headers())
    assert first.status_code == 200
    second = c.post("/v1/sessions/start", headers=headers())
    assert second.status_code == 409
    assert second.json()["detail"] == "An active VPN session already exists"


def test_concurrent_session_start_allows_only_one_lease(tmp_path):
    db_path = tmp_path / "concurrent-session.sqlite3"
    app = create_app(
        db_path,
        {"OWNER": "owner-secret", "ADMIN": "admin-secret", "USER": "user-secret"},
        {"user-secret": "test-user"},
    )
    # Two simultaneous reconnect attempts must not both obtain a live lease,
    # even though the Android client may race connect/disconnect work.
    with TestClient(app) as first_client, TestClient(app) as second_client:
        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(
                first_client.post, "/v1/sessions/start", headers=headers()
            )
            second = pool.submit(
                second_client.post, "/v1/sessions/start", headers=headers()
            )
            codes = sorted([first.result().status_code, second.result().status_code])

    assert codes == [200, 409]
    with sqlite3.connect(db_path) as db:
        active = db.execute(
            "SELECT COUNT(*) FROM sessions WHERE ended_at IS NULL"
        ).fetchone()[0]
    assert active == 1


def test_stale_session_lease_is_reclaimed_after_client_crash(tmp_path):
    db_path = tmp_path / "stale-session.sqlite3"
    c = TestClient(create_app(
        db_path,
        {"OWNER": "owner-secret", "ADMIN": "admin-secret", "USER": "user-secret"},
        {"user-secret": "test-user"},
    ))
    first = c.post("/v1/sessions/start", headers=headers()).json()
    with sqlite3.connect(db_path) as db:
        db.execute(
            "UPDATE sessions SET last_heartbeat_at=? WHERE id=?",
            (int(time.time()) - 180, first["session_id"]),
        )
    second = c.post("/v1/sessions/start", headers=headers())
    assert second.status_code == 200
    assert second.json()["session_id"] != first["session_id"]
    with sqlite3.connect(db_path) as db:
        ended_at = db.execute(
            "SELECT ended_at FROM sessions WHERE id=?",
            (first["session_id"],),
        ).fetchone()[0]
    assert ended_at is not None


def test_stale_free_session_time_is_counted_before_new_trial_is_granted(tmp_path):
    db_path = tmp_path / "stale-free-usage.sqlite3"
    c = TestClient(create_app(
        db_path,
        {"OWNER": "owner-secret", "ADMIN": "admin-secret", "USER": "user-secret"},
        {"user-secret": "test-user"},
    ))
    first = c.post("/v1/sessions/start", headers=headers()).json()
    with sqlite3.connect(db_path) as db:
        now = int(time.time())
        db.execute(
            "UPDATE sessions SET started_at=?, last_heartbeat_at=? WHERE id=?",
            (now - 5300, now - 180, first["session_id"]),
        )

    replacement = c.post("/v1/sessions/start", headers=headers())
    assert replacement.status_code == 200
    # The stale lease consumed almost all of the 90-minute cumulative quota.
    assert 90 <= replacement.json()["remaining_seconds"] <= 100
    with sqlite3.connect(db_path) as db:
        old_session = db.execute(
            "SELECT ended_at,free_access FROM sessions WHERE id=?",
            (first["session_id"],),
        ).fetchone()
    assert old_session[0] is not None
    assert old_session[1] == 1


def test_session_endpoints_require_individually_provisioned_user_token(tmp_path):
    c = client(tmp_path)
    assert c.post(
        "/v1/sessions/start",
        headers={"Authorization": "Bearer user-secret", "X-User-Id": "victim"},
    ).status_code == 200
    assert c.post(
        "/v1/sessions/start",
        headers={"Authorization": "Bearer unprovisioned", "X-User-Id": "test-user"},
    ).status_code == 401

def test_individually_provisioned_user_token_can_access_customer_endpoints(tmp_path):
    app = create_app(
        tmp_path / "isolated.sqlite3",
        {"OWNER": "owner-secret", "ADMIN": "admin-secret"},
        {"customer-only-token": "customer-42"},
    )
    c = TestClient(app)
    payload = {
        "name": "Customer edge",
        "protocol": "vless",
        "region": "EU",
        "config": '{"outbounds":[]}',
        "is_free": True,
    }
    created = c.post(
        "/v1/admin/servers", json=payload, headers=headers("admin-secret")
    )
    assert created.status_code == 201
    server_id = created.json()["id"]

    customer_headers = headers("customer-only-token")
    catalogue = c.get("/v1/servers", headers=customer_headers)
    assert catalogue.status_code == 200
    assert catalogue.json()[0]["id"] == server_id
    delivered = c.get(
        f"/v1/servers/{server_id}/config", headers=customer_headers
    )
    assert delivered.status_code == 200
    assert delivered.json()["config"] == payload["config"]
    assert c.post(
        "/v1/admin/servers", json=payload, headers=customer_headers
    ).status_code == 403
    assert c.post(
        "/v1/sessions/start", headers=customer_headers
    ).status_code == 200

def test_paid_server_config_requires_active_subscription(tmp_path):
    c = client(tmp_path)
    # This test specifically exercises a paid server; remove the default free share.
    allocation = c.put(
        "/v1/admin/allocation",
        json={"free_percent": 0},
        headers=headers("admin-secret"),
    )
    assert allocation.status_code == 200
    payload = {
        "name": "Paid edge",
        "protocol": "vless",
        "region": "EU",
        "config": '{"outbounds":[]}',
        "is_free": False,
    }
    created = c.post(
        "/v1/admin/servers", json=payload, headers=headers("admin-secret")
    )
    assert created.status_code == 201
    server_id = created.json()["id"]
    endpoint = f"/v1/servers/{server_id}/config"

    denied = c.get(endpoint, headers=headers())
    assert denied.status_code == 403
    assert denied.json()["detail"] == "Active subscription required"

    assert c.post(
        "/v1/admin/users/test-user/subscription",
        json={"active": True, "expires_at": int(time.time()) + 3600},
        headers=headers("admin-secret"),
    ).status_code == 200
    assert c.get(endpoint, headers=headers()).status_code == 200

    assert c.post(
        "/v1/admin/users/test-user/subscription",
        json={"active": True, "expires_at": int(time.time()) - 1},
        headers=headers("admin-secret"),
    ).status_code == 422

    assert c.post(
        "/v1/admin/users/test-user/subscription",
        json={"active": False, "expires_at": None},
        headers=headers("admin-secret"),
    ).status_code == 200
    assert c.get(endpoint, headers=headers()).status_code == 403


def test_user_cannot_grant_subscription(tmp_path):
    c = client(tmp_path)
    response = c.post(
        "/v1/admin/users/test-user/subscription",
        json={"active": True, "expires_at": None},
        headers=headers(),
    )
    assert response.status_code == 403


def test_active_subscription_bypasses_free_session_quota(tmp_path):
    db_path = tmp_path / "subscribed.sqlite3"
    c = TestClient(create_app(
        db_path,
        {"OWNER": "owner-secret", "ADMIN": "admin-secret", "USER": "user-secret"},
        {"user-secret": "test-user"},
    ))
    assert c.post(
        "/v1/admin/users/test-user/subscription",
        json={"active": True, "expires_at": int(time.time()) + 3600},
        headers=headers("admin-secret"),
    ).status_code == 200
    started = c.post("/v1/sessions/start", headers=headers())
    assert started.status_code == 200
    session_id = started.json()["session_id"]
    assert started.json()["remaining_seconds"] == 5400

    with sqlite3.connect(db_path) as db:
        db.execute(
            "UPDATE sessions SET started_at=? WHERE id=?",
            (int(time.time()) - 7200, session_id),
        )
    heartbeat = c.post(
        f"/v1/sessions/{session_id}/heartbeat", headers=headers()
    )
    assert heartbeat.status_code == 200
    assert heartbeat.json() == {"active": True, "remaining_seconds": 5400}


def test_subscription_expiry_closes_paid_session_on_heartbeat(tmp_path):
    db_path = tmp_path / "expired-subscription.sqlite3"
    c = TestClient(create_app(
        db_path,
        {"OWNER": "owner-secret", "ADMIN": "admin-secret", "USER": "user-secret"},
        {"user-secret": "test-user"},
    ))
    assert c.post(
        "/v1/admin/users/test-user/subscription",
        json={"active": True, "expires_at": int(time.time()) + 3600},
        headers=headers("admin-secret"),
    ).status_code == 200
    started = c.post("/v1/sessions/start", headers=headers()).json()
    with sqlite3.connect(db_path) as db:
        db.execute(
            "UPDATE user_subscriptions SET expires_at=? WHERE user_id=?",
            (int(time.time()) - 1, "test-user"),
        )
    response = c.post(
        f"/v1/sessions/{started['session_id']}/heartbeat", headers=headers()
    )
    assert response.status_code == 403
    assert response.json()["detail"] == "Subscription expired"


def test_active_free_session_upgrades_when_subscription_is_granted(tmp_path):
    db_path = tmp_path / "upgrade-session.sqlite3"
    c = TestClient(create_app(
        db_path,
        {"OWNER": "owner-secret", "ADMIN": "admin-secret", "USER": "user-secret"},
        {"user-secret": "test-user"},
    ))
    started = c.post("/v1/sessions/start", headers=headers()).json()
    with sqlite3.connect(db_path) as db:
        db.execute(
            "UPDATE sessions SET started_at=? WHERE id=?",
            (int(time.time()) - 5300, started["session_id"]),
        )
    grant = c.post(
        "/v1/admin/users/test-user/subscription",
        json={"active": True, "expires_at": int(time.time()) + 3600},
        headers=headers("admin-secret"),
    )
    assert grant.status_code == 200
    heartbeat = c.post(
        f"/v1/sessions/{started['session_id']}/heartbeat", headers=headers()
    )
    assert heartbeat.status_code == 200
    assert heartbeat.json() == {"active": True, "remaining_seconds": 5400}
    with sqlite3.connect(db_path) as db:
        free_access = db.execute(
            "SELECT free_access FROM sessions WHERE id=?",
            (started["session_id"],),
        ).fetchone()[0]
    assert free_access == 0



def create_test_server(c, index, enabled=True):
    response = c.post(
        "/v1/admin/servers",
        json={
            "name": f"Allocation edge {index}",
            "protocol": "vless",
            "region": "test",
            "config": '{"outbounds":[]}',
            "enabled": enabled,
        },
        headers=headers("admin-secret"),
    )
    assert response.status_code == 201
    return response.json()


def test_default_server_allocation_is_twenty_percent_with_minimum_one(tmp_path):
    c = client(tmp_path)
    one = create_test_server(c, 1)
    assert one["is_free"] is True

    for index in range(2, 6):
        create_test_server(c, index)

    servers = c.get("/v1/servers", headers=headers()).json()
    assert len(servers) == 5
    assert sum(1 for server in servers if server["is_free"]) == 1

    for index in range(6, 11):
        create_test_server(c, index)

    servers = c.get("/v1/servers", headers=headers()).json()
    assert sum(1 for server in servers if server["is_free"]) == 2


def test_admin_can_change_server_allocation_and_users_cannot(tmp_path):
    c = client(tmp_path)
    for index in range(1, 6):
        create_test_server(c, index)

    assert c.get("/v1/admin/allocation", headers=headers()).status_code == 403
    assert c.put(
        "/v1/admin/allocation",
        json={"free_percent": 100},
        headers=headers(),
    ).status_code == 403

    updated = c.put(
        "/v1/admin/allocation",
        json={"free_percent": 40},
        headers=headers("owner-secret"),
    )
    assert updated.status_code == 200
    assert updated.json() == {
        "total": 5, "free": 2, "paid": 3, "free_percent": 40
    }
    servers = c.get("/v1/servers", headers=headers()).json()
    assert sum(1 for server in servers if server["is_free"]) == 2


def test_server_allocation_recalculates_when_servers_are_disabled(tmp_path):
    c = client(tmp_path)
    created = [create_test_server(c, index) for index in range(1, 6)]
    assert sum(1 for server in created if server["is_free"]) == 1

    disabled = c.patch(
        f"/v1/admin/servers/{created[0]['id']}/enabled?enabled=false",
        headers=headers("admin-secret"),
    )
    assert disabled.status_code == 200
    active = c.get("/v1/servers", headers=headers()).json()
    assert len(active) == 4
    assert sum(1 for server in active if server["is_free"]) == 1


def test_server_allocation_validates_percentage_boundaries(tmp_path):
    c = client(tmp_path)
    for invalid in (-1, 101):
        response = c.put(
            "/v1/admin/allocation",
            json={"free_percent": invalid},
            headers=headers("admin-secret"),
        )
        assert response.status_code == 422

    for index in range(1, 4):
        create_test_server(c, index)
    zero = c.put(
        "/v1/admin/allocation",
        json={"free_percent": 0},
        headers=headers("admin-secret"),
    )
    assert zero.status_code == 200
    assert zero.json()["free"] == 0
    full = c.put(
        "/v1/admin/allocation",
        json={"free_percent": 100},
        headers=headers("admin-secret"),
    )
    assert full.status_code == 200
    assert full.json()["free"] == 3


def test_server_allocation_ignores_client_requested_free_flag(tmp_path):
    c = client(tmp_path)
    payload = {
        "name": "Client requested free",
        "protocol": "vless",
        "region": "test",
        "config": '{"outbounds":[]}',
        "is_free": False,
    }
    created = c.post(
        "/v1/admin/servers",
        json=payload,
        headers=headers("admin-secret"),
    )
    assert created.status_code == 201
    # Allocation policy, not the incoming is_free flag, determines classification.
    assert created.json()["is_free"] is True

def test_expired_session_lease_cannot_be_revived_by_late_heartbeat(tmp_path):
    db_path = tmp_path / "expired-heartbeat-lease.sqlite3"
    c = TestClient(create_app(
        db_path,
        {"OWNER": "owner-secret", "ADMIN": "admin-secret", "USER": "user-secret"},
        {"user-secret": "test-user"},
    ))
    started = c.post("/v1/sessions/start", headers=headers()).json()
    with sqlite3.connect(db_path) as db:
        db.execute(
            "UPDATE sessions SET last_heartbeat_at=? WHERE id=?",
            (int(time.time()) - 180, started["session_id"]),
        )

    response = c.post(
        f"/v1/sessions/{started['session_id']}/heartbeat",
        headers=headers(),
    )
    assert response.status_code == 403
    assert response.json()["detail"] == "Session lease expired"
    with sqlite3.connect(db_path) as db:
        ended_at = db.execute(
            "SELECT ended_at FROM sessions WHERE id=?",
            (started["session_id"],),
        ).fetchone()[0]
    assert ended_at is not None



def test_config_response_is_not_cacheable(tmp_path):
    c = client(tmp_path)
    created = create_test_server(c, 1)
    response = c.get(
        f"/v1/servers/{created['id']}/config", headers=headers()
    )
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"


def test_admin_can_list_disabled_servers_and_reenable(tmp_path):
    c = client(tmp_path)
    created = create_test_server(c, 1)
    server_id = created["id"]
    assert c.patch(
        f"/v1/admin/servers/{server_id}/enabled?enabled=false",
        headers=headers("admin-secret"),
    ).status_code == 200

    admin_list = c.get("/v1/admin/servers", headers=headers("admin-secret"))
    assert admin_list.status_code == 200
    row = next(server for server in admin_list.json() if server["id"] == server_id)
    assert row["enabled"] is False

    # Customers never see disabled servers through the public catalogue.
    assert c.get("/v1/servers", headers=headers()).json() == []
    # Only administrators may read the complete listing.
    assert c.get("/v1/admin/servers", headers=headers()).status_code == 403

    assert c.patch(
        f"/v1/admin/servers/{server_id}/enabled?enabled=true",
        headers=headers("admin-secret"),
    ).status_code == 200
    assert [server["id"] for server in c.get(
        "/v1/servers", headers=headers()
    ).json()] == [server_id]


def test_disabled_server_config_is_not_delivered(tmp_path):
    c = client(tmp_path)
    created = create_test_server(c, 1)
    server_id = created["id"]
    assert c.patch(
        f"/v1/admin/servers/{server_id}/enabled?enabled=false",
        headers=headers("admin-secret"),
    ).status_code == 200
    assert c.get(
        f"/v1/servers/{server_id}/config", headers=headers()
    ).status_code == 404
