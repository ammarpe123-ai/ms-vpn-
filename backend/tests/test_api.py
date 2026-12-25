import hashlib
import json
import sqlite3
import time

import pytest

from fastapi.testclient import TestClient

from app.main import create_app


def managed_config(outbound: dict) -> str:
    # Keep fixtures close to runnable sing-box nodes, not just security-policy stubs.
    node = dict(outbound)
    node.setdefault("server", "203.0.113.1")
    node.setdefault("server_port", 443)
    if node["type"] in {"vless", "vmess"}:
        node.setdefault("uuid", "11111111-1111-4111-8111-111111111111")
    if node["type"] in {"trojan", "shadowsocks"}:
        node.setdefault("password", "test-only-password")
    tls = node.get("tls")
    if isinstance(tls, dict):
        tls = dict(tls)
        if tls.get("reality", {}).get("enabled") is True:
            reality = dict(tls["reality"])
            reality.setdefault("public_key", "A" * 43)
            reality.setdefault("short_id", "")
            tls["reality"] = reality
        node["tls"] = tls
    return json.dumps(
        {
            "inbounds": [
                {
                    "type": "tun",
                    "tag": "tun-in",
                    "address": ["172.19.0.1/30"],
                    "auto_route": True,
                }
            ],
            "outbounds": [node],
            "route": {"final": node["tag"]},
            "dns": {
                "servers": [
                    {
                        "type": "https",
                        "tag": "remote",
                        "server": "1.1.1.1",
                        "detour": node["tag"],
                    }
                ],
                "final": "remote",
            },
        }
    )


SECURE_CONFIG = managed_config(
    {"type": "vless", "tag": "proxy", "tls": {"enabled": True}}
)


def client(tmp_path):
    app = create_app(
        tmp_path / "test.sqlite3",
        {"OWNER": "owner-secret", "ADMIN": "admin-secret", "USER": "catalogue-user-secret"},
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


def test_connectivity_probe_requires_auth_and_returns_minimal_body(tmp_path):
    c = client(tmp_path)
    # The probe endpoint is authenticated like the rest of the API.
    assert c.get("/v1/connectivity/probe").status_code == 401
    assert c.get(
        "/v1/connectivity/probe", headers=headers("not-a-real-token")
    ).status_code == 401

    response = c.get("/v1/connectivity/probe", headers=headers())
    assert response.status_code == 200
    # Exactly one non-sensitive field: no config, session, or identity data.
    assert response.json() == {"reachable": True}

    # Administrator credentials may also reach the liveness endpoint.
    assert c.get(
        "/v1/connectivity/probe", headers=headers("admin-secret")
    ).json() == {"reachable": True}


def test_egress_probe_requires_auth_and_echoes_only_nonce_and_source(tmp_path):
    c = client(tmp_path)
    assert c.get("/v1/connectivity/egress?nonce=abc123").status_code == 401
    assert c.get(
        "/v1/connectivity/egress?nonce=abc123",
        headers=headers("not-a-real-token"),
    ).status_code == 401

    response = c.get("/v1/connectivity/egress?nonce=abc123", headers=headers())
    assert response.status_code == 200
    # Exactly the correlation value and the observed source address.
    assert response.json() == {"nonce": "abc123", "observed_ip": "testclient"}


def test_egress_probe_rejects_missing_or_malformed_nonce(tmp_path):
    c = client(tmp_path)
    assert c.get("/v1/connectivity/egress", headers=headers()).status_code == 422
    assert c.get("/v1/connectivity/egress?nonce=", headers=headers()).status_code == 422
    for bad in ("has space", "semi;colon", "a" * 65, "sla/sh", "quo\"te"):
        assert c.get(
            "/v1/connectivity/egress", params={"nonce": bad}, headers=headers()
        ).status_code == 422


def test_egress_probe_ignores_spoofable_forwarded_header_by_default(tmp_path):
    c = client(tmp_path)
    response = c.get(
        "/v1/connectivity/egress?nonce=abc123",
        headers={**headers(), "X-Forwarded-For": "203.0.113.9"},
    )
    assert response.json()["observed_ip"] == "testclient"


def test_egress_probe_uses_forwarded_address_only_for_configured_proxy_hops(tmp_path):
    app = create_app(
        tmp_path / "proxy.sqlite3",
        {"OWNER": "owner-secret", "ADMIN": "admin-secret", "USER": "catalogue-user-secret"},
        {"user-secret": "test-user"},
        trusted_proxy_hops=1,
    )
    c = TestClient(app)
    response = c.get(
        "/v1/connectivity/egress?nonce=abc123",
        headers={**headers(), "X-Forwarded-For": "203.0.113.9, 10.0.0.7"},
    )
    # The right-most entry is the address appended by the single trusted proxy.
    assert response.json()["observed_ip"] == "10.0.0.7"


def test_user_cannot_create_or_mutate_servers(tmp_path):
    c = client(tmp_path)
    payload = {
        "name": "Test edge",
        "protocol": "vless",
        "region": "test",
        "config": SECURE_CONFIG,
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
    payload = {"name": "Edge", "protocol": "vless", "region": "EU", "config": SECURE_CONFIG}
    created = c.post("/v1/admin/servers", json=payload, headers=headers("owner-secret"))
    server_id = created.json()["id"]
    response = c.patch(
        f"/v1/admin/servers/{server_id}/enabled?enabled=false",
        headers=headers("owner-secret"),
    )
    assert response.status_code == 200
    assert c.get("/v1/servers", headers=headers()).json() == []
    # Disabled servers must not continue serving their private connection config.
    assert c.get(
        f"/v1/servers/{server_id}/config", headers=headers()
    ).status_code == 404


def managed_server_payload(config: str) -> dict:
    # Keep the label aligned with the fixture's proxy outbound so each test
    # exercises the intended policy instead of the label/outbound cross-check.
    protocol = "vless"
    try:
        parsed = json.loads(config)
        outbounds = parsed.get("outbounds") if isinstance(parsed, dict) else None
        if isinstance(outbounds, list):
            for outbound in outbounds:
                if (
                    isinstance(outbound, dict)
                    and isinstance(outbound.get("type"), str)
                    and outbound["type"].lower() != "direct"
                ):
                    protocol = outbound["type"].lower()
                    break
    except (TypeError, ValueError):
        pass
    return {"name": "Edge", "protocol": protocol, "region": "EU", "config": config}


def test_admin_rejects_plaintext_managed_configs(tmp_path):
    c = client(tmp_path)
    plaintext_configs = [
        json.dumps({"outbounds": [{"type": "vless", "tag": "proxy"}]}),
        json.dumps({"outbounds": [{"type": "vless", "tag": "proxy", "tls": {"enabled": False}}]}),
        json.dumps({"outbounds": [{"type": "trojan", "tag": "proxy"}]}),
        json.dumps({"outbounds": [{"type": "vmess", "tag": "proxy", "security": "none"}]}),
        json.dumps({"outbounds": [{"type": "vmess", "tag": "proxy", "security": "zero"}]}),
        "vless://11111111-1111-4111-8111-111111111111@edge.example:443?security=none",
        "vless://11111111-1111-4111-8111-111111111111@edge.example:443?type=ws",
    ]
    for config in plaintext_configs:
        response = c.post(
            "/v1/admin/servers",
            json=managed_server_payload(config),
            headers=headers("admin-secret"),
        )
        assert response.status_code == 422, config
        # The rejection must not echo the submitted configuration.
        assert config not in response.text
    assert c.get("/v1/servers", headers=headers()).json() == []


def test_admin_rejects_secure_share_links_and_non_tun_configs(tmp_path):
    c = client(tmp_path)
    unsupported_configs = [
        "vless://11111111-1111-4111-8111-111111111111@edge.example:443?security=tls&sni=edge.example",
        json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "proxy", "tls": {"enabled": True}}
                ],
                "route": {"final": "proxy"},
            }
        ),
    ]
    for config in unsupported_configs:
        response = c.post(
            "/v1/admin/servers",
            json=managed_server_payload(config),
            headers=headers("admin-secret"),
        )
        assert response.status_code == 422, config
        assert config not in response.text


def test_admin_accepts_encrypted_managed_configs(tmp_path):
    c = client(tmp_path)
    secure_configs = [
        managed_config({"type": "vless", "tag": "proxy", "tls": {"enabled": True}}),
        managed_config({
            "type": "vless", "tag": "proxy",
            "tls": {"enabled": True, "reality": {"enabled": True}},
        }),
        managed_config({"type": "trojan", "tag": "proxy", "tls": {"enabled": True}}),
        managed_config({"type": "vmess", "tag": "proxy"}),
        managed_config({
            "type": "vmess", "tag": "proxy", "security": "none",
            "tls": {"enabled": True},
        }),
        managed_config({
            "type": "shadowsocks", "tag": "proxy", "method": "aes-128-gcm",
        }),
    ]
    for config in secure_configs:
        response = c.post(
            "/v1/admin/servers",
            json=managed_server_payload(config),
            headers=headers("admin-secret"),
        )
        assert response.status_code == 201, config


def test_admin_rejects_managed_configs_outside_supported_protocol_scope(tmp_path):
    c = client(tmp_path)
    unsupported = managed_config({"type": "socks", "tag": "proxy", "tls": {"enabled": True}})
    response = c.post(
        "/v1/admin/servers",
        json=managed_server_payload(unsupported),
        headers=headers("admin-secret"),
    )
    assert response.status_code == 422


def test_admin_accepts_trojan_password_without_uuid(tmp_path):
    c = client(tmp_path)
    config = managed_config({
        "type": "trojan",
        "tag": "proxy",
        "password": "trojan-test-secret",
        "tls": {"enabled": True},
    })
    outbound = json.loads(config)["outbounds"][0]
    assert "uuid" not in outbound
    response = c.post(
        "/v1/admin/servers",
        json=managed_server_payload(config),
        headers=headers("admin-secret"),
    )
    assert response.status_code == 201, response.text


def test_admin_rejects_trojan_without_password_when_other_fields_are_valid(tmp_path):
    c = client(tmp_path)
    outbound = {
        "type": "trojan",
        "tag": "proxy",
        "server": "203.0.113.1",
        "server_port": 443,
        "tls": {"enabled": True},
    }
    config_data = json.loads(managed_config(outbound))
    del config_data["outbounds"][0]["password"]
    config = json.dumps(config_data)
    response = c.post(
        "/v1/admin/servers",
        json=managed_server_payload(config),
        headers=headers("admin-secret"),
    )
    assert response.status_code == 422
    assert "password" in response.text.lower()


def test_admin_rejects_incomplete_reality_key_and_short_id(tmp_path):
    c = client(tmp_path)
    invalid_outbounds = [
        {
            "type": "vless", "tag": "proxy",
            "tls": {"enabled": True, "reality": {"enabled": True, "public_key": "not-base64!"}},
        },
        {
            "type": "vless", "tag": "proxy",
            "tls": {"enabled": True, "reality": {"enabled": True, "public_key": "A" * 42}},
        },
        {
            "type": "vless", "tag": "proxy",
            "tls": {"enabled": True, "reality": {
                "enabled": True, "public_key": "A" * 43, "short_id": "xyz123",
            }},
        },
        {
            "type": "vless", "tag": "proxy",
            "tls": {"enabled": True, "reality": {
                "enabled": True, "public_key": "A" * 43, "short_id": "0123456789abcdef0",
            }},
        },
    ]
    for outbound in invalid_outbounds:
        config = managed_config(outbound)
        response = c.post(
            "/v1/admin/servers",
            json=managed_server_payload(config),
            headers=headers("admin-secret"),
        )
        assert response.status_code == 422, config


def test_admin_accepts_reality_key_with_optional_or_valid_short_id(tmp_path):
    c = client(tmp_path)
    for reality in (
        {"enabled": True, "public_key": "A" * 43},
        {"enabled": True, "public_key": "A" * 43, "short_id": ""},
        {"enabled": True, "public_key": "A" * 43, "short_id": "0123456789abcdef"},
    ):
        config = managed_config({
            "type": "vless", "tag": "proxy",
            "tls": {"enabled": True, "reality": reality},
        })
        response = c.post(
            "/v1/admin/servers",
            json=managed_server_payload(config),
            headers=headers("admin-secret"),
        )
        assert response.status_code == 201, response.text


def test_admin_rejects_incomplete_vmess_and_shadowsocks_fields(tmp_path):
    c = client(tmp_path)
    vmess = json.loads(managed_config({"type": "vmess", "tag": "proxy"}))
    del vmess["outbounds"][0]["uuid"]
    shadowsocks = json.loads(
        managed_config({"type": "shadowsocks", "tag": "proxy", "method": "aes-128-gcm"})
    )
    del shadowsocks["outbounds"][0]["method"]

    for incomplete in (vmess, shadowsocks):
        config = json.dumps(incomplete)
        response = c.post(
            "/v1/admin/servers",
            json=managed_server_payload(config),
            headers=headers("admin-secret"),
        )
        assert response.status_code == 422
        assert config not in response.text


def test_secure_managed_config_is_delivered(tmp_path):
    c = client(tmp_path)
    config = SECURE_CONFIG
    created = c.post(
        "/v1/admin/servers",
        json=managed_server_payload(config),
        headers=headers("admin-secret"),
    )
    assert created.status_code == 201
    delivered = c.get(
        f"/v1/servers/{created.json()['id']}/config",
        headers=headers(),
    )
    assert delivered.status_code == 200
    assert delivered.json()["config"] == config


def test_config_retrieval_refuses_legacy_secure_config_without_tun(tmp_path):
    db_path = tmp_path / "legacy-no-tun.sqlite3"
    c = TestClient(create_app(
        db_path,
        {"OWNER": "owner-secret", "ADMIN": "admin-secret", "USER": "catalogue-user-secret"},
        {"user-secret": "test-user"},
    ))
    created = c.post(
        "/v1/admin/servers",
        json=managed_server_payload(SECURE_CONFIG),
        headers=headers("admin-secret"),
    )
    server_id = created.json()["id"]
    legacy_config = json.dumps(
        {
            "outbounds": [
                {"type": "vless", "tag": "proxy", "tls": {"enabled": True}}
            ],
            "route": {"final": "proxy"},
        }
    )
    with sqlite3.connect(db_path) as db:
        db.execute(
            "UPDATE servers SET config=? WHERE id=?", (legacy_config, server_id)
        )

    response = c.get(f"/v1/servers/{server_id}/config", headers=headers())
    assert response.status_code == 422
    assert legacy_config not in response.text


def test_admin_rejects_ambiguous_duplicate_key_managed_config(tmp_path):
    c = client(tmp_path)
    config = '{"outbounds":[{"type":"vless","tls":{"enabled":false},"tls":{"enabled":true}}]}'
    response = c.post(
        "/v1/admin/servers",
        json=managed_server_payload(config),
        headers=headers("admin-secret"),
    )
    assert response.status_code == 422


def test_config_retrieval_refuses_legacy_plaintext_row(tmp_path):
    db_path = tmp_path / "legacy-plaintext.sqlite3"
    c = TestClient(create_app(
        db_path,
        {"OWNER": "owner-secret", "ADMIN": "admin-secret", "USER": "catalogue-user-secret"},
        {"user-secret": "test-user"},
    ))
    secure = managed_config({"type": "vless", "tag": "proxy", "tls": {"enabled": True}})
    created = c.post(
        "/v1/admin/servers",
        json=managed_server_payload(secure),
        headers=headers("admin-secret"),
    )
    assert created.status_code == 201, created.text
    server_id = created.json()["id"]
    plaintext = json.dumps({"outbounds": [{"type": "vless", "tag": "proxy"}]})
    with sqlite3.connect(db_path) as db:
        db.execute("UPDATE servers SET config=? WHERE id=?", (plaintext, server_id))

    response = c.get(f"/v1/servers/{server_id}/config", headers=headers())
    assert response.status_code == 422
    assert plaintext not in response.text


def test_free_session_is_server_timed_and_user_scoped(tmp_path):
    c = client(tmp_path)
    started = c.post("/v1/sessions/start", headers=headers())
    assert started.status_code == 200
    session_id = started.json()["session_id"]
    # 32 random bytes encoded URL-safe; not a timestamp-derived identifier.
    assert len(session_id) >= 40
    assert all(ch.isalnum() or ch in "-_" for ch in session_id)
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
        "config": SECURE_CONFIG,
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
            "config": SECURE_CONFIG,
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
    assert "MS VPN" in response.text


def test_free_allowance_is_cumulative_across_stopped_sessions(tmp_path):
    db_path = tmp_path / "test.sqlite3"
    app = create_app(
        db_path,
        {"OWNER": "owner-secret", "ADMIN": "admin-secret", "USER": "catalogue-user-secret"},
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


def test_server_clock_rollback_cannot_reduce_session_accounting(tmp_path, monkeypatch):
    db_path = tmp_path / "clock-rollback.sqlite3"
    c = TestClient(create_app(
        db_path,
        {"OWNER": "owner-secret", "ADMIN": "admin-secret", "USER": "catalogue-user-secret"},
        {"user-secret": "test-user"},
    ))
    started_at = 2_000_000_000
    monkeypatch.setattr("app.main.time.time", lambda: started_at)
    started = c.post("/v1/sessions/start", headers=headers()).json()
    session_id = started["session_id"]

    # A backwards wall-clock adjustment must not make the session appear
    # younger or write an end timestamp before its start timestamp.
    monkeypatch.setattr("app.main.time.time", lambda: started_at - 900)
    heartbeat = c.post(
        f"/v1/sessions/{session_id}/heartbeat", headers=headers()
    )
    assert heartbeat.status_code == 200
    assert heartbeat.json()["remaining_seconds"] == 5400

    stopped = c.post(f"/v1/sessions/{session_id}/stop", headers=headers())
    assert stopped.status_code == 200
    with sqlite3.connect(db_path) as db:
        row = db.execute(
            "SELECT started_at,ended_at,last_heartbeat_at FROM sessions WHERE id=?",
            (session_id,),
        ).fetchone()
    assert row[1] >= row[0]
    assert row[1] >= row[2]


def test_account_cannot_open_two_concurrent_vpn_sessions(tmp_path):
    c = client(tmp_path)
    first = c.post("/v1/sessions/start", headers=headers())
    assert first.status_code == 200
    second = c.post("/v1/sessions/start", headers=headers())
    assert second.status_code == 409
    assert second.json()["detail"] == "An active VPN session already exists"


def test_stale_session_lease_is_reclaimed_after_client_crash(tmp_path):
    db_path = tmp_path / "stale-session.sqlite3"
    c = TestClient(create_app(
        db_path,
        {"OWNER": "owner-secret", "ADMIN": "admin-secret", "USER": "catalogue-user-secret"},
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
        {"OWNER": "owner-secret", "ADMIN": "admin-secret", "USER": "catalogue-user-secret"},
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
        "config": SECURE_CONFIG,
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
        "config": SECURE_CONFIG,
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
        {"OWNER": "owner-secret", "ADMIN": "admin-secret", "USER": "catalogue-user-secret"},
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
        {"OWNER": "owner-secret", "ADMIN": "admin-secret", "USER": "catalogue-user-secret"},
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
        {"OWNER": "owner-secret", "ADMIN": "admin-secret", "USER": "catalogue-user-secret"},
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
            "config": SECURE_CONFIG,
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

    admin_servers = c.get("/v1/admin/servers", headers=headers("admin-secret"))
    assert admin_servers.status_code == 200
    disabled_row = next(row for row in admin_servers.json() if row["id"] == created[0]["id"])
    assert disabled_row["enabled"] is False

    reenabled = c.patch(
        f"/v1/admin/servers/{created[0]['id']}/enabled?enabled=true",
        headers=headers("admin-secret"),
    )
    assert reenabled.status_code == 200
    assert len(c.get("/v1/servers", headers=headers()).json()) == 5


def test_disabling_server_closes_its_active_customer_session(tmp_path):
    c = client(tmp_path)
    server = create_test_server(c, 1)
    started = c.post(
        f"/v1/sessions/start?server_id={server['id']}", headers=headers()
    )
    assert started.status_code == 200
    session_id = started.json()["session_id"]

    disabled = c.patch(
        f"/v1/admin/servers/{server['id']}/enabled?enabled=false",
        headers=headers("admin-secret"),
    )
    assert disabled.status_code == 200

    heartbeat = c.post(
        f"/v1/sessions/{session_id}/heartbeat", headers=headers()
    )
    assert heartbeat.status_code == 403
    assert heartbeat.json()["detail"] == "Session is closed"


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
        "config": SECURE_CONFIG,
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
        {"OWNER": "owner-secret", "ADMIN": "admin-secret", "USER": "catalogue-user-secret"},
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



def test_explicit_empty_token_maps_disable_environment_fallback(tmp_path, monkeypatch):
    monkeypatch.setenv("OWNER_TOKEN", "environment-owner-secret")
    monkeypatch.setenv("USER_TOKENS_JSON", '{"environment-user-secret":"env-user"}')

    # An explicit empty mapping is a deliberate deny-all configuration;
    # environment credentials must only be loaded when the argument is None.
    c = TestClient(create_app(tmp_path / "empty-auth.sqlite3", {}, {}))
    assert c.get(
        "/v1/servers", headers=headers("environment-owner-secret")
    ).status_code == 401
    assert c.post(
        "/v1/sessions/start", headers=headers("environment-user-secret")
    ).status_code == 401


def test_duplicate_role_tokens_fail_closed(tmp_path):
    with pytest.raises(ValueError, match="Administrator role tokens must be unique"):
        create_app(
            tmp_path / "duplicate-role.sqlite3",
            {"OWNER": "same-secret", "ADMIN": "same-secret", "USER": ""},
            {},
        )


def test_customer_token_cannot_overlap_with_role_token(tmp_path):
    with pytest.raises(ValueError, match="Role tokens and customer tokens must be distinct"):
        create_app(
            tmp_path / "overlap.sqlite3",
            {"OWNER": "owner-secret", "ADMIN": "admin-secret", "USER": ""},
            {"owner-secret": "customer-42"},
        )


def test_session_endpoints_reject_malformed_session_ids(tmp_path):
    c = client(tmp_path)
    malformed = "not-a-valid-session-id"
    heartbeat = c.post(
        f"/v1/sessions/{malformed}/heartbeat", headers=headers()
    )
    stop = c.post(
        f"/v1/sessions/{malformed}/stop", headers=headers()
    )
    assert heartbeat.status_code == 404
    assert heartbeat.json()["detail"] == "Session not found"
    assert stop.status_code == 404
    assert stop.json()["detail"] == "Active session not found"


def test_session_endpoints_accept_legacy_session_id_format(tmp_path):
    # Existing persisted sessions used lowercase SHA-256 hexadecimal IDs.
    db_path = tmp_path / "legacy-session.sqlite3"
    c = TestClient(create_app(
        db_path,
        {"OWNER": "owner-secret", "ADMIN": "admin-secret", "USER": "catalogue-user-secret"},
        {"user-secret": "test-user"},
    ))
    legacy_id = "a" * 64
    with sqlite3.connect(db_path) as db:
        db.execute(
            "INSERT INTO sessions(id,user_id,started_at,free_access,last_heartbeat_at) "
            "VALUES(?,?,?,?,?)",
            (legacy_id, "test-user", int(time.time()), 1, int(time.time())),
        )
    assert c.post(
        f"/v1/sessions/{legacy_id}/heartbeat", headers=headers()
    ).status_code == 200
    assert c.post(
        f"/v1/sessions/{legacy_id}/stop", headers=headers()
    ).status_code == 200


def tun_config(dns=None) -> str:
    config = {
        "inbounds": [
            {
                "type": "tun",
                "tag": "tun-in",
                "address": ["172.19.0.1/30"],
                "auto_route": True,
                "strict_route": True,
                "stack": "system",
            }
        ],
        "outbounds": [
            {
                "type": "vless",
                "tag": "proxy",
                "server": "203.0.113.1",
                "server_port": 443,
                "uuid": "11111111-1111-4111-8111-111111111111",
                "tls": {"enabled": True},
            },
            {"type": "direct", "tag": "direct"},
        ],
        "route": {"final": "proxy"},
    }
    if dns is not None:
        config["dns"] = dns
    return json.dumps(config)


def test_managed_server_rejects_block_default_and_protocol_label_mismatch(tmp_path):
    c = client(tmp_path)
    block_config = json.dumps({
        "inbounds": [{
            "type": "tun", "tag": "tun-in", "address": ["172.19.0.1/30"],
            "auto_route": True,
        }],
        "outbounds": [
            {"type": "vless", "tag": "proxy", "server": "203.0.113.1",
             "server_port": 443, "uuid": "11111111-1111-4111-8111-111111111111",
             "tls": {"enabled": True}},
            {"type": "block", "tag": "block"},
        ],
        "route": {"final": "block"},
        "dns": {
            "servers": [{"type": "https", "tag": "remote", "server": "1.1.1.1",
                         "detour": "proxy"}],
            "final": "remote",
        },
    })
    blocked = c.post(
        "/v1/admin/servers",
        json={"name": "Blocked", "protocol": "vless", "region": "test",
              "config": block_config, "enabled": True},
        headers=headers("admin-secret"),
    )
    assert blocked.status_code == 422

    mismatch = c.post(
        "/v1/admin/servers",
        json={"name": "Mismatch", "protocol": "trojan", "region": "test",
              "config": tun_config(), "enabled": True},
        headers=headers("admin-secret"),
    )
    assert mismatch.status_code == 422
    assert "protocol label" in mismatch.json()["detail"].lower()


def test_admin_rejects_tun_config_without_secure_dns(tmp_path):
    c = client(tmp_path)
    insecure_configs = [
        tun_config(),
        tun_config(
            {
                "servers": [{"type": "local", "tag": "dns"}],
                "final": "dns",
            }
        ),
        tun_config(
            {
                "servers": [
                    {"type": "udp", "tag": "dns", "server": "1.1.1.1"}
                ],
                "final": "dns",
            }
        ),
    ]
    for config in insecure_configs:
        response = c.post(
            "/v1/admin/servers",
            json=managed_server_payload(config),
            headers=headers("admin-secret"),
        )
        assert response.status_code == 422, config
        assert config not in response.text


def test_admin_accepts_tun_config_with_secure_dns(tmp_path):
    c = client(tmp_path)
    config = tun_config(
        {
            "servers": [
                {
                    "type": "https",
                    "tag": "dns",
                    "server": "1.1.1.1",
                    "detour": "proxy",
                }
            ],
            "final": "dns",
        }
    )
    created = c.post(
        "/v1/admin/servers",
        json=managed_server_payload(config),
        headers=headers("admin-secret"),
    )
    assert created.status_code == 201
    delivered = c.get(
        f"/v1/servers/{created.json()['id']}/config",
        headers=headers(),
    )
    assert delivered.status_code == 200
    assert delivered.json()["config"] == config


def test_config_retrieval_refuses_legacy_tun_row_without_secure_dns(tmp_path):
    db_path = tmp_path / "legacy-dns.sqlite3"
    c = TestClient(create_app(
        db_path,
        {"OWNER": "owner-secret", "ADMIN": "admin-secret", "USER": "catalogue-user-secret"},
        {"user-secret": "test-user"},
    ))
    secure = tun_config(
        {
            "servers": [
                {
                    "type": "https",
                    "tag": "dns",
                    "server": "1.1.1.1",
                    "detour": "proxy",
                }
            ],
            "final": "dns",
        }
    )
    created = c.post(
        "/v1/admin/servers",
        json=managed_server_payload(secure),
        headers=headers("admin-secret"),
    )
    server_id = created.json()["id"]
    insecure = tun_config()
    with sqlite3.connect(db_path) as db:
        db.execute("UPDATE servers SET config=? WHERE id=?", (insecure, server_id))

    response = c.get(f"/v1/servers/{server_id}/config", headers=headers())
    assert response.status_code == 422
    assert insecure not in response.text

def test_config_response_is_not_cacheable(tmp_path):
    c = client(tmp_path)
    created = c.post(
        "/v1/admin/servers",
        json=managed_server_payload(SECURE_CONFIG),
        headers=headers("admin-secret"),
    )
    assert created.status_code == 201, created.text

    response = c.get(
        f"/v1/servers/{created.json()['id']}/config",
        # Newly-created managed servers are paid by default; admin inspection
        # is allowed without manufacturing a customer subscription fixture.
        headers=headers("admin-secret"),
    )
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["pragma"] == "no-cache"

def test_admin_can_list_disabled_servers_and_reenable(tmp_path):
    c = client(tmp_path)
    created = c.post(
        "/v1/admin/servers",
        json=managed_server_payload(SECURE_CONFIG),
        headers=headers("admin-secret"),
    )
    assert created.status_code == 201, created.text
    server_id = created.json()["id"]

    disabled = c.patch(
        f"/v1/admin/servers/{server_id}/enabled?enabled=false",
        headers=headers("admin-secret"),
    )
    assert disabled.status_code == 200

    admin_list = c.get("/v1/admin/servers", headers=headers("admin-secret"))
    assert admin_list.status_code == 200
    server = next(item for item in admin_list.json() if item["id"] == server_id)
    assert server["enabled"] is False
    assert "config" not in server

    # Disabled servers are hidden from customers, and the admin list is protected.
    assert c.get("/v1/servers", headers=headers()).json() == []
    assert c.get("/v1/admin/servers", headers=headers()).status_code == 403

    enabled = c.patch(
        f"/v1/admin/servers/{server_id}/enabled?enabled=true",
        headers=headers("admin-secret"),
    )
    assert enabled.status_code == 200
    assert [item["id"] for item in c.get("/v1/servers", headers=headers()).json()] == [server_id]


def test_account_status_requires_an_individual_customer_token(tmp_path):
    c = client(tmp_path)
    assert c.get("/v1/account/status").status_code == 401
    # A shared catalogue credential is not an account identity.
    assert c.get(
        "/v1/account/status", headers=headers("catalogue-user-secret")
    ).status_code == 401
    assert c.get(
        "/v1/account/status", headers=headers("not-a-real-token")
    ).status_code == 401


def test_account_status_reports_free_allowance_and_no_cache(tmp_path):
    c = client(tmp_path)
    response = c.get("/v1/account/status", headers=headers())
    assert response.status_code == 200
    body = response.json()
    assert body["subscription_active"] is False
    assert body["subscription_expires_at"] is None
    assert body["free_limit_seconds"] == 5400
    assert body["free_seconds_remaining"] == 5400
    assert body["active_session"] is False
    assert body["remaining_seconds"] == 5400
    assert abs(body["server_time"] - int(time.time())) <= 5
    assert response.headers["cache-control"] == "no-store"
    # The response must not echo the bearer token or any configuration.
    assert "user-secret" not in response.text
    assert "config" not in body


def test_account_status_reflects_consumed_free_time(tmp_path):
    db_path = tmp_path / "account-usage.sqlite3"
    c = TestClient(create_app(
        db_path,
        {"OWNER": "owner-secret", "ADMIN": "admin-secret", "USER": "catalogue-user-secret"},
        {"user-secret": "test-user"},
    ))
    started = c.post("/v1/sessions/start", headers=headers())
    assert started.status_code == 200
    session_id = started.json()["session_id"]
    with sqlite3.connect(db_path) as db:
        db.execute(
            "UPDATE sessions SET started_at=? WHERE id=?",
            (int(time.time()) - 600, session_id),
        )

    live = c.get("/v1/account/status", headers=headers())
    assert live.status_code == 200
    assert live.json()["active_session"] is True
    assert 4795 <= live.json()["free_seconds_remaining"] <= 4800
    assert 4795 <= live.json()["remaining_seconds"] <= 4800

    assert c.post(
        f"/v1/sessions/{session_id}/stop", headers=headers()
    ).status_code == 200
    stopped = c.get("/v1/account/status", headers=headers()).json()
    assert stopped["active_session"] is False
    assert 4795 <= stopped["free_seconds_remaining"] <= 4800


def test_account_status_reports_active_subscription_expiry(tmp_path):
    c = client(tmp_path)
    expiry = int(time.time()) + 3600
    assert c.post(
        "/v1/admin/users/test-user/subscription",
        json={"active": True, "expires_at": expiry},
        headers=headers("admin-secret"),
    ).status_code == 200

    body = c.get("/v1/account/status", headers=headers()).json()
    assert body["subscription_active"] is True
    assert body["subscription_expires_at"] == expiry
    assert body["remaining_seconds"] == 5400

    assert c.post(
        "/v1/admin/users/test-user/subscription",
        json={"active": False, "expires_at": None},
        headers=headers("admin-secret"),
    ).status_code == 200
    inactive = c.get("/v1/account/status", headers=headers()).json()
    assert inactive["subscription_active"] is False


def test_health_readiness_reports_schema_version(tmp_path):
    c = client(tmp_path)
    response = c.get("/health/ready")
    assert response.status_code == 200
    assert response.json() == {"status": "ready", "database": "ok", "schema_version": 2}


def test_owner_provisions_per_user_token_and_raw_token_is_not_stored_or_listed(tmp_path):
    c = client(tmp_path)
    created = c.post(
        "/v1/admin/tokens",
        headers=headers("owner-secret"),
        json={"principal_id": "customer-001", "role": "USER", "label": "phone"},
    )
    assert created.status_code == 201
    body = created.json()
    raw = body["token"]
    assert body["principal_id"] == "customer-001"
    assert body["role"] == "USER"
    assert body["active"] is True
    assert created.headers["cache-control"] == "no-store"

    customer_headers = {"Authorization": f"Bearer {raw}"}
    assert c.get("/v1/account/status", headers=customer_headers).status_code == 200
    assert c.get("/v1/servers", headers=customer_headers).status_code == 200

    listed = c.get("/v1/admin/tokens", headers=headers("owner-secret"))
    assert listed.status_code == 200
    assert raw not in listed.text
    assert "token_hash" not in listed.text

    with sqlite3.connect(tmp_path / "test.sqlite3") as db:
        stored_hash = db.execute("SELECT token_hash FROM api_tokens").fetchone()[0]
    assert stored_hash == hashlib.sha256(raw.encode()).hexdigest()
    assert stored_hash != raw

    assert c.post(
        "/v1/admin/tokens",
        headers=headers("admin-secret"),
        json={"principal_id": "customer-002", "role": "USER"},
    ).status_code == 403
    assert c.post(
        "/v1/admin/tokens",
        headers=customer_headers,
        json={"principal_id": "customer-002", "role": "USER"},
    ).status_code == 403

    revoked = c.post(
        f"/v1/admin/tokens/{body['id']}/revoke",
        headers=headers("owner-secret"),
    )
    assert revoked.status_code == 200
    assert c.get("/v1/account/status", headers=customer_headers).status_code == 401


def test_token_expiry_and_audit_do_not_expose_credentials(tmp_path):
    c = client(tmp_path)
    past = int(time.time()) - 10
    assert c.post(
        "/v1/admin/tokens",
        headers=headers("owner-secret"),
        json={"principal_id": "expired", "role": "USER", "expires_at": past},
    ).status_code == 422

    created = c.post(
        "/v1/admin/tokens",
        headers=headers("owner-secret"),
        json={"principal_id": "customer-audit", "role": "USER"},
    )
    assert created.status_code == 201
    raw = created.json()["token"]

    expiring = c.post(
        "/v1/admin/tokens",
        headers=headers("owner-secret"),
        json={
            "principal_id": "customer-expiring",
            "role": "USER",
            "expires_at": int(time.time()) + 3600,
        },
    )
    assert expiring.status_code == 201
    expiring_raw = expiring.json()["token"]
    assert c.get(
        "/v1/account/status",
        headers={"Authorization": f"Bearer {expiring_raw}"},
    ).status_code == 200
    with sqlite3.connect(tmp_path / "test.sqlite3") as db:
        db.execute(
            "UPDATE api_tokens SET expires_at=? WHERE id=?",
            (int(time.time()) - 1, expiring.json()["id"]),
        )
        db.commit()
    assert c.get(
        "/v1/account/status",
        headers={"Authorization": f"Bearer {expiring_raw}"},
    ).status_code == 401

    assert c.post(
        "/v1/admin/users/customer-audit/subscription",
        headers=headers("admin-secret"),
        json={"active": True, "expires_at": int(time.time()) + 3600},
    ).status_code == 200

    audit = c.get("/v1/admin/audit", headers=headers("owner-secret"))
    assert audit.status_code == 200
    actions = {event["action"] for event in audit.json()}
    assert {"token.create", "subscription.update"} <= actions
    assert raw not in audit.text
    assert "user-secret" not in audit.text
    assert "config" not in audit.text
    assert "token_hash" not in audit.text


def test_general_rate_limit_returns_retry_after(tmp_path):
    app = create_app(
        tmp_path / "rate.sqlite3",
        {"OWNER": "owner-secret", "ADMIN": "admin-secret", "USER": "catalogue-user-secret"},
        {"user-secret": "test-user"},
        rate_limit_per_minute=30,
    )
    c = TestClient(app)
    statuses = [
        c.get("/v1/servers", headers=headers()).status_code
        for _ in range(31)
    ]
    assert statuses[:30] == [200] * 30
    assert statuses[-1] == 429
    limited = c.get("/v1/servers", headers=headers())
    assert limited.status_code == 429
    assert limited.headers["retry-after"]


def test_database_admin_token_has_admin_but_not_owner_permissions(tmp_path):
    c = client(tmp_path)
    created = c.post(
        "/v1/admin/tokens",
        headers=headers("owner-secret"),
        json={"principal_id": "ops-admin", "role": "ADMIN", "label": "ops"},
    )
    assert created.status_code == 201
    admin_headers = {"Authorization": f"Bearer {created.json()['token']}"}

    assert c.get("/v1/admin/servers", headers=admin_headers).status_code == 200
    assert c.get("/v1/admin/audit", headers=admin_headers).status_code == 200
    assert c.post(
        "/v1/admin/tokens",
        headers=admin_headers,
        json={"principal_id": "another-user", "role": "USER"},
    ).status_code == 403
    assert c.get("/v1/account/status", headers=admin_headers).status_code == 401
