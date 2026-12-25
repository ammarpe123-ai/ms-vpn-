import json

import pytest

from app.config_security import (
    ConfigSecurityError,
    require_android_vpn_config,
    require_encrypted_config,
    require_secure_dns,
)


def accept(config: str) -> None:
    require_encrypted_config(config)


def reject(config: str) -> None:
    with pytest.raises(ConfigSecurityError):
        require_encrypted_config(config)


def outbounds(*entries: dict) -> str:
    return json.dumps({"outbounds": list(entries)})


# Positive: secure payload protocols and TLS semantics.


def test_accepts_vless_with_tls():
    accept(outbounds({"type": "vless", "tag": "proxy", "tls": {"enabled": True}}))


def test_accepts_vless_with_reality():
    accept(
        outbounds(
            {
                "type": "vless",
                "tag": "proxy",
                "tls": {"enabled": True, "reality": {"enabled": True}},
            }
        )
    )


def test_accepts_trojan_with_tls():
    accept(outbounds({"type": "trojan", "tag": "proxy", "tls": {"enabled": True}}))


def test_accepts_vmess_default_and_plaintext_with_tls():
    accept(outbounds({"type": "vmess", "tag": "proxy"}))
    accept(
        outbounds(
            {
                "type": "vmess",
                "tag": "proxy",
                "security": "none",
                "tls": {"enabled": True},
            }
        )
    )


def test_accepts_shadowsocks_with_encryption():
    accept(
        outbounds(
            {"type": "shadowsocks", "tag": "proxy", "method": "aes-128-gcm"}
        )
    )


def test_accepts_tls_required_protocols():
    for protocol in ("hysteria", "hysteria2", "tuic", "anytls", "naive"):
        accept(outbounds({"type": protocol, "tag": "proxy", "tls": {"enabled": True}}))


def test_accepts_encrypted_builtin_protocols():
    accept(outbounds({"type": "snell", "tag": "proxy", "version": 4, "psk": "secret"}))
    accept(outbounds({"type": "ssh", "tag": "proxy"}))
    accept(outbounds({"type": "tor", "tag": "proxy"}))


def test_accepts_http_proxy_only_with_tls():
    accept(outbounds({"type": "http", "tag": "proxy", "tls": {"enabled": True}}))


def test_accepts_vless_tls_with_direct_detour():
    accept(
        json.dumps(
            {
                "outbounds": [
                    {
                        "type": "vless",
                        "tag": "proxy",
                        "tls": {"enabled": True},
                        "detour": "direct",
                    },
                    {"type": "direct", "tag": "direct"},
                ],
                "route": {"final": "proxy"},
            }
        )
    )


def test_accepts_vless_tls_with_unused_direct_outbound():
    accept(
        json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "proxy", "tls": {"enabled": True}},
                    {"type": "direct", "tag": "direct"},
                ],
                "route": {"final": "proxy"},
            }
        )
    )


def test_accepts_shadowtls_as_transport_detour():
    accept(
        json.dumps(
            {
                "outbounds": [
                    {
                        "type": "vless",
                        "tag": "proxy",
                        "tls": {"enabled": True},
                        "detour": "shadow",
                    },
                    {"type": "shadowtls", "tag": "shadow", "tls": {"enabled": True}},
                ],
                "route": {"final": "proxy"},
            }
        )
    )


def test_accepts_secure_vless_over_plain_socks_detour():
    # SOCKS is never a safe payload egress, but detour is only the transport path.
    accept(
        json.dumps(
            {
                "outbounds": [
                    {
                        "type": "vless",
                        "tag": "proxy",
                        "tls": {"enabled": True},
                        "detour": "socks",
                    },
                    {"type": "socks", "tag": "socks"},
                ],
                "route": {"final": "proxy"},
            }
        )
    )


def test_accepts_explicit_empty_final_and_route_action():
    accept(
        json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "proxy", "tls": {"enabled": True}}
                ],
                "route": {
                    "final": "",
                    "rules": [
                        {"domain": ["a"], "action": "", "outbound": "proxy"}
                    ],
                },
            }
        )
    )


def test_accepts_selector_when_every_member_is_safe():
    accept(
        json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "a", "tls": {"enabled": True}},
                    {"type": "trojan", "tag": "b", "tls": {"enabled": True}},
                    {
                        "type": "selector",
                        "tag": "select",
                        "outbounds": ["a", "b"],
                        "default": "b",
                    },
                ],
                "route": {"final": "select"},
            }
        )
    )


def test_accepts_selector_with_secure_endpoint_member():
    accept(
        json.dumps(
            {
                "outbounds": [
                    {"type": "selector", "tag": "select", "outbounds": ["wg"]}
                ],
                "endpoints": [{"type": "wireguard", "tag": "wg"}],
                "route": {"final": "select"},
            }
        )
    )


def test_accepts_urltest_when_every_member_is_safe():
    accept(
        json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "a", "tls": {"enabled": True}},
                    {"type": "vless", "tag": "b", "tls": {"enabled": True}},
                    {"type": "urltest", "tag": "auto", "outbounds": ["a", "b"]},
                ],
                "route": {"final": "auto"},
            }
        )
    )


def test_accepts_block_as_fail_closed_egress():
    accept(
        json.dumps(
            {
                "outbounds": [{"type": "block", "tag": "block"}],
                "route": {"final": "block"},
            }
        )
    )


def test_accepts_safe_route_rules_and_non_egress_actions():
    accept(
        json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "proxy", "tls": {"enabled": True}},
                    {"type": "direct", "tag": "direct"},
                ],
                "route": {
                    "final": "proxy",
                    "rules": [
                        {"domain": ["a"], "action": "route", "outbound": "proxy"},
                        {"domain": ["b"], "action": "reject"},
                        {
                            "domain": ["c"],
                            "action": "route-options",
                            "override_port": 443,
                        },
                        {"domain": ["d"], "action": "bypass"},
                        {"protocol": "dns", "action": "hijack-dns"},
                        {"action": "sniff"},
                    ],
                },
            }
        )
    )


def test_accepts_logical_rule_with_safe_outbound():
    accept(
        json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "proxy", "tls": {"enabled": True}}
                ],
                "route": {
                    "final": "proxy",
                    "rules": [
                        {
                            "type": "logical",
                            "mode": "or",
                            "rules": [{"domain": ["a"]}, {"domain": ["b"]}],
                            "action": "route",
                            "outbound": "proxy",
                        }
                    ],
                },
            }
        )
    )


def test_accepts_endpoint_only_config_with_explicit_secure_final():
    accept(
        json.dumps(
            {
                "outbounds": [],
                "endpoints": [{"type": "wireguard", "tag": "wg"}],
                "route": {"final": "wg"},
            }
        )
    )
    accept(
        json.dumps(
            {
                "endpoints": [{"type": "wireguard", "tag": "wg"}],
                "route": {"final": "wg"},
            }
        )
    )
    accept(
        json.dumps(
            {
                "outbounds": None,
                "endpoints": [{"type": "wireguard", "tag": "wg"}],
                "route": {"final": "wg"},
            }
        )
    )


def test_accepts_endpoint_types():
    accept(
        json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "proxy", "tls": {"enabled": True}}
                ],
                "endpoints": [
                    {"type": "wireguard", "tag": "wg"},
                    {"type": "tailscale", "tag": "ts"},
                    {"type": "openconnect", "tag": "oc", "server": "vpn.example"},
                    {
                        "type": "openvpn-client",
                        "tag": "ovpn",
                        "server": "vpn.example",
                        "tls": {},
                    },
                ],
                "route": {"final": "proxy"},
            }
        )
    )


def test_accepts_openvpn_static_key_with_explicit_cipher():
    accept(
        json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "proxy", "tls": {"enabled": True}}
                ],
                "endpoints": [
                    {
                        "type": "openvpn-client",
                        "tag": "ovpn",
                        "mode": "static_key",
                        "static_key": ["key"],
                        "cipher": "AES-256-CBC",
                    }
                ],
                "route": {"final": "proxy"},
            }
        )
    )


def test_accepts_outbound_domain_resolver_that_references_configured_dns():
    accept(
        json.dumps(
            {
                "outbounds": [
                    {
                        "type": "vless",
                        "tag": "proxy",
                        "tls": {"enabled": True},
                        "domain_resolver": {"server": "dns-bootstrap"},
                    },
                    {"type": "direct", "tag": "direct"},
                ],
                "route": {"final": "proxy"},
                "dns": {
                    "servers": [
                        {
                            "type": "udp",
                            "tag": "dns-bootstrap",
                            "server": "1.1.1.1",
                        },
                        {
                            "type": "https",
                            "tag": "dns-remote",
                            "server": "1.1.1.1",
                            "detour": "proxy",
                        },
                    ],
                    "final": "dns-remote",
                },
            }
        )
    )


def test_rejects_unknown_outbound_domain_resolver():
    reject(
        json.dumps(
            {
                "outbounds": [
                    {
                        "type": "vless",
                        "tag": "proxy",
                        "tls": {"enabled": True},
                        "domain_resolver": "missing",
                    }
                ],
                "route": {"final": "proxy"},
            }
        )
    )


def test_dns_egress_is_not_treated_as_payload_egress():
    # Bootstrap and direct DNS detours may leak DNS, but this policy only validates
    # payload egress. Do not claim DNS leaks are solved.
    accept(
        json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "proxy", "tls": {"enabled": True}},
                    {"type": "direct", "tag": "direct"},
                ],
                "route": {
                    "final": "proxy",
                    "default_domain_resolver": "dns-bootstrap",
                },
                "dns": {
                    "servers": [
                        {
                            "type": "udp",
                            "tag": "dns-bootstrap",
                            "server": "1.1.1.1",
                        },
                        {
                            "type": "https",
                            "tag": "dns-remote",
                            "server": "1.1.1.1",
                            "detour": "direct",
                        },
                    ],
                    "final": "dns-remote",
                },
            }
        )
    )


# Negative: every known payload-egress bypass.


def test_rejects_outbounds_that_are_only_direct():
    reject(outbounds({"type": "direct", "tag": "direct"}))


def test_rejects_empty_or_missing_outbounds_without_secure_final():
    reject('{"outbounds":[]}')
    reject('{"inbounds":[]}')


def test_rejects_route_final_direct():
    reject(
        json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "proxy", "tls": {"enabled": True}},
                    {"type": "direct", "tag": "direct"},
                ],
                "route": {"final": "direct"},
            }
        )
    )


def test_rejects_geo_download_detour_to_direct():
    base = {
        "outbounds": [
            {"type": "vless", "tag": "proxy", "tls": {"enabled": True}},
            {"type": "direct", "tag": "direct"},
        ],
        "route": {"final": "proxy", "geoip": {"download_detour": "direct"}},
    }
    reject(json.dumps(base))
    base["route"].pop("geoip")
    base["route"]["geosite"] = {"download_detour": "direct"}
    reject(json.dumps(base))


def test_accepts_geo_download_detour_to_secure_proxy():
    accept(
        json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "proxy", "tls": {"enabled": True}},
                    {"type": "direct", "tag": "direct"},
                ],
                "route": {
                    "final": "proxy",
                    "geoip": {"download_detour": "proxy"},
                },
            }
        )
    )


def test_rejects_omitted_final_when_direct_is_first_outbound():
    reject(
        json.dumps(
            {
                "outbounds": [
                    {"type": "direct", "tag": "direct"},
                    {"type": "vless", "tag": "proxy", "tls": {"enabled": True}},
                ]
            }
        )
    )


def test_rejects_route_rules_targeting_direct():
    base = {
        "outbounds": [
            {"type": "vless", "tag": "proxy", "tls": {"enabled": True}},
            {"type": "direct", "tag": "direct"},
        ],
        "route": {"final": "proxy"},
    }
    for rule in (
        {"action": "route", "outbound": "direct"},
        {"domain": ["example.com"], "outbound": "direct"},
        {"action": "bypass", "outbound": "direct"},
        {
            "type": "logical",
            "mode": "or",
            "rules": [{"domain": ["a"]}, {"domain": ["b"]}],
            "outbound": "direct",
        },
    ):
        config = dict(base)
        config["route"] = {"final": "proxy", "rules": [rule]}
        reject(json.dumps(config))


def test_rejects_selector_that_can_select_direct():
    for selector in (
        {
            "type": "selector",
            "tag": "select",
            "outbounds": ["proxy", "direct"],
            "default": "direct",
        },
        {
            "type": "selector",
            "tag": "select",
            "outbounds": ["proxy", "direct"],
            "default": "proxy",
        },
        {
            "type": "selector",
            "tag": "select",
            "outbounds": ["direct"],
        },
    ):
        reject(
            json.dumps(
                {
                    "outbounds": [
                        {"type": "vless", "tag": "proxy", "tls": {"enabled": True}},
                        {"type": "direct", "tag": "direct"},
                        selector,
                    ],
                    "route": {"final": "select"},
                }
            )
        )


def test_rejects_selector_default_outside_members():
    reject(
        json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "proxy", "tls": {"enabled": True}},
                    {
                        "type": "selector",
                        "tag": "select",
                        "outbounds": ["proxy"],
                        "default": "direct",
                    },
                ],
                "route": {"final": "select"},
            }
        )
    )


def test_rejects_selector_cycle():
    reject(
        json.dumps(
            {
                "outbounds": [
                    {"type": "selector", "tag": "a", "outbounds": ["b"]},
                    {"type": "selector", "tag": "b", "outbounds": ["a"]},
                ]
            }
        )
    )


def test_rejects_urltest_default_direct():
    reject(
        json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "proxy", "tls": {"enabled": True}},
                    {"type": "direct", "tag": "direct"},
                    {
                        "type": "urltest",
                        "tag": "auto",
                        "outbounds": ["proxy"],
                        "default": "direct",
                    },
                ],
                "route": {"final": "auto"},
            }
        )
    )


def test_rejects_urltest_that_can_select_direct():
    reject(
        json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "proxy", "tls": {"enabled": True}},
                    {"type": "direct", "tag": "direct"},
                    {
                        "type": "urltest",
                        "tag": "auto",
                        "outbounds": ["proxy", "direct"],
                    },
                ],
                "route": {"final": "auto"},
            }
        )
    )


def test_rejects_socks_outbound():
    reject(
        json.dumps(
            {
                "outbounds": [{"type": "socks", "tag": "socks"}],
                "route": {"final": "socks"},
            }
        )
    )


def test_rejects_plain_http_outbound():
    reject(
        json.dumps(
            {
                "outbounds": [{"type": "http", "tag": "http"}],
                "route": {"final": "http"},
            }
        )
    )
    reject(
        json.dumps(
            {
                "outbounds": [
                    {"type": "http", "tag": "http", "tls": {"enabled": False}}
                ],
                "route": {"final": "http"},
            }
        )
    )


def test_rejects_bridge_and_unknown_outbound_types():
    for node_type in ("bridge", "unknown", "dns", "wireguard"):
        reject(
            json.dumps(
                {
                    "outbounds": [{"type": node_type, "tag": "x"}],
                    "route": {"final": "x"},
                }
            )
        )


def test_rejects_unknown_and_server_only_endpoint_types():
    for node_type in ("unknown", "openvpn-server"):
        reject(
            json.dumps(
                {
                    "outbounds": [
                        {"type": "vless", "tag": "proxy", "tls": {"enabled": True}}
                    ],
                    "endpoints": [{"type": node_type, "tag": "e"}],
                    "route": {"final": "proxy"},
                }
            )
        )


def test_rejects_plaintext_vless_trojan_and_vmess():
    reject(outbounds({"type": "vless", "tag": "proxy"}))
    reject(
        outbounds({"type": "vless", "tag": "proxy", "tls": {"enabled": False}})
    )
    reject(outbounds({"type": "trojan", "tag": "proxy"}))
    reject(outbounds({"type": "vmess", "tag": "proxy", "security": "none"}))
    reject(outbounds({"type": "vmess", "tag": "proxy", "security": "zero"}))


def test_rejects_non_boolean_tls_enabled():
    reject(
        outbounds(
            {"type": "vless", "tag": "proxy", "tls": {"enabled": "true"}}
        )
    )


def test_rejects_shadowsocks_without_encryption():
    reject(outbounds({"type": "shadowsocks", "tag": "proxy", "method": "none"}))
    reject(outbounds({"type": "shadowsocks", "tag": "proxy"}))


def test_rejects_tls_required_protocols_without_tls():
    for protocol in ("hysteria", "hysteria2", "tuic", "anytls", "naive"):
        reject(outbounds({"type": protocol, "tag": "proxy"}))


def test_rejects_shadowtls_as_payload_egress():
    reject(
        json.dumps(
            {
                "outbounds": [
                    {
                        "type": "shadowtls",
                        "tag": "shadow",
                        "tls": {"enabled": True},
                    }
                ],
                "route": {"final": "shadow"},
            }
        )
    )


def test_rejects_unknown_final_and_detour_references():
    reject(
        json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "proxy", "tls": {"enabled": True}}
                ],
                "route": {"final": "missing"},
            }
        )
    )
    reject(
        outbounds(
            {
                "type": "vless",
                "tag": "proxy",
                "tls": {"enabled": True},
                "detour": "missing",
            }
        )
    )


def test_rejects_cycles_that_cross_dns_and_proxy_dependencies():
    reject(
        json.dumps(
            {
                "outbounds": [
                    {
                        "type": "vless",
                        "tag": "proxy",
                        "tls": {"enabled": True},
                        "domain_resolver": "remote-dns",
                    }
                ],
                "dns": {
                    "servers": [
                        {
                            "type": "https",
                            "tag": "remote-dns",
                            "server": "1.1.1.1",
                            "detour": "proxy",
                        }
                    ],
                    "final": "remote-dns",
                },
            }
        )
    )


def test_rejects_detour_and_group_cycles():
    reject(
        outbounds(
            {
                "type": "vless",
                "tag": "a",
                "tls": {"enabled": True},
                "detour": "b",
            },
            {
                "type": "vless",
                "tag": "b",
                "tls": {"enabled": True},
                "detour": "a",
            },
        )
    )
    reject(
        outbounds(
            {"type": "selector", "tag": "s", "outbounds": ["a"]},
            {
                "type": "vless",
                "tag": "a",
                "tls": {"enabled": True},
                "detour": "s",
            },
        )
    )


def test_rejects_duplicate_and_malformed_node_entries():
    reject(
        outbounds(
            {"type": "vless", "tag": "same", "tls": {"enabled": True}},
            {"type": "block", "tag": "same"},
        )
    )
    reject(
        json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "proxy", "tls": {"enabled": True}}
                ],
                "endpoints": [
                    {"type": "wireguard", "tag": "same"},
                    {"type": "tailscale", "tag": "same"},
                ],
            }
        )
    )
    reject(
        json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "same", "tls": {"enabled": True}}
                ],
                "endpoints": [{"type": "wireguard", "tag": "same"}],
            }
        )
    )
    reject('{"outbounds":["direct"]}')
    reject('{"outbounds":[{"type":"vless","tls":{"enabled":true}}]}')
    reject('{"outbounds":[{"type":1,"tag":"x"}]}')


def test_rejects_empty_logical_rule_children():
    reject(
        json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "proxy", "tls": {"enabled": True}}
                ],
                "route": {
                    "final": "proxy",
                    "rules": [
                        {
                            "type": "logical",
                            "mode": "or",
                            "rules": [],
                            "action": "route",
                            "outbound": "proxy",
                        }
                    ],
                },
            }
        )
    )


def test_rejects_malformed_route_rules():
    reject(
        json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "proxy", "tls": {"enabled": True}}
                ],
                "route": {"rules": {}},
            }
        )
    )
    reject(
        json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "proxy", "tls": {"enabled": True}}
                ],
                "route": {"rules": ["x"]},
            }
        )
    )
    reject(
        json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "proxy", "tls": {"enabled": True}}
                ],
                "route": {"rules": [{"action": "teleport"}]},
            }
        )
    )
    reject(
        json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "proxy", "tls": {"enabled": True}}
                ],
                "route": {"rules": [{"action": "route"}]},
            }
        )
    )


def test_rejects_openvpn_client_mode_conflicts_and_plain_data_ciphers():
    base = {
        "outbounds": [
            {"type": "vless", "tag": "proxy", "tls": {"enabled": True}}
        ],
        "route": {"final": "proxy"},
    }
    for endpoint in (
        {
            "type": "openvpn-client",
            "tag": "ovpn",
            "mode": "tls",
            "tls": {},
            "cipher": "AES-256-CBC",
        },
        {
            "type": "openvpn-client",
            "tag": "ovpn",
            "mode": "static_key",
            "static_key": ["key"],
            "cipher": "AES-256-CBC",
            "tls": {},
        },
        {
            "type": "openvpn-client",
            "tag": "ovpn",
            "mode": "static_key",
            "static_key": ["key"],
            "cipher": "AES-256-CBC",
            "data_ciphers": ["AES-256-CBC"],
        },
        {
            "type": "openvpn-client",
            "tag": "ovpn",
            "mode": "tls",
            "tls": {},
            "data_ciphers": ["none"],
        },
    ):
        config = dict(base)
        config["endpoints"] = [endpoint]
        reject(json.dumps(config))


def test_rejects_openvpn_client_without_confirmed_encryption():
    reject(
        json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "proxy", "tls": {"enabled": True}}
                ],
                "endpoints": [
                    {"type": "openvpn-client", "tag": "ovpn", "mode": "tls"}
                ],
                "route": {"final": "proxy"},
            }
        )
    )
    reject(
        json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "proxy", "tls": {"enabled": True}}
                ],
                "endpoints": [
                    {
                        "type": "openvpn-client",
                        "tag": "ovpn",
                        "mode": "static_key",
                        "static_key": ["key"],
                        "cipher": "none",
                    }
                ],
                "route": {"final": "proxy"},
            }
        )
    )


def test_rejects_duplicate_keys_instead_of_choosing_one():
    reject(
        '{"outbounds":[{"type":"vless","tls":{"enabled":false},"tls":{"enabled":true}}]}'
    )


def test_rejects_malformed_json():
    reject("{ not a sing-box document")


def test_rejects_opaque_non_singbox_configs():
    reject("secret-config")
    reject("trojan://secret@example.org:443")


def test_accepts_secure_vless_links():
    accept(
        "vless://11111111-1111-4111-8111-111111111111@edge.example:443"
        "?security=tls&sni=edge.example"
    )
    accept(
        "vless://11111111-1111-4111-8111-111111111111@edge.example:443"
        "?security=reality&sni=edge.example&fp=chrome&pbk=" + "A" * 43
    )


def test_rejects_plaintext_vless_links():
    reject(
        "vless://11111111-1111-4111-8111-111111111111@edge.example:443"
        "?security=none"
    )
    reject(
        "vless://11111111-1111-4111-8111-111111111111@edge.example:443"
    )


# DNS policy. These tests mirror the Android validator's rule set.


def dns_accept(config: str) -> None:
    require_secure_dns(config)


def dns_reject(config: str) -> None:
    with pytest.raises(ConfigSecurityError):
        require_secure_dns(config)


def tun_inbound(**overrides) -> dict:
    inbound = {
        "type": "tun",
        "tag": "tun-in",
        "address": ["172.19.0.1/30", "fdfe:dcba:9876::1/126"],
        "auto_route": True,
        "strict_route": True,
        "stack": "system",
    }
    inbound.update(overrides)
    return inbound


def dns_config(
    dns: dict | None,
    *,
    tun: dict | None = None,
    outbounds: list[dict] | None = None,
    endpoints: list[dict] | None = None,
    route: dict | None = None,
) -> str:
    config: dict = {
        "inbounds": [tun if tun is not None else tun_inbound()],
        "outbounds": outbounds
        if outbounds is not None
        else [
            {"type": "vless", "tag": "proxy", "tls": {"enabled": True}},
            {"type": "direct", "tag": "direct"},
        ],
        "route": route if route is not None else {"final": "proxy"},
    }
    if dns is not None:
        config["dns"] = dns
    if endpoints is not None:
        config["endpoints"] = endpoints
    return json.dumps(config)


def server(type_name: str, tag: str = "remote", **extra) -> dict:
    result = {"type": type_name, "tag": tag}
    result.update(extra)
    return result


def secure_dns() -> dict:
    return {
        "servers": [server("https", server="1.1.1.1", detour="proxy")],
        "final": "remote",
    }


def test_accepts_converter_like_secure_dns_with_direct_bootstrap():
    config = dns_config(
        {
            "servers": [
                server("udp", "bootstrap", server="1.1.1.1"),
                server("https", "remote", server="1.1.1.1", detour="proxy"),
            ],
            "final": "remote",
        },
        outbounds=[
            {
                "type": "vless",
                "tag": "proxy",
                "tls": {"enabled": True},
                "domain_resolver": {"server": "bootstrap"},
            },
            {"type": "direct", "tag": "direct"},
        ],
        route={"final": "proxy", "default_domain_resolver": "bootstrap"},
    )
    dns_accept(config)


def test_accepts_tunneled_network_dns_servers():
    for type_name in ("udp", "tcp", "tls", "https", "quic", "h3"):
        dns_accept(
            dns_config(
                {
                    "servers": [
                        server(type_name, server="1.1.1.1", detour="proxy")
                    ],
                    "final": "remote",
                }
            )
        )


def test_accepts_hosts_and_fakeip_as_non_egress():
    dns_accept(
        dns_config(
            {
                "servers": [
                    {
                        "type": "hosts",
                        "tag": "hosts",
                        "predefined": {"example.com": "127.0.0.1"},
                    }
                ],
                "final": "hosts",
            }
        )
    )
    dns_accept(
        dns_config({"servers": [server("fakeip", "fake")], "final": "fake"})
    )


def test_accepts_secure_endpoint_dns_servers():
    dns_accept(
        dns_config(
            {"servers": [server("tailscale", endpoint="ts")], "final": "remote"},
            endpoints=[{"type": "tailscale", "tag": "ts"}],
        )
    )
    dns_accept(
        dns_config(
            {"servers": [server("openconnect", endpoint="oc")], "final": "remote"},
            endpoints=[
                {"type": "openconnect", "tag": "oc", "server": "vpn.example"}
            ],
        )
    )
    dns_accept(
        dns_config(
            {"servers": [server("openvpn", endpoint="ovpn")], "final": "remote"},
            endpoints=[
                {"type": "openvpn-client", "tag": "ovpn", "mode": "tls", "tls": {}}
            ],
        )
    )


def test_accepts_detour_to_secure_endpoint_and_selector():
    dns_accept(
        dns_config(
            {
                "servers": [
                    server("udp", server="1.1.1.1", detour="wg")
                ],
                "final": "remote",
            },
            endpoints=[{"type": "wireguard", "tag": "wg"}],
        )
    )
    dns_accept(
        dns_config(
            {
                "servers": [
                    server("https", server="1.1.1.1", detour="select")
                ],
                "final": "remote",
            },
            outbounds=[
                {"type": "vless", "tag": "a", "tls": {"enabled": True}},
                {"type": "trojan", "tag": "b", "tls": {"enabled": True}},
                {
                    "type": "selector",
                    "tag": "select",
                    "outbounds": ["a", "b"],
                    "default": "a",
                },
                {"type": "direct", "tag": "direct"},
            ],
            route={"final": "select"},
        )
    )


def test_accepts_block_detour_as_fail_closed():
    dns_accept(
        dns_config(
            {
                "servers": [
                    server("udp", server="1.1.1.1", detour="block")
                ],
                "final": "remote",
            },
            outbounds=[{"type": "block", "tag": "block"}],
            route={"final": "block"},
        )
    )


def test_accepts_non_egress_dns_rule_actions():
    dns_accept(
        dns_config(
            {
                "servers": [
                    server("https", server="1.1.1.1", detour="proxy")
                ],
                "final": "remote",
                "rules": [
                    {"action": "reject"},
                    {"action": "predefined", "rcode": "NXDOMAIN"},
                    {"action": "route-options", "disable_cache": True},
                ],
            }
        )
    )


def test_accepts_logical_dns_rule_with_secure_server():
    dns_accept(
        dns_config(
            {
                "servers": [
                    server("https", server="1.1.1.1", detour="proxy")
                ],
                "final": "remote",
                "rules": [
                    {
                        "type": "logical",
                        "mode": "or",
                        "rules": [{"domain": ["a"]}, {"domain": ["b"]}],
                        "action": "route",
                        "server": "remote",
                    }
                ],
            }
        )
    )


def test_secure_dns_skips_non_tun_and_share_links():
    dns_accept(
        json.dumps(
            {
                "outbounds": [
                    {"type": "vless", "tag": "proxy", "tls": {"enabled": True}}
                ],
                "route": {"final": "proxy"},
            }
        )
    )
    dns_accept(
        "vless://11111111-1111-4111-8111-111111111111@edge.example:443"
        "?security=tls&sni=edge.example"
    )


def test_rejects_tun_config_without_dns():
    dns_reject(dns_config(None))


def test_rejects_empty_dns_servers():
    dns_reject(dns_config({"servers": [], "final": ""}))
    dns_reject(dns_config({"servers": []}))


def test_rejects_local_dhcp_mdns_and_resolved_as_query_serving():
    for type_name in ("local", "dhcp", "mdns", "resolved"):
        dns_reject(
            dns_config({"servers": [server(type_name)], "final": "remote"})
        )


def test_rejects_network_dns_server_without_detour():
    for type_name in ("udp", "tcp", "tls", "https", "quic", "h3"):
        dns_reject(
            dns_config(
                {
                    "servers": [server(type_name, server="1.1.1.1")],
                    "final": "remote",
                }
            )
        )


def test_rejects_network_dns_server_without_address():
    dns_reject(
        dns_config(
            {"servers": [server("udp", detour="proxy")], "final": "remote"}
        )
    )


def test_rejects_dns_server_detour_to_direct():
    dns_reject(
        dns_config(
            {
                "servers": [
                    server("udp", server="1.1.1.1", detour="direct")
                ],
                "final": "remote",
            }
        )
    )


def test_rejects_dns_server_detour_to_plaintext_or_socks_outbound():
    dns_reject(
        dns_config(
            {
                "servers": [
                    server("udp", server="1.1.1.1", detour="socks")
                ],
                "final": "remote",
            },
            outbounds=[
                {"type": "socks", "tag": "socks"},
                {"type": "vless", "tag": "proxy", "tls": {"enabled": True}},
            ],
        )
    )
    dns_reject(
        dns_config(
            {
                "servers": [
                    server("udp", server="1.1.1.1", detour="plain-http")
                ],
                "final": "remote",
            },
            outbounds=[
                {"type": "http", "tag": "plain-http"},
                {"type": "vless", "tag": "proxy", "tls": {"enabled": True}},
            ],
        )
    )
    dns_reject(
        dns_config(
            {
                "servers": [
                    server("udp", server="1.1.1.1", detour="plain-vless")
                ],
                "final": "remote",
            },
            outbounds=[
                {"type": "vless", "tag": "plain-vless"},
                {"type": "vless", "tag": "proxy", "tls": {"enabled": True}},
            ],
        )
    )


def test_rejects_route_resolve_using_unsafe_dns_servers():
    for unsafe_server in (
        server("local", "unsafe"),
        server("udp", "unsafe", server="1.1.1.1"),
    ):
        dns_reject(
            dns_config(
                {
                    "servers": [
                        server("https", server="1.1.1.1", detour="proxy"),
                        unsafe_server,
                    ],
                    "final": "remote",
                },
                route={
                    "final": "proxy",
                    "rules": [
                        {
                            "domain": ["example.com"],
                            "action": "resolve",
                            "server": "unsafe",
                        }
                    ],
                },
            )
        )


def test_accepts_route_resolve_using_secure_dns_server():
    dns_accept(
        dns_config(
            {
                "servers": [
                    server("https", server="1.1.1.1", detour="proxy")
                ],
                "final": "remote",
            },
            route={
                "final": "proxy",
                "rules": [
                    {
                        "domain": ["example.com"],
                        "action": "resolve",
                        "server": "remote",
                    }
                ],
            },
        )
    )


def test_rejects_dns_rule_routing_to_unsafe_server():
    dns_reject(
        dns_config(
            {
                "servers": [
                    server("https", server="1.1.1.1", detour="proxy"),
                    server("local", "local-dns"),
                ],
                "final": "remote",
                "rules": [
                    {
                        "domain": ["example.com"],
                        "action": "route",
                        "server": "local-dns",
                    }
                ],
            }
        )
    )
    dns_reject(
        dns_config(
            {
                "servers": [
                    server("https", server="1.1.1.1", detour="proxy"),
                    server("udp", "plain", server="1.1.1.1"),
                ],
                "final": "remote",
                "rules": [
                    {
                        "domain": ["example.com"],
                        "action": "evaluate",
                        "server": "plain",
                    }
                ],
            }
        )
    )
    dns_reject(
        dns_config(
            {
                "servers": [
                    server("https", server="1.1.1.1", detour="proxy")
                ],
                "final": "remote",
                "rules": [{"domain": ["example.com"], "action": "route"}],
            }
        )
    )


def test_rejects_endpoint_dns_with_wrong_or_missing_endpoint():
    dns_reject(
        dns_config(
            {"servers": [server("tailscale", endpoint="wg")], "final": "remote"},
            endpoints=[{"type": "wireguard", "tag": "wg"}],
        )
    )
    dns_reject(
        dns_config({"servers": [server("tailscale")], "final": "remote"})
    )
    dns_reject(
        dns_config(
            {"servers": [server("openvpn", endpoint="oc")], "final": "remote"},
            endpoints=[
                {"type": "openconnect", "tag": "oc", "server": "vpn.example"}
            ],
        )
    )


def test_rejects_tun_without_auto_route_or_with_disabled_dns_mode():
    dns_reject(dns_config(secure_dns(), tun=tun_inbound(auto_route=False)))
    dns_reject(dns_config(secure_dns(), tun=tun_inbound(dns_mode="disabled")))
    dns_reject(dns_config(secure_dns(), tun=tun_inbound(dns_mode="off")))


def test_rejects_tun_with_non_boolean_auto_route_or_non_string_dns_mode():
    dns_reject(dns_config(secure_dns(), tun=tun_inbound(auto_route="true")))
    dns_reject(dns_config(secure_dns(), tun=tun_inbound(dns_mode=1)))


def test_accepts_native_and_hijack_dns_modes():
    dns_accept(dns_config(secure_dns(), tun=tun_inbound(dns_mode="native")))
    dns_accept(dns_config(secure_dns(), tun=tun_inbound(dns_mode="hijack")))
    dns_accept(dns_config(secure_dns(), tun=tun_inbound()))


def test_rejects_tun_without_usable_address():
    dns_reject(dns_config(secure_dns(), tun=tun_inbound(address=None)))
    dns_reject(dns_config(secure_dns(), tun=tun_inbound(address=["172.19.0.1/32"])))


def test_accepts_derived_and_explicit_dns_address_inside_tun_prefix():
    dns_accept(dns_config(secure_dns(), tun=tun_inbound(address=["172.19.0.1/30"])))
    dns_accept(
        dns_config(
            secure_dns(),
            tun=tun_inbound(
                address=["172.19.0.1/30"], dns_address=["172.19.0.2"]
            ),
        )
    )
    dns_accept(
        dns_config(secure_dns(), tun=tun_inbound(address=["172.19.0.1/30"], dns_address=[]))
    )


def test_rejects_explicit_dns_address_outside_tun_prefix():
    dns_reject(
        dns_config(
            secure_dns(),
            tun=tun_inbound(
                address=["172.19.0.1/30"], dns_address=["8.8.8.8"]
            ),
        )
    )
    dns_reject(
        dns_config(
            secure_dns(),
            tun=tun_inbound(
                address=["172.19.0.1/30"],
                dns_address=["1.1.1.1", "172.19.0.2"],
            ),
        )
    )


def test_accepts_deprecated_inet4_address_field():
    dns_accept(
        dns_config(
            secure_dns(),
            tun={
                "type": "tun",
                "tag": "tun-in",
                "inet4_address": ["172.19.0.1/30"],
                "auto_route": True,
                "strict_route": True,
                "stack": "system",
            },
        )
    )


def test_rejects_malformed_dns_json_and_duplicate_keys():
    dns_reject("{ not a sing-box document")
    dns_reject(
        '{"outbounds":[{"type":"vless","tls":{"enabled":false},'
        '"tls":{"enabled":true}}]}'
    )


# TLS, VMess, Shadowsocks, and OpenVPN algorithm policy.


def test_rejects_tls_certificate_verification_disabled():
    for type_name in ("vless", "trojan", "hysteria2", "tuic", "anytls", "naive"):
        reject(
            outbounds(
                {
                    "type": type_name,
                    "tag": "proxy",
                    "tls": {"enabled": True, "insecure": True},
                }
            )
        )
    reject(
        outbounds(
            {"type": "http", "tag": "proxy", "tls": {"enabled": True, "insecure": True}}
        )
    )
    reject(
        outbounds(
            {"type": "vless", "tag": "proxy", "tls": {"enabled": True, "insecure": "true"}}
        )
    )
    reject(
        outbounds(
            {
                "type": "vmess",
                "tag": "proxy",
                "security": "auto",
                "tls": {"enabled": True, "insecure": True},
            }
        )
    )


def test_accepts_tls_with_certificate_verification_enabled():
    accept(
        outbounds(
            {"type": "vless", "tag": "proxy", "tls": {"enabled": True, "insecure": False}}
        )
    )


def test_rejects_tls_versions_below_12():
    for field, value in (
        ("min_version", "1.1"),
        ("max_version", "1.0"),
        ("min_version", "1.4"),
    ):
        reject(
            outbounds(
                {
                    "type": "vless",
                    "tag": "proxy",
                    "tls": {"enabled": True, field: value},
                }
            )
        )


def test_accepts_tls_12_and_13():
    accept(
        outbounds(
            {
                "type": "vless",
                "tag": "proxy",
                "tls": {"enabled": True, "min_version": "1.2", "max_version": "1.3"},
            }
        )
    )


def test_rejects_legacy_shadowsocks_methods():
    for method in (
        "rc4-md5",
        "aes-128-cfb",
        "aes-256-cfb",
        "aes-128-ctr",
        "chacha20-ietf",
        "xchacha20",
    ):
        reject(outbounds({"type": "shadowsocks", "tag": "proxy", "method": method}))


def test_accepts_shadowsocks_aead_methods():
    for method in (
        "aes-128-gcm",
        "aes-192-gcm",
        "aes-256-gcm",
        "chacha20-ietf-poly1305",
        "xchacha20-ietf-poly1305",
        "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305",
    ):
        accept(outbounds({"type": "shadowsocks", "tag": "proxy", "method": method}))


def test_rejects_vmess_legacy_cfb_cipher():
    reject(outbounds({"type": "vmess", "tag": "proxy", "security": "aes-128-cfb"}))
    reject(
        outbounds(
            {
                "type": "vmess",
                "tag": "proxy",
                "security": "aes-128-cfb",
                "tls": {"enabled": True},
            }
        )
    )


def test_accepts_vmess_aead_and_tls_backed_modes():
    accept(outbounds({"type": "vmess", "tag": "proxy", "security": "auto"}))
    accept(outbounds({"type": "vmess", "tag": "proxy", "security": "aes-128-gcm"}))
    accept(
        outbounds({"type": "vmess", "tag": "proxy", "security": "chacha20-poly1305"})
    )
    accept(
        outbounds(
            {
                "type": "vmess",
                "tag": "proxy",
                "security": "zero",
                "tls": {"enabled": True},
            }
        )
    )


def openvpn_config(endpoint: dict) -> str:
    return json.dumps(
        {
            "outbounds": [
                {"type": "vless", "tag": "proxy", "tls": {"enabled": True}}
            ],
            "endpoints": [endpoint],
            "route": {"final": "proxy"},
        }
    )


def test_rejects_openvpn_weak_or_unauthenticated_data_ciphers():
    for cipher in ("AES-256-CBC", "AES-128-CFB", "BF-CBC", "DES-EDE3-CBC", "NONE"):
        reject(
            openvpn_config(
                {
                    "type": "openvpn-client",
                    "tag": "ovpn",
                    "mode": "tls",
                    "tls": {},
                    "data_ciphers": [cipher],
                }
            )
        )
    reject(
        openvpn_config(
            {"type": "openvpn-client", "tag": "ovpn", "mode": "tls", "tls": {}, "auth": "NONE"}
        )
    )
    reject(
        openvpn_config(
            {"type": "openvpn-client", "tag": "ovpn", "mode": "tls", "tls": {}, "auth": "MD5"}
        )
    )


def test_accepts_openvpn_aead_data_ciphers():
    accept(
        openvpn_config(
            {
                "type": "openvpn-client",
                "tag": "ovpn",
                "mode": "tls",
                "tls": {},
                "data_ciphers": ["AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"],
            }
        )
    )
    accept(
        openvpn_config(
            {
                "type": "openvpn-client",
                "tag": "ovpn",
                "mode": "tls",
                "tls": {},
                "cipher": "AES-256-GCM",
                "auth": "SHA256",
            }
        )
    )


def test_rejects_openvpn_insecure_certificate_profile_and_weak_static_cipher():
    reject(
        openvpn_config(
            {
                "type": "openvpn-client",
                "tag": "ovpn",
                "mode": "tls",
                "tls": {"certificate_profile": "insecure"},
            }
        )
    )
    reject(
        openvpn_config(
            {
                "type": "openvpn-client",
                "tag": "ovpn",
                "mode": "static_key",
                "static_key": ["key"],
                "cipher": "BF-CBC",
            }
        )
    )
    reject(
        openvpn_config(
            {
                "type": "openvpn-client",
                "tag": "ovpn",
                "mode": "static_key",
                "static_key": ["key"],
                "cipher": "AES-256-CBC",
                "auth": "NONE",
            }
        )
    )
    accept(
        openvpn_config(
            {
                "type": "openvpn-client",
                "tag": "ovpn",
                "mode": "static_key",
                "static_key": ["key"],
                "cipher": "AES-256-CBC",
                "auth": "SHA256",
            }
        )
    )


def test_rejects_openconnect_insecure_crypto():
    reject(
        openvpn_config(
            {
                "type": "openconnect",
                "tag": "oc",
                "server": "vpn.example",
                "allow_insecure_crypto": True,
            }
        )
    )
    reject(
        openvpn_config(
            {
                "type": "openconnect",
                "tag": "oc",
                "server": "vpn.example",
                "tls": {"insecure": True},
            }
        )
    )
    accept(
        openvpn_config(
            {
                "type": "openconnect",
                "tag": "oc",
                "server": "vpn.example",
                "allow_insecure_crypto": False,
                "tls": {"insecure": False},
            }
        )
    )


def test_rejects_vless_links_that_disable_certificate_verification():
    base = (
        "vless://11111111-1111-4111-8111-111111111111@edge.example:443"
        "?security=tls&sni=edge.example"
    )
    for suffix in (
        "&allowInsecure=true",
        "&allowInsecure=1",
        "&allowInsecure=",
        "&insecure=true",
        "&allow_insecure=1",
        "&certificate_profile=insecure",
        "&certificate_profile=legacy",
    ):
        reject(base + suffix)
    accept(base + "&allowInsecure=false")
    accept(base + "&allowInsecure=0")
    accept(base + "&certificate_profile=preferred")



def test_android_managed_config_requires_tun_json_and_secure_dns():
    dns_accept(dns_config(secure_dns()))
    with pytest.raises(ConfigSecurityError):
        require_android_vpn_config(
            json.dumps(
                {
                    "outbounds": [
                        {"type": "vless", "tag": "proxy", "tls": {"enabled": True}}
                    ],
                    "route": {"final": "proxy"},
                }
            )
        )
    with pytest.raises(ConfigSecurityError):
        require_android_vpn_config(
            "vless://11111111-1111-4111-8111-111111111111@edge.example:443?security=tls&sni=edge.example"
        )


def test_android_managed_config_accepts_valid_tun_config():
    require_android_vpn_config(
        dns_config(
            secure_dns(),
            outbounds=[
                {
                    "type": "vless",
                    "tag": "proxy",
                    "server": "edge.example",
                    "server_port": 443,
                    "uuid": "11111111-1111-4111-8111-111111111111",
                    "tls": {"enabled": True},
                },
                {"type": "direct", "tag": "direct"},
            ],
        )
    )


@pytest.mark.parametrize(
    "outbound",
    [
        {"type": "vless", "tag": "proxy", "server_port": 443, "uuid": "11111111-1111-4111-8111-111111111111", "tls": {"enabled": True}},
        {"type": "vless", "tag": "proxy", "server": "edge.example", "uuid": "11111111-1111-4111-8111-111111111111", "tls": {"enabled": True}},
        {"type": "vless", "tag": "proxy", "server": "edge.example", "server_port": 443, "uuid": "not-a-uuid", "tls": {"enabled": True}},
        {"type": "trojan", "tag": "proxy", "server": "edge.example", "server_port": 443, "tls": {"enabled": True}},
        {"type": "trojan", "tag": "proxy", "server": "edge.example", "server_port": 443, "password": "secret", "tls": {"enabled": False}},
    ],
)
def test_android_managed_config_rejects_incomplete_vless_and_trojan_outbounds(outbound):
    with pytest.raises(ConfigSecurityError):
        require_android_vpn_config(
            dns_config(
                secure_dns(),
                outbounds=[outbound],
            )
        )


def test_android_managed_config_accepts_complete_trojan_outbound():
    require_android_vpn_config(
        dns_config(
            secure_dns(),
            outbounds=[
                {
                    "type": "trojan",
                    "tag": "proxy",
                    "server": "edge.example",
                    "server_port": 443,
                    "password": "long-random-secret",
                    "tls": {"enabled": True},
                }
            ],
        )
    )
