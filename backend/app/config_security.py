"""Conservative payload-egress policy for sing-box 1.14.4 configurations.

This mirrors the Android validator. It answers one question: can tunneled payload
leave through anything other than an encrypted proxy or VPN endpoint? It follows the
1.14.4 routing model: ``route.final`` defaults to the first outbound, selectors and
urltests may select any listed member (including from the cache file or Clash API),
``detour`` is only a transport path, and endpoints are routable egress targets.

``require_encrypted_config`` does not decide whether DNS is safe. ``require_secure_dns``
adds a narrow, fail-closed policy for JSON configs that declare a TUN inbound. It follows
the same rules as the Android validator: no implicit local fallback, no query-serving
local/dhcp/mdns/resolved servers, no network DNS server without a secure detour, and no
endpoint DNS without a matching secure endpoint. Direct bootstrap resolution of proxy or
DNS-server hostnames, Android Private DNS, split-tunnel package exclusions, and platform
behavior not modelled here remain residual leak paths. This module must never be
described as proving that every DNS path is protected.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
from dataclasses import dataclass
from urllib.parse import parse_qs, urlsplit

PLAINTEXT_VMESS_SECURITY = frozenset({"none", "zero"})
ENCRYPTED_VLESS_SECURITY = frozenset({"tls", "reality"})

TLS_REQUIRED_OUTBOUNDS = frozenset({"hysteria", "hysteria2", "tuic", "anytls", "naive"})
ENCRYPTED_OUTBOUNDS = frozenset({"snell", "ssh", "tor"})
VMESS_SECURITY = frozenset(
    {"auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305"}
)
# sing-box 1.14.4 shadowaead + shadowaead_2022 lists. Legacy stream ciphers
# (rc4-md5, CFB/CTR, chacha20-ietf) are unauthenticated.
SHADOWSOCKS_METHODS = frozenset(
    {
        "aes-128-gcm",
        "aes-192-gcm",
        "aes-256-gcm",
        "chacha20-ietf-poly1305",
        "xchacha20-ietf-poly1305",
        "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305",
    }
)
TLS_SAFE_VERSIONS = frozenset({"1.2", "1.3"})
OPENVPN_AEAD_CIPHERS = frozenset(
    {"AES-128-GCM", "AES-192-GCM", "AES-256-GCM", "CHACHA20-POLY1305"}
)
OPENVPN_STATIC_KEY_CIPHERS = frozenset(
    {
        "AES-128-CBC",
        "AES-192-CBC",
        "AES-256-CBC",
        "ARIA-128-CBC",
        "ARIA-192-CBC",
        "ARIA-256-CBC",
        "CAMELLIA-128-CBC",
        "CAMELLIA-192-CBC",
        "CAMELLIA-256-CBC",
        "SEED-CBC",
        "SM4-CBC",
    }
)
OPENVPN_AUTH_DIGESTS = frozenset(
    {"SHA1", "SHA224", "SHA256", "SHA384", "SHA512", "RIPEMD160"}
)
LOGICAL_MODES = frozenset({"and", "or"})
DNS_TYPES = frozenset(
    {
        "udp",
        "tcp",
        "tls",
        "https",
        "quic",
        "h3",
        "local",
        "hosts",
        "fakeip",
        "dhcp",
        "mdns",
        "tailscale",
        "openconnect",
        "openvpn",
        "resolved",
    }
)

SECURE = "secure"
BLOCK = "block"
UNSAFE = "unsafe"
NOT_EGRESS = "not-egress"


class ConfigSecurityError(ValueError):
    """Raised when a config is recognizable and known to be unencrypted."""


def require_encrypted_config(config: str) -> None:
    text = config.strip()
    if not text:
        raise ConfigSecurityError("Config is empty")

    if text.lower().startswith("vless://"):
        _require_encrypted_vless_link(text)
        return

    if not text.startswith("{"):
        raise ConfigSecurityError("Config is not a supported sing-box JSON document")

    try:
        root = json.loads(text, object_pairs_hook=_unique_object)
    except ConfigSecurityError:
        raise
    except (TypeError, ValueError):
        raise ConfigSecurityError("Config is not valid JSON") from None

    if not isinstance(root, dict):
        raise ConfigSecurityError("Config root must be a JSON object")

    _Policy(root).validate()


def require_secure_dns(config: str) -> None:
    """Enforce the DNS policy for JSON configs that declare a TUN inbound.

    Share links and configs without a TUN inbound are not Android VPN configs. The
    Android service rejects them separately, so this check deliberately scopes itself to
    TUN-bearing JSON documents and does not claim DNS enforcement for other shapes.
    """

    text = config.strip()
    if not text:
        raise ConfigSecurityError("Config is empty")
    if not text.startswith("{"):
        return
    try:
        root = json.loads(text, object_pairs_hook=_unique_object)
    except ConfigSecurityError:
        raise
    except (TypeError, ValueError):
        raise ConfigSecurityError("Config is not valid JSON") from None
    if not isinstance(root, dict):
        raise ConfigSecurityError("Config root must be a JSON object")
    _Policy(root).validate_secure_dns()


def require_android_vpn_config(config: str) -> None:
    """Enforce Android managed-config requirements and shared egress policies.

    Libbox still performs its full native schema check on the device before startup.
    """
    text = config.strip()
    if not text or not text.startswith("{"):
        raise ConfigSecurityError(
            "Managed server config must be sing-box JSON with a TUN inbound"
        )
    try:
        root = json.loads(text, object_pairs_hook=_unique_object)
    except ConfigSecurityError:
        raise
    except (TypeError, ValueError):
        raise ConfigSecurityError("Config is not valid JSON") from None
    if not isinstance(root, dict):
        raise ConfigSecurityError("Config root must be a JSON object")
    inbounds = root.get("inbounds")
    if not isinstance(inbounds, list) or not any(
        isinstance(inbound, dict)
        and isinstance(inbound.get("type"), str)
        and inbound["type"].lower() == "tun"
        for inbound in inbounds
    ):
        raise ConfigSecurityError("Managed server config must contain a TUN inbound")

    # Validate minimum connection fields for protocols managed by this backend.
    # This supplements, but does not replace, sing-box/Libbox native schema checks.
    _validate_managed_outbound_connection_fields(root)
    _validate_managed_default_route(root)

    # Keep the payload and DNS checks identical to the Android-side policies.
    require_encrypted_config(text)
    require_secure_dns(text)


def _validate_managed_default_route(root: dict[str, object]) -> None:
    """Reject managed configs whose normal/default traffic path is a black hole."""
    outbounds = root.get("outbounds")
    if not isinstance(outbounds, list) or not outbounds:
        raise ConfigSecurityError("Managed config must contain a usable default outbound")
    by_tag = {
        item.get("tag"): item
        for item in outbounds
        if isinstance(item, dict) and isinstance(item.get("tag"), str)
    }
    endpoints = root.get("endpoints")
    if isinstance(endpoints, list):
        by_tag.update({
            item.get("tag"): item
            for item in endpoints
            if isinstance(item, dict) and isinstance(item.get("tag"), str)
        })
    route = root.get("route")
    if route is not None and not isinstance(route, dict):
        raise ConfigSecurityError("Managed config route must be an object")
    final_tag = route.get("final") if isinstance(route, dict) else None
    if final_tag is None or final_tag == "":
        final_tag = next(
            (item.get("tag") for item in outbounds if isinstance(item, dict)),
            None,
        )
    target = by_tag.get(final_tag)
    if not isinstance(target, dict):
        raise ConfigSecurityError("Managed config default outbound is missing")
    if target.get("type") == "block":
        raise ConfigSecurityError("Managed config default route cannot block all traffic")
    if target.get("type") in {"selector", "urltest"}:
        members = target.get("outbounds")
        if not isinstance(members, list) or not members:
            raise ConfigSecurityError("Managed config default outbound group is empty")
        selected = target.get("default")
        if selected is None:
            selected = members[0]
        selected_node = by_tag.get(selected) if isinstance(selected, str) else None
        if not isinstance(selected_node, dict) or selected_node.get("type") == "block":
            raise ConfigSecurityError("Managed config default outbound selects a blocking route")


def _validate_managed_outbound_connection_fields(root: dict[str, object]) -> None:
    """Validate connection fields for the protocol families accepted by this app.

    This is deliberately a small product allowlist, not a replacement for Libbox's
    complete native schema validation. Built-in routing outbounds are allowed;
    unsupported proxy families and endpoint types are rejected until the Android
    client explicitly supports and validates them.
    """
    outbounds = root.get("outbounds", [])
    if outbounds is None:
        outbounds = []
    if not isinstance(outbounds, list) or not outbounds:
        raise ConfigSecurityError("Managed config must contain outbounds")

    builtins = {"direct", "block", "selector", "urltest"}
    supported_proxies = {"vless", "trojan", "vmess", "shadowsocks", "shadowtls"}
    has_proxy = False

    endpoints = root.get("endpoints", [])
    if endpoints not in (None, []):
        raise ConfigSecurityError("Managed config endpoint types are not supported")

    for outbound in outbounds:
        if not isinstance(outbound, dict):
            raise ConfigSecurityError("Managed config contains an invalid outbound")
        kind = outbound.get("type")
        if not isinstance(kind, str):
            raise ConfigSecurityError("Managed config outbound type is missing")
        kind = kind.lower()
        if kind in builtins:
            continue
        if kind not in supported_proxies:
            raise ConfigSecurityError(f"Managed config outbound type is not supported: {kind}")
        has_proxy = True

        server = outbound.get("server")
        port = outbound.get("server_port")
        if not isinstance(server, str) or not server.strip() or any(ch.isspace() for ch in server):
            raise ConfigSecurityError(f"{kind} outbound server is required")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ConfigSecurityError(f"{kind} outbound server_port must be between 1 and 65535")

        if kind in {"vless", "vmess"}:
            user_id = outbound.get("uuid")
            if not isinstance(user_id, str) or not user_id.strip():
                raise ConfigSecurityError(f"{kind} outbound uuid is required")
            try:
                from uuid import UUID

                UUID(user_id)
            except (ValueError, AttributeError):
                raise ConfigSecurityError(f"{kind} outbound uuid must be a valid UUID") from None

        if kind in {"trojan", "shadowsocks", "shadowtls"}:
            password = outbound.get("password")
            if not isinstance(password, str) or not password:
                raise ConfigSecurityError(f"{kind} outbound password is required")

        if kind == "shadowsocks":
            method = outbound.get("method")
            if not isinstance(method, str) or not method.strip():
                raise ConfigSecurityError("shadowsocks outbound method is required")

        if kind in {"vless", "trojan", "shadowtls"}:
            tls = outbound.get("tls")
            if not isinstance(tls, dict) or tls.get("enabled") is not True:
                raise ConfigSecurityError(f"{kind} outbound must enable TLS")
            reality = tls.get("reality")
            if reality is not None:
                if not isinstance(reality, dict):
                    raise ConfigSecurityError("TLS reality settings must be an object")
                if reality.get("enabled") is True:
                    public_key = reality.get("public_key")
                    short_id = reality.get("short_id")
                    if not isinstance(public_key, str) or not public_key:
                        raise ConfigSecurityError("Reality public_key is required")
                    try:
                        padded_key = public_key + ("=" * (-len(public_key) % 4))
                        decoded_key = base64.b64decode(
                            padded_key, altchars=b"-_", validate=True
                        )
                    except (binascii.Error, ValueError):
                        raise ConfigSecurityError("Reality public_key must be valid base64") from None
                    if len(decoded_key) != 32:
                        raise ConfigSecurityError("Reality public_key must decode to 32 bytes")
                    if short_id is not None and (
                        not isinstance(short_id, str)
                        or len(short_id) > 16
                        or len(short_id) % 2 != 0
                        or any(character not in "0123456789abcdefABCDEF" for character in short_id)
                    ):
                        raise ConfigSecurityError(
                            "Reality short_id must be up to 8 bytes of hexadecimal"
                        )

    if not has_proxy:
        raise ConfigSecurityError("Managed config must contain a supported proxy outbound")


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ConfigSecurityError("Config JSON has duplicate keys")
        result[key] = value
    return result


@dataclass(frozen=True)
class _Node:
    tag: str
    type: str
    data: dict[str, object]
    endpoint: bool


class _Policy:
    def __init__(self, root: dict[str, object]) -> None:
        self.root = root
        self.nodes: dict[str, _Node] = {}
        self.outbounds: dict[str, _Node] = {}
        self.endpoints: dict[str, _Node] = {}
        self.safety: dict[str, str] = {}
        self.visiting: set[str] = set()
        self.dns_tags: dict[str, dict[str, object]] = {}

    def validate(self) -> None:
        self._read_nodes()
        self._validate_node_security()
        self._validate_dns()
        self._validate_route()
        self._validate_dependency_cycles()
        self._validate_cross_dns_proxy_cycles()

    def validate_secure_dns(self) -> None:
        self.validate()
        if not self._validate_tun_dns_routing():
            return
        self._validate_dns_egress()

    def _read_nodes(self) -> None:
        for entry in self._optional_array(self.root, "outbounds"):
            if not isinstance(entry, dict):
                self._invalid()
            node = self._read_node(entry, endpoint=False)
            self.outbounds[node.tag] = node
        for entry in self._optional_array(self.root, "endpoints"):
            if not isinstance(entry, dict):
                self._invalid()
            node = self._read_node(entry, endpoint=True)
            self.endpoints[node.tag] = node

    def _read_node(self, entry: dict[str, object], endpoint: bool) -> _Node:
        node_type = entry.get("type")
        tag = entry.get("tag")
        if not isinstance(node_type, str) or not node_type.strip():
            self._invalid()
        if not isinstance(tag, str) or not tag.strip():
            self._invalid()
        if not endpoint and "tls" in entry:
            tls = entry["tls"]
            if not isinstance(tls, dict):
                self._invalid()
            if "enabled" in tls and not isinstance(tls["enabled"], bool):
                self._invalid()
        node = _Node(tag, node_type.lower(), entry, endpoint)
        if tag in self.nodes:
            self._invalid()
        self.nodes[tag] = node
        return node

    def _optional_array(
        self, parent: dict[str, object], name: str
    ) -> list[object]:
        if name not in parent:
            return []
        value = parent[name]
        if value is None:
            return []
        if not isinstance(value, list):
            self._invalid()
        return value

    def _validate_node_security(self) -> None:
        for node in self.outbounds.values():
            self._safety_of(node)
        for node in self.endpoints.values():
            self._safety_of(node)

    def _safety_of(self, node: _Node) -> str:
        if node.tag in self.safety:
            return self.safety[node.tag]
        if node.tag in self.visiting:
            self._invalid()
        self.visiting.add(node.tag)
        if node.endpoint:
            result = self._endpoint_safety(node)
        elif node.type == "direct":
            result = UNSAFE
        elif node.type == "block":
            result = BLOCK
        elif node.type == "shadowtls":
            self._require_tls(node)
            result = NOT_EGRESS
        elif node.type in {"selector", "urltest"}:
            result = self._group_safety(node)
        elif node.type == "http":
            result = SECURE if self._tls_enabled(node) else UNSAFE
        elif node.type == "socks":
            result = UNSAFE
        elif node.type in {"vless", "trojan"}:
            result = SECURE if self._tls_enabled(node) else UNSAFE
        elif node.type == "vmess":
            result = self._validate_vmess(node)
        elif node.type == "shadowsocks":
            result = self._validate_shadowsocks(node)
        elif node.type in TLS_REQUIRED_OUTBOUNDS:
            self._require_tls(node)
            result = SECURE
        elif node.type in ENCRYPTED_OUTBOUNDS:
            result = SECURE
        else:
            self._invalid()
        self.visiting.remove(node.tag)
        self.safety[node.tag] = result
        return result

    def _endpoint_safety(self, node: _Node) -> str:
        if node.type in {"wireguard", "tailscale"}:
            return SECURE
        if node.type == "openconnect":
            self._validate_openconnect(node)
            return SECURE
        if node.type == "openvpn-client":
            self._validate_openvpn_client(node)
            return SECURE
        self._invalid()

    def _group_safety(self, node: _Node) -> str:
        members = node.data.get("outbounds")
        if not isinstance(members, list) or not members:
            self._invalid()
        member_tags: list[str] = []
        for member in members:
            if not isinstance(member, str) or not member.strip():
                self._invalid()
            if member in member_tags:
                self._invalid()
            member_tags.append(member)
        if "default" in node.data:
            default = node.data["default"]
            if not isinstance(default, str):
                self._invalid()
            if default and default not in member_tags:
                self._invalid()
        all_block = True
        for tag in member_tags:
            member = self.nodes.get(tag)
            if member is None:
                self._invalid()
            member_safety = self._safety_of(member)
            if member_safety == SECURE:
                all_block = False
            elif member_safety != BLOCK:
                self._invalid()
        return BLOCK if all_block else SECURE

    def _validate_vmess(self, node: _Node) -> str:
        security = node.data.get("security", "auto")
        if not isinstance(security, str):
            self._invalid()
        security = security.lower()
        if security not in VMESS_SECURITY:
            self._invalid()
        tls_on = self._tls_enabled(node)
        if security in PLAINTEXT_VMESS_SECURITY and not tls_on:
            return UNSAFE
        return SECURE

    def _validate_shadowsocks(self, node: _Node) -> str:
        method = node.data.get("method")
        if not isinstance(method, str) or not method.strip():
            self._invalid()
        method = method.lower()
        if method == "none":
            return UNSAFE
        if method not in SHADOWSOCKS_METHODS:
            self._invalid()
        return SECURE

    def _validate_openvpn_client(self, node: _Node) -> None:
        mode = node.data.get("mode", "tls")
        if not isinstance(mode, str):
            self._invalid()
        mode = mode.lower()
        if mode == "tls":
            tls = node.data.get("tls")
            if not isinstance(tls, dict):
                self._invalid()
            self._validate_tls_options(tls)
            profile = self._string_option(tls, "certificate_profile")
            if profile is not None and profile.strip().lower() == "insecure":
                self._invalid()
            if self._has_non_empty_list(node.data, "static_key"):
                self._invalid()
            if self._has_non_empty_string(node.data, "static_key_path"):
                self._invalid()
            if self._has_non_empty_string(node.data, "key_direction"):
                self._invalid()
            self._validate_openvpn_data_cipher(self._string_option(node.data, "cipher"))
            data_ciphers = self._string_list(node.data, "data_ciphers")
            if data_ciphers is not None:
                for value in data_ciphers:
                    self._validate_openvpn_data_cipher(value)
            self._validate_openvpn_data_cipher(
                self._string_option(node.data, "data_ciphers_fallback")
            )
            self._validate_openvpn_auth(node.data)
        elif mode == "static_key":
            if node.data.get("tls") is not None:
                self._invalid()
            if self._has_non_empty_list(node.data, "data_ciphers"):
                self._invalid()
            if self._has_non_empty_string(node.data, "data_ciphers_fallback"):
                self._invalid()
            has_key = self._has_non_empty_list(node.data, "static_key") or self._has_non_empty_string(
                node.data, "static_key_path"
            )
            if not has_key:
                self._invalid()
            cipher = self._string_option(node.data, "cipher")
            if (
                cipher is None
                or not cipher.strip()
                or cipher.upper() not in OPENVPN_STATIC_KEY_CIPHERS
            ):
                self._invalid()
            self._validate_openvpn_auth(node.data)
        else:
            self._invalid()

    def _validate_openvpn_data_cipher(self, value: str | None) -> None:
        if value is None or not value.strip():
            return
        if value.upper() not in OPENVPN_AEAD_CIPHERS:
            self._invalid()

    def _validate_openvpn_auth(self, data: dict[str, object]) -> None:
        auth = self._string_option(data, "auth")
        if auth is None or not auth.strip():
            return
        if auth.upper() not in OPENVPN_AUTH_DIGESTS:
            self._invalid()

    def _validate_openconnect(self, node: _Node) -> None:
        if self._boolean_option(node.data, "allow_insecure_crypto", False):
            self._invalid()
        if "tls" not in node.data:
            return
        tls = node.data["tls"]
        if not isinstance(tls, dict):
            self._invalid()
        self._validate_tls_options(tls)

    @staticmethod
    def _has_non_empty_list(data: dict[str, object], name: str) -> bool:
        if name not in data:
            return False
        value = data[name]
        if value is None:
            return False
        if not isinstance(value, list):
            _Policy._invalid()
        return bool(value)

    @staticmethod
    def _has_non_empty_string(data: dict[str, object], name: str) -> bool:
        if name not in data:
            return False
        value = data[name]
        if value is None:
            return False
        if not isinstance(value, str):
            _Policy._invalid()
        return bool(value)

    @staticmethod
    def _string_option(data: dict[str, object], name: str) -> str | None:
        if name not in data:
            return None
        value = data[name]
        if value is None:
            return None
        if not isinstance(value, str):
            _Policy._invalid()
        return value

    @staticmethod
    def _string_list(data: dict[str, object], name: str) -> list[str] | None:
        if name not in data:
            return None
        value = data[name]
        if value is None:
            return None
        if not isinstance(value, list):
            _Policy._invalid()
        result: list[str] = []
        for item in value:
            if not isinstance(item, str) or not item.strip():
                _Policy._invalid()
            result.append(item)
        return result

    @staticmethod
    def _boolean_option(data: dict[str, object], name: str, default: bool) -> bool:
        if name not in data:
            return default
        value = data[name]
        if value is None:
            return default
        if not isinstance(value, bool):
            _Policy._invalid()
        return value

    def _validate_tls_options(self, tls: dict[str, object]) -> None:
        if "insecure" in tls:
            insecure = tls["insecure"]
            if not isinstance(insecure, bool):
                self._invalid()
            if insecure:
                self._invalid()
        self._validate_tls_version(tls, "min_version")
        self._validate_tls_version(tls, "max_version")
        profile = self._string_option(tls, "certificate_profile")
        if profile is not None and profile.strip().lower() == "insecure":
            self._invalid()

    def _validate_tls_version(self, tls: dict[str, object], name: str) -> None:
        version = self._string_option(tls, name)
        if version is None or not version.strip():
            return
        if version.strip().lower() not in TLS_SAFE_VERSIONS:
            self._invalid()

    def _tls_enabled(self, node: _Node) -> bool:
        if "tls" not in node.data:
            return False
        tls = node.data["tls"]
        if not isinstance(tls, dict):
            self._invalid()
        if "enabled" not in tls:
            return False
        enabled = tls["enabled"]
        if not isinstance(enabled, bool):
            self._invalid()
        if enabled:
            self._validate_tls_options(tls)
        return enabled

    def _require_tls(self, node: _Node) -> None:
        if not self._tls_enabled(node):
            self._invalid()

    def _validate_route(self) -> None:
        route = self.root.get("route")
        if route is not None and not isinstance(route, dict):
            self._invalid()
        final_tag: str | None = None
        if isinstance(route, dict) and "final" in route:
            final = route["final"]
            if not isinstance(final, str):
                self._invalid()
            final_tag = final or None
        self._validate_final(final_tag)
        if not isinstance(route, dict):
            return
        rules = route.get("rules")
        if rules is not None:
            if not isinstance(rules, list):
                self._invalid()
            for rule in rules:
                if not isinstance(rule, dict):
                    self._invalid()
                self._validate_rule(rule, nested=False)
        self._validate_download_detour(route.get("geoip"))
        self._validate_download_detour(route.get("geosite"))

    def _validate_final(self, tag: str | None) -> None:
        if tag is not None:
            target = self.nodes.get(tag)
            if target is None:
                self._invalid()
        else:
            target = next(iter(self.outbounds.values()), None)
            if target is None:
                self._invalid()
        self._require_egress_allowed(target)

    def _require_egress_allowed(self, node: _Node) -> None:
        if self._safety_of(node) not in {SECURE, BLOCK}:
            self._invalid()

    def _validate_rule(self, rule: dict[str, object], nested: bool) -> None:
        rule_type = rule.get("type", "default")
        if not isinstance(rule_type, str):
            self._invalid()
        rule_type = rule_type.lower() or "default"
        if rule_type == "default":
            pass
        elif rule_type == "logical":
            mode = rule.get("mode")
            if not isinstance(mode, str) or mode.lower() not in LOGICAL_MODES:
                self._invalid()
            children = rule.get("rules")
            if not isinstance(children, list) or not children:
                self._invalid()
            for child in children:
                if not isinstance(child, dict):
                    self._invalid()
                self._validate_rule(child, nested=True)
        else:
            self._invalid()

        if nested:
            if "action" in rule or "outbound" in rule:
                self._invalid()
            return

        action = rule.get("action", "route")
        if not isinstance(action, str):
            self._invalid()
        action = action.lower() or "route"
        outbound_tag = rule.get("outbound")
        if outbound_tag is not None and not isinstance(outbound_tag, str):
            self._invalid()

        if action == "route":
            if not isinstance(outbound_tag, str) or not outbound_tag.strip():
                self._invalid()
            target = self.nodes.get(outbound_tag)
            if target is None:
                self._invalid()
            self._require_egress_allowed(target)
        elif action == "bypass":
            if isinstance(outbound_tag, str) and outbound_tag:
                target = self.nodes.get(outbound_tag)
                if target is None:
                    self._invalid()
                self._require_egress_allowed(target)
        elif action in {"route-options", "reject", "hijack-dns", "sniff", "resolve"}:
            if isinstance(outbound_tag, str) and outbound_tag:
                target = self.nodes.get(outbound_tag)
                if target is None:
                    self._invalid()
                self._require_egress_allowed(target)
            if action == "resolve":
                self._validate_dns_server_field(rule)
        else:
            self._invalid()

    def _validate_download_detour(self, container: object) -> None:
        if container is None:
            return
        if not isinstance(container, dict):
            self._invalid()
        detour = container.get("download_detour")
        if detour is None:
            return
        if not isinstance(detour, str):
            self._invalid()
        if detour:
            target = self.nodes.get(detour)
            if target is None:
                self._invalid()
            self._require_egress_allowed(target)

    def _validate_dns(self) -> None:
        dns = self.root.get("dns")
        if dns is None:
            self._validate_node_domain_resolvers()
            self._validate_default_domain_resolver()
            return
        if not isinstance(dns, dict):
            self._invalid()
        servers = dns.get("servers")
        if servers is not None:
            if not isinstance(servers, list):
                self._invalid()
            for index, server in enumerate(servers):
                if not isinstance(server, dict):
                    self._invalid()
                server_type = server.get("type")
                if not isinstance(server_type, str) or not server_type.strip():
                    self._invalid()
                if server_type.lower() not in DNS_TYPES:
                    self._invalid()
                tag = server.get("tag", str(index))
                if not isinstance(tag, str) or not tag.strip():
                    self._invalid()
                if tag in self.dns_tags:
                    self._invalid()
                self.dns_tags[tag] = server
                detour = server.get("detour")
                if detour is not None:
                    if not isinstance(detour, str):
                        self._invalid()
                    if detour and detour not in self.nodes:
                        self._invalid()

        self._validate_node_domain_resolvers()
        final = dns.get("final")
        if final is not None:
            if not isinstance(final, str):
                self._invalid()
            if final and final not in self.dns_tags:
                self._invalid()

        for server in self.dns_tags.values():
            resolver = server.get("domain_resolver")
            if resolver is not None:
                reference = self._dns_reference(resolver)
                if reference and reference not in self.dns_tags:
                    self._invalid()

        self._validate_dns_dependency_cycles()

        rules = dns.get("rules")
        if rules is not None:
            if not isinstance(rules, list):
                self._invalid()
            for rule in rules:
                if not isinstance(rule, dict):
                    self._invalid()
                self._validate_dns_rule(rule, nested=False)

        self._validate_default_domain_resolver()

    def _validate_dns_rule(self, rule: dict[str, object], nested: bool) -> None:
        rule_type = rule.get("type", "default")
        if not isinstance(rule_type, str):
            self._invalid()
        rule_type = rule_type.lower() or "default"
        if rule_type == "default":
            pass
        elif rule_type == "logical":
            mode = rule.get("mode")
            if not isinstance(mode, str) or mode.lower() not in LOGICAL_MODES:
                self._invalid()
            children = rule.get("rules")
            if not isinstance(children, list) or not children:
                self._invalid()
            for child in children:
                if not isinstance(child, dict):
                    self._invalid()
                self._validate_dns_rule(child, nested=True)
        else:
            self._invalid()

        if nested:
            if "action" in rule or "server" in rule:
                self._invalid()
            return

        action = rule.get("action", "route")
        if not isinstance(action, str):
            self._invalid()
        action = action.lower() or "route"
        if action in {"route", "evaluate", "respond", "route-options", "reject", "predefined"}:
            if action in {"route", "evaluate"}:
                server = rule.get("server")
                if server is not None:
                    if (
                        not isinstance(server, str)
                        or not server.strip()
                        or server not in self.dns_tags
                    ):
                        self._invalid()
        else:
            self._invalid()

    def _validate_node_domain_resolvers(self) -> None:
        for node in self.nodes.values():
            resolver = node.data.get("domain_resolver")
            if resolver is None:
                continue
            reference = self._dns_reference(resolver)
            if reference and reference not in self.dns_tags:
                self._invalid()

    def _validate_default_domain_resolver(self) -> None:
        route = self.root.get("route")
        if not isinstance(route, dict):
            return
        resolver = route.get("default_domain_resolver")
        if resolver is None:
            return
        reference = self._dns_reference(resolver)
        if reference and reference not in self.dns_tags:
            self._invalid()

    def _validate_dns_server_field(self, rule: dict[str, object]) -> None:
        server = rule.get("server")
        if server is None:
            return
        if not isinstance(server, str):
            self._invalid()
        if server and server not in self.dns_tags:
            self._invalid()

    def _dns_reference(self, value: object) -> str:
        if isinstance(value, str):
            return value
        if isinstance(value, dict):
            server = value.get("server")
            if isinstance(server, str) and server:
                return server
        self._invalid()

    def _validate_dns_dependency_cycles(self) -> None:
        state: dict[str, int] = {}

        def visit(tag: str) -> None:
            if state.get(tag) == 1:
                self._invalid()
            if state.get(tag) == 2:
                return
            state[tag] = 1
            server = self.dns_tags.get(tag)
            if server is None:
                self._invalid()
            resolver = server.get("domain_resolver")
            if resolver is not None:
                reference = self._dns_reference(resolver)
                if reference:
                    visit(reference)
            state[tag] = 2

        for tag in self.dns_tags:
            visit(tag)

    def _validate_dependency_cycles(self) -> None:
        state: dict[str, int] = {}

        def visit(tag: str) -> None:
            if state.get(tag) == 1:
                self._invalid()
            if state.get(tag) == 2:
                return
            state[tag] = 1
            node = self.nodes.get(tag)
            if node is None:
                self._invalid()
            for dependency in self._dependencies_of(node):
                visit(dependency)
            state[tag] = 2

        for tag in self.nodes:
            visit(tag)

    def _validate_cross_dns_proxy_cycles(self) -> None:
        # DNS servers can detour through outbounds, while outbounds can use DNS
        # servers as domain_resolver. Separate DNS-only and outbound-only DFS
        # passes miss cycles that cross this boundary.
        state: dict[tuple[str, str], int] = {}

        def visit(kind: str, tag: str) -> None:
            key = (kind, tag)
            if state.get(key) == 1:
                self._invalid()
            if state.get(key) == 2:
                return
            state[key] = 1
            dependencies: list[tuple[str, str]] = []
            if kind == "out":
                node = self.nodes.get(tag)
                if node is None:
                    self._invalid()
                dependencies.extend(("out", value) for value in self._dependencies_of(node))
                resolver = node.data.get("domain_resolver")
                if resolver is not None:
                    reference = self._dns_reference(resolver)
                    if reference:
                        dependencies.append(("dns", reference))
            else:
                server = self.dns_tags.get(tag)
                if server is None:
                    self._invalid()
                detour = server.get("detour")
                if detour is not None:
                    if not isinstance(detour, str):
                        self._invalid()
                    if detour:
                        if detour not in self.nodes:
                            self._invalid()
                        dependencies.append(("out", detour))
                resolver = server.get("domain_resolver")
                if resolver is not None:
                    reference = self._dns_reference(resolver)
                    if reference:
                        dependencies.append(("dns", reference))
            for dependency_kind, dependency_tag in dependencies:
                visit(dependency_kind, dependency_tag)
            state[key] = 2

        for tag in self.nodes:
            visit("out", tag)
        for tag in self.dns_tags:
            visit("dns", tag)

    def _dependencies_of(self, node: _Node) -> list[str]:
        dependencies: list[str] = []
        detour = node.data.get("detour")
        if detour is not None:
            if not isinstance(detour, str):
                self._invalid()
            if detour:
                if detour not in self.nodes:
                    self._invalid()
                dependencies.append(detour)
        if not node.endpoint and node.type in {"selector", "urltest"}:
            members = node.data.get("outbounds")
            if not isinstance(members, list):
                self._invalid()
            for tag in members:
                if not isinstance(tag, str) or not tag.strip() or tag not in self.nodes:
                    self._invalid()
                dependencies.append(tag)
        return dependencies

    def _validate_tun_dns_routing(self) -> bool:
        found = False
        for inbound in self._optional_array(self.root, "inbounds"):
            if not isinstance(inbound, dict):
                self._invalid()
            inbound_type = inbound.get("type")
            if not isinstance(inbound_type, str) or inbound_type.lower() != "tun":
                continue
            found = True
            self._validate_tun_inbound_dns(inbound)
        return found

    def _validate_tun_inbound_dns(self, inbound: dict[str, object]) -> None:
        # Android only receives DNS servers and routes when libbox's auto_route is on.
        if inbound.get("auto_route") is not True:
            self._invalid_dns()
        dns_mode = inbound.get("dns_mode")
        if dns_mode is not None:
            if not isinstance(dns_mode, str):
                self._invalid_dns()
            mode = dns_mode.lower()
            if mode and mode not in {"native", "hijack"}:
                self._invalid_dns()
        prefixes = self._read_tun_prefixes(inbound)
        if not prefixes:
            self._invalid_dns()
        explicit_dns = self._read_dns_addresses(inbound)
        if explicit_dns:
            # The interface's own prefix is the only route we can prove here.
            for address in explicit_dns:
                if not any(address in network for network, _ in prefixes):
                    self._invalid_dns()
        elif not any(
            self._has_next_address(network, address)
            for network, address in prefixes
        ):
            # libbox derives the TUN DNS address from the next address in the first
            # prefix. If no prefix has room, Android gets no VPN DNS.
            self._invalid_dns()

    def _read_tun_prefixes(
        self, inbound: dict[str, object]
    ) -> list[
        tuple[
            ipaddress.IPv4Network | ipaddress.IPv6Network,
            ipaddress.IPv4Address | ipaddress.IPv6Address,
        ]
    ]:
        prefixes: list[
            tuple[
                ipaddress.IPv4Network | ipaddress.IPv6Network,
                ipaddress.IPv4Address | ipaddress.IPv6Address,
            ]
        ] = []
        for name in ("address", "inet4_address", "inet6_address"):
            prefixes.extend(self._read_prefix_list(inbound, name))
        return prefixes

    def _read_prefix_list(
        self, container: dict[str, object], name: str
    ) -> list[
        tuple[
            ipaddress.IPv4Network | ipaddress.IPv6Network,
            ipaddress.IPv4Address | ipaddress.IPv6Address,
        ]
    ]:
        value = container.get(name)
        if value is None:
            return []
        if not isinstance(value, list):
            self._invalid_dns()
        prefixes: list[
            tuple[
                ipaddress.IPv4Network | ipaddress.IPv6Network,
                ipaddress.IPv4Address | ipaddress.IPv6Address,
            ]
        ] = []
        for entry in value:
            if not isinstance(entry, str) or not entry.strip():
                self._invalid_dns()
            prefixes.append(self._parse_prefix(entry))
        return prefixes

    def _parse_prefix(
        self, value: str
    ) -> tuple[
        ipaddress.IPv4Network | ipaddress.IPv6Network,
        ipaddress.IPv4Address | ipaddress.IPv6Address,
    ]:
        text = value.strip()
        if not text:
            self._invalid_dns()
        if "/" in text:
            address_text, prefix_text = text.rsplit("/", 1)
            try:
                address = ipaddress.ip_address(address_text)
                prefix = int(prefix_text)
            except (TypeError, ValueError):
                self._invalid_dns()
            if prefix < 0 or prefix > address.max_prefixlen:
                self._invalid_dns()
            try:
                network = ipaddress.ip_network(f"{address}/{prefix}", strict=False)
            except ValueError:
                self._invalid_dns()
        else:
            try:
                address = ipaddress.ip_address(text)
                network = ipaddress.ip_network(text, strict=False)
            except ValueError:
                self._invalid_dns()
        return network, address

    def _read_dns_addresses(
        self, inbound: dict[str, object]
    ) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        value = inbound.get("dns_address")
        if value is None:
            return []
        if not isinstance(value, list):
            self._invalid_dns()
        addresses: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
        for entry in value:
            if not isinstance(entry, str) or not entry.strip():
                self._invalid_dns()
            try:
                addresses.append(ipaddress.ip_address(entry.strip()))
            except ValueError:
                self._invalid_dns()
        return addresses

    @staticmethod
    def _has_next_address(
        network: ipaddress.IPv4Network | ipaddress.IPv6Network,
        address: ipaddress.IPv4Address | ipaddress.IPv6Address,
    ) -> bool:
        try:
            next_address = address + 1
        except (TypeError, ValueError):
            return False
        return next_address in network

    def _validate_dns_egress(self) -> None:
        dns = self.root.get("dns")
        if not isinstance(dns, dict):
            self._invalid_dns()
        servers = dns.get("servers")
        if not isinstance(servers, list) or not servers:
            self._invalid_dns()
        first_tag = next(iter(self.dns_tags), None)
        if first_tag is None:
            self._invalid_dns()
        final = dns.get("final")
        if final is None:
            final = first_tag
        if not isinstance(final, str):
            self._invalid_dns()
        if not final:
            final = first_tag
        query_serving = {final}
        rules = dns.get("rules")
        if rules is not None:
            if not isinstance(rules, list):
                self._invalid_dns()
            for rule in rules:
                if not isinstance(rule, dict):
                    self._invalid_dns()
                self._collect_dns_rule_servers(
                    rule, nested=False, into=query_serving
                )
        route = self.root.get("route")
        if isinstance(route, dict):
            route_rules = route.get("rules")
            if isinstance(route_rules, list):
                for rule in route_rules:
                    if not isinstance(rule, dict):
                        self._invalid_dns()
                    self._collect_route_resolve_dns_servers(
                        rule, nested=False, into=query_serving
                    )
        for tag in query_serving:
            server = self.dns_tags.get(tag)
            if server is None:
                self._invalid_dns()
            self._require_dns_server_egress_allowed(server)

    def _collect_dns_rule_servers(
        self, rule: dict[str, object], nested: bool, into: set[str]
    ) -> None:
        rule_type = rule.get("type")
        if rule_type is None:
            type_name = "default"
        elif isinstance(rule_type, str):
            type_name = rule_type.lower() or "default"
        else:
            self._invalid_dns()
        if type_name == "logical":
            children = rule.get("rules")
            if not isinstance(children, list) or not children:
                self._invalid_dns()
            for child in children:
                if not isinstance(child, dict):
                    self._invalid_dns()
                self._collect_dns_rule_servers(
                    child, nested=True, into=into
                )
        elif type_name != "default":
            self._invalid_dns()
        if nested:
            return
        action = rule.get("action")
        if action is None:
            action_name = "route"
        elif isinstance(action, str):
            action_name = action.lower() or "route"
        else:
            self._invalid_dns()
        if action_name in {"route", "evaluate"}:
            server = rule.get("server")
            if not isinstance(server, str) or not server.strip():
                self._invalid_dns()
            into.add(server)
        elif action_name not in {
            "respond",
            "reject",
            "predefined",
            "route-options",
        }:
            self._invalid_dns()

    def _collect_route_resolve_dns_servers(
        self, rule: dict[str, object], nested: bool, into: set[str]
    ) -> None:
        rule_type = rule.get("type", "default")
        if not isinstance(rule_type, str):
            self._invalid_dns()
        type_name = rule_type.lower() or "default"
        if type_name == "logical":
            children = rule.get("rules")
            if not isinstance(children, list) or not children:
                self._invalid_dns()
            for child in children:
                if not isinstance(child, dict):
                    self._invalid_dns()
                self._collect_route_resolve_dns_servers(
                    child, nested=True, into=into
                )
        elif type_name != "default":
            self._invalid_dns()
        if nested:
            return
        action = rule.get("action", "route")
        if not isinstance(action, str):
            self._invalid_dns()
        if action.lower() == "resolve":
            server = rule.get("server")
            if isinstance(server, str) and server.strip():
                into.add(server)

    def _require_dns_server_egress_allowed(
        self, server: dict[str, object]
    ) -> None:
        server_type = server.get("type")
        if not isinstance(server_type, str) or not server_type.strip():
            self._invalid_dns()
        type_name = server_type.lower()
        if type_name in {"hosts", "fakeip"}:
            return
        if type_name in {"local", "dhcp", "mdns", "resolved"}:
            self._invalid_dns()
        if type_name == "tailscale":
            self._require_endpoint_dns(server, "tailscale")
            return
        if type_name == "openconnect":
            self._require_endpoint_dns(server, "openconnect")
            return
        if type_name == "openvpn":
            self._require_endpoint_dns(server, "openvpn-client")
            return
        if type_name in {"udp", "tcp", "tls", "https", "quic", "h3"}:
            self._require_secure_detour(server)
            return
        self._invalid_dns()

    def _require_endpoint_dns(
        self, server: dict[str, object], expected_type: str
    ) -> None:
        endpoint_tag = server.get("endpoint")
        if not isinstance(endpoint_tag, str) or not endpoint_tag.strip():
            self._invalid_dns()
        endpoint = self.nodes.get(endpoint_tag)
        if (
            endpoint is None
            or not endpoint.endpoint
            or endpoint.type != expected_type
        ):
            self._invalid_dns()
        if self._safety_of(endpoint) not in {SECURE, BLOCK}:
            self._invalid_dns()

    def _require_secure_detour(self, server: dict[str, object]) -> None:
        address = server.get("server")
        if not isinstance(address, str) or not address.strip():
            self._invalid_dns()
        detour = server.get("detour")
        if not isinstance(detour, str) or not detour.strip():
            self._invalid_dns()
        target = self.nodes.get(detour)
        if target is None:
            self._invalid_dns()
        if self._safety_of(target) not in {SECURE, BLOCK}:
            self._invalid_dns()

    @staticmethod
    def _invalid_dns() -> None:
        raise ConfigSecurityError(
            "Config has no trustworthy secure DNS egress"
        )

    @staticmethod
    def _invalid() -> None:
        raise ConfigSecurityError(
            "Config has no trustworthy secure payload egress"
        )


def _require_encrypted_vless_link(link: str) -> None:
    try:
        parsed = urlsplit(link)
    except ValueError:
        raise ConfigSecurityError("VLESS link is not valid") from None

    parameters = parse_qs(parsed.query, keep_blank_values=True)
    security_values = parameters.get("security", [])
    if (
        len(security_values) != 1
        or security_values[0].lower() not in ENCRYPTED_VLESS_SECURITY
    ):
        raise ConfigSecurityError(
            "VLESS link without TLS or Reality is not encrypted"
        )
    for name in ("allowInsecure", "allow_insecure", "insecure", "allowinsecure"):
        values = parameters.get(name)
        if not values:
            continue
        if len(values) != 1 or values[0].strip().lower() not in {"false", "0"}:
            raise ConfigSecurityError(
                "VLESS link disables TLS certificate verification"
            )
    profile_values = parameters.get("certificate_profile", [])
    if profile_values:
        if (
            len(profile_values) != 1
            or profile_values[0].strip().lower() not in {"preferred", "suiteb"}
        ):
            raise ConfigSecurityError(
                "VLESS link uses an untrusted certificate profile"
            )
