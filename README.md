# MS VPN (Customer VPN Android)

Android VPN client and FastAPI/SQLite backend built with Kotlin, Jetpack Compose, Android `VpnService`, and sing-box/libbox.

Product identity shown in the app: **MS VPN** by **Team Masir**, Software Development Team,
Managed by **Ammar Shahnawazi**, Developer: **Ammar Shahnawazi**. The in-app contact section is
an explicit placeholder because no verified email, phone, website, or social account was supplied.
It never displays invented contact values. The Android application ID remains `ir.customer.vpn`
so existing installs keep their identity and data; only the display name and UI branding changed.

## Repository status (2026-12-25)

Reconnaissance of this public snapshot found that five source files referenced by the
committed code and tests were absent: `tunnel/CustomerVpnService.kt`,
`tunnel/VpnStatus.kt`, `tunnel/VpnStatusGuard.kt`, `tunnel/EgressVerifier.kt`, and
`api/ConnectivityProbe.kt`. The project did not compile. They are implemented on the
dedicated branch `fix/restore-vpn-service-build` against the pinned libbox 1.14.4 API
(verified by AAR and `libbox.so` hashes), without changing the intended architecture.
See `MIGRATION_STATUS.md` for the snapshot provenance and the restoration boundary.

This restoration makes the code build and the state machine testable. It does **not**
claim a live tunnel, proxy egress, or internet access: those still require one
authorized configuration on a physical device or emulator with network access.

## Build and test

```bash
# Android JVM tests, lint, debug, instrumentation, and unsigned release
./gradlew --no-daemon :app:testDebugUnitTest :app:lintDebug \
  :app:assembleDebug :app:assembleDebugAndroidTest :app:assembleRelease

# Backend
cd backend
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
PYTHONPATH=. pytest -q
```

The debug APK is signed by the Android debug certificate and is installable for testing.
The release APK is unsigned unless an authorized signing configuration is supplied through
CI secrets; this repository contains no release signing key. Do not publish an unsigned APK.

GitHub Actions uploads `ms-vpn-debug-apks`, `ms-vpn-instrumentation-apk`, and
`ms-vpn-release-unsigned-apks` for each run. Download them from the run's Artifacts section.
The emulator job is separate because hosted runners may lack reliable KVM acceleration.

## Release signing

No release signing key is present in this repository, and the release artifact is
unsigned. To produce a signed release, the owner must supply an authorized keystore
outside source control:

1. Create the keystore on a trusted machine with `keytool` and store it outside the repo.
2. Base64-encode it and add it to GitHub Actions secrets as `RELEASE_KEYSTORE_BASE64`.
3. Add `RELEASE_STORE_PASSWORD`, `RELEASE_KEY_ALIAS`, and `RELEASE_KEY_PASSWORD` as
   secrets. Never commit the keystore, passwords, or decoded files.
4. Configure the Gradle release `signingConfig` to read those values from environment
   variables at build time, or sign the unsigned APK in a controlled release job.
5. Verify with `apksigner verify --print-certs app-release.apk` before distribution.

Until those secrets and signing configuration exist, use the debug APK only for internal
testing and never publish the unsigned release APK.

## Seven-layer architecture in this repository

1. **Presentation/UI** — `app/src/main/java/ir/customer/vpn/MainActivity.kt` and `ui/VpnViewModel.kt`
   provide Home, Servers, Subscription, and Account destinations plus a secondary Debug advanced area.
2. **Application/domain** — the ViewModel owns in-memory account, catalogue, subscription, and
   connection state; it never persists the bearer token or configuration.
3. **Connection management/lifecycle** — `tunnel/CustomerVpnService.kt` serialises connect,
   disconnect, revoke, startup timeout, heartbeat expiry, and core-stop events.
4. **VPN engine/config conversion** — `config/` parses subscriptions, converts supported share
   links, and enforces the TLS/DNS/payload-egress policy before libbox starts.
5. **Android network integration** — the service creates the real TUN descriptor, applies MTU,
   routes, DNS servers, and tracks the physical default interface for libbox.
6. **Backend/admin/account/subscription/server management** — `backend/app/main.py` and
   `backend/admin/index.html` provide per-customer token provisioning, catalogue, entitlement,
   session, allocation, audit, health, and account status APIs.
7. **Security/observability** — fail-closed config validation, no-store config/account responses,
   sanitised diagnostics, signature-protected status broadcasts, and explicit unverified-traffic states.

## Product goals

- Persian-first Android client with a simple connection experience.
- Controlled server catalogue: end users can view/select published servers but cannot mutate server configurations.
- Owner/admin management of servers, configuration validation, publication, disablement, version history, and rollback.
- Initial free/paid allocation target: 20% / 80% by server count, configurable from the backend.
- 90-minute non-subscriber allowance enforced by server time, not the device clock.
- Ad placements must never interrupt an active VPN tunnel.

## Current implementation (verified in repository)

- Android project configured for API 26+ and Java 17.
- Jetpack Compose UI provides Home, Servers, Subscription, and Account destinations; the Debug-only advanced area accepts an HTTPS subscription URL.
- Subscription fetcher restricts requests and redirects to HTTPS, limits redirects and response size, and avoids logging bearer URLs.
- Parser recognizes sing-box JSON and classifies VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, WireGuard, SOCKS, and HTTP share-link schemes.
- Share-link conversion now supports VLESS (TCP/WebSocket/gRPC with TLS or Reality), Trojan
  (TLS with TCP/WebSocket/gRPC), VMess (AEAD security, optional TLS, TCP/WebSocket/gRPC), and
  Shadowsocks (AEAD SIP002 and legacy links). It selects the first convertible supported entry
  in a mixed subscription. ShadowTLS is accepted in managed sing-box JSON only because there is
  no standard ShadowTLS share-link scheme.
- `tunnel/CustomerVpnService.kt` is the real Android host: a foreground `VpnService`
  that owns a single process-wide libbox core (`CoreGate`), a bounded startup watchdog,
  a libbox `CommandServer`/`PlatformInterface`, TUN creation from `TunOptions`,
  default-interface monitoring, socket protection for outbound dials, signature-protected
  status broadcasts, and teardown on timeout, disconnect, revoke, and destroy.
- On Android 13+ the app requests notification permission so the foreground VPN
  notification is visible. Denying it hides the notification but does not disable the tunnel.
- A libbox start that returns after the deadline is never adopted. A success without an
  observed Android TUN is a failure. Both facts are required before tunnel-established.
- The Compose UI has four primary destinations: Home, Servers, Subscription, and Account.
  It consumes a canonical connection state (disconnected, connecting, tunnel-established,
  traffic-verified, failed). The service publishes tunnel-established only after the core started
  and Android created a real TUN descriptor, and it never labels that state as verified internet access.
- Subscription and free-allowance status are read from the authenticated server-side
  `GET /v1/account/status` endpoint. Expiry and the 90-minute cumulative free allowance are enforced
  by the backend, not by the device clock.
- Managed (API-backed) connections run a bounded, authenticated reachability probe after tunnel-established and surface the result as "API reachable" (wire code `api_reachable`) while keeping the tunnel-established state. The probe never publishes traffic-verified.
- Managed connections acquire a server-issued session lease before the tunnel is reported
  usable, heartbeat every 30 seconds, and stop the lease on disconnect. A rejected or
  expired lease fails the tunnel closed with `session_unverified` rather than running
  without server-side allowance enforcement. Manually imported configs have no API
  credential and remain outside this enforcement path.
- CI runs JVM unit tests, lint, backend tests, assembles ABI-specific debug APKs and unsigned
  release APKs, and uploads them as workflow artifacts with SHA-256 files. It does not publish
  a public release or tag.
- Managed backend server configurations currently accept proxy outbounds of VLESS, Trojan,
  VMess, Shadowsocks, and ShadowTLS, plus the built-in routing outbounds direct, block,
  selector, and urltest. Endpoint-based configurations (including WireGuard and Tailscale
  endpoints), SOCKS/HTTP proxies, and other proxy families are not accepted by the managed
  catalogue yet. This is a backend product limitation, not a statement that sing-box itself
  cannot support those protocols.

## Instrumented tests that do not need a VPN server

`app/src/androidTest` runs on an emulator or device and is split by what it proves:

- `config/LibboxConfigSmokeTest` calls the real native libbox `checkConfig` and
  `hasTunInbound` on generated configs (WebSocket/TLS, plain TCP with Vision,
  Reality/gRPC) and on a SOCKS-only config that must not be treated as a VPN config.
- `tunnel/VpnServiceStartupTest` starts the real `CustomerVpnService` and asserts the
  start-up gates: missing VPN consent reports `permission_denied`; malformed JSON, a
  config without a TUN inbound, a plaintext payload, a TUN config without secure DNS,
  and a TUN config without `auto_route` report `invalid_config`; an empty config reports
  `invalid_config` after the service enters the foreground.
- `tunnel/TunEstablishmentTest` starts the service with a config whose proxy points at
  TEST-NET-1 (RFC 5737, never routed), then asserts that Android created a real TUN
  interface with the generated MTU and that the interface disappears on disconnect.

None of these tests contact a VPN server or prove that traffic reaches a proxy. A
tunnel-traffic result still requires one authorized real configuration on a physical
device, recorded with protocol, Android version, and sanitized diagnostics.

## Real-device acceptance checklist

Use only a server you are authorized to access. Never paste tokens, UUIDs, passwords, or
full configs into an issue, screenshot, or chat.

1. Install the debug APK matching the device ABI.
2. In Account, enter an HTTPS API URL and a token provisioned for that device/customer.
3. In Servers, refresh, select a server, and press connect. Grant Android VPN consent.
4. Confirm Home reaches “تونل برقرار (ترافیک تأیید نشده)” and the Android VPN key is present.
5. Browse a neutral page, then confirm DNS resolution and public IP behavior using a
   trusted independent check. Record only the result, not credentials.
6. Toggle Wi-Fi/mobile data and confirm the app shows the physical-network warning and the
   service either recovers the interface or fails closed with a visible error.
7. Disconnect and confirm the key icon disappears and the service/session is closed.
8. Test subscription expiry, free-allowance exhaustion, server disablement, and an invalid
   token. Each must produce an actionable error, never a false connected state.
9. Record device model, Android version, protocol, server label, timestamps, and sanitized
   diagnostics. Do not record raw configs or tokens.

## Not yet implemented or proven

- A real customer-authorized configuration has **not** been confirmed to connect on a physical device.
- End-to-end traffic verification is not implemented: the traffic-verified state is reserved for a real data-plane probe and is never published. The API reachability probe described below is **not** traffic verification.
- Android network-interface discovery and best-egress monitoring are implemented through ConnectivityManager; optional PlatformInterface integrations such as local DNS transport, neighbor monitoring, and connection-owner attribution remain disabled or minimal.
- Hysteria2, TUIC, WireGuard, SOCKS, and HTTP share-link conversion is not implemented.
  ShadowTLS is supported only as validated managed JSON, not as a share link.
- Kill switch and per-app split tunneling are not implemented. Android `VpnService` does not provide
  a portable, reliable kill-switch guarantee, and split tunneling requires a separate package-selection
  and Play-policy review. The app says so in its Account screen instead of implying support.
- Traffic statistics, ping, and speed are not displayed because no trustworthy measurement source is
  connected. The app does not fabricate them.
- Production hosting, PostgreSQL persistence, shared rate limiting, automated payment, customer
  self-service, catalogue versioning/rollback, and ads are not implemented. The backend now has
  database-backed per-customer tokens, server-side role checks, audit events, manual subscription
  grants, paid-config entitlement checks, and server-clock session enforcement, but it is still an
  MVP and not production-ready.
- CI success proves compilation, configured unit tests, and the emulator tests above only; it does not prove a real VPN tunnel or production readiness.

## Protocol support matrix (verified by code and unit tests)

| Protocol | Managed JSON catalogue | Share-link conversion | Verification here |
| --- | --- | --- | --- |
| VLESS | Yes | TCP/WebSocket/gRPC; TLS or Reality | JVM unit tests; native smoke test compiled, not run |
| Trojan | Yes | TLS; TCP/WebSocket/gRPC | JVM unit tests; native smoke test compiled, not run |
| VMess | Yes | AEAD security; optional TLS; TCP/WebSocket/gRPC | JVM unit tests; native smoke test compiled, not run |
| Shadowsocks | Yes | AEAD SIP002 and legacy links; no plugins | JVM unit tests; native smoke test compiled, not run |
| ShadowTLS | Yes | Not applicable (no standard share-link scheme) | Backend policy/JVM parser tests; native unverified |

The backend rejects a managed server whose protocol label does not match its sing-box outbounds,
rejects plaintext or unauthenticated ciphers, and revalidates the DNS and payload-egress policy when
a config is delivered. Native libbox `checkConfig` is exercised by the instrumented smoke test when
an emulator/device is available.

## Backend hardening and deployment

- Per-customer tokens are stored only as SHA-256 digests, with expiry and revocation.
  OWNER provisions USER/ADMIN tokens through `POST /v1/admin/tokens`; raw tokens are shown once.
- Environment `ADMIN_TOKEN`, `USER_TOKEN`, and `USER_TOKENS_JSON` remain bootstrap/development
  fallbacks. Production should keep only `OWNER_TOKEN` and use DB-backed customer tokens.
- Role checks are enforced server-side. A shared USER catalogue token cannot fetch configs or
  account status. Customer identity is bound to the bearer token.
- Failed authentication attempts and general/admin API traffic are rate-limited per client IP.
  The limiter is in-process; multi-replica deployments need a shared limiter.
- Admin and session mutations write audit events that exclude tokens, configs, passwords, and
  secrets. `GET /v1/admin/audit` exposes the sanitized log to OWNER/ADMIN.
- `/health` is liveness; `/health/ready` checks SQLite and the schema version.
- SQLite runs in WAL mode with idempotent in-place schema migration and a recorded
  `schema_version`. Docker runs as a non-root user with `no-new-privileges` and a readiness
  healthcheck. See `backend/README.md` for provisioning and deployment commands.
- SQLite and the in-process limiter are single-instance MVP choices. PostgreSQL, shared
  rate limiting, automated payments, and a customer portal remain production work.

## Account and subscription status API

`GET /v1/account/status` is authenticated with an individually provisioned customer token and returns
only the caller's entitlement and allowance state:

```json
{
  "subscription_active": false,
  "subscription_expires_at": null,
  "free_seconds_remaining": 5400,
  "free_limit_seconds": 5400,
  "active_session": false,
  "remaining_seconds": 5400,
  "server_time": 1765000000
}
```

The response is `Cache-Control: no-store` and contains no config, token, or internal user identifier.
The Android Subscription screen displays these server-authoritative values and labels them as the
last server reading, so a device clock change cannot reset or extend the allowance.

## Verification status (2026-12-25)

Branch `fix/restore-vpn-service-build`, based on public `main` at `1184d75`. The base
branch was not modified. Commands were run with Temurin JDK 17 and Android SDK 36.

```bash
./gradlew --no-daemon clean :app:testDebugUnitTest :app:lintDebug \
  :app:assembleDebug :app:assembleDebugAndroidTest :app:assembleRelease
# BUILD SUCCESSFUL
# JVM tests: 238, 0 failures, 0 errors, 0 skipped
# lint: 0 errors, 8 dependency/version warnings

cd backend && PYTHONPATH=. pytest -q
# 177 passed

./tools/verify-libbox-artifact.sh
# AAR (d2685924...) and all four libbox.so hashes match tools/libbox-artifact.json

OWNER_TOKEN=config-check-token docker compose config
# exit 0, valid configuration; no image was built because the Docker daemon is unavailable
```

Instrumented tests compiled into `app-debug-androidTest.apk` but were **not executed**:
this environment has no `/dev/kvm` and no Android emulator/system image. The native
`Libbox.checkConfig`/`hasTunInbound` smoke tests, the service start-up gate tests, the
TUN establishment test, and the startup-deadline test are written and compiled but unrun
here. CI has a separate emulator job; its result is reported on that run, not assumed here.
No real tunnel, DNS egress, public IP change, or internet traffic was validated.

APK SHA-256 (debug, installable for testing):

| ABI | SHA-256 |
| --- | --- |
| arm64-v8a | `e08800cc37e47f547175935bd785031c81dbaa5675f06712a8b1240136063c09` |
| armeabi-v7a | `238e62486ee806252fcdeee75f96f6026ceb7f0a1cba60f80253a957f5718f84` |
| x86_64 | `e80b3047d96bcb7a15ee07cf4ef0a816a11587d7c61755cce5275e6907e358df` |

Instrumentation APK: `80641a59923cf6b4b0843422e537a2dbb7a7b25465c5107735686197d6961ab2`.

APK SHA-256 (release, **unsigned**):

| ABI | SHA-256 |
| --- | --- |
| arm64-v8a | `1371c75efd25cdbeafc31f27749cfdf33dd5abf8f62a495b2dec1f6cf3d50192` |
| armeabi-v7a | `5a0ca8870bc20b0a76225a6f47d3110dee942ef3a94ad2303c7a3ec34bf43107` |
| x86_64 | `36657af0c03f89ba40342dc1826399c64041deba1b97a8a9dcb2552517e4076b` |

The debug APK is signed with the local Android Debug certificate (`CN=Android Debug`,
SHA-256 `f11c4d0b3e2e802d9df839a2018a44390d084b7d202ac836ace16bcbdfe6f121`; the
certificate is machine-generated and may differ on another machine). `apksigner` reports
`DOES NOT VERIFY` for the release APK. No release signing key exists in this repository.
Do not upload either artifact to a store.

Hashes are informational for the artifacts built in this environment and change on any
source or toolchain change. Use the workflow's `SHA256SUMS.txt` for CI-built files.

## API reachability probe (not traffic verification)

For managed connections only, the service issues one `GET /v1/connectivity/probe` to the configured backend after tunnel-established. The probe socket is deliberately not passed to `VpnService.protect()` and is not bound to a `Network`, so it uses the process default route, which is the app's own TUN while the tunnel is up. The request enforces HTTPS only, no redirects, bounded connect/read timeouts, and a 512-byte response cap, and it returns only `{"reachable": true}` from an authenticated endpoint. No endpoint URL, token, config, or raw error is logged.

What a successful probe proves: an authenticated request/response round trip completed while the TUN was the app's default route. It is reported as `api_reachable` with the tunnel still marked established.

What it does **not** prove: that the packet egressed through the remote proxy. The customer-supplied sing-box configuration may route the API host through a direct outbound, and this app cannot observe which outbound the core chose. Because that ambiguity cannot be resolved from the current architecture, a successful probe must never be reported as `traffic_verified`. A failed probe keeps `tunnel_established` with an explicit unverified warning and does not disconnect the tunnel. Manually imported configs carry no API credential and stay tunnel-established/unverified.

## Security and release constraints

1. Never commit production credentials, private keys, bearer subscription URLs, or raw customer configurations.
2. A configuration delivered to a device may be extracted by that device's user. Signatures provide authenticity/integrity, not secrecy.
3. Enforce OWNER/ADMIN permissions on the backend; hiding controls in the app is not authorization.
4. Enforce the free-use allowance on the backend using server time.
5. Payment automation is not assumed; admin-granted entitlements are acceptable for the first MVP.
6. The libbox Android artifact/source is GPL-3.0. Review license obligations and the intended distribution model before commercial delivery.

## DNS egress policy (narrow, not a complete DNS guarantee)

`SingBoxConfigSecurityValidator.requireSecureDns` (Android) and
`backend.app.config_security.require_secure_dns` (Python mirror) enforce the same
fail-closed rules for JSON configs that declare a TUN inbound. The backend applies them
when an admin creates a server and again when a config is delivered; the Android parser
and `CustomerVpnService` apply them before the native core starts.

What the policy rejects:

- A TUN config with no `dns` block, no servers, or an empty server list. sing-box 1.14.4
  then falls back to its implicit `local` server, which uses the platform resolver.
- A query-serving `local`, `dhcp`, `mdns`, or `resolved` server. These are platform or
  link-local egress, not the encrypted tunnel.
- A query-serving `udp`, `tcp`, `tls`, `https`, `quic`, or `h3` server without a
  `detour`. sing-box gives these a direct dialer by default.
- A DNS server whose `detour` target is `direct`, a plaintext proxy, a SOCKS/HTTP
  transport, or any other non-secure egress. A `block` detour is allowed because it fails
  closed.
- A `tailscale`, `openconnect`, or `openvpn` DNS server without the matching secure
  endpoint type.
- A DNS `route` or `evaluate` rule whose server is unsafe, or a `route`/`evaluate` rule
  with no server.
- A TUN inbound without `auto_route: true`, with `dns_mode: "disabled"`, without a usable
  address prefix, or with an explicit `dns_address` outside the TUN interface prefixes.

What it allows:

- `hosts` and `fakeip` servers, because they answer locally and do not egress.
- A direct bootstrap server that is referenced only by `domain_resolver` or
  `default_domain_resolver`, not by `final` or a DNS rule. This is needed to resolve a
  proxy or DNS-server hostname before the tunnel exists.
- Secure network DNS through a secure proxy/endpoint detour, including plaintext DNS
  inside an encrypted tunnel, DoT, DoH, DoQ, and HTTP/3.
- `dns_mode: "native"` and `dns_mode: "hijack"` (the default when omitted).

Documented remaining leak paths (the policy does **not** claim these are solved):

- Direct bootstrap queries reveal proxy/DNS-server hostnames to the underlying resolver.
  The converter's `dns-bootstrap` is a direct UDP resolver used to resolve the proxy
  endpoint before the tunnel exists; it cannot be tunneled through that same proxy.
- Pre-tunnel subscription, config, and API fetches use Android's system resolver and the
  underlying network. No VPN exists at that point, so this policy cannot cover them.
- Android Private DNS and platform resolver behavior are outside `VpnService` control;
  they may use the underlying network depending on device/OEM configuration.
- Split-tunnel `include_package`/`exclude_package` settings, `route_exclude_address`, and
  `route_exclude_address_set` are not fully modelled. An excluded app or route can use
  non-tunnel DNS by design or by configuration.
- An app that hard-codes a DNS server address is routed through the TUN when `auto_route`
  is on, but this policy does not add a universal `hijack-dns` route rule; such traffic
  is handled by the normal route (secure proxy or block) rather than necessarily being
  rewritten to the configured DNS module.
- Direct DoH/DoT without a detour is rejected, but this policy cannot prove that every
  third-party app or OEM resolver honors the VPN network's DNS servers.
- No device data-plane egress verification is connected. `EgressVerifier` remains
  unwired and `TRAFFIC_VERIFIED` is guarded against emission without an explicit device
  verification signal.

## Cipher and certificate policy

The same Android and backend validators enforce these additional fail-closed rules.

TLS:

- Certificate verification is mandatory. `tls.insecure: true` is rejected for every
  TLS-bearing outbound and endpoint, including OpenConnect's `tls.insecure`.
- OpenConnect's `allow_insecure_crypto: true` and OpenVPN's
  `tls.certificate_profile: "insecure"` are rejected.
- `tls.min_version` and `tls.max_version` must be `1.2` or `1.3`.
- VLESS links with `allowInsecure=true`, `insecure=true`, or an equivalent truthy value
  are rejected. `allowInsecure=false` and `allowInsecure=0` are accepted.

Shadowsocks:

- Only the sing-box 1.14.4 AEAD lists are accepted: `aes-128-gcm`, `aes-192-gcm`,
  `aes-256-gcm`, `chacha20-ietf-poly1305`, `xchacha20-ietf-poly1305`, and the
  `2022-blake3-*` methods. `none`, `rc4-md5`, CFB/CTR, `chacha20-ietf`, and
  `xchacha20` are rejected.

VMess:

- `auto`, `aes-128-gcm`, and `chacha20-poly1305` are accepted as AEAD.
- `none` and `zero` are accepted only with TLS; without TLS they are plaintext.
- `aes-128-cfb` is rejected because it is the legacy unauthenticated stream cipher.

OpenVPN:

- TLS mode accepts only AEAD data ciphers: `AES-128-GCM`, `AES-192-GCM`,
  `AES-256-GCM`, and `CHACHA20-POLY1305`. CBC, CFB/OFB, Blowfish, DES, CAST5, and
  `NONE` data ciphers are rejected.
- `auth: "NONE"` and `auth: "MD5"` are rejected. `SHA1` and stronger digests are
  accepted.
- Static-key mode cannot use AEAD in sing-box 1.14.4. It is accepted only with a strong
  CBC cipher (AES/ARIA/CAMELLIA/SEED/SM4) and a non-MD5, non-`NONE` HMAC digest.

Remaining limitations:

- OpenVPN's default certificate profile is `legacy`, which accepts SHA-1 certificates.
  This policy rejects the explicit `insecure` profile but does not override the
  upstream default. Static-key CBC with the default SHA-1 HMAC is also accepted.
- This policy proves which configuration fields are present. It does not prove that a
  server implements the algorithm correctly, and it is not device egress verification.

## libbox artifact provenance and SBOM

`tools/libbox-artifact.json` records the pinned libbox 1.14.4 AAR SHA-256, each
packaged `libbox.so` SHA-256, and the JitPack provenance: tag `1.14.4`, commit
`cbfa33b656dd21754a1f57b5b16435051f77a8b2`, and upstream sing-box 1.14.4.
`tools/verify-libbox-artifact.sh` fails if the resolved AAR or any native library hash
differs. Run it after the first Gradle build.

This is hash pinning, not reproducibility. The JitPack POM has no SCM or build recipe,
and JitPack does not publish a reproducible-build attestation. For Play release, build
libbox from the recorded source commit, publish an SBOM for the resulting artifact, and
replace the JitPack dependency with that verified build.

## Debug APK readiness versus Play release readiness

A successful `assembleDebug` proves only that the debug variant compiles and packages.
It is not proof that the VPN works, that traffic reaches a proxy, or that the app is
ready for Google Play.

Debug readiness includes: JVM unit tests, backend pytest, debug APK assembly, and the
instrumented-test APK assembly. Play release readiness additionally requires release
signing, Play App Signing, a privacy policy and Data safety declaration, production
backend/TLS, a real device end-to-end test with an authorized configuration, and
verification of native-library packaging requirements (including 16 KB page-size
compatibility on newer Android targets). Do not upload a debug APK to Play.

## Manual device validation plan (not yet performed)

These steps require a physical Android device or emulator and one authorized test configuration:

1. Install the `arm64-v8a` debug APK on the device and grant VPN consent.
2. In Account, enter an HTTPS API base URL and an individually provisioned customer token.
3. Open Servers, refresh, select one authorized server, and press Connect.
4. Confirm the notification appears, Android shows the VPN key icon, and Home reaches
   "تونل برقرار (ترافیک تأیید نشده)".
5. Confirm the Home screen never shows "ترافیک تأیید شد" unless a real data-plane probe is added.
6. With the tunnel up, open a browser and verify ordinary traffic; then disconnect and confirm the
   VPN key icon disappears and the UI returns to "قطع".
7. Test airplane mode, Wi-Fi/mobile handover, server disablement, subscription expiry, and the
   90-minute free allowance against the deployed backend.
8. Record protocol, Android version, device model, result, and sanitized diagnostics. Never record
   the subscription URL, bearer token, UUID, password, private key, or full config.

## Next engineering milestones

1. Run the manual device plan above with one authorized configuration and record the result.
2. Validate network/interface discovery and default-egress monitoring through Wi-Fi/mobile handovers.
3. Add a real data-plane egress probe before enabling any traffic-verified claim.
4. Replace static development tokens with per-user short-lived credentials, PostgreSQL, migrations, rate limiting, audit events, and catalogue versioning/rollback.
5. Evaluate split tunneling against Play policy and Android package visibility; do not claim kill-switch support without a verified implementation.
6. Review licensing, privacy, security, and release signing before customer delivery; ads remain out of scope until the tunnel is device-verified.

## Acceptance criteria

- App installs and runs on supported physical devices.
- Connect/disconnect state is accurate and service failures are visible.
- At least one customer-authorized real configuration connects successfully on a physical device.
- USER cannot mutate server/configuration records through backend APIs.
- OWNER/ADMIN can validate, publish, disable, and roll back catalogue versions.
- The 90-minute free allowance cannot be reset by changing device time.
- APK, backend tests, device tests, and release checklist are recorded before delivery.


## Backend and admin panel

A separate FastAPI backend now lives in `backend/`. It includes authenticated server catalogue access, OWNER/ADMIN-only server creation and enable/disable operations, explicit authenticated config retrieval, per-token server-side customer identity mapping, manually granted subscription entitlements, server-clock cumulative 90-minute free-use accounting, single-active-session leases with stale-session recovery, a lightweight Persian admin page at `/admin/`, Docker Compose, and API tests.

The free/paid server split is managed by the backend. It defaults to 20% free and 80% paid, rounds the free count upward for small catalogues, and recalculates the enabled catalogue in stable server-ID order whenever a server is added, enabled/disabled, or the admin changes the percentage. OWNER/ADMIN can inspect counts and set the free percentage from 0 to 100; USER tokens cannot read or change this admin setting.

This remains a development scaffold, not a production deployment. SQLite and the
in-process rate limiter are single-instance choices; there is no production TLS
deployment, PostgreSQL migration, shared limiter, catalogue rollback, or live payment
gateway. Database-backed tokens, role checks, audit events, manual subscription grants,
paid-config entitlement checks, and server-clock session enforcement are implemented and
tested. Do not connect real customers or production server credentials until deployment
hardening, TLS, backup/restore, and a verified payment provider are in place.

### Payment interface (no live gateway)

`backend/app/payments.py` defines a provider-neutral `PaymentProvider` protocol, a
fail-closed `UnconfiguredPaymentProvider`, and `require_paid_event()`, which accepts only
a verified `paid` event with the expected amount and currency. No route exposes it, no
provider credentials exist, and nothing in this repository charges or settles money.
Subscriptions are granted manually by an OWNER/ADMIN through
`POST /v1/admin/users/{user_id}/subscription`. To integrate a gateway, implement the
protocol with signature verification and idempotent event storage, then grant the
entitlement transactionally only after `require_paid_event()` succeeds. `backend/tests/test_payments.py`
covers the fail-closed behaviour.


## Android-to-API integration

The Android client has authenticated Home, Servers, Subscription, and Account destinations.
Configure the HTTPS API base URL and an individually provisioned USER bearer token in Account,
load the enabled server list, then explicitly request a selected server's config before starting
the Android VPN permission flow. The Subscription destination reads `GET /v1/account/status`. All connections initiated from the managed server catalogue now carry API session credentials, including paid servers, so the backend can enforce subscription expiry during an active paid tunnel as well as the free-use allowance. Manually imported subscription configurations remain outside this account/session enforcement path. API calls run off the main thread, reject non-HTTPS endpoints and URL-embedded credentials, do not follow redirects, and do not log bearer tokens or returned configs. The token is held only in the current screen state and is not persisted.

This is an integration slice, not production authentication: the backend's current static USER token is a shared development credential. Replace it with per-user short-lived access tokens and derive user identity server-side before real deployment. The API must be deployed behind valid HTTPS; a local plain-HTTP endpoint is intentionally rejected by the Android client.
