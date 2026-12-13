# Customer VPN Android

Android VPN client prototype using Kotlin, Jetpack Compose, Android `VpnService`, and sing-box/libbox.

## Product goals

- Persian-first Android client with a simple connection experience.
- Controlled server catalogue: end users can view/select published servers but cannot mutate server configurations.
- Owner/admin management of servers, configuration validation, publication, disablement, version history, and rollback.
- Initial free/paid allocation target: 20% / 80% by server count, configurable from the backend.
- 90-minute non-subscriber allowance enforced by server time, not the device clock.
- Ad placements must never interrupt an active VPN tunnel.

## Current implementation (verified in repository)

- Android project configured for API 26+ and Java 17.
- Jetpack Compose test screen accepts an HTTPS subscription URL.
- Subscription fetcher restricts requests and redirects to HTTPS, limits redirects and response size, and avoids logging bearer URLs.
- Parser recognizes sing-box JSON and classifies VLESS, VMess, Trojan, Shadowsocks, Hysteria2, TUIC, WireGuard, SOCKS, and HTTP share-link schemes.
- Strict converter currently converts only VLESS links using TCP, WebSocket, or gRPC, with supported TLS/Reality options. In a mixed share-link subscription it selects the first VLESS entry; other protocols remain explicitly unsupported and produce a clear error. The converter validates the UUID, host, port, TLS/Reality parameters, and transport options, and fails closed instead of silently dropping unsupported settings.
- Android `VpnService` host is connected to the libbox CommandServer/PlatformInterface and establishes a TUN descriptor. Before MTU normalization and before native libbox validation, the service strictly validates the sing-box document: bounded size, bounded JSON nesting depth, object root, non-empty `inbounds`/`outbounds`, at least one TUN inbound, typed TUN fields, a bounded MTU, and bounded CIDR/string lists. Malformed or hostile JSON is rejected with a generic Persian message. TUN MTU values are then normalized to the mobile-safe 1280–1500 range in the sing-box document before the core starts, so the core stack and the Android interface agree.
- CI runs JVM unit tests, assembles one universal debug APK containing every ABI, and publishes it as a prerelease. Build/test jobs run with `contents: read` and `persist-credentials: false`; only a release job triggered by a trusted push to `main` has `contents: write`, and third-party actions are pinned to commit SHAs.
- Generated VLESS configs route application DNS through the proxy with a DoH server (`detour: proxy`). Only the proxy server's own hostname is resolved by a local bootstrap resolver; no ordinary DNS server is generated with a direct detour.
- Egress selection uses the platform's active network only when it is a validated, non-VPN network. Otherwise it selects the best-ranked validated non-VPN network deterministically and reports no interface when none is usable.
- The UI is a three-destination Jetpack Compose flow (connection, servers, settings) with a bottom navigation bar, a selectable server list, explicit connection-state presentation, and accessible labels/touch targets. Screen state survives rotation in a ViewModel. Pending connect material is memory-only: the API bearer token, pending config, and converted debug config are never written to `SavedStateHandle` or app files, so process recreation clears them. The UI reconciles service state on reopen, requests `POST_NOTIFICATIONS` on API 33+, updates the foreground notification after the tunnel starts, and restores the previous UI state if a disconnect command cannot be started.
- The admin panel lists disabled servers and can re-enable them. Free/paid classification is automatic and cannot be set from the admin UI or by a client-supplied field.

## Not yet implemented or proven

- A real customer-authorized configuration has **not** been confirmed to connect on a physical device.
- The Compose UI receives service status broadcasts, but it does not yet distinguish a successfully established tunnel from verified end-to-end internet traffic.
- Android network-interface discovery and best-egress monitoring are implemented through ConnectivityManager; optional PlatformInterface integrations such as local DNS transport, neighbor monitoring, and connection-owner attribution remain disabled or minimal.
- VMess, Trojan, Shadowsocks, Hysteria2, TUIC, WireGuard, SOCKS, and HTTP share-link conversion is not implemented.
- Production backend deployment, PostgreSQL persistence, catalogue versioning/rollback, in-app role management, production identity, and ads are not implemented. The current backend scaffold includes server-side role checks, manual subscription grants, paid-config entitlement checks, and server-clock session enforcement, but is not production-ready.
- CI success proves compilation and configured unit tests only; it does not prove a real VPN tunnel or production readiness.
- Real bandwidth quota enforcement is **not implemented at the proxy/server dataplane**. The backend enforces session time, one active session, and paid entitlement, not bytes transferred. A customer can use unlimited bandwidth while a session is valid. Do not advertise a bandwidth cap until a dataplane quota is implemented and tested.
- No physical-device connectivity test was performed in this pass; no on-device tunnel, DNS, notification, or rotation behavior is claimed.
- Gradle dependency verification/locking is not enabled. Third-party artifacts, including the JitPack libbox binary, are resolved by version but not checksum-verified by the build.

## Security and release constraints

1. Never commit production credentials, private keys, bearer subscription URLs, or raw customer configurations.
2. A configuration delivered to a device may be extracted by that device's user. Signatures provide authenticity/integrity, not secrecy.
3. Enforce OWNER/ADMIN permissions on the backend; hiding controls in the app is not authorization.
4. Enforce the free-use allowance on the backend using server time.
5. Payment automation is not assumed; admin-granted entitlements are acceptable for the first MVP.
6. The libbox Android artifact/source is GPL-3.0. Review license obligations and the intended distribution model before commercial delivery.
7. CI build/test jobs use least privilege: `contents: read` plus `persist-credentials: false` for untrusted pull requests. Write permission is isolated to the release job on a trusted push to `main`.
8. The Android client relies on the platform's default TLS hostname verification and does not implement certificate pinning. A compromised certificate authority can intercept API or subscription traffic.
9. The non-secret API base URL may be restored from `SavedStateHandle`. The bearer token, pending VPN config, and converted debug config are held in ViewModel memory only, are never logged, and are not written to `SavedStateHandle` or app files. The pending connect material is cleared as soon as the connect intent is dispatched.

## Next engineering milestones

1. Validate the new connection, server-selection, and settings UI on physical devices, including rotation, process recreation, TalkBack, and small-screen layouts.
2. Validate network/interface discovery and default-egress monitoring through Wi-Fi/mobile handovers, then complete the remaining optional PlatformInterface integrations.
3. Test one authorized real configuration end-to-end on a physical device; record protocol, Android version, result, and sanitized diagnostics.
4. Add backend authentication, server-side roles, catalogue versioning, audit events, and rollback.
5. Add server-side free/paid entitlements and the 90-minute allowance.
6. Build the admin panel, then add non-disruptive ad placements.
7. Review licensing, privacy, security, and release signing before customer delivery.

## Acceptance criteria

- App installs and runs on supported physical devices.
- Connect/disconnect state is accurate and service failures are visible.
- At least one customer-authorized real configuration connects successfully on a physical device.
- USER cannot mutate server/configuration records through backend APIs.
- OWNER/ADMIN can validate, publish, disable, and roll back catalogue versions.
- The 90-minute free allowance cannot be reset by changing device time.
- APK, backend tests, device tests, and release checklist are recorded before delivery.


## Backend and admin panel (new MVP scaffold)

A separate FastAPI backend now lives in `backend/`. It includes authenticated server catalogue access, OWNER/ADMIN-only server creation and enable/disable operations, explicit authenticated config retrieval, per-token server-side customer identity mapping, manually granted subscription entitlements, server-clock cumulative 90-minute free-use accounting, single-active-session leases with stale-session recovery, a lightweight Persian admin page at `/admin/`, Docker Compose, and API tests.

The free/paid server split is managed by the backend. It defaults to 20% free and 80% paid, rounds the free count upward for small catalogues, and recalculates the enabled catalogue in stable server-ID order whenever a server is added, enabled/disabled, or the admin changes the percentage. OWNER/ADMIN can inspect counts and set the free percentage from 0 to 100; USER tokens cannot read or change this admin setting.

Config responses carry `Cache-Control: no-store` and `Pragma: no-cache`, and server visibility, allocation, and paid entitlement are read in one database transaction to avoid a disable/expiry race between checks. The admin listing (`GET /v1/admin/servers`) includes disabled servers so they can be re-enabled; the customer catalogue never includes them.

This remains a development scaffold, not a production deployment: SQLite is single-instance only, credentials are statically provisioned through environment configuration, there is no production TLS deployment, rate limiting, audit trail, PostgreSQL migration, or automated payment integration. Do not connect real customers or production server credentials until those controls, deployment hardening, config validation, and entitlement operations are completed.


## Android-to-API integration (new)

The Android client now has an authenticated server-catalogue screen. Configure the HTTPS API base URL and a USER bearer token, load the enabled server list, then explicitly request a selected server's config before starting the Android VPN permission flow. All connections initiated from the managed server catalogue now carry API session credentials, including paid servers, so the backend can enforce subscription expiry during an active paid tunnel as well as the free-use allowance. Manually imported subscription configurations remain outside this account/session enforcement path. API calls run off the main thread, reject non-HTTPS endpoints and URL-embedded credentials, do not follow redirects, and do not log bearer tokens or returned configs. The token is held in ViewModel memory only so it survives rotation but not process recreation; it is never logged, written to `SavedStateHandle`, or written to app files. UI failures are mapped to fixed Persian messages, and raw exception text is not forwarded to the screen.

This is an integration slice, not production authentication: the backend's current static USER token is a shared development credential. Replace it with per-user short-lived access tokens and derive user identity server-side before real deployment. The API must be deployed behind valid HTTPS; a local plain-HTTP endpoint is intentionally rejected by the Android client.

## Release readiness and signing

- Debug APKs are debug-signed and are not production artifacts. The debug key is generated fresh on each CI runner, so every build carries a different signing certificate; a new debug APK cannot be installed over an older one with the same `applicationId` until the older build is uninstalled.
- The release variant is intentionally unsigned unless all of `CUSTOMER_VPN_KEYSTORE`, `CUSTOMER_VPN_KEYSTORE_PASSWORD`, `CUSTOMER_VPN_KEY_ALIAS`, and `CUSTOMER_VPN_KEY_PASSWORD` are set at build time. No keystore or signing password is committed.
- Do not distribute an unsigned release APK as production-ready. The customer or operator must provide a release keystore and decide key custody, rotation, and escrow before shipping.
- `applicationId` (`ir.customer.vpn`) and version fields are unchanged in this pass; only the display label was updated to `MS VPN`. Changing `applicationId` would break app identity and upgrade migration; confirm branding, package naming, and versioning with the customer before release.
- CI pins third-party actions to immutable SHAs. Gradle dependency verification/locking remains a documented supply-chain gap.

## Verification scope

- Android: `./gradlew --no-daemon :app:testDebugUnitTest :app:assembleDebug`.
- Backend: `cd backend && PYTHONPATH=. pytest -q`.
- APK ABI/assets are inspected with Android build tools; exact artifact paths, sizes, and SHA256 are recorded in the delivery report.
- No Android device or emulator was available in this environment, so device connectivity is not claimed.
