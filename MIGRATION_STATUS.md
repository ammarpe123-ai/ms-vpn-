# MS VPN public repository migration

The public repository contains a source snapshot synchronized from the private development repository.

- Source repository: https://github.com/ammarpe123-ai/customer-vpn-android
- Source branch: `feature/ms-vpn-complete-20261214`
- Source commit: `0e7e609d424da1ea459b806daf9ffbe1e962ac80`
- Source snapshot: 63 tracked files
- Target repository: https://github.com/ammarpe123-ai/ms-vpn-
- Target branch: `main`
- Import type: complete working-tree snapshot; original source commit history and other branches are not mirrored.

## Public-release hygiene

- No real `.env` file, signing keystore, private key, or production token is included in this snapshot.
- `backend/.env.example` contains placeholders only.
- `.gitignore` excludes `.env`, `.env.*`, keystores, local properties, and secret directories.
- Keep production credentials, customer subscription URLs, raw VPN configurations, and signing material out of this public repository.

## Verification boundary

The snapshot records source code and tests. It does not claim that a real VPN tunnel, proxy egress, DNS leak behavior, or production backend has been verified on a physical device. See `README.md` for current implementation status and limitations.

## Public-snapshot restoration (2026-12-25)

The imported snapshot referenced five source files that were not present in the public
tree, so `:app:compileDebugKotlin` failed with unresolved references:

- `app/src/main/java/ir/customer/vpn/tunnel/CustomerVpnService.kt`
- `app/src/main/java/ir/customer/vpn/tunnel/VpnStatus.kt`
- `app/src/main/java/ir/customer/vpn/tunnel/VpnStatusGuard.kt`
- `app/src/main/java/ir/customer/vpn/tunnel/EgressVerifier.kt`
- `app/src/main/java/ir/customer/vpn/api/ConnectivityProbe.kt`

They were reimplemented on branch `fix/restore-vpn-service-build` against the pinned
`com.github.singbox-android:libbox:1.14.4` API, preserving the architecture described in
`README.md`. Public `main` was not modified, and no history or private material was
imported.

Verification in this environment (Temurin JDK 17, Android SDK 36): 238 JVM tests pass,
lint reports 0 errors and 8 dependency/version warnings, debug/instrumentation/unsigned
release APKs assemble, and backend pytest reports 177 passing tests. Instrumented tests
compiled but did not run (no `/dev/kvm`, no emulator). No real tunnel, proxy egress, or
internet access is claimed.
