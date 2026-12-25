# Repository guide

MS VPN: Kotlin/Jetpack Compose Android client + FastAPI/SQLite backend.

## Build and test

Android (Java 17, Android SDK 36):

```bash
export JAVA_HOME=/opt/jdk17
export ANDROID_HOME=/opt/android-sdk
export ANDROID_SDK_ROOT=/opt/android-sdk
./gradlew --no-daemon :app:testDebugUnitTest :app:lintDebug \
  :app:assembleDebug :app:assembleDebugAndroidTest :app:assembleRelease
```

Backend:

```bash
cd backend
python -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
PYTHONPATH=. pytest -q
```

## Safety and product rules

- Never commit bearer tokens, subscription URLs, raw customer configs, keystores, or passwords.
- The app must not show "connected" or "traffic verified" without evidence. Tunnel-established means
  libbox started and Android created a real TUN; it does not prove proxy egress.
- Do not invent server locations, ping/latency, speed, traffic statistics, or contact details.
- Managed protocols are VLESS, Trojan, VMess, Shadowsocks, and ShadowTLS. Share-link conversion
  supports VLESS, Trojan, VMess, and Shadowsocks; ShadowTLS is managed JSON only.
- The release APK is unsigned in this repository. Do not publish it.
- Instrumented libbox tests require an emulator/device and are not run by the JVM test task.

## Layout

- `app/src/main/java/ir/customer/vpn/MainActivity.kt`: Compose UI and navigation.
- `app/src/main/java/ir/customer/vpn/ui/`: in-memory ViewModel state.
- `app/src/main/java/ir/customer/vpn/tunnel/`: VpnService, lifecycle, status, network monitor.
- `app/src/main/java/ir/customer/vpn/config/`: subscription parsing/conversion and security validation.
- `backend/app/main.py`: API, auth/tokens, sessions, subscriptions, audit, health.
- `backend/app/config_security.py`: Python mirror of the Android config policy.
- `backend/tests/`: API and config-security tests.
