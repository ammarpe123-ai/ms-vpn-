#!/usr/bin/env bash
#
# Runs the instrumented Android test suite on an already-booted emulator.
#
# ReactiveCircus/android-emulator-runner splits the workflow's `script:` input on
# newlines and runs every line with a separate `sh -c`, so stateful logic (functions,
# retries, heredocs) cannot live inline. Keeping it in this file also lets us wait for
# the PackageManager binder: installing before it is registered fails with
# "cmd: Can't find service: package" and executes zero tests.
set -u

TEST_ABI="${TEST_ABI:-x86_64}"

adb wait-for-device

wait_for_package_manager() {
  echo "Waiting for the PackageManager service..."
  for attempt in $(seq 1 60); do
    if adb shell service check package 2>/dev/null | grep -q "Service package: found" \
      && adb shell pm path android >/dev/null 2>&1 \
      && adb shell cmd package list packages >/dev/null 2>&1; then
      echo "PackageManager ready after ${attempt} checks."
      return 0
    fi
    sleep 5
  done
  echo "PackageManager never became ready." >&2
  return 1
}

run_connected_tests() {
  ./gradlew --no-daemon :app:connectedDebugAndroidTest -PtestAbi="${TEST_ABI}"
}

wait_for_package_manager || exit 1

run_connected_tests
status=$?
if [ "${status}" -ne 0 ]; then
  echo "First connected-test attempt failed; re-checking PackageManager and retrying once."
  wait_for_package_manager || exit 1
  run_connected_tests
  status=$?
fi

if [ "${status}" -eq 0 ]; then
  python3 - <<'PY'
import glob
import sys
import xml.etree.ElementTree as ET

paths = set(glob.glob('app/build/outputs/androidTest-results/**/*.xml', recursive=True))
paths |= set(glob.glob('app/build/reports/androidTests/**/*.xml', recursive=True))

total = 0
for path in paths:
    try:
        root = ET.parse(path).getroot()
    except Exception:
        continue
    total += int(root.get('tests', 0))

print(f"Instrumentation tests executed: {total}")
sys.exit(0 if total > 0 else 1)
PY
  status=$?
fi

exit "${status}"
