#!/usr/bin/env bash
set -euo pipefail

# reactivecircus/android-emulator-runner executes each line of its `script` input as
# a separate `sh -c` command, so multi-line control flow must live in a file like this.

wait_for_package_manager() {
  local attempts="$1"
  local i
  for ((i = 0; i < attempts; i++)); do
    if adb shell service check package 2>/dev/null | grep -q found \
      && adb shell pm path android >/dev/null 2>&1; then
      return 0
    fi
    sleep 2
  done
  return 1
}

adb wait-for-device
# sys.boot_completed can be true while system_server is still (re)starting under
# software emulation. Installing before the package service is ready fails with
# "cmd: Can't find service: package" and runs zero tests.
if ! wait_for_package_manager 90; then
  echo "warning: package manager not ready after waiting" >&2
fi
adb shell service check package || true

run_tests() {
  ./gradlew --no-daemon :app:connectedDebugAndroidTest
}

# Retry once on a transient emulator/package-manager failure. The same tests run
# both times, so a genuine test failure still fails the job.
if ! run_tests; then
  echo "first connected-test attempt failed; re-checking emulator and retrying once" >&2
  adb wait-for-device || true
  wait_for_package_manager 60 || true
  run_tests
fi
