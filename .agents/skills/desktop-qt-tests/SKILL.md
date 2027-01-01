---
name: desktop-qt-tests
description: Build and check AmneziaVPN desktop Qt tests with CMake and Conan. Use for CTest failures, missing fixtures, skipped Qt cases or a compact test report.
---

# Desktop Qt tests

Use the repository root. Check Qt, Conan and the build directory in `AGENTS.md`.
For an existing build verify `CMAKE_HOME_DIRECTORY`, Qt and the test option in
its cache before reusing it. Use a clean build for CMake or recipe changes.

In a disposable test profile, start with the relevant suites. This example
covers app selection, AWG and Xray routing. Set `build` to the CMake binary
directory and use an absolute path for the temporary report.

```sh
(
set -eu
python3 -B client/tests/testDesktopReport.py
ctest --test-dir "$build/client/tests" -C Release -N
report=$(mktemp)
trap 'rm -f "$report"' EXIT
status=0
ctest --test-dir "$build/client/tests" -C Release --no-tests=error \
  -R '^(ConnectionTest|UiAppSTModelAndControllerTest|WindowsAppIncludeAwgTest|XrayIpv6RoutePolicyTest)$' \
  --test-output-size-passed 1048576 --output-junit "$report" --output-on-failure || status=$?
python3 -B client/tests/reportDesktopTests.py "$report" --require-routing-suites
exit "$status"
)
```

Keep the CTest and reporter exit codes. On the disposable Windows CI runner
set `QT_FORCE_STDERR_LOGGING=1` and require `--require-windows-routing` for
the Desktop group. Inspect only the failing suites in local logs.

Expand to the affected suites before concluding. For offline import tests
use `profiles()` from `client/tests/prepareDesktopImports.py`, the public
`client/tests/data/windows-app-routing.backup` as `BACKUP_PATH` and the
matching Xray executable for `XRAY_BIN`. Distinguish synthetic fixtures,
live services and tests requiring a separate VPS. List skipped checks.

For grouped desktop or VPS changes run `python3 -B client/tests/testDesktopMatrix.py`
and `python3 -B client/tests/testHostedVps.py`. Use the Deploy job on the fork
to run `python3 -B client/tests/runHostedVps.py deploy/build/client/tests`.
It provisions a disposable Ubuntu guest and runs the four server suites.
Require zero CTest and reporter exits and zero Qt skips. Check the failing
method, guest readiness and image digest before retrying. Keep the runner
guard intact. These suites install and remove containers. The guest cannot
verify a remote VPS or real subscription credentials.

For Linux Xray IPv6 changes run
`python3 -B client/tests/linux/testXrayIpv6Guard.py` as a regular user. It needs
g++, iproute2, unshare and a kernel with nftables table ownership. It creates
its own network namespaces. Keep the isolation checks enabled. Verify the
client disconnect and reconnect separately with a disposable Xray profile.
