"""Run the installed Directly probe as a disposable Windows service."""

import ctypes
import os
import platform
import re
import shutil
import subprocess
import time
import uuid
from contextlib import ExitStack
from subprocess import TimeoutExpired
from pathlib import Path


_STOP_OWNED_SERVICE = r"""
$ErrorActionPreference = 'Stop'
$name = $env:AMNEZIA_PROBE_SERVICE
$image = $env:AMNEZIA_PROBE_IMAGE
$service = Get-CimInstance Win32_Service -Filter "Name='$name'"
if (!$service -or !$service.ProcessId) { exit 0 }
$process = Get-Process -Id $service.ProcessId -ErrorAction SilentlyContinue
if (!$process) { exit 0 }
try {
    $null = $process.Handle
    if ($process.WaitForExit(10000)) { exit 0 }
    if ($process.Path -ine $image -or !$service.PathName.StartsWith('"' + $image + '"')) {
        throw 'Probe process could not be identified'
    }
    $process.Kill()
    if (!$process.WaitForExit(5000)) { throw 'Probe process did not exit' }
} catch {
    if (!$process.HasExited) { throw }
} finally { $process.Dispose() }
"""


def _report_test_log(path):
    if not path.is_file():
        return
    with path.open("rb") as stream:
        stream.seek(max(0, path.stat().st_size - 64 * 1024))
        for line in stream.read(64 * 1024).decode("utf-8", errors="replace").splitlines():
            sanitized = re.sub(r"(?i)\b(socks5://)[^\s/@]+@", r"\1[redacted]@", line)
            sanitized = "".join(char for char in sanitized if char.isprintable() or char == "\t")
            print(f"Directly test | {sanitized}")


def run_installed_direct_service(direct_test, session_probe):
    """Stage the fixed Directly runner. Raise if its test or teardown fails."""
    if (os.name != "nt" or platform.machine().upper() not in {"AMD64", "X86_64"}
            or ctypes.sizeof(ctypes.c_void_p) != 8
            or os.environ.get("GITHUB_ACTIONS") != "true"
            or os.environ.get("AMNEZIA_TEST_RUNNER") != "github-hosted"
            or os.environ.get("RUNNER_OS") != "Windows"
            or os.environ.get("RUNNER_ARCH") != "X64"
            or not ctypes.windll.shell32.IsUserAnAdmin()):
        raise RuntimeError("Requires an elevated disposable GitHub-hosted Windows x64 runner")

    windows = Path(os.environ["SystemRoot"]).resolve(strict=True)
    system32 = windows / "System32"
    sc = system32 / "sc.exe"
    program_files = Path(os.environ["ProgramFiles"]).resolve(strict=True)
    installed = program_files / "AmneziaVPN"
    local = program_files / f"AmneziaDirectProbe-{uuid.uuid4().hex}"
    binary = local / "direct.test.exe"
    service_name = local.name
    command = f'"{binary}" -test.run=^TestInstalledDirectService$ -test.timeout=7m -amnezia-direct-scm'

    def service(action, *args, allowed=(0,)):
        response = subprocess.run([sc, action, service_name, *args], capture_output=True, timeout=20)
        if response.returncode not in allowed:
            raise RuntimeError(f"sc {action} failed for the Directly probe ({response.returncode})")
        return response.returncode

    def wait_for_process():
        env = {
            "SystemRoot": str(windows),
            "PATH": str(system32),
            "AMNEZIA_PROBE_SERVICE": service_name,
            "AMNEZIA_PROBE_IMAGE": str(binary),
        }
        subprocess.run(
            [system32 / "WindowsPowerShell/v1.0/powershell.exe", "-NoProfile", "-NonInteractive",
             "-Command", _STOP_OWNED_SERVICE],
            env=env, check=True, capture_output=True, timeout=30,
        )

    def verify_removed():
        for _ in range(20):
            if service("query", allowed=(0, 1060, 1072)) == 1060:
                return
            time.sleep(0.25)
        raise RuntimeError("Temporary Directly service still exists")

    def remove_stage():
        for attempt in range(40):
            try:
                shutil.rmtree(local)
                return
            except PermissionError:
                if attempt == 39:
                    raise
                time.sleep(0.25)

    def own_service(stack):
        stack.callback(verify_removed)
        stack.callback(service, "delete", allowed=(0, 1060, 1072))
        stack.callback(wait_for_process)
        stack.callback(service, "stop", allowed=(0, 1060, 1061, 1062, 1072))

    def registered_after_timeout():
        import winreg

        key = rf"SYSTEM\CurrentControlSet\Services\{service_name}"
        for _ in range(20):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as handle:
                    image, _kind = winreg.QueryValueEx(handle, "ImagePath")
                    return image == command
            except FileNotFoundError:
                time.sleep(0.25)
        return False

    with ExitStack() as cleanup:
        local.mkdir()
        cleanup.callback(remove_stage)
        cleanup.callback(_report_test_log, local / "direct-test.log")
        subprocess.run([system32 / "icacls.exe", local, "/inheritance:r", "/grant:r",
                        "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"],
                       check=True, capture_output=True, timeout=20)
        for source, name in (
            (Path(direct_test), binary.name),
            (Path(direct_test), "selected.test.exe"),
            (Path(session_probe), "direct_session_probe.exe"),
            (installed / "Qt6Core.dll", "Qt6Core.dll"),
            (installed / "Qt6Network.dll", "Qt6Network.dll"),
            (installed / "wintun.dll", "wintun.dll"),
        ):
            if not source.is_file():
                raise RuntimeError(f"Missing Directly probe input: {name}")
            shutil.copyfile(source, local / name)
        (local / "hosted-x64").write_bytes(b"github-hosted Windows X64\n")
        try:
            service("create", "binPath=", command, "start=", "demand", "obj=", "LocalSystem")
        except TimeoutExpired:
            if registered_after_timeout():
                own_service(cleanup)
            raise
        own_service(cleanup)
        service("start")
        deadline = time.monotonic() + 405
        result = local / "result.txt"
        while not result.is_file() and time.monotonic() < deadline:
            time.sleep(0.25)
        if not result.is_file() or result.read_text(encoding="ascii").strip() != "PASS":
            raise RuntimeError("Installed Directly SCM test failed or timed out")
