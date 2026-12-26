"""Run the installed Directly probe as a disposable Windows service."""

import base64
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
    if ($env:AMNEZIA_TUNNEL_SERVICE -eq '1') {
        if ($process.WaitForExit(40000)) { exit 0 }
        throw 'Installed AWG service did not stop'
    }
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


_CHECK_AWG_ABSENT = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
if (Get-Service -Name 'AmneziaWGTunnel$AmneziaVPN' -ErrorAction SilentlyContinue) {
    throw 'Existing AWG tunnel service'
}
$adapters = @(Get-NetAdapter -IncludeHidden | Where-Object {
    $_.Name -eq 'AmneziaVPN' -or ($_.InterfaceGuid -and [Guid]$_.InterfaceGuid -eq [Guid]$env:AMNEZIA_AWG_GUID)
})
if ($adapters) { throw 'AWG test adapter is present' }
if (Get-NetIPAddress | Where-Object { $_.IPAddress -in '192.0.2.10','2001:db8:1::10','198.51.100.10','2001:db8:2::10' }) {
    throw 'Reserved AWG test address is present'
}
if (Get-NetRoute -PolicyStore ActiveStore | Where-Object { $_.DestinationPrefix -in '198.51.100.10/32','2001:db8:2::10/128' }) {
    throw 'Reserved AWG test route is present'
}
"""


def _check_awg_absent(windows, guid):
    system32 = windows / "System32"
    subprocess.run(
        [system32 / "WindowsPowerShell/v1.0/powershell.exe", "-NoProfile", "-NonInteractive",
         "-Command", _CHECK_AWG_ABSENT],
        env=dict(os.environ, AMNEZIA_AWG_GUID=guid), check=True, timeout=45,
    )
    pipe = r"\\.\pipe\ProtectedPrefix\Administrators\AmneziaWG\AmneziaVPN"
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    if kernel.WaitNamedPipeW(pipe, 1) or ctypes.get_last_error() not in (2, 3):
        raise RuntimeError("The AWG tunnel control pipe is in use")


def _remove_awg_log(root):
    data = root / "Data"
    if data.exists():
        (data / "log.bin").unlink(missing_ok=True)
        data.rmdir()
    if root.exists():
        root.rmdir()


def _awg_config():
    def ephemeral_key():
        return base64.b64encode(os.urandom(32)).decode("ascii")

    return (
        f"[Interface]\nPrivateKey = {ephemeral_key()}\nMTU = 1280\n"
        "Address = 192.0.2.10/32, 2001:db8:1::10/128\n"
        f"[Peer]\nPublicKey = {ephemeral_key()}\n"
        "AllowedIPs = 198.51.100.10/32, 2001:db8:2::10/128\n"
    )


def _register_service(stack, windows, service_name, binary, command, *, tunnel=False):
    system32 = windows / "System32"
    sc = system32 / "sc.exe"
    owned_log = None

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
            "AMNEZIA_TUNNEL_SERVICE": "1" if tunnel else "0",
        }
        subprocess.run(
            [system32 / "WindowsPowerShell/v1.0/powershell.exe", "-NoProfile", "-NonInteractive",
             "-Command", _STOP_OWNED_SERVICE],
            env=env, check=True, capture_output=True, timeout=90 if tunnel else 60,
        )

    def verify_removed():
        for _ in range(20):
            if service("query", allowed=(0, 1060, 1072)) == 1060:
                return
            time.sleep(0.25)
        raise RuntimeError("Temporary Directly service still exists")

    def stop_tunnel():
        deadline = time.monotonic() + 45
        while service("stop", allowed=(0, 1060, 1061, 1062, 1072)) == 1061:
            if time.monotonic() >= deadline:
                raise RuntimeError("AWG service could not accept STOP")
            time.sleep(0.5)
        wait_for_process()
        service("delete", allowed=(0, 1060, 1072))
        verify_removed()
        if owned_log:
            _remove_awg_log(owned_log)

    def own_service(stack):
        if tunnel:
            stack.callback(stop_tunnel)
            return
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

    options = ("type=", "own", "depend=", "Nsi/TcpIp") if tunnel else ()
    try:
        service("create", "binPath=", command, *options, "start=", "demand", "obj=", "LocalSystem")
    except TimeoutExpired:
        if registered_after_timeout():
            own_service(stack)
        if tunnel:
            raise RuntimeError("AWG test service creation timed out") from None
        raise
    own_service(stack)
    if tunnel:
        service("sidtype", "unrestricted")
        root = binary.parent.parent / "AmneziaWG"
        root.mkdir()
        owned_log = root
    return service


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
    program_files = Path(os.environ["ProgramFiles"]).resolve(strict=True)
    installed = program_files / "AmneziaVPN"
    local = program_files / f"AmneziaDirectProbe-{uuid.uuid4().hex}"
    binary = local / "direct.test.exe"
    service_name = local.name
    service_timeout = 11 * 60
    command = f'"{binary}" -test.run=^TestInstalledDirectService$ -test.timeout={service_timeout}s -amnezia-direct-scm'

    def remove_stage():
        for attempt in range(40):
            try:
                shutil.rmtree(local)
                return
            except PermissionError:
                if attempt == 39:
                    raise
                time.sleep(0.25)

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
        for name in ("icuuc.dll", "msvcp140.dll", "msvcp140_1.dll", "vcruntime140.dll", "vcruntime140_1.dll"):
            if (installed / name).is_file():
                shutil.copyfile(installed / name, local / name)
        (local / "hosted-x64").write_bytes(b"github-hosted Windows X64\n")
        awg = installed / "AmneziaVPN-service.exe"
        if awg.resolve(strict=True) != awg or (installed / "tunnel.dll").resolve(strict=True) != installed / "tunnel.dll":
            raise RuntimeError("Unexpected installed AWG path")
        guid = "05b44401-f55a-1be5-94c3-7fa54bb2d33e"
        _check_awg_absent(windows, guid)
        cleanup.callback(_check_awg_absent, windows, guid)
        (local / "awg-guid").write_text(guid, encoding="ascii")
        _register_service(cleanup, windows, service_name + "-AWG", awg,
                          f'"{awg}" tunneldaemon "{_awg_config()}"', tunnel=True)
        service = _register_service(cleanup, windows, service_name, binary, command)
        service("start")
        deadline = time.monotonic() + service_timeout - 15
        result = local / "result.txt"
        while not result.is_file() and time.monotonic() < deadline:
            time.sleep(0.25)
        if not result.is_file() or result.read_text(encoding="ascii").strip() != "PASS":
            raise RuntimeError("Installed Directly SCM test failed or timed out")
