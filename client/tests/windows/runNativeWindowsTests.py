import argparse
import hashlib
import io
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.request
import zipfile


probes = Path(__file__).resolve().parent
root = probes.parents[2]
recipes = root / "recipes"
direct = recipes / "windows-direct"


def fetch(url):
    with urllib.request.urlopen(url, timeout=90) as response:
        return response.read()


def archive(url, sha256):
    data = fetch(url)
    if hashlib.sha256(data).hexdigest() != sha256:
        raise RuntimeError(f"SHA-256 mismatch for {url}")
    return zipfile.ZipFile(io.BytesIO(data))


def recipe_archive(name, template):
    recipe = (recipes / name / "conanfile.py").read_text(encoding="utf-8")
    version = re.search(r'^\s*version\s*=\s*"([\d.]+)"', recipe, re.MULTILINE)[1]
    digest = re.search(r'\bsha256="([0-9a-f]{64})"', recipe)[1]
    return archive(template.format(version), digest)


def stage_wintun(directory):
    with recipe_archive("wintun", "https://www.wintun.net/builds/wintun-{}.zip") as package:
        dll = directory / "wintun.dll"
        dll.write_bytes(package.read("wintun/bin/amd64/wintun.dll"))
    subprocess.run(["pwsh.exe", "-NoProfile", "-NonInteractive", "-Command",
                    "$ErrorActionPreference = 'Stop'; $s = Get-AuthenticodeSignature .\\wintun.dll; "
                    "if ($s.Status -ne 'Valid') { throw $s.StatusMessage }"], cwd=directory, check=True)


def stage_xray(directory):
    dockerfile = (root / "client/server_scripts/xray/Dockerfile").read_text(encoding="utf-8")
    release = re.search(r'^ARG XRAY_RELEASE="(v[\d.]+)"', dockerfile, re.MULTILINE)[1]
    url = f"https://github.com/XTLS/Xray-core/releases/download/{release}/Xray-windows-64.zip"
    digest = re.search(rb"^SHA2?-256=\s*([0-9a-fA-F]{64})\s*$", fetch(url + ".dgst"), re.MULTILINE)
    if not digest:
        raise RuntimeError(f"Missing SHA-256 for Xray {release}")
    with archive(url, digest[1].decode("ascii").lower()) as package:
        package.extract("xray.exe", directory)


def copy_direct(destination):
    destination.mkdir()
    for path in [*direct.glob("*.go"), direct / "go.mod", direct / "go.sum"]:
        if not path.name.endswith("_test.go"):
            shutil.copyfile(path, destination / path.name)


def build_tun2socks(directory):
    template = "https://github.com/xjasonlyu/tun2socks/archive/refs/tags/v{}.zip"
    with recipe_archive("tun2socks", template) as package:
        package.extractall(directory)
    source, = directory.glob("tun2socks-*/")
    patch = recipes / "tun2socks/patches/windows-direct.patch"
    subprocess.run(["git", "apply", "--unidiff-zero", "-"], cwd=source, check=True,
                   input=patch.read_bytes().replace(b"\r\n", b"\n"))
    for name in ("udp_port_reuse.go", "udp_port_reuse_test.go"):
        shutil.copyfile(recipes / "tun2socks/core" / name, source / "core" / name)
    copy_direct(source / "windows-direct")
    subprocess.run(["go", "mod", "edit", "-require=amnezia.local/windows-direct@v0.0.0",
                    "-replace=amnezia.local/windows-direct=./windows-direct"], cwd=source, check=True)
    subprocess.run(["go", "test", "-mod=mod", "-count=1", "-timeout=1m", "-v", "./core"], cwd=source, check=True)
    subprocess.run(["go", "build", "-mod=mod", "-trimpath", "-o", directory / "tun2socks.exe", "."],
                   cwd=source, check=True)


def build_direct_test(directory):
    source = directory / "direct"
    copy_direct(source)
    for path in (probes / "testdata/wintun").iterdir():
        shutil.copyfile(path, source / path.name)
    subprocess.run(["go", "mod", "edit", "-go=1.27.1", "-require=amnezia.local/windows-probes@v0.0.0",
                    f"-replace=amnezia.local/windows-probes={probes.as_posix()}"], cwd=source, check=True)
    subprocess.run(["go", "test", "-mod=mod", "-c", "-o", directory / "direct.test.exe", "."],
                   cwd=source, check=True)


def xray_test(env):
    return subprocess.run(["go", "test", "-mod=readonly", "-count=1", "-run=^TestWindowsNativeXrayIPv6$",
                           "-timeout=7m", "-v", "."], cwd=probes, env=env, timeout=600)


def wintun_installed():
    command = "$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; " \
              "@(Get-WindowsDriver -Online -All | Where-Object { " \
              "[IO.Path]::GetFileName($_.OriginalFileName) -ieq 'wintun.inf' }).Count"
    try:
        count = subprocess.check_output(["powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command],
                                        timeout=120).strip()
    except subprocess.TimeoutExpired as error:
        raise RuntimeError(f"Wintun driver inventory timed out after {error.timeout} seconds") from None
    if not count.isdigit():
        raise RuntimeError("Invalid Wintun driver inventory")
    return int(count) > 0


def test_installed(env, directory):
    import ctypes
    from installedDirectService import run_installed_direct_service

    probe = Path("direct-probe/direct_session_probe.exe")
    digest = hashlib.sha256(probe.read_bytes()).hexdigest()
    if digest != os.environ["AMNEZIA_PROBE_HASH"].lower():
        raise RuntimeError("The Directly test client does not match this Windows build")
    build_direct_test(directory)

    installed = Path(os.environ["ProgramFiles"]).resolve() / "AmneziaVPN"

    def binary(name):
        path = installed / name
        if not path.is_file() or path.resolve(strict=True) != path:
            raise RuntimeError(f"Unexpected installed path for {name}")
        return str(path)

    env.update(AMNEZIA_XRAY_DLL=binary("amnezia_xray.dll"), AMNEZIA_XRAY_PYTHON=sys.executable,
               TUN2SOCKS_BIN=binary("tun2socks.exe"))
    wintun = binary("wintun.dll")
    baseline = wintun_installed()
    try:
        xray_test(env).check_returncode()
        run_installed_direct_service(directory / "direct.test.exe", probe)
    finally:
        if not baseline and wintun_installed():
            dll = ctypes.WinDLL(wintun, winmode=0x100 | 0x800, use_last_error=True)
            if not dll.WintunDeleteDriver() or wintun_installed():
                raise RuntimeError("Failed to remove temporary Wintun driver")


def main():
    if (os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("AMNEZIA_TEST_RUNNER") != "github-hosted"
            or os.environ.get("RUNNER_OS") != "Windows" or os.environ.get("RUNNER_ARCH") != "X64"):
        raise RuntimeError("Requires a disposable GitHub-hosted Windows x64 runner")
    parser = argparse.ArgumentParser()
    parser.add_argument("--installed", action="store_true")
    args = parser.parse_args()
    os.environ.pop("PSModulePath", None)
    with tempfile.TemporaryDirectory(dir=os.environ["RUNNER_TEMP"]) as temp:
        directory = Path(temp)
        stage_xray(directory)
        env = dict(os.environ, AMNEZIA_NATIVE_WINTUN="1", XRAY_BIN=str(directory / "xray.exe"))
        if args.installed:
            test_installed(env, directory)
            return
        stage_wintun(directory)
        build_tun2socks(directory)
        build_direct_test(directory)
        env.pop("AMNEZIA_XRAY_DLL", None)
        env["TUN2SOCKS_BIN"] = str(directory / "tun2socks.exe")
        direct_test = subprocess.run([directory / "direct.test.exe",
                                      "-test.run=^(TestNativeWintunDirectly|TestNativeWire(InstalledPID|ReusedPort)|TestNativeSOCKSBackgroundBroadcast)$",
                                      "-test.v", "-test.timeout=6m"], cwd=directory, env=env)
        result = xray_test(env)
        direct_test.check_returncode()
        result.check_returncode()


if __name__ == "__main__":
    main()
