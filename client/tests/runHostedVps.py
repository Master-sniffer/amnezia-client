import argparse
import hashlib
from ipaddress import IPv4Address
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time

import prepareDesktopImports
import reportDesktopTests


IMAGE = "https://cloud-images.ubuntu.com/jammy/20261216/jammy-server-cloudimg-amd64.img"
DIGEST = "9d01286c70ac21a4ba3753e207d972644c4da213d1e71daa26e5544e94a25c91"
SUITES = ["SelfHostedServerSetupTest", "MultipleExportsTest", "AdminSelfHostedExportTest", "XrayVpsMatrixTest"]


def admin_profile():
    return prepareDesktopImports.encode({
        "description": "Offline round trip", "format_version": 1,
        "hostName": "admin.invalid", "userName": "tester", "port": 22,
        "password": secrets.token_hex(18), "defaultContainer": "amnezia-xray",
        "containers": [{"container": "amnezia-xray", "xray": {}}, {"container": "amnezia-awg", "awg": {}}],
    })


def prepare(directory, password):
    disk = directory / "server.img"
    subprocess.run(["curl", "-fsSL", "--retry", "3", "--max-time", "300", "-o", disk, IMAGE], check=True)
    digest = hashlib.sha256()
    with disk.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(chunk)
    if digest.hexdigest() != DIGEST:
        raise RuntimeError("Ubuntu guest image digest mismatch")
    subprocess.run(["qemu-img", "resize", "-f", "qcow2", disk, "16G"], check=True)
    hashed = subprocess.check_output(["openssl", "passwd", "-6", "-stdin"], input=password, text=True).strip()
    config = {
        "users": [{"name": "ubuntu", "groups": ["sudo"], "lock_passwd": False, "passwd": hashed,
                   "sudo": "ALL=(ALL) NOPASSWD:ALL", "shell": "/bin/bash"}],
        "ssh_pwauth": True,
        "package_update": True,
        "packages": ["docker.io", "conntrack", "lsof", "psmisc"],
        "runcmd": [["sh", "-c",
                    "if ! groups ubuntu | grep -qw sudo; then echo AMNEZIA_SUDO_GROUP_FAILED; "
                    "elif systemctl start docker && sudo -u ubuntu sudo -n docker ps >/dev/null; "
                    "then echo AMNEZIA_GUEST_READY; else echo AMNEZIA_DOCKER_FAILED; fi > /dev/ttyS0"]],
    }
    user_data = directory / "user-data"
    user_data.write_text("#cloud-config\n" + json.dumps(config) + "\n", encoding="utf-8")
    subprocess.run(["cloud-localds", directory / "seed.img", user_data], check=True)


def test_guest(build, directory, password):
    forwarding = ["hostfwd=tcp:127.0.0.1:12222-:22"]
    forwarding.extend(f"hostfwd={protocol}:127.0.0.1:{port}-:{port}"
                      for port in (8443, 8444) for protocol in ("tcp", "udp"))
    args = ["qemu-system-x86_64", "-enable-kvm", "-cpu", "host", "-smp", "2", "-m", "4096",
            "-drive", "file=server.img,format=qcow2,if=virtio", "-drive", "file=seed.img,format=raw,if=virtio",
            "-nic", "user,model=virtio-net-pci," + ",".join(forwarding), "-display", "none", "-monitor", "none",
            "-serial", "file:console.log", "-no-reboot"]
    console = directory / "console.log"
    with subprocess.Popen(args, cwd=directory, stdin=subprocess.DEVNULL) as guest:
        try:
            deadline = time.monotonic() + 300
            while True:
                messages = console.read_bytes().splitlines() if console.exists() else []
                if b"AMNEZIA_SUDO_GROUP_FAILED" in messages:
                    raise RuntimeError("Guest test user must be in the sudo group")
                if b"AMNEZIA_DOCKER_FAILED" in messages:
                    raise RuntimeError("Guest Docker is unavailable to the test user")
                if b"AMNEZIA_GUEST_READY" in messages:
                    break
                if guest.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("Disposable Ubuntu guest did not become ready")
                time.sleep(1)
            egress = subprocess.check_output(["curl", "-4fsS", "--retry", "2", "--max-time", "20",
                                              "https://api.ipify.org"], text=True).strip()
            if not IPv4Address(egress).is_global:
                raise RuntimeError("Could not verify the expected test egress")
            env = dict(
                os.environ, SELF_HOSTED_SERVER_HOST_NAME="127.0.0.1", SELF_HOSTED_SERVER_USER_NAME="ubuntu",
                SELF_HOSTED_SERVER_PASSWORD=password, SELF_HOSTED_SERVER_SSH_PORT="12222",
                SELF_HOSTED_ADMIN_EXPORT_ROUND_TRIP_VPN_KEY=admin_profile(),
                XRAY_E2E_PORT="8443", XRAY_E2E_EXPECT_IP=egress,
            )
            print("Running the self-hosted suites against the disposable guest", flush=True)
            status = reportDesktopTests.run_suites(build, SUITES, 3600, env=env, require_all=True)
            if guest.poll() is not None:
                raise RuntimeError("Test guest exited during the suite")
            return status
        finally:
            guest.terminate()


def main():
    parser = argparse.ArgumentParser(description="Run the VPS suites on a disposable GitHub-hosted Linux runner")
    parser.add_argument("build", type=Path)
    args = parser.parse_args()
    if (os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("AMNEZIA_TEST_RUNNER") != "github-hosted"
            or os.environ.get("RUNNER_OS") != "Linux" or os.environ.get("RUNNER_ARCH") != "X64"):
        parser.error("A GitHub-hosted Linux x64 runner is required")
    if not (args.build / "CTestTestfile.cmake").is_file() or not os.access(os.environ.get("XRAY_BIN", ""), os.X_OK):
        parser.error("Missing CTest build or Xray binary")
    os.umask(0o077)
    password = secrets.token_hex(24)
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        prepare(directory, password)
        return test_guest(args.build, directory, password)


if __name__ == "__main__":
    sys.exit(main())
