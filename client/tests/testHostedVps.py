from contextlib import redirect_stderr
from io import StringIO
import hashlib
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import yaml

import runHostedVps as runner


class HostedVpsTest(unittest.TestCase):
    def test_same_selection_as_the_shared_server_job(self):
        workflow = Path(__file__).resolve().parents[2] / ".github/workflows/deploy.yml"
        steps = yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"]["test-vps"]["steps"]
        command, = [step["run"] for step in steps if step.get("name") == "Run tests"]
        self.assertIn(' -R "^(' + "|".join(runner.SUITES) + ')$"', command)

    def test_requires_hosted_runner_before_downloading(self):
        with patch.dict(os.environ, {"AMNEZIA_TEST_RUNNER": "self-hosted"}), \
                patch("sys.argv", ["runHostedVps", "."]), patch.object(runner, "prepare") as download, \
                redirect_stderr(StringIO()) as errors, self.assertRaises(SystemExit) as refused:
            runner.main()
        self.assertEqual(refused.exception.code, 2)
        self.assertIn("GitHub-hosted", errors.getvalue())
        download.assert_not_called()

    def test_rejects_wrong_disk_before_provisioning(self):
        with TemporaryDirectory() as tmp, patch.object(runner.subprocess, "run") as invoke:
            (Path(tmp) / "server.img").write_bytes(b"wrong image")
            with self.assertRaisesRegex(RuntimeError, "digest mismatch"):
                runner.prepare(Path(tmp), "fixture")
            invoke.assert_called_once()
            self.assertEqual(invoke.call_args.args[0][0], "curl")

    def test_ready_requires_docker_as_the_ssh_user(self):
        with TemporaryDirectory() as tmp, patch.object(runner.subprocess, "run"), \
                patch.object(runner.subprocess, "check_output", return_value="hashed"), \
                patch.object(runner, "DIGEST", hashlib.sha256(b"image").hexdigest()):
            directory = Path(tmp)
            (directory / "server.img").write_bytes(b"image")
            runner.prepare(directory, "ephemeral")
            raw = (directory / "user-data").read_text(encoding="utf-8")
            self.assertNotIn("ephemeral", raw)
            config = json.loads(raw.removeprefix("#cloud-config\n"))
            self.assertIn("docker.io", config["packages"])
            self.assertEqual(config["users"][0]["name"], "ubuntu")
            self.assertIn("sudo", config["users"][0].get("groups", []))
            command = config["runcmd"][-1][-1]
            self.assertIn("sudo -u ubuntu sudo -n docker ps", command)
            self.assertLess(command.index("docker ps"), command.index("AMNEZIA_GUEST_READY"))
        self.assertTrue(command.endswith(" > /dev/ttyS0"))
        for groups, expected in [("ubuntu : ubuntu sudo", "AMNEZIA_GUEST_READY"),
                                 ("ubuntu : ubuntu", "AMNEZIA_SUDO_GROUP_FAILED"),
                                 ("ubuntu : ubuntu nosudo", "AMNEZIA_SUDO_GROUP_FAILED")]:
            with self.subTest(groups=groups):
                shell = 'groups() { echo "$membership"; }; systemctl() { :; }; sudo() { :; }; '
                result = subprocess.run(["sh", "-c", shell + command.removesuffix(" > /dev/ttyS0")],
                                        env={"membership": groups}, capture_output=True, text=True, check=True)
                self.assertEqual(result.stdout.strip(), expected)

    def test_provisioning_failure_blocks_ctest_even_with_a_ready_line(self):
        for failure, reason in [("DOCKER", "Docker"), ("SUDO_GROUP", "sudo group")]:
            with self.subTest(failure=failure), TemporaryDirectory() as tmp, \
                    patch.object(runner.subprocess, "Popen") as start, \
                    patch.object(runner.reportDesktopTests, "run_suites") as run, \
                    patch.object(runner.subprocess, "check_output", return_value="1.2.3.4"):
                markers = f"AMNEZIA_{failure}_FAILED\r\nAMNEZIA_GUEST_READY\n"
                (Path(tmp) / "console.log").write_bytes(markers.encode())
                guest = start.return_value.__enter__.return_value
                guest.poll.return_value = None
                with self.assertRaisesRegex(RuntimeError, reason):
                    runner.test_guest("build", Path(tmp), "fixture")
                run.assert_not_called()
                guest.terminate.assert_called_once()

    def test_exited_guest_never_runs_the_matrix(self):
        with TemporaryDirectory() as tmp, patch.object(runner.subprocess, "Popen") as start, \
                patch.object(runner.reportDesktopTests, "run_suites") as run:
            guest = start.return_value.__enter__.return_value
            guest.poll.return_value = 1
            with self.assertRaisesRegex(RuntimeError, "did not become ready"):
                runner.test_guest("build", Path(tmp), "fixture")
            run.assert_not_called()
            guest.terminate.assert_called_once()

    def test_only_ctest_receives_credentials_and_failure_survives_shutdown(self):
        with TemporaryDirectory() as tmp, patch.object(runner.subprocess, "Popen") as start, \
                patch.object(runner.subprocess, "check_output", return_value="1.2.3.4\n"), \
                patch.object(runner.reportDesktopTests, "run_suites", return_value=8) as run:
            (Path(tmp) / "console.log").write_bytes(b"AMNEZIA_GUEST_READY\r\n")
            guest = start.return_value.__enter__.return_value
            guest.poll.return_value = None
            original = dict(os.environ)
            self.assertEqual(runner.test_guest("build", Path(tmp), "fixture"), 8)
            self.assertEqual(original, dict(os.environ))
            self.assertEqual(run.call_args.args[1], runner.SUITES)
            self.assertTrue(run.call_args.kwargs["require_all"])
            env = run.call_args.kwargs["env"]
            self.assertEqual(env["SELF_HOSTED_SERVER_HOST_NAME"], "127.0.0.1")
            self.assertEqual(env["SELF_HOSTED_SERVER_PASSWORD"], "fixture")
            self.assertEqual(env["XRAY_E2E_EXPECT_IP"], "1.2.3.4")
            self.assertTrue(env["SELF_HOSTED_ADMIN_EXPORT_ROUND_TRIP_VPN_KEY"].startswith("vpn://"))
            command = start.call_args.args[0]
            nic = command[command.index("-nic") + 1]
            forwards = [item for item in nic.split(",") if item.startswith("hostfwd=")]
            self.assertCountEqual(forwards, [
                f"hostfwd=tcp:127.0.0.1:{env['SELF_HOSTED_SERVER_SSH_PORT']}-:22",
                *(f"hostfwd={protocol}:127.0.0.1:{port}-:{port}"
                  for port in (env["XRAY_E2E_PORT"], "8444") for protocol in ("tcp", "udp")),
            ])
            guest.terminate.assert_called_once()


if __name__ == "__main__":
    unittest.main()
