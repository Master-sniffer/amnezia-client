from contextlib import redirect_stderr
from io import StringIO
import os
from pathlib import Path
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
            guest.terminate.assert_called_once()


if __name__ == "__main__":
    unittest.main()
