import ctypes
import hashlib
import unittest
from contextlib import ExitStack
from pathlib import Path
from subprocess import CalledProcessError, CompletedProcess, TimeoutExpired
from unittest.mock import MagicMock, patch

import installedDirectService as service
import runNativeWindowsTests as runner


class DriverInventoryTest(unittest.TestCase):
    @patch.object(runner.subprocess, "check_output")
    def test_inventory_keeps_a_bounded_cold_start(self, query):
        for output, present in ((b"0\r\n", False), (b"2\r\n", True)):
            query.return_value = output
            self.assertIs(runner.wintun_installed(), present)
            self.assertIn("Get-WindowsDriver -Online -All", query.call_args.args[0][-1])
            self.assertEqual(query.call_args.kwargs["timeout"], 120)

    @patch.object(runner.subprocess, "check_output")
    def test_incomplete_inventory_cannot_be_treated_as_an_absent_driver(self, query):
        for output in (b"", b"-1", b"0\r\n1", b"invalid"):
            query.return_value = output
            with self.assertRaisesRegex(RuntimeError, "Invalid Wintun driver inventory"):
                runner.wintun_installed()
        query.side_effect = TimeoutExpired("powershell.exe", 120)
        with self.assertRaisesRegex(RuntimeError, "Wintun driver inventory timed out after 120 seconds"):
            runner.wintun_installed()


class InstalledRunnerTest(unittest.TestCase):
    build = Path("build")
    installed = Path("Program Files/AmneziaVPN")

    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)
        enter = stack.enter_context
        self.env = {"ProgramFiles": str(self.installed.parent),
                    "AMNEZIA_PROBE_HASH": hashlib.sha256(b"probe").hexdigest().upper()}
        enter(patch.object(runner, "os")).environ = self.env
        enter(patch.object(Path, "read_bytes", return_value=b"probe"))
        enter(patch.object(Path, "resolve", autospec=True, side_effect=lambda path, strict=False: path))
        self.is_file = enter(patch.object(Path, "is_file", autospec=True, return_value=True))
        self.compile = enter(patch.object(runner, "build_direct_test"))
        self.wintun = enter(patch.object(runner, "wintun_installed", side_effect=[False, True, False]))
        self.xray = enter(patch.object(runner, "xray_test"))
        self.direct = enter(patch.object(service, "run_installed_direct_service"))
        self.dll = enter(patch.object(ctypes, "WinDLL", create=True))
        self.delete = self.dll.return_value.WintunDeleteDriver
        self.delete.return_value = 1

    @patch.object(runner, "stage_xray")
    def test_rejects_unsupported_runner_before_staging(self, stage):
        self.env.update(GITHUB_ACTIONS="true", AMNEZIA_TEST_RUNNER="github-hosted",
                        RUNNER_OS="Windows", RUNNER_ARCH="X64")
        for key, value in (("GITHUB_ACTIONS", "false"), ("AMNEZIA_TEST_RUNNER", "self-hosted"),
                           ("RUNNER_OS", "Linux"), ("RUNNER_ARCH", "ARM64")):
            with self.subTest(key=key), patch.dict(self.env, {key: value}):
                with self.assertRaisesRegex(RuntimeError, "GitHub-hosted"):
                    runner.main()
                stage.assert_not_called()

    def test_hash_mismatch_precedes_build_and_system_checks(self):
        self.env["AMNEZIA_PROBE_HASH"] = "0" * 64
        with self.assertRaisesRegex(RuntimeError, "does not match"):
            runner.test_installed({}, self.build)
        for action in (self.compile, self.is_file, self.wintun, self.xray, self.direct, self.dll):
            action.assert_not_called()

    def test_missing_wintun_stops_before_driver_checks(self):
        self.is_file.side_effect = lambda path: path.name != "wintun.dll"
        with self.assertRaisesRegex(RuntimeError, "Unexpected installed path"):
            runner.test_installed({}, self.build)
        self.wintun.assert_not_called()
        self.xray.assert_not_called()
        self.direct.assert_not_called()

    def test_unavailable_inventory_prevents_adapter_changes(self):
        self.wintun.side_effect = RuntimeError("Wintun driver inventory timed out")
        with self.assertRaisesRegex(RuntimeError, "inventory timed out"):
            runner.test_installed({}, self.build)
        for action in (self.xray, self.direct, self.dll):
            action.assert_not_called()

    def test_installed_binaries_and_temporary_driver(self):
        env = {}
        runner.test_installed(env, self.build)
        self.compile.assert_called_once_with(self.build)
        self.assertEqual(Path(env["AMNEZIA_XRAY_DLL"]), self.installed / "amnezia_xray.dll")
        self.assertEqual(Path(env["TUN2SOCKS_BIN"]), self.installed / "tun2socks.exe")
        self.xray.assert_called_once_with(env)
        self.direct.assert_called_once_with(self.build / "direct.test.exe",
                                            Path("direct-probe/direct_session_probe.exe"))
        self.dll.assert_called_once_with(str(self.installed / "wintun.dll"), winmode=0x900, use_last_error=True)
        self.delete.assert_called_once_with()

    def test_failed_xray_skips_directly_and_removes_temporary_driver(self):
        self.xray.return_value.check_returncode.side_effect = CalledProcessError(1, "xray")
        with self.assertRaises(CalledProcessError):
            runner.test_installed({}, self.build)
        self.direct.assert_not_called()
        self.delete.assert_called_once_with()

    def test_xray_timeout_removes_temporary_driver(self):
        self.xray.side_effect = TimeoutExpired("xray", 600)
        with self.assertRaises(TimeoutExpired):
            runner.test_installed({}, self.build)
        self.direct.assert_not_called()
        self.delete.assert_called_once_with()

    def test_failed_directly_removes_temporary_driver(self):
        self.direct.side_effect = RuntimeError("Directly failed")
        with self.assertRaisesRegex(RuntimeError, "Directly failed"):
            runner.test_installed({}, self.build)
        self.delete.assert_called_once_with()

    def test_preserves_existing_or_absent_driver(self):
        for present in (True, False):
            with self.subTest(present=present):
                self.wintun.side_effect = [present, present]
                runner.test_installed({}, self.build)
                self.dll.assert_not_called()

    def test_driver_removal_failure_cannot_pass(self):
        for result, still_installed in ((0, False), (1, True)):
            with self.subTest(delete_result=result):
                self.wintun.side_effect = [False, True, still_installed]
                self.delete.return_value = result
                with self.assertRaisesRegex(RuntimeError, "Failed to remove"):
                    runner.test_installed({}, self.build)


class ServiceRegistrationTest(unittest.TestCase):
    command = '"service.exe" tunneldaemon "test config"'

    def register(self):
        with ExitStack() as cleanup:
            service._register_service(cleanup, Path("Windows"), "Probe", Path("service.exe"),
                                      self.command, tunnel=True)

    @patch.object(service.subprocess, "run")
    def test_collision_leaves_foreign_service_untouched(self, run):
        run.return_value = CompletedProcess([], 1073)
        with self.assertRaisesRegex(RuntimeError, "1073"):
            self.register()
        run.assert_called_once()

    def test_create_timeout_removes_only_matching_service(self):
        def execute(args, **kwargs):
            if args[1] == "create":
                raise TimeoutExpired(args, 20)
            return CompletedProcess(args, 1060 if args[1] == "query" else 0)

        cleanup = ["create", "stop", "powershell.exe", "delete", "query"]
        for image, expected in ((self.command, cleanup), (self.command + " extra", ["create"])):
            registry = MagicMock()
            registry.QueryValueEx.return_value = image, 1
            with (self.subTest(image=image), patch.dict("sys.modules", winreg=registry),
                  patch.object(service.subprocess, "run", side_effect=execute) as run):
                with self.assertRaisesRegex(RuntimeError, "creation timed out") as error:
                    self.register()
                self.assertTrue(error.exception.__suppress_context__)
                self.assertNotIn(self.command, str(error.exception))
                commands = (call.args[0] for call in run.call_args_list)
                actions = [args[1] if args[0].name == "sc.exe" else args[0].name for args in commands]
                self.assertEqual(actions, expected)


if __name__ == "__main__":
    unittest.main()
