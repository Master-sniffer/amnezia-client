import contextlib
import io
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

import yaml

import reportDesktopTests
import runDesktopMatrix


class DesktopMatrixTest(unittest.TestCase):
    def test_installed_probes_match_their_build_on_both_windows_hosts(self):
        workflow = Path(__file__).resolve().parents[2] / ".github/workflows/deploy.yml"
        jobs = yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"]
        steps = jobs["test-windows-msi"]["steps"]
        for mode, suffix, build in [("ON", "", "Build-Windows"),
                                    ("OFF", "-without-include", "build-windows-without-include")]:
            for variant, host in [("", "windows-latest"), ("-2022", "windows-2022")]:
                job = jobs["test-windows-msi" + suffix + variant]
                with self.subTest(mode=mode, host=host):
                    self.assertEqual(job["needs"], build)
                    self.assertEqual(job["runs-on"], host)
                    self.assertEqual(job["steps"], steps)
                    self.assertEqual(job["env"]["AMNEZIA_WINDOWS_APP_INCLUDE"], mode)
                    for output in ["msi_id", "msi_digest", "probe_id", "probe_hash"]:
                        self.assertEqual(job["env"]["AMNEZIA_" + output.upper()],
                                         "${{ needs." + build + ".outputs." + output + " }}")

    def test_matrix_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            workflow = Path(directory) / "workflow.yml"
            prefix = "jobs:\n  test-linux:\n    strategy:\n      matrix:\n        filter: "
            workflow.write_text(prefix + "[OneTest, TwoTest]", encoding="utf-8")
            self.assertEqual(runDesktopMatrix.suites(workflow, "linux"), ["OneTest", "TwoTest"])
            for invalid in ("[]", "OneTest", "[OneTest, OneTest]", "[.*Test]", "[1]", "[null]"):
                with self.subTest(matrix=invalid), self.assertRaisesRegex(ValueError, "Invalid linux"):
                    workflow.write_text(prefix + invalid, encoding="utf-8")
                    runDesktopMatrix.suites(workflow, "linux")

    def execute(self, status=0, omit=None):
        names = [*reportDesktopTests.WINDOWS_ROUTING, "OtherTest"]

        def ctest(command, *, env):
            self.assertIsNone(env)
            self.assertEqual(command[:4], ["ctest", "--test-dir", "build", "--no-tests=error"])
            self.assertEqual(command[command.index("-R") + 1], "^(" + "|".join(names) + ")$")
            actual = [name for name in names if name != omit]
            root = ET.Element("testsuite", tests=str(len(actual)))
            for name in actual:
                case = ET.SubElement(root, "testcase", name=name, status="run")
                ET.SubElement(case, "system-out").text = (
                    "PASS   : Suite::example()\nTotals: 1 passed, 0 failed, 0 skipped, 0 blacklisted, 1ms\n"
                )
            ET.ElementTree(root).write(command[command.index("--output-junit") + 1])
            return subprocess.CompletedProcess(command, status)

        with patch.object(runDesktopMatrix, "suites", return_value=names), \
                patch.object(subprocess, "run", side_effect=ctest), \
                patch.dict(os.environ, {"GITHUB_STEP_SUMMARY": ""}), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            result = runDesktopMatrix.main(["macOS", "build"])
        return result, output.getvalue()

    def test_checks_entire_selection(self):
        self.assertEqual(self.execute()[0], 0)
        result, message = self.execute(omit="OtherTest")
        self.assertEqual(result, 1)
        self.assertIn("Missing CTest suite OtherTest", message)

    def test_preserves_ctest_failure(self):
        self.assertEqual(self.execute(status=8)[0], 8)


if __name__ == "__main__":
    unittest.main()
