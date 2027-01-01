from contextlib import redirect_stdout
from io import StringIO
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

from reportDesktopTests import WINDOWS_QT_CLASSES, WINDOWS_ROUTING, main, run_suites, summarize


def report(output, name="RoutingTest"):
    root = ET.Element("testsuite", tests="1")
    case = ET.SubElement(root, "testcase", name=name, status="run")
    ET.SubElement(case, "system-out").text = output
    return root


class DesktopReportTest(unittest.TestCase):
    totals = "Totals: 3 passed, 0 failed, 1 skipped, 0 blacklisted, 5ms"
    required = {"RoutingTest": {"route(IPv4)", "route(IPv6)"}}

    def test_require_all_rejects_partial_execution(self):
        root = report("PASS   : Test::route(IPv4)\nPASS   : Test::route(IPv6)\nPASS   : Test::stop()\n"
                      "SKIP   : Test::other()\n" + self.totals)
        self.assertFalse(summarize(root, {})[1])
        self.assertIn("Expected all Qt cases to run", summarize(root, {}, require_all=True)[1])

    def test_failure_reports_only_the_function(self):
        root = report("FAIL!  : Test::route(private fixture) private reason Error: 123, Output: private\n"
                      "   Loc: [/private/path/probe.cpp(42)]\n")
        problems = summarize(root, {})[1]
        self.assertIn("RoutingTest failed in Test::route", problems)
        self.assertIn("RoutingTest line 42", problems)
        self.assertIn("RoutingTest error 123", problems)
        self.assertNotIn("private", str(problems))

    def test_long_vps_failure_keeps_the_qt_result_and_ctest_exit(self):
        with patch("reportDesktopTests.subprocess.run") as run, patch("reportDesktopTests.main", return_value=1):
            run.return_value.returncode = 8
            self.assertEqual(run_suites("build", ["XrayVpsMatrixTest"], 3600, require_all=True), 8)
            command = run.call_args.args[0]
            for flag in ("--test-output-size-passed", "--test-output-size-failed"):
                self.assertGreater(int(command[command.index(flag) + 1]), 2 * 1024 * 1024)

    def test_reports_skips_without_test_data(self):
        output = ("PASS   : Test::initTestCase()\nPASS   : Test::route(IPv4)\nPASS   : Test::route(IPv6)\n"
                  "SKIP   : Test::other() private data\n")
        lines, problems = summarize(report(output + self.totals), self.required)
        self.assertEqual(problems, [])
        self.assertIn("RoutingTest (1)", " ".join(lines))
        self.assertNotIn("private data", " ".join(lines))

    def test_skipped_or_duplicate_rows_cannot_replace_a_required_pass(self):
        output = "PASS   : Test::route(IPv4)\n" * 2 + "SKIP   : Test::route(IPv6)\n"
        _, problems = summarize(report(output + self.totals), self.required)
        self.assertEqual(problems, ["RoutingTest did not pass route(IPv6)"])

    def test_missing_suite_and_non_qt_test(self):
        root = report("", "IfwServiceStartTest")
        self.assertEqual(summarize(root, {})[1], [])
        self.assertEqual(summarize(root, self.required)[1], ["Missing CTest suite RoutingTest"])

    def test_portable_check_requires_each_routing_suite_without_windows_rows(self):
        output = ("PASS   : Test::initTestCase()\nPASS   : Test::portable()\n"
                  "SKIP   : Test::windows()\nPASS   : Test::cleanupTestCase()\n")
        root = report(output + self.totals, "WindowsAppIncludeAwgTest")
        _, problems = summarize(root, {}, WINDOWS_ROUTING)
        self.assertEqual(problems, ["Missing CTest suite ConnectionTest",
                                    "Missing CTest suite UiAppSTModelAndControllerTest",
                                    "Missing CTest suite XrayIpv6RoutePolicyTest"])

    def test_every_required_pass_is_checked_even_if_totals_match(self):
        for suite, methods in WINDOWS_ROUTING.items():
            owner = WINDOWS_QT_CLASSES[suite]
            output = "".join(f"PASS   : {owner}::{method}\n" for method in sorted(methods))
            output += f"Totals: {len(methods)} passed, 0 failed, 0 skipped, 0 blacklisted"
            self.assertEqual(summarize(report(output, suite), {suite: methods})[1], [])
            for method in methods:
                with self.subTest(suite=suite, method=method):
                    changed = report(output.replace(method, "unrelated()"), suite)
                    self.assertIn(f"{suite} did not pass {method}", summarize(changed, {suite: methods})[1])

    def test_routing_checks_match_pass_and_skip_counts(self):
        passed = ("PASS   : Test::route(IPv4)\nPASS   : Test::route(IPv6)\n"
                  "XFAIL  : Test::other() expected\nPASS   : Test::other()\n")
        skipped = "SKIP   : Test::optional() private data\n"
        for args in (({}, {"RoutingTest"}), (self.required,)):
            self.assertEqual(summarize(report(passed + skipped + self.totals), *args)[1], [])
            for text in (passed, passed + skipped * 2, passed * 2 + skipped):
                with self.subTest(text=text, args=args):
                    _, problems = summarize(report(text + self.totals), *args)
                    self.assertEqual(problems, ["RoutingTest has inconsistent Qt test rows"])
        self.assertTrue(summarize(report(self.totals), {}, {"RoutingTest"})[1])

    def test_routing_checks_reject_inconsistent_results(self):
        suite = "WindowsAppIncludeAwgTest"
        methods = sorted(WINDOWS_ROUTING[suite])
        rows = [f"PASS   : TestWindowsAppIncludeAwg::{method}\n" for method in methods]
        output = "".join(rows)
        required = {suite: WINDOWS_ROUTING[suite]}
        count = len(rows)
        totals = f"Totals: {count} passed, 0 failed, 0 skipped, 0 blacklisted, 5ms"
        self.assertEqual(summarize(report(output + totals, suite), required)[1], [])
        for text in (output.replace("TestWindowsAppIncludeAwg", "OtherTest") + totals,
                     output + rows[0] + totals.replace(f"{count} passed", f"{count + 1} passed"),
                     output + f"SKIP   : TestWindowsAppIncludeAwg::{methods[0]} private data\n"
                     + totals.replace("0 skipped", "1 skipped"),
                     output + "FAIL!  : TestWindowsAppIncludeAwg::other() private data\n" + totals,
                     output + totals.replace(f"{count} passed", "1 passed"),
                     output + totals + "\n" + rows[0]):
            with self.subTest(text=text):
                self.assertTrue(summarize(report(text, suite), required)[1])

    def test_setup_and_cleanup_cannot_stand_in_for_skipped_methods(self):
        totals = "Totals: 2 passed, 0 failed, 1 skipped, 0 blacklisted, 5ms"
        output = "PASS   : Test::initTestCase()\nSKIP   : Test::route()\nPASS   : Test::cleanupTestCase()\n"
        for text in (output + totals, totals, totals.replace("2 passed", "0 passed")):
            _, problems = summarize(report(text), {})
            self.assertEqual(problems, ["RoutingTest has no confirmed passing Qt test methods"])
        real_pass = "PASS   : Test::initTestCase()\nPASS   : Test::route(v6 peer)\nSKIP   : Test::cleanupTestCase()\n"
        self.assertEqual(summarize(report(real_pass + totals), {})[1], [])

    def test_incomplete_reports(self):
        for output in ("", self.totals + "\n" + self.totals, self.totals + " invalid"):
            self.assertTrue(summarize(report(output), {})[1])
        multiple_outputs = report(self.totals)
        ET.SubElement(multiple_outputs[0], "system-out").text = self.totals
        self.assertTrue(summarize(multiple_outputs, {})[1])
        duplicate = report(self.totals)
        duplicate.append(duplicate[0])
        duplicate.set("tests", "2")
        incomplete = report(self.totals)
        incomplete.set("tests", "2")
        for root in (ET.Element("testsuite", tests="0"), report("", "bad-name"), duplicate, incomplete):
            with self.assertRaises(ValueError):
                summarize(root, {})

    def test_failure_record_overrides_totals(self):
        root = report(self.totals)
        ET.SubElement(root[0], "failure").text = "private data"
        _, problems = summarize(root, {})
        self.assertEqual(problems, ["RoutingTest did not pass"])
        self.assertTrue(summarize(report(self.totals.replace("0 failed", "1 failed")), {})[1])

    def test_job_summary_and_exit_status(self):
        with TemporaryDirectory() as tmp, redirect_stdout(StringIO()) as output:
            xml = Path(tmp) / "desktop.xml"
            summary = Path(tmp) / "summary.md"
            summary.write_text("Earlier step\n", encoding="utf-8")
            with patch.dict(os.environ, GITHUB_STEP_SUMMARY=str(summary)):
                ET.ElementTree(report("private data\n" + self.totals)).write(xml)
                self.assertEqual(main([str(xml)]), 0)
                self.assertEqual(main([str(xml), "--require-routing-suites"]), 1)
                self.assertEqual(main([str(xml), "--require-windows-routing"]), 1)
                xml.write_text("<testsuite>", encoding="utf-8")
                self.assertEqual(main([str(xml)]), 1)
                xml.write_bytes(b'<?xml version="1.0" encoding="unknown-encoding"?><testsuite/>')
                self.assertEqual(main([str(xml)]), 1)
            text = summary.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("Earlier step\n"))
            self.assertIn("Missing CTest suite XrayIpv6RoutePolicyTest", text)
            self.assertNotIn("private data", text + output.getvalue())


if __name__ == "__main__":
    unittest.main()
