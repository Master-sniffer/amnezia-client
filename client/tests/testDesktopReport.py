from contextlib import redirect_stdout
from io import StringIO
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
import xml.etree.ElementTree as ET

from reportDesktopTests import main, summarize


def report(output, name="RoutingTest"):
    root = ET.Element("testsuite", tests="1")
    case = ET.SubElement(root, "testcase", name=name, status="run")
    ET.SubElement(case, "system-out").text = output
    return root


class DesktopReportTest(unittest.TestCase):
    totals = "Totals: 3 passed, 0 failed, 1 skipped, 0 blacklisted, 5ms"
    required = {"RoutingTest": {"route(IPv4)", "route(IPv6)"}}

    def test_reports_skips_without_test_data(self):
        output = "PASS   : Test::route(IPv4)\nPASS   : Test::route(IPv6)\nSKIP   : Test::other() private data\n"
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

    def test_incomplete_reports(self):
        for output in ("", self.totals + "\n" + self.totals):
            self.assertTrue(summarize(report(output), {})[1])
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
                self.assertEqual(main([str(xml), "--require-windows-routing"]), 1)
                xml.write_text("<testsuite>", encoding="utf-8")
                self.assertEqual(main([str(xml)]), 1)
            text = summary.read_text(encoding="utf-8")
            self.assertTrue(text.startswith("Earlier step\n"))
            self.assertIn("Missing CTest suite XrayIpv6RoutePolicyTest", text)
            self.assertNotIn("private data", text + output.getvalue())


if __name__ == "__main__":
    unittest.main()
