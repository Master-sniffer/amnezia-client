import argparse
import os
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET


WINDOWS_ROUTING = {
    "UiAppSTModelAndControllerTest": {
        "testWindowsRestoreKeepsIncludedApps(same-platform)",
        "testWindowsRestoreKeepsIncludedApps(other-platform)",
        "testWindowsRejectsIncludeBeforeStarting(empty-selection)",
        "testWindowsRejectsIncludeBeforeStarting(backend-unavailable)",
    },
    "WindowsAppIncludeAwgTest": {
        "mapsAwgClientConfig(native)",
        "mapsAwgClientConfig(self-hosted)",
        "mapsAwgClientConfig(premium)",
    },
    "XrayIpv6RoutePolicyTest": {
        "nativeRoutingFiltersRollBackTogether()",
        "nativeUplinkBehindLoopbackRoute()",
        "nativeGuardRecoveryAfterServiceExit()",
        "nativeLoopbackRouteLifecycle()",
    },
}


def summarize(root, required):
    cases = root.findall("testcase")
    if root.tag != "testsuite" or not cases or root.get("tests") != str(len(cases)):
        raise ValueError("Empty or incomplete CTest report")

    problems = []
    seen = set()
    skips = []
    passed = failed = skipped = blacklisted = 0
    for case in cases:
        name = case.get("name", "")
        if not re.fullmatch(r"[A-Za-z0-9_]+", name) or name in seen:
            raise ValueError("Invalid or duplicate CTest suite")
        seen.add(name)
        if case.get("status") != "run" or any(case.find(tag) is not None for tag in ("failure", "error", "skipped")):
            problems.append(f"{name} did not pass")
        if name == "IfwServiceStartTest":
            continue

        output = case.findtext("system-out", "")
        totals = re.findall(r"^Totals: +(\d+) passed, (\d+) failed, (\d+) skipped, (\d+) blacklisted\b",
                            output, re.MULTILINE)
        if len(totals) != 1:
            problems.append(f"{name} has missing or ambiguous Qt totals")
            continue
        ok, bad, omit, blocked = map(int, totals[0])
        passed += ok
        failed += bad
        skipped += omit
        blacklisted += blocked
        if not ok or bad or blocked:
            problems.append(f"{name} has unsuccessful Qt results")
        if omit:
            skips.append(f"{name} ({omit})")
        if name in required:
            successes = set(re.findall(r"^PASS +: +\w+::(\w+\([\w-]*\))\s*$", output, re.MULTILINE))
            for missing in sorted(required[name] - successes):
                problems.append(f"{name} did not pass {missing}")

    for missing in sorted(required.keys() - seen):
        problems.append(f"Missing CTest suite {missing}")
    if any(root.get(attr, "0") != "0" for attr in ("failures", "errors", "skipped", "disabled")):
        problems.append("CTest reported failed, skipped or disabled suites")
    lines = [f"CTest ran {len(cases)} suites. Qt reported {passed} passes, {failed} failures, "
             f"{skipped} skips and {blacklisted} blacklisted results, including setup and cleanup."]
    if skips:
        lines.append("Qt skips in " + ", ".join(skips))
    if required and not problems:
        lines.append(f"All {sum(map(len, required.values()))} required Windows routing cases passed.")
    return lines, problems


def main(argv=None):
    parser = argparse.ArgumentParser(description="Check desktop CTest JUnit results without printing test logs")
    parser.add_argument("junit", type=Path)
    parser.add_argument("--require-windows-routing", action="store_true")
    args = parser.parse_args(argv)
    try:
        lines, problems = summarize(ET.parse(args.junit).getroot(),
                                    WINDOWS_ROUTING if args.require_windows_routing else {})
    except (OSError, ET.ParseError, ValueError):
        lines, problems = [], ["Expected a complete, readable CTest JUnit report with unique suites"]
    text = "\n".join(f"- {line}" for line in lines + problems)
    print(text)
    if destination := os.getenv("GITHUB_STEP_SUMMARY"):
        try:
            with open(destination, "a", encoding="utf-8") as summary:
                summary.write(f"### Desktop tests\n\n{text}\n")
        except OSError:
            print("Could not append desktop results to the GitHub job summary", file=sys.stderr)
    return int(bool(problems))


if __name__ == "__main__":
    sys.exit(main())
