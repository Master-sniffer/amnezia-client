import argparse
import os
from pathlib import Path
import re
import sys
import xml.etree.ElementTree as ET


QT_LIFECYCLE = {"initTestCase()", "cleanupTestCase()"}
WINDOWS_QT_CLASSES = {
    "ConnectionTest": "TestConnection",
    "UiAppSTModelAndControllerTest": "TestUiAppSTModelAndController",
    "WindowsAppIncludeAwgTest": "TestWindowsAppIncludeAwg",
    "XrayIpv6RoutePolicyTest": "XrayIpv6RoutePolicyTest",
}
WINDOWS_ROUTING = {
    "ConnectionTest": {
        "testStartupError(service-unavailable)",
        "testStartupError(xray-start)",
        "testStartupError(already-reported)",
        "testCancelledStartupError()",
        "testLateDisconnect(already-disconnected)",
        "testLateDisconnect(helper-failed)",
        "testReentrantDisconnect()",
        "testDisconnectWaitsForConfirmation()",
    },
    "UiAppSTModelAndControllerTest": {
        "testWindowsWaitsForCapabilitySource()",
        "testWindowsRestoreKeepsIncludedApps(same-platform)",
        "testWindowsRestoreKeepsIncludedApps(other-platform)",
        "testWindowsRejectsIncludeBeforeStarting(empty-selection)",
        "testWindowsRejectsIncludeBeforeStarting(backend-unavailable)",
    },
    "WindowsAppIncludeAwgTest": {
        "mapsAwgClientConfig(native)",
        "mapsAwgClientConfig(self-hosted)",
        "mapsAwgClientConfig(premium)",
        "retriesUnavailableWintunOnce()",
        "stopsAfterPermanentOrRepeatedWintunFailure()",
        "cancelsWintunRetry()",
        "checksPendingWintunCommandsWithoutConsumingThem()",
    },
    "XrayIpv6RoutePolicyTest": {
        "slowWindowsTunnelStartupKeepsCleanupBounded()",
        "onlyLiveWindowsTunnelStartupGetsOneExtension()",
        "wintunStartupRequiresDeviceNotReadyBeforeRouting()",
        "onlyInitialWindowsStartupCanRetryFailedHelper()",
        "retryRejectsReplacedOrPartiallyConfiguredOwners()",
        "nativeRoutingFiltersRollBackTogether()",
        "nativeUplinkBehindLoopbackRoute()",
        "nativeGuardRecoveryAfterServiceExit()",
        "nativeLoopbackRouteLifecycle()",
    },
}


def summarize(root, required, required_suites=()):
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
        totals = list(re.finditer(r"^Totals: +(\d+) passed, (\d+) failed, (\d+) skipped, (\d+) blacklisted"
                                  r"(?:, \d+ms)?[ \t]*\r?$", output, re.MULTILINE))
        if len(case.findall("system-out")) != 1 or len(totals) != 1:
            problems.append(f"{name} has missing or ambiguous Qt totals")
            continue
        ok, bad, omit, blocked = map(int, totals[0].groups())
        passed += ok
        failed += bad
        skipped += omit
        blacklisted += blocked
        results = output[:totals[0].start()]
        rows = re.findall(r"^PASS +: +(\w+)::(\w+\([^\r\n]*\))[ \t]*\r?$", results, re.MULTILINE)
        expected_owner = WINDOWS_QT_CLASSES.get(name) if name in required else None
        successes = {method for owner, method in rows if not expected_owner or owner == expected_owner}
        if bad or blocked or re.search(r"^FAIL! +:", output, re.MULTILINE):
            problems.append(f"{name} has unsuccessful Qt results")
        elif not ok or (ok <= len(QT_LIFECYCLE) and successes <= QT_LIFECYCLE):
            problems.append(f"{name} has no confirmed passing Qt test methods")
        if omit:
            skips.append(f"{name} ({omit})")
        if name in required:
            successes.difference_update(re.findall(r"^SKIP +: +\w+::(\w+\([\w-]*\))", results, re.MULTILINE))
            missing = required[name] - successes
            for method in sorted(missing):
                problems.append(f"{name} did not pass {method}")
            if missing:
                continue
        if required or required_suites:
            if (len(rows) != ok or len(re.findall(r"^SKIP +:", results, re.MULTILINE)) != omit
                    or (name in required and len(successes) != ok)
                    or re.search(r"^(?:PASS|SKIP) +:", output[totals[0].end():], re.MULTILINE)):
                problems.append(f"{name} has inconsistent Qt test rows")

    for missing in sorted((required.keys() | set(required_suites)) - seen):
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


def main(argv=None, required_suites=()):
    parser = argparse.ArgumentParser(description="Check desktop CTest JUnit results without printing test logs")
    parser.add_argument("junit", type=Path)
    parser.add_argument("--require-routing-suites", action="store_true")
    parser.add_argument("--require-windows-routing", action="store_true")
    args = parser.parse_args(argv)
    if args.require_routing_suites:
        required_suites = set(required_suites).union(WINDOWS_ROUTING)
    try:
        lines, problems = summarize(ET.parse(args.junit).getroot(),
                                    WINDOWS_ROUTING if args.require_windows_routing else {}, required_suites)
    except (OSError, ET.ParseError, ValueError, LookupError):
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
