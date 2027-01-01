import argparse
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import yaml

import reportDesktopTests


def suites(workflow, platform):
    jobs = yaml.safe_load(workflow.read_text(encoding="utf-8"))["jobs"]
    names = jobs[f"test-{platform}"]["strategy"]["matrix"]["filter"]
    if not isinstance(names, list) or not names or not all(
        isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_]+Test", name) for name in names
    ) or len(set(names)) != len(names):
        raise ValueError(f"Invalid {platform} desktop test matrix")
    return names


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run every CTest suite in one desktop workflow matrix")
    parser.add_argument("platform", type=str.lower, choices=("linux", "macos"))
    parser.add_argument("build", type=Path)
    args = parser.parse_args(argv)
    workflow = Path(__file__).resolve().parents[2] / ".github/workflows/deploy.yml"
    try:
        names = suites(workflow, args.platform)
        with tempfile.TemporaryDirectory() as tmp:
            report = Path(tmp) / "desktop.xml"
            result = subprocess.run([
                "ctest", "--test-dir", str(args.build), "--no-tests=error",
                "-R", "^(" + "|".join(names) + ")$", "--timeout", "600",
                "--test-output-size-passed", "1048576", "--output-junit", str(report),
            ])
            status = reportDesktopTests.main([str(report), "--require-routing-suites"], names)
            print(f"CTest exit {result.returncode}, reporter exit {status}")
            return result.returncode or status
    except (OSError, KeyError, TypeError, ValueError, yaml.YAMLError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    sys.exit(main())
