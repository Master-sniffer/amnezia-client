import argparse
from pathlib import Path
import re
import sys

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
        return reportDesktopTests.run_suites(args.build, names, 600, routing=True)
    except (OSError, KeyError, TypeError, ValueError, yaml.YAMLError) as error:
        parser.error(str(error))


if __name__ == "__main__":
    sys.exit(main())
