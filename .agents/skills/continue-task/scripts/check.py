import argparse
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys


def git(*args):
    return subprocess.run(
        ["git", "--no-optional-locks", *args], check=True, stdout=subprocess.PIPE,
        env=dict(os.environ, GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1")
    ).stdout


def record():
    path = Path("docs/CURRENT_TASK.md")
    if path.is_symlink() or not path.is_file():
        raise ValueError("missing or indirect docs/CURRENT_TASK.md")
    text = path.read_text(encoding="utf-8")
    fields = {}
    for key in ("Status", "Branch", "Revision", "Goal", "Criteria", "Transfer",
                "Limits", "Evidence", "Interruption", "Next"):
        values = re.findall(rf"^- {key}:(.*)$", text, re.MULTILINE)
        if len(values) != 1 or not values[0].strip():
            raise ValueError(f"missing, empty or duplicate {key}")
        fields[key] = values[0].strip()
    return fields


def changed_file(name):
    path = Path(os.fsdecode(name))
    mode = path.lstat().st_mode
    if stat.S_ISLNK(mode):
        return b"link " + os.fsencode(os.readlink(path))
    if not stat.S_ISREG(mode):
        raise ValueError("check changed submodule, nested repository or special file separately")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return (b"x " if mode & stat.S_IXUSR else b"file ") + digest.digest()


def snapshot(branch, head):
    digest = hashlib.sha256()

    def add(data):
        digest.update(len(data).to_bytes(8, "big"))
        digest.update(data)

    add(branch)
    add(head)
    add(git("ls-files", "--stage", "-z"))
    status = git("status", "--porcelain=v1", "-z", "--no-renames",
                 "--untracked-files=all", "--ignore-submodules=none")
    staged = modified = new = 0
    for line in sorted(status.split(b"\0")):
        if not line:
            continue
        add(line)
        flag = line[:2]
        if b"U" in flag or flag in (b"AA", b"DD"):
            raise ValueError("unresolved index conflicts")
        if flag == b"??":
            new += 1
        else:
            staged += flag[:1] != b" "
            modified += flag[1:] != b" "
        if flag[1:] not in (b" ", b"D"):
            add(changed_file(line[3:]))
    print(f"staged={staged} unstaged={modified} untracked={new}")
    return digest.hexdigest()


def main():
    parser = argparse.ArgumentParser(description="Compare a task handoff with this Git checkout.")
    parser.add_argument("--expect", help="SHA-256 printed on the sending checkout")
    args = parser.parse_args()
    if git("rev-parse", "--show-prefix").strip():
        raise ValueError("run from the repository root")
    task = record()
    head = git("rev-parse", "--verify", "HEAD").strip()
    branch = git("branch", "--show-current").strip()
    if not branch or branch != os.fsencode(task["Branch"]):
        raise ValueError("branch mismatch or detached HEAD")
    revision = task["Revision"].encode()
    if head != revision:
        parents = git("rev-list", "--parents", "-1", "HEAD").split()[1:]
        if parents != [revision] or git("diff", "--name-only", "-z", "--no-renames",
                                        "HEAD^", "HEAD", "--") != b"docs/CURRENT_TASK.md\0":
            raise ValueError("HEAD differs from recorded revision")
    if task["Status"] not in ("active", "blocked", "complete"):
        raise ValueError("invalid task status")
    print(f"HEAD={head.decode('ascii')} status={task['Status']}")
    value = snapshot(branch, head)
    print(f"transfer={value}")
    if args.expect is not None and value != args.expect:
        raise ValueError("transfer mismatch")
    if task["Status"] != "active":
        print("No active step. Review the current request and recorded status.", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        sys.exit(f"Handoff check failed: {error}")
