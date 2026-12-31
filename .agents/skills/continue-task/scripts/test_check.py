import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


class HandoffTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name) / "source"
        self.root.mkdir()
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull)
        self.git("init", "--template=", "-q", "-b", "task")
        self.file = self.root / "tracked file"
        self.file.write_bytes(b"base\n")
        self.git("add", ".")
        self.git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                 "commit", "-qm", "fixture")
        self.head = self.git("rev-parse", "HEAD")
        self.record = self.root / "docs/CURRENT_TASK.md"
        self.record.parent.mkdir()
        self.record.write_text(
            f"- Status: active\n- Revision: {self.head}\n- Branch: task\n"
            "- Goal: Verify\n- Criteria: Match\n- Transfer: Local\n"
            "- Limits: Offline\n- Evidence: Fixture\n- Interruption: None\n"
            "- Next: $(touch ran)\n", encoding="utf-8"
        )

    def git(self, *args):
        return subprocess.check_output(["git", *args], cwd=self.root, env=self.env, text=True).strip()

    def check(self, code, message, *args, cwd=None):
        cmd = [sys.executable, "-IB", Path(__file__).with_name("check.py").resolve(), *args]
        result = subprocess.run(cmd, cwd=cwd or self.root, env=self.env, capture_output=True, text=True)
        self.assertEqual(result.returncode, code, result.stderr)
        self.assertIn(message, result.stdout + result.stderr)
        return result.stdout

    def test_transfer(self):
        self.file.write_bytes(b"index\n")
        self.git("add", "--", self.file.name)
        self.file.write_bytes(b"working\n")
        before = self.record.stat().st_mtime_ns
        text = self.check(0, "staged=1 unstaged=1 untracked=1")
        token = text.split("transfer=")[1].strip()
        self.assertRegex(token, "^[0-9a-f]{64}$")
        self.assertEqual(text, self.check(0, self.head, "--expect", token))
        self.assertEqual(before, self.record.stat().st_mtime_ns)
        self.assertFalse((self.root / "ran").exists())
        target = shutil.copytree(self.root, self.root.parent / "receiver")
        self.assertEqual(text, self.check(0, self.head, "--expect", token, cwd=target))
        for path in (target / self.file.name, target / "docs/CURRENT_TASK.md"):
            data = path.read_bytes()
            path.write_bytes(data + b"x")
            self.check(1, "transfer mismatch", "--expect", token, cwd=target)
            path.write_bytes(data)
        self.file.write_bytes(b"changed index\n")
        self.git("add", "--", self.file.name)
        self.file.write_bytes(b"working\n")
        self.check(1, "transfer mismatch", "--expect", token)

    def test_state(self):
        data = self.record.read_text(encoding="utf-8")
        for old, new, code, why in (
            ("active", "complete", 3, "No active step"),
            ("active", "blocked", 3, "No active step"),
            ("active", "unknown", 1, "invalid task status"),
            ("active", "active\n- Status: complete", 1, "duplicate Status"),
            ("Verify", "", 1, "empty or duplicate Goal"),
            ("task", "elsewhere", 1, "branch mismatch"),
            (self.head, "0" * 40, 1, "HEAD differs"),
        ):
            with self.subTest(new=new):
                self.record.write_text(data.replace(old, new), encoding="utf-8")
                self.check(code, why)
        self.record.unlink()
        self.check(1, "missing or indirect")

    def test_completed_transfer(self):
        self.record.write_text(self.record.read_text(encoding="utf-8").replace("active", "complete"),
                               encoding="utf-8")
        text = self.check(3, "No active step")
        token = text.split("transfer=")[1].strip()
        self.assertEqual(text, self.check(3, "No active step", "--expect", token))
        self.file.write_bytes(b"new work\n")
        self.check(1, "transfer mismatch", "--expect", token)

    def test_committed_checkpoint(self):
        def commit():
            self.git("add", ".")
            self.git("-c", "user.name=Test", "-c", "user.email=test@example.invalid",
                     "commit", "-qm", "handoff")
            return self.git("rev-parse", "HEAD")

        checkpoint = commit()
        token = self.check(0, checkpoint).split("transfer=")[1].strip()
        self.check(0, checkpoint, "--expect", token)
        self.record.write_bytes(self.record.read_bytes() + b"\n")
        commit()
        self.check(1, "HEAD differs")
        self.record.write_text(self.record.read_text().replace(self.head, self.git("rev-parse", "HEAD")))
        self.file.write_bytes(b"other change\n")
        commit()
        self.check(1, "HEAD differs")


if __name__ == "__main__":
    unittest.main()
