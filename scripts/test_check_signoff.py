"""Exercise the local DCO helper against real commits in a temporary repository."""

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().with_name("check-signoff.py")


class Signoff(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = work.name
        self.env = {
            key: val for key, val in os.environ.items() if not key.startswith("GIT_")
        }
        self.env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
        self.git("init", "-q")
        self.git("config", "user.name", "Example Contributor")
        self.git("config", "user.email", "dev@example.com")
        self.commit("unsigned base")
        self.git("tag", "base")

    def git(self, *args):
        return subprocess.check_output(
            ["git", *args], cwd=self.work, env=self.env, text=True
        ).strip()

    def commit(self, message, *options):
        self.git("commit", "-q", "--allow-empty", *options, "-m", message)

    def check(self, expected, base="base"):
        before = self.git("rev-parse", "HEAD")
        result = subprocess.run(
            [sys.executable, str(SCRIPT), base],
            cwd=self.work,
            env=self.env,
            text=True,
            capture_output=True,
            check=False,
        )
        self.assertEqual(result.returncode, expected, result.stderr)
        self.assertEqual(self.git("rev-parse", "HEAD"), before)
        return result

    def test_range_and_multiple_authors(self):
        self.assertIn("0 commit(s)", self.check(0).stdout)
        self.commit("signed", "-s")
        self.commit(
            "another author\n\nSigned-off-by: Other <other@example.com>",
            "--author=Other <other@example.com>",
            "-s",
        )
        self.assertIn("2 commit(s)", self.check(0).stdout)

    def test_missing_misplaced_and_wrong_signers(self):
        self.commit("missing")
        self.commit(
            "quoted\n\nSigned-off-by: Example Contributor <dev@example.com>\n\nmore text"
        )
        self.commit(
            "wrong email\n\nSigned-off-by: Example Contributor <wrong@example.com>"
        )
        self.commit("committer only", "-s", "--author=Other <other@example.com>")
        self.commit("ok", "-s")
        result = self.check(1)
        self.assertIn("4 without", result.stdout)
        self.assertNotIn("example.com", result.stderr)
        self.assertNotIn(self.git("rev-parse", "--short=12", "HEAD"), result.stderr)

    def test_bad_base_is_an_error(self):
        self.check(2, "nonexistent")
        self.check(2, "-bad-ref")


if __name__ == "__main__":
    unittest.main()
