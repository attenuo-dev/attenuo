"""Exercise the proxy report comparison without starting a server."""

import json
import tempfile
import unittest
from pathlib import Path

from compare_bench import summary


class CompareBench(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.samples = []
        for i, rps in enumerate([100, 80, 120, 130, 110, 140]):
            rev = "base" if i < 3 else "change"
            report = {
                "meta": {
                    "date_utc": f"2026-12-28T12:0{i}:00Z",
                    "git_rev": rev,
                    "host": "server",
                    "profile": "release",
                    "rustc": "rustc",
                    "duration_s": 2,
                    "warmup_s": 1,
                    "load": "closed loop",
                    "bench_version": "1",
                    "external_servers": False,
                },
                "direct": [
                    {
                        "audit_group": "file",
                        "concurrency": 8,
                        "unexpected": 0,
                        "requests": 500,
                    }
                ],
                "results": [
                    {
                        "audit": "file",
                        "concurrency": 8,
                        "depth": 3,
                        "outcome": outcome,
                        "unexpected": 0,
                        "requests": rps * 2,
                        "rps": rps,
                        "p99_us": 20 if rev == "base" else 15,
                    }
                    for outcome in ("allow", "deny_policy")
                ],
                "audit_checks": [
                    {
                        "audit": "file",
                        "ok": True,
                        "entries": 800,
                        "proxied_calls_sent": 700,
                    }
                ],
            }
            if i % 2:
                report["results"].reverse()
            path = Path(work.name) / f"{i}.json"
            path.write_text(json.dumps(report))
            self.samples.append(path)
        self.base, self.new = self.samples[:3], self.samples[3:]

    def test_medians_ranges_and_direction_by_workload(self):
        lines = list(summary(self.base, self.new))
        self.assertIn("base (n=3) -> change (n=3)", lines[0])
        self.assertIn("allow", lines[1])
        self.assertIn("100.0 [80.0, 120.0] -> 130.0 [110.0, 140.0] (+30.0%)", lines[2])
        self.assertIn("(-25.0%)", lines[3])
        self.assertIn("deny_policy", lines[4])
        self.assertEqual(len(list(summary(self.base))), 7)

    def test_distinct_runs_of_one_revision(self):
        for paths in [self.base[:2], self.base + self.new, self.base + self.base]:
            with self.assertRaises(ValueError):
                list(summary(paths))
        with self.assertRaises(ValueError):
            list(summary(self.base, self.base))

    def test_failed_incomplete_or_incomparable_runs(self):
        path = self.new[0]
        original = path.read_text()
        for mutate in (
            lambda r: r["meta"].update(host="elsewhere"),
            lambda r: r["meta"].update(duration_s=10),
            lambda r: r["direct"][0].update(unexpected=1),
            lambda r: r["results"][0].update(unexpected=1),
            lambda r: r["results"][0].update(p99_us=float("nan")),
            lambda r: r["results"][0].update(rps=0),
            lambda r: r["results"].pop(),
            lambda r: r["results"].append(r["results"][0]),
            lambda r: r["audit_checks"].clear(),
            lambda r: r["audit_checks"][0].update(ok=False),
            lambda r: r["audit_checks"][0].update(entries=1),
        ):
            report = json.loads(original)
            mutate(report)
            path.write_text(json.dumps(report))
            with (
                self.subTest(line=mutate.__code__.co_firstlineno),
                self.assertRaises(ValueError),
            ):
                list(summary(self.base, self.new))

    def test_incomplete_matrix_even_when_all_reports_match(self):
        for path in self.base:
            report = json.loads(path.read_text())
            report["results"][0]["depth"] = 1
            path.write_text(json.dumps(report))
        with self.assertRaisesRegex(ValueError, "incomplete proxy matrix"):
            list(summary(self.base))

    def test_different_settings_across_groups(self):
        for path in self.new:
            report = json.loads(path.read_text())
            report["meta"]["warmup_s"] = 3
            path.write_text(json.dumps(report))
        with self.assertRaisesRegex(ValueError, "different machines"):
            list(summary(self.base, self.new))


if __name__ == "__main__":
    unittest.main()
