#!/usr/bin/env python3
"""Summarize repeated local attenuo-bench proxy runs, optionally comparing two revisions."""

import argparse
import json
import math
import sys
from decimal import Decimal
from pathlib import Path
from statistics import median


def require(condition, message):
    if not condition:
        raise ValueError(message)


def positive(value):
    return type(value) in (int, float) and math.isfinite(value) and value > 0


def count(value):
    return type(value) is int and value > 0


def valid_run(row):
    return (
        type(row["unexpected"]) is int
        and row["unexpected"] == 0
        and count(row["requests"])
    )


def cells(report):
    """Index by workload, not the order the driver visited it."""
    direct = set()
    for row in report["direct"]:
        key = (row["audit_group"], row["concurrency"])
        require(
            key not in direct and valid_run(row),
            f"failed or duplicate direct measurement {key}",
        )
        direct.add(key)

    values = {}
    calls = {}
    for row in report["results"]:
        mode, depth, outcome, clients = (
            row[k] for k in ("audit", "depth", "outcome", "concurrency")
        )
        key = (mode, depth, outcome, clients)
        require(key not in values, f"duplicate workload {key}")
        require(
            mode in ("memory", "file", "file_full")
            and count(depth)
            and count(clients)
            and outcome in ("allow", "deny_policy", "deny_capability"),
            f"invalid workload {key}",
        )
        require(valid_run(row), f"failed requests in {key}")
        metrics = (row["rps"], row["p99_us"])
        require(all(map(positive, metrics)), f"invalid throughput or p99 in {key}")
        values[key] = metrics
        calls[mode] = calls.get(mode, 0) + row["requests"]
    require(values, "empty proxy matrix")
    # The driver runs the Cartesian product of the requested dimensions.
    require(
        len(values)
        == math.prod(len(set(column)) for column in zip(*values, strict=True)),
        "incomplete proxy matrix",
    )
    require(
        direct == {(k[0], k[3]) for k in values},
        "direct measurements do not match proxy runs",
    )
    for check in report["audit_checks"]:
        mode = check["audit"]
        require(
            mode in calls
            and check["ok"] is True
            and count(check["entries"])
            and count(check["proxied_calls_sent"])
            and check["entries"] >= check["proxied_calls_sent"] >= calls[mode],
            f"failed or inconsistent audit check for {mode}",
        )
        del calls[mode]
    require(not calls, "missing audit checks")
    return values


def read_group(paths, seen, min_seconds):
    require(len(paths) >= 3, "provide at least three samples per group")
    samples = []
    for path in paths:
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
            meta = report["meta"]
            stamp, rev = meta.pop("date_utc"), meta.pop("git_rev")
            require(
                all(
                    isinstance(v, str) and v
                    for v in (
                        stamp,
                        rev,
                        meta["host"],
                        meta["profile"],
                        meta["rustc"],
                        meta["load"],
                        meta["bench_version"],
                    )
                ),
                "missing run identity",
            )
            require(
                meta["external_servers"] is False,
                "expected local proxy benchmark reports",
            )
            require(
                positive(meta["duration_s"])
                and (meta["warmup_s"] == 0 or positive(meta["warmup_s"])),
                "invalid timing settings",
            )
            if min_seconds is not None:
                require(
                    meta["duration_s"] >= min_seconds
                    and all(
                        positive(row["seconds"]) and row["seconds"] >= min_seconds
                        for group in ("direct", "results")
                        for row in report[group]
                    ),
                    f"measurement shorter than {min_seconds} seconds",
                )
            require(stamp not in seen, "repeated run timestamp")
            seen.add(stamp)
            row = cells(report)
            if not samples:
                settings, revision = meta, rev
            require(
                settings == meta and revision == rev,
                "mixed settings or revisions in one group",
            )
            require(
                not samples or row.keys() == samples[0].keys(), "different workloads"
            )
            samples.append(row)
        except (
            OSError,
            KeyError,
            ValueError,
            TypeError,
            AttributeError,
            OverflowError,
        ) as exc:
            raise ValueError(f"{path}: invalid proxy report: {exc}") from exc
    return settings, revision, samples


def stats(group, key, index):
    points = [sample[key][index] for sample in group]
    mid = median(points)
    return mid, f"{mid:.1f} [{min(points):.1f}, {max(points):.1f}]"


class Regression(Exception):
    """The data is valid but one or more workloads missed a requested limit."""


def summary(base, candidate=None, *, min_seconds=None, rps_drop=None, p99_rise=None):
    if rps_drop is not None or p99_rise is not None:
        require(candidate, "regression limits require --candidate")
    failures = []
    seen = set()
    settings, revision, samples = read_group(base, seen, min_seconds)
    heading = f"{revision} (n={len(samples)})"
    if candidate:
        other, new_rev, newer = read_group(candidate, seen, min_seconds)
        require(settings == other, "different machines, builds or run settings")
        require(
            samples[0].keys() == newer[0].keys(), "different workloads between groups"
        )
        heading += f" -> {new_rev} (n={len(newer)})"
    yield f"{heading}, {settings['profile']}, median [min, max]"
    for key in sorted(samples[0]):
        mode, depth, outcome, clients = key
        workload = f"{mode} depth={depth} {outcome} clients={clients}"
        yield workload
        for index, metric in enumerate(("requests/s", "p99 (us)")):
            old, line = stats(samples, key, index)
            if candidate:
                new, result = stats(newer, key, index)
                line += f" -> {result} ({(new / old - 1):+.1%})"
                limit = (rps_drop, p99_rise)[index]
                if limit is not None:
                    # Compare before rounding for display. Equality passes.
                    before, after = Decimal(str(old)), Decimal(str(new))
                    loss = before - after if index == 0 else after - before
                    if loss * 100 > before * limit:
                        failures.append(
                            f"{workload}: {metric} {old} -> {new} exceeds {limit}% limit"
                        )
            yield f"  {metric}: {line}"
    if failures:
        raise Regression("\n".join(failures))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path, nargs="+")
    parser.add_argument("--candidate", type=Path, nargs="+")
    parser.add_argument(
        "--min-seconds", type=int, help="minimum seconds per measurement"
    )
    parser.add_argument(
        "--max-rps-drop-pct", type=int, help="allowed throughput drop in percent"
    )
    parser.add_argument(
        "--max-p99-rise-pct", type=int, help="allowed p99 rise in percent"
    )
    args = parser.parse_args()
    if args.min_seconds is not None and args.min_seconds <= 0:
        parser.error("--min-seconds must be positive")
    if args.max_rps_drop_pct is not None and not 0 <= args.max_rps_drop_pct <= 100:
        parser.error("--max-rps-drop-pct must be between 0 and 100")
    if args.max_p99_rise_pct is not None and args.max_p99_rise_pct < 0:
        parser.error("--max-p99-rise-pct must be non-negative")
    try:
        for line in summary(
            args.baseline,
            args.candidate,
            min_seconds=args.min_seconds,
            rps_drop=args.max_rps_drop_pct,
            p99_rise=args.max_p99_rise_pct,
        ):
            print(line)
    except Regression as error:
        sys.exit(str(error))
    except ValueError as error:
        parser.error(str(error))
