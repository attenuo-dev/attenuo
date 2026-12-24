#!/usr/bin/env python3
"""Check that the `release-build` job of ci.yml builds what the `build` job of release.yml
builds at a tag.

The release workflow runs only when a tag is pushed, so a target that no longer builds would
show in the release run. The `release-build` job of `.github/workflows/ci.yml` builds the same
targets weekly and on manual dispatch. That is worth something only while the two jobs are
the same, so this check compares them:

- the `strategy` of the job (the targets and their runners), and
- its steps up to and including the one that runs `cargo build --release`.

Comments and blank lines are left out of the comparison. What release.yml does after the
build (packing, the upload) is not in ci.yml and is not compared.

Exit 0 when both parts are equal, 1 otherwise (or when a job or a part is missing).
"""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
RELEASE = (".github/workflows/release.yml", "build")
CI = (".github/workflows/ci.yml", "release-build")
BUILD = "cargo build --release"


def code(text: str) -> list[str]:
    """The lines of a workflow without blank lines, comment lines and comments at the end of
    a line. A `#` inside quotes or inside a `${{ }}` is kept: only ` # ` after YAML is cut."""
    out = []
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        out.append(re.sub(r"\s+# .*$", "", line).rstrip())
    return out


def indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def block(lines: list[str], key: str, at: int) -> list[str]:
    """The lines under `key:` at the indentation `at`, up to the next line that is not deeper."""
    for i, line in enumerate(lines):
        if line == " " * at + key + ":":
            rest = lines[i + 1 :]
            end = next((n for n, l in enumerate(rest) if indent(l) <= at), len(rest))
            return rest[:end]
    return []


def parts(path: str, job: str) -> tuple[list[str], list[str]]:
    lines = block(code((ROOT / path).read_text(encoding="utf-8")), job, 2)
    if not lines:
        sys.exit(f"{path}: no job `{job}`")
    strategy = block(lines, "strategy", 4)
    if not strategy:
        sys.exit(f"{path}: job `{job}` has no `strategy`")
    steps = block(lines, "steps", 4)
    last = next((n for n, l in enumerate(steps) if BUILD in l), None)
    if last is None:
        sys.exit(f"{path}: job `{job}` has no step that runs `{BUILD}`")
    return strategy, steps[: last + 1]


def differences(release: list[str], ci: list[str]) -> list[str]:
    out = []
    for n in range(max(len(release), len(ci))):
        a = release[n] if n < len(release) else "(nothing)"
        b = ci[n] if n < len(ci) else "(nothing)"
        if a != b:
            out.append(f"  release.yml: {a.strip()}\n  ci.yml:      {b.strip()}")
    return out


def main() -> int:
    release, ci = parts(*RELEASE), parts(*CI)
    failed = False
    for name, a, b in zip(("strategy", "steps up to the build"), release, ci):
        found = differences(a, b)
        if found:
            failed = True
            print(f"the {name} of `{RELEASE[1]}` in release.yml and of `{CI[1]}` in ci.yml differ:")
            print("\n".join(found))
    if failed:
        print("Change both jobs together: ci.yml builds the release targets so that a tag does not find out first.")
        return 1
    print(f"release build: `{CI[1]}` in ci.yml builds what `{RELEASE[1]}` in release.yml builds")
    return 0


if __name__ == "__main__":
    sys.exit(main())
