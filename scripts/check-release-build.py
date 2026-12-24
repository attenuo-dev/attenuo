#!/usr/bin/env python3
"""Check that the `release-build` job of ci.yml builds what the `build` job of release.yml
builds at a tag.

The release workflow runs only when a tag is pushed, so a target that no longer builds would
show in the release run. The `release-build` job of `.github/workflows/ci.yml` builds the same
targets weekly and on manual dispatch. That is worth something only while the two jobs build
the same thing, so this check compares what decides that:

- every key of the job but the ones listed in `OWN_KEYS` (`runs-on`, `strategy`, `container`
  and whatever else a job gets), each with all that is under it;
- the environment of the job: the `env` of the workflow with the `env` of the job over it.
  A variable in `NOT_FOR_THE_BUILD` is left out, and so is one that is set to nothing;
- the `defaults` of the workflow;
- the steps. Every step of the ci.yml job must be, whole, the step at the same place in
  release.yml, the last of them must run `cargo build --release`, and no later step of
  release.yml may name cargo, cross or rustc.

Comments and blank lines are left out. What release.yml does after the build (packing, the
upload, the image, the draft release) is not in ci.yml and is not compared.

The check reads the two files as text, in the form they have: two spaces a level, what is
under a key deeper than the key, and an `env` of lines `NAME: value`. It stops with an error
at an `env` in another form (a value on the next line, a block, `{ .. }`, an expression) and
at a list that is not deeper than its key. It is no YAML parser: review a change of form.

Exit 0 when all parts are equal, 1 otherwise (or when a job or a part is missing).
Its tests: `python3 -m pytest scripts/test_check_release_build.py`.
"""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
RELEASE = (".github/workflows/release.yml", "build")
CI = (".github/workflows/ci.yml", "release-build")
BUILD = "cargo build --release"

# Keys of a job that say when it runs and what it is called, not what it builds. `env` and
# `steps` are compared in their own way.
OWN_KEYS = {"name", "if", "env", "steps"}

# Variables of a workflow that do not change a release build: the name of the image (used by
# another job of release.yml), the debug information of the `dev` profile, and backtraces of
# a program that panics.
NOT_FOR_THE_BUILD = {"IMAGE", "CARGO_PROFILE_DEV_DEBUG", "RUST_BACKTRACE"}


def without_comment(line: str) -> str:
    """`line` up to a `#` that starts a comment: one at the start of the line or after a
    space, outside single and double quotes."""
    quote = ""
    escaped = False
    for i, c in enumerate(line):
        if escaped:
            escaped = False
        elif quote:
            if c == "\\" and quote == '"':
                escaped = True
            elif c == quote:
                quote = ""
        elif c in "'\"":
            quote = c
        elif c == "#" and (i == 0 or line[i - 1] in " \t"):
            return line[:i]
    return line


def code(text: str) -> list[str]:
    """The lines of a workflow without comments and without the lines that are left empty."""
    lines = (without_comment(line).rstrip() for line in text.splitlines())
    return [line for line in lines if line.strip()]


def indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def keys(lines: list[str], at: int) -> dict[str, list[str]]:
    """Each key at the indentation `at`, with its own line and the deeper lines under it."""
    out: dict[str, list[str]] = {}
    name = None
    for line in lines:
        if indent(line) == at:
            if line.lstrip().startswith("- ") or ":" not in line:
                sys.exit(f"cannot read this line, which is not deeper than its key: {line.strip()}")
            name = line.strip().split(":", 1)[0]
            out[name] = [line]
        elif indent(line) > at and name is not None:
            out[name].append(line)
        else:
            name = None
    return out


def env(lines: list[str]) -> dict[str, str]:
    """The variables of an `env` block, as text. Each is one line `NAME: value`."""
    out: dict[str, str] = {}
    if not lines:
        return out
    if lines[0].strip() != "env:":
        sys.exit(f"cannot read an `env` in this form: {lines[0].strip()}")
    for line in lines[1:]:
        name, _, value = line.strip().partition(":")
        value = value.strip()
        if indent(line) != indent(lines[1]) or not value or value[0] in "|>{[&*!":
            sys.exit(f"cannot read this line of an `env`: {line.strip()}")
        out[name] = value
    return out


def steps(lines: list[str]) -> list[list[str]]:
    """The steps of a `steps` block, each with all its lines."""
    out: list[list[str]] = []
    if len(lines) < 2:
        return out
    at = indent(lines[1])
    for line in lines[1:]:
        if indent(line) == at and line.lstrip().startswith("- "):
            out.append([])
        if not out:
            return []
        out[-1].append(line)
    return out


BUILDERS = re.compile(r"\b(cargo|cross|rustc)\b")


def runs(step: list[str], what: str) -> bool:
    """Whether the step has `what` in what it runs: after `run:`, or in the block under it."""
    for i, line in enumerate(step):
        text = line.strip().removeprefix("- ")
        if text.startswith("run:"):
            under = [l for l in step[i + 1 :] if indent(l) > indent(line)]
            if any(what in l for l in [text[4:]] + under):
                return True
    return False


class Job:
    def __init__(self, path: str, name: str):
        self.where = f"`{name}` in {path.rsplit('/', 1)[-1]}"
        top = keys(code((ROOT / path).read_text(encoding="utf-8")), 0)
        job = keys(top.get("jobs", []), 2).get(name)
        if job is None:
            sys.exit(f"{path}: no job `{name}`")
        self.keys = keys(job[1:], 4)
        self.settings = {k: v for k, v in self.keys.items() if k not in OWN_KEYS}
        self.env = env(top.get("env", [])) | env(self.keys.get("env", []))
        self.env = {
            k: v for k, v in self.env.items() if k not in NOT_FOR_THE_BUILD and v not in ("", '""', "''")
        }
        self.defaults = top.get("defaults", [])
        self.steps = steps(self.keys.get("steps", []))
        if not self.steps:
            sys.exit(f"{path}: job `{name}` has no steps that this check can read")


def show(lines: list[str]) -> str:
    return " / ".join(line.strip() for line in lines) or "(nothing)"


def main() -> int:
    release, ci = Job(*RELEASE), Job(*CI)
    found = []
    for key in sorted(release.settings.keys() | ci.settings.keys()):
        a, b = release.settings.get(key, []), ci.settings.get(key, [])
        if a != b:
            found.append(f"`{key}` of the job:\n  release.yml: {show(a)}\n  ci.yml:      {show(b)}")
    for name in sorted(release.env.keys() | ci.env.keys()):
        a, b = release.env.get(name, "(not set)"), ci.env.get(name, "(not set)")
        if a != b:
            found.append(f"the variable `{name}`:\n  release.yml: {a}\n  ci.yml:      {b}")
    if release.defaults != ci.defaults:
        found.append(
            f"`defaults` of the workflow:\n  release.yml: {show(release.defaults)}\n"
            f"  ci.yml:      {show(ci.defaults)}"
        )
    for n, step in enumerate(ci.steps):
        other = release.steps[n] if n < len(release.steps) else []
        if step != other:
            found.append(f"step {n + 1}:\n  release.yml: {show(other)}\n  ci.yml:      {show(step)}")
    if not runs(ci.steps[-1], BUILD):
        found.append(f"the last step of {ci.where} does not run `{BUILD}`")
    for step in release.steps[len(ci.steps) :]:
        if any(BUILDERS.search(line) for line in step):
            found.append(f"a step of {release.where} after the build names cargo, cross or rustc: {show(step[:1])}")
    if found:
        print(f"{release.where} and {ci.where} differ:")
        print("\n".join(found))
        print("Change both jobs together: ci.yml builds the release targets so that a tag does not find out first.")
        return 1
    print(f"release build: {ci.where} builds what {release.where} builds")
    return 0


if __name__ == "__main__":
    sys.exit(main())
