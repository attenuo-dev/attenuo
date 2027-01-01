#!/usr/bin/env python3
"""Report commits without their author's DCO trailer. Never modify history."""

import argparse
import subprocess
import sys


def git(*args):
    return subprocess.check_output(["git", *args], encoding="utf-8")


def check(base):
    # Resolve the user's ref before constructing a revision range. An outdated
    # shallow clone must not quietly omit part of a contribution.
    if git("rev-parse", "--is-shallow-repository").strip() == "true":
        print("Fetch the full history first (git fetch --unshallow).", file=sys.stderr)
        return 2
    commit = git(
        "rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}"
    ).strip()
    git("merge-base", commit, "HEAD")
    commits = git("rev-list", f"{commit}..HEAD", "--").splitlines()
    missing = []
    for sha in commits:
        # Ask Git to parse the trailer block. A sign-off quoted in the body
        # and a co-author's additional sign-off cannot stand in for the author.
        author, *signers = git(
            "show",
            "-s",
            "--no-show-signature",
            "--format=%an <%ae>%n%(trailers:key=Signed-off-by,valueonly,unfold)",
            sha,
            "--",
        ).splitlines()
        if author.casefold() not in {s.strip().casefold() for s in signers}:
            missing.append(sha[:12])
    for short in missing:
        print(f"{short}: no Signed-off-by trailer matching the author", file=sys.stderr)
    print(
        f"Checked {len(commits)} commit(s), {len(missing)} without a matching sign-off."
    )
    return int(bool(missing))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "base",
        nargs="?",
        default="origin/main",
        help="PR base ref (default: origin/main)",
    )
    args = parser.parse_args()
    try:
        sys.exit(check(args.base))
    except (OSError, subprocess.CalledProcessError, UnicodeError) as exc:
        parser.error(
            f"cannot check this range. Fetch the base and check the ref. {exc}"
        )
