#!/usr/bin/env python3
"""Check that docs/guides/upgrading.md has one line for every BREAKING entry of the
CHANGELOG's Unreleased section.

The CHANGELOG marks each breaking change with `BREAKING:` or `BREAKING (<surface>):`, as the
start of an entry or inside one. The upgrade guide lists them under the heading
"### Every BREAKING change since <version>", one list item (`- `) each, up to the next
heading of that level or above. The check compares the two counts, so an entry added to or
removed from the CHANGELOG fails it until the guide follows. It cannot tell whether a line
describes the right entry; that is for review.

Exit 0 when the counts match, 1 otherwise (or when a section is missing).
"""

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MARK = re.compile(r"BREAKING(?: \([^)]*\))?:")


def unreleased(changelog: str) -> str:
    m = re.search(r"^## \[Unreleased\]\n(.*?)(?=^## \[)", changelog, re.S | re.M)
    if not m:
        sys.exit("CHANGELOG.md: no '## [Unreleased]' section followed by a release")
    return m.group(1)


def guide_items(guide: str) -> list[str]:
    m = re.search(
        r"^### Every BREAKING change since [^\n]*\n(.*?)(?=^#{1,3} )", guide, re.S | re.M
    )
    if not m:
        sys.exit("docs/guides/upgrading.md: no '### Every BREAKING change since ...' section")
    return [line for line in m.group(1).splitlines() if line.startswith("- ")]


def main() -> int:
    entries = len(MARK.findall(unreleased((ROOT / "CHANGELOG.md").read_text())))
    items = guide_items((ROOT / "docs/guides/upgrading.md").read_text())
    if entries != len(items):
        print(
            f"upgrading: the CHANGELOG's Unreleased section has {entries} BREAKING entries, "
            f"docs/guides/upgrading.md lists {len(items)}; give each one line there",
            file=sys.stderr,
        )
        return 1
    print(f"upgrading: {entries} BREAKING entries, each listed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
