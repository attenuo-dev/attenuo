#!/usr/bin/env python3
"""Check that docs/guides/upgrading.md has one line for every BREAKING entry of the
CHANGELOG's Unreleased section.

The CHANGELOG marks each breaking change with `BREAKING:` or `BREAKING (<surface>):`, as the
start of an entry or inside one. The upgrade guide lists them under the heading
"### Every BREAKING change since <version>", one list item (`- `) each, up to the next
heading of that level or above. The check compares the two counts, so an entry added to or
removed from the CHANGELOG fails it until the guide follows. It cannot tell whether a line
describes the right entry; that is for review.

When a release is cut, its list moves under "### Every BREAKING change in <version>" and the
CHANGELOG's entries under "## [<version>] - <date>". Each such list is compared with its
release section the same way, so the lists stay checked after the release.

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


def released(changelog: str, version: str) -> str:
    m = re.search(
        rf"^## \[{re.escape(version)}\] - [^\n]*\n(.*?)(?=^## \[|^\[)", changelog, re.S | re.M
    )
    if not m:
        sys.exit(f"CHANGELOG.md: no '## [{version}] - <date>' section")
    return m.group(1)


def items_of(body: str) -> list[str]:
    return [line for line in body.splitlines() if line.startswith("- ")]


def guide_items(guide: str) -> list[str]:
    m = re.search(
        r"^### Every BREAKING change since [^\n]*\n(.*?)(?=^#{1,3} )", guide, re.S | re.M
    )
    if not m:
        sys.exit("docs/guides/upgrading.md: no '### Every BREAKING change since ...' section")
    return items_of(m.group(1))


def release_lists(guide: str) -> list[tuple[str, list[str]]]:
    return [
        (m.group(1), items_of(m.group(2)))
        for m in re.finditer(
            r"^### Every BREAKING change in (\S+)\n(.*?)(?=^#{1,3} |\Z)", guide, re.S | re.M
        )
    ]


def main() -> int:
    changelog = (ROOT / "CHANGELOG.md").read_text()
    guide = (ROOT / "docs/guides/upgrading.md").read_text()
    failed = False
    checks = [("Unreleased", unreleased(changelog), guide_items(guide))]
    checks += [(v, released(changelog, v), items) for v, items in release_lists(guide)]
    for name, section, items in checks:
        entries = len(MARK.findall(section))
        if entries != len(items):
            print(
                f"upgrading: the CHANGELOG's {name} section has {entries} BREAKING entries, "
                f"docs/guides/upgrading.md lists {len(items)}; give each one line there",
                file=sys.stderr,
            )
            failed = True
        else:
            print(f"upgrading: {name}: {entries} BREAKING entries, each listed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
