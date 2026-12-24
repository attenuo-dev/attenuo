"""Tests of scripts/check-release-build.py: `python3 -m pytest scripts/test_check_release_build.py`.

Each test copies the two workflow files and the script into a folder of its own, changes one
of the files there, and runs the script on the copy.
"""

import pathlib
import shutil
import subprocess
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
WORKFLOWS = ".github/workflows"
SCRIPT = "scripts/check-release-build.py"
CI_JOB = "  release-build:"
RELEASE_JOB = "  build:\n    name: Build"
MUSL = "      - name: Install musl tools\n"
ECHO = "      - run: echo 'cargo build --release'\n"
BUILD = (
    "        run: cargo build --release --locked --target ${{ matrix.target }} -p attenuo-server"
    " -p attenuo-cli --features attenuo-server/postgres,attenuo-cli/postgres\n"
)


@pytest.fixture
def tree(tmp_path):
    (tmp_path / WORKFLOWS).mkdir(parents=True)
    (tmp_path / "scripts").mkdir()
    for name in ("ci.yml", "release.yml"):
        shutil.copy(ROOT / WORKFLOWS / name, tmp_path / WORKFLOWS / name)
    shutil.copy(ROOT / SCRIPT, tmp_path / SCRIPT)
    return tmp_path


def change(tree, name, old, new, after=None):
    """Replace the first `old` at or after `after` in the copy of the workflow `name`."""
    path = tree / WORKFLOWS / name
    text = path.read_text(encoding="utf-8")
    start = text.index(after) if after else 0
    assert old in text[start:], f"{name}: the text to change is gone: {old!r}"
    path.write_text(text[:start] + text[start:].replace(old, new, 1), encoding="utf-8")


def check(tree) -> int:
    return subprocess.run([sys.executable, str(tree / SCRIPT)], capture_output=True).returncode


def test_the_two_jobs_of_this_tree_are_the_same(tree):
    assert check(tree) == 0


# A change to one of the two jobs that changes what is built: (file, old, new, after).
ONE_SIDED = {
    "ci: another runner": ("ci.yml", "os: ubuntu-24.04-arm", "os: ubuntu-latest", CI_JOB),
    "ci: a target left out": (
        "ci.yml",
        "          - target: x86_64-apple-darwin\n            os: macos-latest\n",
        "",
        CI_JOB,
    ),
    "ci: another build command": ("ci.yml", BUILD, BUILD.replace("--locked", "--offline"), CI_JOB),
    "ci: the features left out": (
        "ci.yml",
        " --features attenuo-server/postgres,attenuo-cli/postgres",
        "",
        CI_JOB,
    ),
    "ci: the musl step on every target": ("ci.yml", "        if: matrix.musl\n", "", CI_JOB),
    "ci: the default toolchain": (
        "ci.yml",
        "          toolchain: ${{ steps.toolchain.outputs.version }}\n",
        "",
        CI_JOB,
    ),
    "ci: fail-fast": ("ci.yml", "      fail-fast: false", "      fail-fast: true", CI_JOB),
    "ci: the job renamed": ("ci.yml", CI_JOB, "  release-builds:", None),
    "ci: another time limit": ("ci.yml", "    timeout-minutes: 90\n    env:", "    timeout-minutes: 30\n    env:", CI_JOB),
    "ci: warnings stop the build": ("ci.yml", '      RUSTFLAGS: ""\n', '      RUSTFLAGS: "-D warnings"\n', CI_JOB),
    "ci: the flags of the workflow": ("ci.yml", '      RUSTFLAGS: ""\n', "      OTHER: \"\"\n", CI_JOB),
    "ci: a step after the build": ("ci.yml", BUILD, BUILD + "      - run: echo done\n", CI_JOB),
    "release: a variable on the build step": (
        "release.yml",
        BUILD,
        BUILD + "        env:\n          CARGO_PROFILE_RELEASE_LTO: fat\n",
        None,
    ),
    "release: the command over several lines": (
        "release.yml",
        BUILD,
        "        run: |\n          cargo build --release --locked \\\n            --target ${{ matrix.target }}\n",
        None,
    ),
    "release: a step that names the command before the build": ("release.yml", MUSL, ECHO + MUSL, RELEASE_JOB),
    "release: a variable of the job": (
        "release.yml",
        "    timeout-minutes: 90\n    strategy:",
        "    timeout-minutes: 90\n    env:\n      CC: clang\n    strategy:",
        RELEASE_JOB,
    ),
    "release: a variable of the workflow": (
        "release.yml",
        "  CARGO_INCREMENTAL: 0\n",
        "  CARGO_INCREMENTAL: 0\n  RUSTFLAGS: -C target-cpu=native\n",
        None,
    ),
    "release: another runner": ("release.yml", "    runs-on: ${{ matrix.os }}", "    runs-on: macos-13", RELEASE_JOB),
    "release: a container": (
        "release.yml",
        "    timeout-minutes: 90\n    strategy:",
        "    timeout-minutes: 90\n    container: alpine:3\n    strategy:",
        RELEASE_JOB,
    ),
    "release: defaults of the workflow": ("release.yml", "\nenv:\n", "\ndefaults:\n  run:\n    shell: sh\n\nenv:\n", None),
    "release: cargo after the build": (
        "release.yml",
        "      - name: Package\n",
        "      - run: cargo build --release -p attenuo-cli\n      - name: Package\n",
        None,
    ),
    "release: a step renamed": ("release.yml", MUSL, "      - name: Install the musl tools\n", RELEASE_JOB),
}


@pytest.mark.parametrize("case", ONE_SIDED)
def test_a_change_to_one_job_alone_fails(tree, case):
    change(tree, *ONE_SIDED[case])
    assert check(tree) == 1


def test_a_step_that_names_the_command_does_not_end_the_comparison(tree):
    # The same step in both, before the build, and then two different builds.
    change(tree, "release.yml", MUSL, ECHO + MUSL, RELEASE_JOB)
    change(tree, "ci.yml", MUSL, ECHO + MUSL, CI_JOB)
    assert check(tree) == 0
    change(tree, "release.yml", BUILD, BUILD.replace("--locked", "--locked --offline"))
    assert check(tree) == 1


def test_a_hash_inside_quotes_is_no_comment(tree):
    for name, job, word in (("release.yml", RELEASE_JOB, "one"), ("ci.yml", CI_JOB, "two")):
        change(tree, name, MUSL, f'      - run: echo "a # {word}"\n' + MUSL, job)
    assert check(tree) == 1


# Changes that leave what is built as it was.
HARMLESS = {
    "a comment after a value": ("release.yml", "            musl: true\n", "            musl: true #x\n", RELEASE_JOB),
    "a comment after the key of the job": ("release.yml", "  build:\n", "  build: #x\n", None),
    "a step after the build": ("release.yml", '          rm -rf "dist/$name"\n', '          rm -rf "dist/$name" || true\n', None),
    "the name of the job": ("release.yml", "    name: Build (", "    name: Release build (", None),
}


@pytest.mark.parametrize("case", HARMLESS)
def test_a_change_that_builds_the_same_passes(tree, case):
    change(tree, *HARMLESS[case])
    assert check(tree) == 0


def test_windows_line_ends_pass(tree):
    for name in ("ci.yml", "release.yml"):
        path = tree / WORKFLOWS / name
        path.write_bytes(path.read_bytes().replace(b"\n", b"\r\n"))
    assert check(tree) == 0
