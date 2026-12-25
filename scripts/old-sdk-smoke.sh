#!/usr/bin/env bash
# Run the last release's SDKs against this checkout's server.
#
#   scripts/old-sdk-smoke.sh python|typescript       the latest published release's SDK
#   OLD_REF=v0.5.0 scripts/old-sdk-smoke.sh python
#
# Servers are upgraded before their clients (docs/reference/api-compatibility.md), so an SDK
# that is already installed has to go on working. This script takes the SDK and its integration
# tests from the release's tag and runs them with ATTENUO_BIN_DIR naming this checkout's
# server. The tests read their configs, policies and README snippets from the tag as well, so
# they also check that a config written for the release still starts the server. CI runs both
# (the `upgrade` job). The other direction, a new SDK with an old server, is not promised and
# not tested.
#
# When a change breaks an old SDK on purpose, it needs a `BREAKING` entry in CHANGELOG.md, and
# the test that shows it goes into `python_known` or `typescript_known` below, under the
# release it belongs to, with the reason. The next release has the new SDK, so an entry stops
# counting by itself.
#
# Needs git and curl, cargo unless BIN_DIR names a directory with attenuo-server, attenuo and
# examples/fake_mcp, and python3 (3.10 or later) or Node 20 or later with npm. KEEP=1 keeps
# the temp dir.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
REPO="${ATTENUO_REPO:-https://github.com/attenuo-dev/attenuo}"

fail() { echo "!! $*" >&2; exit 1; }
say() { printf '\n== %s\n' "$*"; }

SDK="${1:-}"
case "$SDK" in python | typescript) ;; *) fail "usage: scripts/old-sdk-smoke.sh python|typescript" ;; esac

# Tests of the release that a breaking change since then makes fail, one per line:
# a pytest node id (`tests/test_integration.py::test_name`).
python_known() {
  case "$1" in
    *) ;;
  esac
}
# The same for vitest: a regular expression that matches the test's full name.
typescript_known() {
  case "$1" in
    *) ;;
  esac
}

if [ -z "${OLD_REF:-}" ]; then
  # `releases/latest` redirects to `releases/tag/<tag>`; a draft is not the latest.
  url="$(curl -fsSL -o /dev/null -w '%{url_effective}' "$REPO/releases/latest")"
  OLD_REF="${url##*/}"
fi
case "$OLD_REF" in v[0-9]*) ;; *) fail "not a release tag: $OLD_REF" ;; esac

if [ -z "${BIN_DIR:-}" ]; then
  say "build this checkout"
  cargo build -q --locked -p attenuo-server -p attenuo-cli
  cargo build -q --locked -p attenuo-proxy --features testing --example fake_mcp
  BIN_DIR="$(cargo metadata --format-version 1 --no-deps \
    | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/debug"
fi
BIN_DIR="$(cd "$BIN_DIR" && pwd)"
for b in attenuo-server attenuo examples/fake_mcp; do
  [ -x "$BIN_DIR/$b" ] || fail "missing binary: $BIN_DIR/$b"
done

WORK="$(mktemp -d "${TMPDIR:-/tmp}/attenuo-old-sdk.XXXXXX")"
cleanup() {
  local rc=$?
  if [ "${KEEP:-0}" = 1 ]; then echo "kept $WORK" >&2; else rm -rf "$WORK"; fi
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

say "the $SDK SDK of $OLD_REF"
# Into a repository of its own, so that the caller's tags and history stay as they are.
git init -q "$WORK/src"
git -C "$WORK/src" fetch -q --depth 1 "$REPO" "refs/tags/$OLD_REF"
git -C "$WORK/src" -c advice.detachedHead=false checkout -q FETCH_HEAD

export ATTENUO_INTEGRATION=1 ATTENUO_BIN_DIR="$BIN_DIR"
cd "$WORK/src/sdk/$SDK"
case "$SDK" in
  python)
    python3 -m venv "$WORK/venv"
    "$WORK/venv/bin/pip" install -q --disable-pip-version-check '.[dev]'
    skip=()
    while IFS= read -r t; do
      [ -z "$t" ] || { echo "left out (BREAKING since $OLD_REF): $t"; skip+=(--deselect "$t"); }
    done < <(python_known "$OLD_REF")
    say "its integration tests against this checkout's server"
    "$WORK/venv/bin/pytest" -q -rf -p no:cacheprovider --basetemp "$WORK/pytest" \
      -m integration ${skip[@]+"${skip[@]}"}
    ;;
  typescript)
    npm ci --silent --ignore-scripts
    npm run --silent build >/dev/null
    names=""
    while IFS= read -r t; do
      [ -z "$t" ] || { echo "left out (BREAKING since $OLD_REF): $t"; names="$names${names:+|}$t"; }
    done < <(typescript_known "$OLD_REF")
    say "its integration tests against this checkout's server"
    if [ -n "$names" ]; then
      npx --no-install vitest run test/integration.test.ts -t "^(?!.*($names))"
    else
      npx --no-install vitest run test/integration.test.ts
    fi
    ;;
esac

say "the $SDK SDK of $OLD_REF works with this checkout's server"
