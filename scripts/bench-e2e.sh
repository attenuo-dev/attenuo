#!/usr/bin/env bash
# End-to-end latency and throughput benchmark: builds release binaries, runs the matrix with
# attenuo-bench, and writes docs/design/bench/<date>-<host>.json plus a markdown summary.
# Repeating a run on the same day adds -2, -3, ... to both names. Needs flock (util-linux).
#
#   scripts/bench-e2e.sh                 full matrix (about 9 minutes)
#   DURATION=10 WARMUP=2 scripts/bench-e2e.sh
#   scripts/bench-e2e.sh --concurrency 8 --depths 3     extra arguments go to attenuo-bench
#   DURATION=10 scripts/bench-e2e.sh hot-path --runs 5 --approval-loops 2000
#                                        labelling and run-limit configurations (attenuo-bench
#                                        hot-path); writes <date>-<host>-hot-path.{json,md}
#
# Environment:
#   DURATION, WARMUP   seconds per cell (default 5 and 2)
#   OUT_DIR            output directory (default docs/design/bench)
#   NOTE               free text recorded in the markdown (for example "shared dev container")
#
# The run fails if the audit chain does not verify or a call is answered unexpectedly. Run it
# on an otherwise idle machine; the load generator, proxy and upstream share the same cores.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

DURATION="${DURATION:-5}"
WARMUP="${WARMUP:-2}"
OUT_DIR="${OUT_DIR:-docs/design/bench}"
HOST="$(hostname | tr -c 'A-Za-z0-9\n' '-')"
DATE="$(date -u +%F)"
BASE="$OUT_DIR/$DATE-$HOST"
SUB=()
if [ "${1:-}" = "hot-path" ]; then
  SUB=(hot-path)
  shift
  BASE="$BASE-hot-path"
fi
mkdir -p "$OUT_DIR"

echo "building release binaries..." >&2
cargo build --release -q -p attenuo-bench -p attenuo-server
cargo build --release -q -p attenuo-proxy --features testing --example fake_mcp
TARGET="$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
BIN="$TARGET/release"

# The target dir may be shared with other checkouts; run copies of what was just built.
STAGE="$(mktemp -d "${TMPDIR:-/tmp}/attenuo-bench-bin.XXXXXX")"
REPORT=""
trap 'rm -rf -- "$STAGE" "${REPORT:-}"' EXIT
REPORT="$(mktemp -d "$OUT_DIR/.attenuo-report.XXXXXX")"
cp "$BIN/attenuo-bench" "$BIN/attenuo-server" "$STAGE/"
cp "$BIN/examples/fake_mcp" "$STAGE/"

"$STAGE/attenuo-bench" "${SUB[@]}" --bin-dir "$STAGE" --duration "$DURATION" --warmup "$WARMUP" \
  --json "$REPORT/data.json" --markdown "$REPORT/tables.md" "$@" >/dev/null

{
  echo "# End-to-end benchmark, $DATE, $HOST"
  echo
  echo "Commit \`$(git rev-parse --short HEAD)\`, release profile, $(rustc --version)."
  echo "Per cell: ${WARMUP} s warm-up (discarded), ${DURATION} s measured, closed loop."
  printf 'Command: `DURATION=%q WARMUP=%q scripts/bench-e2e.sh' "$DURATION" "$WARMUP"
  for arg in "${SUB[@]}" "$@"; do printf ' %q' "$arg"; done
  echo '`'
  echo
  echo "Load average at the end: $(cut -d' ' -f1-3 /proc/loadavg)."
  [ -n "${NOTE:-}" ] && { echo; echo "$NOTE"; }
  echo
  echo "## Hardware"
  echo
  echo '```'
  echo "\$ nproc"; nproc
  echo "\$ lscpu | sed -n '1,15p'"; lscpu | sed -n '1,15p'
  echo "\$ uname -sr"; uname -sr
  echo '```'
  echo
  echo "## Results"
  echo
  cat "$REPORT/tables.md"
} > "$REPORT/summary.md"

# Serialize only publication. Even a lone file from an interrupted run owns its name.
exec 9<"$OUT_DIR"
flock 9
prefix="$BASE"
sample=1
while [[ -e "$BASE.json" || -L "$BASE.json" || -e "$BASE.md" || -L "$BASE.md" ]]; do
  sample=$((sample + 1))
  BASE="$prefix-$sample"
done
mv -- "$REPORT/data.json" "$BASE.json"
mv -- "$REPORT/summary.md" "$BASE.md"
echo "wrote $BASE.json and $BASE.md" >&2
