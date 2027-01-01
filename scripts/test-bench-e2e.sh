#!/usr/bin/env bash
# Test report publication without a release build or a timed load test.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
export OUT_DIR="$work/results with spaces" PATH="$work:$PATH"
mkdir -p "$work/release/examples"
touch "$work/release/attenuo-server" "$work/release/examples/fake_mcp"

# Keep runs in the same bucket even when a test spans midnight UTC.
printf '#!/bin/sh\necho 2026-12-01\n' > "$work/date"
chmod +x "$work/date"
cat > "$work/cargo" <<'SH'
#!/usr/bin/env bash
if [[ $1 == metadata ]]; then
  python3 -c 'import json, sys; print(json.dumps({"target_directory": sys.argv[1]}))' "$(dirname "$0")"
fi
SH
cat > "$work/release/attenuo-bench" <<'SH'
#!/usr/bin/env bash
set -eu
while (( $# )); do
  case "$1" in
    --json) echo "$NOTE" > "$2" ;;
    --markdown) echo "table $NOTE" > "$2" ;;
  esac
  shift
done
# Fail after writing files, as a verification failure might.
[[ $NOTE != fail ]]
SH
chmod +x "$work/cargo" "$work/release/attenuo-bench"

run() { NOTE="$1" bash scripts/bench-e2e.sh "${@:2}"; }
run first --depths 3
files=("$OUT_DIR"/*.json)
base="${files[0]%.json}"
grep -Fq 'scripts/bench-e2e.sh --depths 3' "$base.md"
echo saved > "$base-2.md"
echo saved > "$base-3.json"
run next
grep -qx first "$base.json"
grep -qx 'table first' "$base.md"
grep -qx saved "$base-2.md"
grep -qx saved "$base-3.json"
grep -qx next "$base-4.json"
grep -qx 'table next' "$base-4.md"

run hot hot-path --runs 2
run again hot-path --runs 2
grep -Fq 'scripts/bench-e2e.sh hot-path --runs 2' "$base-hot-path.md"
grep -qx hot "$base-hot-path.json"
grep -qx again "$base-hot-path-2.json"

if run fail; then echo "expected benchmark failure" >&2; exit 1; fi
[[ ! -e "$base-5.json" && ! -e "$base-5.md" ]]
[[ -z "$(find "$OUT_DIR" -name '.attenuo-report.*')" ]]

run alpha &
first=$!
run beta &
second=$!
wait "$first"
wait "$second"
for n in 5 6; do
  grep -qx "table $(cat "$base-$n.json")" "$base-$n.md"
done
diff <(printf 'alpha\nbeta\n') <(sort "$base-5.json" "$base-6.json")
