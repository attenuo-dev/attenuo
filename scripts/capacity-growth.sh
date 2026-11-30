#!/usr/bin/env bash
# Database growth, memory and backup time under sustained proxied load, on this machine.
#
#   scripts/capacity-growth.sh                       120 s at 32 clients
#   DURATION=600 CONCURRENCY=8 scripts/capacity-growth.sh
#   CHECKPOINT_EVERY=100 scripts/capacity-growth.sh  signed checkpoints every 100 entries
#
# It starts attenuo-server (release build) with the config `attenuo-bench --print-config`
# writes, on a SQLite file with the default durability, and fake_mcp as the upstream. Then it
# drives allowed `tools/call` requests through the proxy with `attenuo-bench --attenuo-url`
# (closed loop, chain depth 1) while it samples the server's resident memory once a second.
# At the end, with the server still up, it times `attenuo audit backup` of the file, then
# stops the server and reports: calls per second and latency (from attenuo-bench), audit
# entries, file size after a clean stop, bytes per entry and per million entries, signed
# checkpoints, resident memory (peak, and median over the second half of the run), and the
# backup's time and size. One line of JSON goes to stdout; the details to stderr.
#
# attenuo-bench first drives the upstream directly for DURATION seconds (its baseline), then
# the proxied calls for DURATION seconds, so a run takes about twice DURATION plus the checks.
#
# BACKUP_AT=N also runs a backup N seconds after the first proxied call, and reports how long
# it took, its exit status and the entries in the copy; the latency figures then include its
# effect. The -wal file's size is sampled twice a second.
#
# Environment: DURATION (seconds, default 120), CONCURRENCY (default 32), CHECKPOINT_EVERY and
# WAL_CHECKPOINT_SECONDS (unset: the server defaults), BIN_DIR (holds attenuo-server, attenuo,
# attenuo-bench and examples/fake_mcp; default: build release binaries), KEEP=1 keeps the temp
# dir. The temp dir holds the database; it is removed at the end unless KEEP=1.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
DURATION="${DURATION:-120}"
CONCURRENCY="${CONCURRENCY:-32}"

if [ -z "${BIN_DIR:-}" ]; then
  echo "building release binaries..." >&2
  cargo build --release -q -p attenuo-bench -p attenuo-server -p attenuo-cli
  cargo build --release -q -p attenuo-proxy --features testing --example fake_mcp
  BIN_DIR="$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/release"
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/attenuo-capacity.XXXXXX")"
PIDS=()
cleanup() {
  local rc=$?
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  [ "$rc" -eq 0 ] || tail -n 20 "$WORK/server.log" >&2 2>/dev/null || true
  if [ "${KEEP:-0}" = 1 ]; then echo "kept $WORK" >&2; else rm -rf "$WORK"; fi
  exit "$rc"
}
# Cleanup runs once, on EXIT. A signal only sets the exit status (128 + its number), so
# Ctrl-C never ends in status 0 and the cleanup does not run twice.
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
PORT="$(free_port)"
UP_PORT="$(free_port)"
METRICS_PORT="$(free_port)"

"$BIN_DIR/attenuo-bench" --print-config "$WORK" --attenuo-port "$PORT" --upstream-port "$UP_PORT" \
  --metrics-port "$METRICS_PORT" --audit file 2>/dev/null
CFG="$WORK/config.toml"
DB="$(sed -n -E 's/^sqlite_path = "(.*)"$/\1/p' "$CFG")"
extra=""
[ -n "${CHECKPOINT_EVERY:-}" ] && extra+="checkpoint_every = $CHECKPOINT_EVERY\n"
[ -n "${WAL_CHECKPOINT_SECONDS:-}" ] && extra+="wal_checkpoint_seconds = $WAL_CHECKPOINT_SECONDS\n"
if [ -n "$extra" ]; then
  python3 - "$CFG" "$extra" <<'EOF'
import sys
path, extra = sys.argv[1], sys.argv[2].replace("\\n", "\n")
text = open(path).read().replace("[audit]\n", "[audit]\n" + extra, 1)
open(path, "w").write(text)
EOF
fi

"$BIN_DIR/examples/fake_mcp" --port "$UP_PORT" >"$WORK/fake.log" 2>&1 &
PIDS+=("$!")
"$BIN_DIR/attenuo-server" --config "$CFG" >"$WORK/server.log" 2>&1 &
SERVER=$!
PIDS+=("$SERVER")
for _ in $(seq 1 300); do
  curl -fsS "http://127.0.0.1:$PORT/readyz" >/dev/null 2>&1 && break
  sleep 0.1
done
curl -fsS "http://127.0.0.1:$PORT/readyz" >/dev/null || { echo "server did not get ready" >&2; exit 1; }

# Resident memory in KiB, once a second.
( while kill -0 "$SERVER" 2>/dev/null; do
    awk '/^VmRSS/ { print $2; fflush() }' "/proc/$SERVER/status" 2>/dev/null || true
    sleep 1
  done ) >"$WORK/rss.txt" &
PIDS+=("$!")

# The size of the -wal file, twice a second.
( while kill -0 "$SERVER" 2>/dev/null; do
    stat -c %s "$DB-wal" 2>/dev/null || echo 0
    sleep 0.5
  done ) >"$WORK/wal.txt" &
PIDS+=("$!")

# With BACKUP_AT=N, a backup also runs N seconds after the first proxied call, under load.
# The first decision in /metrics marks the end of the direct baseline.
if [ -n "${BACKUP_AT:-}" ]; then
  ( until curl -fsS "http://127.0.0.1:$METRICS_PORT/metrics" 2>/dev/null \
        | grep -q '^attenuo_decisions_total{decision="allow"'; do sleep 0.5; done
    sleep "$BACKUP_AT"
    s="$(date +%s.%N)"
    rc=0
    "$BIN_DIR/attenuo" --json audit backup --db "$DB" --out "$WORK/backup-load.sqlite" >"$WORK/backup-load.json" 2>&1 || rc=$?
    e="$(date +%s.%N)"
    awk -v a="$s" -v b="$e" -v rc="$rc" 'BEGIN { printf "%.2f %d\n", b - a, rc }' >"$WORK/backup-load.seconds"
    rm -f "$WORK/backup-load.sqlite" ) &
  PIDS+=("$!")
fi

echo "load: $DURATION s at $CONCURRENCY clients..." >&2
"$BIN_DIR/attenuo-bench" --attenuo-url "http://127.0.0.1:$PORT" --upstream-url "http://127.0.0.1:$UP_PORT" \
  --metrics-url "http://127.0.0.1:$METRICS_PORT" --audit file --depths 1 --outcomes allow \
  --concurrency "$CONCURRENCY" --duration "$DURATION" --warmup 2 --json "$WORK/bench.json" >/dev/null

ADMIN=(-H "Authorization: Bearer bench-admin-token")
VERIFY="$(curl -fsS "${ADMIN[@]}" "http://127.0.0.1:$PORT/admin/audit/verify")"
PEAK_HWM="$(awk '/^VmHWM/ { print $2 }' "/proc/$SERVER/status")"

start="$(date +%s.%N)"
"$BIN_DIR/attenuo" --json audit backup --db "$DB" --out "$WORK/backup.sqlite" >"$WORK/backup.json"
end="$(date +%s.%N)"

kill -TERM "$SERVER"
wait "$SERVER" 2>/dev/null || true

python3 - "$WORK" "$DB" "$VERIFY" "$PEAK_HWM" "$start" "$end" "${CHECKPOINT_EVERY:-default}" "${WAL_CHECKPOINT_SECONDS:-default}" <<'EOF'
import json, os, statistics, sys
work, db, verify, hwm, start, end, cp_every, wal_s = sys.argv[1:9]
verify = json.loads(verify)
bench = json.load(open(os.path.join(work, "bench.json")))
row = bench["results"][0]
rss = [int(x) for x in open(os.path.join(work, "rss.txt")).read().split()]
half = rss[len(rss) // 2:] or rss
size = os.path.getsize(db)
wal = os.path.getsize(db + "-wal") if os.path.exists(db + "-wal") else 0
entries = verify["entries"]
backup = json.load(open(os.path.join(work, "backup.json")))
walmax = max([int(x) for x in open(os.path.join(work, "wal.txt")).read().split()] or [0])
log = open(os.path.join(work, "server.log")).read()
during = os.path.join(work, "backup-load.seconds")
during_rc = during_entries = None
if os.path.exists(during):
    secs, during_rc = open(during).read().split()
    during, during_rc = float(secs), int(during_rc)
    try:
        during_entries = json.load(open(os.path.join(work, "backup-load.json")))["entries"]
    except (ValueError, KeyError):
        pass
else:
    during = None
out = {
    "duration_s": row["seconds"],
    "concurrency": row["concurrency"],
    "calls_per_s": row["rps"], "unexpected": row["unexpected"],
    "p50_us": row["p50_us"], "p99_us": row["p99_us"], "max_us": row["max_us"],
    "over_10ms": row["over_10ms"],
    "entries": entries,
    "checkpoints": verify.get("checkpoints"),
    "checkpoint_every": cp_every, "wal_checkpoint_seconds": wal_s,
    "db_bytes_after_stop": size, "wal_bytes_after_stop": wal,
    "bytes_per_entry": round(size / entries, 1),
    "mb_per_million_entries": round(size / entries * 1e6 / 1e6, 1),
    "rss_peak_mib": round(int(hwm) / 1024, 1),
    "rss_median_second_half_mib": round(statistics.median(half) / 1024, 1),
    "backup_seconds": round(float(end) - float(start), 2),
    "backup_bytes": backup["bytes"],
    "backup_during_load_seconds": during,
    "backup_during_load_exit": during_rc,
    "backup_during_load_entries": during_entries,
    "wal_max_bytes": walmax,
    "writer_backstop_incomplete": log.count("writer WAL checkpoint left"),
    "audit_errors_in_log": log.count("audit_error"),
    "verify_ok": verify["ok"],
}
print(json.dumps(out))
EOF
