#!/usr/bin/env bash
# Back up a running server, restore the backup into a fresh directory, start again, check.
#
#   scripts/backup-restore-smoke.sh
#
# What it does (docs/guides/backup-restore.md):
#
#  1. Starts fake_mcp and attenuo-server with a SQLite file, an issuer key on disk and a file
#     sink for signed checkpoints.
#  2. Creates state: root tokens for two users, an exchange, allowed calls.
#  3. Takes `attenuo audit backup` while a loop keeps sending calls, so the server writes
#     during the copy.
#  4. Changes state after the backup: revokes the lease of user bob, mints a token for carol.
#  5. Stops the server, restores the backup and the issuer key into a new directory (no
#     `-wal` or `-shm` there) and starts a server on it.
#  6. Checks: `audit verify` passes; the JWKS has the same key id; the log holds exactly the
#     entries of the backup plus what the new server wrote, first the record of the restore;
#     the tokens of alice and bob, from before the backup, are refused with lease_revoked;
#     carol's token, minted after the backup, is refused with lease_unknown; a new token
#     works; the offline verify of an export against the checkpoints the first server shipped
#     fails with `RE-SIGNED after shipping` (exit 2), and passes against that file cut at the
#     backup's head plus what the new server shipped.
#  7. Restores the backup once more, this time with `audit restore-mark --keep-access`: alice's
#     token works, and bob's revoked lease is live again (what the mark is there to prevent),
#     until it is revoked again.
#  8. Kills that server and restarts on the same files. The revocation and the verified
#     audit prefix survive, and a live lease can still make a call.
#
# Needs cargo, curl, jq, openssl and python3. Builds debug binaries unless BIN_DIR names a
# directory that holds attenuo-server, attenuo and fake_mcp. KEEP=1 keeps the temp dir.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [ -z "${BIN_DIR:-}" ]; then
  echo "building debug binaries..." >&2
  cargo build -q -p attenuo-server -p attenuo-cli
  cargo build -q -p attenuo-proxy --features testing --example fake_mcp
  TARGET="$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')"
  BIN_DIR="$TARGET/debug"
fi
SERVER_BIN="$BIN_DIR/attenuo-server"
CLI_BIN="$BIN_DIR/attenuo"
FAKE_BIN="$BIN_DIR/fake_mcp"
[ -x "$FAKE_BIN" ] || FAKE_BIN="$BIN_DIR/examples/fake_mcp"
for b in "$SERVER_BIN" "$CLI_BIN" "$FAKE_BIN"; do
  [ -x "$b" ] || { echo "missing binary: $b" >&2; exit 1; }
done

WORK="$(mktemp -d "${TMPDIR:-/tmp}/attenuo-backup-smoke.XXXXXX")"
PIDS=()
cleanup() {
  local rc=$?
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [ "$rc" -ne 0 ]; then
    echo >&2
    echo "backup/restore smoke test failed (exit $rc). Server logs:" >&2
    tail -n 30 "$WORK"/server-*.log >&2 2>/dev/null || true
  fi
  if [ "${KEEP:-0}" = 1 ]; then
    echo "kept $WORK" >&2
  else
    rm -rf "$WORK"
  fi
  exit "$rc"
}
# Cleanup runs once, on EXIT. A signal only sets the exit status (128 + its number), so
# Ctrl-C never ends in status 0 and the cleanup does not run twice.
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fail() { echo "!! $*" >&2; exit 1; }
say() { printf '\n== %s\n' "$*"; }

free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
PORT="$(free_port)"
ADMIN_PORT="$(free_port)"
UP_PORT="$(free_port)"
export ATTENUO_SERVER="http://127.0.0.1:$PORT"
ATTENUO_ADMIN_TOKEN="$(openssl rand -hex 32)"
export ATTENUO_ADMIN_TOKEN
CODER_SECRET="$(openssl rand -hex 16)"
CODER_SECRET_SHA256="$(printf %s "$CODER_SECRET" | openssl dgst -sha256 | sed 's/.* //')"

cli() { "$CLI_BIN" "$@"; }
admin() { ATTENUO_SERVER="http://127.0.0.1:$ADMIN_PORT" "$CLI_BIN" "$@"; }

# Write the config for a server whose files are in $1.
write_config() {
  local dir="$1"
  mkdir -p "$dir/data"
  chmod 700 "$dir/data"
  cp "$ROOT/config/policies/default.cedar" "$dir/policy.cedar"
  cat >"$dir/attenuo.toml" <<EOF
[server]
listen = "127.0.0.1:$PORT"

[admin]
listen = "127.0.0.1:$ADMIN_PORT"

[issuer]
private_key_pem_path = "$dir/data/issuer.pem"

[policy]
policies_path = "$dir/policy.cedar"

[policy.catalog.github.read_file]
readonly = true
inputs = { repo = "string", path = "string" }

[policy.catalog.github.create_issue]
inputs = { repo = "string", title = "string" }

[policy.catalog.github.delete_repo]
sensitive = true
inputs = { repo = "string" }

[audit]
sqlite_path = "$dir/data/attenuo.sqlite"
checkpoint_every = 5

[audit.sink]
kind = "file"
path = "$dir/shipped.jsonl"

[[upstreams]]
name = "github"
url = "http://127.0.0.1:$UP_PORT/mcp"

[[agents]]
id = "coder"
secret_sha256 = "$CODER_SECRET_SHA256"

[[root_grants]]
issuer = "https://idp.example"
agent = "planner"
capabilities = ["github:*"]

[dev]
allow_root_mint = true
EOF
  chmod 600 "$dir/attenuo.toml"
}

start_server() {
  local dir="$1" name="$2"
  # The restore warnings below are part of the test, even under RUST_LOG=error.
  RUST_LOG=info "$SERVER_BIN" --config "$dir/attenuo.toml" >"$WORK/server-$name.log" 2>&1 &
  SERVER_PID=$!
  PIDS+=("$SERVER_PID")
  # A server started on a file another server wrote moments ago holds /readyz at 503 for up
  # to about 21 seconds (the DPoP restart fence); a restore of a fresh backup is such a file.
  for _ in $(seq 1 600); do
    curl -fsS "$ATTENUO_SERVER/readyz" >/dev/null 2>&1 && return 0
    kill -0 "$SERVER_PID" 2>/dev/null || fail "server $name exited at start"
    sleep 0.1
  done
  fail "server $name did not get ready"
}

stop_server() {
  kill -TERM "$SERVER_PID"
  wait "$SERVER_PID" 2>/dev/null || true
}

# A root token for user $1 exchanged to coder; prints "<coder token> <root lease>".
mint() {
  local root lease child
  root="$(admin --json token root --subject "$1" --agent planner --cap 'github:*')"
  lease="$(jq -r .lease <<<"$root")"
  child="$(ATTENUO_TOKEN="$(jq -r .access_token <<<"$root")" ATTENUO_CLIENT_SECRET="$CODER_SECRET" \
    cli token exchange --actor coder --cap github:read_file --print token)"
  echo "$child $lease"
}

# One read_file call with token $1; prints ALLOWED or the denial line, never fails.
call() {
  ATTENUO_TOKEN="$1" cli call --upstream github --tool read_file --arg repo=acme/api \
    --arg path=README.md 2>&1 | head -n 1 || true
}

expect_call() {
  local got
  got="$(call "$2")"
  printf '%-40s %s\n' "$1" "$got"
  case "$got" in "$3"*) ;; *) fail "$1: expected $3, got $got" ;; esac
}

A="$WORK/a"
B="$WORK/b"
C="$WORK/c"
write_config "$A"

say "start the first server"
"$FAKE_BIN" --port "$UP_PORT" >"$WORK/fake.log" 2>&1 &
PIDS+=("$!")
start_server "$A" a

say "create state"
read -r ALICE _ <<<"$(mint alice)"
read -r BOB BOB_LEASE <<<"$(mint bob)"
expect_call "alice before the backup" "$ALICE" ALLOWED
expect_call "bob before the backup" "$BOB" ALLOWED

say "back up while calls keep coming"
( while :; do call "$ALICE" >/dev/null; done ) &
LOAD=$!
PIDS+=("$LOAD")
sleep 1
mkdir -p "$WORK/backups"
chmod 700 "$WORK/backups"
cli --json audit backup --db "$A/data/attenuo.sqlite" --out "$WORK/backups/attenuo.sqlite" \
  >"$WORK/backup.json"
jq '{bytes, schema_version, entries, head_seq, newest_checkpoint, ok}' "$WORK/backup.json"
sleep 1
kill "$LOAD"
wait "$LOAD" 2>/dev/null || true
BACKUP_ENTRIES="$(jq -r .entries "$WORK/backup.json")"
BACKUP_HEAD="$(jq -r .head_hash "$WORK/backup.json")"
[ "$(jq -r .ok "$WORK/backup.json")" = true ] || fail "the backup's chain does not verify"
[ ! -e "$WORK/backups/attenuo.sqlite-wal" ] || fail "the backup left a -wal file"
mode="$(stat -c %a "$WORK/backups/attenuo.sqlite")"
[ "$mode" = 600 ] || fail "the backup has mode $mode, not 600"
echo "one file, mode 600, $BACKUP_ENTRIES entries"

say "a second backup to the same path is refused"
rc=0
cli audit backup --db "$A/data/attenuo.sqlite" --out "$WORK/backups/attenuo.sqlite" 2>&1 || rc=$?
[ "$rc" = 2 ] || fail "expected exit 2, got $rc"

say "change state after the backup"
admin lease revoke "$BOB_LEASE" --reason "revoked after the backup"
expect_call "bob after the revoke" "$BOB" "DENIED  lease_revoked"
read -r CAROL _ <<<"$(mint carol)"
expect_call "carol, minted after the backup" "$CAROL" ALLOWED
KID_BEFORE="$(curl -fsS "$ATTENUO_SERVER/.well-known/jwks.json" | jq -r '.keys[0].kid')"
ENTRIES_BEFORE_STOP="$(admin --json audit verify | jq -r .entries)"
echo "the first server's log: $ENTRIES_BEFORE_STOP entries; the backup has $BACKUP_ENTRIES"

say "stop the first server, restore into a new directory"
stop_server
write_config "$B"
cp "$A/data/issuer.pem" "$B/data/issuer.pem"
chmod 600 "$B/data/issuer.pem"
cp "$WORK/backups/attenuo.sqlite" "$B/data/attenuo.sqlite"
chmod 600 "$B/data/attenuo.sqlite"
ls -la "$B/data"
start_server "$B" b

say "check the restored server"
admin audit verify
VERIFY="$(admin --json audit verify)"
[ "$(jq -r .ok <<<"$VERIFY")" = true ] || fail "audit verify failed after the restore"
ENTRIES_AFTER="$(jq -r .entries <<<"$VERIFY")"
KID_AFTER="$(curl -fsS "$ATTENUO_SERVER/.well-known/jwks.json" | jq -r '.keys[0].kid')"
[ "$KID_AFTER" = "$KID_BEFORE" ] || fail "the key id changed: $KID_BEFORE -> $KID_AFTER"
echo "same issuer key id: $KID_AFTER"
HASH_AT_BACKUP="$(admin --json audit show "$BACKUP_ENTRIES" | jq -r '.entry.entry_hash // .entry_hash')"
[ "$HASH_AT_BACKUP" = "$BACKUP_HEAD" ] || fail "entry $BACKUP_ENTRIES is $HASH_AT_BACKUP, the backup's head was $BACKUP_HEAD"
echo "entry $BACKUP_ENTRIES is the backup's head; the log has $ENTRIES_AFTER entries now"
[ "$ENTRIES_AFTER" -lt "$ENTRIES_BEFORE_STOP" ] || fail "the restored log is not shorter than the old one"

RESTORED="$(admin --json audit show "$((BACKUP_ENTRIES + 1))" | jq -r '.entry.record.tool // .record.tool')"
[ "$RESTORED" = admin.store.restored ] || fail "the entry after the backup's head is $RESTORED"
echo "entry $((BACKUP_ENTRIES + 1)) records the restore"
grep -q "this database is a restored backup" "$WORK/server-b.log" || fail "the start log does not name the restore"

expect_call "alice after the restore" "$ALICE" "DENIED  lease_revoked"
expect_call "bob after the restore" "$BOB" "DENIED  lease_revoked"
expect_call "carol after the restore" "$CAROL" "DENIED  lease_unknown"
read -r DAVE _ <<<"$(mint dave)"
expect_call "dave, a new login" "$DAVE" ALLOWED

say "offline verify of an export against the checkpoints the first server shipped"
admin audit export --out "$WORK/export.jsonl"
curl -fsS "$ATTENUO_SERVER/.well-known/jwks.json" >"$WORK/jwks.json"
rc=0
cli audit verify --file "$WORK/export.jsonl" --jwks "$WORK/jwks.json" --allow-unsigned-tail \
  --checkpoints "$A/shipped.jsonl" 2>&1 || rc=$?
echo "exit status $rc"
[ "$rc" = 2 ] || fail "the shipped checkpoints of the first server should show the rewind (exit 2), got $rc"
echo "   the rewind shows. Split the shipped file at the backup's head, add the new server's:"
jq -c --argjson n "$BACKUP_ENTRIES" 'select(.checkpoint.seq <= $n)' "$A/shipped.jsonl" \
  >"$WORK/shipped-baseline.jsonl"
cat "$B/shipped.jsonl" >>"$WORK/shipped-baseline.jsonl"
cli audit verify --file "$WORK/export.jsonl" --jwks "$WORK/jwks.json" --allow-unsigned-tail \
  --checkpoints "$WORK/shipped-baseline.jsonl" || fail "the split shipped file does not verify"

stop_server

say "the same backup, told to keep its access"
write_config "$C"
cp "$A/data/issuer.pem" "$C/data/issuer.pem"
chmod 600 "$C/data/issuer.pem"
cp "$WORK/backups/attenuo.sqlite" "$C/data/attenuo.sqlite"
chmod 600 "$C/data/attenuo.sqlite"
cli audit restore-mark --db "$C/data/attenuo.sqlite" --keep-access
start_server "$C" c
grep -q "an operator kept the access in this copy" "$WORK/server-c.log" || fail "the start log does not say that the access was kept"
if grep -q "this database is a restored backup" "$WORK/server-c.log"; then
  fail "the start log of a kept copy reads like one whose leases were revoked"
fi
expect_call "alice, access kept" "$ALICE" ALLOWED
expect_call "bob, access kept (rollback)" "$BOB" ALLOWED
echo "   bob's revocation came after the backup, so it is gone: revoke again"
admin lease revoke "$BOB_LEASE" --reason "revoked again after the restore"
expect_call "bob after revoking again" "$BOB" "DENIED  lease_revoked"

say "lose the process after the revocation and restart on the same database"
# This fixture never prunes, so the entry count is also the last sequence number.
verified_entries() {
  admin --json audit verify | jq -er 'select(.ok == true) | .entries | numbers | select(. > 0)'
}
entry_hash() {
  admin --json audit show "$1" | jq -er '(.entry.entry_hash // .entry_hash) | strings | select(length > 0)'
}
BEFORE_CRASH="$(verified_entries)"
CRASH_HEAD="$(entry_hash "$BEFORE_CRASH")"
kill -KILL "$SERVER_PID"
rc=0
wait "$SERVER_PID" 2>/dev/null || rc=$?
[ "$rc" = 137 ] || fail "expected SIGKILL, got exit $rc"

start_server "$C" restarted
RECOVERED="$(verified_entries)"
[ "$RECOVERED" -ge "$BEFORE_CRASH" ] || fail "the audit log shrank after restart"
[ "$(entry_hash "$BEFORE_CRASH")" = "$CRASH_HEAD" ] || fail "the pre-crash audit head changed"
expect_call "bob after restart" "$BOB" "DENIED  lease_revoked"
expect_call "alice after restart" "$ALICE" ALLOWED
AFTER_CALLS="$(verified_entries)"
[ "$AFTER_CALLS" -ge "$((RECOVERED + 2))" ] || fail "missing audit entries after restart"

say "a file from a newer schema is refused by the backup"
cp "$WORK/backups/attenuo.sqlite" "$WORK/newer.sqlite"
python3 -c 'import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); v=c.execute("pragma user_version").fetchone()[0]; c.execute(f"pragma user_version={v+1}"); c.commit()' "$WORK/newer.sqlite"
rc=0
cli audit backup --db "$WORK/newer.sqlite" --out "$WORK/newer-copy.sqlite" 2>&1 || rc=$?
[ "$rc" = 2 ] || fail "expected exit 2, got $rc"
[ ! -e "$WORK/newer-copy.sqlite" ] || fail "a refused backup wrote a file"

stop_server
say "backup/restore smoke test passed"
