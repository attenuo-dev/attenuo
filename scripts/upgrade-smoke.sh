#!/usr/bin/env bash
# Upgrade a database written by a released attenuo to this checkout, then try to go back.
#
#   scripts/upgrade-smoke.sh                 from the latest published release
#   OLD_REF=v0.3.0 scripts/upgrade-smoke.sh
#   OLD_REF=v0.2.0 OLD_BUILD=1 scripts/upgrade-smoke.sh   a tag without a release, built here
#
# CI runs the first form (the `upgrade` job).
#
# What it does (docs/guides/upgrading.md):
#
#  1. Installs the old release's binaries with scripts/install.sh, which checks their SHA-256
#     (or builds the tag in a temporary git worktree with OLD_BUILD=1, or uses OLD_BIN_DIR),
#     and builds this checkout (or uses BIN_DIR).
#  2. Runs the old server: tokens for two users, allowed calls, one revocation, a verified log.
#  3. Stops it and copies the file (stop and copy: the backup to go back to).
#  4. Starts this checkout's server on the same file. Checks: it logs the migration from the
#     old schema version; `audit verify` passes; the entries the old server wrote are still
#     there with the same hashes; the revoked lease is still revoked; it prints what happens
#     to a token the old server issued (allowed or refused, as the release notes say).
#  5. Stops it and starts the old server on the migrated file. Checks that it refuses to start,
#     names both schema versions, and leaves the file at the new version.
#  6. Restores the copy from step 3 and starts the old server on it: it starts and verifies.
#
# When both versions have the same schema version there is nothing to migrate: step 4 checks
# that no migration ran, and step 5 is left out, since the old server may open the file.
#
# Needs cargo, curl, jq, openssl and python3, and git with OLD_BUILD=1. That build goes to
# OLD_TARGET_DIR (default: a directory under the temp dir, removed at the end). KEEP=1 keeps
# the temp dir.

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
OLD_REF="${OLD_REF:-}"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/attenuo-upgrade-smoke.XXXXXX")"
PIDS=()
WORKTREE=""
cleanup() {
  local rc=$?
  for p in "${PIDS[@]}"; do kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  if [ -n "$WORKTREE" ]; then git -C "$ROOT" worktree remove --force "$WORKTREE" >/dev/null 2>&1 || true; fi
  if [ "$rc" -ne 0 ]; then
    echo >&2
    echo "upgrade smoke test failed (exit $rc). Server logs:" >&2
    tail -n 20 "$WORK"/server-*.log >&2 2>/dev/null || true
  fi
  if [ "${KEEP:-0}" = 1 ]; then echo "kept $WORK" >&2; else rm -rf "$WORK"; fi
  exit "$rc"
}
# Cleanup runs once, on EXIT. A signal only sets the exit status (128 + its number), so
# Ctrl-C never ends in status 0 and the cleanup does not run twice.
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

fail() { echo "!! $*" >&2; exit 1; }
say() { printf '\n== %s\n' "$*"; }

target_of() { (cd "$1" && cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])'); }

if [ -n "${OLD_BIN_DIR:-}" ]; then
  :
elif [ "${OLD_BUILD:-0}" = 1 ]; then
  [ -n "$OLD_REF" ] || fail "OLD_BUILD=1 needs OLD_REF, the tag to build"
  say "build $OLD_REF"
  WORKTREE="$WORK/old-src"
  git -C "$ROOT" worktree add --detach "$WORKTREE" "$OLD_REF" >/dev/null 2>&1
  export_target="${OLD_TARGET_DIR:-$WORK/old-target}"
  (cd "$WORKTREE" && CARGO_TARGET_DIR="$export_target" cargo build -q -p attenuo-server -p attenuo-cli)
  OLD_BIN_DIR="$export_target/debug"
else
  say "install ${OLD_REF:-the latest release}"
  OLD_BIN_DIR="$WORK/old-bin"
  ATTENUO_VERSION="$OLD_REF" ATTENUO_INSTALL_DIR="$OLD_BIN_DIR" sh "$ROOT/scripts/install.sh" >"$WORK/install.log"
  head -n 2 "$WORK/install.log"
fi
if [ -z "${BIN_DIR:-}" ]; then
  say "build this checkout"
  cargo build -q --locked -p attenuo-server -p attenuo-cli
  cargo build -q --locked -p attenuo-proxy --features testing --example fake_mcp
  BIN_DIR="$(target_of "$ROOT")/debug"
fi
FAKE_BIN="$BIN_DIR/examples/fake_mcp"
for b in "$OLD_BIN_DIR/attenuo-server" "$OLD_BIN_DIR/attenuo" "$BIN_DIR/attenuo-server" "$BIN_DIR/attenuo" "$FAKE_BIN"; do
  [ -x "$b" ] || fail "missing binary: $b"
done

free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }
PORT="$(free_port)"
ADMIN_PORT="$(free_port)"
UP_PORT="$(free_port)"
export ATTENUO_SERVER="http://127.0.0.1:$PORT"
ATTENUO_ADMIN_TOKEN="$(openssl rand -hex 32)"
export ATTENUO_ADMIN_TOKEN
CODER_SECRET="$(openssl rand -hex 16)"
CODER_SECRET_SHA256="$(printf %s "$CODER_SECRET" | openssl dgst -sha256 | sed 's/.* //')"
DIR="$WORK/srv"
DB="$DIR/data/attenuo.sqlite"
mkdir -p "$DIR/data"
chmod 700 "$DIR/data"
cp "$ROOT/config/policies/default.cedar" "$DIR/policy.cedar"
cat >"$DIR/attenuo.toml" <<EOF
[server]
listen = "127.0.0.1:$PORT"

[admin]
listen = "127.0.0.1:$ADMIN_PORT"

[issuer]
private_key_pem_path = "$DIR/data/issuer.pem"

[policy]
policies_path = "$DIR/policy.cedar"

[policy.catalog.github.read_file]
readonly = true
inputs = { repo = "string", path = "string" }

[policy.catalog.github.create_issue]
inputs = { repo = "string", title = "string" }

[policy.catalog.github.delete_repo]
sensitive = true
inputs = { repo = "string" }

[audit]
sqlite_path = "$DB"
checkpoint_every = 5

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
chmod 600 "$DIR/attenuo.toml"

SERVER_PID=""
start_server() { # <bin dir> <name>
  # The schema version and migration are logged at info, even if the caller only wants errors.
  RUST_LOG=info "$1/attenuo-server" --config "$DIR/attenuo.toml" >"$WORK/server-$2.log" 2>&1 &
  SERVER_PID=$!
  PIDS+=("$SERVER_PID")
  # A server started right after another one on the same file holds /readyz at 503 for up to
  # about 21 seconds (the DPoP restart fence), when the build has it.
  for _ in $(seq 1 600); do
    curl -fsS "$ATTENUO_SERVER/readyz" >/dev/null 2>&1 && return 0
    kill -0 "$SERVER_PID" 2>/dev/null || return 1
    sleep 0.1
  done
  fail "server $2 did not get ready"
}
stop_server() { kill -TERM "$SERVER_PID"; wait "$SERVER_PID" 2>/dev/null || true; }

admin() { local bin="$1"; shift; ATTENUO_SERVER="http://127.0.0.1:$ADMIN_PORT" "$bin/attenuo" "$@"; }
mint() { # <bin dir> <user>: prints "<coder token> <root lease>"
  local root
  root="$(admin "$1" --json token root --subject "$2" --agent planner --cap 'github:*')"
  echo "$(ATTENUO_TOKEN="$(jq -r .access_token <<<"$root")" ATTENUO_CLIENT_SECRET="$CODER_SECRET" \
    "$1/attenuo" token exchange --actor coder --cap github:read_file --print token) $(jq -r .lease <<<"$root")"
}
call() { # <bin dir> <token>
  ATTENUO_TOKEN="$2" "$1/attenuo" call --upstream github --tool read_file --arg repo=acme/api \
    --arg path=README.md 2>&1 | head -n 1 || true
}
expect_call() { # <label> <bin dir> <token> <want prefix>
  local got
  got="$(call "$2" "$3")"
  printf '%-44s %s\n' "$1" "$got"
  case "$got" in "$4"*) ;; *) fail "$1: expected $4, got $got" ;; esac
}
user_version() { python3 -c 'import sqlite3,sys; print(sqlite3.connect(sys.argv[1]).execute("pragma user_version").fetchone()[0])' "$1"; }

"$FAKE_BIN" --port "$UP_PORT" >"$WORK/fake.log" 2>&1 &
PIDS+=("$!")

OLD_NAME="$("$OLD_BIN_DIR/attenuo-server" --version)"
say "the old server ($OLD_NAME)"
start_server "$OLD_BIN_DIR" old || fail "the old server did not start"
read -r ALICE _ <<<"$(mint "$OLD_BIN_DIR" alice)"
read -r BOB BOB_LEASE <<<"$(mint "$OLD_BIN_DIR" bob)"
expect_call "alice on the old server" "$OLD_BIN_DIR" "$ALICE" ALLOWED
admin "$OLD_BIN_DIR" lease revoke "$BOB_LEASE" --reason "before the upgrade"
expect_call "bob on the old server, revoked" "$OLD_BIN_DIR" "$BOB" "DENIED  lease_revoked"
OLD_VERIFY="$(admin "$OLD_BIN_DIR" --json audit verify)"
OLD_ENTRIES="$(jq -r .entries <<<"$OLD_VERIFY")"
OLD_HEAD_HASH="$(admin "$OLD_BIN_DIR" --json audit show "$OLD_ENTRIES" | jq -r '.entry.entry_hash // .entry_hash')"
stop_server
OLD_VERSION="$(user_version "$DB")"
echo "the old server wrote $OLD_ENTRIES entries at schema version $OLD_VERSION"

say "back up by stop and copy"
mkdir -p "$WORK/backup"
cp "$DB" "$WORK/backup/attenuo.sqlite"
[ ! -s "$DB-wal" ] || cp "$DB-wal" "$WORK/backup/attenuo.sqlite-wal"

say "this checkout's server on the same file"
t0="$(date +%s.%N)"
start_server "$BIN_DIR" new || fail "the new server did not start"
t1="$(date +%s.%N)"
awk -v a="$t0" -v b="$t1" 'BEGIN { printf "from start to ready (migration and restart fence): %.1f s\n", b - a }'
NEW_VERSION="$(user_version "$DB")"
grep -qE "(^|[[:space:]])schema_version=$NEW_VERSION([[:space:]]|$)" "$WORK/server-new.log" \
  || fail "the new server did not log the database's schema version ($NEW_VERSION)"
if [ "$NEW_VERSION" = "$OLD_VERSION" ]; then
  ! grep -q "database schema migrated" "$WORK/server-new.log" || fail "a migration ran between equal versions"
  echo "both versions have schema version $OLD_VERSION: nothing to migrate"
else
  grep "database schema migrated" "$WORK/server-new.log" | sed -E 's/^[^ ]+ +//' || fail "no migration line in the log"
  grep -qE "from=$OLD_VERSION " "$WORK/server-new.log" || fail "the migration did not start from version $OLD_VERSION"
fi
admin "$BIN_DIR" audit verify
[ "$(admin "$BIN_DIR" --json audit verify | jq -r .ok)" = true ] || fail "audit verify failed after the upgrade"
HASH="$(admin "$BIN_DIR" --json audit show "$OLD_ENTRIES" | jq -r '.entry.entry_hash // .entry_hash')"
[ "$HASH" = "$OLD_HEAD_HASH" ] || fail "entry $OLD_ENTRIES changed its hash across the upgrade"
echo "entry $OLD_ENTRIES has the same hash as before the upgrade"
expect_call "bob on the new server, still revoked" "$BIN_DIR" "$BOB" "DENIED  lease_revoked"
printf '%-44s %s\n' "alice's token from before, on the new server" "$(call "$BIN_DIR" "$ALICE")"
read -r CAROL _ <<<"$(mint "$BIN_DIR" carol)"
expect_call "carol, minted by the new server" "$BIN_DIR" "$CAROL" ALLOWED
stop_server

if [ "$NEW_VERSION" != "$OLD_VERSION" ]; then
  say "the old server on the migrated file"
  if start_server "$OLD_BIN_DIR" downgrade; then
    fail "the old server started on a file at schema version $NEW_VERSION"
  fi
  wait "$SERVER_PID" 2>/dev/null || true
  grep -E "schema version" "$WORK/server-downgrade.log" | head -n 3
  grep -q "schema version $NEW_VERSION" "$WORK/server-downgrade.log" || fail "the refusal does not name version $NEW_VERSION"
  [ "$(user_version "$DB")" = "$NEW_VERSION" ] || fail "the refused start changed the file's version"
  echo "refused, and the file is still at version $NEW_VERSION"
fi

say "go back: restore the copy and start the old server"
mkdir -p "$WORK/migrated"
mv "$DB" "$WORK/migrated/"
for f in "$DB-wal" "$DB-shm"; do [ ! -e "$f" ] || mv "$f" "$WORK/migrated/"; done
cp "$WORK/backup/attenuo.sqlite" "$DB"
[ ! -e "$WORK/backup/attenuo.sqlite-wal" ] || cp "$WORK/backup/attenuo.sqlite-wal" "$DB-wal"
start_server "$OLD_BIN_DIR" restored || fail "the old server did not start on the restored copy"
[ "$(admin "$OLD_BIN_DIR" --json audit verify | jq -r .entries)" -ge "$OLD_ENTRIES" ] || fail "the restored log is short"
admin "$OLD_BIN_DIR" audit verify
expect_call "carol after going back (lease unknown)" "$OLD_BIN_DIR" "$CAROL" "DENIED"
stop_server

say "upgrade smoke test passed ($OLD_NAME, schema $OLD_VERSION -> schema $NEW_VERSION)"
