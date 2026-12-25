#!/usr/bin/env bash
# Hop 0 from a Workload Authorization Grant (experimental support for
# draft-carleton-workload-authz-grant-02), with no client registration for the agent.
#
#   examples/wag-demo/run.sh
#
# Starts a mock Workload Identity Provider (WIP), attenuo-server (with the dev root mint off)
# and a fake database MCP server on free local ports, then plays the scenario with curl and the
# `attenuo` CLI. The WIP is a mock for demonstration: it signs a grant for any workload name
# anyone asks for. No model, no real WIP, no real database and no network beyond loopback.
# Exits non-zero if any step does not come out as expected. Re-runnable: nothing is written
# outside a temp dir, which the exit trap removes.
#
# Environment:
#   KEEP=1                keep the temp dir (logs, rendered config) after the run
#   ATTENUO_BIN_DIR=DIR   use prebuilt attenuo-server / attenuo / examples/fake_mcp /
#                         examples/mock_wip from DIR instead of building (default: cargo build
#                         into the target dir)

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
cd "$ROOT"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/attenuo-wag.XXXXXX")"
PIDS=()

cleanup() {
  local rc=$?
  for pid in "${PIDS[@]:-}"; do
    [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  done
  wait 2>/dev/null || true
  if [ "$rc" -ne 0 ]; then
    echo >&2
    echo "demo failed (exit $rc). Last server log lines:" >&2
    tail -n 15 "$WORK/server.log" 2>/dev/null >&2 || true
  fi
  if [ "${KEEP:-0}" = 1 ]; then echo "kept $WORK" >&2; else rm -rf "$WORK"; fi
  exit "$rc"
}
trap cleanup EXIT INT TERM

# --- output helpers ------------------------------------------------------------------------
if [ -t 1 ]; then B=$'\033[1m'; D=$'\033[2m'; R=$'\033[0m'; else B=""; D=""; R=""; fi
say()  { printf '\n%s== %s%s\n' "$B" "$*" "$R"; }
note() { printf '%s# %s%s\n' "$D" "$*" "$R"; }

# Show a command, run it, show its output, and check its exit status (default 0).
# Usage: step EXPECTED_STATUS 'command string'      -> output also left in $OUT
step() {
  local want="$1" cmd="$2" rc=0
  printf '$ %s\n' "$cmd"
  OUT="$(eval "$cmd" 2>&1)" || rc=$?
  # Long tokens make a transcript unreadable; shorten them for display only.
  printf '%s\n' "$OUT" | sed -E -e 's/(token +[A-Za-z0-9_-]{24})[A-Za-z0-9_.-]+/\1.../' \
    -e 's/^(eyJ[A-Za-z0-9_-]{21})[A-Za-z0-9_.-]+$/\1.../'
  if [ "$rc" -ne "$want" ]; then
    echo "!! expected exit status $want, got $rc" >&2
    exit 1
  fi
}

# Check that the last step's output contains a string.
expect() {
  printf '%s\n' "$OUT" | grep -qF -- "$1" || { echo "!! expected output to contain: $1" >&2; exit 1; }
}

# Pretty-print a JSON body from stdin, with long strings (tokens) shortened for display; the
# body itself is kept in $WORK/last.json.
pretty() {
  tee "$WORK/last.json" | python3 -c '
import json, sys
def short(v):
    if isinstance(v, str) and len(v) > 48 and " " not in v: return v[:24] + "..."
    if isinstance(v, dict): return {k: short(x) for k, x in v.items()}
    if isinstance(v, list): return [short(x) for x in v]
    return v
print(json.dumps(short(json.load(sys.stdin)), indent=2))'
}

# One member of the last JSON body.
json_get() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$WORK/last.json" "$1"; }

# The header and claims of a JWT, decoded without verifying it (display only).
jwt_claims() {
  python3 -c '
import base64, json, sys
def part(s): return json.loads(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)))
h, p, _ = sys.argv[1].split(".")
print("header ", json.dumps(part(h)))
print("claims ", json.dumps(part(p), indent=2))' "$1"
}

free_port() {
  python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])' \
    2>/dev/null || echo $((20000 + RANDOM % 30000))
}

# --- build ----------------------------------------------------------------------------------
if [ -n "${ATTENUO_BIN_DIR:-}" ]; then
  BIN="$ATTENUO_BIN_DIR"
else
  echo "building (first run takes a while)..." >&2
  cargo build -q -p attenuo-server -p attenuo-cli
  cargo build -q -p attenuo-server --example mock_wip
  cargo build -q -p attenuo-proxy --features testing --example fake_mcp
  BIN="$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/debug"
fi
SERVER_BIN="$BIN/attenuo-server"; CLI="$BIN/attenuo"
FAKE_BIN="$BIN/examples/fake_mcp"; [ -x "$FAKE_BIN" ] || FAKE_BIN="$BIN/fake_mcp"
WIP_BIN="$BIN/examples/mock_wip"; [ -x "$WIP_BIN" ] || WIP_BIN="$BIN/mock_wip"
attenuo() { "$CLI" "$@"; }

# --- ports: the server's URL is the grants' audience, the WIP's URL the server's issuer entry --
OB_PORT="$(free_port)"; MCP_PORT="$(free_port)"
while [ "$MCP_PORT" = "$OB_PORT" ]; do MCP_PORT="$(free_port)"; done
export ATTENUO_SERVER="http://127.0.0.1:$OB_PORT"

"$WIP_BIN" --port 0 --audience "$ATTENUO_SERVER" > "$WORK/wip.out" 2> "$WORK/wip.log" &
PIDS+=($!)
for _ in $(seq 1 100); do
  grep -q '^listening on ' "$WORK/wip.out" 2>/dev/null && break
  sleep 0.1
done
WIP="$(sed -n 's/^listening on //p' "$WORK/wip.out")"
[ -n "$WIP" ] || { echo "mock WIP did not start" >&2; exit 1; }

sed -e "s#http://127.0.0.1:19002#$WIP#g" -e "s/18092/$OB_PORT/g" -e "s/13004/$MCP_PORT/g" \
    -e "s#^policies_path = .*#policies_path = \"$WORK/policy.cedar\"#" \
    "$HERE/config.toml" > "$WORK/config.toml"
sed -e "s#http://127.0.0.1:19002#$WIP#g" "$HERE/policy.cedar" > "$WORK/policy.cedar"

"$FAKE_BIN" --port "$MCP_PORT" --tools query,create_table,drop_database \
  > "$WORK/fake-mcp.out" 2> "$WORK/fake-mcp.log" &
PIDS+=($!)
RUST_LOG=warn "$SERVER_BIN" --config "$WORK/config.toml" > "$WORK/server.log" 2>&1 &
PIDS+=($!)

for _ in $(seq 1 100); do
  curl -sf "$ATTENUO_SERVER/healthz" >/dev/null 2>&1 \
    && grep -q listening "$WORK/fake-mcp.out" 2>/dev/null && break
  sleep 0.1
done
curl -sf "$ATTENUO_SERVER/healthz" >/dev/null || { echo "server did not start" >&2; exit 1; }

export ATTENUO_ADMIN_TOKEN="demo-admin-token"
unset ATTENUO_TOKEN ATTENUO_CLIENT_SECRET

JWT_BEARER="urn:ietf:params:oauth:grant-type:jwt-bearer"
EXCHANGE="urn:ietf:params:oauth:grant-type:token-exchange"
JWT_TYPE="urn:ietf:params:oauth:token-type:jwt"
RESOURCE="$ATTENUO_SERVER/mcp/db"

# Redeem a grant at POST /token with resource alone: no client credentials, no scope.
redeem() {
  curl -sS "$ATTENUO_SERVER/token" \
    --data-urlencode grant_type="$JWT_BEARER" \
    --data-urlencode assertion="$1" \
    --data-urlencode resource="$RESOURCE"
}

# --- the scenario --------------------------------------------------------------------------
say "Setup"
note "Mock WIP (demonstration only) at $WIP; attenuo at $ATTENUO_SERVER trusts it in [[wag_issuers]]"
note "(experimental, profile draft-carleton-workload-authz-grant-02, client_auth = \"none\")."
note "attenuo proxies a fake database MCP server at port $MCP_PORT as 'db'. [dev] allow_root_mint = false."

say "1. The platform's WIP signs a grant for a workload attenuo has never seen"
note "The mock's /demo/wag stands in for however the platform hands its agent a grant."
step 0 'curl -sSf "$WIP/demo/wag?sub=db-agent-7"'
WAG="$OUT"
step 0 'jwt_claims "$WAG"'
expect '"typ": "oauth-wag+jwt"'
expect '"sub": "db-agent-7"'

say "2. Hop 0: the agent redeems the grant at POST /token, naming only the resource"
note "No client credentials: the grant alone. attenuo fetches the WIP's keys from the entry's"
note "jwks_url, checks typ, alg, the signature, iss, aud, exp, iat, the lifetime bound, jti and sub,"
note "and gives the entry's ceiling cut down to the db server: db:query and db:create_table."
step 0 'redeem "$WAG" | pretty'
expect '"access_token"'
TOKEN="$(json_get access_token)"

say "3. The token: the workload is the originating principal and the root agent"
step 0 'printf "%s\n" "$TOKEN" | attenuo token inspect - --verify'
expect "wag/wip/db-agent-7"
expect "$WIP"

say "4. The workload creates a table: allowed (its grant says roles = [databases-team])"
step 0 'ATTENUO_TOKEN="$TOKEN" attenuo call --upstream db --tool create_table --arg name=orders'
expect ALLOWED

say "5. The workload drops a database: denied, outside the entry's ceiling"
step 2 'ATTENUO_TOKEN="$TOKEN" attenuo call --upstream db --tool drop_database --arg name=prod'
expect capability_denied

say "6. Another workload, whose grant carries no role, creates a table: denied by Cedar"
step 0 'curl -sSf "$WIP/demo/wag?sub=report-bot&roles="'
WAG2="$OUT"
step 0 'redeem "$WAG2" | pretty'
expect '"access_token"'
TOKEN2="$(json_get access_token)"
step 2 'ATTENUO_TOKEN="$TOKEN2" attenuo call --upstream db --tool create_table --arg name=scratch'
expect policy_deny

say "7. The first grant a second time: refused, each grant is used once"
step 0 'redeem "$WAG" | pretty'
expect '"replayed"'

say "8. A grant that lives an hour: refused, the entry takes at most 300 seconds"
step 0 'curl -sSf "$WIP/demo/wag?sub=db-agent-8&lifetime=3600"'
LONG="$OUT"
step 0 'redeem "$LONG" | pretty'
expect '"wag_lifetime_too_long"'

say "9. A grant as an actor token: refused for its typ, though [[actor_trust]] trusts the same key"
step 0 'curl -sSf "$WIP/demo/wag?sub=db-agent-7"'
ACTOR="$OUT"
step 0 'curl -sS "$ATTENUO_SERVER/token" \
  --data-urlencode grant_type="$EXCHANGE" \
  --data-urlencode subject_token="$TOKEN" \
  --data-urlencode subject_token_type="$JWT_TYPE" \
  --data-urlencode actor_token="$ACTOR" \
  --data-urlencode actor_token_type="$JWT_TYPE" \
  --data-urlencode actor=helper \
  --data-urlencode scope=db:query | pretty'
expect '"actor_token_typ_mismatch"'

say "10. The audit log: both workloads, and the hash chain checks out"
step 0 'attenuo audit tail -n 20'
step 0 'attenuo audit verify'
expect "audit chain OK: 6 entries verified"

say "What reached the database server"
UPSTREAM_CALLS="$(grep -c 'tools/call' "$WORK/fake-mcp.log" || true)"
grep 'tools/call' "$WORK/fake-mcp.log" | sed 's/^/  /'
echo "  -> $UPSTREAM_CALLS tools/call reached upstream (the create_table of step 4). The denied calls never left attenuo."
[ "$UPSTREAM_CALLS" = 1 ] || { echo "!! expected exactly 1 upstream call" >&2; exit 1; }

say "What the WIP served"
sed 's/^/  /' "$WORK/wip.log"
