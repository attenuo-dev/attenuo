#!/usr/bin/env bash
# A shopping agent with a spending budget, end to end: small purchases go through, a large one
# waits for a person (granted once, declined once, and the declined one is not asked again), and once the run's budget is spent nothing
# more goes through. Every step is in the audit log, whose hash chain is checked at the end.
#
#   examples/spend-limit-demo/run.sh
#
# Starts attenuo-server and a fake payments MCP server (fake_payments_mcp.py) on free local
# ports. agent.py plays the agent: it makes each purchase through attenuo's MCP proxy. The
# `attenuo` CLI plays the operator. No model, no paid API, no real payment. Exits non-zero if any
# step does not come out as expected. Re-runnable: nothing is written outside a temp dir, which
# the exit trap removes.
#
# Environment:
#   KEEP=1                keep the temp dir (logs, rendered config) after the run
#   ATTENUO_BIN_DIR=DIR  use prebuilt attenuo-server / attenuo from DIR instead of building
#                         (default: cargo build into the target dir)

set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
cd "$ROOT"

WORK="$(mktemp -d "${TMPDIR:-/tmp}/attenuo-spend-demo.XXXXXX")"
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
  printf '%s\n' "$OUT" | sed -E 's/(token +[A-Za-z0-9_-]{24})[A-Za-z0-9_.-]+/\1.../'
  if [ "$rc" -ne "$want" ]; then
    echo "!! expected exit status $want, got $rc" >&2
    exit 1
  fi
}

# Check that the last step's output contains a string.
expect() {
  printf '%s\n' "$OUT" | grep -qF -- "$1" || { echo "!! expected output to contain: $1" >&2; exit 1; }
}

# Pull `key  value` out of the text output.
field() { printf '%s\n' "$OUT" | sed -n -E "s/^$1 +([^ ]+).*/\1/p" | head -n1; }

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
  BIN="$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/debug"
fi
SERVER_BIN="$BIN/attenuo-server"; CLI="$BIN/attenuo"
attenuo() { "$CLI" "$@"; }
# The agent. It only knows its token (ATTENUO_TOKEN) and the attenuo URL (ATTENUO_SERVER).
agent() { python3 "$HERE/agent.py" "$@"; }

# --- start the two servers on free ports ---------------------------------------------------
OB_PORT="$(free_port)"; MCP_PORT="$(free_port)"
while [ "$MCP_PORT" = "$OB_PORT" ]; do MCP_PORT="$(free_port)"; done

sed -e "s/18085/$OB_PORT/g" -e "s/13005/$MCP_PORT/g" \
    -e "s#examples/spend-limit-demo/policy.cedar#$HERE/policy.cedar#" \
    "$HERE/config.toml" > "$WORK/config.toml"

python3 "$HERE/fake_payments_mcp.py" --port "$MCP_PORT" > "$WORK/fake-mcp.log" 2>&1 &
PIDS+=($!)
RUST_LOG=warn "$SERVER_BIN" --config "$WORK/config.toml" > "$WORK/server.log" 2>&1 &
PIDS+=($!)

for _ in $(seq 1 100); do
  curl -sf "http://127.0.0.1:$OB_PORT/healthz" >/dev/null 2>&1 \
    && grep -q listening "$WORK/fake-mcp.log" 2>/dev/null && break
  sleep 0.1
done
curl -sf "http://127.0.0.1:$OB_PORT/healthz" >/dev/null || { echo "server did not start" >&2; exit 1; }
grep -q listening "$WORK/fake-mcp.log" || { echo "fake payments server did not start" >&2; exit 1; }

export ATTENUO_SERVER="http://127.0.0.1:$OB_PORT"
export ATTENUO_ADMIN_TOKEN="demo-admin-token"
unset ATTENUO_TOKEN ATTENUO_CLIENT_SECRET

# --- the scenario --------------------------------------------------------------------------
say "Setup"
note "attenuo at $ATTENUO_SERVER proxies a fake payments MCP server at port $MCP_PORT as 'payments'."
note "Amounts are in cents. The fake server moves no money and checks nothing; attenuo decides."
note "Budget: the whole run may spend 10000 cents (100.00 EUR), in EUR only (config.toml)."
note "Policy: any purchase above 2500 cents (25.00 EUR) waits for a person (policy.cedar)."
note "The policy's tests run offline first (policy_test.yaml)."
step 0 'attenuo policy test examples/spend-limit-demo/policy_test.yaml'

say "1. alice's shopping agent gets a token for this run, with the budget in it"
note "The budget comes from the operator's [[root_grants]] entry; it is signed into the token."
note "(The dev mint stands in for alice's login, an OIDC ID token at POST /token.)"
step 0 'attenuo token root --subject alice --agent shopper'
SHOPPER="$(field token)"; RUN="$(field lease)"
[ -n "$SHOPPER" ] && [ -n "$RUN" ] || { echo "!! no token or lease in the output" >&2; exit 1; }
step 0 'printf "%s\n" "$SHOPPER" | attenuo token inspect - --verify'
expect 'sum(amount) <= 10000'
note "The run's lease is its budget account. Nothing spent yet:"
step 0 'attenuo lease tree "$RUN"'
expect 'sum amount 0/10000 (10000 left)'
export ATTENUO_TOKEN="$SHOPPER"

say "2. Small purchases inside the budget go through"
step 0 'agent buy --merchant coffee-roaster --item "beans 1kg" --amount 1200'
expect ALLOWED
step 0 'agent buy --merchant bookshop --item "paperback" --amount 800'
expect ALLOWED

say "3. A purchase in dollars is refused: the token only covers EUR"
note "One budget counts one currency. Adding dollars to euros would make the total meaningless."
step 2 'agent buy --merchant bookshop --item "paperback" --amount 800 --currency USD'
expect capability_denied

say "4. A purchase above 25.00 EUR is held until a person approves it"
step 2 'agent buy --merchant audio-shop --item "headphones" --amount 4000'
expect "APPROVAL REQUIRED"
APPROVAL="$(field approval)"
[ -n "$APPROVAL" ] || { echo "!! expected an approval id" >&2; exit 1; }
note "Nothing reached the payments server. The person sees the exact call, then approves it."
note "(labels: receipts are untrusted output by default, output labelling; this policy ignores it.)"
step 0 'attenuo approval show "$APPROVAL"'
expect '"amount":4000'
step 0 'attenuo approval grant "$APPROVAL"'
expect granted
note "The agent sends the identical purchase again: it goes through, once."
step 0 'agent buy --merchant audio-shop --item "headphones" --amount 4000'
expect ALLOWED
APPROVED="$(field decision)"

say "5. Another large purchase is held, and this time the person declines it"
step 2 'agent buy --merchant ticket-office --item "concert ticket" --amount 3000'
expect "APPROVAL REQUIRED"
APPROVAL2="$(field approval)"
[ -n "$APPROVAL2" ] || { echo "!! expected an approval id" >&2; exit 1; }
step 0 'attenuo approval decline "$APPROVAL2"'
expect declined
note "The agent sends the same purchase again. It is refused at once, without asking the person"
note "again: config.toml sets [approvals] decline_blocks_retry_seconds = 600, so for 10 minutes"
note "after a decline the same purchase from the same agent is refused (approval_declined)."
note "A held, declined or refused purchase costs no budget."
step 2 'agent buy --merchant ticket-office --item "concert ticket" --amount 3000'
expect "DENIED  approval_declined"
expect "approval $APPROVAL2"
case "$OUT" in *"APPROVAL REQUIRED"*) echo "!! the re-ask opened a new approval" >&2; exit 1 ;; esac
BLOCKED="$(field decision)"
note "The refusal's audit record names the declined approval and when the block ends."
step 0 'attenuo audit show --id "$BLOCKED"'
expect "declined    approval $APPROVAL2: asking again for this call is blocked until"
note "No new approval was opened: the run has the used one and the declined one, nothing pending."
step 0 'attenuo approval list --chain-id "$RUN"'
expect declined
case "$OUT" in *pending*) echo "!! expected no pending approval" >&2; exit 1 ;; esac

say "6. The agent spends the rest of the budget in purchases that need no approval"
step 0 'agent buy --merchant bookshop --item "atlas" --amount 2500'
expect ALLOWED
step 0 'agent buy --merchant coffee-roaster --item "filter papers" --amount 1500'
expect ALLOWED
note "1200 + 800 + 4000 + 2500 + 1500 = 10000 cents. The budget is used up:"
step 0 'attenuo lease tree "$RUN"'
expect 'sum amount 10000/10000 (0 left)'

say "7. Once the budget is used up, further purchases are refused"
step 2 'agent buy --merchant coffee-roaster --item "one espresso" --amount 100'
expect budget_exhausted
note "A large purchase is refused the same way, before any approval is asked for:"
note "an approval lets one call past the policy, never past the budget."
step 2 'agent buy --merchant audio-shop --item "speaker" --amount 3000'
expect budget_exhausted
case "$OUT" in *"APPROVAL REQUIRED"*) echo "!! budget refusal asked for an approval" >&2; exit 1 ;; esac
REFUSED="$(field decision)"
[ -n "$REFUSED" ] || { echo "!! expected a decision id" >&2; exit 1; }
note "The refusal's audit record names the limit that refused it and what the purchase asked for:"
note "the run's own budget (hop 0), capability 0 of the token, the sum over amount."
step 0 'attenuo audit show --id "$REFUSED"'
expect 'refused by  hop 0 cap 0  sum amount: 10000 of 10000 used, the call asked for 3000'

say "8. The audit log has every step, and its hash chain checks out"
step 0 'attenuo audit tail -n 50'
expect 'reason=budget_exhausted'
expect 'outcome=decline'
step 0 'attenuo audit verify'
expect "audit chain OK: 22 entries verified"
note "One record in full: the approved purchase, with the approval it used and the budget it drew on."
note "Arguments are kept as a digest, not in clear; used_after is what the run had spent after it."
step 0 'attenuo audit show --id "$APPROVED" --json'
expect '"used_after": 6000'
expect '"by": "operator"'

say "What reached the payments server"
UPSTREAM_CALLS="$(grep -c 'tools/call' "$WORK/fake-mcp.log" || true)"
grep 'tools/call' "$WORK/fake-mcp.log" | sed 's/^/  /'
echo "  -> $UPSTREAM_CALLS purchases reached the payments server, 10000 cents in all."
echo "     The refused and the held purchases never left attenuo."
[ "$UPSTREAM_CALLS" = 5 ] || { echo "!! expected exactly 5 upstream calls" >&2; exit 1; }
