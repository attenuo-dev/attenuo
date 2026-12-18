#!/usr/bin/env bash
# Two attenuo nodes on one Postgres database, from config files, with the release binaries:
# the high-availability smoke test and failover measurement of plan PR 11
# (docs/guides/high-availability.md).
#
#   scripts/ha-smoke.sh                  the scenario, then 10 failovers by SIGTERM and 10 by
#                                        SIGKILL, with min / median / max
#   RUNS=3 scripts/ha-smoke.sh           fewer failovers of each kind
#   scripts/ha-smoke.sh --compose        the demo of deploy/compose-ha in containers instead:
#                                        the scenario, one failover by SIGTERM and one by
#                                        SIGKILL (needs the images attenuo:dev and attenuo:demo,
#                                        docker compose, openssl and sha256sum; the host's
#                                        `attenuo` CLI in $BIN). The coder's client secret is
#                                        made at run time and the nodes read a copy of
#                                        attenuo.toml with its digest filled in.
#
# What it does:
#   1. Makes the roles (the repository's roles.sql) and a fresh schema, sets passwords on the
#      logins, runs `attenuo store migrate` as attenuo_migrate, and starts a fake MCP server.
#   2. Starts node a, waits until it leads, then node b, a standby (GET /leaderz 503).
#   3. On the leader, with the CLI: a root token, a token exchange, a renewal (POST
#      /token/renew), an allowed and a denied call through the proxy, a revocation that
#      cuts the exchanged token off.
#   4. RUNS failovers by SIGTERM, then RUNS by SIGKILL: each time a root token is minted on
#      the leader, the leader gets the signal, and two times are measured: until the standby
#      serves (GET /admin/whoami, a leader-only route, answers 200) and until its GET
#      /leaderz answers 200 (later while the DPoP fence of a new leader holds, with [token]
#      dpop on, its default). The new leader then renews the token minted before (the lease
#      is in the database), and the old node, started again, answers 503 not_leader on the
#      same route.
#   5. `attenuo audit verify` on the leader, and GET /admin/cluster on both nodes: the roles,
#      the serving flag and the lease holder.
#
# Needs: a THROWAWAY Postgres cluster (scripts/pg-test-cluster.sh up <dir> prints the
# variables): ATTENUO_TEST_POSTGRES_URL (a superuser, no password in it), PGPASSWORD and
# ATTENUO_TEST_POSTGRES_THROWAWAY=1. It creates cluster-wide roles and sets their passwords,
# so never point it at a database you keep. Also psql, openssl, curl and python3, and the
# release binaries in $BIN (default target/release, or $CARGO_TARGET_DIR/release):
#
#   cargo build --release -p attenuo-server -p attenuo-cli \
#     --features attenuo-server/postgres,attenuo-cli/postgres
#   cargo build --release -p attenuo-proxy --features testing --example fake_mcp
#
# The timings are wall-clock times on the machine that runs it, from the signal, polled every
# 20 ms. They depend on [store] leader_ttl_seconds and leader_renew_ms, on [token] dpop and
# dpop_future_skew_seconds (all at their defaults here), and on the machine.
#
# Environment: RUNS (default 10), BIN, KEEP=1 (keep the work directory and the schema),
# HA_SMOKE_OUT (a file to write the timings to, as TSV).

set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUNS=${RUNS:-10}
BIN=${BIN:-${CARGO_TARGET_DIR:-$ROOT/target}/release}

say() { printf '\n== %s\n' "$*"; }
fail() {
    echo "FAIL: $*" >&2
    exit 1
}

# ---------------------------------------------------------------- --compose

# The demo of deploy/compose-ha: the release image, two nodes and Postgres in containers. One
# pass of the scenario, one failover by SIGTERM (`docker compose stop`) and one by SIGKILL.
compose_smoke() {
    command -v docker >/dev/null || fail "no docker"
    # Not local: the EXIT trap below runs after this function's scope may be gone.
    COMPOSE_DIR="$ROOT/deploy/compose-ha"
    local dir="$COMPOSE_DIR" a=http://127.0.0.1:8081 b=http://127.0.0.1:8082
    dc() { docker compose -f "$COMPOSE_DIR/docker-compose.yml" "$@"; }
    for t in dev demo; do
        docker image inspect "attenuo:$t" >/dev/null 2>&1 ||
            fail "no image attenuo:$t (docker build -t attenuo:dev . ; docker build --target demo -t attenuo:demo .)"
    done
    export POSTGRES_PASSWORD ATTENUO_PG_MIGRATE_PASSWORD ATTENUO_PG_RUNTIME_A_PASSWORD \
        ATTENUO_PG_RUNTIME_B_PASSWORD ATTENUO_ADMIN_TOKEN
    POSTGRES_PASSWORD=$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')
    ATTENUO_PG_MIGRATE_PASSWORD=$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')
    ATTENUO_PG_RUNTIME_A_PASSWORD=$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')
    ATTENUO_PG_RUNTIME_B_PASSWORD=$(od -An -tx1 -N16 /dev/urandom | tr -d ' \n')
    ATTENUO_ADMIN_TOKEN=$(od -An -tx1 -N32 /dev/urandom | tr -d ' \n')
    [ -e "$dir/issuer.pem" ] && fail "$dir/issuer.pem exists: remove it first"
    # The nodes listen off loopback, where the server refuses a client secret printed in this
    # repository: the coder's secret is made here and the nodes read a copy of attenuo.toml
    # with its SHA-256 in place of @CODER_SECRET_SHA256@ (ATTENUO_DEMO_CONFIG).
    export ATTENUO_DEMO_CONFIG
    RENDERED=$(mktemp -d)
    ATTENUO_DEMO_CONFIG="$RENDERED/attenuo.toml"
    compose_cleanup() {
        local rc=$?
        [ "$rc" -ne 0 ] && dc logs --no-color --tail 30 >&2 2>/dev/null
        dc down --volumes --remove-orphans >/dev/null 2>&1 || true
        rm -f "$COMPOSE_DIR/issuer.pem"
        rm -rf "$RENDERED"
        exit "$rc"
    }
    trap compose_cleanup EXIT INT TERM
    local coder_secret coder_sha
    coder_secret=$(od -An -tx1 -N24 /dev/urandom | tr -d ' \n')
    coder_sha=$(printf '%s' "$coder_secret" | sha256sum | cut -d' ' -f1)
    sed "s/@CODER_SECRET_SHA256@/$coder_sha/" "$dir/attenuo.toml" >"$ATTENUO_DEMO_CONFIG"
    grep -q "\"$coder_sha\"" "$ATTENUO_DEMO_CONFIG" || fail "attenuo.toml has no @CODER_SECRET_SHA256@"
    # The container's user must read it; it holds a digest only.
    chmod 755 "$RENDERED"
    chmod 644 "$ATTENUO_DEMO_CONFIG"
    openssl genpkey -algorithm ed25519 -out "$dir/issuer.pem" 2>/dev/null
    chmod 644 "$dir/issuer.pem"
    say "Start Postgres, the migration and both nodes"
    dc up --detach --wait --wait-timeout 180
    local st leader standby
    leads() { [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "$1/leaderz" || true)" = 200 ]; }
    wait_leader() { # <url> <seconds>
        local deadline=$((SECONDS + $2))
        until leads "$1"; do
            [ "$SECONDS" -lt "$deadline" ] || return 1
            sleep 0.05
        done
    }
    wait_leader "$a" 60 || wait_leader "$b" 5 || fail "no node leads"
    if leads "$a"; then leader=a; standby=b; else leader=b; standby=a; fi
    echo "attenuo-$leader leads, attenuo-$standby is a standby"
    url() { [ "$1" = a ] && echo "$a" || echo "$b"; }
    admin() { dc exec -T "attenuo-$1" attenuo --server http://127.0.0.1:9102 "${@:2}"; }

    say "Scenario on the leader"
    local out token lease coder
    out=$(admin "$leader" token root --subject alice --agent assistant --cap 'github:*')
    token=$(sed -n -E 's/^token +([^ ]+).*/\1/p' <<<"$out" | head -n1)
    lease=$(sed -n -E 's/^lease +([^ ]+).*/\1/p' <<<"$out" | head -n1)
    [ -n "$token" ] && [ -n "$lease" ] || fail "no root token: $out"
    out=$(printf '%s\n' "$coder_secret" | ATTENUO_TOKEN="$token" "$BIN/attenuo" --server "$(url "$leader")" \
        token exchange --actor coder --client-secret-stdin --cap github:read_file)
    coder=$(sed -n -E 's/^token +([^ ]+).*/\1/p' <<<"$out" | head -n1)
    [ -n "$coder" ] || fail "no exchanged token"
    st=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "authorization: Bearer $coder" "$(url "$leader")/token/renew")
    [ "$st" = 200 ] || fail "renewal answered $st"
    printf '%s\n' "$coder" | "$BIN/attenuo" --server "$(url "$leader")" call --token - --upstream github \
        --tool read_file --arg repo=alice/public-docs --arg path=README.md >/dev/null || fail "the allowed call failed"
    echo "issued, exchanged, renewed, called through the proxy"

    for sig in SIGTERM SIGKILL; do
        say "Failover by $sig"
        local t0 t1
        t0=$(date +%s%N)
        if [ "$sig" = SIGTERM ]; then dc stop "attenuo-$leader" >/dev/null 2>&1 & else dc kill -s SIGKILL "attenuo-$leader" >/dev/null; fi
        wait_leader "$(url "$standby")" 90 || fail "attenuo-$standby never took over"
        t1=$(date +%s%N)
        wait
        echo "attenuo-$standby leads $(((t1 - t0) / 1000000)) ms after the $sig (GET /leaderz 200; one run, in containers)"
        st=$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "authorization: Bearer $coder" "$(url "$standby")/token/renew")
        [ "$st" = 200 ] || fail "the new leader answered $st to the renewal"
        dc start "attenuo-$leader" >/dev/null
        local deadline=$((SECONDS + 60))
        until [ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "$(url "$leader")/healthz" || true)" = 200 ]; do
            [ "$SECONDS" -lt "$deadline" ] || fail "attenuo-$leader did not come back"
            sleep 0.1
        done
        out=$(curl -s -w '\n%{http_code}' -X POST -H "authorization: Bearer $coder" "$(url "$leader")/token/renew")
        [ "$(tail -n1 <<<"$out")" = 503 ] && grep -q '"not_leader"' <<<"$out" ||
            fail "the old node did not answer 503 not_leader: $out"
        echo "renewal: 200 on the new leader, 503 not_leader on the old node"
        local t=$leader
        leader=$standby
        standby=$t
    done

    say "Audit chain and cluster state"
    out=$(admin "$leader" audit verify)
    printf '%s\n' "$out"
    grep -q "audit chain OK" <<<"$out" || fail "audit verify: $out"
    out=$(dc exec -T "attenuo-$leader" attenuo --server http://127.0.0.1:8080 health --ready 2>&1) ||
        fail "the leader is not ready: $out"
    say "compose ha smoke test passed"
}

if [ "${1:-}" = "--compose" ]; then
    BIN=${BIN:-${CARGO_TARGET_DIR:-$ROOT/target}/release}
    [ -x "$BIN/attenuo" ] || fail "missing $BIN/attenuo (the CLI, run from the host)"
    compose_smoke
    exit 0
fi

for b in attenuo-server attenuo examples/fake_mcp; do
    [ -x "$BIN/$b" ] || fail "missing $BIN/$b (see the build commands at the top of this script)"
done
[ "${ATTENUO_TEST_POSTGRES_THROWAWAY:-}" = 1 ] ||
    fail "set ATTENUO_TEST_POSTGRES_THROWAWAY=1: this script makes cluster-wide roles"
[ -n "${ATTENUO_TEST_POSTGRES_URL:-}" ] || fail "set ATTENUO_TEST_POSTGRES_URL"
[ -n "${PGPASSWORD:-}" ] || fail "set PGPASSWORD"
if [ -z "${PG_BIN:-}" ]; then
    PG_BIN=$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -V | tail -1 || true)
fi
PSQL=$(command -v psql || echo "$PG_BIN/psql")
[ -x "$PSQL" ] || fail "no psql"

# host, port and database of the superuser URL
read -r PGHOST_ PGPORT_ PGDB_ < <(python3 -I -c '
import sys, urllib.parse as u
p = u.urlparse(sys.argv[1])
print(p.hostname, p.port or 5432, p.path.lstrip("/"))' "$ATTENUO_TEST_POSTGRES_URL")
SUPER_USER=$(python3 -I -c 'import sys, urllib.parse as u; print(u.urlparse(sys.argv[1]).username)' \
    "$ATTENUO_TEST_POSTGRES_URL")
db_url() { echo "postgres://$1@$PGHOST_:$PGPORT_/$PGDB_"; }
sql() { "$PSQL" -X -q -v ON_ERROR_STOP=1 -h "$PGHOST_" -p "$PGPORT_" -U "$SUPER_USER" -d "$PGDB_" "$@"; }

WORK=$(mktemp -d)
chmod 700 "$WORK"
SCHEMA="ha_smoke_$(od -An -tx1 -N4 /dev/urandom | tr -d ' \n')"
PIDS=()
declare -A NODE_PID

cleanup() {
    local rc=$?
    for p in "${NODE_PID[@]}" "${PIDS[@]}"; do
        kill -TERM "$p" 2>/dev/null || true
    done
    wait 2>/dev/null || true
    if [ "$rc" -ne 0 ]; then
        for n in a b; do
            [ -f "$WORK/$n.log" ] && { echo "---- node $n log (tail)" >&2; tail -n 30 "$WORK/$n.log" >&2; }
        done
    fi
    if [ "${KEEP:-0}" != 1 ]; then
        sql -c "DROP SCHEMA IF EXISTS $SCHEMA CASCADE" >/dev/null 2>&1 || true
        rm -rf "$WORK"
    else
        echo "kept: $WORK and schema $SCHEMA" >&2
    fi
    exit "$rc"
}
trap cleanup EXIT INT TERM

rand() { od -An -tx1 -N24 /dev/urandom | tr -d ' \n'; }
free_port() { python3 -I -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'; }

# ---------------------------------------------------------------- database

say "Roles, schema $SCHEMA and migration"
sed "s/^\(    schema_name text := \)'attenuo';/\1'$SCHEMA';/" \
    "$ROOT/crates/attenuo-audit/src/postgres/roles.sql" >"$WORK/roles.sql"
grep -q "schema_name text := '$SCHEMA';" "$WORK/roles.sql" || fail "could not name the schema in roles.sql"
sql -f "$WORK/roles.sql" >/dev/null
for login in attenuo_migrate attenuo_runtime_a attenuo_runtime_b attenuo_prune_smoke; do
    pw=$(rand)
    printf '%s' "$pw" >"$WORK/$login.pw"
    chmod 600 "$WORK/$login.pw"
    if [ "$login" = attenuo_prune_smoke ]; then
        sql -c "DO \$\$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'attenuo_prune_smoke') \
                THEN CREATE ROLE attenuo_prune_smoke LOGIN IN ROLE attenuo_prune; END IF; END \$\$" >/dev/null
    fi
    sql -c "ALTER ROLE $login PASSWORD '$pw'" >/dev/null
done
"$BIN/attenuo" store migrate --url "$(db_url attenuo_migrate)" --schema "$SCHEMA" \
    --password-file "$WORK/attenuo_migrate.pw"

# ---------------------------------------------------------------- files

say "Fake MCP server and the two nodes' files"
"$BIN/examples/fake_mcp" --port 0 >"$WORK/fake.log" 2>"$WORK/fake.err" &
PIDS+=($!)
for _ in $(seq 1 100); do
    UPSTREAM=$(sed -n 's/^listening on \(http:[^ ]*\).*/\1/p' "$WORK/fake.log" | head -n1)
    [ -n "$UPSTREAM" ] && break
    sleep 0.05
done
[ -n "${UPSTREAM:-}" ] || fail "the fake MCP server did not start"
echo "upstream $UPSTREAM"

openssl genpkey -algorithm ed25519 -out "$WORK/issuer.pem" 2>/dev/null
chmod 600 "$WORK/issuer.pem"
cp "$ROOT/examples/github-leak-demo/policy.cedar" "$WORK/policy.cedar"
CODER_SECRET=$(rand)
CODER_SHA=$(printf '%s' "$CODER_SECRET" | sha256sum | cut -d' ' -f1)
ATTENUO_ADMIN_TOKEN=$(rand)$(rand)
export ATTENUO_ADMIN_TOKEN

declare -A PORT URL
for n in a b; do
    PORT[$n]=$(free_port)
    URL[$n]="http://127.0.0.1:${PORT[$n]}"
    login=attenuo_runtime_$n
    cat >"$WORK/$n.toml" <<EOF
[server]
listen = "127.0.0.1:${PORT[$n]}"

[issuer]
issuer = "https://attenuo.ha-smoke.test"
audience = "attenuo"
private_key_pem_path = "$WORK/issuer.pem"

[policy]
policies_path = "$WORK/policy.cedar"

[policy.catalog.github.read_file]
readonly = true
inputs = { repo = "string", path = "string" }

[policy.catalog.github.create_issue]
inputs = { repo = "string", title = "string" }

[policy.catalog.github.delete_repo]
sensitive = true
inputs = { repo = "string" }

[approvals]
client_id = "ha-smoke"

[[upstreams]]
name = "github"
url = "$UPSTREAM"

[[agents]]
id = "coder"
secret_sha256 = "$CODER_SHA"

[dev]
allow_root_mint = true

[store]
backend = "postgres"
url = "$(db_url "$login")"
schema = "$SCHEMA"
password_file = "$WORK/$login.pw"
tls = "disable"
replication = "storage"
rollback_reference = "none_attested"
node_name = "node-$n"
prune_url = "$(db_url attenuo_prune_smoke)"
prune_password_file = "$WORK/attenuo_prune_smoke.pw"
EOF
done

start_node() {
    local n=$1
    "$BIN/attenuo-server" --config "$WORK/$n.toml" >>"$WORK/$n.log" 2>&1 &
    NODE_PID[$n]=$!
}

status_of() { curl -s -o /dev/null -w '%{http_code}' --max-time 2 "$1" || true; }

# wait_for <url> <status> <seconds>
wait_for() {
    local deadline=$((SECONDS + $3))
    while [ "$SECONDS" -lt "$deadline" ]; do
        [ "$(status_of "$1")" = "$2" ] && return 0
        sleep 0.05
    done
    return 1
}

cli() { "$BIN/attenuo" --server "$1" "${@:2}"; }
field() { sed -n -E "s/^$1 +([^ ]+).*/\1/p" <<<"$2" | head -n1; }

mint_root() { # <node url> -> "token lease"
    local out
    out=$(cli "$1" token root --subject alice --agent assistant --cap 'github:*') || return 1
    echo "$(field token "$out") $(field lease "$out")"
}

renew() { # <node url> <token>: sets RENEW_CODE and RENEWED (the body)
    local out
    out=$(curl -s -w '\n%{http_code}' --max-time 5 -X POST -H "authorization: Bearer $2" "$1/token/renew") || true
    RENEW_CODE=$(tail -n1 <<<"$out")
    RENEWED=$(sed '$d' <<<"$out")
}

# ---------------------------------------------------------------- start

say "Start node a, then node b"
start_node a
wait_for "${URL[a]}/leaderz" 200 60 || fail "node a never led"
echo "node a leads"
start_node b
wait_for "${URL[b]}/healthz" 200 60 || fail "node b never started"
[ "$(status_of "${URL[b]}/leaderz")" = 503 ] || fail "node b is not a standby"
echo "node b is a standby"
grep -q "experimental" "$WORK/a.log" || fail "no experimental line in node a's log"

say "Scenario on the leader (node a)"
L=${URL[a]}
read -r ROOT_TOKEN ROOT_LEASE < <(mint_root "$L")
[ -n "$ROOT_TOKEN" ] && [ -n "$ROOT_LEASE" ] || fail "no root token"
echo "root lease $ROOT_LEASE"
out=$(printf '%s\n' "$CODER_SECRET" | ATTENUO_TOKEN="$ROOT_TOKEN" cli "$L" token exchange \
    --actor coder --client-secret-stdin --cap github:read_file)
CODER=$(field token "$out")
[ -n "$CODER" ] || fail "no exchanged token"
renew "$L" "$CODER"
[ "$RENEW_CODE" = 200 ] || fail "renewal refused: $RENEW_CODE $RENEWED"
echo "renewed the exchanged token's lease"
printf '%s\n' "$CODER" | cli "$L" call --token - --upstream github --tool read_file \
    --arg repo=alice/public-docs --arg path=README.md >/dev/null || fail "the allowed call failed"
echo "allowed call through the proxy"
rc=0
printf '%s\n' "$CODER" | cli "$L" call --token - --upstream github --tool read_file \
    --arg repo=alice/private-salaries --arg path=2025.csv >/dev/null 2>&1 || rc=$?
[ "$rc" = 2 ] || fail "the denied call exited $rc, not 2"
echo "denied call refused by the policy"
cli "$L" lease revoke "$ROOT_LEASE" --reason "ha smoke" >/dev/null
rc=0
printf '%s\n' "$CODER" | cli "$L" call --token - --upstream github --tool read_file \
    --arg repo=alice/public-docs --arg path=README.md >/dev/null 2>&1 || rc=$?
[ "$rc" = 2 ] || fail "a call with a revoked chain exited $rc, not 2"
echo "revoked: the exchanged token is cut off"

# ---------------------------------------------------------------- failovers

leader=a
standby=b
declare -A SERVE LEADERZ
whoami() { curl -s -o /dev/null -w '%{http_code}' --max-time 2 \
    -H "authorization: Bearer $ATTENUO_ADMIN_TOKEN" "$1/admin/whoami" || true; }
failover() { # <signal> <run>
    local sig=$1 run=$2 t0 t1 t2 serve ms token lease
    read -r token lease < <(mint_root "${URL[$leader]}")
    [ -n "$lease" ] || fail "$sig run $run: no root token from node $leader"
    t0=$(date +%s%N)
    kill "-$sig" "${NODE_PID[$leader]}"
    local deadline=$((SECONDS + 90))
    # Serving: a leader-only route answers.
    until [ "$(whoami "${URL[$standby]}")" = 200 ]; do
        [ "$SECONDS" -lt "$deadline" ] || fail "$sig run $run: node $standby never served"
        sleep 0.02
    done
    t1=$(date +%s%N)
    # Routable: GET /leaderz 200 (later than serving while the DPoP fence holds).
    until [ "$(status_of "${URL[$standby]}/leaderz")" = 200 ]; do
        [ "$SECONDS" -lt "$deadline" ] || fail "$sig run $run: node $standby never answered /leaderz 200"
        sleep 0.02
    done
    t2=$(date +%s%N)
    serve=$(((t1 - t0) / 1000000))
    ms=$(((t2 - t0) / 1000000))
    SERVE[$sig]+="$serve "
    LEADERZ[$sig]+="$ms "
    wait "${NODE_PID[$leader]}" 2>/dev/null || true
    # The new leader renews a lease the old one issued: it is in the database.
    renew "${URL[$standby]}" "$token"
    [ "$RENEW_CODE" = 200 ] || fail "$sig run $run: the new leader refused the renewal: $RENEW_CODE $RENEWED"
    # The old node comes back as a standby and answers 503 not_leader on the same route.
    start_node "$leader"
    wait_for "${URL[$leader]}/healthz" 200 60 || fail "$sig run $run: node $leader did not start again"
    renew "${URL[$leader]}" "$token"
    [ "$RENEW_CODE" = 503 ] || fail "$sig run $run: the old node answered $RENEW_CODE: $RENEWED"
    grep -q '"not_leader"' <<<"$RENEWED" || fail "$sig run $run: no not_leader from the old node: $RENEWED"
    printf '%-4s run %2d: node %s -> node %s serving after %5d ms, /leaderz 200 after %5d ms; renewal 200 on the new leader, 503 not_leader on the old\n' \
        "$sig" "$run" "$leader" "$standby" "$serve" "$ms"
    local t=$leader
    leader=$standby
    standby=$t
}

for sig in TERM KILL; do
    say "$RUNS failovers by SIG$sig"
    for run in $(seq 1 "$RUNS"); do
        failover "$sig" "$run"
    done
done

stats() {
    tr ' ' '\n' <<<"$1" | grep . | sort -n | awk '
        { v[NR] = $1 }
        END {
            if (NR % 2) m = v[(NR + 1) / 2]; else m = (v[NR / 2] + v[NR / 2 + 1]) / 2
            printf "n=%d min=%d median=%d max=%d (ms)\n", NR, v[1], m, v[NR]
        }'
}

say "Failover times on this machine, from the signal"
echo "SIGTERM, until the new leader serves:      $(stats "${SERVE[TERM]}")"
echo "SIGTERM, until its GET /leaderz is 200:    $(stats "${LEADERZ[TERM]}")"
echo "SIGKILL, until the new leader serves:      $(stats "${SERVE[KILL]}")"
echo "SIGKILL, until its GET /leaderz is 200:    $(stats "${LEADERZ[KILL]}")"
if [ -n "${HA_SMOKE_OUT:-}" ]; then
    {
        printf 'signal\tserving_ms\tleaderz_ms\n'
        for sig in TERM KILL; do
            read -r -a a <<<"${SERVE[$sig]}"
            read -r -a b <<<"${LEADERZ[$sig]}"
            for i in "${!a[@]}"; do printf 'SIG%s\t%s\t%s\n' "$sig" "${a[$i]}" "${b[$i]}"; done
        done
    } >"$HA_SMOKE_OUT"
fi

# ---------------------------------------------------------------- end state

say "Audit chain and cluster state"
cli "${URL[$leader]}" audit verify
cluster() { curl -s --max-time 5 -H "authorization: Bearer $ATTENUO_ADMIN_TOKEN" "$1/admin/cluster"; }
cluster "${URL[$leader]}" >"$WORK/cluster-leader.json"
cluster "${URL[$standby]}" >"$WORK/cluster-standby.json"
python3 -I - "$WORK/cluster-leader.json" "$WORK/cluster-standby.json" <<'EOF'
import json, sys
lead = json.load(open(sys.argv[1]))
stand = json.load(open(sys.argv[2]))
def check(ok, what):
    if not ok:
        sys.exit(f"FAIL: {what}")
check(lead["single_node"] is False, "the leader says single_node")
check(lead["node"]["role"] == "leader" and lead["node"]["serving"], f"leader's node: {lead['node']}")
check(stand["node"]["role"] == "standby" and not stand["node"]["serving"], f"standby's node: {stand['node']}")
check(lead["lease"]["holder"] == lead["node"]["id"], f"lease holder {lead['lease']['holder']} is not {lead['node']['id']}")
check(lead["lease"]["epoch"] == lead["node"]["epoch"], "the lease's epoch is not the leader's")
check(not lead["drift"] and not stand["drift"], f"drift: {lead['drift']} {stand['drift']}")
check(lead["replication"]["mode"] == "storage", f"replication: {lead['replication']}")
print(f"leader {lead['node']['id']} at epoch {lead['node']['epoch']}, standby {stand['node']['id']}; "
      f"no drift; replication {lead['replication']['mode']}")
EOF

say "ha smoke test passed"
