#!/usr/bin/env bash
# A logical backup on the experimental Postgres store. Run as a non-root user.
# Uses only the temporary cluster it starts. See docs/guides/backup-restore.md.
set -euo pipefail
umask 077
cd "$(dirname "${BASH_SOURCE[0]}")/.."
if (( EUID == 0 )); then echo 'Run as a non-root user' >&2; exit 1; fi
if [[ -z ${BIN_DIR:-} ]]; then
  cargo build --locked -p attenuo-server -p attenuo-cli --features attenuo-server/postgres,attenuo-cli/postgres
  BIN_DIR="$(cargo metadata --no-deps --format-version 1 | jq -r .target_directory)/debug"
fi
cli() { "$BIN_DIR/attenuo" "$@"; }
# Keep libpq and the CLI off any configured services, including PGHOSTADDR.
pg_bin=${PG_BIN:-$(pg_config --bindir)}
[[ -x $pg_bin/initdb ]] || { echo 'Set PG_BIN to the Postgres server bin directory' >&2; exit 1; }
for var in ${!PG@} ${!ATTENUO_@}; do unset "$var"; done
export PG_BIN="$pg_bin" PATH="$pg_bin:$PATH" NO_PROXY=127.0.0.1 no_proxy=127.0.0.1
work=$(mktemp -d /tmp/attenuo-pg-restore.XXXXXXXX)
server=
stop() {
  if [[ -n $server ]]; then
    kill -TERM "$server" 2>/dev/null || true
    wait "$server" || true
    server=
  fi
}
cleanup() {
  stop
  scripts/pg-test-cluster.sh down "$work/cluster"
  rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
scripts/pg-test-cluster.sh up "$work/cluster" >/dev/null
# shellcheck disable=SC1091
source "$work/cluster/env"
addr=${ATTENUO_TEST_POSTGRES_URL#*@}
addr=${addr%/*}
export PGSSLMODE=verify-full PGSSLROOTCERT="$ATTENUO_TEST_POSTGRES_TLS_CA"
psql -X -v ON_ERROR_STOP=1 "$ATTENUO_TEST_POSTGRES_URL" -q -f crates/attenuo-audit/src/postgres/roles.sql
owner_pw=$(openssl rand -hex 24)
runtime_pw=$(openssl rand -hex 24)
psql -X -v ON_ERROR_STOP=1 "$ATTENUO_TEST_POSTGRES_URL" -q <<SQL
ALTER ROLE attenuo_migrate PASSWORD '$owner_pw';
ALTER ROLE attenuo_runtime_a PASSWORD '$runtime_pw';
CREATE DATABASE restored;
GRANT CREATE ON DATABASE restored TO attenuo_migrate;
SQL
backup_pw=$PGPASSWORD
export PGPASSWORD="$owner_pw"
source_url="postgres://attenuo_migrate@$addr/attenuo_test"
restore_url="postgres://attenuo_migrate@$addr/restored"
cli store migrate --url "$source_url" --ca-file "$PGSSLROOTCERT" --password-env PGPASSWORD
openssl genpkey -algorithm ED25519 -out "$work/issuer.pem"
cp config/policies/default.cedar "$work/policy.cedar"
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
export ATTENUO_SERVER="http://127.0.0.1:$port"
ATTENUO_ADMIN_TOKEN=$(openssl rand -hex 32)
export ATTENUO_ADMIN_TOKEN
start() {
  cat >"$work/server.toml" <<EOF
[server]
listen = "127.0.0.1:$port"
[issuer]
private_key_pem_path = "$work/issuer.pem"
[policy]
policies_path = "$work/policy.cedar"
[policy.catalog.github.read_file]
readonly = true
inputs = { repo = "string", path = "string" }
[policy.catalog.github.create_issue]
inputs = { repo = "string", title = "string" }
[policy.catalog.github.delete_repo]
sensitive = true
inputs = { repo = "string" }
[[root_grants]]
issuer = "https://idp.example"
agent = "planner"
capabilities = ["github:*"]
[dev]
allow_root_mint = true
[store]
backend = "postgres"
url = "postgres://attenuo_runtime_a@$addr/$1"
password_env = "PGPASSWORD"
tls = "verify-full"
tls_ca_file = "$PGSSLROOTCERT"
replication = "storage"
rollback_reference = "none_attested"
EOF
  PGPASSWORD="$runtime_pw" "$BIN_DIR/attenuo-server" --config "$work/server.toml" >"$work/server.log" 2>&1 &
  server=$!
  for _ in $(seq 1 900); do
    kill -0 "$server" 2>/dev/null || break
    curl -qfs --max-time 2 --noproxy '*' "$ATTENUO_SERVER/leaderz" >/dev/null && return
    sleep 0.1
  done
  tail -20 "$work/server.log" >&2
  exit 1
}

mint() { cli --json token root --subject "$1" --agent planner --cap 'github:*' | jq -er .lease; }
active() {
  curl -qfsS --noproxy '*' -H "Authorization: Bearer $ATTENUO_ADMIN_TOKEN" "$ATTENUO_SERVER/admin/leases/$1" |
    jq -e --argjson want "$2" '.active == $want' >/dev/null
}
# As the fixture administrator, whom row security does not hold: the rows of every tenant.
admin_sql() { PGPASSWORD="$backup_pw" psql -X -v ON_ERROR_STOP=1 "postgres://attenuo@$addr/$1" -qtAc "$2"; }
sign_ins() { [[ $(admin_sql "$1" 'SELECT count(*) FROM attenuo.user_connections') == "$2" ]]; }
restore_records() {
  [[ $(admin_sql "$1" "SELECT count(*) FROM attenuo.audit WHERE tool = 'admin.store.restored' AND reason = 'restored_sign_ins_ended'") == "$2" ]]
}
# No server stores a sign-in yet, so the rows are put there by hand. Their sealed values open under
# no key.
put_sign_ins() {
  admin_sql "$1" "INSERT INTO attenuo.user_connections (tenant, id, provider, user_tag, user_info,
      credential, state, version, created_at, updated_at)
    SELECT t, lpad(n::text, 32, '0'), 'github', 't1:' || lpad(n::text, 32, '0'), '{\"ct\":\"AA\"}',
      '{\"ct\":\"AB\"}', 'connected', 1, '2026-12-10T00:00:00Z', '2026-12-10T00:00:00Z'
    FROM (VALUES ('default', 1), ('acme', 2), ('acme', 3)) AS v(t, n)"
}
kid() { curl -qfsS --noproxy '*' "$ATTENUO_SERVER/.well-known/jwks.json" | jq -er '.keys[0].kid'; }
start attenuo_test
before=$(kid)
alice=$(mint alice)
bob=$(mint bob)
cli lease revoke "$alice" --reason 'before dump'
active "$alice" false
active "$bob" true
put_sign_ins attenuo_test
entries=$(cli --json audit verify | jq -er 'select(.ok and .entries > 0) | .entries')
# The owner is subject to forced row security. Use the fixture administrator for the dump only.
PGPASSWORD="$backup_pw" pg_dump --format=custom --schema=attenuo --file="$work/store.dump" "$ATTENUO_TEST_POSTGRES_URL"
cli lease revoke "$bob" --reason 'after dump'
active "$bob" false
# The same database at the next start: the sign-ins stay.
stop
start attenuo_test
sign_ins attenuo_test 3
restore_records attenuo_test 0
stop

pg_restore --exit-on-error --single-transaction --no-owner --dbname="$restore_url" "$work/store.dump"
# A schema dump does not carry database-wide grants (including the ban on TEMP).
PGPASSWORD="$backup_pw" psql -X -v ON_ERROR_STOP=1 "postgres://attenuo@$addr/restored" -q <<SQL
REVOKE CREATE ON DATABASE restored FROM attenuo_migrate;
\i crates/attenuo-audit/src/postgres/roles.sql
SQL
sign_ins restored 3
start restored
# The first leader ended the sign-ins of the dump, and said so.
sign_ins restored 0
restore_records restored 1
grep -q 'NO lease was revoked' "$work/server.log"
[[ $(kid) == "$before" ]] || { echo "Issuer key changed" >&2; exit 1; }
cli --json audit verify | jq -e --argjson n "$entries" '.ok and .entries >= $n'
active "$alice" false
# The post-dump revocation is absent. Reapply it before allowing any clients.
active "$bob" true
cli lease revoke "$bob" --reason 'reapply after restore'
active "$bob" false
# The second database is now the place of its sign-ins: new ones stay.
stop
put_sign_ins restored
start restored
sign_ins restored 3
restore_records restored 1
cli --json audit verify | jq -e '.ok'
echo 'Postgres restore, lease states, sign-ins at tools and audit verification passed'
