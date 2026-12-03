#!/usr/bin/env bash
# A throwaway Postgres primary with a streaming standby, on 127.0.0.1, for the tests that
# need a real standby or a real failover (crates/attenuo-audit/tests/postgres_standby.rs and
# crates/attenuo-audit/tests/postgres_failover.rs). Never point it at a database you keep.
#
#   scripts/pg-test-cluster.sh up <dir>     make <dir>, start both, print the test variables
#   scripts/pg-test-cluster.sh down <dir>   stop both and delete <dir>
#
# The variables it prints (source them, then run the tests):
#   ATTENUO_TEST_POSTGRES_URL           the primary, superuser `attenuo`, no password in it
#   PGPASSWORD                          the generated password
#   ATTENUO_TEST_POSTGRES_STANDBY_URL   the standby (application_name s1)
#   ATTENUO_TEST_POSTGRES_CTL           <dir>/ctl.sh: stop, start, kill, promote and rebuild
#   ATTENUO_TEST_POSTGRES_TLS_CA        the CA of the server certificates (TLS is on)
#   ATTENUO_TEST_POSTGRES_THROWAWAY=1   the cluster is made for the tests
#
# Postgres refuses to run as root: when run as root, the servers run as $PG_TEST_OS_USER
# (default `claude`, or `postgres`). Needs initdb, pg_ctl and pg_basebackup on PATH or in
# $PG_BIN (default: the newest /usr/lib/postgresql/*/bin), and openssl.
set -euo pipefail

cmd=${1:-}
dir=${2:-}
if [[ -z "$cmd" || -z "$dir" ]]; then
  echo "usage: $0 up|down <dir>" >&2
  exit 2
fi

if [[ -z "${PG_BIN:-}" ]]; then
  PG_BIN=$(ls -d /usr/lib/postgresql/*/bin 2>/dev/null | sort -V | tail -1 || true)
fi
pgbin() {
  if [[ -n "$PG_BIN" ]]; then echo "$PG_BIN/$1"; else command -v "$1"; fi
}

as_owner() {
  if [[ $(id -u) -eq 0 ]]; then
    runuser -u "${PG_TEST_OS_USER:-claude}" -- "$@"
  else
    "$@"
  fi
}

free_port() {
  python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])'
}

if [[ "$cmd" == "down" ]]; then
  if [[ -x "$dir/ctl.sh" ]]; then
    "$dir/ctl.sh" stop primary || true
    "$dir/ctl.sh" stop standby || true
  fi
  rm -rf "$dir"
  exit 0
fi

if [[ "$cmd" != "up" ]]; then
  echo "unknown command: $cmd" >&2
  exit 2
fi
if [[ -e "$dir" ]]; then
  echo "$dir exists; run down first" >&2
  exit 2
fi

mkdir -p "$dir"
dir=$(cd "$dir" && pwd)
if [[ $(id -u) -eq 0 ]]; then
  chown "${PG_TEST_OS_USER:-claude}" "$dir"
fi
password=$(openssl rand -hex 24)
p1=$(free_port)
p2=$(free_port)
while [[ "$p2" == "$p1" ]]; do p2=$(free_port); done

# The server certificates: one CA, one certificate for 127.0.0.1 and localhost.
as_owner bash -c "
  set -e
  cd '$dir'
  umask 077
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj '/CN=attenuo test CA' \
    -keyout ca.key -out ca.crt >/dev/null 2>&1
  openssl req -newkey rsa:2048 -nodes -subj '/CN=localhost' \
    -keyout server.key -out server.csr >/dev/null 2>&1
  printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\n' > san.ext
  openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 2 \
    -extfile san.ext -out server.crt >/dev/null 2>&1
  chmod 644 ca.crt
"

# ctl.sh <stop|start|kill|promote|wait> <primary|standby>, and ctl.sh rebuild: the tests
# call it to stop, kill, start or promote a server, and to make the pair again after a
# promotion left the old primary behind.
cat > "$dir/ctl.sh" <<CTL
#!/usr/bin/env bash
set -euo pipefail
dir='$dir'
pgctl='$(pgbin pg_ctl)'
run() {
  if [[ \$(id -u) -eq 0 ]]; then runuser -u '${PG_TEST_OS_USER:-claude}' -- "\$@"; else "\$@"; fi
}
data() { case "\$1" in primary) echo "\$dir/primary";; standby) echo "\$dir/standby";; *) echo "unknown server \$1" >&2; exit 2;; esac; }
case "\$1" in
  stop) run "\$pgctl" -D "\$(data "\$2")" -m fast -w stop >/dev/null ;;
  kill) run "\$pgctl" -D "\$(data "\$2")" -m immediate -w stop >/dev/null ;;
  start) run "\$pgctl" -D "\$(data "\$2")" -l "\$(data "\$2").log" -w start >/dev/null ;;
  promote) run "\$pgctl" -D "\$(data "\$2")" -w promote >/dev/null ;;
  rebuild) "\$dir/build.sh" ;;
  *) echo "usage: ctl.sh stop|kill|start|promote <primary|standby> | rebuild" >&2; exit 2 ;;
esac
CTL

# build.sh makes both servers from nothing (initdb, then pg_basebackup), stopping any that
# run; ctl.sh rebuild calls it.
cat > "$dir/build.sh" <<BUILD
#!/usr/bin/env bash
set -euo pipefail
dir='$dir'
run() {
  if [[ \$(id -u) -eq 0 ]]; then runuser -u '${PG_TEST_OS_USER:-claude}' -- "\$@"; else "\$@"; fi
}
for s in primary standby; do
  if [[ -f "\$dir/\$s/postmaster.pid" ]]; then
    run '$(pgbin pg_ctl)' -D "\$dir/\$s" -m immediate -w stop >/dev/null 2>&1 || true
  fi
done
rm -rf "\$dir/primary" "\$dir/standby"
printf '%s\n' '$password' > "\$dir/pw"
chmod 600 "\$dir/pw"
if [[ \$(id -u) -eq 0 ]]; then chown '${PG_TEST_OS_USER:-claude}' "\$dir/pw"; fi
run '$(pgbin initdb)' -D "\$dir/primary" -U attenuo --auth=scram-sha-256 --pwfile="\$dir/pw" \
  -E UTF8 --locale=C.UTF-8 >/dev/null
cat >> "\$dir/primary/postgresql.conf" <<CONF
listen_addresses = '127.0.0.1'
port = $p1
unix_socket_directories = '\$dir'
wal_level = replica
max_wal_senders = 4
hot_standby = on
ssl = on
ssl_cert_file = '\$dir/server.crt'
ssl_key_file = '\$dir/server.key'
ssl_ca_file = '\$dir/ca.crt'
fsync = off
CONF
cat > "\$dir/primary/pg_hba.conf" <<HBA
local all all scram-sha-256
host all all 127.0.0.1/32 scram-sha-256
host replication attenuo 127.0.0.1/32 scram-sha-256
HBA
run '$(pgbin pg_ctl)' -D "\$dir/primary" -l "\$dir/primary.log" -w start >/dev/null
run env PGPASSWORD='$password' '$(pgbin pg_basebackup)' -h 127.0.0.1 -p $p1 -U attenuo \
  -D "\$dir/standby" -R -X stream >/dev/null
sed -i "s/^port = .*/port = $p2/" "\$dir/standby/postgresql.conf"
# The standby names itself s1, so synchronous_standby_names can name it.
sed -i "s/^primary_conninfo = '/primary_conninfo = 'application_name=s1 /" \
  "\$dir/standby/postgresql.auto.conf"
run '$(pgbin pg_ctl)' -D "\$dir/standby" -l "\$dir/standby.log" -w start >/dev/null
run env PGPASSWORD='$password' '$(pgbin psql)' -h 127.0.0.1 -p $p1 -U attenuo -d postgres \
  -qAt -c "CREATE DATABASE attenuo_test" >/dev/null
# Wait until the standby streams.
for _ in \$(seq 1 300); do
  n=\$(run env PGPASSWORD='$password' '$(pgbin psql)' -h 127.0.0.1 -p $p1 -U attenuo -d postgres \
    -qAt -c "SELECT count(*) FROM pg_stat_replication WHERE application_name = 's1' AND state = 'streaming'")
  [[ "\$n" == "1" ]] && exit 0
  sleep 0.1
done
echo "the standby did not stream" >&2
exit 1
BUILD
chmod 755 "$dir/ctl.sh" "$dir/build.sh"
"$dir/build.sh"

cat > "$dir/env" <<ENV
export ATTENUO_TEST_POSTGRES_URL=postgres://attenuo@127.0.0.1:$p1/attenuo_test
export ATTENUO_TEST_POSTGRES_STANDBY_URL=postgres://attenuo@127.0.0.1:$p2/attenuo_test
export ATTENUO_TEST_POSTGRES_STANDBY_NAME=s1
export ATTENUO_TEST_POSTGRES_CTL=$dir/ctl.sh
export ATTENUO_TEST_POSTGRES_TLS_CA=$dir/ca.crt
export ATTENUO_TEST_POSTGRES_THROWAWAY=1
export PGPASSWORD=$password
ENV
cat "$dir/env"
