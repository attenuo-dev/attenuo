#!/usr/bin/env bash
# PgBouncer in front of the Postgres service of a CI job: one database in transaction mode
# and one in session mode, on port 6433, run as the runner's user with the package's own
# service stopped. Needs PGPASSWORD, RUNNER_TEMP and GITHUB_ENV, and writes the two URLs
# the tests read to GITHUB_ENV. Used by the Postgres jobs of .github/workflows/ci.yml.
set -euo pipefail

sudo apt-get update
sudo apt-get install -y --no-install-recommends pgbouncer
sudo systemctl stop pgbouncer || true
d="$RUNNER_TEMP/pgbouncer"
mkdir -p "$d"
printf '"attenuo" "%s"\n' "$PGPASSWORD" > "$d/userlist.txt"
chmod 600 "$d/userlist.txt"
{
  echo '[databases]'
  echo 'attenuo_tx = host=127.0.0.1 port=5432 dbname=attenuo_test pool_mode=transaction'
  echo 'attenuo_session = host=127.0.0.1 port=5432 dbname=attenuo_test pool_mode=session'
  echo '[pgbouncer]'
  echo 'listen_addr = 127.0.0.1'
  echo 'listen_port = 6433'
  echo 'auth_type = scram-sha-256'
  echo "auth_file = $d/userlist.txt"
  echo 'pool_mode = transaction'
  echo 'default_pool_size = 4'
  echo 'max_client_conn = 100'
  echo 'ignore_startup_parameters = extra_float_digits,options'
  echo 'unix_socket_dir ='
  echo "logfile = $d/pgbouncer.log"
  echo "pidfile = $d/pgbouncer.pid"
} > "$d/pgbouncer.ini"
pgbouncer -d "$d/pgbouncer.ini"
for _ in $(seq 1 50); do
  pg_isready -h 127.0.0.1 -p 6433 -d attenuo_tx -U attenuo && break
  sleep 0.2
done
echo "ATTENUO_TEST_PGBOUNCER_URL=postgres://attenuo@127.0.0.1:6433/attenuo_tx" >> "$GITHUB_ENV"
echo "ATTENUO_TEST_PGBOUNCER_SESSION_URL=postgres://attenuo@127.0.0.1:6433/attenuo_session" >> "$GITHUB_ENV"
