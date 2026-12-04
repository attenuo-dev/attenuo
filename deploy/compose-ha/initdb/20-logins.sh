#!/bin/sh
# DEMO ONLY: DO NOT COPY INTO PRODUCTION. This file runs a two-node demo on one machine,
# with passwords from the shell, plain-text Postgres, a single database server and no
# standby. For a real deployment, follow docs/guides/high-availability.md.
#
# Runs once, when the database is first made, after 10-roles.sql (the repository's roles.sql):
# passwords for the logins roles.sql made, from the environment.
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
    -v migrate="$ATTENUO_PG_MIGRATE_PASSWORD" \
    -v runtime_a="$ATTENUO_PG_RUNTIME_A_PASSWORD" \
    -v runtime_b="$ATTENUO_PG_RUNTIME_B_PASSWORD" <<'SQL'
ALTER ROLE attenuo_migrate PASSWORD :'migrate';
ALTER ROLE attenuo_runtime_a PASSWORD :'runtime_a';
ALTER ROLE attenuo_runtime_b PASSWORD :'runtime_b';
SQL
