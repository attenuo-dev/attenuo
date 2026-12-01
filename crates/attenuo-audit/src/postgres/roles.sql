-- The roles of attenuo's Postgres store (ADR-0037 section 8). Run once per database by a
-- superuser, or a role with CREATEROLE that owns the database, for example:
--
--     psql -v ON_ERROR_STOP=1 -d <database> -f roles.sql
--
-- It sets no password. Set one for each login role afterwards, outside this file:
--
--     \password attenuo_migrate
--     \password attenuo_runtime_a
--
-- Roles:
--
-- * attenuo_migrate (login): owns the schema `attenuo` and every table in it. Used only by
--   `attenuo store migrate`, `store import` and `store activate-format`, never by the server.
-- * attenuo_runtime (no login): the group that holds the server's grants. The migrations
--   grant it the lease-store tables (`GRANT ... TO attenuo_runtime`).
-- * attenuo_runtime_a, attenuo_runtime_b (login): the server's two logins, members of
--   attenuo_runtime. Postgres keeps one password per role, so a rotation switches the server
--   to the idle login, lets connections recycle, then changes the other's password.
-- * attenuo_prune (no login): the group that may delete pruned audit rows (granted from
--   PR 6, with the audit tables).
--
-- Safe to run again: a role or schema that exists is left as it is.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'attenuo_migrate') THEN
        CREATE ROLE attenuo_migrate LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'attenuo_runtime') THEN
        CREATE ROLE attenuo_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'attenuo_prune') THEN
        CREATE ROLE attenuo_prune NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'attenuo_runtime_a') THEN
        CREATE ROLE attenuo_runtime_a LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS
            IN ROLE attenuo_runtime;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'attenuo_runtime_b') THEN
        CREATE ROLE attenuo_runtime_b LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS
            IN ROLE attenuo_runtime;
    END IF;
END
$$;

-- The schema, owned by the migration role. Nothing may create objects anywhere else.
CREATE SCHEMA IF NOT EXISTS attenuo AUTHORIZATION attenuo_migrate;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE ALL ON SCHEMA attenuo FROM PUBLIC;
GRANT USAGE ON SCHEMA attenuo TO attenuo_runtime;

-- No temporary tables for anyone but the owner and superusers; every attenuo role connects.
DO $$
BEGIN
    EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO attenuo_migrate, attenuo_runtime',
                   current_database());
END
$$;
