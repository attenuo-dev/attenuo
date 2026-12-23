-- The roles of attenuo's Postgres store (ADR-0037 section 8), for a database dedicated to
-- attenuo. Run it once, before the first `attenuo store migrate`, by a superuser (or a role
-- with CREATEROLE that owns the database), for example:
--
--     psql -v ON_ERROR_STOP=1 -d <database> -f roles.sql
--
-- The schema is named once, in the `schema_name` line of the second block below; it must be
-- the store's `schema` setting (default `attenuo`). `PostgresLeaseStore::roles_sql` gives this
-- script with another name put in.
--
-- It sets no password. Set one for each login role afterwards, outside this file:
--
--     \password attenuo_migrate
--     \password attenuo_runtime_a
--
-- Roles (roles belong to the whole cluster, not to the database):
--
-- * attenuo_migrate (login): owns the schema and every table in it. Used only by
--   `attenuo store migrate`, `store import`, `store activate-format` and, once it is
--   available, `store enable-tenancy`, never by the server.
-- * attenuo_runtime (no login): the group that holds the server's grants. The migrations
--   grant it the lease-store tables and the audit tables (`GRANT ... TO attenuo_runtime`):
--   on `audit`, `checkpoints` and `audit_anchors` only `SELECT` and `INSERT`, so it can
--   neither change nor delete an audit row. The triggers limit what
--   it may insert: a row only at the head, a checkpoint only of a row's hash, an anchor only
--   in the transaction that writes its prune record.
-- * attenuo_runtime_a, attenuo_runtime_b (login): the server's two logins, members of
--   attenuo_runtime. Postgres keeps one password per role, so a rotation switches the server
--   to the idle login, lets connections recycle, then changes the other's password.
-- * attenuo_prune (no login): the group that may delete pruned audit rows. The migrations
--   grant it what a prune's deletes read (`SELECT` on the audit tables, the head and the
--   schema version), `DELETE` on `audit` and `checkpoints` and an anchor's `state` and
--   `shipped_at` (the server marks an anchor shipped as this login); the
--   delete triggers let it remove only rows a prune anchor covers, and the store deletes
--   only under an anchor whose signature it checked. Make the login that runs the prune
--   deletes a member of it alone (`GRANT attenuo_prune TO ...`); the server's runtime logins
--   should not be members of attenuo_prune.
--
-- Running it again is safe. A role that exists already keeps its password and memberships;
-- the script stops with an error if it is a superuser or may create roles or databases or
-- bypass row security, since attenuo's roles must not. Only these attributes of an existing
-- role are checked, not its memberships: a role made a member of a powerful role beforehand
-- keeps that membership, so check `\du` when the roles existed before. A schema that exists already must be
-- owned by attenuo_migrate, or the script stops with an error (hand it over with
-- `ALTER SCHEMA ... OWNER TO attenuo_migrate`, or pick another name). The script also takes
-- `CREATE` on the `public` schema and `TEMPORARY` on the database from `PUBLIC`, which is why
-- the database should be attenuo's alone.

DO $$
DECLARE
    r record;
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
    FOR r IN SELECT rolname FROM pg_roles
             WHERE rolname IN ('attenuo_migrate', 'attenuo_runtime', 'attenuo_prune',
                               'attenuo_runtime_a', 'attenuo_runtime_b')
               AND (rolsuper OR rolcreaterole OR rolcreatedb OR rolbypassrls)
    LOOP
        RAISE EXCEPTION 'role % exists with SUPERUSER, CREATEROLE, CREATEDB or BYPASSRLS; '
            'attenuo''s roles must have none of them', r.rolname;
    END LOOP;
END
$$;

-- The schema, owned by the migration role. Nothing may create objects anywhere else.
DO $$
DECLARE
    schema_name text := 'attenuo';
    owner text;
BEGIN
    SELECT pg_get_userbyid(nspowner) INTO owner FROM pg_namespace WHERE nspname = schema_name;
    IF owner IS NULL THEN
        EXECUTE format('CREATE SCHEMA %I AUTHORIZATION attenuo_migrate', schema_name);
    ELSIF owner <> 'attenuo_migrate' THEN
        RAISE EXCEPTION 'schema % exists and is owned by %, not attenuo_migrate',
            schema_name, owner;
    END IF;
    EXECUTE format('REVOKE ALL ON SCHEMA %I FROM PUBLIC', schema_name);
    EXECUTE format('GRANT USAGE ON SCHEMA %I TO attenuo_runtime, attenuo_prune', schema_name);
END
$$;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

-- No temporary tables for anyone but the owner and superusers; every attenuo role connects.
DO $$
BEGIN
    EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO attenuo_migrate, attenuo_runtime, '
                   'attenuo_prune', current_database());
END
$$;
