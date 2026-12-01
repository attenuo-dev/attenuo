-- Version 5 of the Postgres schema (ADR-0037 section 8, plan PR 6): the prune anchors of
-- audit retention (ADR-0015), as SQLite's version 5 has them, and the triggers that keep the
-- audit tables append-only. Every function has its `search_path` fixed to `pg_catalog` and
-- the store's schema (`{schema}` is put in by the migration), and is owned by the role that
-- runs the migration (`attenuo_migrate`), never by the runtime role.
--
-- The triggers stop the runtime role (and anyone without the power to disable triggers):
-- they do not stop the owner or a superuser, who can drop or disable them. The signed
-- checkpoints that reached the sink are what catches a change made by those (ADR-0037
-- section 8, "Against a DBA or superuser").

CREATE TABLE audit_anchors (
    through_seq          BIGINT PRIMARY KEY CHECK (through_seq > 0),
    through_hash         TEXT   NOT NULL,
    prune_seq            BIGINT NOT NULL UNIQUE,
    prune_entry_hash     TEXT   NOT NULL,
    previous_through_seq BIGINT NULL,
    archive_sha256       TEXT   NULL,
    at                   TEXT   NOT NULL,
    kid                  TEXT   NOT NULL,
    signature            TEXT   NOT NULL,
    state                TEXT   NOT NULL CHECK (state IN ('deleting', 'done')),
    shipped_at           TEXT   NULL
);

-- An update, a delete or a truncate of a table that only grows.
CREATE FUNCTION audit_refuse() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema} AS $$
BEGIN
    RAISE EXCEPTION 'attenuo: % on % is refused: the audit tables are append-only',
        TG_OP, TG_TABLE_NAME;
END $$;

-- Whether the role running the statement may delete pruned rows: a member of
-- `attenuo_prune` (a superuser is a member of every role). Without that role in the cluster,
-- only a superuser.
CREATE FUNCTION audit_may_prune() RETURNS boolean LANGUAGE sql STABLE
    SET search_path = pg_catalog, {schema} AS $$
    SELECT COALESCE((SELECT rolsuper FROM pg_roles WHERE rolname = current_user), false)
        OR (EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'attenuo_prune')
            AND pg_has_role(current_user, 'attenuo_prune', 'MEMBER'))
$$;

-- A delete of an `audit` row: only by the prune role, and only at or below the newest
-- anchor's `through_seq`, which a signed anchor stands for.
CREATE FUNCTION audit_delete_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema} AS $$
DECLARE
    through BIGINT;
BEGIN
    IF NOT audit_may_prune() THEN
        RAISE EXCEPTION 'attenuo: only the prune role deletes audit rows';
    END IF;
    SELECT max(through_seq) INTO through FROM audit_anchors;
    IF through IS NULL OR OLD.seq > through THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % is not covered by a prune anchor',
            OLD.seq;
    END IF;
    RETURN OLD;
END $$;

-- A delete of a checkpoint: as for `audit`, but strictly below the boundary: the checkpoint
-- at `through_seq` stays, the anchor names it.
CREATE FUNCTION checkpoint_delete_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema} AS $$
DECLARE
    through BIGINT;
BEGIN
    IF NOT audit_may_prune() THEN
        RAISE EXCEPTION 'attenuo: only the prune role deletes checkpoints';
    END IF;
    SELECT max(through_seq) INTO through FROM audit_anchors;
    IF through IS NULL OR OLD.seq >= through THEN
        RAISE EXCEPTION 'attenuo: the checkpoint at seq % is not below a prune anchor',
            OLD.seq;
    END IF;
    RETURN OLD;
END $$;

-- The entry hash of construction `attenuo-audit-entry-v2` (`entry_hash_from_json`): SHA-256,
-- hex, of the bytes `["attenuo-audit-entry-v2",seq,"prev_hash",record_json]`. The prev hash is
-- checked to be 64 lower-case hex digits before this is used, so it needs no escaping, and
-- `record_json` is already canonical JSON text.
CREATE FUNCTION audit_entry_hash(seq BIGINT, prev_hash TEXT, record_json TEXT) RETURNS TEXT
    LANGUAGE sql IMMUTABLE STRICT
    SET search_path = pg_catalog, {schema} AS $$
    SELECT encode(sha256(convert_to(
        '["attenuo-audit-entry-v2",' || seq::text || ',"' || prev_hash || '",'
        || record_json || ']', 'UTF8')), 'hex')
$$;

-- The link of a new `audit` row (ADR-0037 section 8, trigger 3). Its `prev_hash` is the
-- `entry_hash` of the row at `seq - 1` (an earlier row of the same statement counts); when
-- that row is gone, the head's hash at `seq - 1`, or the newest anchor's `through_hash` at
-- `through_seq + 1`; the genesis hash at seq 1. Its `entry_hash` is `audit_entry_hash` of the
-- row, with both hashes 64 lower-case hex digits. Its `record_id` is the record's `id`, and its
-- epoch is not older than the head's.
CREATE FUNCTION audit_chain_check() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema} AS $$
DECLARE
    before TEXT;
    head_seq BIGINT;
    head_hash TEXT;
    head_epoch BIGINT;
BEGIN
    IF NEW.prev_hash !~ '^[0-9a-f]{64}$' OR NEW.entry_hash !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % has a malformed hash', NEW.seq;
    END IF;
    SELECT seq, entry_hash, epoch INTO head_seq, head_hash, head_epoch
        FROM audit_head WHERE id = 1;
    IF NEW.epoch < head_epoch THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % is of epoch %, older than the head''s %',
            NEW.seq, NEW.epoch, head_epoch;
    END IF;
    IF NEW.seq = 1 THEN
        before := '0000000000000000000000000000000000000000000000000000000000000000';
    ELSE
        SELECT entry_hash INTO before FROM audit WHERE seq = NEW.seq - 1;
        IF before IS NULL AND head_seq = NEW.seq - 1 THEN
            before := head_hash;
        END IF;
        IF before IS NULL THEN
            SELECT through_hash INTO before FROM audit_anchors
                WHERE through_seq = NEW.seq - 1
                  AND through_seq = (SELECT max(through_seq) FROM audit_anchors);
        END IF;
    END IF;
    IF before IS NULL OR before <> NEW.prev_hash THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % does not link to the row before it',
            NEW.seq;
    END IF;
    IF NEW.entry_hash IS DISTINCT FROM audit_entry_hash(NEW.seq, NEW.prev_hash, NEW.record_json)
    THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % does not hash to its entry_hash',
            NEW.seq;
    END IF;
    IF NEW.record_id IS DISTINCT FROM (NEW.record_json::json ->> 'id') THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % names another record id', NEW.seq;
    END IF;
    RETURN NEW;
END $$;

-- `audit_head` only grows, in seq and in epoch, and keeps its one row.
CREATE FUNCTION audit_head_grows() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema} AS $$
BEGIN
    IF NEW.id <> OLD.id OR NEW.seq < OLD.seq OR NEW.epoch < OLD.epoch THEN
        RAISE EXCEPTION 'attenuo: the audit head only moves forward';
    END IF;
    RETURN NEW;
END $$;

-- At commit (ADR-0037 section 8, trigger 4): `audit_head` names the largest seq of `audit`
-- and its hash. So no row is committed without the head moved over it, and no head is
-- committed that names a row that is not there.
CREATE FUNCTION audit_head_check() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema} AS $$
DECLARE
    head_seq BIGINT;
    head_hash TEXT;
    top_seq BIGINT;
    top_hash TEXT;
BEGIN
    SELECT seq, entry_hash INTO head_seq, head_hash FROM audit_head WHERE id = 1;
    SELECT seq, entry_hash INTO top_seq, top_hash FROM audit ORDER BY seq DESC LIMIT 1;
    IF top_seq IS NULL THEN
        IF head_seq <> 0 THEN
            RAISE EXCEPTION 'attenuo: the audit head names seq %, but the log is empty',
                head_seq;
        END IF;
    ELSIF top_seq <> head_seq OR top_hash <> head_hash THEN
        RAISE EXCEPTION 'attenuo: the audit head names seq %, but the newest row is seq %',
            head_seq, top_seq;
    END IF;
    RETURN NULL;
END $$;

-- A pending record names the record it holds (its `id`).
CREATE FUNCTION audit_pending_check() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema} AS $$
BEGIN
    IF NEW.record_id IS DISTINCT FROM (NEW.record_json::json ->> 'id') THEN
        RAISE EXCEPTION 'attenuo: a pending record names another record id';
    END IF;
    RETURN NEW;
END $$;

-- A pending record goes only once its record is in the chain (ADR-0037 section 5, rule 5).
CREATE FUNCTION audit_pending_delete_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema} AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM audit WHERE record_id = OLD.record_id) THEN
        RAISE EXCEPTION 'attenuo: the pending record % is not in the audit log yet',
            OLD.record_id;
    END IF;
    RETURN OLD;
END $$;

-- An anchor changes only its `state` (deleting to done) and `shipped_at` (set once).
CREATE FUNCTION audit_anchor_update_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema} AS $$
BEGIN
    IF (NEW.through_seq, NEW.through_hash, NEW.prune_seq, NEW.prune_entry_hash,
        NEW.previous_through_seq, NEW.archive_sha256, NEW.at, NEW.kid, NEW.signature)
       IS DISTINCT FROM
       (OLD.through_seq, OLD.through_hash, OLD.prune_seq, OLD.prune_entry_hash,
        OLD.previous_through_seq, OLD.archive_sha256, OLD.at, OLD.kid, OLD.signature)
       OR (OLD.state = 'done' AND NEW.state <> 'done')
       OR (OLD.shipped_at IS NOT NULL AND NEW.shipped_at IS DISTINCT FROM OLD.shipped_at) THEN
        RAISE EXCEPTION 'attenuo: an anchor changes only its state and shipped_at, once';
    END IF;
    RETURN NEW;
END $$;

-- `audit_meta`: the entry hash construction never changes, `min_reader_version` and the DPoP
-- liveness marker only grow, and no row is deleted.
CREATE FUNCTION audit_meta_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema} AS $$
BEGIN
    IF TG_OP = 'DELETE' OR NEW.key <> OLD.key THEN
        RAISE EXCEPTION 'attenuo: audit_meta rows are never deleted or renamed';
    END IF;
    IF OLD.key = 'entry_hash' AND NEW.value <> OLD.value THEN
        RAISE EXCEPTION 'attenuo: the entry hash construction never changes';
    END IF;
    IF OLD.key IN ('min_reader_version', 'dpop_max_iat')
       AND NEW.value::bigint < OLD.value::bigint THEN
        RAISE EXCEPTION 'attenuo: audit_meta % only grows', OLD.key;
    END IF;
    RETURN NEW;
END $$;

CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit
    FOR EACH ROW EXECUTE FUNCTION audit_refuse();
CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON audit
    FOR EACH STATEMENT EXECUTE FUNCTION audit_refuse();
CREATE TRIGGER audit_delete BEFORE DELETE ON audit
    FOR EACH ROW EXECUTE FUNCTION audit_delete_guard();
CREATE TRIGGER audit_chain BEFORE INSERT ON audit
    FOR EACH ROW EXECUTE FUNCTION audit_chain_check();
CREATE CONSTRAINT TRIGGER audit_head_covers AFTER INSERT ON audit
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION audit_head_check();

CREATE TRIGGER checkpoints_no_update BEFORE UPDATE ON checkpoints
    FOR EACH ROW EXECUTE FUNCTION audit_refuse();
CREATE TRIGGER checkpoints_no_truncate BEFORE TRUNCATE ON checkpoints
    FOR EACH STATEMENT EXECUTE FUNCTION audit_refuse();
CREATE TRIGGER checkpoints_delete BEFORE DELETE ON checkpoints
    FOR EACH ROW EXECUTE FUNCTION checkpoint_delete_guard();

CREATE TRIGGER audit_head_no_insert_delete BEFORE INSERT OR DELETE ON audit_head
    FOR EACH ROW EXECUTE FUNCTION audit_refuse();
CREATE TRIGGER audit_head_no_truncate BEFORE TRUNCATE ON audit_head
    FOR EACH STATEMENT EXECUTE FUNCTION audit_refuse();
CREATE TRIGGER audit_head_forward BEFORE UPDATE ON audit_head
    FOR EACH ROW EXECUTE FUNCTION audit_head_grows();
CREATE CONSTRAINT TRIGGER audit_head_names_the_top AFTER UPDATE ON audit_head
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION audit_head_check();

CREATE TRIGGER audit_pending_insert BEFORE INSERT ON audit_pending
    FOR EACH ROW EXECUTE FUNCTION audit_pending_check();
CREATE TRIGGER audit_pending_no_update BEFORE UPDATE ON audit_pending
    FOR EACH ROW EXECUTE FUNCTION audit_refuse();
CREATE TRIGGER audit_pending_no_truncate BEFORE TRUNCATE ON audit_pending
    FOR EACH STATEMENT EXECUTE FUNCTION audit_refuse();
CREATE TRIGGER audit_pending_delete BEFORE DELETE ON audit_pending
    FOR EACH ROW EXECUTE FUNCTION audit_pending_delete_guard();

CREATE TRIGGER audit_anchors_no_delete BEFORE DELETE ON audit_anchors
    FOR EACH ROW EXECUTE FUNCTION audit_refuse();
CREATE TRIGGER audit_anchors_no_truncate BEFORE TRUNCATE ON audit_anchors
    FOR EACH STATEMENT EXECUTE FUNCTION audit_refuse();
CREATE TRIGGER audit_anchors_update BEFORE UPDATE ON audit_anchors
    FOR EACH ROW EXECUTE FUNCTION audit_anchor_update_guard();

CREATE TRIGGER audit_meta_changes BEFORE UPDATE OR DELETE ON audit_meta
    FOR EACH ROW EXECUTE FUNCTION audit_meta_guard();
CREATE TRIGGER audit_meta_no_truncate BEFORE TRUNCATE ON audit_meta
    FOR EACH STATEMENT EXECUTE FUNCTION audit_refuse();
