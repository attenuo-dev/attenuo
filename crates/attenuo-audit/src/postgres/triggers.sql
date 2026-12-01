-- Version 5 of the Postgres schema (ADR-0037 section 8, plan PR 6): the prune anchors of
-- audit retention (ADR-0015), as SQLite's version 5 has them, and the triggers that keep the
-- audit tables append-only. Every function has its `search_path` fixed to `pg_catalog`, the
-- store's schema and `pg_temp`, in that order (`pg_temp` named last, or Postgres searches it
-- first for tables), names every table with its schema (`{schema}` is put in by the
-- migration), and is owned by the role that runs the migration (`attenuo_migrate`), never by
-- the runtime role. So a temporary table of the same name cannot stand in for a real one.
--
-- The triggers stop the runtime role and the prune role (and anyone without the power to
-- disable triggers): they do not stop the owner or a superuser, who can drop or disable them.
-- The signed checkpoints that reached the sink are what catches a change made by those
-- (ADR-0037 section 8, "Against a DBA or superuser").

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
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
BEGIN
    RAISE EXCEPTION 'attenuo: % on % is refused: the audit tables are append-only',
        TG_OP, TG_TABLE_NAME;
END $$;

-- Whether the role running the statement may delete pruned rows: a member of
-- `attenuo_prune` (a superuser is a member of every role). Without that role in the cluster,
-- only a superuser.
CREATE FUNCTION audit_may_prune() RETURNS boolean LANGUAGE sql STABLE
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
    SELECT COALESCE((SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname = current_user),
                    false)
        OR (EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'attenuo_prune')
            AND pg_catalog.pg_has_role(current_user, 'attenuo_prune', 'MEMBER'))
$$;

-- The audit head: `(seq, entry_hash, epoch)` of its one row. A missing row is an error, so no
-- check below compares with NULL and passes.
CREATE FUNCTION audit_head_row(OUT head_seq BIGINT, OUT head_hash TEXT, OUT head_epoch BIGINT)
    LANGUAGE plpgsql STABLE
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
BEGIN
    SELECT h.seq, h.entry_hash, h.epoch INTO head_seq, head_hash, head_epoch
        FROM {schema}.audit_head h WHERE h.id = 1;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'attenuo: the audit head row is missing';
    END IF;
END $$;

-- A delete of an `audit` row: only by the prune role, and only at or below the newest
-- anchor's `through_seq`, which a signed anchor stands for (the prune checks the signature
-- before it deletes: `retention.rs`).
CREATE FUNCTION audit_delete_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    through BIGINT;
BEGIN
    IF NOT {schema}.audit_may_prune() THEN
        RAISE EXCEPTION 'attenuo: only the prune role deletes audit rows';
    END IF;
    SELECT max(a.through_seq) INTO through FROM {schema}.audit_anchors a;
    IF through IS NULL OR OLD.seq > through THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % is not covered by a prune anchor',
            OLD.seq;
    END IF;
    RETURN OLD;
END $$;

-- A delete of a checkpoint: as for `audit`, but strictly below the boundary: the checkpoint
-- at `through_seq` stays, the anchor names it.
CREATE FUNCTION checkpoint_delete_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    through BIGINT;
BEGIN
    IF NOT {schema}.audit_may_prune() THEN
        RAISE EXCEPTION 'attenuo: only the prune role deletes checkpoints';
    END IF;
    SELECT max(a.through_seq) INTO through FROM {schema}.audit_anchors a;
    IF through IS NULL OR OLD.seq >= through THEN
        RAISE EXCEPTION 'attenuo: the checkpoint at seq % is not below a prune anchor',
            OLD.seq;
    END IF;
    RETURN OLD;
END $$;

-- A new checkpoint names a row that is there: its seq is at or below the head, and its
-- `head_hash` is that row's `entry_hash` (the head's hash at the head's seq, the genesis hash
-- at seq 0 of an empty log). Its signature is checked by the store, which can verify it.
CREATE FUNCTION checkpoint_insert_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    h RECORD;
    expected TEXT;
BEGIN
    SELECT * INTO h FROM {schema}.audit_head_row();
    IF NEW.seq > h.head_seq THEN
        RAISE EXCEPTION 'attenuo: a checkpoint at seq % is past the head at seq %',
            NEW.seq, h.head_seq;
    END IF;
    IF NEW.seq = h.head_seq THEN
        expected := h.head_hash;
    ELSE
        SELECT a.entry_hash INTO expected FROM {schema}.audit a WHERE a.seq = NEW.seq;
    END IF;
    IF expected IS NULL OR expected IS DISTINCT FROM NEW.head_hash THEN
        RAISE EXCEPTION 'attenuo: the checkpoint at seq % names another hash than the row there',
            NEW.seq;
    END IF;
    RETURN NEW;
END $$;

-- The entry hash of construction `attenuo-audit-entry-v2` (`entry_hash_from_json`): SHA-256,
-- hex, of the bytes `["attenuo-audit-entry-v2",seq,"prev_hash",record_json]`. The prev hash is
-- checked to be 64 lower-case hex digits before this is used, so it needs no escaping, and
-- `record_json` is already canonical JSON text.
CREATE FUNCTION audit_entry_hash(seq BIGINT, prev_hash TEXT, record_json TEXT) RETURNS TEXT
    LANGUAGE sql IMMUTABLE STRICT
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
    SELECT pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(
        '["attenuo-audit-entry-v2",' || seq::text || ',"' || prev_hash || '",'
        || record_json || ']', 'UTF8')), 'hex')
$$;

-- The link of a new `audit` row (ADR-0037 section 8, trigger 3). Its seq is past the head:
-- the next seq after the head, or after a row this transaction inserted past the head, so a
-- row can be neither put below the head nor put past a gap. Its `prev_hash` is the
-- `entry_hash` of the row at `seq - 1` when that row is there (an earlier row of the same
-- statement counts), else the head's hash, the head being at `seq - 1` (the genesis hash at
-- seq 0). Its `entry_hash` is `audit_entry_hash` of the row, with both hashes 64 lower-case
-- hex digits. Its `record_id` is the record's `id`, and its `at` is the record's `at`: RFC 3339
-- text, as the store writes it, of a time both Postgres and the store read (the age checks
-- compare the rows' times as `timestamptz`), at most a day ahead of the clock unless the
-- schema's owner writes it. Its epoch is the head's, or one more.
CREATE FUNCTION audit_chain_check() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    h RECORD;
    before TEXT;
BEGIN
    IF NEW.prev_hash !~ '^[0-9a-f]{64}$' OR NEW.entry_hash !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % has a malformed hash', NEW.seq;
    END IF;
    SELECT * INTO h FROM {schema}.audit_head_row();
    IF NEW.epoch IS NULL OR NEW.epoch < h.head_epoch OR NEW.epoch > h.head_epoch + 1 THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % is of epoch %, the head''s is %',
            NEW.seq, NEW.epoch, h.head_epoch;
    END IF;
    IF NEW.seq <= h.head_seq THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % is not past the head at seq %',
            NEW.seq, h.head_seq;
    END IF;
    IF NEW.seq - 1 = h.head_seq THEN
        before := h.head_hash;
    ELSE
        SELECT a.entry_hash INTO before FROM {schema}.audit a WHERE a.seq = NEW.seq - 1;
    END IF;
    IF before IS NULL OR before <> NEW.prev_hash THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % does not link to the row before it',
            NEW.seq;
    END IF;
    IF NEW.entry_hash IS DISTINCT FROM
       {schema}.audit_entry_hash(NEW.seq, NEW.prev_hash, NEW.record_json) THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % does not hash to its entry_hash',
            NEW.seq;
    END IF;
    IF NEW.record_id IS DISTINCT FROM (NEW.record_json::json ->> 'id') THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % names another record id', NEW.seq;
    END IF;
    IF NEW.at IS NULL OR NEW.at IS DISTINCT FROM (NEW.record_json::json ->> 'at')
       OR NEW.at !~ ('^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]'
                     '([.][0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$') THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % names another time than its record',
            NEW.seq;
    END IF;
    -- A date that does not exist (February 30) fails in the cast. A time more than a day
    -- ahead of the clock is refused: every row a prune deletes must be old enough, so a row
    -- dated far ahead would stop the prunes for good. The schema's owner (an import) is not
    -- held to it.
    IF NEW.at::timestamptz > pg_catalog.clock_timestamp() + interval '1 day'
       AND NOT pg_catalog.pg_has_role(current_user,
           (SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID), 'MEMBER') THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % is dated more than a day ahead of the '
            'clock', NEW.seq;
    END IF;
    RETURN NEW;
END $$;

-- `audit_head` only grows, in seq and in epoch, and keeps its one row. The epoch grows by one
-- at most in a transaction (the leader fence of PR 7 moves it), and not once the head moved in
-- that transaction: `epoch_xid` names the transaction that last raised it, `seq_xid` the one
-- that last moved the seq, both set here only. So the rows a transaction adds before it raises
-- the epoch, which are of the epoch before, are never committed under the raised one: the head
-- must move over them before their check at commit passes, and once it moved the epoch stays.
-- (Moving the seq and raising the epoch in one statement, as an append of a new epoch does,
-- is one move: the rows are then checked against the raised epoch.) A savepoint does not help:
-- the transaction id is the top-level one.
CREATE FUNCTION audit_head_grows() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    me BIGINT := pg_catalog.pg_current_xact_id()::text::bigint;
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.seq < OLD.seq OR NEW.epoch < OLD.epoch
       OR NEW.epoch > OLD.epoch + 1 THEN
        RAISE EXCEPTION 'attenuo: the audit head only moves forward';
    END IF;
    IF NEW.epoch_xid IS DISTINCT FROM OLD.epoch_xid
       OR NEW.seq_xid IS DISTINCT FROM OLD.seq_xid THEN
        RAISE EXCEPTION 'attenuo: the audit head''s epoch_xid and seq_xid are set by its '
            'trigger only';
    END IF;
    IF NEW.epoch > OLD.epoch THEN
        IF OLD.epoch_xid IS NOT DISTINCT FROM me THEN
            RAISE EXCEPTION 'attenuo: the audit head''s epoch grows by one at most in a '
                'transaction';
        END IF;
        IF OLD.seq_xid IS NOT DISTINCT FROM me THEN
            RAISE EXCEPTION 'attenuo: the audit head''s epoch is raised before the head moves '
                'in a transaction, or with it, never after';
        END IF;
        NEW.epoch_xid := me;
    END IF;
    IF NEW.seq > OLD.seq THEN
        NEW.seq_xid := me;
    END IF;
    RETURN NEW;
END $$;

-- At commit (ADR-0037 section 8, trigger 4): `audit_head` names the largest seq of `audit`
-- and its hash. So no row is committed without the head moved over it, and no head is
-- committed that names a row that is not there. And a row is of the head's epoch when its
-- check runs, at commit or earlier (`SET CONSTRAINTS ... IMMEDIATE`), which is once the head
-- moved over it; the head's epoch is not raised after that in the same transaction
-- (`audit_head_grows`). So every row a transaction commits is of the head's epoch at commit,
-- and the epochs of the rows never go down along the chain.
CREATE FUNCTION audit_head_check() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    h RECORD;
    top_seq BIGINT;
    top_hash TEXT;
BEGIN
    SELECT * INTO h FROM {schema}.audit_head_row();
    IF TG_TABLE_NAME = 'audit' AND NEW.epoch IS DISTINCT FROM h.head_epoch THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % is of epoch %, the head''s is % at '
            'commit', NEW.seq, NEW.epoch, h.head_epoch;
    END IF;
    SELECT a.seq, a.entry_hash INTO top_seq, top_hash
        FROM {schema}.audit a ORDER BY a.seq DESC LIMIT 1;
    IF top_seq IS NULL THEN
        IF h.head_seq IS DISTINCT FROM 0 THEN
            RAISE EXCEPTION 'attenuo: the audit head names seq %, but the log is empty',
                h.head_seq;
        END IF;
    ELSIF top_seq IS DISTINCT FROM h.head_seq OR top_hash IS DISTINCT FROM h.head_hash THEN
        RAISE EXCEPTION 'attenuo: the audit head names seq %, but the newest row is seq %',
            h.head_seq, top_seq;
    END IF;
    RETURN NULL;
END $$;

-- A pending record names the record it holds (its `id`).
CREATE FUNCTION audit_pending_check() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
BEGIN
    IF NEW.record_id IS DISTINCT FROM (NEW.record_json::json ->> 'id') THEN
        RAISE EXCEPTION 'attenuo: a pending record names another record id';
    END IF;
    RETURN NEW;
END $$;

-- A pending record goes only once its record, the same record, is in the chain (ADR-0037
-- section 5, rule 5): a row of `audit` with its id and its `record_json`.
CREATE FUNCTION audit_pending_delete_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM {schema}.audit a
                   WHERE a.record_id = OLD.record_id AND a.record_json = OLD.record_json) THEN
        RAISE EXCEPTION 'attenuo: the pending record % is not in the audit log yet',
            OLD.record_id;
    END IF;
    RETURN OLD;
END $$;

-- A new anchor is the one a prune writes, in the prune's transaction: inserted as `deleting`
-- and not shipped; its prune record is the head, written by this transaction; its boundary is
-- below that, past the newest anchor (which it names as the previous one), with the row and a
-- stored checkpoint there both of `through_hash`. Its signature is checked by the store
-- before any delete under it, and by every reader that trusts it (`retention.rs`).
CREATE FUNCTION audit_anchor_insert_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    h RECORD;
    newest BIGINT;
    written_by TEXT;
    row_hash TEXT;
    cp_hash TEXT;
BEGIN
    SELECT * INTO h FROM {schema}.audit_head_row();
    IF NEW.state IS DISTINCT FROM 'deleting' OR NEW.shipped_at IS NOT NULL THEN
        RAISE EXCEPTION 'attenuo: an anchor is stored as deleting and not shipped';
    END IF;
    IF NEW.prune_seq IS DISTINCT FROM h.head_seq
       OR NEW.prune_entry_hash IS DISTINCT FROM h.head_hash THEN
        RAISE EXCEPTION 'attenuo: an anchor''s prune record is the head';
    END IF;
    SELECT a.xmin::text INTO written_by FROM {schema}.audit a WHERE a.seq = NEW.prune_seq;
    IF written_by IS DISTINCT FROM
       ((pg_catalog.pg_current_xact_id()::text::numeric % 4294967296)::bigint)::text THEN
        RAISE EXCEPTION 'attenuo: an anchor''s prune record is written in its transaction';
    END IF;
    SELECT max(a.through_seq) INTO newest FROM {schema}.audit_anchors a;
    IF NEW.through_seq >= NEW.prune_seq OR NEW.through_seq <= COALESCE(newest, 0)
       OR NEW.previous_through_seq IS DISTINCT FROM newest THEN
        RAISE EXCEPTION 'attenuo: an anchor''s boundary is past the newest anchor and below '
            'its prune record, and names the newest anchor as the previous one';
    END IF;
    SELECT a.entry_hash INTO row_hash FROM {schema}.audit a WHERE a.seq = NEW.through_seq;
    SELECT c.head_hash INTO cp_hash FROM {schema}.checkpoints c WHERE c.seq = NEW.through_seq;
    IF row_hash IS NULL OR row_hash IS DISTINCT FROM NEW.through_hash
       OR cp_hash IS DISTINCT FROM NEW.through_hash THEN
        RAISE EXCEPTION 'attenuo: an anchor''s boundary is a row with a checkpoint, of its hash';
    END IF;
    RETURN NEW;
END $$;

-- An anchor changes only its `state` (deleting to done) and `shipped_at` (set once), both by
-- the prune role only: the runtime role could otherwise mark an anchor shipped that the sink
-- never got, and turn off the guard that waits for it.
CREATE FUNCTION audit_anchor_update_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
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
    IF NEW.state IS DISTINCT FROM OLD.state AND NOT {schema}.audit_may_prune() THEN
        RAISE EXCEPTION 'attenuo: only the prune role marks an anchor done';
    END IF;
    IF NEW.shipped_at IS DISTINCT FROM OLD.shipped_at AND NOT {schema}.audit_may_prune() THEN
        RAISE EXCEPTION 'attenuo: only the prune role marks an anchor shipped';
    END IF;
    RETURN NEW;
END $$;

-- `audit_meta`: no row is deleted or renamed; the entry hash construction never changes;
-- `min_reader_version` is changed only by the schema's owner (a migration); it and the DPoP
-- liveness marker only grow, and both are plain decimal integers, not negative.
CREATE FUNCTION audit_meta_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'attenuo: audit_meta rows are never deleted or renamed';
    END IF;
    IF NEW.key IN ('min_reader_version', 'dpop_max_iat')
       AND NEW.value !~ '^(0|[1-9][0-9]{0,17})$' THEN
        RAISE EXCEPTION 'attenuo: audit_meta % is a decimal integer, not negative', NEW.key;
    END IF;
    IF TG_OP = 'INSERT' THEN
        IF NEW.key IN ('entry_hash', 'min_reader_version')
           AND NOT pg_catalog.pg_has_role(current_user,
               (SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID),
               'MEMBER') THEN
            RAISE EXCEPTION 'attenuo: audit_meta % is written by a migration', NEW.key;
        END IF;
        RETURN NEW;
    END IF;
    IF NEW.key IS DISTINCT FROM OLD.key THEN
        RAISE EXCEPTION 'attenuo: audit_meta rows are never deleted or renamed';
    END IF;
    IF OLD.key = 'entry_hash' AND NEW.value IS DISTINCT FROM OLD.value THEN
        RAISE EXCEPTION 'attenuo: the entry hash construction never changes';
    END IF;
    IF OLD.key = 'min_reader_version' AND NEW.value IS DISTINCT FROM OLD.value
       AND NOT pg_catalog.pg_has_role(current_user,
           (SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID), 'MEMBER') THEN
        RAISE EXCEPTION 'attenuo: audit_meta min_reader_version is changed by a migration';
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
CREATE TRIGGER checkpoints_insert BEFORE INSERT ON checkpoints
    FOR EACH ROW EXECUTE FUNCTION checkpoint_insert_guard();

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

CREATE TRIGGER audit_anchors_insert BEFORE INSERT ON audit_anchors
    FOR EACH ROW EXECUTE FUNCTION audit_anchor_insert_guard();
CREATE TRIGGER audit_anchors_no_delete BEFORE DELETE ON audit_anchors
    FOR EACH ROW EXECUTE FUNCTION audit_refuse();
CREATE TRIGGER audit_anchors_no_truncate BEFORE TRUNCATE ON audit_anchors
    FOR EACH STATEMENT EXECUTE FUNCTION audit_refuse();
CREATE TRIGGER audit_anchors_update BEFORE UPDATE ON audit_anchors
    FOR EACH ROW EXECUTE FUNCTION audit_anchor_update_guard();

CREATE TRIGGER audit_meta_changes BEFORE INSERT OR UPDATE OR DELETE ON audit_meta
    FOR EACH ROW EXECUTE FUNCTION audit_meta_guard();
CREATE TRIGGER audit_meta_no_truncate BEFORE TRUNCATE ON audit_meta
    FOR EACH STATEMENT EXECUTE FUNCTION audit_refuse();
