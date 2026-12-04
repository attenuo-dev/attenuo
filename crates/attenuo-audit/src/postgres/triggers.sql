-- Version 5 of the Postgres schema (ADR-0037 section 8, plans PR 6 and PR 7): the prune
-- anchors of audit retention (ADR-0015), as SQLite's version 5 has them, the triggers that
-- keep the audit tables append-only, and those that keep the leader's epoch and lease to
-- their rules (ADR-0037 section 2). Every function has its `search_path` fixed to `pg_catalog`, the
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

-- The leader epoch now, with its row locked `FOR SHARE` until the transaction ends, as the
-- fence of every write locks it (ADR-0037 section 2, rule 3): a takeover, which updates the
-- row, waits for this transaction, so the epoch cannot change under it. A missing row is an
-- error.
CREATE FUNCTION cluster_epoch_locked() RETURNS BIGINT LANGUAGE plpgsql VOLATILE
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    cur BIGINT;
BEGIN
    SELECT e.epoch INTO cur FROM {schema}.cluster_epoch e WHERE e.id = 1 FOR SHARE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'attenuo: the leader epoch row is missing';
    END IF;
    RETURN cur;
END $$;

-- The store's fence (ADR-0037 section 2, rule 3): whether the leader epoch is `mine`, with
-- its row locked `FOR SHARE` until the transaction ends. It runs as the schema's owner, so a
-- role that writes needs no `UPDATE` grant on `cluster_epoch` to take the share lock: the
-- prune role gets only `EXECUTE` on this, and so cannot lock the row `FOR UPDATE` (which
-- would stop every writer). It reads one row and locks nothing else.
CREATE FUNCTION cluster_fence(mine BIGINT) RETURNS BOOLEAN LANGUAGE plpgsql VOLATILE
    SECURITY DEFINER SET search_path = pg_catalog, {schema}, pg_temp AS $$
BEGIN
    PERFORM 1 FROM {schema}.cluster_epoch e WHERE e.id = 1 AND e.epoch = mine FOR SHARE;
    RETURN FOUND;
END $$;
REVOKE ALL ON FUNCTION cluster_fence(BIGINT) FROM PUBLIC;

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
-- schema's owner writes it. Its epoch is the leader epoch now (`cluster_epoch`, locked
-- `FOR SHARE` until the commit, so no takeover commits in between).
CREATE FUNCTION audit_chain_check() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    h RECORD;
    before TEXT;
    leader BIGINT;
BEGIN
    IF NEW.prev_hash !~ '^[0-9a-f]{64}$' OR NEW.entry_hash !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % has a malformed hash', NEW.seq;
    END IF;
    leader := {schema}.cluster_epoch_locked();
    IF NEW.epoch IS DISTINCT FROM leader THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % is of epoch %, the leader epoch is %',
            NEW.seq, NEW.epoch, leader;
    END IF;
    SELECT * INTO h FROM {schema}.audit_head_row();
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

-- `audit_head` only grows, in seq and in epoch, and keeps its one row. A change of it is made
-- at the leader epoch now (`cluster_epoch`, locked `FOR SHARE` until the commit): its epoch
-- is set to that epoch, never to another, and no other transaction can change the epoch row
-- before the commit. `seq_xid` is set here only: the id of the transaction that last moved
-- the head, which `cluster_epoch_guard` reads to refuse a takeover in that same transaction
-- (so a transaction that moved the head over rows of one epoch cannot raise the epoch before
-- they commit, even after running its commit checks early).
CREATE FUNCTION audit_head_grows() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    leader BIGINT;
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.seq < OLD.seq OR NEW.epoch < OLD.epoch THEN
        RAISE EXCEPTION 'attenuo: the audit head only moves forward';
    END IF;
    NEW.seq_xid := OLD.seq_xid;
    IF (NEW.seq, NEW.entry_hash, NEW.epoch) IS DISTINCT FROM (OLD.seq, OLD.entry_hash, OLD.epoch)
    THEN
        NEW.seq_xid := pg_catalog.pg_current_xact_id();
        leader := {schema}.cluster_epoch_locked();
        IF NEW.epoch IS DISTINCT FROM leader THEN
            RAISE EXCEPTION 'attenuo: the audit head moves at the leader epoch %, not at %',
                leader, NEW.epoch;
        END IF;
    END IF;
    RETURN NEW;
END $$;

-- At commit (ADR-0037 section 8, trigger 4): `audit_head` names the largest seq of `audit`
-- and its hash. So no row is committed without the head moved over it, and no head is
-- committed that names a row that is not there. And a row is of the leader epoch when its
-- check runs, at commit or earlier (`SET CONSTRAINTS ... IMMEDIATE`). Its insert locked the
-- leader epoch row `FOR SHARE` and found the row's epoch there, so no other transaction can
-- raise the epoch before this one ends: a deposed leader's row never commits after the
-- takeover. The transaction itself cannot raise it either once it moved the head over the
-- row, which the check needs (`cluster_epoch_guard` reads `audit_head.seq_xid`). A row is
-- also of the head's epoch: no rule here, as it follows from the two above (the head moved
-- over the row at the leader epoch, which cannot change before the commit).
CREATE FUNCTION audit_head_check() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    h RECORD;
    top_seq BIGINT;
    top_hash TEXT;
BEGIN
    SELECT * INTO h FROM {schema}.audit_head_row();
    IF TG_TABLE_NAME = 'audit' AND NEW.epoch IS DISTINCT FROM
       (SELECT e.epoch FROM {schema}.cluster_epoch e WHERE e.id = 1) THEN
        RAISE EXCEPTION 'attenuo: the audit row at seq % is of epoch %, not the leader epoch '
            'at commit', NEW.seq, NEW.epoch;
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
-- `min_reader_version` and the marker of `attenuo store import` (`import_from_sqlite`) are
-- written only by the schema's owner (a migration, an import); `min_reader_version` and the
-- DPoP liveness marker only grow, and both are plain decimal integers, not negative.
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
        IF NEW.key IN ('entry_hash', 'min_reader_version', 'import_from_sqlite')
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
    IF OLD.key = 'import_from_sqlite' AND NEW.value IS DISTINCT FROM OLD.value
       AND NOT pg_catalog.pg_has_role(current_user,
           (SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID), 'MEMBER') THEN
        RAISE EXCEPTION 'attenuo: audit_meta import_from_sqlite is written by an import';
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

-- The leader fence (ADR-0037 section 2). The two rows are made by the migration and only
-- updated: no insert, delete or truncate.
CREATE FUNCTION cluster_refuse() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
BEGIN
    RAISE EXCEPTION 'attenuo: % on % is refused: the leader rows are only updated',
        TG_OP, TG_TABLE_NAME;
END $$;

-- The leader's lease changes in two ways only. A renewal (or a release) keeps its node and
-- epoch and moves `lease_until`, to any time up to 60 seconds past the database's clock. A
-- takeover names a node, raises the epoch by one, and only once the lease ran out by the
-- database's clock at the start of the transaction (`now()`; a transaction held open only
-- makes that earlier). The database cannot tell the holder from another login of the same
-- role: whoever holds the runtime credential can release a live lease and take it in one
-- transaction, any number of times (each step one epoch more). What holds all the same: the
-- epoch never goes down nor skips, and a takeover still waits for every write that holds the
-- epoch's share lock, so no write of the old epoch commits after it.
CREATE FUNCTION cluster_lease_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
BEGIN
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.node_id IS NULL OR NEW.lease_until IS NULL
       OR NEW.lease_until > pg_catalog.clock_timestamp() + interval '60 seconds' THEN
        RAISE EXCEPTION 'attenuo: a leader lease names a node and runs at most 60 seconds '
            'past the database clock';
    END IF;
    IF NEW.node_id = OLD.node_id AND NEW.epoch = OLD.epoch THEN
        RETURN NEW;
    END IF;
    IF NEW.epoch IS DISTINCT FROM OLD.epoch + 1 THEN
        RAISE EXCEPTION 'attenuo: a takeover raises the leader lease''s epoch by one, from %',
            OLD.epoch;
    END IF;
    IF NOT (OLD.lease_until < pg_catalog.now()) THEN
        RAISE EXCEPTION 'attenuo: the leader lease of epoch % has not run out: it is not '
            'taken over', OLD.epoch;
    END IF;
    RETURN NEW;
END $$;

-- The leader epoch moves only by a takeover: one more, to the node and epoch the lease names
-- (the lease is taken first, in the same transaction: `cluster_agrees` checks at commit that
-- both rows name the same node and epoch).
CREATE FUNCTION cluster_epoch_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    l RECORD;
BEGIN
    SELECT c.node_id, c.epoch INTO l FROM {schema}.cluster_lease c WHERE c.id = 1;
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.epoch IS DISTINCT FROM OLD.epoch + 1
       OR NEW.node_id IS NULL OR NEW.node_id IS DISTINCT FROM l.node_id
       OR NEW.epoch IS DISTINCT FROM l.epoch THEN
        RAISE EXCEPTION 'attenuo: the leader epoch moves only by a takeover: one more, to the '
            'node that took the lease';
    END IF;
    IF (SELECT h.seq_xid FROM {schema}.audit_head h WHERE h.id = 1)
       = pg_catalog.pg_current_xact_id() THEN
        RAISE EXCEPTION 'attenuo: no takeover in a transaction that moved the audit head';
    END IF;
    RETURN NEW;
END $$;

-- At commit: the lease and the epoch name the same node and epoch. So a takeover raises both
-- in one transaction, and a lease taken without the epoch (or the other way) never commits.
CREATE FUNCTION cluster_agrees() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    e RECORD;
    l RECORD;
BEGIN
    SELECT x.node_id, x.epoch INTO e FROM {schema}.cluster_epoch x WHERE x.id = 1;
    SELECT x.node_id, x.epoch INTO l FROM {schema}.cluster_lease x WHERE x.id = 1;
    IF e.epoch IS NULL OR l.epoch IS NULL OR e.epoch IS DISTINCT FROM l.epoch
       OR e.node_id IS DISTINCT FROM l.node_id THEN
        RAISE EXCEPTION 'attenuo: the leader lease and the leader epoch name another node or '
            'epoch at commit';
    END IF;
    RETURN NULL;
END $$;

CREATE TRIGGER cluster_epoch_no_insert_delete BEFORE INSERT OR DELETE ON cluster_epoch
    FOR EACH ROW EXECUTE FUNCTION cluster_refuse();
CREATE TRIGGER cluster_epoch_no_truncate BEFORE TRUNCATE ON cluster_epoch
    FOR EACH STATEMENT EXECUTE FUNCTION cluster_refuse();
CREATE TRIGGER cluster_epoch_takeover BEFORE UPDATE ON cluster_epoch
    FOR EACH ROW EXECUTE FUNCTION cluster_epoch_guard();
CREATE CONSTRAINT TRIGGER cluster_epoch_agrees AFTER UPDATE ON cluster_epoch
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION cluster_agrees();

CREATE TRIGGER cluster_lease_no_insert_delete BEFORE INSERT OR DELETE ON cluster_lease
    FOR EACH ROW EXECUTE FUNCTION cluster_refuse();
CREATE TRIGGER cluster_lease_no_truncate BEFORE TRUNCATE ON cluster_lease
    FOR EACH STATEMENT EXECUTE FUNCTION cluster_refuse();
CREATE TRIGGER cluster_lease_renew_or_take BEFORE UPDATE ON cluster_lease
    FOR EACH ROW EXECUTE FUNCTION cluster_lease_guard();
CREATE CONSTRAINT TRIGGER cluster_lease_agrees AFTER UPDATE ON cluster_lease
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION cluster_agrees();

-- What each node says of itself (plan PR 7b-2a): `cluster_nodes` is written only through
-- this function, which runs as the schema's owner (the runtime role may only read the table).
-- A row is bound to the process that made it: its first report stores the SHA-256 of a
-- random nonce that only that process knows, and every later report must give the nonce. So
-- the holder of the runtime credential can add rows of its own but cannot change another
-- node's. `last_seen` is the database's clock. Rows not seen for a day are removed, and no
-- more than 1024 rows are kept. The rows are advisory: nothing decides on them.
CREATE FUNCTION cluster_node_report(p_node TEXT, p_nonce BYTEA, p_role TEXT, p_epoch BIGINT,
                                    p_report TEXT) RETURNS BOOLEAN LANGUAGE plpgsql VOLATILE
    SECURITY DEFINER SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    stored BYTEA;
BEGIN
    IF p_node IS NULL OR length(p_node) NOT BETWEEN 1 AND 128 OR p_node !~ '^[!-~]+$'
       OR p_nonce IS NULL OR length(p_nonce) <> 32
       OR p_role IS NULL OR p_role NOT IN ('leader', 'standby', 'unknown')
       OR p_epoch IS NULL OR p_epoch < 0
       OR p_report IS NULL OR length(p_report) > 16384 THEN
        RAISE EXCEPTION 'attenuo: a node report names its node, nonce, role and epoch, and is '
            'at most 16 KiB';
    END IF;
    PERFORM p_report::jsonb;
    DELETE FROM {schema}.cluster_nodes n
        WHERE n.last_seen < pg_catalog.clock_timestamp() - interval '1 day';
    SELECT n.nonce_sha256 INTO stored FROM {schema}.cluster_nodes n
        WHERE n.node_id = p_node FOR UPDATE;
    IF NOT FOUND THEN
        IF (SELECT count(*) FROM {schema}.cluster_nodes) >= 1024 THEN
            RAISE EXCEPTION 'attenuo: 1024 nodes reported within a day; no new node is listed';
        END IF;
        INSERT INTO {schema}.cluster_nodes
            (node_id, nonce_sha256, first_seen, last_seen, role, epoch, report)
            VALUES (p_node, pg_catalog.sha256(p_nonce), pg_catalog.clock_timestamp(),
                    pg_catalog.clock_timestamp(), p_role, p_epoch, p_report);
        RETURN true;
    END IF;
    IF stored IS DISTINCT FROM pg_catalog.sha256(p_nonce) THEN
        RAISE EXCEPTION 'attenuo: the row of node % is written only by the process that made it',
            p_node;
    END IF;
    UPDATE {schema}.cluster_nodes n SET last_seen = pg_catalog.clock_timestamp(), role = p_role,
        epoch = p_epoch, report = p_report WHERE n.node_id = p_node;
    RETURN true;
END $$;
REVOKE ALL ON FUNCTION cluster_node_report(TEXT, BYTEA, TEXT, BIGINT, TEXT) FROM PUBLIC;

-- The digests in force (plan PR 7b-2a) are recorded only at the leader epoch now (its row
-- locked `FOR SHARE` until the commit, so no takeover commits in between), in the name of the
-- node that holds that epoch, and are never changed or removed. The time is the database's.
-- Who wrote a row is not something the database can tell (any login of the runtime role can
-- pass this check): a node trusts a row only when its signature verifies under a key its own
-- keys file lists (`crates/attenuo-audit/src/postgres/nodes.rs`).
CREATE FUNCTION cluster_in_force_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    leader BIGINT;
    holder TEXT;
BEGIN
    leader := {schema}.cluster_epoch_locked();
    SELECT e.node_id INTO holder FROM {schema}.cluster_epoch e WHERE e.id = 1;
    IF NEW.epoch IS DISTINCT FROM leader OR NEW.node_id IS DISTINCT FROM holder THEN
        RAISE EXCEPTION 'attenuo: digests in force are recorded only at the leader epoch now, '
            'in the name of the node that holds it';
    END IF;
    IF length(NEW.digests) > 4096 OR length(NEW.kid) > 64 OR length(NEW.signature) > 256 THEN
        RAISE EXCEPTION 'attenuo: a record of the digests in force is too long';
    END IF;
    NEW.recorded_at := pg_catalog.clock_timestamp();
    RETURN NEW;
END $$;

-- A key ceiling (plan PR 7b-2a) is inserted once per key and signer and never changed or
-- removed; its ceiling is capped at the audit head when it is inserted, so a row inserted
-- before the key was dropped can only name a lower seq than the one the drop would. The time
-- is the database's. The signature is checked by every reader.
CREATE FUNCTION audit_key_ceiling_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    h RECORD;
BEGIN
    SELECT * INTO h FROM {schema}.audit_head_row();
    IF NEW.ceiling > h.head_seq THEN
        NEW.ceiling := h.head_seq;
    END IF;
    IF length(NEW.kid) > 64 OR length(NEW.signer_kid) > 64 OR length(NEW.signature) > 256 THEN
        RAISE EXCEPTION 'attenuo: a key ceiling row is too long';
    END IF;
    NEW.recorded_at := pg_catalog.clock_timestamp();
    RETURN NEW;
END $$;

CREATE TRIGGER cluster_in_force_insert BEFORE INSERT ON cluster_in_force
    FOR EACH ROW EXECUTE FUNCTION cluster_in_force_guard();
CREATE TRIGGER cluster_in_force_no_change BEFORE UPDATE OR DELETE ON cluster_in_force
    FOR EACH ROW EXECUTE FUNCTION audit_refuse();
CREATE TRIGGER cluster_in_force_no_truncate BEFORE TRUNCATE ON cluster_in_force
    FOR EACH STATEMENT EXECUTE FUNCTION audit_refuse();
CREATE TRIGGER audit_key_ceilings_insert BEFORE INSERT ON audit_key_ceilings
    FOR EACH ROW EXECUTE FUNCTION audit_key_ceiling_guard();
CREATE TRIGGER audit_key_ceilings_no_change BEFORE UPDATE OR DELETE ON audit_key_ceilings
    FOR EACH ROW EXECUTE FUNCTION audit_refuse();
CREATE TRIGGER audit_key_ceilings_no_truncate BEFORE TRUNCATE ON audit_key_ceilings
    FOR EACH STATEMENT EXECUTE FUNCTION audit_refuse();

-- What the checkpoint sink delivered (plan PR 8): one row per delivery a leader recorded after
-- the sink answered, naming the sink by an id the server makes of its destination. A row is
-- inserted only at the leader epoch now, in the name of the node that holds it, and only for a
-- checkpoint (or prune anchor) stored with that seq and hash; it is never changed or removed.
-- Each row is signed with the leader's issuer key over its kind, seq, hash and sink, and a
-- reader counts only the rows that verify (`crates/attenuo-audit/src/postgres/deliveries.rs`):
-- a runtime login can insert rows, not ones that verify.
CREATE TABLE checkpoint_deliveries (
    id           BIGINT      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    kind         TEXT        NOT NULL CHECK (kind IN ('checkpoint', 'anchor')),
    seq          BIGINT      NOT NULL CHECK (seq >= 0),
    digest       TEXT        NOT NULL,
    sink         TEXT        NOT NULL,
    epoch        BIGINT      NOT NULL CHECK (epoch > 0),
    node_id      TEXT        NOT NULL,
    kid          TEXT        NOT NULL,
    signature    TEXT        NOT NULL,
    delivered_at TIMESTAMPTZ NOT NULL,
    UNIQUE (kind, seq, sink, signature)
);
CREATE INDEX checkpoint_deliveries_newest_idx ON checkpoint_deliveries (sink, kind, seq DESC);

CREATE FUNCTION checkpoint_delivery_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    leader BIGINT;
    holder TEXT;
BEGIN
    leader := {schema}.cluster_epoch_locked();
    SELECT e.node_id INTO holder FROM {schema}.cluster_epoch e WHERE e.id = 1;
    IF NEW.epoch IS DISTINCT FROM leader OR NEW.node_id IS DISTINCT FROM holder THEN
        RAISE EXCEPTION 'attenuo: a delivery is recorded only at the leader epoch now, in the '
            'name of the node that holds it';
    END IF;
    IF NEW.kind = 'checkpoint' AND NOT EXISTS (SELECT 1 FROM {schema}.checkpoints c
           WHERE c.seq = NEW.seq AND c.head_hash = NEW.digest) THEN
        RAISE EXCEPTION 'attenuo: a delivery names no stored checkpoint at seq %', NEW.seq;
    END IF;
    IF NEW.kind = 'anchor' AND NOT EXISTS (SELECT 1 FROM {schema}.audit_anchors a
           WHERE a.through_seq = NEW.seq AND a.through_hash = NEW.digest) THEN
        RAISE EXCEPTION 'attenuo: a delivery names no stored anchor through seq %', NEW.seq;
    END IF;
    IF length(NEW.digest) > 64 OR length(NEW.sink) > 64 OR length(NEW.kid) > 64
       OR length(NEW.signature) > 256 THEN
        RAISE EXCEPTION 'attenuo: a delivery row is too long';
    END IF;
    NEW.delivered_at := pg_catalog.clock_timestamp();
    RETURN NEW;
END $$;
CREATE TRIGGER checkpoint_deliveries_insert BEFORE INSERT ON checkpoint_deliveries
    FOR EACH ROW EXECUTE FUNCTION checkpoint_delivery_guard();
CREATE TRIGGER checkpoint_deliveries_no_change BEFORE UPDATE OR DELETE ON checkpoint_deliveries
    FOR EACH ROW EXECUTE FUNCTION audit_refuse();
CREATE TRIGGER checkpoint_deliveries_no_truncate BEFORE TRUNCATE ON checkpoint_deliveries
    FOR EACH STATEMENT EXECUTE FUNCTION audit_refuse();

-- `cluster_nodes` changes only through `cluster_node_report`, which runs as the schema's
-- owner: a role that is not the owner is refused even if it was granted more than `SELECT`.
CREATE FUNCTION cluster_nodes_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
BEGIN
    IF NOT pg_catalog.pg_has_role(current_user,
           (SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID), 'MEMBER') THEN
        RAISE EXCEPTION 'attenuo: cluster_nodes changes only through cluster_node_report';
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END $$;
CREATE TRIGGER cluster_nodes_changes BEFORE INSERT OR UPDATE OR DELETE ON cluster_nodes
    FOR EACH ROW EXECUTE FUNCTION cluster_nodes_guard();
CREATE TRIGGER cluster_nodes_no_truncate BEFORE TRUNCATE ON cluster_nodes
    FOR EACH STATEMENT EXECUTE FUNCTION cluster_refuse();
