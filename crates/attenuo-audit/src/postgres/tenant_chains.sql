-- Version 14 of the Postgres schema (ADR-0039 section 6; multi-tenancy plan PR 5, part 5a):
-- one audit chain per tenant. The default tenant's chain stays where it is (`audit`,
-- `checkpoints`, `audit_anchors`, `audit_head`, and the triggers of version 5, unchanged).
-- Every other tenant's chain is its rows of the tables below, keyed by the tenant.
--
-- The triggers are those of version 5 (`triggers.sql`, ADR-0037 section 8) made once more for
-- the tenant tables, from one template: each function below is its version 5 namesake with
-- `tenant_` in front, reading and writing the rows of the row's own tenant where the original
-- reads the one chain. So a tenant's head is checked against that tenant's rows only, and a
-- row is checked against its own tenant's head and genesis. On top of version 5, a row's
-- record must name its tenant (`record_json`'s `tenant`), and a head starts at seq 0 at its
-- tenant's genesis (`tenant_genesis`). No anchor is written in this version: a tenant's chain
-- is not pruned yet (part 5c), so its anchor insert, and every delete, is refused.
--
-- As in version 5, every function has its `search_path` fixed, names every table with its
-- schema, and is owned by the migration's role. The functions are not `SECURITY DEFINER`: they
-- run as the caller, under the caller's row-level security, so a trigger reads only the rows
-- of the transaction's tenant, which are the rows of the tenant it checks (a statement for
-- another tenant's rows fails the policy's check before or after these). `cluster_epoch_guard`
-- is the one exception, made again at the end of this file.

CREATE TABLE chain_meta (
    tenant          TEXT    PRIMARY KEY
                    CHECK (tenant ~ '^[a-z][a-z0-9-]{0,39}$' AND tenant <> 'default'),
    genesis_version INTEGER NOT NULL CHECK (genesis_version = 2),
    v2_from_seq     BIGINT  NOT NULL CHECK (v2_from_seq = 1)
);

CREATE TABLE tenant_audit_heads (
    tenant     TEXT   PRIMARY KEY REFERENCES chain_meta (tenant),
    seq        BIGINT NOT NULL CHECK (seq >= 0),
    entry_hash TEXT   NOT NULL,
    epoch      BIGINT NOT NULL CHECK (epoch >= 0),
    seq_xid    XID8   NULL
);

CREATE TABLE tenant_audit (
    tenant              TEXT   NOT NULL,
    seq                 BIGINT NOT NULL CHECK (seq > 0),
    prev_hash           TEXT   NOT NULL,
    entry_hash          TEXT   NOT NULL,
    record_id           TEXT   NOT NULL,
    at                  TEXT   NOT NULL,
    decision            TEXT   NOT NULL,
    reason              TEXT   NOT NULL,
    originating_subject TEXT   NOT NULL,
    agents              TEXT   NOT NULL,
    chain_depth         BIGINT NOT NULL,
    chain_digest        TEXT   NOT NULL,
    leases              TEXT   NOT NULL,
    server              TEXT   NOT NULL,
    tool                TEXT   NOT NULL,
    arguments_digest    TEXT   NOT NULL,
    session_id          TEXT   NULL,
    policy_ids          TEXT   NOT NULL,
    record_json         TEXT   NOT NULL,
    kind                TEXT   NOT NULL,
    chain_id            TEXT   NULL,
    epoch               BIGINT NOT NULL,
    PRIMARY KEY (tenant, seq),
    UNIQUE (tenant, entry_hash)
);
CREATE INDEX tenant_audit_record_id_idx ON tenant_audit (tenant, record_id);

CREATE TABLE tenant_checkpoints (
    tenant    TEXT   NOT NULL,
    seq       BIGINT NOT NULL CHECK (seq >= 0),
    head_hash TEXT   NOT NULL,
    at        TEXT   NOT NULL,
    kid       TEXT   NOT NULL,
    signature TEXT   NOT NULL,
    PRIMARY KEY (tenant, seq)
);

CREATE TABLE tenant_audit_anchors (
    tenant               TEXT   NOT NULL,
    through_seq          BIGINT NOT NULL CHECK (through_seq > 0),
    through_hash         TEXT   NOT NULL,
    prune_seq            BIGINT NOT NULL,
    prune_entry_hash     TEXT   NOT NULL,
    previous_through_seq BIGINT NULL,
    archive_sha256       TEXT   NULL,
    at                   TEXT   NOT NULL,
    kid                  TEXT   NOT NULL,
    signature            TEXT   NOT NULL,
    state                TEXT   NOT NULL CHECK (state IN ('deleting', 'done')),
    shipped_at           TEXT   NULL,
    PRIMARY KEY (tenant, through_seq),
    UNIQUE (tenant, prune_seq)
);

-- The genesis hash of the chain of `t` (`genesis_v2` in `crates/attenuo-audit/src/chain.rs`):
-- SHA-256, hex, of the bytes `["attenuo-genesis-v2","<t>"]`. A tenant name holds only `a-z`,
-- `0-9` and `-` (checked here again), so it needs no escaping.
CREATE FUNCTION tenant_genesis(t TEXT) RETURNS TEXT LANGUAGE plpgsql IMMUTABLE STRICT
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
BEGIN
    IF t !~ '^[a-z][a-z0-9-]{0,39}$' OR t = 'default' THEN
        RAISE EXCEPTION 'attenuo: % is not the name of a tenant chain', t;
    END IF;
    RETURN pg_catalog.encode(pg_catalog.sha256(pg_catalog.convert_to(
        '["attenuo-genesis-v2","' || t || '"]', 'UTF8')), 'hex');
END $$;

-- The head of the chain of `t`: `(seq, entry_hash, epoch)` of its row. A missing row is an
-- error, so no check below compares with NULL and passes.
CREATE FUNCTION tenant_audit_head_row(t TEXT, OUT head_seq BIGINT, OUT head_hash TEXT,
                                      OUT head_epoch BIGINT)
    LANGUAGE plpgsql STABLE
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
BEGIN
    SELECT h.seq, h.entry_hash, h.epoch INTO head_seq, head_hash, head_epoch
        FROM {schema}.tenant_audit_heads h WHERE h.tenant = t;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'attenuo: the audit head row of tenant % is missing', t;
    END IF;
END $$;

-- `chain_meta`: a row is made once, at version 2 from seq 1 (the checks of the table), and
-- never changed or removed.
CREATE FUNCTION tenant_chain_refuse() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
BEGIN
    RAISE EXCEPTION 'attenuo: % on % is refused: a tenant chain''s rows are append-only',
        TG_OP, TG_TABLE_NAME;
END $$;

-- A new head starts the chain of its tenant: at seq 0, at the tenant's genesis, of the leader
-- epoch now (locked `FOR SHARE` until the commit), with its `chain_meta` row there.
CREATE FUNCTION tenant_audit_head_start() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    leader BIGINT;
BEGIN
    IF NEW.seq IS DISTINCT FROM 0 OR NEW.seq_xid IS NOT NULL
       OR NEW.entry_hash IS DISTINCT FROM {schema}.tenant_genesis(NEW.tenant) THEN
        RAISE EXCEPTION 'attenuo: the audit head of tenant % starts at seq 0, at its genesis',
            NEW.tenant;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM {schema}.chain_meta m
                   WHERE m.tenant = NEW.tenant AND m.genesis_version = 2) THEN
        RAISE EXCEPTION 'attenuo: the audit head of tenant % needs its chain_meta row',
            NEW.tenant;
    END IF;
    leader := {schema}.cluster_epoch_locked();
    IF NEW.epoch IS DISTINCT FROM leader THEN
        RAISE EXCEPTION 'attenuo: the audit head of tenant % starts at the leader epoch %, '
            'not at %', NEW.tenant, leader, NEW.epoch;
    END IF;
    RETURN NEW;
END $$;

-- `audit_head_grows` for one tenant's head: it keeps its tenant, only grows in seq and in
-- epoch, and moves at the leader epoch now; `seq_xid` is set here only.
CREATE FUNCTION tenant_audit_head_grows() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    leader BIGINT;
BEGIN
    IF NEW.tenant IS DISTINCT FROM OLD.tenant OR NEW.seq < OLD.seq OR NEW.epoch < OLD.epoch THEN
        RAISE EXCEPTION 'attenuo: the audit head of tenant % only moves forward', OLD.tenant;
    END IF;
    NEW.seq_xid := OLD.seq_xid;
    IF (NEW.seq, NEW.entry_hash, NEW.epoch) IS DISTINCT FROM (OLD.seq, OLD.entry_hash, OLD.epoch)
    THEN
        NEW.seq_xid := pg_catalog.pg_current_xact_id();
        leader := {schema}.cluster_epoch_locked();
        IF NEW.epoch IS DISTINCT FROM leader THEN
            RAISE EXCEPTION 'attenuo: the audit head of tenant % moves at the leader epoch %, '
                'not at %', OLD.tenant, leader, NEW.epoch;
        END IF;
    END IF;
    RETURN NEW;
END $$;

-- `audit_chain_check` for a row of one tenant's chain: past its tenant's head and next after
-- it (or after a row of this transaction), linked to the row before it or to the head's hash
-- (the genesis at seq 0), hashed as `audit_entry_hash`, its record id and time its record's,
-- its record naming its tenant, at most a day ahead of the clock (but for the schema's
-- owner), and of the leader epoch now.
CREATE FUNCTION tenant_audit_chain_check() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    h RECORD;
    before TEXT;
    leader BIGINT;
BEGIN
    IF NEW.prev_hash !~ '^[0-9a-f]{64}$' OR NEW.entry_hash !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % has a malformed hash',
            NEW.tenant, NEW.seq;
    END IF;
    leader := {schema}.cluster_epoch_locked();
    IF NEW.epoch IS DISTINCT FROM leader THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % is of epoch %, the leader '
            'epoch is %', NEW.tenant, NEW.seq, NEW.epoch, leader;
    END IF;
    SELECT * INTO h FROM {schema}.tenant_audit_head_row(NEW.tenant);
    IF NEW.seq <= h.head_seq THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % is not past the head at '
            'seq %', NEW.tenant, NEW.seq, h.head_seq;
    END IF;
    IF NEW.seq - 1 = h.head_seq THEN
        before := h.head_hash;
    ELSE
        SELECT a.entry_hash INTO before FROM {schema}.tenant_audit a
            WHERE a.tenant = NEW.tenant AND a.seq = NEW.seq - 1;
    END IF;
    IF before IS NULL OR before <> NEW.prev_hash THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % does not link to the row '
            'before it', NEW.tenant, NEW.seq;
    END IF;
    IF NEW.entry_hash IS DISTINCT FROM
       {schema}.audit_entry_hash(NEW.seq, NEW.prev_hash, NEW.record_json) THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % does not hash to its '
            'entry_hash', NEW.tenant, NEW.seq;
    END IF;
    IF NEW.record_id IS DISTINCT FROM (NEW.record_json::json ->> 'id') THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % names another record id',
            NEW.tenant, NEW.seq;
    END IF;
    IF NEW.tenant IS DISTINCT FROM (NEW.record_json::json ->> 'tenant') THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % names another tenant in '
            'its record', NEW.tenant, NEW.seq;
    END IF;
    IF NEW.at IS NULL OR NEW.at IS DISTINCT FROM (NEW.record_json::json ->> 'at')
       OR NEW.at !~ ('^[0-9]{4}-[0-9]{2}-[0-9]{2}T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]'
                     '([.][0-9]{1,9})?(Z|[+-][0-9]{2}:[0-9]{2})$') THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % names another time than '
            'its record', NEW.tenant, NEW.seq;
    END IF;
    IF NEW.at::timestamptz > pg_catalog.clock_timestamp() + interval '1 day'
       AND NOT pg_catalog.pg_has_role(current_user,
           (SELECT c.relowner FROM pg_catalog.pg_class c WHERE c.oid = TG_RELID), 'MEMBER') THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % is dated more than a day '
            'ahead of the clock', NEW.tenant, NEW.seq;
    END IF;
    RETURN NEW;
END $$;

-- `audit_head_check` for one tenant, at commit: the tenant's head names the largest seq of its
-- rows and that row's hash (seq 0 for a chain with no row), and a row is of the leader epoch
-- when its check runs. Each tenant's head is checked against its own rows only.
CREATE FUNCTION tenant_audit_head_check() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    h RECORD;
    top_seq BIGINT;
    top_hash TEXT;
BEGIN
    SELECT * INTO h FROM {schema}.tenant_audit_head_row(NEW.tenant);
    IF TG_TABLE_NAME = 'tenant_audit' AND NEW.epoch IS DISTINCT FROM
       (SELECT e.epoch FROM {schema}.cluster_epoch e WHERE e.id = 1) THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % is of epoch %, not the '
            'leader epoch at commit', NEW.tenant, NEW.seq, NEW.epoch;
    END IF;
    SELECT a.seq, a.entry_hash INTO top_seq, top_hash
        FROM {schema}.tenant_audit a WHERE a.tenant = NEW.tenant ORDER BY a.seq DESC LIMIT 1;
    IF top_seq IS NULL THEN
        IF h.head_seq IS DISTINCT FROM 0 THEN
            RAISE EXCEPTION 'attenuo: the audit head of tenant % names seq %, but its chain is '
                'empty', NEW.tenant, h.head_seq;
        END IF;
    ELSIF top_seq IS DISTINCT FROM h.head_seq OR top_hash IS DISTINCT FROM h.head_hash THEN
        RAISE EXCEPTION 'attenuo: the audit head of tenant % names seq %, but its newest row is '
            'seq %', NEW.tenant, h.head_seq, top_seq;
    END IF;
    RETURN NULL;
END $$;

-- `checkpoint_insert_guard` for one tenant: a new checkpoint names a row of its tenant that is
-- there (the head's hash at the head's seq, the genesis at seq 0 of an empty chain).
CREATE FUNCTION tenant_checkpoint_insert_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    h RECORD;
    expected TEXT;
BEGIN
    SELECT * INTO h FROM {schema}.tenant_audit_head_row(NEW.tenant);
    IF NEW.seq > h.head_seq THEN
        RAISE EXCEPTION 'attenuo: a checkpoint of tenant % at seq % is past the head at seq %',
            NEW.tenant, NEW.seq, h.head_seq;
    END IF;
    IF NEW.seq = h.head_seq THEN
        expected := h.head_hash;
    ELSE
        SELECT a.entry_hash INTO expected FROM {schema}.tenant_audit a
            WHERE a.tenant = NEW.tenant AND a.seq = NEW.seq;
    END IF;
    IF expected IS NULL OR expected IS DISTINCT FROM NEW.head_hash THEN
        RAISE EXCEPTION 'attenuo: the checkpoint of tenant % at seq % names another hash than '
            'the row there', NEW.tenant, NEW.seq;
    END IF;
    RETURN NEW;
END $$;

-- No tenant chain is pruned in this version: no anchor is written, no row is deleted.
CREATE FUNCTION tenant_audit_not_pruned() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
BEGIN
    RAISE EXCEPTION 'attenuo: % on % is refused: a tenant chain is not pruned by this version',
        TG_OP, TG_TABLE_NAME;
END $$;

CREATE TRIGGER chain_meta_no_change BEFORE UPDATE OR DELETE ON chain_meta
    FOR EACH ROW EXECUTE FUNCTION tenant_chain_refuse();
CREATE TRIGGER chain_meta_no_truncate BEFORE TRUNCATE ON chain_meta
    FOR EACH STATEMENT EXECUTE FUNCTION tenant_chain_refuse();

CREATE TRIGGER tenant_audit_heads_start BEFORE INSERT ON tenant_audit_heads
    FOR EACH ROW EXECUTE FUNCTION tenant_audit_head_start();
CREATE TRIGGER tenant_audit_heads_no_delete BEFORE DELETE ON tenant_audit_heads
    FOR EACH ROW EXECUTE FUNCTION tenant_chain_refuse();
CREATE TRIGGER tenant_audit_heads_no_truncate BEFORE TRUNCATE ON tenant_audit_heads
    FOR EACH STATEMENT EXECUTE FUNCTION tenant_chain_refuse();
CREATE TRIGGER tenant_audit_heads_forward BEFORE UPDATE ON tenant_audit_heads
    FOR EACH ROW EXECUTE FUNCTION tenant_audit_head_grows();
CREATE CONSTRAINT TRIGGER tenant_audit_heads_name_the_top AFTER INSERT OR UPDATE
    ON tenant_audit_heads DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION tenant_audit_head_check();

CREATE TRIGGER tenant_audit_no_update BEFORE UPDATE ON tenant_audit
    FOR EACH ROW EXECUTE FUNCTION tenant_chain_refuse();
CREATE TRIGGER tenant_audit_no_truncate BEFORE TRUNCATE ON tenant_audit
    FOR EACH STATEMENT EXECUTE FUNCTION tenant_chain_refuse();
CREATE TRIGGER tenant_audit_no_delete BEFORE DELETE ON tenant_audit
    FOR EACH ROW EXECUTE FUNCTION tenant_audit_not_pruned();
CREATE TRIGGER tenant_audit_chain BEFORE INSERT ON tenant_audit
    FOR EACH ROW EXECUTE FUNCTION tenant_audit_chain_check();
CREATE CONSTRAINT TRIGGER tenant_audit_head_covers AFTER INSERT ON tenant_audit
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION tenant_audit_head_check();

CREATE TRIGGER tenant_checkpoints_no_update BEFORE UPDATE ON tenant_checkpoints
    FOR EACH ROW EXECUTE FUNCTION tenant_chain_refuse();
CREATE TRIGGER tenant_checkpoints_no_truncate BEFORE TRUNCATE ON tenant_checkpoints
    FOR EACH STATEMENT EXECUTE FUNCTION tenant_chain_refuse();
CREATE TRIGGER tenant_checkpoints_no_delete BEFORE DELETE ON tenant_checkpoints
    FOR EACH ROW EXECUTE FUNCTION tenant_audit_not_pruned();
CREATE TRIGGER tenant_checkpoints_insert BEFORE INSERT ON tenant_checkpoints
    FOR EACH ROW EXECUTE FUNCTION tenant_checkpoint_insert_guard();

CREATE TRIGGER tenant_audit_anchors_no_change BEFORE INSERT OR UPDATE OR DELETE
    ON tenant_audit_anchors FOR EACH ROW EXECUTE FUNCTION tenant_audit_not_pruned();
CREATE TRIGGER tenant_audit_anchors_no_truncate BEFORE TRUNCATE ON tenant_audit_anchors
    FOR EACH STATEMENT EXECUTE FUNCTION tenant_chain_refuse();

-- `cluster_epoch_guard` of version 5, made again: a takeover is also refused in a transaction
-- that moved the head of any tenant's chain, as it is for the default chain's head. The
-- function reads every tenant's head, which row-level security would hide from a transaction
-- of one tenant or of none, so it sets `attenuo.scope` to `platform` (a scope that reads rows
-- and writes none) for that one read, and sets it back to what the transaction had right
-- after. It is set with `set_config` in the body, as the stores set it, not with a `SET`
-- clause on the function: Postgres refuses a role that is not a superuser a `SET` clause on a
-- setting no extension defines.
CREATE OR REPLACE FUNCTION cluster_epoch_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    l RECORD;
    scope TEXT;
    moved BOOLEAN;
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
    scope := pg_catalog.current_setting('attenuo.scope', true);
    PERFORM pg_catalog.set_config('attenuo.scope', 'platform', true);
    moved := EXISTS (SELECT 1 FROM {schema}.tenant_audit_heads t
                     WHERE t.seq_xid = pg_catalog.pg_current_xact_id());
    PERFORM pg_catalog.set_config('attenuo.scope', COALESCE(scope, ''), true);
    IF moved THEN
        RAISE EXCEPTION 'attenuo: no takeover in a transaction that moved a tenant''s audit head';
    END IF;
    RETURN NEW;
END $$;
