-- Version 15 of the Postgres schema (ADR-0039 section 6; multi-tenancy plan PR 5, part 5c):
-- keeping and shipping a tenant's chain. Three changes, none of which reads or rewrites a row
-- of the default chain:
--
-- 1. `audit_pending` gets the `tenant` of each pending record (every row there now is the
--    default tenant's) and row-level security, as the other tenant tables. A pending record
--    goes to its own tenant's chain: the delete guard looks for it in `audit` for the default
--    tenant and in that tenant's rows of `tenant_audit` for any other, and the insert guard
--    holds a record to its row's tenant (the default tenant's names none).
-- 2. A tenant's chain is pruned as the default chain is (ADR-0015): the guards of version 14
--    that refused every delete and every anchor are replaced by the twins of version 5's
--    delete and anchor guards (`triggers.sql`), each reading the rows of the row's own tenant
--    where the original reads the one chain. They are relaxed only as far as the default
--    chain's: the prune role deletes, at or below the tenant's newest anchor, and an anchor is
--    written only by a prune of that tenant, in the transaction of its prune record.
-- 3. `checkpoint_deliveries` gets the `chain` a delivery is of: NULL for the default chain, so
--    every row there now and every default delivery stay as they are, or the tenant's name.
--
-- `audit_pending` stays empty of other tenants' rows until a tenant's pending record is
-- written, and the migration writes none. Under row-level security (the rule for later
-- migrations of version 13), a migration that read or wrote rows of a tenant table would need
-- a scope: this one only adds two columns with a constant default (`audit_pending.tenant` and
-- `checkpoint_deliveries.chain`, catalogue only), replaces functions and triggers and builds
-- an index (which reads the table under no policy), so it sets the platform scope for its own
-- transaction and reads no row under it. Row-level security on `audit_pending` (forced, with
-- the two policies of the other tenant tables) is turned on by the statements that follow
-- this script in the same migration (`pending_tenant_tables!(row_security)` in
-- `migrations.rs`).

SELECT pg_catalog.set_config('attenuo.scope', 'platform', true);

ALTER TABLE audit_pending ADD COLUMN tenant TEXT NOT NULL DEFAULT 'default';

-- A pending record names the record it holds (its `id`), and the record names the row's
-- tenant: a record of the default tenant names none, a record of another names it.
CREATE OR REPLACE FUNCTION audit_pending_check() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
BEGIN
    IF NEW.record_id IS DISTINCT FROM (NEW.record_json::json ->> 'id') THEN
        RAISE EXCEPTION 'attenuo: a pending record names another record id';
    END IF;
    IF (NEW.tenant = 'default' AND (NEW.record_json::json ->> 'tenant') IS NOT NULL)
       OR (NEW.tenant <> 'default'
           AND NEW.tenant IS DISTINCT FROM (NEW.record_json::json ->> 'tenant')) THEN
        RAISE EXCEPTION 'attenuo: a pending record of tenant % names another tenant',
            NEW.tenant;
    END IF;
    RETURN NEW;
END $$;

-- A pending record goes only once its record, the same record, is in its tenant's chain
-- (ADR-0037 section 5, rule 5): a row of `audit` for the default tenant, a row of that
-- tenant's chain in `tenant_audit` for any other, with its id and its `record_json`.
CREATE OR REPLACE FUNCTION audit_pending_delete_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
BEGIN
    IF OLD.tenant = 'default' THEN
        IF NOT EXISTS (SELECT 1 FROM {schema}.audit a
                       WHERE a.record_id = OLD.record_id AND a.record_json = OLD.record_json) THEN
            RAISE EXCEPTION 'attenuo: the pending record % is not in the audit log yet',
                OLD.record_id;
        END IF;
    ELSIF NOT EXISTS (SELECT 1 FROM {schema}.tenant_audit a
                      WHERE a.tenant = OLD.tenant AND a.record_id = OLD.record_id
                        AND a.record_json = OLD.record_json) THEN
        RAISE EXCEPTION 'attenuo: the pending record % is not in the audit chain of tenant % yet',
            OLD.record_id, OLD.tenant;
    END IF;
    RETURN OLD;
END $$;

DROP TRIGGER tenant_audit_no_delete ON tenant_audit;
DROP TRIGGER tenant_checkpoints_no_delete ON tenant_checkpoints;
DROP TRIGGER tenant_audit_anchors_no_change ON tenant_audit_anchors;
DROP FUNCTION tenant_audit_not_pruned();

-- `audit_delete_guard` for one tenant: only the prune role deletes, and only a row at or below
-- its tenant's newest anchor.
CREATE FUNCTION tenant_audit_delete_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    through BIGINT;
BEGIN
    IF NOT {schema}.audit_may_prune() THEN
        RAISE EXCEPTION 'attenuo: only the prune role deletes audit rows';
    END IF;
    SELECT max(a.through_seq) INTO through FROM {schema}.tenant_audit_anchors a
        WHERE a.tenant = OLD.tenant;
    IF through IS NULL OR OLD.seq > through THEN
        RAISE EXCEPTION 'attenuo: the audit row of tenant % at seq % is not covered by a prune '
            'anchor', OLD.tenant, OLD.seq;
    END IF;
    RETURN OLD;
END $$;

-- `checkpoint_delete_guard` for one tenant: strictly below its tenant's newest anchor.
CREATE FUNCTION tenant_checkpoint_delete_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    through BIGINT;
BEGIN
    IF NOT {schema}.audit_may_prune() THEN
        RAISE EXCEPTION 'attenuo: only the prune role deletes checkpoints';
    END IF;
    SELECT max(a.through_seq) INTO through FROM {schema}.tenant_audit_anchors a
        WHERE a.tenant = OLD.tenant;
    IF through IS NULL OR OLD.seq >= through THEN
        RAISE EXCEPTION 'attenuo: the checkpoint of tenant % at seq % is not below a prune '
            'anchor', OLD.tenant, OLD.seq;
    END IF;
    RETURN OLD;
END $$;

-- `audit_anchor_insert_guard` for one tenant: stored as deleting and not shipped; its prune
-- record is its tenant's head, written by this transaction; its boundary is below that, past
-- the tenant's newest anchor (which it names as the previous one), with the tenant's row and
-- stored checkpoint there both of `through_hash`.
CREATE FUNCTION tenant_audit_anchor_insert_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
DECLARE
    h RECORD;
    newest BIGINT;
    written_by TEXT;
    row_hash TEXT;
    cp_hash TEXT;
BEGIN
    SELECT * INTO h FROM {schema}.tenant_audit_head_row(NEW.tenant);
    IF NEW.state IS DISTINCT FROM 'deleting' OR NEW.shipped_at IS NOT NULL THEN
        RAISE EXCEPTION 'attenuo: an anchor is stored as deleting and not shipped';
    END IF;
    IF NEW.prune_seq IS DISTINCT FROM h.head_seq
       OR NEW.prune_entry_hash IS DISTINCT FROM h.head_hash THEN
        RAISE EXCEPTION 'attenuo: an anchor''s prune record is the head of its tenant''s chain';
    END IF;
    SELECT a.xmin::text INTO written_by FROM {schema}.tenant_audit a
        WHERE a.tenant = NEW.tenant AND a.seq = NEW.prune_seq;
    IF written_by IS DISTINCT FROM
       ((pg_catalog.pg_current_xact_id()::text::numeric % 4294967296)::bigint)::text THEN
        RAISE EXCEPTION 'attenuo: an anchor''s prune record is written in its transaction';
    END IF;
    SELECT max(a.through_seq) INTO newest FROM {schema}.tenant_audit_anchors a
        WHERE a.tenant = NEW.tenant;
    IF NEW.through_seq >= NEW.prune_seq OR NEW.through_seq <= COALESCE(newest, 0)
       OR NEW.previous_through_seq IS DISTINCT FROM newest THEN
        RAISE EXCEPTION 'attenuo: an anchor''s boundary is past the newest anchor and below '
            'its prune record, and names the newest anchor as the previous one';
    END IF;
    SELECT a.entry_hash INTO row_hash FROM {schema}.tenant_audit a
        WHERE a.tenant = NEW.tenant AND a.seq = NEW.through_seq;
    SELECT c.head_hash INTO cp_hash FROM {schema}.tenant_checkpoints c
        WHERE c.tenant = NEW.tenant AND c.seq = NEW.through_seq;
    IF row_hash IS NULL OR row_hash IS DISTINCT FROM NEW.through_hash
       OR cp_hash IS DISTINCT FROM NEW.through_hash THEN
        RAISE EXCEPTION 'attenuo: an anchor''s boundary is a row with a checkpoint, of its hash';
    END IF;
    RETURN NEW;
END $$;

-- `audit_anchor_update_guard` for one tenant: only `state` (deleting to done) and `shipped_at`
-- (set once) change, both by the prune role only, and the row keeps its tenant.
CREATE FUNCTION tenant_audit_anchor_update_guard() RETURNS trigger LANGUAGE plpgsql
    SET search_path = pg_catalog, {schema}, pg_temp AS $$
BEGIN
    IF (NEW.tenant, NEW.through_seq, NEW.through_hash, NEW.prune_seq, NEW.prune_entry_hash,
        NEW.previous_through_seq, NEW.archive_sha256, NEW.at, NEW.kid, NEW.signature)
       IS DISTINCT FROM
       (OLD.tenant, OLD.through_seq, OLD.through_hash, OLD.prune_seq, OLD.prune_entry_hash,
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

CREATE TRIGGER tenant_audit_delete BEFORE DELETE ON tenant_audit
    FOR EACH ROW EXECUTE FUNCTION tenant_audit_delete_guard();
CREATE TRIGGER tenant_checkpoints_delete BEFORE DELETE ON tenant_checkpoints
    FOR EACH ROW EXECUTE FUNCTION tenant_checkpoint_delete_guard();
CREATE TRIGGER tenant_audit_anchors_insert BEFORE INSERT ON tenant_audit_anchors
    FOR EACH ROW EXECUTE FUNCTION tenant_audit_anchor_insert_guard();
CREATE TRIGGER tenant_audit_anchors_no_delete BEFORE DELETE ON tenant_audit_anchors
    FOR EACH ROW EXECUTE FUNCTION tenant_chain_refuse();
CREATE TRIGGER tenant_audit_anchors_update BEFORE UPDATE ON tenant_audit_anchors
    FOR EACH ROW EXECUTE FUNCTION tenant_audit_anchor_update_guard();

-- The first record of each run of a tenant, for the live-run guard of its prune, as
-- `audit_chain_id_idx` serves the default chain's.
CREATE INDEX tenant_audit_chain_id_idx ON tenant_audit (tenant, chain_id, seq);

-- A delivery of a tenant's checkpoint or anchor names its chain, and names a checkpoint or an
-- anchor stored in that chain; a delivery of the default chain names none, and is checked as
-- version 5 checks it.
ALTER TABLE checkpoint_deliveries ADD COLUMN chain TEXT NULL
    CHECK (chain ~ '^[a-z][a-z0-9-]{0,39}$' AND chain <> 'default');

CREATE OR REPLACE FUNCTION checkpoint_delivery_guard() RETURNS trigger LANGUAGE plpgsql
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
    IF NEW.chain IS NULL THEN
        IF NEW.kind = 'checkpoint' AND NOT EXISTS (SELECT 1 FROM {schema}.checkpoints c
               WHERE c.seq = NEW.seq AND c.head_hash = NEW.digest) THEN
            RAISE EXCEPTION 'attenuo: a delivery names no stored checkpoint at seq %', NEW.seq;
        END IF;
        IF NEW.kind = 'anchor' AND NOT EXISTS (SELECT 1 FROM {schema}.audit_anchors a
               WHERE a.through_seq = NEW.seq AND a.through_hash = NEW.digest) THEN
            RAISE EXCEPTION 'attenuo: a delivery names no stored anchor through seq %', NEW.seq;
        END IF;
    ELSE
        IF NEW.kind = 'checkpoint' AND NOT EXISTS (SELECT 1 FROM {schema}.tenant_checkpoints c
               WHERE c.tenant = NEW.chain AND c.seq = NEW.seq AND c.head_hash = NEW.digest) THEN
            RAISE EXCEPTION 'attenuo: a delivery names no stored checkpoint of tenant % at seq %',
                NEW.chain, NEW.seq;
        END IF;
        IF NEW.kind = 'anchor' AND NOT EXISTS (SELECT 1 FROM {schema}.tenant_audit_anchors a
               WHERE a.tenant = NEW.chain AND a.through_seq = NEW.seq
                 AND a.through_hash = NEW.digest) THEN
            RAISE EXCEPTION 'attenuo: a delivery names no stored anchor of tenant % through seq %',
                NEW.chain, NEW.seq;
        END IF;
    END IF;
    IF length(NEW.digest) > 64 OR length(NEW.sink) > 64 OR length(NEW.kid) > 64
       OR length(NEW.signature) > 256 THEN
        RAISE EXCEPTION 'attenuo: a delivery row is too long';
    END IF;
    NEW.delivered_at := pg_catalog.clock_timestamp();
    RETURN NEW;
END $$;
