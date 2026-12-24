//! Key ceilings per chain (schema 20; the tenancy design, section 4.8): a key a chain's keys
//! dropped is trusted for that chain's rows at or below a ceiling stored for that chain, signed
//! by a key of that chain over bytes that name it. Each test makes its attack as the role that
//! could make it: the runtime role where it has the grant, the superuser (the tests' login,
//! past any row-level security) where only the schema's owner could.

use attenuo_audit::{
    AuditChainsIn, AuditError, AuditLog, AuditSink, CeilingWrite, CheckpointTrust, ClusterStore,
    KeyCeiling, PostgresAudit, KEY_CEILING_CONTEXT, KEY_CEILING_V2_CONTEXT,
};
use attenuo_core::TenantId;

use crate::audit::{issuer, keys, keys_of, limits, prune_record, refused_with, signed, sql};
use crate::common::record;
use crate::tenant_chain::{ready, sqlite_source, t, PLAIN};
use crate::{base, Schema};

/// The checkpoints of the chain of `tenant` that count for `log`, as `(seq, kid)`.
fn counted(log: &PostgresAudit, tenant: &TenantId) -> Vec<(u64, String)> {
    log.chain_checkpoints_between(tenant, 0, u64::MAX)
        .unwrap()
        .into_iter()
        .map(|c| (c.seq, c.kid))
        .collect()
}

/// The chain of `tenant` given the keys of `file` (its keys file), as a start or a reload
/// gives them.
fn give(log: &PostgresAudit, tenant: &TenantId, file: &attenuo_audit::CheckpointKeys) {
    log.chain_apply_trust(tenant, CheckpointTrust::of_keys(file))
        .unwrap();
}

/// The cluster store of the test's node.
fn cluster(schema: &Schema) -> ClusterStore {
    ClusterStore::open(&schema.config, &schema.fence, "node-a").unwrap()
}

/// A tenant's chain signed by `old` up to seq 6 (checkpoints at 3 and 6), then by `new`, whose
/// keys file lists `new` alone: `old` counts for nothing until a ceiling of that chain is
/// stored. With the ceiling at 4, the checkpoint at 3 counts and the one at 6 does not; the
/// chain's own reads and its trust say so, and the ceiling is the chain's
/// (`ceilings_of`). The guard caps a ceiling at the chain's head; a second signer's row can
/// only lower it; a row is never stored for the default tenant through this call.
#[test]
fn a_dropped_key_vouches_for_its_own_chain_up_to_its_stored_ceiling_only() {
    let Some(schema) =
        ready("a_dropped_key_vouches_for_its_own_chain_up_to_its_stored_ceiling_only")
    else {
        return;
    };
    let log = signed(&schema, &issuer(), 3);
    log.chains_require_own_keys();
    let a = t("chain-a");
    let (old, new, second) = (issuer(), issuer(), issuer());
    log.chain_set_signer(&a, Some(old.detached_signer()))
        .unwrap();
    give(&log, &a, &keys(&old));
    for i in 0..6 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
    }
    log.chain_settle_checkpoints(&a).unwrap();
    assert_eq!(counted(&log, &a), [(3, old.key_id()), (6, old.key_id())]);

    // The keys file drops `old`: nothing it signed counts.
    log.chain_set_signer(&a, Some(new.detached_signer()))
        .unwrap();
    give(&log, &a, &keys(&new));
    assert_eq!(counted(&log, &a), []);
    assert_eq!(log.chain_trust(&a).ceiling(&old.key_id()), None);

    // A ceiling of the chain, signed by its key: `old` counts up to it.
    let store = cluster(&schema);
    let old_key = old.detached_signer().public_key();
    assert_eq!(
        store
            .record_chain_key_ceiling(&a, &old.key_id(), &old_key, 4, &new.detached_signer())
            .unwrap(),
        CeilingWrite::Inserted(4)
    );
    give(&log, &a, &keys(&new));
    let trust = log.chain_trust(&a);
    assert_eq!(trust.ceiling(&old.key_id()), Some(4));
    assert_eq!(trust.ceilings_of(), Some(&a));
    assert_eq!(counted(&log, &a), [(3, old.key_id())]);
    // The chain goes on under its new key.
    for i in 6..9 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
    }
    log.chain_settle_checkpoints(&a).unwrap();
    let under_new = |c: &[(u64, String)]| {
        c.iter()
            .filter(|(s, _)| *s > 6)
            .all(|(_, k)| *k == new.key_id())
    };
    let now = counted(&log, &a);
    assert_eq!(now[0], (3, old.key_id()));
    assert!(
        now.len() > 1 && now[1..].iter().all(|(s, _)| *s > 6),
        "{now:?}"
    );
    assert!(under_new(&now), "{now:?}");
    // The same signer again: the row there is given back, not raised.
    match store
        .record_chain_key_ceiling(&a, &old.key_id(), &old_key, 8, &new.detached_signer())
        .unwrap()
    {
        CeilingWrite::Present(row) => {
            assert_eq!((row.ceiling, row.chain.as_deref()), (4, Some("chain-a")));
        }
        other => panic!("{other:?}"),
    }
    // Another key of the chain stores a higher one: the lowest that verifies counts.
    assert_eq!(
        store
            .record_chain_key_ceiling(&a, &old.key_id(), &old_key, 7, &second.detached_signer())
            .unwrap(),
        CeilingWrite::Inserted(7)
    );
    give(&log, &a, &keys_of(&[&new, &second]));
    assert_eq!(log.chain_trust(&a).ceiling(&old.key_id()), Some(4));
    // Past the chain's head, the guard caps a row at the head (and its signature, over the
    // higher ceiling, then does not verify).
    let third = issuer();
    let head = log.chain_head(&a).unwrap().unwrap().seq;
    assert_eq!(
        store
            .record_chain_key_ceiling(&a, &old.key_id(), &old_key, 1000, &third.detached_signer())
            .unwrap(),
        CeilingWrite::Inserted(head)
    );
    give(&log, &a, &keys_of(&[&new, &second, &third]));
    assert_eq!(log.chain_trust(&a).ceiling(&old.key_id()), Some(4));
    // Listed again, for every row.
    give(&log, &a, &keys_of(&[&new, &old]));
    assert_eq!(log.chain_trust(&a).ceiling(&old.key_id()), None);
    let all = counted(&log, &a);
    assert_eq!(all[..2], [(3, old.key_id()), (6, old.key_id())]);
    assert!(under_new(&all), "{all:?}");
    // Dropped again: back under its stored ceiling.
    give(&log, &a, &keys(&new));
    assert_eq!(counted(&log, &a), now);
    // A ceiling of this chain naming another chain's key, signed by this chain's key: the key
    // stays the other chain's alone.
    let o = t("chain-o");
    let theirs = issuer();
    log.chain_set_signer(&o, Some(theirs.detached_signer()))
        .unwrap();
    give(&log, &o, &keys(&theirs));
    store
        .record_chain_key_ceiling(
            &a,
            &theirs.key_id(),
            &theirs.detached_signer().public_key(),
            1,
            &new.detached_signer(),
        )
        .unwrap();
    give(&log, &a, &keys(&new));
    assert!(!log.chain_trust(&a).kids().any(|k| k == theirs.key_id()));
    assert_eq!(counted(&log, &a), now);

    // The platform chain keeps ceilings of its own the same way.
    let platform = TenantId::platform();
    let platform_key = issuer();
    log.chain_set_signer(&platform, Some(platform_key.detached_signer()))
        .unwrap();
    log.chain_append(&platform, record(20), PLAIN).unwrap();
    assert_eq!(
        store
            .record_chain_key_ceiling(
                &platform,
                &old.key_id(),
                &old_key,
                50,
                &platform_key.detached_signer()
            )
            .unwrap(),
        CeilingWrite::Inserted(1)
    );
    // Not for the default tenant, whose ceilings are `record_key_ceiling`'s.
    let r = store.record_chain_key_ceiling(
        &TenantId::default_tenant(),
        &old.key_id(),
        &old_key,
        1,
        &new.detached_signer(),
    );
    assert!(matches!(r, Err(AuditError::ChainNotServed(_))), "{r:?}");
}

/// A tenant's key dropped and kept under a stored ceiling, then offered as the platform key:
/// the strict check (`chain_check_kids`) refuses it for the platform chain, which the server
/// runs before it installs a platform key, at a start (once the tenants' chains have their
/// keys) and at a takeover alike. Setting the signer alone does not refuse it, and putting
/// the platform chain's trust in force would take the key from the tenant, whose rows it
/// signed would then read as unsigned: so the check comes first.
#[test]
fn a_key_a_chain_keeps_under_a_ceiling_is_refused_as_the_platform_key() {
    let Some(schema) = ready("a_key_a_chain_keeps_under_a_ceiling_is_refused_as_the_platform_key")
    else {
        return;
    };
    let log = signed(&schema, &issuer(), 3);
    log.chains_require_own_keys();
    let a = t("chain-a");
    let (old, new) = (issuer(), issuer());
    log.chain_set_signer(&a, Some(old.detached_signer()))
        .unwrap();
    give(&log, &a, &keys(&old));
    for i in 0..6 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
    }
    log.chain_settle_checkpoints(&a).unwrap();
    log.chain_set_signer(&a, Some(new.detached_signer()))
        .unwrap();
    give(&log, &a, &keys(&new));
    cluster(&schema)
        .record_chain_key_ceiling(
            &a,
            &old.key_id(),
            &old.detached_signer().public_key(),
            4,
            &new.detached_signer(),
        )
        .unwrap();
    give(&log, &a, &keys(&new));
    assert_eq!(log.chain_trust(&a).ceiling(&old.key_id()), Some(4));
    let before = counted(&log, &a);
    assert_eq!(before, [(3, old.key_id())]);

    let platform = TenantId::platform();
    let e = log
        .chain_check_kids(&platform, &[old.key_id()])
        .unwrap_err();
    assert!(matches!(e, AuditError::KeyOfAnotherChain(_)), "{e:?}");
    assert!(e.to_string().contains(&old.key_id()), "{e}");
    // The new key, which A signs with, is refused too; a key of no chain is not.
    assert!(log.chain_check_kids(&platform, &[new.key_id()]).is_err());
    log.chain_check_kids(&platform, &[issuer().key_id()])
        .unwrap();
    // What the check keeps from happening: the signer step lets the key through, and the
    // trust step takes it from A.
    log.chain_set_signer(&platform, Some(old.detached_signer()))
        .unwrap();
    give(&log, &platform, &keys(&old));
    assert_eq!(log.chain_trust(&a).ceiling(&old.key_id()), None);
    assert_eq!(counted(&log, &a), []);
}

/// A ceiling counts only for the chain it names, read with that chain's keys: two chains that
/// share a signing key (own keys not required) and a dropped key. A's ceiling gives B nothing,
/// copied as it is to B or to the default chain (its bytes name A); the default chain's
/// ceiling, version 1 bytes, copied to B counts for nothing there; and the default chain's own
/// row still counts for the default chain. The reads run as the superuser, past any
/// row-level security: only the chain filter and the signed bytes keep the rows apart.
#[test]
fn a_chain_ceiling_counts_for_its_own_chain_only() {
    let Some(schema) = ready("a_chain_ceiling_counts_for_its_own_chain_only") else {
        return;
    };
    let log = signed(&schema, &issuer(), 3);
    let (a, b) = (t("chain-a"), t("chain-b"));
    let (old, shared, default_key) = (issuer(), issuer(), issuer());
    for c in [&a, &b] {
        log.chain_set_signer(c, Some(old.detached_signer()))
            .unwrap();
        give(&log, c, &keys(&old));
        for i in 0..3 {
            log.chain_append(c, record(i), PLAIN).unwrap();
        }
        log.chain_settle_checkpoints(c).unwrap();
        log.chain_set_signer(c, Some(shared.detached_signer()))
            .unwrap();
        give(&log, c, &keys(&shared));
        assert_eq!(counted(&log, c), []);
    }
    let store = cluster(&schema);
    let old_key = old.detached_signer().public_key();
    store
        .record_chain_key_ceiling(&a, &old.key_id(), &old_key, 3, &shared.detached_signer())
        .unwrap();
    for c in [&a, &b] {
        give(&log, c, &keys(&shared));
    }
    assert_eq!(counted(&log, &a), [(3, old.key_id())]);
    assert_eq!(counted(&log, &b), []);
    assert!(!log.chain_trust(&b).kids().any(|k| k == old.key_id()));

    // A's row copied to B, by the runtime role of B (which sees B's head), and to the default
    // chain: neither verifies where it now stands.
    let copy = |to: &str| {
        format!(
            "INSERT INTO audit_key_ceilings (chain, kid, signer_kid, public_key, ceiling, \
             signature, recorded_at) SELECT {to}, kid, signer_kid, public_key, ceiling, \
             signature, now() FROM pg_temp.src"
        )
    };
    let src = "CREATE TEMP TABLE src ON COMMIT DROP AS SELECT * FROM audit_key_ceilings \
               WHERE chain = 'chain-a'; GRANT SELECT ON src TO attenuo_runtime;";
    sql(
        &schema,
        &format!(
            "{src} SET LOCAL ROLE attenuo_runtime; SET LOCAL attenuo.tenant = 'chain-b'; {}",
            copy("'chain-b'")
        ),
    )
    .unwrap();
    sql(
        &schema,
        &format!("{src} SET LOCAL ROLE attenuo_runtime; {}", copy("NULL")),
    )
    .unwrap();
    give(&log, &b, &keys(&shared));
    assert_eq!(counted(&log, &b), []);
    assert!(!log.chain_trust(&b).kids().any(|k| k == old.key_id()));
    let listed = log.listed_checkpoint_trust(&keys(&shared)).unwrap();
    assert!(
        !listed.kids().any(|k| k == old.key_id()),
        "a chain's ceiling counted for the default chain: {listed:?}"
    );

    // The default chain's own row (version 1 bytes) counts there, and copied to B it counts
    // for nothing, even with its signer listed for B.
    store
        .record_key_ceiling(&old.key_id(), &old_key, 0, &default_key.detached_signer())
        .unwrap();
    assert_eq!(
        log.listed_checkpoint_trust(&keys(&default_key))
            .unwrap()
            .ceiling(&old.key_id()),
        Some(0)
    );
    sql(
        &schema,
        &format!(
            "CREATE TEMP TABLE src ON COMMIT DROP AS SELECT * FROM audit_key_ceilings \
             WHERE chain IS NULL AND signer_kid = '{}'; GRANT SELECT ON src TO attenuo_runtime; \
             SET LOCAL ROLE attenuo_runtime; SET LOCAL attenuo.tenant = 'chain-b'; {}",
            default_key.key_id(),
            copy("'chain-b'")
        ),
    )
    .unwrap();
    give(&log, &b, &keys_of(&[&shared, &default_key]));
    assert!(!log.chain_trust(&b).kids().any(|k| k == old.key_id()));
    assert_eq!(counted(&log, &b), []);
    // A still has its own.
    give(&log, &a, &keys(&shared));
    assert_eq!(counted(&log, &a), [(3, old.key_id())]);
}

/// What the runtime credential can do to a stored ceiling of a chain, with the tenant set so
/// that its row-level security lets it see the chain's head: it cannot change, move or delete
/// a row, or empty the table; a row it inserts with a higher ceiling does not verify and the
/// lowest that verifies still counts; it cannot store a row for the default chain under a
/// name, nor for a chain whose head it cannot see, nor two rows of one chain, key and signer.
#[test]
fn the_runtime_role_cannot_raise_remove_or_move_a_chain_ceiling() {
    let Some(schema) = ready("the_runtime_role_cannot_raise_remove_or_move_a_chain_ceiling") else {
        return;
    };
    let log = signed(&schema, &issuer(), 3);
    let (a, b) = (t("chain-a"), t("chain-b"));
    let (old, new) = (issuer(), issuer());
    log.chain_set_signer(&a, Some(old.detached_signer()))
        .unwrap();
    give(&log, &a, &keys(&old));
    for i in 0..6 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
    }
    log.chain_append(&b, record(9), PLAIN).unwrap();
    log.chain_settle_checkpoints(&a).unwrap();
    log.chain_set_signer(&a, Some(new.detached_signer()))
        .unwrap();
    let store = cluster(&schema);
    store
        .record_chain_key_ceiling(
            &a,
            &old.key_id(),
            &old.detached_signer().public_key(),
            3,
            &new.detached_signer(),
        )
        .unwrap();
    give(&log, &a, &keys(&new));
    assert_eq!(counted(&log, &a), [(3, old.key_id())]);

    let runtime = |tenant: &str, stmt: &str| {
        sql(
            &schema,
            &format!(
                "SET LOCAL ROLE attenuo_runtime; SET LOCAL attenuo.tenant = '{tenant}'; {stmt}"
            ),
        )
    };
    for stmt in [
        "UPDATE audit_key_ceilings SET ceiling = 6",
        "UPDATE audit_key_ceilings SET chain = 'chain-b'",
        "UPDATE audit_key_ceilings SET chain = NULL",
        "DELETE FROM audit_key_ceilings",
        "TRUNCATE audit_key_ceilings",
    ] {
        let r = runtime("chain-a", stmt);
        assert!(r.is_err(), "{stmt}: {r:?}");
    }
    let row = |chain: &str, signer: &str, ceiling: u64| {
        format!(
            "INSERT INTO audit_key_ceilings (chain, kid, signer_kid, public_key, ceiling, \
             signature, recorded_at) SELECT {chain}, kid, '{signer}', public_key, {ceiling}, \
             signature, now() FROM pg_temp.src"
        )
    };
    let with_src = |tenant: &str, stmt: &str| {
        sql(
            &schema,
            &format!(
                "CREATE TEMP TABLE src ON COMMIT DROP AS SELECT * FROM audit_key_ceilings \
                 WHERE chain = 'chain-a' AND signer_kid <> 'other-signer'; \
                 GRANT SELECT ON src TO attenuo_runtime; \
                 SET LOCAL ROLE attenuo_runtime; SET LOCAL attenuo.tenant = '{tenant}'; {stmt}"
            ),
        )
    };
    // A higher ceiling under another signer's name, with the first row's signature: stored,
    // and counts for nothing.
    with_src("chain-a", &row("'chain-a'", "other-signer", 6)).unwrap();
    // Under the same signer: the key of the table refuses a second row.
    refused_with(
        with_src("chain-a", &row("'chain-a'", &new.key_id(), 6)),
        "23505",
        "audit_key_ceilings_key",
    );
    give(&log, &a, &keys(&new));
    assert_eq!(log.chain_trust(&a).ceiling(&old.key_id()), Some(3));
    assert_eq!(counted(&log, &a), [(3, old.key_id())]);
    // The default chain under a name.
    for name in ["''", "'default'"] {
        refused_with(
            with_src("chain-a", &row(name, &new.key_id(), 1)),
            "P0001",
            "has no chain name",
        );
    }
    // A chain name longer than any tenant's.
    refused_with(
        with_src(
            "chain-a",
            &row(&format!("'{}'", "c".repeat(65)), "other", 1),
        ),
        "P0001",
        "too long",
    );
    // A chain whose head the transaction cannot see: another tenant's, or none.
    refused_with(
        with_src("chain-b", &row("'chain-a'", "other", 1)),
        "P0001",
        "needs the head of that chain",
    );
    refused_with(
        sql(
            &schema,
            &format!(
                "CREATE TEMP TABLE src ON COMMIT DROP AS SELECT * FROM audit_key_ceilings \
                 WHERE chain = 'chain-a' AND signer_kid <> 'other-signer'; {}",
                row("'chain-z'", "other", 1)
            ),
        ),
        "P0001",
        "needs the head of that chain",
    );
    // B's own head is seen with B set: a row for B is stored, capped at B's head (1).
    with_src("chain-b", &row("'chain-b'", "other", 5)).unwrap();
    assert_eq!(
        schema
            .admin
            .with_raw_tx(
                |tx| tx.value_i64("SELECT ceiling FROM audit_key_ceilings WHERE chain = 'chain-b'")
            )
            .unwrap(),
        1
    );
}

/// A source store's key keeps its own rule (version 1 rows of the imported section only)
/// whatever ceiling is stored for it: a ceiling of the chain that names it, signed by the
/// chain's key, neither lets it vouch for the tenant's own section nor marks it for every row
/// below the ceiling; given as the source's key it stays one, and given only through the
/// ceiling it is not trusted at all (it signed the imported section, so the chain's trust
/// would be refused if it held it otherwise).
#[test]
fn a_chain_ceiling_never_widens_a_source_key() {
    let Some(schema) = ready("a_chain_ceiling_never_widens_a_source_key") else {
        return;
    };
    let (source, target) = (issuer(), issuer());
    let log = signed(&schema, &target, 100);
    let a = t("chain-s");
    let source_keys = keys(&source);
    log.chain_import(&a, &sqlite_source(&source), &source_keys)
        .unwrap();
    log.chain_apply_trust(
        &a,
        CheckpointTrust::of_keys(&keys(&target)).with_source_keys(&source_keys),
    )
    .unwrap();
    let first = crate::tenant_chain::first_own(&schema, &log, &a, &source);
    assert_eq!(log.chain_append(&a, first, PLAIN).unwrap().seq, 5);
    log.chain_checkpoint_signed(&a, time::OffsetDateTime::now_utc())
        .unwrap();
    let six = log.chain_append(&a, record(10), PLAIN).unwrap();
    let chain =
        attenuo_audit::ChainRef::with_meta(&a, log.chain_meta(&a).unwrap().unwrap()).unwrap();
    // A version 2 checkpoint of the tenant's own section signed with the source's key.
    let forged = attenuo_audit::Checkpoint::sign_in(
        &source.detached_signer(),
        &chain,
        6,
        &six.entry_hash,
        time::OffsetDateTime::now_utc(),
    )
    .unwrap();
    sql(
        &schema,
        &format!(
            "INSERT INTO tenant_checkpoints (tenant, seq, head_hash, at, kid, signature) \
             VALUES ('chain-s', 6, '{}', '{}', '{}', '{}')",
            forged.head_hash, forged.at, forged.kid, forged.signature
        ),
    )
    .unwrap();
    let seqs = || {
        counted(&log, &a)
            .into_iter()
            .map(|(s, _)| s)
            .collect::<Vec<_>>()
    };
    assert_eq!(seqs(), [2, 4, 5]);
    // A ceiling of the chain at seq 6, signed by the chain's key, naming the source's key, and
    // one naming a second key given as a source's that signed nothing of the import.
    let extra = issuer();
    let store = cluster(&schema);
    for k in [&source, &extra] {
        assert_eq!(
            store
                .record_chain_key_ceiling(
                    &a,
                    &k.key_id(),
                    &k.detached_signer().public_key(),
                    6,
                    &target.detached_signer(),
                )
                .unwrap(),
            CeilingWrite::Inserted(6)
        );
    }
    // Given as the source's keys: they stay so, with no ceiling.
    log.chain_apply_trust(
        &a,
        CheckpointTrust::of_keys(&keys(&target)).with_source_keys(&keys_of(&[&source, &extra])),
    )
    .unwrap();
    let trust = log.chain_trust(&a);
    for k in [&source, &extra] {
        assert_eq!(trust.ceiling(&k.key_id()), None, "{trust:?}");
        assert!(trust.source_kids().any(|s| s == k.key_id()));
    }
    assert_eq!(seqs(), [2, 4, 5]);
    // Not given: the ceiling does not bring it back, and the trust is not refused.
    log.chain_apply_trust(&a, CheckpointTrust::of_keys(&keys(&target)))
        .unwrap();
    let trust = log.chain_trust(&a);
    assert!(!trust.kids().any(|k| k == source.key_id()), "{trust:?}");
    assert_eq!(seqs(), [5]);
}

/// A trust whose ceilings are of another chain (here the default chain's, as the store's own
/// trust holds them) gives a chain no key under a ceiling: put in force for a tenant's chain,
/// the key it caps is left out, and a stored ceiling of the chain itself is what counts.
#[test]
fn a_ceiling_of_another_chain_is_left_out_with_its_key() {
    let Some(schema) = ready("a_ceiling_of_another_chain_is_left_out_with_its_key") else {
        return;
    };
    let log = signed(&schema, &issuer(), 3);
    let a = t("chain-a");
    let (old, new) = (issuer(), issuer());
    log.chain_set_signer(&a, Some(old.detached_signer()))
        .unwrap();
    give(&log, &a, &keys(&old));
    for i in 0..3 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
    }
    log.chain_settle_checkpoints(&a).unwrap();
    log.chain_set_signer(&a, Some(new.detached_signer()))
        .unwrap();
    // A default chain's ceiling of `old` (the store's trust, put in force for the default).
    let store = cluster(&schema);
    store
        .record_key_ceiling(
            &old.key_id(),
            &old.detached_signer().public_key(),
            0,
            &new.detached_signer(),
        )
        .unwrap();
    let default_plan = log.listed_checkpoint_trust(&keys(&new)).unwrap();
    assert!(default_plan.ceiling(&old.key_id()).is_some());
    assert_eq!(default_plan.ceilings_of(), None);
    // Put in force for A, it gives A nothing of `old`.
    log.chain_apply_trust(&a, default_plan).unwrap();
    assert!(!log.chain_trust(&a).kids().any(|k| k == old.key_id()));
    assert_eq!(counted(&log, &a), []);
}

/// The catalogue of the schema of `config`, with its name taken out: every column, constraint,
/// index, trigger (in the order they fire: by table, then by name) and function, one line each.
fn catalogue(admin: &attenuo_audit::PostgresLeaseStore, schema: &str) -> String {
    let q = format!(
        "SELECT COALESCE(string_agg(line, E'\\n' ORDER BY line), '') FROM ( \
         SELECT 'column ' || c.relname || '.' || a.attname || ' ' || \
             format_type(a.atttypid, a.atttypmod) || ' ' || a.attnotnull || ' ' || \
             COALESCE(pg_get_expr(d.adbin, d.adrelid), '') AS line \
           FROM pg_attribute a JOIN pg_class c ON c.oid = a.attrelid \
           LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum \
           WHERE c.relnamespace = '{schema}'::regnamespace AND a.attnum > 0 \
             AND NOT a.attisdropped AND c.relkind IN ('r', 'p') \
         UNION ALL SELECT 'constraint ' || conrelid::regclass::text || ' ' || conname || ' ' || \
             pg_get_constraintdef(oid) FROM pg_constraint \
           WHERE connamespace = '{schema}'::regnamespace \
         UNION ALL SELECT 'index ' || indexname || ' ' || indexdef FROM pg_indexes \
           WHERE schemaname = '{schema}' \
         UNION ALL SELECT 'trigger ' || c.relname || ' ' || t.tgname || ' ' || t.tgtype || ' ' || \
             t.tgenabled::text || ' ' || p.proname FROM pg_trigger t \
           JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_proc p ON p.oid = t.tgfoid \
           WHERE c.relnamespace = '{schema}'::regnamespace AND NOT t.tgisinternal \
         UNION ALL SELECT 'function ' || p.proname || ' ' || p.prosecdef || ' ' || \
             COALESCE(array_to_string(p.proconfig, ','), '') || ' ' || md5(p.prosrc) \
           FROM pg_proc p WHERE p.pronamespace = '{schema}'::regnamespace \
         UNION ALL SELECT 'version ' || version || ' ' || compatible_from \
           FROM {schema}.schema_migrations) x"
    );
    // A function body names its schema: the two schemas differ by name only.
    let text = admin
        .with_raw_tx(|tx| {
            tx.value_text(&q.replace(
                "md5(p.prosrc)",
                &format!("md5(replace(p.prosrc, '{schema}', 'SCHEMA'))"),
            ))
        })
        .unwrap();
    text.replace(schema, "SCHEMA")
}

/// A schema at version 19, or at 18, with a ceiling of the default chain stored: migration 20
/// gives `audit_key_ceilings` its `chain` (NULL in the row there) and its new key, makes the
/// guard again, and rewrites no table; the store opens (its guards are the migration's), the
/// row still counts for the default chain, and a second row of that key and signer is still
/// found as the one there.
#[test]
fn migration_20_gives_key_ceilings_a_chain_and_rewrites_no_table() {
    let Some(base) = base("migration_20_gives_key_ceilings_a_chain_and_rewrites_no_table") else {
        return;
    };
    for from in [19, 18] {
        migration_20_from(&base, from);
    }
}

/// [`migration_20_gives_key_ceilings_a_chain_and_rewrites_no_table`] from version `from`.
fn migration_20_from(base: &attenuo_audit::PostgresConfig, from: u32) {
    let schema = Schema::new(base.clone());
    let mut config = base.clone();
    config.schema = crate::fresh("pgceilings");
    let at = attenuo_audit::PostgresLeaseStore::migrate_to_for_tests(&config, from).unwrap();
    assert_eq!(at.version, from);
    let s = config.schema.clone();
    let admin = &schema.admin;
    let (dropped, leader) = (issuer(), issuer());
    let pk = dropped.detached_signer().public_key();
    let row = {
        let sig = leader
            .detached_signer()
            .sign(
                attenuo_audit::KEY_CEILING_CONTEXT,
                &KeyCeiling::signing_payload(&dropped.key_id(), &pk, 0),
            )
            .unwrap();
        format!(
            "INSERT INTO {s}.audit_key_ceilings (kid, signer_kid, public_key, ceiling, signature, \
             recorded_at) VALUES ('{}', '{}', '\\x{}', 0, '{sig}', now())",
            dropped.key_id(),
            leader.key_id(),
            hex::encode(&pk)
        )
    };
    admin.execute_batch(&row).unwrap();
    let int = |sql: &str| admin.with_raw_tx(|tx| tx.value_i64(sql)).unwrap();
    let tables = [
        "audit_key_ceilings",
        "audit",
        "tenant_audit_heads",
        "cluster_in_force",
    ];
    let filenodes = || -> Vec<i64> {
        tables
            .iter()
            .map(|t| int(&format!("SELECT pg_relation_filenode('{s}.{t}')::bigint")))
            .collect()
    };
    let before = filenodes();
    // Up to version 20 and no further, so that the check is migration 20's alone.
    let done = attenuo_audit::PostgresLeaseStore::migrate_to_for_tests(&config, 20).unwrap();
    assert_eq!((done.version, done.migrated_from), (20, Some(from)));
    assert_eq!(filenodes(), before, "a migration rewrote a table");
    assert_eq!(
        int(&format!(
            "SELECT count(*) FROM {s}.audit_key_ceilings WHERE chain IS NULL AND ceiling = 0"
        )),
        1
    );
    assert_eq!(
        int(&format!(
            "SELECT count(*) FROM pg_constraint WHERE conrelid = '{s}.audit_key_ceilings'::regclass \
             AND contype = 'p'"
        )),
        0
    );
    // The definition of this one index only: a filter on `pg_indexes.indexdef` would read
    // the definition of every index of the cluster, some of them dropped meanwhile by other
    // tests ("could not open relation with OID").
    let index = admin
        .with_raw_tx(|tx| {
            tx.value_text(&format!(
                "SELECT pg_get_indexdef('{s}.audit_key_ceilings_key'::regclass)"
            ))
        })
        .unwrap();
    assert!(
        index.contains("UNIQUE") && index.contains("COALESCE(chain"),
        "{index}"
    );
    // Migrated on to this build's version, the store opens with the migrations' guards; the
    // row counts for the default chain, and is the one found for its key and signer.
    let on = attenuo_audit::PostgresLeaseStore::migrate(&config).unwrap();
    assert_eq!(
        (on.version, on.migrated_from),
        (attenuo_audit::postgres::POSTGRES_SCHEMA_VERSION, Some(20))
    );
    let fence = attenuo_audit::postgres::lead_for_tests(&config).unwrap();
    let log = PostgresAudit::open(&config, &fence).unwrap();
    assert_eq!(
        log.listed_checkpoint_trust(&keys(&leader))
            .unwrap()
            .ceiling(&dropped.key_id()),
        Some(0)
    );
    let store = ClusterStore::open(&config, &fence, "node-a").unwrap();
    match store
        .record_key_ceiling(&dropped.key_id(), &pk, 0, &leader.detached_signer())
        .unwrap()
    {
        CeilingWrite::Present(r) => assert_eq!((r.ceiling, r.chain), (0, None)),
        other => panic!("{other:?}"),
    }
    drop((log, store));
    crate::drop_schema(admin, &config);
}

/// A schema at version 25 with ceilings stored, a 0 and one above it on the default chain and a 0
/// on a tenant's: migration 26 leaves each row as it is, signature, time and place in the table
/// included, and makes room for a second ceiling of the key whose first is a 0 of the default
/// chain, and for no other.
#[test]
fn migration_26_makes_room_beside_a_zero_and_writes_no_row() {
    let test = "migration_26_makes_room_beside_a_zero_and_writes_no_row";
    let Some(base) = base(test) else {
        return;
    };
    let schema = Schema::new(base.clone());
    let mut config = base;
    config.schema = crate::fresh("pgceilings");
    let at = attenuo_audit::PostgresLeaseStore::migrate_to_for_tests(&config, 25).unwrap();
    assert_eq!(at.version, 25);
    let (s, admin) = (config.schema.clone(), &schema.admin);
    let (once, twice, leader) = (issuer(), issuer(), issuer());
    let signer = leader.detached_signer();
    let of = |key: &attenuo_token::Issuer, chain: Option<&str>, ceiling: u64| {
        let (kid, pk) = (key.key_id(), key.detached_signer().public_key());
        let mut row = KeyCeiling {
            chain: chain.map(str::to_owned),
            kid,
            signer_kid: signer.kid(),
            public_key: pk,
            ceiling,
            signature: String::new(),
            recorded_at: None,
        };
        let (context, payload) = match chain {
            None => (
                KEY_CEILING_CONTEXT,
                KeyCeiling::signing_payload(&row.kid, &row.public_key, ceiling),
            ),
            Some(c) => (
                KEY_CEILING_V2_CONTEXT,
                KeyCeiling::signing_payload_in(c, &row.kid, &row.public_key, ceiling),
            ),
        };
        row.signature = signer.sign(context, &payload).unwrap();
        format!(
            "INSERT INTO {s}.audit_key_ceilings (kid, signer_kid, public_key, ceiling, \
             signature, recorded_at, chain) VALUES ('{}', '{}', '\\x{}', {ceiling}, '{}', now(), {});",
            row.kid,
            row.signer_kid,
            hex::encode(&row.public_key),
            row.signature,
            chain.map_or("NULL".into(), |c| format!("'{c}'")),
        )
    };
    // The guard caps a ceiling at the head of its chain, and these chains are empty.
    let insert = |rows: &str| {
        admin.execute_batch(&format!(
            "ALTER TABLE {s}.audit_key_ceilings DISABLE TRIGGER USER; {rows} \
             ALTER TABLE {s}.audit_key_ceilings ENABLE TRIGGER USER;"
        ))
    };
    insert(&(of(&twice, None, 0) + &of(&once, None, 4) + &of(&twice, Some("chain-a"), 0))).unwrap();
    refused_with(
        insert(&of(&twice, None, 7)),
        "23505",
        "audit_key_ceilings_key",
    );
    let text = |sql: &str| admin.with_raw_tx(|tx| tx.value_text(sql)).unwrap();
    let rows = || {
        text(&format!(
            "SELECT pg_relation_filenode('{s}.audit_key_ceilings') || string_agg(\
                 c.ctid || ' ' || c.xmin || ' ' || c.*::text, ',' ORDER BY c.ctid) \
             FROM {s}.audit_key_ceilings c"
        ))
    };
    let before = rows();

    let done = attenuo_audit::PostgresLeaseStore::migrate_to_for_tests(&config, 26).unwrap();
    assert_eq!((done.version, done.migrated_from), (26, Some(25)));
    assert_eq!(rows(), before, "a stored row changed");
    assert_eq!(
        text(&format!(
            "SELECT string_agg(c.relname, ',' ORDER BY c.relname) FROM pg_index i \
             JOIN pg_class c ON c.oid = i.indexrelid \
             WHERE i.indrelid = '{s}.audit_key_ceilings'::regclass AND i.indisunique"
        )),
        "audit_key_ceilings_key"
    );
    // One more beside the 0 of the default chain, and only one.
    insert(&of(&twice, None, 7)).unwrap();
    for (key, chain, ceiling) in [
        (&twice, None, 0),
        (&twice, None, 8),
        (&once, None, 5),
        (&twice, Some("chain-a"), 7),
        (&twice, Some("chain-a"), 0),
    ] {
        let again = insert(&of(key, chain, ceiling));
        refused_with(again, "23505", "audit_key_ceilings_key");
    }
    let on = attenuo_audit::PostgresLeaseStore::migrate(&config).unwrap();
    assert_eq!(on.version, attenuo_audit::postgres::POSTGRES_SCHEMA_VERSION);
    let fence = attenuo_audit::postgres::lead_for_tests(&config).unwrap();
    let log = PostgresAudit::open(&config, &fence).unwrap();
    let trust = log.listed_checkpoint_trust(&keys(&leader)).unwrap();
    assert_eq!(trust.ceiling(&twice.key_id()), Some(7));
    assert_eq!(trust.ceiling(&once.key_id()), Some(4));
    drop(log);
    crate::drop_schema(admin, &config);
}

/// What the store keeps of the ceilings of one key and one signer. On the default chain a 0 and
/// the first one above it, in whichever order they come: the 0 is not stored beside the other.
/// On a tenant's chain the first one, a 0 too. A row that the signer did not make is passed
/// over, and is an error that names it when it has the place of the one to store and no other
/// row answers.
#[test]
fn a_ceiling_is_stored_beside_a_zero_of_the_default_chain_only() {
    let test = "a_ceiling_is_stored_beside_a_zero_of_the_default_chain_only";
    let Some(schema) = ready(test) else {
        return;
    };
    let log = signed(&schema, &issuer(), 100);
    let a = t("chain-a");
    for i in 0..9 {
        log.append(record(i)).unwrap();
        log.chain_append(&a, record(i), PLAIN).unwrap();
    }
    let store = cluster(&schema);
    let (up, down, leader) = (issuer(), issuer(), issuer());
    let signer = leader.detached_signer();
    let write = |chain: Option<&TenantId>, key: &attenuo_token::Issuer, ceiling| {
        let (kid, pk) = (key.key_id(), key.detached_signer().public_key());
        match chain {
            Some(t) => store.record_chain_key_ceiling(t, &kid, &pk, ceiling, &signer),
            None => store.record_key_ceiling(&kid, &pk, ceiling, &signer),
        }
    };
    let present = |r: Result<CeilingWrite, AuditError>| match r.unwrap() {
        CeilingWrite::Present(row) => row.ceiling,
        other => panic!("{other:?}"),
    };
    assert_eq!(write(None, &up, 0).unwrap(), CeilingWrite::Inserted(0));
    assert_eq!(present(write(None, &up, 0)), 0);
    assert_eq!(write(None, &up, 5).unwrap(), CeilingWrite::Inserted(5));
    for (ceiling, there) in [(8, 5), (5, 5), (3, 5), (0, 5)] {
        assert_eq!(present(write(None, &up, ceiling)), there, "{ceiling}");
    }
    assert_eq!(write(None, &down, 4).unwrap(), CeilingWrite::Inserted(4));
    assert_eq!(present(write(None, &down, 0)), 4);
    assert_eq!(write(Some(&a), &up, 0).unwrap(), CeilingWrite::Inserted(0));
    assert_eq!(present(write(Some(&a), &up, 6)), 0);
    let count = |key: &attenuo_token::Issuer| {
        let sql = format!(
            "SELECT count(*) FROM {}.audit_key_ceilings WHERE kid = '{}'",
            schema.config.schema,
            key.key_id()
        );
        schema.admin.with_raw_tx(|tx| tx.value_i64(&sql)).unwrap()
    };
    assert_eq!((count(&up), count(&down)), (3, 1));

    // A ceiling above the head of the log would be capped, and never verify: the 0 stays alone.
    let lost = issuer();
    write(None, &lost, 0).unwrap();
    assert_eq!(present(write(None, &lost, 10)), 0);
    assert_eq!(count(&lost), 1);
    assert_eq!(write(None, &lost, 9).unwrap(), CeilingWrite::Inserted(9));

    // A row that the signer did not make stops only the row whose place it has.
    let plant = |key: &attenuo_token::Issuer, ceiling: u64| {
        schema
            .admin
            .execute_batch(&format!(
                "INSERT INTO {0}.audit_key_ceilings (kid, signer_kid, public_key, ceiling, \
                     signature, recorded_at) \
                 VALUES ('{1}', '{2}', '\\x{3}', {ceiling}, 'AAAA', now())",
                schema.config.schema,
                key.key_id(),
                signer.kid(),
                hex::encode(key.detached_signer().public_key())
            ))
            .unwrap();
    };
    let refused = |r: Result<CeilingWrite, AuditError>, key: &attenuo_token::Issuer, at: u64| {
        let err = r.unwrap_err().to_string();
        let which = format!("Delete the row with the ceiling {at}, and no other");
        for part in [key.key_id().as_str(), "does not verify", which.as_str()] {
            assert!(err.contains(part), "{err}");
        }
    };
    let read = |key: &attenuo_token::Issuer| {
        let trust = log.listed_checkpoint_trust(&keys(&leader)).unwrap();
        trust.ceiling(&key.key_id())
    };
    let (above, below) = (issuer(), issuer());
    write(None, &above, 0).unwrap();
    plant(&above, 6);
    assert_eq!(present(write(None, &above, 0)), 0);
    for ceiling in [5, 6, 7] {
        assert_eq!(present(write(None, &above, ceiling)), 0);
    }
    let alone = issuer();
    plant(&alone, 6);
    for ceiling in [5, 6, 7] {
        refused(write(None, &alone, ceiling), &alone, 6);
    }
    assert_eq!(read(&above), Some(0));
    plant(&below, 0);
    refused(write(None, &below, 0), &below, 0);
    assert_eq!(write(None, &below, 6).unwrap(), CeilingWrite::Inserted(6));
    for ceiling in [0, 6, 7] {
        assert_eq!(present(write(None, &below, ceiling)), 6);
    }
    assert_eq!(read(&below), Some(6));
}

/// The undo of migration 20 that tests use gives a schema at version 20 the catalogue of one
/// migrated to 19 and no further, the triggers in the order they fire included, and a schema
/// it undid migrates to 20 again; it refuses, changing nothing, while a ceiling of a chain
/// other than the default is stored.
#[test]
fn the_undo_of_migration_20_gives_schema_19_and_refuses_chain_rows() {
    let Some(base) = base("the_undo_of_migration_20_gives_schema_19_and_refuses_chain_rows") else {
        return;
    };
    if !crate::audit::roles_ready(
        "the_undo_of_migration_20_gives_schema_19_and_refuses_chain_rows",
        &base,
    ) {
        return;
    }
    let schema = Schema::new(base.clone());
    let admin = &schema.admin;
    let made = |version: u32| {
        let mut config = base.clone();
        config.schema = crate::fresh("pgundo");
        attenuo_audit::PostgresLeaseStore::migrate_to_for_tests(&config, version).unwrap();
        config
    };
    let nineteen = made(19);
    let undone = made(20);
    let undo = |config: &attenuo_audit::PostgresConfig| {
        admin.execute_batch(&format!(
            "SET search_path TO {s}; {}; RESET search_path;",
            attenuo_audit::postgres::undo_key_ceilings_per_chain_sql(&config.schema),
            s = config.schema
        ))
    };
    assert_ne!(
        catalogue(admin, &nineteen.schema),
        catalogue(admin, &undone.schema)
    );
    undo(&undone).unwrap();
    assert_eq!(
        catalogue(admin, &nineteen.schema),
        catalogue(admin, &undone.schema)
    );
    let again = attenuo_audit::PostgresLeaseStore::migrate(&undone).unwrap();
    assert_eq!(
        (again.version, again.migrated_from),
        (attenuo_audit::postgres::POSTGRES_SCHEMA_VERSION, Some(19))
    );

    // A schema with a ceiling of a tenant's chain: the undo refuses and changes nothing.
    let log = signed(&schema, &issuer(), 3);
    let a = t("chain-a");
    log.chain_append(&a, record(0), PLAIN).unwrap();
    let (dropped, signer) = (issuer(), issuer());
    cluster(&schema)
        .record_chain_key_ceiling(
            &a,
            &dropped.key_id(),
            &dropped.detached_signer().public_key(),
            1,
            &signer.detached_signer(),
        )
        .unwrap();
    let before = catalogue(admin, &schema.config.schema);
    let err = undo(&schema.config).unwrap_err().to_string();
    assert!(err.contains("schema 20 is not undone"), "{err}");
    assert_eq!(catalogue(admin, &schema.config.schema), before);
    drop(log);
    for config in [&nineteen, &undone] {
        crate::drop_schema(admin, config);
    }
}

/// A chain signed by `first` up to seq 6 (checkpoints at 3 and 6), then by `then`, whose keys
/// file lists `then`; returns the handle's view of nothing else.
fn chain_moved_on(
    log: &PostgresAudit,
    tenant: &TenantId,
    first: &attenuo_token::Issuer,
    then: &attenuo_token::Issuer,
) {
    log.chain_set_signer(tenant, Some(first.detached_signer()))
        .unwrap();
    give(log, tenant, &keys(first));
    for i in 0..6 {
        log.chain_append(tenant, record(i), PLAIN).unwrap();
    }
    log.chain_settle_checkpoints(tenant).unwrap();
    log.chain_set_signer(tenant, Some(then.detached_signer()))
        .unwrap();
    give(log, tenant, &keys(then));
}

/// A ceiling of chain A, signed by A's own key, that names a key of another chain (here B's,
/// the platform chain's and the store's, whose public keys are public), counts for nothing:
/// that key never signed a row of A. So it cannot make the key look taken: with A given its
/// keys first, as a start gives them in name order, B and the platform chain then take their
/// own keys, and with B first, A's trust still leaves the key out. A row cannot take a chain
/// down at a start or a takeover.
#[test]
fn a_ceiling_naming_another_chains_key_never_takes_that_key() {
    let Some(schema) = ready("a_ceiling_naming_another_chains_key_never_takes_that_key") else {
        return;
    };
    let store_key = issuer();
    let log = signed(&schema, &store_key, 3);
    log.chains_require_own_keys();
    let (acme, zeta, early) = (t("acme"), t("zeta"), t("early"));
    let platform = TenantId::platform();
    let (a_old, a_new, z_key, p_key, e_key) = (issuer(), issuer(), issuer(), issuer(), issuer());
    chain_moved_on(&log, &acme, &a_old, &a_new);
    let store = cluster(&schema);
    // The claims, each signed by A's current key at a seq A holds.
    for k in [&z_key, &p_key, &store_key, &e_key] {
        store
            .record_chain_key_ceiling(
                &acme,
                &k.key_id(),
                &k.detached_signer().public_key(),
                6,
                &a_new.detached_signer(),
            )
            .unwrap();
    }
    // A checkpoint row of A that names Z's key, with a signature Z never made (as the schema's
    // owner could add it): it does not make Z's key one A used.
    sql(
        &schema,
        &format!(
            "INSERT INTO tenant_checkpoints (tenant, seq, head_hash, at, kid, signature) \
             SELECT 'acme', 2, entry_hash, (SELECT at FROM tenant_checkpoints \
             WHERE tenant = 'acme' AND seq = 3), '{}', 'not-a-signature' FROM tenant_audit \
             WHERE tenant = 'acme' AND seq = 2",
            z_key.key_id()
        ),
    )
    .unwrap();
    // The same for an anchor row of A in Z's name, added past the table's guard.
    sql(
        &schema,
        &format!(
            "ALTER TABLE tenant_audit_anchors DISABLE TRIGGER USER; \
             INSERT INTO tenant_audit_anchors (tenant, through_seq, through_hash, prune_seq, \
             prune_entry_hash, previous_through_seq, archive_sha256, at, kid, signature, state, \
             shipped_at) SELECT 'acme', 1, entry_hash, 2, entry_hash, NULL, NULL, \
             (SELECT at FROM tenant_checkpoints WHERE tenant = 'acme' AND seq = 3), '{}', \
             'not-a-signature', 'deleting', NULL FROM tenant_audit \
             WHERE tenant = 'acme' AND seq = 1; \
             ALTER TABLE tenant_audit_anchors ENABLE TRIGGER USER;",
            z_key.key_id()
        ),
    )
    .unwrap();
    // B already holds its key when A is given its keys: A leaves it out.
    log.chain_set_signer(&early, Some(e_key.detached_signer()))
        .unwrap();
    give(&log, &early, &keys(&e_key));
    give(&log, &acme, &keys(&a_new));
    let a = log.chain_trust(&acme);
    for k in [&z_key, &p_key, &store_key, &e_key] {
        assert!(!a.kids().any(|kid| kid == k.key_id()), "{a:?}");
    }
    // The others are given their keys after A, as at a start in name order: each takes its own.
    log.chain_set_signer(&zeta, Some(z_key.detached_signer()))
        .unwrap();
    give(&log, &zeta, &keys(&z_key));
    log.chain_set_signer(&platform, Some(p_key.detached_signer()))
        .unwrap();
    give(&log, &platform, &keys(&p_key));
    give(&log, &early, &keys(&e_key));
    assert!(log.chain_trust(&zeta).kids().any(|k| k == z_key.key_id()));
    assert!(log
        .chain_trust(&platform)
        .kids()
        .any(|k| k == p_key.key_id()));
    // A's own retired key, which signed A's rows, is still trusted under such a row.
    store
        .record_chain_key_ceiling(
            &acme,
            &a_old.key_id(),
            &a_old.detached_signer().public_key(),
            3,
            &a_new.detached_signer(),
        )
        .unwrap();
    give(&log, &acme, &keys(&a_new));
    assert_eq!(log.chain_trust(&acme).ceiling(&a_old.key_id()), Some(3));
    assert_eq!(counted(&log, &acme), [(3, a_old.key_id())]);
}

/// The chain's keys under a ceiling come from the stored rows each time its trust is put in
/// force, so a running node and one that starts agree. Rows cap `old` at 3 (signed by `k2`)
/// and at 6 (signed by `k3`): with both listed the lower counts. Once `k2` is dropped its row
/// no longer counts, and `old` is trusted up to 6 on the running node, on a trust put back as
/// it was read, and on a node that starts. A put-back trust keeps no key under a ceiling that
/// no stored row gives any more.
#[test]
fn a_running_node_and_a_started_one_agree_on_a_chains_ceilings() {
    let Some(schema) = ready("a_running_node_and_a_started_one_agree_on_a_chains_ceilings") else {
        return;
    };
    let store_key = issuer();
    let log = signed(&schema, &store_key, 3);
    let a = t("chain-a");
    let (old, k2, k3) = (issuer(), issuer(), issuer());
    chain_moved_on(&log, &a, &old, &k3);
    let store = cluster(&schema);
    let pk = old.detached_signer().public_key();
    for (signer, ceiling) in [(&k2, 3), (&k3, 6)] {
        store
            .record_chain_key_ceiling(&a, &old.key_id(), &pk, ceiling, &signer.detached_signer())
            .unwrap();
    }
    give(&log, &a, &keys_of(&[&k2, &k3]));
    assert_eq!(log.chain_trust(&a).ceiling(&old.key_id()), Some(3));
    assert_eq!(counted(&log, &a), [(3, old.key_id())]);
    give(&log, &a, &keys(&k3));
    assert_eq!(log.chain_trust(&a).ceiling(&old.key_id()), Some(6));
    let both = [(3, old.key_id()), (6, old.key_id())];
    assert_eq!(counted(&log, &a), both);
    log.chain_apply_trust(&a, log.chain_trust(&a)).unwrap();
    assert_eq!(log.chain_trust(&a).ceiling(&old.key_id()), Some(6));
    let started = signed(&schema, &store_key, 3);
    started
        .chain_set_signer(&a, Some(k3.detached_signer()))
        .unwrap();
    give(&started, &a, &keys(&k3));
    assert_eq!(started.chain_trust(&a).ceiling(&old.key_id()), Some(6));
    assert_eq!(counted(&started, &a), both);
    // The rows gone (by the schema's owner, past the table's triggers): a trust put back as it
    // was read keeps no key under a ceiling.
    sql(
        &schema,
        "ALTER TABLE audit_key_ceilings DISABLE TRIGGER USER; \
         DELETE FROM audit_key_ceilings; \
         ALTER TABLE audit_key_ceilings ENABLE TRIGGER USER;",
    )
    .unwrap();
    log.chain_apply_trust(&a, log.chain_trust(&a)).unwrap();
    assert!(!log.chain_trust(&a).kids().any(|k| k == old.key_id()));
    assert_eq!(counted(&log, &a), []);
}

/// On a tenant's chain the lowest ceiling of a key counts, also when it is 0: the key signed no
/// row at or below it, so it is not trusted there. Only the default chain passes a 0 over.
#[test]
fn a_ceiling_of_zero_holds_on_a_tenants_chain() {
    let Some(schema) = ready("a_ceiling_of_zero_holds_on_a_tenants_chain") else {
        return;
    };
    let log = signed(&schema, &issuer(), 3);
    let a = t("chain-a");
    let (old, k2, k3) = (issuer(), issuer(), issuer());
    chain_moved_on(&log, &a, &old, &k3);
    let store = cluster(&schema);
    let pk = old.detached_signer().public_key();
    for (signer, ceiling) in [(&k2, 0), (&k3, 6)] {
        store
            .record_chain_key_ceiling(&a, &old.key_id(), &pk, ceiling, &signer.detached_signer())
            .unwrap();
    }
    give(&log, &a, &keys_of(&[&k2, &k3]));
    assert_eq!(log.chain_trust(&a).ceiling(&old.key_id()), None);
    assert_eq!(counted(&log, &a), []);
}

/// Only the chain's own keys for every row sign a ceiling that counts: not a key under a
/// ceiling (a retired key, here `k1`, given back in a trust put back as it was read), and not a
/// source store's key given for the imported section. A row either signed for `k0`, which
/// signed the chain's checkpoint at 3, counts for nothing.
#[test]
fn a_retired_or_source_key_signs_no_ceiling_that_counts() {
    let Some(schema) = ready("a_retired_or_source_key_signs_no_ceiling_that_counts") else {
        return;
    };
    let log = signed(&schema, &issuer(), 3);
    let a = t("chain-a");
    let (k0, k1, k2, rogue) = (issuer(), issuer(), issuer(), issuer());
    log.chain_set_signer(&a, Some(k0.detached_signer()))
        .unwrap();
    give(&log, &a, &keys(&k0));
    for i in 0..3 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
    }
    log.chain_settle_checkpoints(&a).unwrap();
    log.chain_set_signer(&a, Some(k1.detached_signer()))
        .unwrap();
    give(&log, &a, &keys(&k1));
    for i in 3..6 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
    }
    log.chain_settle_checkpoints(&a).unwrap();
    log.chain_set_signer(&a, Some(k2.detached_signer()))
        .unwrap();
    let store = cluster(&schema);
    // `k1` retired under a ceiling signed by `k2`; `k0` claimed by `k1` and by `rogue`.
    store
        .record_chain_key_ceiling(
            &a,
            &k1.key_id(),
            &k1.detached_signer().public_key(),
            6,
            &k2.detached_signer(),
        )
        .unwrap();
    for signer in [&k1, &rogue] {
        store
            .record_chain_key_ceiling(
                &a,
                &k0.key_id(),
                &k0.detached_signer().public_key(),
                6,
                &signer.detached_signer(),
            )
            .unwrap();
    }
    give(&log, &a, &keys(&k2));
    assert_eq!(log.chain_trust(&a).ceiling(&k1.key_id()), Some(6));
    let base = counted(&log, &a);
    assert!(
        !base.is_empty() && base.iter().all(|(_, k)| *k == k1.key_id()),
        "{base:?}"
    );
    // Put back as it was read: `k1` is under a ceiling, so it signs nothing that counts.
    log.chain_apply_trust(&a, log.chain_trust(&a)).unwrap();
    assert!(!log.chain_trust(&a).kids().any(|k| k == k0.key_id()));
    assert_eq!(counted(&log, &a), base);
    // `rogue` listed and given as a source store's key, where the mark wins: it signs nothing
    // that counts either.
    log.chain_apply_trust(
        &a,
        CheckpointTrust::of_keys(&keys_of(&[&k2, &rogue])).with_source_keys(&keys(&rogue)),
    )
    .unwrap();
    assert!(!log.chain_trust(&a).kids().any(|k| k == k0.key_id()));
    assert_eq!(counted(&log, &a), base);
}

/// Each read of the key ceilings takes the rows of its own chain only, so more rows of other
/// chains than one read takes never hide a chain's row: with 4,100 rows of chain B, all
/// sorting first, both the default chain's row and chain A's still count. (Rows of a chain's
/// own beyond the read's room do hide its later rows; that only makes keys count for less.)
#[test]
fn another_chains_rows_never_fill_a_chains_read_of_its_ceilings() {
    let Some(schema) = ready("another_chains_rows_never_fill_a_chains_read_of_its_ceilings") else {
        return;
    };
    let log = signed(&schema, &issuer(), 3);
    let (a, b) = (t("chain-a"), t("chain-b"));
    let (old, new, default_old, default_key) = (issuer(), issuer(), issuer(), issuer());
    chain_moved_on(&log, &a, &old, &new);
    log.chain_append(&b, record(0), PLAIN).unwrap();
    let store = cluster(&schema);
    store
        .record_chain_key_ceiling(
            &a,
            &old.key_id(),
            &old.detached_signer().public_key(),
            3,
            &new.detached_signer(),
        )
        .unwrap();
    store
        .record_key_ceiling(
            &default_old.key_id(),
            &default_old.detached_signer().public_key(),
            0,
            &default_key.detached_signer(),
        )
        .unwrap();
    // Rows of chain B with an empty `kid`, which sorts before any other.
    sql(
        &schema,
        "INSERT INTO audit_key_ceilings (chain, kid, signer_kid, public_key, ceiling, \
         signature, recorded_at) SELECT 'chain-b', '', 'filler-' || i, \
         decode(repeat('00', 32), 'hex'), 0, 'x', \
         now() FROM generate_series(1, 4100) AS i",
    )
    .unwrap();
    give(&log, &a, &keys(&new));
    assert_eq!(log.chain_trust(&a).ceiling(&old.key_id()), Some(3));
    assert_eq!(
        log.listed_checkpoint_trust(&keys(&default_key))
            .unwrap()
            .ceiling(&default_old.key_id()),
        Some(0)
    );
}

/// A ceiling below every row a key signed gives it nothing to vouch for: the key is left out.
/// A key under a ceiling vouches for the chain's anchor by its prune record: `old` signed the
/// checkpoints at 3, 6 and 7 and the anchor of a prune through 3, whose prune record is at 7. With
/// its ceiling at 7 the anchor counts; at 6 it does not, though its boundary is below 6.
#[test]
fn a_capped_key_vouches_for_an_anchor_by_its_prune_record_and_below_its_rows_for_nothing() {
    let Some(schema) = ready(
        "a_capped_key_vouches_for_an_anchor_by_its_prune_record_and_below_its_rows_for_nothing",
    ) else {
        return;
    };
    let log = signed(&schema, &issuer(), 3);
    let a = t("chain-a");
    let (old, new, second) = (issuer(), issuer(), issuer());
    log.chain_set_signer(&a, Some(old.detached_signer()))
        .unwrap();
    give(&log, &a, &keys(&old));
    for i in 0..6 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
    }
    log.chain_settle_checkpoints(&a).unwrap();
    let ra = log.chain_retention(&a).unwrap();
    ra.prune_through_expecting(3, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    while !ra.prune_step(100).unwrap().done {}
    let anchor = ra.newest_anchor().unwrap().expect("the anchor");
    assert_eq!((anchor.anchor.through_seq, anchor.anchor.prune_seq), (3, 7));
    assert_eq!(anchor.anchor.kid, old.key_id());
    log.chain_set_signer(&a, Some(new.detached_signer()))
        .unwrap();
    give(&log, &a, &keys(&new));
    let store = cluster(&schema);
    let pk = old.detached_signer().public_key();
    // Below every row `old` signed (checkpoints at 3, 6 and 7 are kept, with the anchor).
    store
        .record_chain_key_ceiling(&a, &old.key_id(), &pk, 2, &second.detached_signer())
        .unwrap();
    give(&log, &a, &keys(&second));
    assert!(!log.chain_trust(&a).kids().any(|k| k == old.key_id()));
    // At 7: the checkpoint at 6 and the anchor count.
    store
        .record_chain_key_ceiling(&a, &old.key_id(), &pk, 7, &new.detached_signer())
        .unwrap();
    give(&log, &a, &keys(&new));
    assert_eq!(log.chain_trust(&a).ceiling(&old.key_id()), Some(7));
    let chain =
        attenuo_audit::ChainRef::with_meta(&a, log.chain_meta(&a).unwrap().unwrap()).unwrap();
    let signed_anchor = || {
        log.rollback_view_in(&chain, None)
            .unwrap()
            .anchor
            .map(|(s, _)| s)
    };
    assert_eq!(signed_anchor(), Some(3));
    // At 6 (a third key's row, the lowest): the checkpoint at 6 counts, the anchor does not.
    let third = issuer();
    store
        .record_chain_key_ceiling(&a, &old.key_id(), &pk, 6, &third.detached_signer())
        .unwrap();
    give(&log, &a, &keys_of(&[&new, &third]));
    assert_eq!(log.chain_trust(&a).ceiling(&old.key_id()), Some(6));
    assert!(counted(&log, &a).contains(&(6, old.key_id())));
    assert_eq!(signed_anchor(), None);
}

/// A key chain A used, dropped and still holds under its stored ceiling goes to chain Z as
/// Z's signer, which proves Z holds its private key: a public key merely listed by Z (in its
/// trust, or as a source store's key, with no row of Z signed by it) is left out of Z's
/// trust, logged, and A keeps the key. In both orders, with the same end state: with A
/// first, as a start gives them in name order, Z's trust goes in without the key, and Z
/// signing with it takes it from A once Z's trust is put in force (not when the signer is
/// set, nor is it trusted by Z before); with Z first, A takes the key from Z's list (its
/// trust, or its source store's keys) and leaves it to Z's signer. Once Z drops the key, A
/// trusts it again at its next put-in-force, and a node that starts agrees.
#[test]
fn a_key_a_chain_used_goes_to_another_only_as_its_signer() {
    let Some(schema) = ready("a_key_a_chain_used_goes_to_another_only_as_its_signer") else {
        return;
    };
    let store_key = issuer();
    let (acme, zeta) = (t("acme"), t("zeta"));
    let (k, a_new, z_own) = (issuer(), issuer(), issuer());
    let handle = || {
        let h = signed(&schema, &store_key, 3);
        h.chains_require_own_keys();
        h
    };
    // A used `k` (checkpoints at 3 and 6) and dropped it; A's current key capped it at 6.
    let log = handle();
    chain_moved_on(&log, &acme, &k, &a_new);
    cluster(&schema)
        .record_chain_key_ceiling(
            &acme,
            &k.key_id(),
            &k.detached_signer().public_key(),
            6,
            &a_new.detached_signer(),
        )
        .unwrap();
    let holds = |h: &PostgresAudit, tenant: &TenantId| {
        h.chain_trust(tenant).kids().any(|kid| kid == k.key_id())
    };
    let capped = |h: &PostgresAudit| h.chain_trust(&acme).ceiling(&k.key_id());
    let a_given = |h: &PostgresAudit| {
        h.chain_set_signer(&acme, Some(a_new.detached_signer()))
            .unwrap();
        give(h, &acme, &keys(&a_new));
    };

    // Listed only, A first: Z's trust goes in without the key, logged, in its trust and as a
    // source store's key alike.
    let first = handle();
    a_given(&first);
    assert_eq!(capped(&first), Some(6));
    first
        .chain_set_signer(&zeta, Some(z_own.detached_signer()))
        .unwrap();
    let ((), text) = crate::logs::logged(|| give(&first, &zeta, &keys_of(&[&z_own, &k])));
    assert!(text.contains("the key is left out"), "{text}");
    assert!(!holds(&first, &zeta));
    first
        .chain_apply_trust(
            &zeta,
            CheckpointTrust::of_keys(&keys(&z_own)).with_source_keys(&keys(&k)),
        )
        .unwrap();
    assert_eq!(capped(&first), Some(6));
    assert!(!holds(&first, &zeta));
    assert!(first
        .chain_trust(&zeta)
        .kids()
        .any(|kid| kid == z_own.key_id()));

    // Listed only, Z first: A takes the key from Z's list, logged.
    let z_listed = handle();
    z_listed
        .chain_set_signer(&zeta, Some(z_own.detached_signer()))
        .unwrap();
    give(&z_listed, &zeta, &keys_of(&[&z_own, &k]));
    let ((), text) = crate::logs::logged(|| a_given(&z_listed));
    assert_eq!(capped(&z_listed), Some(6));
    assert!(!holds(&z_listed, &zeta));
    assert!(text.contains("another chain took a key"), "{text}");
    assert_eq!(first.chain_trust(&acme), z_listed.chain_trust(&acme));
    assert_eq!(first.chain_trust(&zeta), z_listed.chain_trust(&zeta));

    // The same with the key listed as Z's source store's key: A takes it from that list too.
    let z_source = handle();
    z_source
        .chain_set_signer(&zeta, Some(z_own.detached_signer()))
        .unwrap();
    give(&z_source, &zeta, &keys(&z_own));
    z_source
        .chain_apply_trust(
            &zeta,
            CheckpointTrust::of_keys(&keys(&z_own)).with_source_keys(&keys(&k)),
        )
        .unwrap();
    assert!(holds(&z_source, &zeta));
    a_given(&z_source);
    assert_eq!(capped(&z_source), Some(6));
    assert!(!holds(&z_source, &zeta));

    // As Z's signer, A first: A keeps the key while only Z's signer is set, and stops
    // trusting it once Z's trust is put in force.
    let signer_first = handle();
    a_given(&signer_first);
    signer_first
        .chain_set_signer(&zeta, Some(k.detached_signer()))
        .unwrap();
    assert_eq!(capped(&signer_first), Some(6));
    // A plan that does not list the signer's key: the signer takes it all the same.
    let ((), text) = crate::logs::logged(|| {
        signer_first
            .chain_apply_trust(&zeta, CheckpointTrust::default())
            .unwrap();
    });
    assert!(!holds(&signer_first, &acme));
    assert!(
        text.contains("another chain took a key") && text.contains("signs with it"),
        "{text}"
    );
    assert!(holds(&signer_first, &zeta));
    assert!(counted(&signer_first, &acme)
        .iter()
        .all(|(_, kid)| *kid != k.key_id()));

    // As Z's signer, Z first: A leaves the key out, logged.
    let z_signs = handle();
    z_signs
        .chain_set_signer(&zeta, Some(k.detached_signer()))
        .unwrap();
    give(&z_signs, &zeta, &keys(&k));
    let ((), text) = crate::logs::logged(|| a_given(&z_signs));
    assert!(!holds(&z_signs, &acme));
    assert!(text.contains("is another chain's signer"), "{text}");
    assert_eq!(signer_first.chain_trust(&acme), z_signs.chain_trust(&acme));

    // Z drops the key: A trusts it again at its next put-in-force, as a node that starts does.
    signer_first
        .chain_set_signer(&zeta, Some(z_own.detached_signer()))
        .unwrap();
    give(&signer_first, &zeta, &keys(&z_own));
    assert!(!holds(&signer_first, &acme));
    signer_first
        .chain_apply_trust(&acme, signer_first.chain_trust(&acme))
        .unwrap();
    assert_eq!(capped(&signer_first), Some(6));
    let started = handle();
    a_given(&started);
    started
        .chain_set_signer(&zeta, Some(z_own.detached_signer()))
        .unwrap();
    give(&started, &zeta, &keys(&z_own));
    assert_eq!(signer_first.chain_trust(&acme), started.chain_trust(&acme));
    assert_eq!(counted(&signer_first, &acme), counted(&started, &acme));
}

/// A stored ceiling leaves out a key that another chain also used and holds under a ceiling
/// (the first chain given its keys keeps it, and each chain's trust can then be put back), and
/// the store's own key, which signed a chain's rows while the chain had no key of its own.
#[test]
fn a_key_another_chain_holds_capped_or_the_stores_is_left_out() {
    let Some(schema) = ready("a_key_another_chain_holds_capped_or_the_stores_is_left_out") else {
        return;
    };
    let store_key = issuer();
    let log = signed(&schema, &store_key, 3);
    let (a, b, c) = (t("chain-a"), t("chain-b"), t("chain-c"));
    // C's rows signed by the store's key, before C had keys of its own.
    for i in 0..3 {
        log.chain_append(&c, record(i), PLAIN).unwrap();
    }
    log.chain_settle_checkpoints(&c).unwrap();
    log.chains_require_own_keys();
    let (k, a_new, b_new, c_own) = (issuer(), issuer(), issuer(), issuer());
    // `k` signed rows of A, then of B, and each dropped it.
    chain_moved_on(&log, &a, &k, &a_new);
    chain_moved_on(&log, &b, &k, &b_new);
    let store = cluster(&schema);
    for (tenant, signer) in [(&a, &a_new), (&b, &b_new)] {
        store
            .record_chain_key_ceiling(
                tenant,
                &k.key_id(),
                &k.detached_signer().public_key(),
                6,
                &signer.detached_signer(),
            )
            .unwrap();
    }
    log.chain_set_signer(&c, Some(c_own.detached_signer()))
        .unwrap();
    give(&log, &c, &keys(&c_own));
    store
        .record_chain_key_ceiling(
            &c,
            &store_key.key_id(),
            &store_key.detached_signer().public_key(),
            3,
            &c_own.detached_signer(),
        )
        .unwrap();
    give(&log, &a, &keys(&a_new));
    give(&log, &b, &keys(&b_new));
    give(&log, &c, &keys(&c_own));
    assert_eq!(log.chain_trust(&a).ceiling(&k.key_id()), Some(6));
    assert!(!log.chain_trust(&b).kids().any(|kid| kid == k.key_id()));
    assert!(!log
        .chain_trust(&c)
        .kids()
        .any(|kid| kid == store_key.key_id()));
    for tenant in [&a, &b, &c] {
        log.chain_apply_trust(tenant, log.chain_trust(tenant))
            .unwrap();
    }
    // B given its keys first: A, whose name sorts first, takes the key from B, logged, and the
    // end state is the one above.
    let other = signed(&schema, &store_key, 3);
    other.chains_require_own_keys();
    for (tenant, own) in [(&b, &b_new), (&a, &a_new)] {
        other
            .chain_set_signer(tenant, Some(own.detached_signer()))
            .unwrap();
    }
    give(&other, &b, &keys(&b_new));
    assert_eq!(other.chain_trust(&b).ceiling(&k.key_id()), Some(6));
    let b_rows = counted(&other, &b);
    assert!(b_rows.contains(&(6, k.key_id())), "{b_rows:?}");
    let ((), text) = crate::logs::logged(|| give(&other, &a, &keys(&a_new)));
    assert!(text.contains("another chain took a key"), "{text}");
    for tenant in [&a, &b] {
        assert_eq!(other.chain_trust(tenant), log.chain_trust(tenant));
    }
    // The rows of B the key signed, read (and their signatures remembered) before, no longer
    // count.
    assert!(!counted(&other, &b)
        .iter()
        .any(|(_, kid)| *kid == k.key_id()));
}

/// A store fault while a chain's signer is set leaves the chain with no signer and no key
/// (fail closed): not the new signer, which was not checked, and not the old one, which the
/// new keys may have dropped. The runtime role cannot cause such a fault by locking the tables
/// the read takes: it holds no grant that takes a lock that stops a read. Once the store
/// answers, the keys given again are in force.
#[test]
fn a_store_fault_while_a_chains_signer_is_set_leaves_it_no_key() {
    let Some(schema) = ready("a_store_fault_while_a_chains_signer_is_set_leaves_it_no_key") else {
        return;
    };
    let log = signed(&schema, &issuer(), 3);
    let a = t("chain-a");
    let (old, k2, k3) = (issuer(), issuer(), issuer());
    chain_moved_on(&log, &a, &old, &k2);
    cluster(&schema)
        .record_chain_key_ceiling(
            &a,
            &old.key_id(),
            &old.detached_signer().public_key(),
            6,
            &k2.detached_signer(),
        )
        .unwrap();
    give(&log, &a, &keys(&k2));
    assert_eq!(log.chain_trust(&a).ceiling(&old.key_id()), Some(6));
    for table in ["chain_meta", "tenant_checkpoints", "tenant_audit_anchors"] {
        refused_with(
            sql(
                &schema,
                &format!(
                    "SET LOCAL ROLE attenuo_runtime; \
                     LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE"
                ),
            ),
            "42501",
            "permission denied",
        );
    }
    sql(&schema, "ALTER TABLE chain_meta RENAME TO chain_meta_away").unwrap();
    log.chain_set_signer(&a, Some(k3.detached_signer()))
        .expect_err("the imported section cannot be read");
    assert_eq!(log.chain_trust(&a).kids().count(), 0);
    assert_eq!(log.chain_signer_kid(&a), None);
    sql(&schema, "ALTER TABLE chain_meta_away RENAME TO chain_meta").unwrap();
    assert_eq!(counted(&log, &a), []);
    log.chain_set_signer(&a, Some(k3.detached_signer()))
        .unwrap();
    give(&log, &a, &keys_of(&[&k2, &k3]));
    assert_eq!(log.chain_trust(&a).ceiling(&old.key_id()), Some(6));
}

/// The platform chain keeps a key it used under its own stored ceiling, by the same rule as a
/// tenant's chain, and leaves out a key it never used.
#[test]
fn the_platform_chain_keeps_a_retired_key_it_used_under_its_ceiling() {
    let Some(schema) = ready("the_platform_chain_keeps_a_retired_key_it_used_under_its_ceiling")
    else {
        return;
    };
    let log = signed(&schema, &issuer(), 3);
    let platform = TenantId::platform();
    let (old, new, never) = (issuer(), issuer(), issuer());
    chain_moved_on(&log, &platform, &old, &new);
    let store = cluster(&schema);
    for k in [&old, &never] {
        store
            .record_chain_key_ceiling(
                &platform,
                &k.key_id(),
                &k.detached_signer().public_key(),
                3,
                &new.detached_signer(),
            )
            .unwrap();
    }
    give(&log, &platform, &keys(&new));
    let trust = log.chain_trust(&platform);
    assert_eq!(trust.ceiling(&old.key_id()), Some(3));
    assert!(!trust.kids().any(|kid| kid == never.key_id()));
    assert_eq!(counted(&log, &platform), [(3, old.key_id())]);
}

/// A key under a ceiling that falls out of the chain's trust is logged, when the trust is given
/// from a keys file (a plan with no ceilings, as the server builds it): the signer of the row
/// that kept it is dropped.
#[test]
fn a_key_that_falls_out_of_a_chains_trust_is_logged() {
    let Some(schema) = ready("a_key_that_falls_out_of_a_chains_trust_is_logged") else {
        return;
    };
    let log = signed(&schema, &issuer(), 3);
    let a = t("chain-a");
    let (old, k2, k3) = (issuer(), issuer(), issuer());
    chain_moved_on(&log, &a, &old, &k2);
    cluster(&schema)
        .record_chain_key_ceiling(
            &a,
            &old.key_id(),
            &old.detached_signer().public_key(),
            6,
            &k2.detached_signer(),
        )
        .unwrap();
    give(&log, &a, &keys(&k2));
    assert_eq!(log.chain_trust(&a).ceiling(&old.key_id()), Some(6));
    log.chain_set_signer(&a, Some(k3.detached_signer()))
        .unwrap();
    // Asked under those keys first: nothing changes, so nothing is said of the key.
    let next = CheckpointTrust::of_keys(&keys(&k3));
    let (asked, text) =
        crate::logs::logged(|| attenuo_audit::AuditTenancy::pruned_through_under(&log, &a, &next));
    assert_eq!(asked.unwrap(), None);
    assert!(!text.contains(&old.key_id()), "{text}");
    let ((), text) = crate::logs::logged(|| give(&log, &a, &keys(&k3)));
    assert!(!log.chain_trust(&a).kids().any(|kid| kid == old.key_id()));
    assert!(
        text.contains("is no longer trusted") && text.contains(&old.key_id()),
        "{text}"
    );
}

/// Checkpoint rows that name a key with a signature it did not make, more than one page of the
/// search, above the one row it did sign, never hide that row: the search pages past them.
#[test]
fn rows_naming_a_key_it_did_not_sign_never_hide_the_row_it_did() {
    let Some(schema) = ready("rows_naming_a_key_it_did_not_sign_never_hide_the_row_it_did") else {
        return;
    };
    let log = signed(&schema, &issuer(), 3);
    let a = t("chain-a");
    let (old, new) = (issuer(), issuer());
    log.chain_set_signer(&a, Some(old.detached_signer()))
        .unwrap();
    give(&log, &a, &keys(&old));
    for i in 0..3 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
    }
    log.chain_settle_checkpoints(&a).unwrap();
    log.chain_set_signer(&a, Some(new.detached_signer()))
        .unwrap();
    give(&log, &a, &keys(&new));
    for i in 3..460 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
    }
    log.chain_settle_checkpoints(&a).unwrap();
    // As the runtime role may: a checkpoint at each retained seq that has none, with the true
    // hash, naming `old`, with a signature it never made.
    sql(
        &schema,
        &format!(
            "INSERT INTO tenant_checkpoints (tenant, seq, head_hash, at, kid, signature) \
             SELECT 'chain-a', a.seq, a.entry_hash, (SELECT at FROM tenant_checkpoints \
             WHERE tenant = 'chain-a' AND seq = 3), '{}', 'not-a-signature' FROM tenant_audit a \
             WHERE a.tenant = 'chain-a' AND a.seq > 3 AND a.seq < 459 AND NOT EXISTS \
             (SELECT 1 FROM tenant_checkpoints c WHERE c.tenant = 'chain-a' AND c.seq = a.seq)",
            old.key_id()
        ),
    )
    .unwrap();
    cluster(&schema)
        .record_chain_key_ceiling(
            &a,
            &old.key_id(),
            &old.detached_signer().public_key(),
            459,
            &new.detached_signer(),
        )
        .unwrap();
    give(&log, &a, &keys(&new));
    assert_eq!(log.chain_trust(&a).ceiling(&old.key_id()), Some(459));
    assert!(counted(&log, &a).contains(&(3, old.key_id())));
}

/// A store fault while the chain's stored ceilings are read leaves the chain trusting its
/// signer's key alone (fail closed), not the trust it had: a key the new keys dropped is no
/// longer trusted. Once the store answers, the keys given again are in force.
#[test]
fn a_store_fault_while_a_chains_keys_are_given_leaves_it_its_signer_alone() {
    let Some(schema) =
        ready("a_store_fault_while_a_chains_keys_are_given_leaves_it_its_signer_alone")
    else {
        return;
    };
    let log = signed(&schema, &issuer(), 3);
    let a = t("chain-a");
    let (old, k2, k3) = (issuer(), issuer(), issuer());
    chain_moved_on(&log, &a, &old, &k2);
    cluster(&schema)
        .record_chain_key_ceiling(
            &a,
            &old.key_id(),
            &old.detached_signer().public_key(),
            6,
            &k2.detached_signer(),
        )
        .unwrap();
    give(&log, &a, &keys(&k2));
    assert_eq!(log.chain_trust(&a).ceiling(&old.key_id()), Some(6));
    sql(
        &schema,
        "ALTER TABLE audit_key_ceilings RENAME TO audit_key_ceilings_away",
    )
    .unwrap();
    log.chain_set_signer(&a, Some(k3.detached_signer()))
        .unwrap();
    log.chain_apply_trust(&a, CheckpointTrust::of_keys(&keys(&k3)))
        .expect_err("the ceilings cannot be read");
    let kids: Vec<String> = log.chain_trust(&a).kids().map(str::to_owned).collect();
    assert_eq!(kids, [k3.key_id()]);
    sql(
        &schema,
        "ALTER TABLE audit_key_ceilings_away RENAME TO audit_key_ceilings",
    )
    .unwrap();
    give(&log, &a, &keys_of(&[&k2, &k3]));
    assert_eq!(log.chain_trust(&a).ceiling(&old.key_id()), Some(6));
}

/// A chain's keys are taken away without a read of its imported section, so a store too busy
/// for any read does not keep them on it. A chain that gets keys needs that read.
#[test]
fn a_chain_is_closed_while_the_store_is_too_busy_to_be_asked() {
    let Some(schema) = ready("a_chain_is_closed_while_the_store_is_too_busy_to_be_asked") else {
        return;
    };
    let log = signed(&schema, &issuer(), 3);
    let a = t("chain-a");
    let (old, k2) = (issuer(), issuer());
    chain_moved_on(&log, &a, &old, &k2);
    log.overload_next_key_steps(1000);
    log.chain_apply_trust(&a, CheckpointTrust::of_keys(&keys(&k2)))
        .expect_err("a chain that gets keys asks the store");
    log.chain_set_signer(&a, None).unwrap();
    log.chain_apply_trust(&a, CheckpointTrust::default())
        .expect("nothing is asked");
    assert_eq!(log.chain_signer_kid(&a), None);
    assert_eq!(log.chain_trust(&a).kids().count(), 0);
    log.overload_next_key_steps(0);
}

/// A chain pruned past every row its retired key signed: the key is kept while it signed the
/// boundary checkpoint the prune keeps, and left out, logged, once a prune goes past that too,
/// on the running node and on one that starts.
#[test]
fn a_chain_pruned_past_a_retired_keys_rows_no_longer_trusts_it() {
    let Some(schema) = ready("a_chain_pruned_past_a_retired_keys_rows_no_longer_trusts_it") else {
        return;
    };
    let store_key = issuer();
    let log = signed(&schema, &store_key, 3);
    let a = t("chain-a");
    let (old, new) = (issuer(), issuer());
    chain_moved_on(&log, &a, &old, &new);
    cluster(&schema)
        .record_chain_key_ceiling(
            &a,
            &old.key_id(),
            &old.detached_signer().public_key(),
            6,
            &new.detached_signer(),
        )
        .unwrap();
    give(&log, &a, &keys(&new));
    assert_eq!(log.chain_trust(&a).ceiling(&old.key_id()), Some(6));
    for i in 6..12 {
        log.chain_append(&a, record(i), PLAIN).unwrap();
    }
    log.chain_settle_checkpoints(&a).unwrap();
    let started = || {
        let s = signed(&schema, &store_key, 3);
        s.chain_set_signer(&a, Some(new.detached_signer())).unwrap();
        give(&s, &a, &keys(&new));
        s
    };
    let ra = log.chain_retention(&a).unwrap();
    // Through 6: the checkpoint at 6, which `old` signed, is the boundary and is kept.
    ra.prune_through_expecting(6, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    while !ra.prune_step(100).unwrap().done {}
    assert_eq!(started().chain_trust(&a).ceiling(&old.key_id()), Some(6));
    // Through 9: nothing `old` signed is left.
    ra.prune_through_expecting(9, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    while !ra.prune_step(100).unwrap().done {}
    let (s, text) = crate::logs::logged(started);
    assert!(!s.chain_trust(&a).kids().any(|k| k == old.key_id()));
    assert!(text.contains("signed no retained row"), "{text}");
    log.chain_apply_trust(&a, log.chain_trust(&a)).unwrap();
    assert!(!log.chain_trust(&a).kids().any(|k| k == old.key_id()));
}

/// Key `k`, which chain C used and holds under its stored ceiling, is given to chain L as its
/// signer; L signs its rows with it, then moves on to its own key and keeps `k` listed as a
/// retired key. L used the key (it signed a retained row of L), so L keeps it whichever chain is
/// given its keys first, and C leaves it out, logged: on the running node, on a node given C
/// first and on one given L first, the trusts and the rows that count are the same. Run with
/// C's name sorting first, then with L's, so a start in name order gives each order.
#[test]
fn a_key_a_chain_lists_and_used_stays_with_it_in_either_order() {
    let Some(schema) = ready("a_key_a_chain_lists_and_used_stays_with_it_in_either_order") else {
        return;
    };
    let store_key = issuer();
    for (capper, lister) in [(t("acme"), t("zeta")), (t("yarrow"), t("beta"))] {
        a_used_lister_keeps_the_key(&schema, &store_key, &capper, &lister);
    }
}

/// The run of [`a_key_a_chain_lists_and_used_stays_with_it_in_either_order`] for one pair.
fn a_used_lister_keeps_the_key(
    schema: &Schema,
    store_key: &attenuo_token::Issuer,
    capper: &TenantId,
    lister: &TenantId,
) {
    let (k, c_new, l_new) = (issuer(), issuer(), issuer());
    let handle = || {
        let h = signed(schema, store_key, 3);
        h.chains_require_own_keys();
        h
    };
    let holds = |h: &PostgresAudit, tenant: &TenantId| {
        h.chain_trust(tenant).kids().any(|kid| kid == k.key_id())
    };
    let log = handle();
    chain_moved_on(&log, capper, &k, &c_new);
    cluster(schema)
        .record_chain_key_ceiling(
            capper,
            &k.key_id(),
            &k.detached_signer().public_key(),
            6,
            &c_new.detached_signer(),
        )
        .unwrap();
    give(&log, capper, &keys(&c_new));
    assert_eq!(log.chain_trust(capper).ceiling(&k.key_id()), Some(6));
    // L signs with the key: once L's trust is in force, C no longer trusts it.
    log.chain_set_signer(lister, Some(k.detached_signer()))
        .unwrap();
    give(&log, lister, &keys(&k));
    assert!(!holds(&log, capper));
    for i in 0..3 {
        log.chain_append(lister, record(i), PLAIN).unwrap();
    }
    log.chain_settle_checkpoints(lister).unwrap();
    // L moves on to its own key and keeps `k` listed.
    log.chain_set_signer(lister, Some(l_new.detached_signer()))
        .unwrap();
    give(&log, lister, &keys_of(&[&l_new, &k]));
    // C's next put-in-force leaves the key to L, logged; the row of L it signed still counts.
    let ((), text) = crate::logs::logged(|| give(&log, capper, &keys(&c_new)));
    assert!(!holds(&log, capper));
    assert!(
        text.contains("is listed by another chain that signed a retained row"),
        "{text}"
    );
    assert!(holds(&log, lister));
    assert_eq!(counted(&log, lister), [(3, k.key_id())]);
    // Two nodes that start, one given C then L, the other L then C.
    let given = |order: [&TenantId; 2]| {
        let h = handle();
        for tenant in order {
            let (own, file) = if tenant == capper {
                (&c_new, keys(&c_new))
            } else {
                (&l_new, keys_of(&[&l_new, &k]))
            };
            h.chain_set_signer(tenant, Some(own.detached_signer()))
                .unwrap();
            give(&h, tenant, &file);
        }
        h
    };
    for h in [given([capper, lister]), given([lister, capper])] {
        for tenant in [capper, lister] {
            assert_eq!(h.chain_trust(tenant), log.chain_trust(tenant), "{tenant}");
            assert_eq!(counted(&h, tenant), counted(&log, tenant), "{tenant}");
        }
    }
    // Listed as a source store's key too, the key vouches for no row of L's own section: L does
    // not list it for every row, so it is left out of L's trust, and C keeps the key.
    let h = given([capper, capper]);
    h.chain_set_signer(lister, Some(l_new.detached_signer()))
        .unwrap();
    h.chain_apply_trust(
        lister,
        CheckpointTrust::of_keys(&keys_of(&[&l_new, &k])).with_source_keys(&keys(&k)),
    )
    .unwrap();
    assert!(!holds(&h, lister));
    assert_eq!(h.chain_trust(capper).ceiling(&k.key_id()), Some(6));
}

/// A chain given as its signer a key another chain holds under a ceiling takes it only once its
/// trust is put in force: while only its signer is set, and when its trust is then refused
/// (here for the store's key), the other chain keeps the key and its rows still count. The
/// server then leaves the refused chain with no key, and the other chain keeps the key at its
/// next put-in-force.
#[test]
fn a_chain_whose_trust_is_refused_takes_no_key_as_its_signer() {
    let Some(schema) = ready("a_chain_whose_trust_is_refused_takes_no_key_as_its_signer") else {
        return;
    };
    let store_key = issuer();
    let log = signed(&schema, &store_key, 3);
    log.chains_require_own_keys();
    let (acme, zeta) = (t("acme"), t("zeta"));
    let (k, a_new) = (issuer(), issuer());
    chain_moved_on(&log, &acme, &k, &a_new);
    cluster(&schema)
        .record_chain_key_ceiling(
            &acme,
            &k.key_id(),
            &k.detached_signer().public_key(),
            6,
            &a_new.detached_signer(),
        )
        .unwrap();
    give(&log, &acme, &keys(&a_new));
    let rows = [(3, k.key_id()), (6, k.key_id())];
    assert_eq!(counted(&log, &acme), rows);
    log.chain_set_signer(&zeta, Some(k.detached_signer()))
        .unwrap();
    // One chain trusts the key at a time: Z only once its trust takes it.
    assert_eq!(log.chain_trust(&acme).ceiling(&k.key_id()), Some(6));
    assert!(!log.chain_trust(&zeta).kids().any(|kid| kid == k.key_id()));
    let refused =
        log.chain_apply_trust(&zeta, CheckpointTrust::of_keys(&keys_of(&[&k, &store_key])));
    assert!(!log.chain_trust(&zeta).kids().any(|kid| kid == k.key_id()));
    assert!(
        matches!(refused, Err(AuditError::KeyOfAnotherChain(_))),
        "{refused:?}"
    );
    assert_eq!(log.chain_trust(&acme).ceiling(&k.key_id()), Some(6));
    assert_eq!(counted(&log, &acme), rows);
    // As the server leaves a tenant still refused: no key.
    log.chain_set_signer(&zeta, None).unwrap();
    log.chain_apply_trust(&zeta, CheckpointTrust::default())
        .unwrap();
    give(&log, &acme, &keys(&a_new));
    assert_eq!(log.chain_trust(&acme).ceiling(&k.key_id()), Some(6));
    assert_eq!(counted(&log, &acme), rows);
}

/// A store fault while the trust of a chain never given keys is put in force leaves it a trust
/// of its own, empty (fail closed): the store's key, which signed its rows while it had no key
/// of its own, no longer counts for them.
#[test]
fn a_store_fault_for_a_chain_never_given_keys_leaves_it_trusting_nothing() {
    let Some(schema) =
        ready("a_store_fault_for_a_chain_never_given_keys_leaves_it_trusting_nothing")
    else {
        return;
    };
    let store_key = issuer();
    let log = signed(&schema, &store_key, 3);
    let n = t("chain-n");
    for i in 0..3 {
        log.chain_append(&n, record(i), PLAIN).unwrap();
    }
    log.chain_settle_checkpoints(&n).unwrap();
    assert_eq!(counted(&log, &n), [(3, store_key.key_id())]);
    sql(
        &schema,
        "ALTER TABLE audit_key_ceilings RENAME TO audit_key_ceilings_away",
    )
    .unwrap();
    log.chain_apply_trust(&n, CheckpointTrust::of_keys(&keys(&issuer())))
        .expect_err("the ceilings cannot be read");
    assert_eq!(log.chain_trust(&n).kids().count(), 0);
    assert_eq!(counted(&log, &n), []);
    sql(
        &schema,
        "ALTER TABLE audit_key_ceilings_away RENAME TO audit_key_ceilings",
    )
    .unwrap();
}

/// Until own keys are required a key is not one chain's alone: a chain's stored ceiling takes
/// nothing from another chain that lists the key.
#[test]
fn before_own_keys_are_required_a_ceiling_takes_no_key_from_another_chain() {
    let Some(schema) =
        ready("before_own_keys_are_required_a_ceiling_takes_no_key_from_another_chain")
    else {
        return;
    };
    let log = signed(&schema, &issuer(), 3);
    let (a, b) = (t("chain-a"), t("chain-b"));
    let (k, a_new, b_own) = (issuer(), issuer(), issuer());
    chain_moved_on(&log, &a, &k, &a_new);
    cluster(&schema)
        .record_chain_key_ceiling(
            &a,
            &k.key_id(),
            &k.detached_signer().public_key(),
            6,
            &a_new.detached_signer(),
        )
        .unwrap();
    log.chain_set_signer(&b, Some(b_own.detached_signer()))
        .unwrap();
    give(&log, &b, &keys_of(&[&b_own, &k]));
    give(&log, &a, &keys(&a_new));
    assert_eq!(log.chain_trust(&a).ceiling(&k.key_id()), Some(6));
    assert!(log.chain_trust(&b).kids().any(|kid| kid == k.key_id()));
    // Given after A, B keeps the key too: nothing is settled between them.
    give(&log, &b, &keys_of(&[&b_own, &k]));
    assert!(log.chain_trust(&b).kids().any(|kid| kid == k.key_id()));
    assert_eq!(log.chain_trust(&a).ceiling(&k.key_id()), Some(6));
    // A chain given the key as its signer trusts it from the signer step on, as before.
    let c = t("chain-c");
    log.chain_set_signer(&c, Some(k.detached_signer())).unwrap();
    assert!(log.chain_trust(&c).kids().any(|kid| kid == k.key_id()));
}

/// A chain that used a key, and was then pruned past every row the key signed, merely lists
/// it. With another chain holding the key under a ceiling, the key is left out of the lister's
/// trust, logged, and its other keys stand: on the running node, on a node given the holder
/// first and on one given the lister first, the trusts and the rows that count are the same,
/// and neither chain is left with no key. Run with each name sorting first.
#[test]
fn a_lister_pruned_past_a_keys_rows_loses_only_that_key_in_either_order() {
    let Some(schema) =
        ready("a_lister_pruned_past_a_keys_rows_loses_only_that_key_in_either_order")
    else {
        return;
    };
    let store_key = issuer();
    for (capper, lister) in [(t("acme"), t("zeta")), (t("yarrow"), t("beta"))] {
        a_pruned_lister_loses_the_key(&schema, &store_key, &capper, &lister);
    }
}

/// The run of [`a_lister_pruned_past_a_keys_rows_loses_only_that_key_in_either_order`] for
/// one pair.
fn a_pruned_lister_loses_the_key(
    schema: &Schema,
    store_key: &attenuo_token::Issuer,
    capper: &TenantId,
    lister: &TenantId,
) {
    let (k, c_new, l_new) = (issuer(), issuer(), issuer());
    let handle = || {
        let h = signed(schema, store_key, 3);
        h.chains_require_own_keys();
        h
    };
    let holds = |h: &PostgresAudit, tenant: &TenantId| {
        h.chain_trust(tenant).kids().any(|kid| kid == k.key_id())
    };
    let log = handle();
    chain_moved_on(&log, capper, &k, &c_new);
    cluster(schema)
        .record_chain_key_ceiling(
            capper,
            &k.key_id(),
            &k.detached_signer().public_key(),
            6,
            &c_new.detached_signer(),
        )
        .unwrap();
    give(&log, capper, &keys(&c_new));
    // L signs with the key (checkpoints at 3 and 6), then moves on and keeps it listed.
    log.chain_set_signer(lister, Some(k.detached_signer()))
        .unwrap();
    give(&log, lister, &keys(&k));
    for i in 0..6 {
        log.chain_append(lister, record(i), PLAIN).unwrap();
    }
    log.chain_settle_checkpoints(lister).unwrap();
    log.chain_set_signer(lister, Some(l_new.detached_signer()))
        .unwrap();
    give(&log, lister, &keys_of(&[&l_new, &k]));
    for i in 6..12 {
        log.chain_append(lister, record(i), PLAIN).unwrap();
    }
    log.chain_settle_checkpoints(lister).unwrap();
    assert!(holds(&log, lister) && !holds(&log, capper));
    // Pruned through 9: nothing the key signed is left of L.
    let rl = log.chain_retention(lister).unwrap();
    rl.prune_through_expecting(9, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    while !rl.prune_step(100).unwrap().done {}
    // C's next put-in-force takes the key from L, which now merely lists it.
    let ((), text) = crate::logs::logged(|| give(&log, capper, &keys(&c_new)));
    assert!(text.contains("another chain took a key"), "{text}");
    assert_eq!(log.chain_trust(capper).ceiling(&k.key_id()), Some(6));
    assert!(!holds(&log, lister));
    assert!(log
        .chain_trust(lister)
        .kids()
        .any(|kid| kid == l_new.key_id()));
    // Two nodes that start, one given C then L, the other L then C: L is never refused.
    let given = |order: [&TenantId; 2]| {
        let h = handle();
        for tenant in order {
            let (own, file) = if tenant == capper {
                (&c_new, keys(&c_new))
            } else {
                (&l_new, keys_of(&[&l_new, &k]))
            };
            h.chain_set_signer(tenant, Some(own.detached_signer()))
                .unwrap();
            give(&h, tenant, &file);
        }
        h
    };
    for h in [given([capper, lister]), given([lister, capper])] {
        for tenant in [capper, lister] {
            assert_eq!(h.chain_trust(tenant), log.chain_trust(tenant), "{tenant}");
            assert_eq!(counted(&h, tenant), counted(&log, tenant), "{tenant}");
        }
        assert_eq!(h.chain_signer_kid(lister), Some(l_new.key_id()));
    }
}

/// A store fault while the trust of a chain given as its signer a key another chain holds under
/// a ceiling is put in force: the chain trusts its signer's key alone, and the other chain gives
/// the key up first, so no two chains trust it.
#[test]
fn a_store_fault_after_a_signer_takes_a_capped_key_leaves_it_one_holder() {
    let Some(schema) =
        ready("a_store_fault_after_a_signer_takes_a_capped_key_leaves_it_one_holder")
    else {
        return;
    };
    let log = signed(&schema, &issuer(), 3);
    log.chains_require_own_keys();
    let (acme, zeta) = (t("acme"), t("zeta"));
    let (k, a_new) = (issuer(), issuer());
    chain_moved_on(&log, &acme, &k, &a_new);
    cluster(&schema)
        .record_chain_key_ceiling(
            &acme,
            &k.key_id(),
            &k.detached_signer().public_key(),
            6,
            &a_new.detached_signer(),
        )
        .unwrap();
    give(&log, &acme, &keys(&a_new));
    log.chain_set_signer(&zeta, Some(k.detached_signer()))
        .unwrap();
    sql(
        &schema,
        "ALTER TABLE audit_key_ceilings RENAME TO audit_key_ceilings_away",
    )
    .unwrap();
    log.chain_apply_trust(&zeta, CheckpointTrust::of_keys(&keys(&k)))
        .expect_err("the ceilings cannot be read");
    let kids: Vec<String> = log.chain_trust(&zeta).kids().map(str::to_owned).collect();
    assert_eq!(kids, [k.key_id()]);
    assert!(!log.chain_trust(&acme).kids().any(|kid| kid == k.key_id()));
    sql(
        &schema,
        "ALTER TABLE audit_key_ceilings_away RENAME TO audit_key_ceilings",
    )
    .unwrap();
}

/// A store fault while a chain's rows are read to tell whether it used a key another chain
/// holds under a ceiling fails the chain closed (its signer's key alone), not as a key it
/// merely lists; the other chain keeps the key.
#[test]
fn a_store_fault_while_a_chains_use_of_a_key_is_read_fails_it_closed() {
    let Some(schema) = ready("a_store_fault_while_a_chains_use_of_a_key_is_read_fails_it_closed")
    else {
        return;
    };
    let log = signed(&schema, &issuer(), 3);
    log.chains_require_own_keys();
    let (acme, zeta) = (t("acme"), t("zeta"));
    let (k, a_new, z_own) = (issuer(), issuer(), issuer());
    chain_moved_on(&log, &acme, &k, &a_new);
    cluster(&schema)
        .record_chain_key_ceiling(
            &acme,
            &k.key_id(),
            &k.detached_signer().public_key(),
            6,
            &a_new.detached_signer(),
        )
        .unwrap();
    give(&log, &acme, &keys(&a_new));
    log.chain_set_signer(&zeta, Some(z_own.detached_signer()))
        .unwrap();
    give(&log, &zeta, &keys(&z_own));
    // Z has no row; the read of its anchors, after its checkpoints, fails.
    sql(
        &schema,
        "ALTER TABLE tenant_audit_anchors RENAME TO tenant_audit_anchors_away",
    )
    .unwrap();
    let r = log.chain_apply_trust(&zeta, CheckpointTrust::of_keys(&keys_of(&[&z_own, &k])));
    sql(
        &schema,
        "ALTER TABLE tenant_audit_anchors_away RENAME TO tenant_audit_anchors",
    )
    .unwrap();
    assert!(
        matches!(&r, Err(e) if !matches!(e, AuditError::KeyOfAnotherChain(_))),
        "{r:?}"
    );
    let kids: Vec<String> = log.chain_trust(&zeta).kids().map(str::to_owned).collect();
    assert_eq!(kids, [z_own.key_id()]);
    assert_eq!(log.chain_trust(&acme).ceiling(&k.key_id()), Some(6));
}

/// Three chains that each used a key and hold it under a stored ceiling: the one whose name
/// sorts first keeps it, whatever order the three are given their keys in.
#[test]
fn of_three_chains_holding_a_key_under_a_ceiling_the_first_by_name_keeps_it() {
    let Some(schema) =
        ready("of_three_chains_holding_a_key_under_a_ceiling_the_first_by_name_keeps_it")
    else {
        return;
    };
    let store_key = issuer();
    let handle = || {
        let h = signed(&schema, &store_key, 3);
        h.chains_require_own_keys();
        h
    };
    let k = issuer();
    let chains = [
        (t("chain-a"), issuer()),
        (t("chain-b"), issuer()),
        (t("chain-c"), issuer()),
    ];
    let log = handle();
    let store = cluster(&schema);
    for (tenant, own) in &chains {
        chain_moved_on(&log, tenant, &k, own);
        store
            .record_chain_key_ceiling(
                tenant,
                &k.key_id(),
                &k.detached_signer().public_key(),
                6,
                &own.detached_signer(),
            )
            .unwrap();
    }
    let mut first: Option<PostgresAudit> = None;
    for order in [[2, 1, 0], [1, 2, 0], [0, 2, 1], [2, 0, 1]] {
        let h = handle();
        for (tenant, own) in &chains {
            h.chain_set_signer(tenant, Some(own.detached_signer()))
                .unwrap();
        }
        for i in order {
            give(&h, &chains[i].0, &keys(&chains[i].1));
        }
        assert_eq!(h.chain_trust(&chains[0].0).ceiling(&k.key_id()), Some(6));
        for (tenant, _) in &chains[1..] {
            assert!(!h.chain_trust(tenant).kids().any(|kid| kid == k.key_id()));
        }
        match &first {
            None => first = Some(h),
            Some(f) => {
                for (tenant, _) in &chains {
                    assert_eq!(h.chain_trust(tenant), f.chain_trust(tenant), "{order:?}");
                }
            }
        }
    }
}

/// The log capture of these tests sees an event whose site another thread, with no subscriber
/// of its own, reached first while the capture ran (see `logs::logged`). Needs no database.
#[test]
fn a_capture_sees_an_event_whose_site_another_thread_reached_first() {
    fn site() {
        tracing::warn!("scratch event from one site");
    }
    let ((), text) = crate::logs::logged(|| {
        std::thread::spawn(site).join().unwrap();
        site();
    });
    assert!(text.contains("scratch event"), "{text:?}");
}
