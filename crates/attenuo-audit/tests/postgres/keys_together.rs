//! Many chains given their keys in one call (`AuditChainsIn::chains_give_keys`; tenancy design
//! section 4.15) read the database for a page of chains at once. What each chain then trusts is
//! what it trusts when its keys are given to it alone: for each form of a chain, planted and
//! swapped rows, more ceilings than the page takes, and a page that cannot be read; as the
//! superuser, whom row-level security does not hold, and as the runtime role. The statements do
//! not grow with the number of chains of a page. The cases without the database's own state are
//! in the contract tests (`cases::chain_keys`).

use std::rc::Rc;

use attenuo_audit::postgres::{statements_of_this_thread, CHAINS_PER_READ};
use attenuo_audit::{
    AuditChainsIn, AuditError, CeilingWrite, CheckpointTrust, ClusterStore, GiveKeys,
    PostgresAudit, KEY_STEP_TRIES,
};
use attenuo_core::TenantId;
use attenuo_token::Issuer;

use crate::audit::{issuer, keys, keys_of, limits, prune_record, roles_ready, signed, sql};
use crate::common::record;
use crate::tenant_chain::{ready, sqlite_source, t, PLAIN};
use crate::Schema;

/// Six records of `tenant` signed by `key`, with checkpoints at 3 and 6.
fn six_rows(log: &PostgresAudit, tenant: &TenantId, key: &Issuer) {
    log.chain_set_signer(tenant, Some(key.detached_signer()))
        .unwrap();
    log.chain_apply_trust(tenant, CheckpointTrust::of_keys(&keys(key)))
        .unwrap();
    for i in 0..6 {
        log.chain_append(tenant, record(i), PLAIN).unwrap();
    }
    log.chain_settle_checkpoints(tenant).unwrap();
}

/// A ceiling of `tenant`'s chain at `at` for `old`, signed by `new`.
fn ceiling(store: &ClusterStore, tenant: &TenantId, old: &Issuer, at: u64, new: &Issuer) {
    let key = old.detached_signer().public_key();
    let written = store
        .record_chain_key_ceiling(tenant, &old.key_id(), &key, at, &new.detached_signer())
        .unwrap();
    assert_eq!(written, CeilingWrite::Inserted(at), "{tenant}");
}

fn store_of(schema: &Schema) -> ClusterStore {
    ClusterStore::open(&schema.config, &schema.fence, "node-a").unwrap()
}

/// Every tenant with a chain, the keys of its keys file and, where it has one, its source's.
type Asked<'a> = Vec<(TenantId, &'a Issuer, Option<&'a Issuer>)>;

fn asked_of(asked: &Asked<'_>, kept: bool) -> Vec<GiveKeys> {
    let of = |(tenant, own, source): &(TenantId, &Issuer, Option<&Issuer>)| {
        let mut trust = CheckpointTrust::of_keys(&keys(own));
        if let Some(source) = source {
            trust = trust.with_source_keys(&keys(source));
        }
        GiveKeys {
            tenant: tenant.clone(),
            keys: Some((own.detached_signer(), trust)),
            kept,
        }
    };
    asked.iter().map(of).collect()
}

/// `chains` given to `log` one after another, each in a call of its own, as
/// `chains_give_keys` says it gives them.
fn one_by_one(log: &PostgresAudit, chains: Vec<GiveKeys>) -> Vec<Result<(), AuditError>> {
    let give = |of: GiveKeys| {
        let (signer, trust) = of.keys.expect("keys");
        let given = log
            .chain_set_signer(&of.tenant, Some(signer))
            .and_then(|_| log.chain_apply_trust(&of.tenant, trust));
        if given.is_err() {
            log.chain_set_signer(&of.tenant, None).unwrap();
            log.chain_apply_trust(&of.tenant, CheckpointTrust::default())
                .unwrap();
        }
        given
    };
    chains.into_iter().map(give).collect()
}

/// What `log` has for each chain of `asked` once it answered `given`: the answer, the signer,
/// each key with its ceiling, the source's keys, and the checkpoints that count.
fn state(
    log: &PostgresAudit,
    asked: &Asked<'_>,
    given: &[Result<(), AuditError>],
) -> Vec<(String, String)> {
    assert_eq!(given.len(), asked.len());
    let of = |((t, _, _), given): (&(TenantId, &Issuer, Option<&Issuer>), &Result<(), _>)| {
        let trust = log.chain_trust(t);
        let kids: std::collections::BTreeMap<_, _> =
            trust.kids().map(|k| (k, trust.ceiling(k))).collect();
        let source: std::collections::BTreeSet<_> = trust.source_kids().collect();
        let counted = log.chain_checkpoints_between(t, 0, u64::MAX);
        let counted =
            counted.map(|all| -> Vec<_> { all.into_iter().map(|c| (c.seq, c.kid)).collect() });
        let signer = log.chain_signer_kid(t);
        let all = format!("{given:?} {signer:?} {kids:?} {source:?} {counted:?}");
        (t.to_string(), all)
    };
    asked.iter().zip(given).map(of).collect()
}

/// Each form of a chain, given its keys in a page and alone: the same answer, signer, trust and
/// checkpoints, and those expected. A page whose read fails gives the same too, each chain read
/// alone; and when no read is answered each chain is refused, with no key.
#[test]
fn many_chains_get_the_keys_each_gets_alone() {
    let Some(schema) = ready("many_chains_get_the_keys_each_gets_alone") else {
        return;
    };
    let node = issuer();
    let log = signed(&schema, &node, 3);
    let names = [
        "a-plain",
        "b-many",
        "c-planted",
        "d-theirs",
        "e-copied",
        "f-swap",
        "g-swap",
        "h-shared",
        "i-shared",
        "k-no-form",
        "l-pruned",
        "m-unused",
        "n-no-row",
    ];
    // The key each chain's first six rows are signed with, and the one its keys file has now.
    // The two `shared` chains had one key.
    let mut old: Vec<Rc<Issuer>> = names.iter().map(|_| Rc::new(issuer())).collect();
    old[8] = Rc::clone(&old[7]);
    let new: Vec<Issuer> = names.iter().map(|_| issuer()).collect();
    let at = |name: &str| names.iter().position(|n| *n == name).unwrap();
    for (name, old) in names.iter().zip(&old) {
        six_rows(&log, &t(name), old);
    }
    let store = store_of(&schema);
    let put = |name: &str, seq: u64| {
        let i = at(name);
        ceiling(&store, &t(name), &old[i], seq, &new[i]);
    };
    for (name, seq) in [
        ("a-plain", 4),
        ("b-many", 5),
        ("c-planted", 5),
        ("f-swap", 6),
        ("g-swap", 6),
        ("h-shared", 6),
        ("i-shared", 6),
        // Below every row the key signed.
        ("m-unused", 2),
    ] {
        put(name, seq);
    }
    // A ceiling naming a key that signs another chain: it signed no row of this one.
    let i = at("d-theirs");
    ceiling(&store, &t("d-theirs"), &new[at("a-plain")], 6, &new[i]);
    // The rows the pruned chain's key signed are gone, but for the anchor.
    let pruned = t("l-pruned");
    log.chain_retention(&pruned)
        .unwrap()
        .prune_through_expecting(3, None, &Default::default(), &limits(), &prune_record)
        .unwrap();
    log.chain_settle_checkpoints(&pruned).unwrap();
    put("l-pruned", 7);
    // More rows than a page takes of one chain, all sorting before its own.
    sql(
        &schema,
        "INSERT INTO audit_key_ceilings (chain, kid, signer_kid, public_key, ceiling, \
         signature, recorded_at) SELECT 'b-many', '', 'filler-' || i, \
         decode(repeat('00', 32), 'hex'), 0, 'x', now() FROM generate_series(1, 70) AS i",
    )
    .unwrap();
    // A checkpoint nobody signed, newer than the one the key signed below its ceiling; another
    // chain's ceiling; and the checkpoints of two chains put in each other's place. Written
    // past the tables' triggers.
    let planted = old[at("c-planted")].key_id();
    sql(
        &schema,
        &format!(
            "ALTER TABLE audit_key_ceilings DISABLE TRIGGER USER; \
             ALTER TABLE tenant_checkpoints DISABLE TRIGGER USER; \
             INSERT INTO audit_key_ceilings (chain, kid, signer_kid, public_key, ceiling, \
                 signature, recorded_at) SELECT 'e-copied', kid, signer_kid, public_key, \
                 ceiling, signature, recorded_at FROM audit_key_ceilings \
                 WHERE chain = 'a-plain'; \
             INSERT INTO tenant_checkpoints (tenant, seq, head_hash, at, kid, signature) \
                 SELECT tenant, 5, head_hash, at, '{planted}', 'not-a-signature' \
                 FROM tenant_checkpoints WHERE tenant = 'c-planted' AND seq = 3; \
             DELETE FROM tenant_checkpoints WHERE tenant = 'l-pruned'; \
             UPDATE tenant_checkpoints SET tenant = 'swap' WHERE tenant = 'f-swap'; \
             UPDATE tenant_checkpoints SET tenant = 'f-swap', kid = '{}' \
                 WHERE tenant = 'g-swap'; \
             UPDATE tenant_checkpoints SET tenant = 'g-swap', kid = '{}' \
                 WHERE tenant = 'swap'; \
             ALTER TABLE audit_key_ceilings ENABLE TRIGGER USER; \
             ALTER TABLE tenant_checkpoints ENABLE TRIGGER USER;",
            old[at("f-swap")].key_id(),
            old[at("g-swap")].key_id(),
        ),
    )
    .unwrap();
    // An anchor nobody signed that names a key at its ceiling, and a form of a chain that
    // does not decode.
    sql(
        &schema,
        &format!(
            "ALTER TABLE chain_meta DISABLE TRIGGER USER; \
             ALTER TABLE tenant_audit_anchors DISABLE TRIGGER USER; \
             INSERT INTO tenant_audit_anchors (tenant, through_seq, through_hash, prune_seq, \
                 prune_entry_hash, at, kid, signature, state) SELECT 'm-unused', 1, through_hash, 2, \
                 prune_entry_hash, at, '{}', signature, state FROM tenant_audit_anchors \
                 WHERE tenant = 'l-pruned'; \
             ALTER TABLE tenant_audit_anchors ENABLE TRIGGER USER; \
             ALTER TABLE chain_meta DROP CONSTRAINT chain_meta_genesis_version_check, \
                 DROP CONSTRAINT chain_meta_form_check; \
             UPDATE chain_meta SET genesis_version = 9 WHERE tenant = 'k-no-form'; \
             ALTER TABLE chain_meta ENABLE TRIGGER USER;",
            old[at("m-unused")].key_id(),
        ),
    )
    .unwrap();
    // Two chains brought in from other stores: one has a key of its own now, with a ceiling
    // that names its source's; the other's keys file lists the source's key as its own.
    let (source_s, own_s, source_x) = (issuer(), issuer(), issuer());
    for (name, source) in [("s-import", &source_s), ("x-import", &source_x)] {
        log.chain_import(&t(name), &sqlite_source(source), &keys(source))
            .unwrap();
    }
    ceiling(&store, &t("s-import"), &source_s, 4, &own_s);

    let mut asked: Asked<'_> = names
        .iter()
        .zip(&new)
        .map(|(name, new)| (t(name), new, None))
        .collect();
    asked.push((t("s-import"), &own_s, Some(&source_s)));
    asked.push((t("x-import"), &source_x, None));
    // A tenant with no chain yet.
    let absent = issuer();
    asked.push((t("z-absent"), &absent, None));

    let mut configs = vec![("superuser", schema.config.clone())];
    if roles_ready("many_chains_get_the_keys_each_gets_alone", &schema.config) {
        let mut runtime = schema.config.clone();
        runtime.session_role = Some("attenuo_runtime".into());
        configs.push(("runtime", runtime));
    }
    for (who, config) in &configs {
        eprintln!("as the {who}");
        let open = || {
            let log = PostgresAudit::open(config, &schema.fence)
                .unwrap()
                .with_checkpointing(node.detached_signer(), 3);
            log.chains_require_own_keys();
            log
        };
        given_as_each_alone(&open, &asked, &names, &old);
    }
}

/// The checks of [`many_chains_get_the_keys_each_gets_alone`] on the logs `open` opens, for
/// the tenants of `asked`; the first of them have the chains `names`, whose keys before were
/// `old`.
fn given_as_each_alone(
    open: &dyn Fn() -> PostgresAudit,
    asked: &Asked<'_>,
    names: &[&str],
    old: &[Rc<Issuer>],
) {
    let alone = open();
    let given = one_by_one(&alone, asked_of(asked, false));
    let want = state(&alone, asked, &given);
    let together = open();
    let given = together.chains_give_keys(asked_of(asked, false));
    assert_eq!(state(&together, asked, &given), want);

    // What it is that they agree on.
    let refused = |name: &str| ["k-no-form", "x-import"].contains(&name);
    for ((tenant, _, _), given) in asked.iter().zip(&given) {
        let refused = refused(tenant.as_str());
        assert_eq!(given.is_err(), refused, "{tenant}: {given:?}");
    }
    for (name, old) in names.iter().zip(old) {
        let kept = match *name {
            "a-plain" => Some(4),
            "b-many" | "c-planted" => Some(5),
            // Of two chains that used one key, the first by name.
            "h-shared" => Some(6),
            "l-pruned" => Some(7),
            _ => None,
        };
        let trust = together.chain_trust(&t(name));
        assert_eq!(trust.ceiling(&old.key_id()), kept, "{name}");
        let own = usize::from(!refused(name));
        assert_eq!(
            trust.kids().count(),
            own + usize::from(kept.is_some()),
            "{name}"
        );
    }

    // Given again to a node that has them, each with its signer kept: nothing changes.
    let given = together.chains_give_keys(asked_of(asked, true));
    assert!(given[asked.len() - 2].is_err(), "{given:?}");
    let again = state(&together, asked, &given);
    for (now, before) in again.iter().zip(&want) {
        // One that is refused is left as it is, for its caller to close.
        if !refused(&now.0) {
            assert_eq!(now, before);
        }
    }

    // The page cannot be read, at none of its tries: each chain is read alone.
    let alone = open();
    alone.overload_next_key_steps(KEY_STEP_TRIES as usize);
    let given = alone.chains_give_keys(asked_of(asked, false));
    assert_eq!(state(&alone, asked, &given), want);
    // No read is answered: a chain that needs one is refused, and has no key.
    let closed = open();
    closed.overload_next_key_steps(1000);
    let given = closed.chains_give_keys(asked_of(asked, false));
    closed.overload_next_key_steps(0);
    for ((tenant, _, _), given) in asked.iter().zip(&given) {
        assert!(
            matches!(given, Err(AuditError::Overloaded(_))),
            "{tenant}: {given:?}"
        );
        assert_eq!(closed.chain_signer_kid(tenant), None, "{tenant}");
        assert_eq!(closed.chain_trust(tenant).kids().count(), 0, "{tenant}");
    }
    // Given again once the store answers, they have them.
    let given = closed.chains_give_keys(asked_of(asked, false));
    assert_eq!(state(&closed, asked, &given), want);
}

/// What a chain takes or loses in a change counts for the chains after it in the same change.
#[test]
fn a_key_that_moves_in_a_change_counts_for_the_chains_after_it() {
    let Some(schema) = ready("a_key_that_moves_in_a_change_counts_for_the_chains_after_it") else {
        return;
    };
    let node = issuer();
    let log = signed(&schema, &node, 3);
    let (old, own, second, third) = (issuer(), issuer(), issuer(), issuer());
    let holder = t("a-holder");
    six_rows(&log, &holder, &old);
    ceiling(&store_of(&schema), &holder, &old, 6, &own);
    let give = |tenant: &str, own: &Issuer, more: &[&Issuer], kept| {
        let all = keys_of(&[&[own], more].concat());
        GiveKeys {
            tenant: t(tenant),
            keys: Some((own.detached_signer(), CheckpointTrust::of_keys(&all))),
            kept,
        }
    };
    let close = |tenant: &str| GiveKeys {
        tenant: t(tenant),
        keys: None,
        kept: false,
    };
    let trusts = |log: &PostgresAudit, tenant: &str, key: &Issuer| {
        log.chain_trust(&t(tenant))
            .kids()
            .any(|k| k == key.key_id())
    };
    let open = || {
        let log = signed(&schema, &node, 3);
        log.chains_require_own_keys();
        log
    };

    // The key under a ceiling of the first chain signs the second, which is closed then. No
    // chain holds it any more, so the third may list it.
    let log = open();
    let given = log.chains_give_keys(vec![
        give("a-holder", &own, &[], false),
        give("b-signer", &old, &[], false),
        close("b-signer"),
        give("c-lists", &second, &[&old], false),
    ]);
    assert!(given.iter().all(Result::is_ok), "{given:?}");
    assert!(!trusts(&log, "a-holder", &old));
    assert!(trusts(&log, "c-lists", &old));

    // A chain whose keys cannot be settled keeps its signer alone: a key it listed is free.
    let log = open();
    let given = log.chains_give_keys(vec![give("c-lists", &second, &[&third], false)]);
    assert!(given[0].is_ok(), "{given:?}");
    log.fail_next_chain_trusts(1);
    let given = log.chains_give_keys(vec![
        give("c-lists", &second, &[&third], true),
        give("d-signer", &third, &[], false),
    ]);
    assert!(given[0].is_err() && given[1].is_ok(), "{given:?}");
    assert!(!trusts(&log, "c-lists", &third));
    assert!(trusts(&log, "d-signer", &third));
}

/// A row that cannot be read refuses its own chain, and none of the chains read with it.
#[test]
fn a_row_that_cannot_be_read_refuses_its_own_chain_alone() {
    let Some(schema) = ready("a_row_that_cannot_be_read_refuses_its_own_chain_alone") else {
        return;
    };
    let node = issuer();
    let log = signed(&schema, &node, 3);
    let store = store_of(&schema);
    // The key of `d-pruned` signed an anchor that verifies, and a checkpoint that is not read.
    let names = ["a-first", "b-broken", "c-last", "d-pruned"];
    let (old, new): (Vec<Issuer>, Vec<Issuer>) = names.iter().map(|_| (issuer(), issuer())).unzip();
    for ((name, old), new) in names.iter().zip(&old).zip(&new) {
        six_rows(&log, &t(name), old);
        if *name == "d-pruned" {
            log.chain_retention(&t(name))
                .unwrap()
                .prune_through_expecting(3, None, &Default::default(), &limits(), &prune_record)
                .unwrap();
            log.chain_settle_checkpoints(&t(name)).unwrap();
        }
        let head = if *name == "d-pruned" { 7 } else { 6 };
        ceiling(&store, &t(name), old, head, new);
    }
    sql(
        &schema,
        "ALTER TABLE audit_key_ceilings DISABLE TRIGGER USER; \
         ALTER TABLE audit_key_ceilings ALTER signature DROP NOT NULL; \
         UPDATE audit_key_ceilings SET signature = NULL WHERE chain = 'b-broken'; \
         ALTER TABLE tenant_checkpoints DISABLE TRIGGER USER; \
         ALTER TABLE tenant_checkpoints ALTER signature DROP NOT NULL; \
         UPDATE tenant_checkpoints SET signature = NULL WHERE tenant = 'd-pruned'; \
         ALTER TABLE tenant_checkpoints ENABLE TRIGGER USER; \
         ALTER TABLE audit_key_ceilings ENABLE TRIGGER USER;",
    )
    .unwrap();
    // Each in a change of its own: the row of `b-broken` fails its page, that of `d-pruned` is
    // for the page to leave to the chain's own read.
    for broken in ["b-broken", "d-pruned"] {
        let log = signed(&schema, &node, 3);
        log.chains_require_own_keys();
        let given: Vec<_> = (0..names.len())
            .filter(|i| ["a-first", broken, "c-last"].contains(&names[*i]))
            .collect();
        let asked: Asked<'_> = given
            .iter()
            .map(|i| (t(names[*i]), &new[*i], None))
            .collect();
        let answers = log.chains_give_keys(asked_of(&asked, false));
        for (i, answer) in given.into_iter().zip(&answers) {
            let (tenant, refused) = (t(names[i]), names[i] == broken);
            assert_eq!(answer.is_err(), refused, "{tenant}: {answer:?}");
            let kept = log.chain_trust(&tenant).ceiling(&old[i].key_id());
            assert_eq!(kept, (!refused).then_some(6), "{tenant}");
            assert_eq!(log.chain_signer_kid(&tenant).is_none(), refused, "{tenant}");
        }
    }
}

/// A database that answers no page is not asked for every page of the change: after two, the
/// chains are read one by one.
#[test]
fn a_change_stops_asking_for_pages_after_two_that_failed() {
    let Some(schema) = ready("a_change_stops_asking_for_pages_after_two_that_failed") else {
        return;
    };
    let log = signed(&schema, &issuer(), 3);
    log.chains_require_own_keys();
    // Three pages, of tenants with no chain yet.
    let tenants = 2 * CHAINS_PER_READ + 1;
    let own: Vec<Issuer> = (0..tenants).map(|_| issuer()).collect();
    let asked: Asked<'_> = own
        .iter()
        .enumerate()
        .map(|(i, own)| (t(&format!("t{i:04}")), own, None))
        .collect();
    // Enough for all the tries of three pages. Two pages take theirs, and the first chain
    // read on its own takes the rest.
    log.overload_next_key_steps(3 * KEY_STEP_TRIES as usize);
    let given = log.chains_give_keys(asked_of(&asked, false));
    assert_eq!(log.key_step_overloads_left(), 0);
    assert!(
        matches!(given[0], Err(AuditError::Overloaded(_))),
        "{:?}",
        given[0]
    );
    assert!(given[1..].iter().all(Result::is_ok));
}

/// The statements are those of a page, whatever the number of its chains, also when each has a
/// key under a stored ceiling.
#[test]
fn a_page_of_chains_gets_its_keys_with_the_statements_of_one_chain() {
    let Some(schema) = ready("a_page_of_chains_gets_its_keys_with_the_statements_of_one_chain")
    else {
        return;
    };
    let node = issuer();
    let log = signed(&schema, &node, 1);
    let tenants: Vec<TenantId> = (0..CHAINS_PER_READ + 1)
        .map(|i| t(&format!("t{i:04}")))
        .collect();
    let (old, new): (Vec<Issuer>, Vec<Issuer>) =
        tenants.iter().map(|_| (issuer(), issuer())).unzip();
    let store = store_of(&schema);
    for ((tenant, old), new) in tenants.iter().zip(&old).zip(&new) {
        log.chain_set_signer(tenant, Some(old.detached_signer()))
            .unwrap();
        log.chain_append(tenant, record(0), PLAIN).unwrap();
        log.chain_settle_checkpoints(tenant).unwrap();
        ceiling(&store, tenant, old, 1, new);
    }
    let cost = |n: usize| {
        let log = signed(&schema, &node, 1);
        log.chains_require_own_keys();
        let asked: Asked<'_> = tenants[..n]
            .iter()
            .zip(&new)
            .map(|(t, new)| (t.clone(), new, None))
            .collect();
        let chains = asked_of(&asked, false);
        let before = statements_of_this_thread();
        let given = log.chains_give_keys(chains);
        let cost = statements_of_this_thread() - before;
        assert!(given.iter().all(Result::is_ok), "{given:?}");
        for (tenant, old) in tenants[..n].iter().zip(&old) {
            assert_eq!(log.chain_trust(tenant).ceiling(&old.key_id()), Some(1));
        }
        cost
    };
    let one = cost(1);
    assert!(one > 0);
    assert_eq!(cost(20), one);
    assert_eq!(cost(CHAINS_PER_READ), one);
    assert_eq!(cost(CHAINS_PER_READ + 1), 2 * one);
    assert_eq!(cost(0), 0);
}
