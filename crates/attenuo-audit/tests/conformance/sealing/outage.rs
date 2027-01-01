//! What a store does when the key service does not answer or a key in use is dropped, and that
//! it holds no lock, no connection and no transaction while it asks for a key.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use attenuo_audit::value_seal::testing::{unavailable, Call};
use attenuo_audit::value_seal::{ValueSealing, SEALED_COLUMNS};
use attenuo_audit::{
    ApprovalTake, AuditError, ChainOptions, ChangeUnit, Holder, LeaseSelector, SealingFault,
};
use attenuo_core::fingerprint::{Fingerprint, FingerprintKind};
use attenuo_core::{LeaseId, TenantId};
use time::Duration;

use super::{console, elsewhere, is_refused, is_unavailable, Bed, Mark};
use crate::common::{record, t0};
use crate::factory::{Db, Factory, Options};
use crate::support::revocation;

const A: Mark = Mark("a");
const B: Mark = Mark("b");

/// Commit what `f` writes in a unit of its own, with a record.
fn in_unit<R>(db: &Db, i: usize, f: impl FnOnce(&dyn ChangeUnit) -> Result<R, AuditError>) -> R {
    let unit = db.recorded.begin_change();
    let out = f(&*unit).unwrap();
    unit.commit_with(vec![record(i)], ChainOptions::default())
        .unwrap();
    out
}

/// [`Mark::write_all`] through the changes recorded with their records: change units, and
/// pending records where the store has them. And the console's writes.
pub fn write_all_recorded(db: &Db, m: Mark) {
    in_unit(db, 1, |u| u.register_issued(&m.issued()));
    let mut hop = m.issued();
    hop.lease = m.hop();
    hop.parent = Some(m.root());
    in_unit(db, 2, |u| u.register_issued(&hop));
    let a = m.approval();
    assert!(in_unit(db, 3, |u| u.create_approval(&a)).1);
    assert!(!in_unit(db, 4, |u| u.create_approval(&a)).1);
    match &db.pending {
        Some(p) => {
            let granted = p
                .grant_approval_recorded(&a.id, &m.approver(), t0(), &|_| record(5))
                .unwrap();
            assert_eq!(granted.value.arguments, a.arguments);
        }
        None => {
            in_unit(db, 5, |u| {
                u.decide_approval(&a.id, true, &m.approver(), t0())
            });
        }
    }
    in_unit(db, 6, |u| u.record_hop_limits(&m.root(), &m.hop_limits()));
    assert!(m.insert_notice(db).unwrap().is_some());
    let taken = in_unit(db, 7, |u| {
        u.take_approval(
            &m.root(),
            &m.hop(),
            &m.of("call-hash"),
            Holder::NONE,
            "d-7",
            t0(),
        )
    });
    assert!(matches!(taken, ApprovalTake::Consumed(_)), "{taken:?}");
    let reason = m.of("reason");
    let n = match &db.pending {
        Some(p) => {
            p.revoke_recorded(&m.root(), &reason, t0(), &|_| revocation(8))
                .unwrap()
                .value
        }
        None => in_unit(db, 8, |u| u.revoke(&m.root(), &reason, t0())),
    };
    assert_eq!(n, 2);
    console::write_all(db, m);
}

/// A fingerprint to look up, which takes a run-limit key.
fn spans() -> [Fingerprint; 1] {
    [Fingerprint::of(FingerprintKind::Entity, "alpha")]
}

/// No call of the keys is answered.
pub fn go_down(bed: &Bed<'_>) {
    bed.keys.on_call(|_, _| Err(unavailable("no answer")));
}

on_both!(
    nothing_is_stored_while_the_keys_cannot_be_had,
    a_revocation_goes_on_without_its_reason,
    a_call_with_no_granted_approval_uses_no_key,
    an_approval_that_does_not_open_stays_as_it_was,
    nothing_is_held_while_a_key_is_asked_for,
    a_dropped_key_is_got_ready_again_once,
    a_key_found_withdrawn_stores_nothing_and_stops_no_revocation,
    the_sealer_of_the_row_s_own_tenant_is_used,
);

/// Each write that seals fails and stores nothing, and works once the keys answer again.
fn nothing_is_stored_while_the_keys_cannot_be_had(f: &dyn Factory) {
    let bed = Bed::new(f);
    let store = &bed.db.leases;
    let exp = t0() + Duration::hours(1);
    store.register(&A.root(), None, exp).unwrap();
    store.register(&A.hop(), Some(&A.root()), exp).unwrap();
    let a = A.approval();
    let event = A.event();
    let body = A.body();
    type Write<'a> = Box<dyn Fn() -> Result<(), AuditError> + 'a>;
    let each: [(&str, &str, Write<'_>); 6] = [
        (
            "register_issued",
            "SELECT CAST(count(*) AS TEXT) FROM leases WHERE id = 'root-b'",
            Box::new(|| store.register_issued(&B.issued())),
        ),
        (
            "record_originating_user",
            "SELECT CAST(count(*) AS TEXT) FROM lease_subjects WHERE id = 'root-a'",
            Box::new(|| store.record_originating_user(&A.root(), "https://idp.example", "u")),
        ),
        (
            "record_hop_limits",
            "SELECT CAST(count(*) AS TEXT) FROM hop_limits",
            Box::new(|| store.record_hop_limits(&A.root(), &A.hop_limits())),
        ),
        (
            "outbox_insert",
            "SELECT CAST(count(*) AS TEXT) FROM notice_outbox",
            Box::new(|| {
                let notice = Mark::notice(&event, &body);
                bed.db.outbox().outbox_insert(notice, t0()).map(|_| ())
            }),
        ),
        (
            "create_approval",
            "SELECT CAST(count(*) AS TEXT) FROM approvals",
            Box::new(|| store.create_approval(&a).map(|_| ())),
        ),
        (
            "decide_approval",
            "SELECT CAST(count(*) AS TEXT) FROM approvals WHERE state = 'granted'",
            Box::new(|| {
                store
                    .decide_approval(&a.id, true, &A.approver(), t0())
                    .map(|_| ())
            }),
        ),
    ];
    for (name, count, write) in each {
        go_down(&bed);
        let got = write();
        assert!(is_unavailable(&got), "{name}: {got:?}");
        assert_eq!(bed.text(count), "0", "{name} stored something");
        bed.keys.no_hook();
        write().unwrap_or_else(|e| panic!("{name} once the keys answer: {e}"));
        assert_eq!(bed.text(count), "1", "{name}");
    }
}

/// A revocation by lease, by chain and by session is applied with no reason stored. One by
/// user, which must find every lease of the user, fails and changes nothing.
fn a_revocation_goes_on_without_its_reason(f: &dyn Factory) {
    let session = LeaseSelector::Session("sess-1".into());
    let chain = LeaseSelector::Chain(A.root());
    type Revoke<'a> = Box<dyn Fn(&Db) -> u64 + 'a>;
    let by_selector = |s: LeaseSelector, how: usize| -> Revoke<'_> {
        Box::new(move |db| {
            let out = match (how, &db.pending) {
                (0, _) | (2.., None) => db.leases.revoke_selected(&s, "why", t0()).unwrap(),
                (1, _) => in_unit(db, 1, |u| u.revoke_selected(&s, "why", t0())),
                (_, Some(p)) => {
                    p.revoke_selected_recorded(&s, "why", t0(), &|_| revocation(1))
                        .unwrap()
                        .value
                }
            };
            out.revoked.len() as u64
        })
    };
    let mut each: Vec<Revoke<'_>> = vec![
        Box::new(|db| db.leases.revoke(&A.root(), "why", t0()).unwrap()),
        Box::new(|db| in_unit(db, 1, |u| u.revoke(&A.root(), "why", t0()))),
        Box::new(|db| match &db.pending {
            Some(p) => {
                p.revoke_recorded(&A.root(), "why", t0(), &|_| revocation(1))
                    .unwrap()
                    .value
            }
            None => db.leases.revoke(&A.root(), "why", t0()).unwrap(),
        }),
    ];
    for how in 0..3 {
        each.push(by_selector(chain.clone(), how));
        each.push(by_selector(session.clone(), how));
    }
    for (i, revoke) in each.iter().enumerate() {
        let bed = Bed::new(f);
        A.issue(&bed.db);
        bed.db
            .leases
            .record_session("sess-1", "github", &A.root(), t0())
            .unwrap();
        go_down(&bed);
        let user = LeaseSelector::Subject(A.of("subject"));
        let got = bed.db.leases.revoke_selected(&user, "why", t0());
        assert!(is_unavailable(&got), "{got:?}");
        if let Some(p) = &bed.db.pending {
            let got = p.revoke_selected_recorded(&user, "why", t0(), &|_| revocation(1));
            assert!(is_unavailable(&got));
        }
        assert_eq!(bed.revoked(A), "0");
        assert_eq!(revoke(&bed.db), 2, "revocation {i}");
        assert_eq!(bed.revoked(A), "2", "revocation {i}");
        let row = bed.db.tree().get(&A.root()).unwrap().unwrap();
        assert_eq!(row.revoke_reason, None, "revocation {i}");
    }
}

/// The checks every decision makes use no key, also of a revoked lease with a reason, while no
/// approval of the hop is granted: with the keys unreachable, calls are decided as before.
fn a_call_with_no_granted_approval_uses_no_key(f: &dyn Factory) {
    let bed = Bed::new(f);
    let store = &bed.db.leases;
    A.issue(&bed.db);
    B.issue(&bed.db);
    // Pending for this hop, and granted to another run.
    assert!(store.create_approval(&A.approval()).unwrap().1);
    B.write_approval_granted(&bed.db);
    // Granted to another hop of the run.
    let mut root = A.approval();
    root.id = "00000000-0000-4000-8000-000000000002".into();
    root.lease = A.root();
    assert!(store.create_approval(&root).unwrap().1);
    store
        .decide_approval(&root.id, true, &A.approver(), t0())
        .unwrap();
    // The first unit opens the run-limit keys, which are then held (`hmac.rs`).
    in_unit(&bed.db, 0, |u| {
        u.renew(&A.root(), t0() + Duration::hours(1), t0())
    });
    go_down(&bed);
    let used = bed.keys.calls();
    assert!(matches!(A.take(&bed.db), Ok(ApprovalTake::Nothing)));
    let taken = in_unit(&bed.db, 1, |u| {
        u.take_approval(
            &A.root(),
            &A.hop(),
            &A.of("call-hash"),
            Holder::NONE,
            "d-1",
            t0(),
        )
    });
    assert!(matches!(taken, ApprovalTake::Nothing));
    assert!(store.is_active(&A.hop(), t0()).unwrap());
    let status = store.check_all(&[&A.root(), &A.hop()], t0()).unwrap();
    assert!(status.active, "{status:?}");
    assert_eq!(
        store.binding(&A.root()).unwrap().as_deref(),
        Some("binding")
    );
    store
        .renew(&A.root(), t0() + Duration::hours(2), t0())
        .unwrap();
    assert_eq!(bed.keys.calls(), used, "a key was used");

    bed.keys.no_hook();
    store.revoke(&A.root(), "why", t0()).unwrap();
    go_down(&bed);
    let used = bed.keys.calls();
    assert!(!store.is_active(&A.hop(), t0()).unwrap());
    assert!(matches!(A.take(&bed.db), Ok(ApprovalTake::Nothing)));
    assert_eq!(bed.keys.calls(), used, "a key was used");
}

/// An approval that does not open is never consumed and never decided, whether its key cannot
/// be had or its stored text was changed. Once it opens it can be used.
fn an_approval_that_does_not_open_stays_as_it_was(f: &dyn Factory) {
    let bed = Bed::new(f);
    A.issue(&bed.db);
    let store = &bed.db.leases;
    let a = A.approval();
    assert!(store.create_approval(&a).unwrap().1);
    let cell = format!("SELECT arguments FROM approvals WHERE id = '{}'", a.id);
    let own = bed.text(&cell);
    let put = |text: &str| {
        bed.f.exec(
            &bed.db,
            &format!(
                "UPDATE approvals SET arguments = '{text}' WHERE id = '{}'",
                a.id
            ),
        );
    };
    let other_dek = own.replacen("dek-1", "dek-2", 1);
    assert_ne!(own, other_dek);
    type Break<'a> = Box<dyn Fn() + 'a>;
    let break_it: [(&str, Break<'_>); 2] = [
        (
            "its key",
            Box::new(|| {
                bed.keys.on_call(|_, call| match call {
                    Call::Open(..) => Err(unavailable("no answer")),
                    _ => Ok(()),
                });
            }),
        ),
        ("its text", Box::new(|| put(&other_dek))),
    ];
    let mend = || {
        bed.keys.no_hook();
        put(&own);
    };
    let decide = || store.decide_approval(&a.id, true, &A.approver(), t0());
    let unusable = |r: Option<AuditError>, what: &str| {
        let r = Err::<(), _>(r.unwrap_or_else(|| panic!("{what} worked")));
        assert!(is_refused(&r) || is_unavailable(&r), "{what}: {r:?}");
    };
    for (what, broken) in &break_it {
        broken();
        unusable(decide().err(), what);
        if let Some(p) = &bed.db.pending {
            let got = p.grant_approval_recorded(&a.id, &A.approver(), t0(), &|_| record(1));
            unusable(got.err(), what);
        }
        assert_eq!(bed.state(A), "pending", "{what}");
        mend();
    }
    decide().unwrap();
    let by_id = |u: Option<&dyn ChangeUnit>| {
        let (root, hop, hash) = (A.root(), A.hop(), A.of("call-hash"));
        match u {
            Some(u) => u.take_approval_by_id(&a.id, &root, &hop, &hash, Holder::NONE, "d-2", t0()),
            None => store.take_approval_by_id(&a.id, &root, &hop, &hash, Holder::NONE, "d-2", t0()),
        }
    };
    for (what, broken) in &break_it {
        broken();
        unusable(A.take(&bed.db).err(), what);
        unusable(by_id(None).err(), what);
        let unit = bed.db.recorded.begin_change();
        unusable(by_id(Some(&*unit)).err(), what);
        drop(unit);
        assert_eq!(bed.state(A), "granted", "{what}");
        mend();
    }
    let taken = A.take(&bed.db).unwrap();
    assert!(matches!(taken, ApprovalTake::Consumed(t) if t.arguments == a.arguments));
}

/// While a key is asked for the store can be written and the chain appended to, by a sealer
/// that records its use of a key there: also with one connection for each store, and inside a
/// change unit, whose chain has one turn at a time.
fn nothing_is_held_while_a_key_is_asked_for(f: &dyn Factory) {
    let bed = Bed::with(
        f,
        Options {
            pool_size: Some(1),
            ..Options::default()
        },
    );
    let n = Arc::new(AtomicU32::new(0));
    for tenant in ["default", crate::factory::OTHER_TENANT] {
        let db = if tenant == "default" {
            bed.db.in_default()
        } else {
            bed.db.in_tenant(tenant)
        };
        let seen: Arc<Mutex<Vec<Call>>> = Arc::default();
        let n = n.clone();
        {
            let (seen, leases, log) = (seen.clone(), db.leases.clone(), db.log.clone());
            bed.keys.on_call(move |_, call| {
                seen.lock().unwrap().push(call.clone());
                let i = n.fetch_add(1, Ordering::SeqCst);
                let (leases, log) = (leases.clone(), log.clone());
                elsewhere(move || {
                    let lease = LeaseId::new(format!("used-{i}"));
                    leases.register(&lease, None, t0())?;
                    log.append(record(i as usize)).map(|_| ())
                })
                .map_err(|e| unavailable(&format!("during {call:?}: {e}")))
            });
        }
        let (one, two) = if tenant == "default" {
            (A, B)
        } else {
            (Mark("c"), Mark("d"))
        };
        one.write_all(&db);
        write_all_recorded(&db, two);
        let unit = db.recorded.begin_change();
        let three = Mark(if tenant == "default" { "e" } else { "f" });
        three.issue(&db);
        let third = three.approval();
        assert!(db.leases.create_approval(&third).unwrap().1);
        assert_eq!(
            db.leases.pending_approvals(10).unwrap(),
            std::slice::from_ref(&third)
        );
        db.leases
            .decide_approval(&third.id, true, &three.approver(), t0())
            .unwrap();
        let taken = three.take(&db).unwrap();
        assert!(matches!(taken, ApprovalTake::Consumed(_)), "{taken:?}");
        let user = LeaseSelector::Subject(three.of("subject"));
        assert_eq!(db.leases.preview_selected(&user).unwrap().matched.len(), 2);
        let out = unit.revoke_selected(&user, "again", t0()).unwrap();
        assert_eq!(out.revoked.len(), 2);
        unit.commit_with(vec![revocation(9)], ChainOptions::default())
            .unwrap();
        // Every read.
        let store = &db.leases;
        assert!(store.find_spans(&one.root(), &spans()).unwrap().is_empty());
        assert_eq!(store.approvals(None, None, None, 10).unwrap().len(), 3);
        assert!(store.approval(&one.approval().id).unwrap().is_some());
        let granted = attenuo_audit::ApprovalState::Granted;
        let hash = one.of("call-hash");
        let found = store.approvals_for_call(&one.root(), &hash, granted);
        assert_eq!(found.unwrap().len(), 1);
        assert!(store.hop_limits(&one.root()).unwrap().is_some());
        assert!(store.originating_user(&one.root()).unwrap().is_some());
        assert_eq!(
            store.subjects(&[&one.root(), &two.root()]).unwrap().len(),
            2
        );
        let open = db
            .outbox()
            .outbox_open_between_of("approval.", 0, i64::MAX, 10);
        assert_eq!(open.unwrap().len(), 2);
        let tree = db.tree().subtree(&one.root(), 10).unwrap();
        assert!(tree.is_some());
        console::use_and_end(&db, one);
        // The callback ran in each kind of call, and for each table.
        let seen = seen.lock().unwrap();
        assert!(seen.contains(&Call::Prepare));
        assert!(seen.contains(&Call::Tag));
        assert!(seen.contains(&Call::Lookup { fresh: true }));
        // The connections of users have their own test, in `connections.rs`. The run-limit keys
        // are the store's: the first use of the store opened them.
        let these = SEALED_COLUMNS.iter().filter(|c| !c.never_clear());
        let tables = these.map(|c| c.table);
        for table in tables.chain((tenant == "default").then_some("budget_meta")) {
            let opened = seen
                .iter()
                .any(|c| matches!(c, Call::Open(t, _) if t == table));
            assert!(opened, "{table}");
        }
    }
}

/// A write whose key was dropped after it was got ready runs again with keys got ready again,
/// once. A revocation then goes on without its reason.
fn a_dropped_key_is_got_ready_again_once(f: &dyn Factory) {
    let bed = Bed::new(f);
    let store = &bed.db.leases;
    let once = || bed.keys.drop_ready(1);
    A.issue(&bed.db);
    once();
    store.register_issued(&B.issued()).unwrap();
    once();
    store.record_hop_limits(&A.root(), &A.hop_limits()).unwrap();
    once();
    assert!(A.insert_notice(&bed.db).unwrap().is_some());
    let a = A.approval();
    once();
    assert!(store.create_approval(&a).unwrap().1);
    once();
    store
        .decide_approval(&a.id, true, &A.approver(), t0())
        .unwrap();
    let mut second = A.approval();
    second.id = "00000000-0000-4000-8000-000000000002".into();
    second.call_hash = A.of("second-call");
    once();
    assert!(in_unit(&bed.db, 1, |u| u.create_approval(&second)).1);
    once();
    match &bed.db.pending {
        Some(p) => {
            p.grant_approval_recorded(&second.id, &A.approver(), t0(), &|_| record(2))
                .unwrap();
        }
        None => {
            in_unit(&bed.db, 2, |u| {
                u.decide_approval(&second.id, true, &A.approver(), t0())
            });
        }
    }
    once();
    store.revoke(&B.root(), "why", t0()).unwrap();
    let reason = |m: Mark| {
        let row = bed.db.tree().get(&m.root()).unwrap().unwrap();
        assert!(row.revoked_at.is_some());
        row.revoke_reason
    };
    assert_eq!(reason(B).as_deref(), Some("why"));

    bed.keys.drop_ready(1000);
    let mut third = second.clone();
    third.id = "00000000-0000-4000-8000-000000000003".into();
    third.call_hash = A.of("third-call");
    assert!(is_unavailable(&store.create_approval(&third)));
    assert_eq!(bed.count("approvals"), "2");
    assert_eq!(store.revoke(&A.root(), "why", t0()).unwrap(), 2);
    assert_eq!(reason(A), None);
    bed.keys.drop_ready(0);
}

/// A ready key that is gone says only that it cannot be used; the keys are got ready again, and
/// that call can find them withdrawn. A write then fails as withdrawn, is not run again and
/// stores nothing. A revocation by lease, chain or session goes on without its reason, and so
/// does one by user whose lookup had the keys.
fn a_key_found_withdrawn_stores_nothing_and_stops_no_revocation(f: &dyn Factory) {
    let withdrawn = || AuditError::Sealing {
        kind: SealingFault::Withdrawn,
        detail: "the key service refuses the key".into(),
    };
    type Revoke<'a> = Box<dyn Fn(&Db) -> u64 + 'a>;
    let selected = |s: LeaseSelector| -> Revoke<'_> {
        Box::new(move |db| {
            let out = db.leases.revoke_selected(&s, "why", t0()).unwrap();
            out.revoked.len() as u64
        })
    };
    let revocations: Vec<Revoke<'_>> = vec![
        Box::new(|db| db.leases.revoke(&A.root(), "why", t0()).unwrap()),
        Box::new(|db| in_unit(db, 1, |u| u.revoke(&A.root(), "why", t0()))),
        selected(LeaseSelector::Chain(A.root())),
        selected(LeaseSelector::Session("sess-1".into())),
        selected(LeaseSelector::Subject(A.of("subject"))),
    ];
    // How many times the keys are got ready before they are found withdrawn.
    for good in [0, 1] {
        for (i, revoke) in revocations.iter().enumerate() {
            let bed = Bed::new(f);
            A.issue(&bed.db);
            bed.db
                .leases
                .record_session("sess-1", "github", &A.root(), t0())
                .unwrap();
            let withdraw = || {
                let prepares = AtomicU32::new(0);
                bed.keys.on_call(move |_, call| match call {
                    Call::Prepare if prepares.fetch_add(1, Ordering::SeqCst) >= good => {
                        Err(withdrawn())
                    }
                    _ => Ok(()),
                });
                bed.keys.drop_ready(u64::from(good));
            };
            withdraw();
            let got = bed.db.leases.register_issued(&B.issued());
            assert!(
                matches!(
                    got,
                    Err(AuditError::Sealing {
                        kind: SealingFault::Withdrawn,
                        ..
                    })
                ),
                "{got:?}"
            );
            assert_eq!(bed.count("leases"), "2");
            withdraw();
            assert_eq!(revoke(&bed.db), 2, "revocation {i}, {good} good");
            assert_eq!(bed.revoked(A), "2");
            let row = bed.db.tree().get(&A.root()).unwrap().unwrap();
            assert_eq!(row.revoke_reason, None, "revocation {i}, {good} good");
            bed.keys.drop_ready(0);
        }
    }
}

/// Each tenant's rows are opened by that tenant's keys, and by no other's.
fn the_sealer_of_the_row_s_own_tenant_is_used(f: &dyn Factory) {
    let bed = Bed::new(f);
    let seen: Arc<Mutex<Vec<String>>> = Arc::default();
    {
        let seen = seen.clone();
        bed.keys.on_call(move |tenant, _| {
            seen.lock().unwrap().push(tenant.to_owned());
            Ok(())
        });
    }
    let other = TenantId::parse(crate::factory::OTHER_TENANT).unwrap();
    A.write_run(&bed.db.in_tenant(other.as_str()));
    let used: Vec<String> = seen.lock().unwrap().drain(..).collect();
    assert!(!used.is_empty() && used.iter().all(|t| t == other.as_str()));
    // The other tenant's keys, not the default one's, open what was written.
    let text = bed.text(&format!(
        "SELECT tool FROM approvals WHERE id = '{}'",
        A.approval().id
    ));
    let id = A.approval().id;
    let key = [attenuo_audit::seal::KeyPart::Text(&id)];
    for (t, opens) in [(other, true), (TenantId::default_tenant(), false)] {
        let cell = attenuo_audit::seal::Cell {
            tenant: t.as_str(),
            table: "approvals",
            column: "tool",
            row_key: &key,
        };
        let got = bed.keys.tenant(&t).unwrap().open(&cell, &text);
        assert_eq!(got.is_ok(), opens, "{t:?}");
        if let Err(e) = got {
            assert!(matches!(
                e,
                AuditError::Sealing {
                    kind: SealingFault::Refused,
                    ..
                }
            ));
        }
    }
}
