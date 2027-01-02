//! Plan item 5: approvals. Create reuses a pending twin, the per-run pending cap, decide once,
//! take once, take by id, restore, remove, expiry, the holder fields kept. Moved here from
//! `tests/approvals.rs`, unchanged but for the store they open; `pending_approvals` and the
//! holder fields are new.

use attenuo_audit::{
    Approval, ApprovalLabel, ApprovalMethod, ApprovalState, Approver, AuditError,
    MAX_PENDING_APPROVALS_PER_RUN,
};
use attenuo_core::{LeaseId, UntrustedArg, UntrustedKind};
use serde_json::json;
use time::{Duration, OffsetDateTime};

use crate::common::{chain, t0};
use crate::factory::{Factory, Leases};
use crate::harness::stores;

fn id(s: &str) -> LeaseId {
    LeaseId::new(s)
}

/// `l1` (root) and `l2` (the calling hop), both live for an hour after t0.
fn leases(store: &dyn Leases) {
    let exp = t0() + Duration::hours(1);
    store.register(&id("l1"), None, exp).unwrap();
    store.register(&id("l2"), Some(&id("l1")), exp).unwrap();
}

fn pending(n: u32, call_hash: &str, ttl: Duration) -> Approval {
    Approval {
        id: format!("00000000-0000-4000-8000-{n:012}"),
        chain_id: id("l1"),
        lease: id("l2"),
        call_hash: call_hash.into(),
        server: "github".into(),
        tool: "delete_repo".into(),
        arguments: json!({"repo": "alice/site"}),
        labels: vec![ApprovalLabel {
            source: "github/read_web".into(),
            seq: 3,
        }],
        untrusted_args: vec![UntrustedArg {
            arg: "repo".into(),
            seq: Some(3),
            kind: UntrustedKind::Leaf,
        }],
        untrusted_args_left_out: 2,
        index_incomplete: true,
        decision_id: "d-gated".into(),
        chain: chain("alice", ("l1", "l2")),
        created_at: t0(),
        expires_at: t0() + ttl,
        state: ApprovalState::Pending,
        approver: None,
        decided_at: None,
        consumed_by: None,
        jkt: None,
        x5t_s256: None,
    }
}

fn user() -> Approver {
    Approver {
        subject: "alice".into(),
        method: ApprovalMethod::IdToken,
    }
}

fn take(store: &dyn Leases, hash: &str, decision: &str, now: OffsetDateTime) -> Option<Approval> {
    store
        .take_approval(
            &id("l1"),
            &id("l2"),
            hash,
            attenuo_audit::Holder::NONE,
            decision,
            now,
        )
        .unwrap()
        .consumed()
}

pub fn approval_is_granted_then_consumed_once(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let store = store.as_ref();
        leases(store);
        let (a, created) = store
            .create_approval(&pending(1, "h1", Duration::seconds(120)))
            .unwrap();
        assert!(created, "{name}");
        assert_eq!(a.state, ApprovalState::Pending);
        assert_eq!(
            store.approval(&a.id).unwrap().unwrap(),
            a,
            "{name}: round trip"
        );

        // Nothing to use while pending.
        assert!(take(store, "h1", "d1", t0()).is_none(), "{name}");
        let now = t0() + Duration::seconds(5);
        let granted = store.decide_approval(&a.id, true, &user(), now).unwrap();
        assert_eq!(granted.state, ApprovalState::Granted);
        assert_eq!(granted.approver, Some(user()));
        assert_eq!(granted.decided_at, Some(now));

        // A different call hash or another hop's lease does not find it.
        assert!(take(store, "h2", "d1", now).is_none(), "{name}");
        assert!(store
            .take_approval(
                &id("l1"),
                &id("l1"),
                "h1",
                attenuo_audit::Holder::NONE,
                "d1",
                now
            )
            .unwrap()
            .consumed()
            .is_none());

        let used = take(store, "h1", "d1", now).unwrap();
        assert_eq!(used.state, ApprovalState::Consumed, "{name}");
        assert_eq!(used.consumed_by.as_deref(), Some("d1"));
        assert!(take(store, "h1", "d2", now).is_none(), "{name}: single use");

        // A decision that did not go through gives it back; only its own consumer can.
        store.restore_approval(&a.id, "other").unwrap();
        assert!(take(store, "h1", "d2", now).is_none(), "{name}");
        store.restore_approval(&a.id, "d1").unwrap();
        assert_eq!(
            store.approval(&a.id).unwrap().unwrap().state,
            ApprovalState::Granted
        );
        assert!(take(store, "h1", "d2", now).is_some(), "{name}");

        // Granting again is refused.
        assert!(matches!(
            store.decide_approval(&a.id, true, &user(), now),
            Err(AuditError::ApprovalNotPending { .. })
        ));
    }
}

pub fn declined_approval_cannot_be_used_or_granted(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let store = store.as_ref();
        leases(store);
        let (a, _) = store
            .create_approval(&pending(1, "h1", Duration::seconds(120)))
            .unwrap();
        let d = store.decide_approval(&a.id, false, &user(), t0()).unwrap();
        assert_eq!(d.state, ApprovalState::Declined, "{name}");
        assert!(take(store, "h1", "d1", t0()).is_none(), "{name}");
        assert!(matches!(
            store.decide_approval(&a.id, true, &user(), t0()),
            Err(AuditError::ApprovalNotPending { .. })
        ));
        // The same call gated again gets a new approval.
        let (b, created) = store
            .create_approval(&pending(2, "h1", Duration::seconds(120)))
            .unwrap();
        assert!(created, "{name}");
        assert_ne!(a.id, b.id);
    }
}

pub fn a_repeated_gated_call_reuses_the_pending_approval(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let store = store.as_ref();
        leases(store);
        let (a, _) = store
            .create_approval(&pending(1, "h1", Duration::seconds(120)))
            .unwrap();
        let (b, created) = store
            .create_approval(&pending(2, "h1", Duration::seconds(120)))
            .unwrap();
        assert!(!created, "{name}");
        assert_eq!(a, b);
        let (c, created) = store
            .create_approval(&pending(3, "h2", Duration::seconds(120)))
            .unwrap();
        assert!(created, "{name}: another call hash is another approval");
        assert_eq!(store.approvals(None, None, None, 10).unwrap().len(), 2);
        assert_eq!(
            store.approvals(Some(&id("l1")), None, None, 10).unwrap()[0].1,
            c
        );
        assert!(store
            .approvals(Some(&id("other")), None, None, 10)
            .unwrap()
            .is_empty());
        assert_eq!(store.approvals(None, None, None, 1).unwrap().len(), 1);
    }
}

pub fn expiry_is_capped_by_the_lease_and_ends_use(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let store = store.as_ref();
        leases(store);
        // A TTL past the lease's expiry is cut to it.
        let (a, _) = store
            .create_approval(&pending(1, "h1", Duration::hours(5)))
            .unwrap();
        assert_eq!(a.expires_at, t0() + Duration::hours(1), "{name}");

        let (b, _) = store
            .create_approval(&pending(2, "h2", Duration::seconds(120)))
            .unwrap();
        let late = t0() + Duration::seconds(121);
        assert!(matches!(
            store.decide_approval(&b.id, true, &user(), late),
            Err(AuditError::ApprovalExpired(_))
        ));
        store
            .decide_approval(&b.id, true, &user(), t0() + Duration::seconds(10))
            .unwrap();
        assert!(take(store, "h2", "d1", late).is_none(), "{name}: expired");
        assert!(take(store, "h2", "d1", t0() + Duration::seconds(119)).is_some());
    }
}

/// ADR-0009: revoking the lease kills pending and granted approvals.
pub fn revoked_lease_kills_pending_and_granted_approvals(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let store = store.as_ref();
        leases(store);
        let (granted, _) = store
            .create_approval(&pending(1, "h1", Duration::seconds(120)))
            .unwrap();
        store
            .decide_approval(&granted.id, true, &user(), t0())
            .unwrap();
        let (waiting, _) = store
            .create_approval(&pending(2, "h2", Duration::seconds(120)))
            .unwrap();
        // Revoking the root revokes the calling hop's lease with it.
        store.revoke(&id("l1"), "test", t0()).unwrap();
        assert!(take(store, "h1", "d1", t0()).is_none(), "{name}");
        assert!(matches!(
            store.decide_approval(&waiting.id, true, &user(), t0()),
            Err(AuditError::LeaseRevoked(_))
        ));
        assert!(matches!(
            store.create_approval(&pending(3, "h3", Duration::seconds(120))),
            Err(AuditError::LeaseRevoked(_))
        ));
    }
}

pub fn unknown_approvals_and_leases_are_errors(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let store = store.as_ref();
        assert!(
            matches!(
                store.create_approval(&pending(1, "h1", Duration::seconds(120))),
                Err(AuditError::UnknownLease(_))
            ),
            "{name}"
        );
        assert!(store.approval("nope").unwrap().is_none());
        assert!(matches!(
            store.decide_approval("nope", true, &user(), t0()),
            Err(AuditError::UnknownApproval(_))
        ));
        leases(store);
        let (a, _) = store
            .create_approval(&pending(1, "h1", Duration::seconds(120)))
            .unwrap();
        store.remove_approval(&a.id).unwrap();
        assert!(store.approval(&a.id).unwrap().is_none(), "{name}");
    }
}

/// A presented approval token names its approval by id (`jti`): taking it by id checks the
/// same things as the identical-retry lookup, and is single use too.
pub fn approval_taken_by_id_checks_run_hop_call_and_state(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let store = store.as_ref();
        leases(store);
        let mut wanted = pending(1, "h1", Duration::seconds(120));
        wanted.jkt = Some("jkt-1".into());
        let (a, _) = store.create_approval(&wanted).unwrap();
        assert_eq!(a.jkt.as_deref(), Some("jkt-1"), "{name}");
        assert_eq!(
            store.approval(&a.id).unwrap().unwrap().jkt.as_deref(),
            Some("jkt-1"),
            "{name}: jkt round trip"
        );
        let by_id = |id_: &str, chain: &str, lease: &str, hash: &str, d: &str, now| {
            store
                .take_approval_by_id(
                    id_,
                    &id(chain),
                    &id(lease),
                    hash,
                    attenuo_audit::Holder {
                        jkt: Some("jkt-1"),
                        x5t_s256: None,
                    },
                    d,
                    now,
                )
                .unwrap()
                .consumed()
        };
        let now = t0() + Duration::seconds(5);
        assert!(
            by_id(&a.id, "l1", "l2", "h1", "d1", now).is_none(),
            "{name}: pending"
        );
        store.decide_approval(&a.id, true, &user(), now).unwrap();
        assert!(
            by_id("nope", "l1", "l2", "h1", "d1", now).is_none(),
            "{name}"
        );
        assert!(
            by_id(&a.id, "l9", "l2", "h1", "d1", now).is_none(),
            "{name}: run"
        );
        assert!(
            by_id(&a.id, "l1", "l1", "h1", "d1", now).is_none(),
            "{name}: hop"
        );
        assert!(
            by_id(&a.id, "l1", "l2", "h2", "d1", now).is_none(),
            "{name}: call"
        );
        let late = t0() + Duration::seconds(121);
        assert!(
            by_id(&a.id, "l1", "l2", "h1", "d1", late).is_none(),
            "{name}: expired"
        );
        // Another key, a certificate, or no proof at all: refused as another holder's,
        // and nothing is consumed (ADR-0027).
        for (what, holder) in [
            ("no proof", attenuo_audit::Holder::NONE),
            (
                "another key",
                attenuo_audit::Holder {
                    jkt: Some("jkt-2"),
                    x5t_s256: None,
                },
            ),
            (
                "a certificate",
                attenuo_audit::Holder {
                    jkt: None,
                    x5t_s256: Some("jkt-1"),
                },
            ),
        ] {
            let got = store
                .take_approval_by_id(&a.id, &id("l1"), &id("l2"), "h1", holder, "d0", now)
                .unwrap();
            assert_eq!(
                got,
                attenuo_audit::ApprovalTake::OtherHolder(a.id.clone()),
                "{name}: {what}"
            );
            assert_eq!(
                store.approval(&a.id).unwrap().unwrap().state,
                ApprovalState::Granted,
                "{name}: {what} consumes nothing"
            );
        }
        let used = by_id(&a.id, "l1", "l2", "h1", "d1", now).unwrap();
        assert_eq!(used.state, ApprovalState::Consumed, "{name}");
        assert!(
            by_id(&a.id, "l1", "l2", "h1", "d2", now).is_none(),
            "{name}: single use"
        );
        store.restore_approval(&a.id, "d1").unwrap();
        // Revoking the hop's lease kills it.
        store.revoke(&id("l2"), "test", now).unwrap();
        assert!(
            by_id(&a.id, "l1", "l2", "h1", "d3", now).is_none(),
            "{name}: revoked"
        );
    }
}

/// SR-92: a run has at most `MAX_PENDING_APPROVALS_PER_RUN` pending, unexpired approvals. The
/// next distinct gated call is refused; a repeat of a waiting call still gets its approval and
/// does not count again; another run is not affected; a decided or expired approval frees
/// its place.
pub fn a_run_has_at_most_max_pending_approvals_sr92(f: &dyn Factory) {
    assert_eq!(MAX_PENDING_APPROVALS_PER_RUN, 32);
    for (name, store) in stores(f) {
        let store = store.as_ref();
        leases(store);
        let ttl = Duration::seconds(120);
        let hash = |n: u32| format!("h{n}");
        let mut first = Vec::new();
        for n in 0..MAX_PENDING_APPROVALS_PER_RUN as u32 {
            let (a, created) = store.create_approval(&pending(n, &hash(n), ttl)).unwrap();
            assert!(created, "{name}: approval {n}");
            first.push(a);
        }
        let over = pending(100, &hash(100), ttl);
        match store.create_approval(&over) {
            Err(AuditError::TooManyPendingApprovals { chain_id, max }) => {
                assert_eq!((chain_id.as_str(), max), ("l1", 32), "{name}");
            }
            other => panic!("{name}: the 33rd distinct approval was not refused: {other:?}"),
        }
        assert!(
            store.approval(&over.id).unwrap().is_none(),
            "{name}: not stored"
        );
        assert_eq!(
            store
                .approvals(Some(&id("l1")), None, None, 100)
                .unwrap()
                .len(),
            32,
            "{name}"
        );

        // The same call again reuses its approval, at the cap and as often as it is repeated.
        for _ in 0..3 {
            let (again, created) = store.create_approval(&pending(101, &hash(5), ttl)).unwrap();
            assert!(!created, "{name}");
            assert_eq!(again, first[5], "{name}");
        }

        // Another run (root `l3`, calling hop `l4`) still gets one.
        let exp = t0() + Duration::hours(1);
        store.register(&id("l3"), None, exp).unwrap();
        store.register(&id("l4"), Some(&id("l3")), exp).unwrap();
        let mut other = pending(200, &hash(100), ttl);
        other.chain_id = id("l3");
        other.lease = id("l4");
        other.chain = chain("bob", ("l3", "l4"));
        assert!(
            store.create_approval(&other).unwrap().1,
            "{name}: other run"
        );

        // A declined approval no longer counts: one more fits, then the cap holds again.
        store
            .decide_approval(&first[0].id, false, &user(), t0())
            .unwrap();
        assert!(store.create_approval(&over).unwrap().1, "{name}");
        assert!(matches!(
            store.create_approval(&pending(102, &hash(102), ttl)),
            Err(AuditError::TooManyPendingApprovals { .. })
        ));

        // Once they have expired, pending approvals no longer count either.
        let mut later = pending(103, &hash(103), ttl);
        later.created_at = t0() + Duration::seconds(121);
        later.expires_at = later.created_at + ttl;
        assert!(
            store.create_approval(&later).unwrap().1,
            "{name}: after expiry"
        );
    }
}

/// `pending_approvals` lists the pending approvals only, oldest first, and never more than the
/// limit asked for; expired ones are still listed (the notifier settles them).
pub fn pending_approvals_are_oldest_first_and_bounded(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let store = store.as_ref();
        leases(store);
        assert!(store.pending_approvals(10).unwrap().is_empty(), "{name}");
        // Five calls, each its own approval; the second expires at once.
        let mut ids = Vec::new();
        for n in 1..=5u32 {
            let ttl = if n == 2 {
                Duration::seconds(1)
            } else {
                Duration::seconds(120)
            };
            let mut a = pending(n, &format!("h{n}"), ttl);
            a.created_at = t0() + Duration::milliseconds(i64::from(n));
            let (a, created) = store.create_approval(&a).unwrap();
            assert!(created, "{name}");
            ids.push(a.id);
        }
        // The third is decided, so it is no longer pending.
        store
            .decide_approval(&ids[2], true, &user(), t0() + Duration::milliseconds(10))
            .unwrap();
        let listed = |limit: usize| -> Vec<String> {
            store
                .pending_approvals(limit)
                .unwrap()
                .into_iter()
                .map(|a| {
                    assert_eq!(a.state, ApprovalState::Pending, "{name}");
                    a.id
                })
                .collect()
        };
        let want = vec![
            ids[0].clone(),
            ids[1].clone(),
            ids[3].clone(),
            ids[4].clone(),
        ];
        assert_eq!(listed(100), want, "{name}: oldest first, expired included");
        assert_eq!(listed(4), want, "{name}");
        assert_eq!(listed(2), want[..2].to_vec(), "{name}: the oldest two");
        assert_eq!(listed(1), want[..1].to_vec(), "{name}");
        assert!(listed(0).is_empty(), "{name}: a limit of 0 lists nothing");
    }
}

/// What an approval was asked for with comes back as it went in, through create, decide, take
/// and restore: the holder binding (`jkt`, then `x5t_s256`), the labels, the untrusted
/// arguments, the arguments and the chain.
pub fn holder_fields_are_kept(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let store = store.as_ref();
        leases(store);
        let mut by_key = pending(1, "h1", Duration::seconds(120));
        by_key.jkt = Some("jkt-thumbprint".into());
        by_key.labels.push(ApprovalLabel {
            source: "slack/read_channel".into(),
            seq: 9,
        });
        by_key.untrusted_args.push(UntrustedArg {
            arg: "body".into(),
            seq: None,
            kind: UntrustedKind::Leaf,
        });
        let mut by_cert = pending(2, "h2", Duration::seconds(120));
        by_cert.x5t_s256 = Some("x5t-thumbprint".into());
        by_cert.labels.clear();
        by_cert.untrusted_args.clear();

        for asked in [by_key, by_cert] {
            let (a, created) = store.create_approval(&asked).unwrap();
            assert!(created, "{name}");
            assert_eq!(a, asked, "{name}: create returns what went in");
            assert_eq!(store.approval(&a.id).unwrap().unwrap(), asked, "{name}");

            let now = t0() + Duration::seconds(5);
            let granted = store.decide_approval(&a.id, true, &user(), now).unwrap();
            let kept = |got: &Approval| {
                assert_eq!(got.jkt, asked.jkt, "{name}");
                assert_eq!(got.x5t_s256, asked.x5t_s256, "{name}");
                assert_eq!(got.labels, asked.labels, "{name}");
                assert_eq!(got.untrusted_args, asked.untrusted_args, "{name}");
                assert_eq!(got.arguments, asked.arguments, "{name}");
                assert_eq!(got.chain, asked.chain, "{name}");
                assert_eq!(got.decision_id, asked.decision_id, "{name}");
            };
            kept(&granted);

            let holder = asked.holder();
            let taken = store
                .take_approval(&id("l1"), &id("l2"), &asked.call_hash, holder, "d1", now)
                .unwrap()
                .consumed()
                .expect("the holder that asked takes it");
            kept(&taken);
            assert_eq!(taken.consumed_by.as_deref(), Some("d1"), "{name}");

            store.restore_approval(&a.id, "d1").unwrap();
            let restored = store.approval(&a.id).unwrap().unwrap();
            kept(&restored);
            assert_eq!(restored.state, ApprovalState::Granted, "{name}");
            assert_eq!(restored.consumed_by, None, "{name}");
        }
    }
}

/// `approvals_for_call`: the approvals of one run for one call in one state, expired ones
/// included, none of another call, run or state.
pub fn approvals_for_call_reads_one_call_in_one_state(f: &dyn Factory) {
    for (name, store) in stores(f) {
        let store = store.as_ref();
        leases(store);
        let ids_of = |hash: &str, state| -> Vec<String> {
            let mut v: Vec<String> = store
                .approvals_for_call(&id("l1"), hash, state)
                .unwrap()
                .into_iter()
                .map(|a| a.id)
                .collect();
            v.sort();
            v
        };
        assert!(ids_of("h1", ApprovalState::Pending).is_empty(), "{name}");
        let (a, _) = store
            .create_approval(&pending(1, "h1", Duration::seconds(120)))
            .unwrap();
        let (b, _) = store
            .create_approval(&pending(2, "h2", Duration::seconds(1)))
            .unwrap();
        assert_eq!(
            ids_of("h1", ApprovalState::Pending),
            std::slice::from_ref(&a.id),
            "{name}"
        );
        // Expired, still listed in its state.
        assert_eq!(
            ids_of("h2", ApprovalState::Pending),
            std::slice::from_ref(&b.id),
            "{name}"
        );
        assert!(ids_of("h1", ApprovalState::Granted).is_empty(), "{name}");
        store
            .decide_approval(&a.id, true, &user(), t0() + Duration::seconds(1))
            .unwrap();
        assert!(ids_of("h1", ApprovalState::Pending).is_empty(), "{name}");
        assert_eq!(
            ids_of("h1", ApprovalState::Granted),
            std::slice::from_ref(&a.id),
            "{name}"
        );
        assert!(store
            .approvals_for_call(&id("l2"), "h1", ApprovalState::Granted)
            .unwrap()
            .is_empty());
        assert!(ids_of("h3", ApprovalState::Granted).is_empty(), "{name}");
    }
}
