//! The comparison of a chain with the one its leases were issued for
//! ([`Pipeline::check_leases`]): its place after what is held in memory, and what the log says.

use std::sync::{Arc, Mutex};

use attenuo_audit::{LeaseRegistry, LeaseStatus, MemoryAudit, SqliteLeaseStore};
use attenuo_core::{
    AgentId, Capability, CapabilitySet, DelegationChain, LeaseId, OriginatingUser, TenantId,
};
use attenuo_policy::PolicyEngineBuilder;
use time::{Duration, OffsetDateTime};

use super::{issued_here, Pipeline, SharedPolicy, REASON_CHAIN_NOT_ISSUED, REASON_LEASE_REVOKED};

/// A chain of two hops, on the leases `run` and `child`.
fn chain(now: OffsetDateTime) -> DelegationChain {
    let mut chain = DelegationChain::root(
        OriginatingUser {
            subject: "alice".into(),
            issuer: "idp".into(),
            authenticated_at: now,
            attributes: Default::default(),
        },
        AgentId::new("planner"),
        CapabilitySet::from_iter([Capability::new("bank", "*")]),
        now,
        Duration::hours(1),
        LeaseId::new("run"),
    )
    .unwrap();
    let mut hop = chain.hops[0].clone();
    hop.agent = AgentId::new("coder");
    hop.lease = LeaseId::new("child");
    chain.hops.push(hop);
    chain
}

/// A lease held as revoked, since its revocation could not be stored, is `lease_revoked` for
/// every chain that names it, as a lease the store has as revoked is. The chain is compared
/// after that.
#[test]
fn a_held_lease_is_told_before_the_chain_is_compared() {
    let now = OffsetDateTime::now_utc();
    let leases = Arc::new(SqliteLeaseStore::open_in_memory().unwrap());
    let far = now + Duration::hours(1);
    let (run, child) = (LeaseId::new("run"), LeaseId::new("child"));
    leases.register(&run, None, far).unwrap();
    leases.register(&child, Some(&run), far).unwrap();
    let p = Pipeline::new(
        Arc::new(SharedPolicy::new(
            PolicyEngineBuilder::new().build().unwrap(),
        )),
        leases.clone(),
        Arc::new(MemoryAudit::default()),
    );
    let honest = super::bind_hops(&*leases, chain(now));
    let mut other = honest.clone();
    other.hops[1].agent = AgentId::new("tester");
    let reason = |c: &DelegationChain| p.check_leases(c, now).map_err(|(r, _)| r);

    assert_eq!(reason(&honest), Ok(()));
    assert_eq!(reason(&other), Err(REASON_CHAIN_NOT_ISSUED));
    p.quarantine().hold_unrevoked(&child, far, now);
    assert_eq!(reason(&honest), Err(REASON_LEASE_REVOKED));
    assert_eq!(reason(&other), Err(REASON_LEASE_REVOKED));
}

/// What `f` logs.
fn logged(f: impl FnOnce()) -> String {
    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let buf = Buf::default();
    let w = buf.clone();
    let sub = tracing_subscriber::fmt()
        .with_writer(move || w.clone())
        .with_ansi(false)
        .finish();
    // A dispatcher that lives as long as the process keeps tracing's cached interest in this
    // test's events.
    static KEEP: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
    KEEP.get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry()));
    tracing::subscriber::with_default(sub, f);
    let bytes = buf.0.lock().unwrap().clone();
    String::from_utf8(bytes).unwrap()
}

/// The answer to the caller does not say which hop differs, so the log does: one warning with
/// the tenant, the run, the first hop that differs and its lease. It names no user.
#[test]
fn the_log_says_which_hop_differs_and_of_which_run() {
    let chain = chain(OffsetDateTime::now_utc());
    let acme = TenantId::parse("acme").unwrap();
    let mut bindings: Vec<_> = chain.prefix_digests().into_iter().map(Some).collect();
    let status = |bindings: &[Option<String>]| LeaseStatus {
        active: true,
        bindings: bindings.to_vec(),
        ..LeaseStatus::default()
    };

    let text = logged(|| assert!(issued_here(&acme, &status(&bindings), &chain)));
    assert_eq!(text, "", "a chain that was issued logs nothing");

    bindings[1] = None;
    let text = logged(|| assert!(!issued_here(&acme, &status(&bindings), &chain)));
    let lines: Vec<_> = text.lines().collect();
    assert_eq!(lines.len(), 1, "{text}");
    for part in [
        " WARN ",
        "tenant=acme",
        "chain_id=\"run\"",
        "hop=1",
        "lease=\"child\"",
        "a chain is not the one this server issued for its leases",
    ] {
        assert!(text.contains(part), "no {part} in {text}");
    }
    assert!(!text.contains("alice"), "{text}");
}
