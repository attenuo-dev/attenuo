use super::authorizer::{KeptToken, VerifiedTokens};
use super::*;
use attenuo_audit::{LeaseRegistry, MemoryAudit, MemoryLeaseStore};
use attenuo_core::{AgentId, Capability, CapabilitySet, LeaseId, OriginatingUser};
use attenuo_core::{Decision, DelegationChain, ToolCall};
use attenuo_policy::PolicyEngineBuilder;
use attenuo_proxy::{AuthError, Authorizer};
use serde_json::json;
use std::sync::Arc;
use time::Duration;
use time::OffsetDateTime;

fn setup() -> (
    Pipeline,
    Arc<MemoryLeaseStore>,
    Arc<MemoryAudit>,
    DelegationChain,
) {
    let now = OffsetDateTime::now_utc();
    let engine = PolicyEngineBuilder::new()
        .with_policies_str("permit(principal, action, resource);")
        .with_unknown_tools(attenuo_policy::UnknownTools::Allow)
        .build()
        .unwrap();
    let leases = Arc::new(MemoryLeaseStore::new());
    let audit = Arc::new(MemoryAudit::new());
    let chain = DelegationChain::root(
        OriginatingUser {
            subject: "alice".into(),
            issuer: "idp".into(),
            authenticated_at: now,
            attributes: Default::default(),
        },
        AgentId::new("planner"),
        CapabilitySet::from_iter([Capability::new("github", "read_*")]),
        now,
        Duration::hours(1),
        LeaseId::new("l1"),
    )
    .unwrap();
    let p = Pipeline::new(
        Arc::new(SharedPolicy::new(engine)),
        leases.clone(),
        audit.clone(),
    );
    (p, leases, audit, chain)
}

#[test]
fn unknown_lease_denies_and_is_audited() {
    let (p, _leases, audit, chain) = setup();
    let call = ToolCall::new("github", "read_file", json!({}));
    let d = p.decide(&chain, &call, OffsetDateTime::now_utc());
    assert_eq!(d.reason, REASON_LEASE_UNKNOWN);
    assert_eq!(audit.len().unwrap(), 1);
    assert_eq!(audit.snapshot().unwrap()[0].record.id, d.decision_id);
}

#[test]
fn proxy_rejections_are_audited_as_denials() {
    let (p, _leases, audit, chain) = setup();
    let call = ToolCall::new("github", "http.GET", json!({})).with_session("abc123");
    let id = p.record_rejection(
        &chain,
        &call,
        attenuo_proxy::REASON_SESSION_MISMATCH,
        OffsetDateTime::now_utc(),
    );
    let entries = audit.snapshot().unwrap();
    assert_eq!(entries.len(), 1);
    let r = &entries[0].record;
    assert_eq!(r.id, id);
    assert_eq!(r.decision, Decision::Deny);
    assert_eq!(r.reason, "session_mismatch");
    assert_eq!(r.tool, "http.GET");
    assert_eq!(r.session_id.as_deref(), Some("abc123"));
    // Every decision record is counted in decisions_total, recorded refusals too.
    assert!(p
        .metrics()
        .render()
        .contains("attenuo_decisions_total{decision=\"deny\",reason=\"session_mismatch\"} 1\n"));
}

#[test]
fn live_lease_reaches_policy_and_revocation_denies() {
    let (p, leases, _audit, chain) = setup();
    let now = OffsetDateTime::now_utc();
    leases
        .register(&LeaseId::new("l1"), None, now + Duration::hours(1))
        .unwrap();
    let chain = super::bind_hops(&*leases, chain);
    let ok = ToolCall::new("github", "read_file", json!({}));
    assert!(p.decide(&chain, &ok, now).is_allow());
    let no = ToolCall::new("github", "delete_repo", json!({}));
    assert_eq!(
        p.decide(&chain, &no, now).reason,
        attenuo_policy::REASON_CAPABILITY_DENIED
    );
    leases.revoke(&LeaseId::new("l1"), "test", now).unwrap();
    assert_eq!(p.decide(&chain, &ok, now).reason, REASON_LEASE_REVOKED);
}

#[test]
fn any_hop_with_an_unrenewed_lease_denies() {
    let (p, leases, _audit, root) = setup();
    let now = OffsetDateTime::now_utc();
    let child = root
        .extend(
            AgentId::new("coder"),
            CapabilitySet::from_iter([Capability::new("github", "read_file")]),
            now,
            Duration::minutes(30),
            LeaseId::new("l2"),
            8,
        )
        .unwrap();
    leases
        .register(&LeaseId::new("l1"), None, now + Duration::minutes(5))
        .unwrap();
    leases
        .register(
            &LeaseId::new("l2"),
            Some(&LeaseId::new("l1")),
            now + Duration::minutes(5),
        )
        .unwrap();
    let child = super::bind_hops(&*leases, child);
    let call = ToolCall::new("github", "read_file", json!({}));
    assert!(p.decide(&child, &call, now).is_allow());

    // Parent lapses, child's own lease is fine: deny.
    leases
        .renew(&LeaseId::new("l1"), now - Duration::seconds(1), now)
        .unwrap();
    assert_eq!(p.decide(&child, &call, now).reason, REASON_LEASE_EXPIRED);
    // Renewing the parent restores access; the audit trail has all three decisions.
    leases
        .renew(&LeaseId::new("l1"), now + Duration::minutes(5), now)
        .unwrap();
    assert!(p.decide(&child, &call, now).is_allow());
}

#[test]
fn expired_lease_denies() {
    let (p, leases, _audit, chain) = setup();
    let now = OffsetDateTime::now_utc();
    leases
        .register(&LeaseId::new("l1"), None, now - Duration::seconds(1))
        .unwrap();
    let call = ToolCall::new("github", "read_file", json!({}));
    assert_eq!(p.decide(&chain, &call, now).reason, REASON_LEASE_EXPIRED);
}

#[test]
fn decide_returns_the_record_it_appended() {
    let (p, leases, audit, chain) = setup();
    let now = OffsetDateTime::now_utc();
    leases
        .register(&LeaseId::new("l1"), None, now + Duration::hours(1))
        .unwrap();
    let chain = super::bind_hops(&*leases, chain);
    let d = p.decide(
        &chain,
        &ToolCall::new("github", "read_file", json!({})),
        now,
    );
    let stored = &audit.snapshot().unwrap()[0];
    assert_eq!(d.audit_seq, Some(stored.seq));
    assert_eq!(d.decision_id, stored.record.id);
    assert_eq!(d.reason, stored.record.reason);
    assert_eq!(d.policy_ids, stored.record.policy_ids);
}

/// Calls the proxy stops for a reason of its own (ADR-0046 section 8): one `deny` record for
/// each, in order, that names its allow. The chain is live, and its leases are not read.
#[tokio::test]
async fn stop_allowed_records_a_follow_up_for_each_call() {
    let (p, leases, audit, chain) = setup();
    let issuer = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: Duration::minutes(5),
    });
    let tenant = attenuo_core::TenantId::default_tenant();
    let auth = ServerAuthorizer::new(issuer.verifier(), Arc::new(p), tenant);
    let now = OffsetDateTime::now_utc();
    leases
        .register(&LeaseId::new("l1"), None, now + Duration::hours(1))
        .unwrap();
    let chain = super::bind_hops(&*leases, chain);
    let mut calls = Vec::new();
    for tool in ["read_file", "read_issue"] {
        let call = ToolCall::new("github", tool, json!({}));
        let allow = auth.authorize(&chain, &call, now).await;
        assert!(allow.is_allow(), "{allow:?}");
        calls.push((call, allow.decision_id));
    }
    let before = audit.snapshot().unwrap().len();
    let reason = attenuo_proxy::REASON_UPSTREAM_SIGN_IN_REQUIRED;
    let stops = auth.stop_allowed(&chain, &calls, reason, "why", now).await;
    let entries = audit.snapshot().unwrap().split_off(before);
    assert_eq!((stops.len(), entries.len()), (2, 2));
    for ((stop, entry), (call, allow)) in stops.iter().zip(&entries).zip(&calls) {
        assert_eq!(stop.decision, Decision::Deny);
        assert_eq!(
            (stop.reason.as_str(), stop.decision_id),
            (reason, entry.record.id)
        );
        assert_eq!(entry.record.decision, Decision::Deny);
        assert_eq!(entry.record.reason, reason);
        assert_eq!(entry.record.tool, call.tool);
        assert_eq!(entry.record.decision_id, Some(*allow));
    }
}

#[tokio::test]
async fn verified_tokens_are_cached_but_expiry_is_rechecked() {
    let (p, _leases, _audit, _chain) = setup();
    let issuer = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: Duration::minutes(5),
    });
    let now = OffsetDateTime::now_utc();
    let user = OriginatingUser {
        subject: "alice".into(),
        issuer: "idp".into(),
        authenticated_at: now,
        attributes: Default::default(),
    };
    let caps = CapabilitySet::from_iter([Capability::new("github", "read_*")]);
    let issued = issuer
        .issue_root(user, AgentId::new("planner"), caps, None, now)
        .unwrap();
    let auth = ServerAuthorizer::new(
        issuer.verifier(),
        Arc::new(p),
        attenuo_core::TenantId::default_tenant(),
    );

    let first = auth.authenticate(&issued.token, now).await.unwrap();
    assert_eq!(first, issued.chain);
    assert_eq!(auth.verified.chains.lock().unwrap().len(), 1);
    let again = auth.authenticate(&issued.token, now).await.unwrap();
    assert_eq!(again, issued.chain, "served from the cache");

    // A hit shares the cached claims instead of copying them, and the entry holds the chain
    // once, as `claims.chain`.
    let (hit, was_hit) = auth.verify_inner(&issued.token, now).unwrap();
    assert!(was_hit);
    {
        let chains = auth.verified.chains.lock().unwrap();
        let cached = chains.get(&VerifiedTokens::key(0, &issued.token)).unwrap();
        assert!(Arc::ptr_eq(&hit.claims, &cached.claims));
        assert_eq!(cached.claims.chain, issued.chain);
        assert_eq!(cached.trusted_until, None, "the issuer key has no end");
    }
    assert_eq!(hit.into_chain(), issued.chain);

    // Past the token's expiry the cached chain is refused, like a fresh verification.
    let later = issued.expires_at + Duration::seconds(1);
    assert!(auth.authenticate(&issued.token, later).await.is_err());

    // A token that differs in one byte is verified on its own (and fails); failures are
    // not cached.
    let mut forged = issued.token.clone().into_bytes();
    let last = forged.len() - 2;
    forged[last] = if forged[last] == b'A' { b'B' } else { b'A' };
    let forged = String::from_utf8(forged).unwrap();
    assert!(auth.authenticate(&forged, now).await.is_err());
    assert_eq!(auth.verified.chains.lock().unwrap().len(), 1);
}

/// The cache follows a key reload: an entry the old keys verified is not used once a swap
/// drops its key (the token is verified again, and refused), and a swap that keeps the key
/// verifies it again under the new keys.
#[tokio::test]
async fn the_verified_token_cache_follows_a_key_reload() {
    use crate::issuer_keys::{IssuerKeys, SharedKeys};
    let (p, _leases, _audit, _chain) = setup();
    let config = attenuo_token::IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: Duration::minutes(5),
    };
    let k1 = attenuo_token::Issuer::generate(config.clone());
    let now = OffsetDateTime::now_utc();
    let user = OriginatingUser {
        subject: "alice".into(),
        issuer: "idp".into(),
        authenticated_at: now,
        attributes: Default::default(),
    };
    let caps = CapabilitySet::from_iter([Capability::new("github", "read_*")]);
    let issued = k1
        .issue_root(user, AgentId::new("planner"), caps, None, now)
        .unwrap();
    let k1_pem = k1.private_key_pem();
    let keys = SharedKeys::new(IssuerKeys::new(k1).unwrap());
    let auth = ServerAuthorizer::new(
        keys.clone(),
        Arc::new(p),
        attenuo_core::TenantId::default_tenant(),
    );
    assert!(auth.authenticate(&issued.token, now).await.is_ok());
    assert!(auth.verify_inner(&issued.token, now).unwrap().1, "cached");

    // k2 with k1 retired: the token verifies again (a miss), then is served from the cache.
    let mut k2 = attenuo_token::Issuer::generate(config.clone());
    k2.trust_previous_key(&k1_pem).unwrap();
    keys.swap(
        IssuerKeys::new(k2).unwrap(),
        &crate::cluster::Changing::for_tests(),
    );
    assert!(!auth.verify_inner(&issued.token, now).unwrap().1, "a miss");
    assert!(auth.verify_inner(&issued.token, now).unwrap().1);

    // k3 alone: the cached entry is not used, and the token is refused.
    keys.swap(
        IssuerKeys::new(attenuo_token::Issuer::generate(config)).unwrap(),
        &crate::cluster::Changing::for_tests(),
    );
    assert_eq!(keys.snapshot().generation(), 2);
    assert!(auth.authenticate(&issued.token, now).await.is_err());
}

/// SR-46: a token over `VERIFIED_TOKEN_MAX_BYTES` is verified, but not kept.
#[tokio::test]
async fn oversized_tokens_are_verified_but_not_cached() {
    let (p, _leases, _audit, _chain) = setup();
    let issuer = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: Duration::minutes(5),
    });
    let now = OffsetDateTime::now_utc();
    let user = OriginatingUser {
        subject: "alice".into(),
        issuer: "idp".into(),
        authenticated_at: now,
        attributes: Default::default(),
    };
    // A long constraint list, as a child narrowing `github:read_*` could carry, within the
    // 1,024 values a `one_of` may hold (SR-123).
    let values: Vec<serde_json::Value> = (0..attenuo_core::MAX_ONE_OF_VALUES)
        .map(|i| json!(format!("acme/repo-{i:05}")))
        .collect();
    let cap = Capability::new("github", "read_*")
        .with_constraint("repo", attenuo_core::ArgConstraint::OneOf(values));
    let issued = issuer
        .issue_root(
            user,
            AgentId::new("planner"),
            CapabilitySet::from_iter([cap]),
            None,
            now,
        )
        .unwrap();
    assert!(issued.token.len() > VERIFIED_TOKEN_MAX_BYTES);
    let auth = ServerAuthorizer::new(
        issuer.verifier(),
        Arc::new(p),
        attenuo_core::TenantId::default_tenant(),
    );
    assert_eq!(
        auth.authenticate(&issued.token, now).await.unwrap(),
        issued.chain
    );
    assert_eq!(auth.verified.chains.lock().unwrap().len(), 0);
}

#[test]
fn verified_token_cache_stays_bounded() {
    let issuer = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: Duration::minutes(5),
    });
    let now = OffsetDateTime::now_utc();
    let user = OriginatingUser {
        subject: "alice".into(),
        issuer: "idp".into(),
        authenticated_at: now,
        attributes: Default::default(),
    };
    let caps = CapabilitySet::from_iter([Capability::new("github", "read_*")]);
    let issued = issuer
        .issue_root(user, AgentId::new("planner"), caps, None, now)
        .unwrap();
    let verified = issuer
        .verifier()
        .verify_ignoring_resources(&issued.token, now)
        .unwrap();
    let v = KeptToken {
        claims: Arc::new(verified.claims),
        trusted_until: verified.trusted_until,
    };
    let cache = VerifiedTokens::new(3);
    for i in 0..10 {
        cache.insert(VerifiedTokens::key(0, &format!("t{i}")), v.clone(), now);
        assert!(cache.chains.lock().unwrap().len() <= 3);
    }
    // Expired entries go first when the cache is full.
    let expired_at = v.claims.chain.hops[0].expires_at;
    let cache = VerifiedTokens::new(2);
    cache.insert(VerifiedTokens::key(0, "a"), v.clone(), now);
    cache.insert(VerifiedTokens::key(0, "b"), v.clone(), now);
    cache.insert(VerifiedTokens::key(0, "c"), v.clone(), expired_at);
    let chains = cache.chains.lock().unwrap();
    assert_eq!(chains.len(), 1);
    assert!(chains.contains_key(&VerifiedTokens::key(0, "c")));
    drop(chains);
    // So do the ones whose key is trusted no more, though the token has not expired.
    let ended = KeptToken {
        trusted_until: Some(now),
        ..v.clone()
    };
    let cache = VerifiedTokens::new(2);
    cache.insert(VerifiedTokens::key(0, "a"), ended, now);
    cache.insert(VerifiedTokens::key(0, "b"), v.clone(), now);
    cache.insert(VerifiedTokens::key(0, "c"), v.clone(), now);
    let chains = cache.chains.lock().unwrap();
    assert_eq!(chains.len(), 2);
    assert!(!chains.contains_key(&VerifiedTokens::key(0, "a")));
}

/// A kept token is not used from the time its key is trusted no more, though the token itself
/// goes on: the verifier is asked again, and refuses it.
#[tokio::test]
async fn a_kept_token_ends_with_the_key_that_signed_it() {
    let config = attenuo_token::IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: Duration::hours(1),
    };
    let now = OffsetDateTime::from_unix_timestamp(OffsetDateTime::now_utc().unix_timestamp())
        .expect("a time");
    let mut signs = attenuo_token::Issuer::generate(config).with_delegated_tokens();
    let mut trusts = signs.without_delegated_keys();
    let key = Arc::new(attenuo_token::DelegatedKey::generate().unwrap());
    // Two certificates of one key: the one that this node trusts it by ends first.
    let certify = |until: Duration| {
        signs
            .certify(
                &key,
                "default",
                "node",
                now,
                now + Duration::minutes(10),
                now + until,
            )
            .unwrap()
    };
    let (long, short) = (certify(Duration::hours(2)), certify(Duration::minutes(20)));
    signs
        .use_delegated_key(Arc::clone(&key), &long, "default", now)
        .unwrap();
    trusts.trust_delegated_key(&short, "default", &[]).unwrap();
    let user = OriginatingUser {
        subject: "alice".into(),
        issuer: "idp".into(),
        authenticated_at: now,
        attributes: Default::default(),
    };
    let caps = CapabilitySet::from_iter([Capability::new("github", "read_*")]);
    let issued = signs
        .issue_root(user, AgentId::new("planner"), caps, None, now)
        .unwrap();
    assert_eq!(issued.expires_at, now + Duration::hours(1));
    let auth = ServerAuthorizer::new(
        trusts.verifier(),
        Arc::new(setup().0),
        attenuo_core::TenantId::default_tenant(),
    );
    let ends = now + Duration::minutes(20);
    let (_, hit) = auth.verify_inner(&issued.token, now).unwrap();
    assert!(!hit);
    let (_, hit) = auth
        .verify_inner(&issued.token, ends - Duration::seconds(1))
        .unwrap();
    assert!(hit);
    assert!(matches!(
        auth.verify_inner(&issued.token, ends),
        Err(AuthError::InvalidToken(_))
    ));
}

/// An allowed call with no approval token and no granted approval writes once, its audit
/// append: the approval lookup reads without the write lock (audit finding A-4).
#[test]
fn an_allowed_call_without_an_approval_writes_only_its_record() {
    use attenuo_audit::{Durability, SqliteAudit, SqliteLeaseStore};
    let (_, _, _, chain) = setup();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.db");
    let leases = Arc::new(SqliteLeaseStore::open_with(&path, Durability::Normal).unwrap());
    let audit = Arc::new(SqliteAudit::open_with(&path, Durability::Normal).unwrap());
    let now = OffsetDateTime::now_utc();
    leases
        .register(&LeaseId::new("l1"), None, now + Duration::hours(1))
        .unwrap();
    let chain = super::bind_hops(&*leases, chain);
    let engine = PolicyEngineBuilder::new()
        .with_policies_str("permit(principal, action, resource);")
        .with_unknown_tools(attenuo_policy::UnknownTools::Allow)
        .build()
        .unwrap();
    let p = Pipeline::new(Arc::new(SharedPolicy::new(engine)), leases.clone(), audit);
    let call = ToolCall::new("github", "read_file", json!({}));
    for _ in 0..5 {
        let before = leases.write_turns();
        assert!(p.decide(&chain, &call, now).is_allow());
        assert_eq!(leases.write_turns() - before, 1, "the audit append alone");
    }
}

/// ADR-0032: `authenticate` sees a token and no request, so there is no endpoint to hold a
/// resource-bound token to. It refuses one (`resource_mismatch`, with a `DPoP` challenge for a
/// DPoP-bound one), and still accepts the same token unbound.
#[tokio::test]
async fn authenticate_refuses_resource_bound_tokens() {
    let (p, _leases, _audit, _chain) = setup();
    let issuer = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: Duration::minutes(5),
    });
    let now = OffsetDateTime::now_utc();
    let user = OriginatingUser {
        subject: "alice".into(),
        issuer: "idp".into(),
        authenticated_at: now,
        attributes: Default::default(),
    };
    let caps = CapabilitySet::from_iter([Capability::new("github", "read_*")]);
    let mint = |options: &attenuo_token::IssueOptions| {
        issuer
            .issue_root_with(
                user.clone(),
                AgentId::new("planner"),
                caps.clone(),
                None,
                now,
                options,
            )
            .unwrap()
    };
    let resources = vec!["https://attenuo.test/mcp/github".to_string()];
    let bound = mint(&attenuo_token::IssueOptions {
        resources: resources.clone(),
        ..Default::default()
    });
    let key = attenuo_token::DpopKey::generate().unwrap();
    let dpop_bound = mint(&attenuo_token::IssueOptions {
        resources,
        cnf: Some(attenuo_token::Confirmation::jkt(key.thumbprint())),
        ..Default::default()
    });
    let unbound = mint(&attenuo_token::IssueOptions::default());
    let auth = ServerAuthorizer::new(
        issuer.verifier(),
        Arc::new(p),
        attenuo_core::TenantId::default_tenant(),
    );

    let err = auth.authenticate(&bound.token, now).await.unwrap_err();
    assert!(
        matches!(
            err,
            AuthError::Resource {
                reason: attenuo_proxy::REASON_RESOURCE_MISMATCH,
                dpop: false
            }
        ),
        "{err:?}"
    );
    assert_eq!(
        err.challenge(),
        "Bearer realm=\"attenuo\", error=\"invalid_token\", error_description=\"resource_mismatch\""
    );
    let err = auth.authenticate(&dpop_bound.token, now).await.unwrap_err();
    assert!(
        matches!(err, AuthError::Resource { dpop: true, .. }),
        "{err:?}"
    );
    assert_eq!(
        err.challenge(),
        "DPoP error=\"invalid_token\", error_description=\"resource_mismatch\", algs=\"EdDSA ES256\""
    );
    assert_eq!(
        auth.authenticate(&unbound.token, now).await.unwrap(),
        unbound.chain
    );
}
