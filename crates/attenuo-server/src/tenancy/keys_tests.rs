//! Tests of each tenant's issuer and keys (plan PR 7): tokens, approval tokens, the JWKS, the
//! ID-JAG audience, the keys reload of one tenant, the chain keys, and the failures that close
//! one tenant only. Every key is made at run time.

use std::path::PathBuf;
use std::sync::Arc;

use attenuo_audit::{ChainOptions, ChainRef};
use attenuo_core::{
    AgentId, Capability, CapabilitySet, Decision, DecisionRecord, DelegationChain, LeaseId,
    OriginatingUser, TenantId, ToolCall,
};
use attenuo_token::{Issuer, IssuerConfig};
use serde_json::{json, Value};
use time::OffsetDateTime;

use super::*;
use crate::config::{Config, TenancySection};
use crate::operators::AdminIdentity;
use crate::state::AppState;
use crate::tenancy::key_reload::{reload_tenant_keys, TenantKeysReloadBody};

const PUBLIC_URL: &str = "https://attenuo.example";

/// A tenants directory and a keys directory beside it, and a platform config with tenancy on
/// over them.
struct Fixture {
    _tmp: tempfile::TempDir,
    tenants: PathBuf,
    keys: PathBuf,
    config: Config,
}

impl Fixture {
    fn new(names: &[&str]) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let (tenants, keys) = (root.join("tenants"), root.join("keys"));
        std::fs::create_dir(&tenants).unwrap();
        std::fs::create_dir(&keys).unwrap();
        let mut config = Config::from_toml(&format!(
            "[server]\nlisten = \"127.0.0.1:0\"\npublic_url = \"{PUBLIC_URL}\"\n\
             [audit]\ncheckpoint_every = 4\n"
        ))
        .unwrap();
        config.tenancy = Some(TenancySection {
            enabled: true,
            directory: Some(tenants.clone()),
            egress_allow: vec!["mcp.example.com".into()],
            keys_directory: Some(keys.clone()),
            ..TenancySection::default()
        });
        let f = Self {
            _tmp: tmp,
            tenants,
            keys,
            config,
        };
        for n in names {
            f.tenant(n);
        }
        f
    }

    /// A tenant with the smallest file there is.
    fn tenant(&self, name: &str) {
        let dir = self.tenants.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join(crate::tenancy::spec::TENANT_FILE),
            format!("display_name = \"{name}\"\n"),
        )
        .unwrap();
    }

    fn key_dir(&self, tenant: &str) -> PathBuf {
        self.keys.join(tenant)
    }

    /// The platform's state with the tenants loaded (and their keys made where missing).
    fn state(&self) -> Arc<AppState> {
        Arc::new(AppState::from_config_with_tenancy_for_tests(&self.config).unwrap())
    }

    /// As [`state`](Self::state), with `before` run on the platform's state first.
    fn state_with(&self, before: impl FnOnce(&AppState)) -> Arc<AppState> {
        let mut base = self.config.clone();
        base.tenancy = None;
        let state = AppState::from_config(&base).unwrap();
        before(&state);
        Arc::new(state.with_tenancy_for_tests(&self.config).unwrap())
    }
}

fn keys_of(state: &AppState, tenant: &str) -> Arc<IssuerKeys> {
    state
        .tenants()
        .tenant_keys(tenant)
        .unwrap_or_else(|| panic!("no entry for `{tenant}`"))
        .keys()
        .unwrap_or_else(|e| panic!("`{tenant}` has no keys: {e}"))
}

fn user(now: OffsetDateTime) -> OriginatingUser {
    OriginatingUser {
        subject: "alice".into(),
        issuer: "https://idp.example".into(),
        authenticated_at: now,
        attributes: Default::default(),
    }
}

fn caps() -> CapabilitySet {
    CapabilitySet::from_iter([Capability::new("github", "read_file")])
}

/// A root token of `issuer`.
fn token(issuer: &Issuer, now: OffsetDateTime) -> String {
    issuer
        .issue_root(user(now), AgentId::new("planner"), caps(), None, now)
        .unwrap()
        .token
}

/// An issuer with the key of `keys` and the `iss` and `aud` of `config`.
fn with_key(keys: &IssuerKeys, config: IssuerConfig) -> Issuer {
    Issuer::from_pem(config, &keys.issuer.private_key_pem()).unwrap()
}

fn tenant_config(state: &AppState, tenant: &str) -> IssuerConfig {
    keys_of(state, tenant).issuer.config().clone()
}

#[test]
fn each_tenant_has_its_own_issuer_url_as_iss_and_aud() {
    let f = Fixture::new(&["alpha", "beta"]);
    let state = f.state();
    for t in ["alpha", "beta"] {
        let entry = state.tenants().tenant_keys(t).unwrap();
        let want = format!("{PUBLIC_URL}/t/{t}");
        assert_eq!(entry.issuer_url(), want);
        let k = entry.keys().unwrap();
        assert_eq!(k.issuer.config().issuer, want);
        assert_eq!(k.issuer.config().audience, want);
        assert_eq!(k.verifier.issuer(), want);
        assert_eq!(k.verifier.audience(), want);
        assert_ne!(
            k.issuer.key_id(),
            state.tenants().default_tenant().keys().issuer.key_id(),
            "`{t}` signs with a key of its own"
        );
    }
    // The default tenant is unchanged.
    let default = state.tenants().default_tenant().keys();
    assert_eq!(default.issuer.config().issuer, f.config.issuer.issuer);
    assert!(state.tenants().tenant_keys("default").is_none());
}

/// Plan test: A's token is refused by B's verifier, by `iss` alone and by signature alone;
/// a token of B's key with the platform's `iss` is refused by B too.
#[test]
fn a_token_of_one_tenant_is_refused_by_another_by_iss_and_by_signature() {
    let f = Fixture::new(&["alpha", "beta"]);
    let state = f.state();
    let now = OffsetDateTime::now_utc();
    let (a, b) = (keys_of(&state, "alpha"), keys_of(&state, "beta"));

    let theirs = token(&a.issuer, now);
    a.verifier.verify(&theirs, now).unwrap();
    assert!(b.verifier.verify(&theirs, now).is_err());

    // By `iss` alone: B's own key, A's `iss` and `aud`.
    let iss_only = token(&with_key(&b, tenant_config(&state, "alpha")), now);
    let err = b.verifier.verify(&iss_only, now).unwrap_err();
    assert!(
        matches!(err, attenuo_token::TokenError::WrongIssuer),
        "{err:?}"
    );

    // By signature alone: B's `iss` and `aud`, A's key.
    let key_only = token(&with_key(&a, tenant_config(&state, "beta")), now);
    let err = b.verifier.verify(&key_only, now).unwrap_err();
    assert!(
        !matches!(
            err,
            attenuo_token::TokenError::WrongIssuer | attenuo_token::TokenError::WrongAudience
        ),
        "refused for its key, not its claims: {err:?}"
    );

    // B's key with the platform's `iss`: refused, so B never compares with the default issuer.
    let platform = state.tenants().default_tenant().keys();
    let default_iss = token(&with_key(&b, platform.issuer.config().clone()), now);
    assert!(b.verifier.verify(&default_iss, now).is_err());
    // And the platform refuses tenants' tokens.
    assert!(platform.verifier.verify(&theirs, now).is_err());
    assert!(a
        .verifier
        .verify(&token(&platform.issuer, now), now)
        .is_err());
}

/// Plan test: A's approval token is refused at B.
#[test]
fn an_approval_token_of_one_tenant_is_refused_at_another() {
    let f = Fixture::new(&["alpha", "beta"]);
    let state = f.state();
    let now = OffsetDateTime::now_utc();
    let (a, b) = (keys_of(&state, "alpha"), keys_of(&state, "beta"));
    let grant = attenuo_token::ApprovalGrant {
        approval_id: "apr-1",
        approver: "alice",
        by: "user",
        chain_id: "chain-1",
        lease: "lease-1",
        call_hash: "hash-1",
        granted_at: now,
        expires_at: now + time::Duration::minutes(5),
        jkt: None,
        x5t_s256: None,
    };
    let approval = a.issuer.issue_approval(&grant).unwrap();
    a.verifier.verify_approval(&approval, now).unwrap();
    assert!(b.verifier.verify_approval(&approval, now).is_err());
    let iss_only = with_key(&b, tenant_config(&state, "alpha"))
        .issue_approval(&grant)
        .unwrap();
    assert!(matches!(
        b.verifier.verify_approval(&iss_only, now),
        Err(attenuo_token::TokenError::WrongIssuer)
    ));
    let platform = state.tenants().default_tenant().keys();
    assert!(platform.verifier.verify_approval(&approval, now).is_err());
}

/// Plan test: B's JWKS holds none of A's keys, and none of the platform's.
#[test]
fn the_jwks_of_one_tenant_holds_none_of_another_or_the_platform() {
    let f = Fixture::new(&["alpha", "beta"]);
    // A retired key of A's: listed in A's JWKS, in no other.
    let retired = Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    let prev = f.key_dir("alpha").join(PREVIOUS_DIR);
    std::fs::create_dir_all(&prev).unwrap();
    std::fs::write(prev.join("old.pem"), retired.private_key_pem()).unwrap();
    let state = f.state();
    let kids = |jwks: &Value| -> Vec<String> {
        jwks["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|k| k["kid"].as_str().unwrap().to_owned())
            .collect()
    };
    let (a, b) = (keys_of(&state, "alpha"), keys_of(&state, "beta"));
    let platform = state.tenants().default_tenant().keys();
    let (ka, kb, kp) = (kids(&a.jwks), kids(&b.jwks), kids(&platform.jwks));
    assert_eq!(ka, vec![a.issuer.key_id(), retired.key_id()]);
    assert_eq!(kb, vec![b.issuer.key_id()]);
    for k in &ka {
        assert!(!kb.contains(k) && !kp.contains(k), "`{k}`");
    }
    assert!(!kb.iter().any(|k| kp.contains(k)));
    // Each tenant's checkpoint keys are its JWKS.
    assert!(a.checkpoint_keys.contains(&retired.key_id()));
    assert!(!b.checkpoint_keys.contains(&a.issuer.key_id()));
}

/// The key is made once, mode 0600 in a directory of mode 0700, and read back as it is.
#[test]
fn a_missing_key_is_made_at_the_first_load_and_kept() {
    let f = Fixture::new(&["alpha"]);
    let first = keys_of(&f.state(), "alpha").issuer.key_id();
    let file = f.key_dir("alpha").join(SIGNING_FILE);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&file), 0o600);
        assert_eq!(mode(&f.key_dir("alpha")), 0o700);
    }
    assert_eq!(keys_of(&f.state(), "alpha").issuer.key_id(), first);
}

/// A tenant whose key cannot be read fails closed: no keys, its chain signed by nothing; the
/// others and the default keep theirs.
#[test]
fn an_unreadable_key_fails_that_tenant_closed_only() {
    let f = Fixture::new(&["alpha", "beta"]);
    // Where beta's directory should be, a file: nothing can be read or made there.
    std::fs::write(f.key_dir("beta"), b"not a directory").unwrap();
    let state = f.state();
    let entry = state.tenants().tenant_keys("beta").unwrap();
    let err = entry.keys().unwrap_err();
    assert_eq!(err.code(), "key_file_unreadable");
    assert!(
        !err.to_string().contains(&f.keys.display().to_string()),
        "the keys directory is not shown: {err}"
    );
    keys_of(&state, "alpha");
    let audit = state.unscoped_audit();
    let (a, b) = (
        TenantId::parse("alpha").unwrap(),
        TenantId::parse("beta").unwrap(),
    );
    assert_eq!(audit.chain_signer_kid(&b), None);
    assert!(audit.chain_trust(&b).kids().next().is_none());
    assert_eq!(
        audit.chain_signer_kid(&a),
        Some(keys_of(&state, "alpha").issuer.key_id())
    );
    // The default tenant still signs.
    let now = OffsetDateTime::now_utc();
    let platform = state.tenants().default_tenant().keys();
    platform
        .verifier
        .verify(&token(&platform.issuer, now), now)
        .unwrap();
}

/// A tenant whose key is the platform's, or another tenant's, is refused.
#[test]
fn a_key_shared_with_the_platform_or_another_tenant_is_refused() {
    let f = Fixture::new(&["alpha", "beta", "gamma"]);
    let state = f.state_with(|platform| {
        // gamma's retired keys hold the platform's key.
        let prev = f.key_dir("gamma").join(PREVIOUS_DIR);
        std::fs::create_dir_all(&prev).unwrap();
        std::fs::write(
            prev.join("platform.pem"),
            platform
                .tenants()
                .default_tenant()
                .keys()
                .issuer
                .private_key_pem(),
        )
        .unwrap();
        // beta's signing key is alpha's.
        let a = Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
        for t in ["alpha", "beta"] {
            std::fs::create_dir_all(f.key_dir(t)).unwrap();
            std::fs::write(f.key_dir(t).join(SIGNING_FILE), a.private_key_pem()).unwrap();
        }
    });
    keys_of(&state, "alpha");
    for t in ["beta", "gamma"] {
        let entry = state.tenants().tenant_keys(t).unwrap();
        assert_eq!(entry.keys().unwrap_err().code(), "tenant_key_shared", "{t}");
    }
}

/// Plan test: an ID-JAG made for A's issuer is refused at B's intake, and taken at A's.
#[tokio::test]
async fn an_id_jag_for_one_tenant_is_refused_at_another() {
    let idp = FakeIdp::start().await;
    let f = Fixture::new(&["alpha", "beta"]);
    let state = f.state();
    let others = state.tenants().others();
    let spec = |t: &str| -> TenantSpec {
        let mut s = (*others.entries[t].spec.clone().unwrap()).clone();
        s.file.idps = vec![idp.config()];
        s
    };
    let (ra, rb) = (
        idp_registry(&f.config, &spec("alpha")).unwrap(),
        idp_registry(&f.config, &spec("beta")).unwrap(),
    );
    let now = OffsetDateTime::now_utc();
    let jag = idp.id_jag(&format!("{PUBLIC_URL}/t/alpha"));
    let kind = crate::idp::CredentialKind::IdJag;
    ra.verify(&jag, kind, "planner", now).await.unwrap();
    let err = rb.verify(&jag, kind, "planner", now).await.unwrap_err();
    assert_eq!(err.description(), "audience_mismatch");
    // One for the platform's issuer is refused at a tenant's intake too.
    let platform = idp.id_jag(&f.config.issuer.issuer);
    let err = ra
        .verify(&platform, kind, "planner", now)
        .await
        .unwrap_err();
    assert_eq!(err.description(), "audience_mismatch");
}

/// Plan test: a keys reload in A leaves B's tokens verifying; A's old token still verifies
/// while its key is among A's retired keys; the chain of A signs with the new key, B's with
/// its own as before.
#[tokio::test]
async fn a_key_reload_in_one_tenant_leaves_the_other_verifying() {
    let f = Fixture::new(&["alpha", "beta"]);
    let state = f.state();
    let now = OffsetDateTime::now_utc();
    let (a_before, b_before) = (keys_of(&state, "alpha"), keys_of(&state, "beta"));
    let (old_a, old_b) = (token(&a_before.issuer, now), token(&b_before.issuer, now));

    // A rotates: its key moves to the retired keys, a new one signs.
    let dir = f.key_dir("alpha");
    std::fs::create_dir_all(dir.join(PREVIOUS_DIR)).unwrap();
    std::fs::rename(dir.join(SIGNING_FILE), dir.join(PREVIOUS_DIR).join("1.pem")).unwrap();
    let next = Issuer::generate(tenant_config(&state, "alpha"));
    crate::state::write_private_key(&dir.join(SIGNING_FILE), &next.private_key_pem()).unwrap();

    let answer = reload_tenant_keys(
        &state,
        "alpha",
        AdminIdentity::legacy(),
        TenantKeysReloadBody::default(),
    )
    .await
    .unwrap();
    assert_eq!(answer["signing_kid"], json!(next.key_id()));
    assert_eq!(
        answer["previous_signing_kid"],
        json!(a_before.issuer.key_id())
    );
    assert_eq!(answer["changed"], json!(true));
    assert!(answer["audit_id"].is_string(), "{answer}");

    let (a, b) = (keys_of(&state, "alpha"), keys_of(&state, "beta"));
    assert_eq!(a.issuer.key_id(), next.key_id());
    assert_eq!(b.issuer.key_id(), b_before.issuer.key_id());
    b.verifier.verify(&old_b, now).unwrap();
    a.verifier.verify(&old_a, now).unwrap();
    a.verifier.verify(&token(&a.issuer, now), now).unwrap();
    assert!(b.verifier.verify(&token(&a.issuer, now), now).is_err());

    let audit = state.unscoped_audit();
    let (ta, tb) = (
        TenantId::parse("alpha").unwrap(),
        TenantId::parse("beta").unwrap(),
    );
    assert_eq!(audit.chain_signer_kid(&ta), Some(next.key_id()));
    assert_eq!(audit.chain_signer_kid(&tb), Some(b.issuer.key_id()));
    let mut trusted: Vec<String> = audit.chain_trust(&ta).kids().map(str::to_owned).collect();
    trusted.sort();
    let mut want = vec![next.key_id(), a_before.issuer.key_id()];
    want.sort();
    assert_eq!(trusted, want);
    // The record is in A's chain, and in no other.
    let head = audit.chain_head(&ta).unwrap().unwrap();
    assert_eq!(head.record.tool, "admin.keys.reload");
    assert!(audit.chain_head(&tb).unwrap().is_none());
}

/// A reload never makes a key, never takes the platform's or another tenant's, never drops
/// the current key or a key the chain holds unless told, and knows only the tenants it has
/// keys for. Each refusal changes nothing and is audited in the tenant's chain.
#[tokio::test]
async fn a_tenant_keys_reload_refuses_what_the_default_one_refuses() {
    let f = Fixture::new(&["alpha", "beta"]);
    let state = f.state();
    let before = keys_of(&state, "alpha").issuer.key_id();
    let reload = |t: &'static str, opts: TenantKeysReloadBody| {
        let state = Arc::clone(&state);
        async move { reload_tenant_keys(&state, t, AdminIdentity::legacy(), opts).await }
    };
    let code = |r: Result<Value, crate::error::ApiError>| r.unwrap_err().stable_code().to_owned();

    assert_eq!(
        code(reload("nobody", Default::default()).await),
        "tenant_unknown"
    );
    assert_eq!(
        code(reload("default", Default::default()).await),
        "tenant_unknown"
    );

    // The platform's key.
    let dir = f.key_dir("alpha");
    let pem = std::fs::read_to_string(dir.join(SIGNING_FILE)).unwrap();
    let platform_pem = state
        .tenants()
        .default_tenant()
        .keys()
        .issuer
        .private_key_pem();
    std::fs::write(dir.join(SIGNING_FILE), &platform_pem).unwrap();
    assert_eq!(
        code(reload("alpha", Default::default()).await),
        "tenant_key_shared"
    );
    // Beta's key.
    let beta_pem = std::fs::read_to_string(f.key_dir("beta").join(SIGNING_FILE)).unwrap();
    std::fs::write(dir.join(SIGNING_FILE), &beta_pem).unwrap();
    assert_eq!(
        code(reload("alpha", Default::default()).await),
        "tenant_key_shared"
    );
    // A missing key: a reload never makes one.
    std::fs::remove_file(dir.join(SIGNING_FILE)).unwrap();
    assert_eq!(
        code(reload("alpha", Default::default()).await),
        "key_file_unreadable"
    );
    assert!(!dir.join(SIGNING_FILE).exists());
    // A new key without the current one among the retired keys.
    let next = Issuer::generate(tenant_config(&state, "alpha"));
    std::fs::write(dir.join(SIGNING_FILE), next.private_key_pem()).unwrap();
    assert_eq!(
        code(reload("alpha", Default::default()).await),
        "keys_reload_drops_current"
    );
    assert_eq!(keys_of(&state, "alpha").issuer.key_id(), before);

    // A key that signed the chain: dropped only when told.
    let ta = TenantId::parse("alpha").unwrap();
    let audit = state.unscoped_audit();
    audit
        .chain_append(&ta, record(), ChainOptions::default())
        .unwrap();
    audit
        .chain_checkpoint_signed(&ta, OffsetDateTime::now_utc())
        .unwrap();
    let drop_current = TenantKeysReloadBody {
        allow_drop_current: true,
        ..Default::default()
    };
    assert_eq!(
        code(reload("alpha", drop_current).await),
        "keys_reload_drops_audit_key"
    );
    assert_eq!(keys_of(&state, "alpha").issuer.key_id(), before);
    let refusals: Vec<String> = audit
        .chain_range(&ta, 1, usize::MAX)
        .unwrap()
        .into_iter()
        .filter(|e| e.record.tool == "admin.keys.reload")
        .map(|e| e.record.reason)
        .collect();
    assert_eq!(
        refusals,
        [
            "tenant_key_shared",
            "tenant_key_shared",
            "key_file_unreadable",
            "keys_reload_drops_current",
            "keys_reload_drops_audit_key"
        ]
    );
    // Both overrides: applied.
    let answer = reload(
        "alpha",
        TenantKeysReloadBody {
            allow_drop_current: true,
            allow_drop_audit_key: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(answer["signing_kid"], json!(next.key_id()));
    assert_eq!(keys_of(&state, "alpha").issuer.key_id(), next.key_id());
    drop(pem);
}

/// A tenant that had no keys gets them from a reload that reads them, and its chain is signed
/// again.
#[tokio::test]
async fn a_reload_gives_keys_to_a_tenant_that_had_none() {
    let f = Fixture::new(&["alpha"]);
    std::fs::write(f.key_dir("alpha"), b"not a directory").unwrap();
    let state = f.state();
    assert!(state
        .tenants()
        .tenant_keys("alpha")
        .unwrap()
        .keys()
        .is_err());
    std::fs::remove_file(f.key_dir("alpha")).unwrap();
    std::fs::create_dir(f.key_dir("alpha")).unwrap();
    let key = Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    crate::state::write_private_key(
        &f.key_dir("alpha").join(SIGNING_FILE),
        &key.private_key_pem(),
    )
    .unwrap();
    let answer = reload_tenant_keys(
        &state,
        "alpha",
        AdminIdentity::legacy(),
        TenantKeysReloadBody::default(),
    )
    .await
    .unwrap();
    assert_eq!(answer["previous_signing_kid"], Value::Null);
    let a = keys_of(&state, "alpha");
    assert_eq!(a.issuer.key_id(), key.key_id());
    assert_eq!(a.issuer.config().issuer, format!("{PUBLIC_URL}/t/alpha"));
    let ta = TenantId::parse("alpha").unwrap();
    assert_eq!(
        state.unscoped_audit().chain_signer_kid(&ta),
        Some(key.key_id())
    );
}

fn record() -> DecisionRecord {
    let now = OffsetDateTime::now_utc();
    let chain = DelegationChain::root(
        user(now),
        AgentId::new("planner"),
        caps(),
        now,
        time::Duration::hours(1),
        LeaseId::new("l1"),
    )
    .unwrap();
    let call = ToolCall::new("github", "read_file", json!({}));
    DecisionRecord::new(now, Decision::Allow, "ok", &chain, &call, Vec::new())
}

/// A's checkpoints are signed with A's key and verify for A only, under A's keys only; a
/// tenant with no key has its appends stopped at its bound while A and the default go on.
#[test]
fn a_tenants_checkpoints_are_its_own_and_a_keyless_chain_fails_closed() {
    let f = Fixture::new(&["alpha", "beta", "gamma"]);
    std::fs::write(f.key_dir("gamma"), b"not a directory").unwrap();
    let state = f.state();
    let audit = state.unscoped_audit();
    let now = OffsetDateTime::now_utc();
    let (ta, tb, tg) = (
        TenantId::parse("alpha").unwrap(),
        TenantId::parse("beta").unwrap(),
        TenantId::parse("gamma").unwrap(),
    );
    let (a, b) = (keys_of(&state, "alpha"), keys_of(&state, "beta"));
    let platform = state.tenants().default_tenant().keys();

    audit
        .chain_append(&ta, record(), ChainOptions::default())
        .unwrap();
    let cp = audit.chain_checkpoint_signed(&ta, now).unwrap();
    assert_eq!(cp.kid, a.issuer.key_id());
    a.checkpoint_keys
        .verify_in(&ChainRef::of(&ta), &cp)
        .unwrap();
    assert!(b
        .checkpoint_keys
        .verify_in(&ChainRef::of(&ta), &cp)
        .is_err());
    assert!(platform
        .checkpoint_keys
        .verify_in(&ChainRef::of(&ta), &cp)
        .is_err());
    assert!(
        audit
            .chain_verify_signed(&ta, &a.checkpoint_keys)
            .unwrap()
            .ok
    );
    assert!(
        !audit
            .chain_verify_signed(&ta, &platform.checkpoint_keys)
            .unwrap()
            .ok
    );
    // B signs with its own key.
    audit
        .chain_append(&tb, record(), ChainOptions::default())
        .unwrap();
    assert_eq!(
        audit.chain_checkpoint_signed(&tb, now).unwrap().kid,
        b.issuer.key_id()
    );

    // Gamma has no key: refused at its bound.
    let mut stopped = false;
    for _ in 0..16 {
        if audit
            .chain_append(&tg, record(), ChainOptions::default())
            .is_err()
        {
            stopped = true;
            break;
        }
    }
    assert!(stopped, "a chain with no key was never stopped");
    assert!(audit
        .chain_checkpoints_between(&tg, 0, u64::MAX)
        .unwrap()
        .is_empty());
    // The others go on.
    for _ in 0..8 {
        audit
            .chain_append(&ta, record(), ChainOptions::default())
            .unwrap();
    }
    audit.append(record()).unwrap();
    assert_eq!(
        audit.checkpoint_signed(now).unwrap().kid,
        platform.issuer.key_id()
    );
}

/// The Vault key of a tenant is `<key_prefix><tenant>`, reached with the connection of
/// `[issuer.vault]`, with the version and the kids the platform pins for it; a tenant with no
/// pin, or a platform with no `[issuer.vault]`, has no key.
#[test]
fn a_tenants_vault_key_is_named_and_pinned_by_the_platform() {
    let connection: VaultSignerSection = toml::from_str(
        "address = \"https://vault.example:8200\"\nmount = \"transit\"\nkey = \"platform\"\nkey_version = 1\n\
         expected_kids = [\"platform-kid\"]\ntoken_env = \"VAULT_TOKEN\"\n",
    )
    .unwrap();
    let pin = TenantVaultKey {
        key_version: crate::config::VaultKeyVersion::Number(3),
        expected_kids: vec!["alpha-kid".into()],
    };
    let source = KeySource::Vault {
        prefix: "tenant-".into(),
        pins: [("alpha".to_string(), pin)].into(),
        connection: Some(Box::new(connection.clone())),
    };
    let alpha = TenantId::parse("alpha").unwrap();
    let s = source.vault_section(&alpha).unwrap();
    assert_eq!(s.key, "tenant-alpha");
    assert_eq!(s.key_version, crate::config::VaultKeyVersion::Number(3));
    assert_eq!(s.expected_kids, vec!["alpha-kid".to_string()]);
    assert_eq!(
        (s.address, s.mount),
        (connection.address.clone(), connection.mount.clone())
    );
    let beta = TenantId::parse("beta").unwrap();
    assert_eq!(
        source.vault_section(&beta).unwrap_err().code(),
        "keys_signer_failed"
    );
    let none = KeySource::Vault {
        prefix: "tenant-".into(),
        pins: Default::default(),
        connection: None,
    };
    assert!(none.vault_section(&alpha).is_err());
}

// ---------------------------------------------------------------------------------------------
// A fake identity provider: a JWKS of one Ed25519 key made here, and ID-JAGs signed with it.
// ---------------------------------------------------------------------------------------------

struct FakeIdp {
    issuer: String,
    encoding: jsonwebtoken::EncodingKey,
    _task: Abort,
}

struct Abort(tokio::task::JoinHandle<()>);

impl Drop for Abort {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl FakeIdp {
    async fn start() -> Self {
        use base64::Engine as _;
        use ring::signature::KeyPair as _;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let pair = ring::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pair.public_key().as_ref());
        let jwks = json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA",
                                    "use": "sig", "kid": "k1", "x": x}]});
        let discovery = json!({"issuer": issuer, "jwks_uri": format!("{issuer}/jwks")});
        let app = axum::Router::new()
            .route(
                "/.well-known/openid-configuration",
                axum::routing::get(move || {
                    let d = discovery.clone();
                    async move { axum::Json(d) }
                }),
            )
            .route(
                "/jwks",
                axum::routing::get(move || {
                    let j = jwks.clone();
                    async move { axum::Json(j) }
                }),
            );
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self {
            issuer,
            encoding: jsonwebtoken::EncodingKey::from_ed_der(pkcs8.as_ref()),
            _task: Abort(task),
        }
    }

    fn config(&self) -> crate::config::IdpConfig {
        crate::config::IdpConfig {
            issuer: self.issuer.clone(),
            audience: "attenuo-client".into(),
            jwks_url: None,
            allowed_algs: vec!["EdDSA".into()],
            attribute_claims: Vec::new(),
            jwks_ttl_seconds: 300,
            clock_skew_seconds: 60,
            tenant: None,
            id_jag_ceiling: None,
            credentials: crate::config::DEFAULT_IDP_CREDENTIALS.to_vec(),
            ca_pem_path: None,
            client_ids: Default::default(),
        }
    }

    /// An ID-JAG for the authorization server `aud`.
    fn id_jag(&self, aud: &str) -> String {
        let now = OffsetDateTime::now_utc().unix_timestamp();
        let claims = json!({
            "iss": self.issuer, "aud": aud, "sub": "alice", "client_id": "planner",
            "jti": uuid::Uuid::new_v4().to_string(), "iat": now, "exp": now + 300,
        });
        let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::EdDSA);
        header.kid = Some("k1".into());
        header.typ = Some(crate::idp::ID_JAG_TYP.into());
        jsonwebtoken::encode(&header, &claims, &self.encoding).unwrap()
    }
}
