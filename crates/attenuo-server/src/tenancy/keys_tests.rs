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
        // Reachable from another host by its `public_url`, so the start wants a strong token
        // and `serve_on_main_listener`.
        config.admin.token = Some("0123456789abcdef0123456789abcdef".into());
        config.admin.serve_on_main_listener = true;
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

    /// As [`state`](Self::state), with a platform's key of its own in a file, and `before` run
    /// with it before the start.
    fn state_with(&self, before: impl FnOnce(&Issuer)) -> Arc<AppState> {
        let mut config = self.config.clone();
        let platform = Issuer::generate(crate::state::issuer_config(&config).unwrap());
        let file = self.keys.parent().unwrap().join("issuer.pem");
        std::fs::write(&file, platform.private_key_pem()).unwrap();
        config.issuer.private_key_pem_path = Some(file);
        before(&platform);
        Arc::new(AppState::from_config_with_tenancy_for_tests(&config).unwrap())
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
    let (ka, kb, kp) = (
        kids(&a.audit_jwks),
        kids(&b.audit_jwks),
        kids(&platform.audit_jwks),
    );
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

/// A tenant whose key is the platform's, or another tenant's, is refused. Two tenants that
/// sign with the same key are both refused it, whatever their names.
#[test]
fn a_key_shared_with_the_platform_or_another_tenant_is_refused() {
    let f = Fixture::new(&["alpha", "beta", "gamma"]);
    let state = f.state_with(|platform| {
        // gamma's retired keys hold the platform's key.
        let prev = f.key_dir("gamma").join(PREVIOUS_DIR);
        std::fs::create_dir_all(&prev).unwrap();
        std::fs::write(prev.join("platform.pem"), platform.private_key_pem()).unwrap();
        // beta's signing key is alpha's.
        let a = Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
        for t in ["alpha", "beta"] {
            std::fs::create_dir_all(f.key_dir(t)).unwrap();
            std::fs::write(f.key_dir(t).join(SIGNING_FILE), a.private_key_pem()).unwrap();
        }
    });
    for t in ["alpha", "beta", "gamma"] {
        let entry = state.tenants().tenant_keys(t).unwrap();
        assert_eq!(entry.keys().unwrap_err().code(), "tenant_key_shared", "{t}");
    }
    assert!(state
        .metrics
        .render()
        .contains("attenuo_tenant_keys_shared_total 2\n"));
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
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert_eq!(answer["signing_kid"], json!(next.key_id()));
    assert_eq!(keys_of(&state, "alpha").issuer.key_id(), next.key_id());
    drop(pem);
}

/// A tenant's keys reload sent with `allow_drop_current` or `allow_drop_audit_key` is applied
/// only with its record: when the tenant's chain refuses the record, the answer is
/// `admin_action_not_audited` and the keys in force are unchanged. Without a flag, a reload
/// whose record fails is applied as before (logged and counted).
#[tokio::test]
async fn a_tenant_keys_reload_with_a_drop_flag_needs_its_record() {
    let f = Fixture::new(&["alpha"]);
    let state = f.state();
    let before = keys_of(&state, "alpha").issuer.key_id();
    state
        .unscoped_audit()
        .with_connection(|c| {
            c.execute_batch(
                "CREATE TRIGGER refuse_keys BEFORE INSERT ON tenant_audit \
                 WHEN NEW.tool = 'admin.keys.reload' BEGIN SELECT RAISE(ABORT, 'refused'); END;",
            )
            .map_err(Into::into)
        })
        .unwrap();
    let dir = f.key_dir("alpha");
    let next = Issuer::generate(tenant_config(&state, "alpha"));
    std::fs::write(dir.join(SIGNING_FILE), next.private_key_pem()).unwrap();
    let e = reload_tenant_keys(
        &state,
        "alpha",
        AdminIdentity::legacy(),
        TenantKeysReloadBody {
            allow_drop_current: true,
            allow_drop_audit_key: true,
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(e.stable_code(), "admin_action_not_audited");
    assert_eq!(keys_of(&state, "alpha").issuer.key_id(), before);
    // A flag that a reload with the same keys does not need still binds it to its record.
    std::fs::write(
        dir.join(SIGNING_FILE),
        keys_of(&state, "alpha").issuer.private_key_pem(),
    )
    .unwrap();
    let e = reload_tenant_keys(
        &state,
        "alpha",
        AdminIdentity::legacy(),
        TenantKeysReloadBody {
            allow_drop_audit_key: true,
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(e.stable_code(), "admin_action_not_audited");
    let e = reload_tenant_keys(
        &state,
        "alpha",
        AdminIdentity::legacy(),
        TenantKeysReloadBody {
            allow_hold_unjudged: true,
            ..Default::default()
        },
    )
    .await
    .unwrap_err();
    assert_eq!(e.stable_code(), "admin_action_not_audited");
    // Without a flag: a rotation that keeps the current key among the retired ones is
    // applied though its record fails.
    rotate_to(&f, "alpha", &next);
    let answer = reload_tenant_keys(&state, "alpha", AdminIdentity::legacy(), Default::default())
        .await
        .unwrap();
    assert_eq!(answer["signing_kid"], json!(next.key_id()));
    assert_eq!(keys_of(&state, "alpha").issuer.key_id(), next.key_id());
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
        platform: None,
        limiter: crate::external_signer::limiter::Limiter::of(None),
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
        platform: None,
        limiter: crate::external_signer::limiter::Limiter::of(None),
    };
    assert!(none.vault_section(&alpha).is_err());
    // A tenant whose key name would be the platform's own is refused.
    let mut platform_named = connection.clone();
    platform_named.key = "tenant-alpha".into();
    let clash = KeySource::Vault {
        prefix: "tenant-".into(),
        pins: [(
            "alpha".to_string(),
            TenantVaultKey {
                key_version: crate::config::VaultKeyVersion::Number(1),
                expected_kids: vec!["alpha-kid".into()],
            },
        )]
        .into(),
        connection: Some(Box::new(platform_named)),
        platform: None,
        limiter: crate::external_signer::limiter::Limiter::of(None),
    };
    assert_eq!(
        clash.vault_section(&alpha).unwrap_err().code(),
        "tenant_key_shared"
    );
}

/// `POST /admin/tenants/reload`, as the operator of the tests.
async fn reload_tenants(state: &Arc<AppState>) -> Value {
    crate::tenancy::admin::reload_tenants(
        axum::extract::State(Arc::clone(state)),
        axum::Extension(AdminIdentity::legacy()),
    )
    .await
    .unwrap()
    .0
}

/// A tenant's keys reload with no overrides, on its own task.
fn spawn_reload(
    state: &Arc<AppState>,
    tenant: &'static str,
) -> tokio::task::JoinHandle<Result<Value, crate::error::ApiError>> {
    let state = Arc::clone(state);
    tokio::spawn(async move {
        reload_tenant_keys(&state, tenant, AdminIdentity::legacy(), Default::default()).await
    })
}

/// A tenant's keys reload held right before it takes the keyring lock: `reached` resolves
/// once the reload of `tenant` is there, and it goes on when `go` is sent.
struct Pause {
    reached: tokio::sync::oneshot::Receiver<()>,
    go: std::sync::mpsc::Sender<()>,
}

fn pause_before_keyring_lock(state: &AppState, tenant: &'static str) -> Pause {
    let (reached_tx, reached) = tokio::sync::oneshot::channel();
    let (go, go_rx) = std::sync::mpsc::channel::<()>();
    let reached_tx = std::sync::Mutex::new(Some(reached_tx));
    let go_rx = std::sync::Mutex::new(go_rx);
    let hook: crate::tenancy::TestHook = Arc::new(move |name: &str| {
        if name != tenant {
            return;
        }
        if let Some(tx) = reached_tx.lock().unwrap().take() {
            let _ = tx.send(());
            let _ = go_rx.lock().unwrap().recv();
        }
    });
    *state.tenancy().unwrap().before_keyring_lock.lock().unwrap() = Some(hook);
    Pause { reached, go }
}

/// Move the signing key of `tenant` to its retired keys and write `next` as its signing key:
/// a rotation that keeps the old key verifying.
fn rotate_to(f: &Fixture, tenant: &str, next: &Issuer) {
    let dir = f.key_dir(tenant);
    let prev = dir.join(PREVIOUS_DIR);
    std::fs::create_dir_all(&prev).unwrap();
    let n = std::fs::read_dir(&prev).unwrap().count();
    std::fs::rename(dir.join(SIGNING_FILE), prev.join(format!("{n}.pem"))).unwrap();
    std::fs::write(dir.join(SIGNING_FILE), next.private_key_pem()).unwrap();
}

/// A tenants reload never changes the keys of a tenant that has keys in force, even when its
/// files and its key files changed: only its own keys reload does. A tenant with no keys in
/// force (they were refused) has them read again, so a reload puts it right once its key files
/// are. A disabled or removed tenant loses its entry and its chain's key; a tenant added, or
/// enabled again, gets its first keys.
#[tokio::test]
async fn a_tenants_reload_keeps_the_keys_of_every_tenant_that_has_them() {
    let f = Fixture::new(&["alpha", "beta", "delta"]);
    std::fs::write(f.key_dir("beta"), b"not a directory").unwrap();
    let state = f.state();
    let alpha = state.tenants().tenant_keys("alpha").unwrap();
    let k0 = keys_of(&state, "alpha").issuer.key_id();
    assert!(state.tenants().tenant_keys("beta").unwrap().keys().is_err());

    // Alpha's file changes and its key rotates on disk; beta's key becomes readable.
    std::fs::write(
        f.tenants
            .join("alpha")
            .join(crate::tenancy::spec::TENANT_FILE),
        "display_name = \"Alpha, renamed\"\n",
    )
    .unwrap();
    let k1 = Issuer::generate(tenant_config(&state, "alpha"));
    rotate_to(&f, "alpha", &k1);
    std::fs::remove_file(f.key_dir("beta")).unwrap();
    std::fs::create_dir(f.key_dir("beta")).unwrap();
    let beta_key = Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    std::fs::write(
        f.key_dir("beta").join(SIGNING_FILE),
        beta_key.private_key_pem(),
    )
    .unwrap();
    // Delta is disabled, gamma added.
    std::fs::write(
        f.tenants
            .join("delta")
            .join(crate::tenancy::spec::TENANT_FILE),
        "enabled = false\n",
    )
    .unwrap();
    f.tenant("gamma");
    let answer = reload_tenants(&state).await;
    assert_eq!(answer["changes"]["changed"], json!(["alpha"]), "{answer}");

    let kept = state.tenants().tenant_keys("alpha").unwrap();
    assert!(Arc::ptr_eq(&kept, &alpha), "alpha's entry was replaced");
    assert_eq!(keys_of(&state, "alpha").issuer.key_id(), k0);
    assert_eq!(
        keys_of(&state, "beta").issuer.key_id(),
        beta_key.key_id(),
        "a keyless tenant is read again"
    );
    assert_eq!(
        state
            .unscoped_audit()
            .chain_signer_kid(&TenantId::parse("beta").unwrap()),
        Some(beta_key.key_id())
    );
    keys_of(&state, "gamma");
    assert!(state.tenants().tenant_keys("delta").is_none());
    let audit = state.unscoped_audit();
    let td = TenantId::parse("delta").unwrap();
    assert_eq!(audit.chain_signer_kid(&td), None);
    assert!(audit.chain_trust(&td).kids().next().is_none());

    // Only the tenant's own keys reload changes them.
    reload_tenant_keys(&state, "alpha", AdminIdentity::legacy(), Default::default())
        .await
        .unwrap();
    assert_eq!(keys_of(&state, "alpha").issuer.key_id(), k1.key_id());
    reload_tenant_keys(&state, "beta", AdminIdentity::legacy(), Default::default())
        .await
        .unwrap();
    assert_eq!(keys_of(&state, "beta").issuer.key_id(), beta_key.key_id());
    // A disabled tenant has no keys to reload.
    let gone = reload_tenant_keys(&state, "delta", AdminIdentity::legacy(), Default::default())
        .await
        .unwrap_err();
    assert_eq!(gone.stable_code(), "tenant_unknown");

    // Removed: its entry and its chain's key go.
    std::fs::remove_dir_all(f.tenants.join("gamma")).unwrap();
    reload_tenants(&state).await;
    assert!(state.tenants().tenant_keys("gamma").is_none());
    let tg = TenantId::parse("gamma").unwrap();
    assert_eq!(audit.chain_signer_kid(&tg), None);
    // Delta enabled again: its first keys, read from its key files.
    f.tenant("delta");
    reload_tenants(&state).await;
    assert_eq!(
        audit.chain_signer_kid(&td),
        Some(keys_of(&state, "delta").issuer.key_id())
    );
    // SQLite has no digests in force to hold a tenant to, so it notes no last keys.
    assert!(crate::cluster_status::tenants_with_last_keys(&state).is_empty());
}

/// Two tenants whose keys reloads read the same key at once cannot both put it in force: the
/// second to take the keyring lock checks the key again against the keys in force then, and
/// is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_tenants_reloading_one_key_at_once_cannot_both_have_it() {
    let f = Fixture::new(&["alpha", "beta"]);
    let state = f.state();
    let before = keys_of(&state, "alpha").issuer.key_id();
    let shared = Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    rotate_to(&f, "alpha", &shared);
    rotate_to(&f, "beta", &shared);
    let pause = pause_before_keyring_lock(&state, "alpha");
    let alpha = spawn_reload(&state, "alpha");
    pause.reached.await.unwrap();
    // Alpha has read and checked the key; beta puts it in force meanwhile.
    reload_tenant_keys(&state, "beta", AdminIdentity::legacy(), Default::default())
        .await
        .unwrap();
    assert_eq!(keys_of(&state, "beta").issuer.key_id(), shared.key_id());
    pause.go.send(()).unwrap();
    let refused = alpha.await.unwrap().unwrap_err();
    assert_eq!(refused.stable_code(), "tenant_key_shared");
    assert_eq!(keys_of(&state, "alpha").issuer.key_id(), before);
    let ta = TenantId::parse("alpha").unwrap();
    assert_eq!(state.unscoped_audit().chain_signer_kid(&ta), Some(before));
    // The refusal is audited in alpha's chain.
    let head = state.unscoped_audit().chain_head(&ta).unwrap().unwrap();
    assert_eq!(
        (head.record.tool.as_str(), head.record.reason.as_str()),
        ("admin.keys.reload", "tenant_key_shared")
    );
}

/// A chain that keeps its keys keeps its signer only when that is the key which signs the log:
/// beside an audit key, the issuer key on the chain is put right.
#[test]
fn a_chain_signed_by_the_issuer_key_beside_an_audit_key_is_put_right() {
    let f = Fixture::new(&["alpha"]);
    let state = f.state();
    let new = || Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    let (issuer, audit) = (new(), new());
    let (of_tokens, of_log) = (issuer.detached_signer(), audit.key_id());
    let keys = IssuerKeys::new(issuer.with_audit_key(audit).unwrap()).unwrap();
    let keys = Arc::new(keys);
    let store = &**state.unscoped_audit();
    let alpha = TenantId::parse("alpha").unwrap();
    let give = |kept| {
        let pins = Default::default();
        let given = crate::state::give_chain_key(store, &pins, "alpha", &keys, kept);
        assert!(given.is_ok());
        store.chain_signer_kid(&alpha)
    };
    assert_eq!(give(false).as_ref(), Some(&of_log));
    drop(store.chain_set_signer(&alpha, Some(of_tokens)).unwrap());
    assert_ne!(store.chain_signer_kid(&alpha).as_ref(), Some(&of_log));
    assert_eq!(give(true).as_ref(), Some(&of_log));
}

/// A key the platform's store chain started signing with while a tenant's keys reload held
/// the same key is refused to the tenant: the platform's keys are read under the keyring lock.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_platform_key_put_in_force_meanwhile_is_refused_to_a_tenant() {
    let f = Fixture::new(&["alpha"]);
    let state = f.state();
    let before = keys_of(&state, "alpha").issuer.key_id();
    let next = Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    rotate_to(&f, "alpha", &next);
    let pause = pause_before_keyring_lock(&state, "alpha");
    let alpha = spawn_reload(&state, "alpha");
    pause.reached.await.unwrap();
    // The store's own chain is signed with that key from now on.
    let store = Arc::clone(state.unscoped_audit());
    let signer = next.detached_signer();
    tokio::task::spawn_blocking(move || store.set_checkpoint_signer(signer).unwrap())
        .await
        .unwrap();
    pause.go.send(()).unwrap();
    let refused = alpha.await.unwrap().unwrap_err();
    assert_eq!(refused.stable_code(), "tenant_key_shared");
    assert_eq!(keys_of(&state, "alpha").issuer.key_id(), before);
}

/// A key that the platform lists for the audit log only is the platform's: a tenant gets it
/// neither at a start nor by a keys reload.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_of_the_platforms_audit_list_is_refused_to_a_tenant() {
    let f = Fixture::new(&["alpha", "beta"]);
    let listed = Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    let mut config = f.config.clone();
    let file = f.keys.parent().unwrap().join("listed.pub");
    std::fs::write(&file, listed.public_key_pem()).unwrap();
    config.issuer.previous_audit_key_paths = vec![file];
    std::fs::create_dir_all(f.key_dir("alpha")).unwrap();
    std::fs::write(
        f.key_dir("alpha").join(SIGNING_FILE),
        listed.private_key_pem(),
    )
    .unwrap();
    let state = Arc::new(AppState::from_config_with_tenancy_for_tests(&config).unwrap());
    let entry = state.tenants().tenant_keys("alpha").unwrap();
    assert_eq!(entry.keys().unwrap_err().code(), "tenant_key_shared");
    let before = keys_of(&state, "beta").issuer.key_id();
    rotate_to(&f, "beta", &listed);
    let refused = spawn_reload(&state, "beta").await.unwrap().unwrap_err();
    assert_eq!(refused.stable_code(), "tenant_key_shared");
    assert_eq!(keys_of(&state, "beta").issuer.key_id(), before);
}

/// A tenant disabled by a tenants reload while its keys reload runs gets no keys from it: the
/// reload checks, under the keyring lock, that the tenant is still registered and enabled
/// with the entry it began with. So does a tenant removed and loaded again meanwhile, whose
/// entry is a new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_disabled_while_its_keys_reload_runs_gets_no_keys() {
    let f = Fixture::new(&["alpha", "beta"]);
    std::fs::write(f.key_dir("alpha"), b"not a directory").unwrap();
    let state = f.state();
    std::fs::remove_file(f.key_dir("alpha")).unwrap();
    std::fs::create_dir(f.key_dir("alpha")).unwrap();
    let key = Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    std::fs::write(f.key_dir("alpha").join(SIGNING_FILE), key.private_key_pem()).unwrap();

    let pause = pause_before_keyring_lock(&state, "alpha");
    let alpha = spawn_reload(&state, "alpha");
    pause.reached.await.unwrap();
    std::fs::write(
        f.tenants
            .join("alpha")
            .join(crate::tenancy::spec::TENANT_FILE),
        "enabled = false\n",
    )
    .unwrap();
    reload_tenants(&state).await;
    pause.go.send(()).unwrap();
    let refused = alpha.await.unwrap().unwrap_err();
    assert_eq!(refused.stable_code(), "tenant_unknown");
    assert!(state.tenants().tenant_keys("alpha").is_none());
    let ta = TenantId::parse("alpha").unwrap();
    assert_eq!(state.unscoped_audit().chain_signer_kid(&ta), None);
    // The `deny` goes with the platform's records: nothing signs alpha's chain now.
    use attenuo_audit::AuditSink as _;
    let denied = |chain: &TenantId| {
        let rows = state.stores_of(chain.clone()).audit.range(1, 1000);
        rows.unwrap()
            .iter()
            .filter(|e| e.record.tool == "admin.keys.reload" && e.record.reason == "tenant_unknown")
            .count()
    };
    let platform = crate::routes::platform_audit(&state).unwrap();
    assert_eq!((denied(&ta), denied(platform.tenant())), (0, 1));
    assert!(state.unscoped_audit().chain_head(&ta).unwrap().is_none());

    // Beta, which has keys, is removed and loaded again while its reload waits: the entry in
    // force is not the one the reload began with, so nothing is swapped.
    let before = keys_of(&state, "beta").issuer.key_id();
    let next = Issuer::generate(tenant_config(&state, "beta"));
    let pause = pause_before_keyring_lock(&state, "beta");
    let beta = spawn_reload(&state, "beta");
    pause.reached.await.unwrap();
    let saved = std::fs::read(
        f.tenants
            .join("beta")
            .join(crate::tenancy::spec::TENANT_FILE),
    )
    .unwrap();
    std::fs::remove_dir_all(f.tenants.join("beta")).unwrap();
    reload_tenants(&state).await;
    std::fs::create_dir(f.tenants.join("beta")).unwrap();
    std::fs::write(
        f.tenants
            .join("beta")
            .join(crate::tenancy::spec::TENANT_FILE),
        saved,
    )
    .unwrap();
    reload_tenants(&state).await;
    rotate_to(&f, "beta", &next);
    pause.go.send(()).unwrap();
    let refused = beta.await.unwrap().unwrap_err();
    assert_eq!(refused.stable_code(), "tenant_unknown");
    assert_eq!(keys_of(&state, "beta").issuer.key_id(), before);
}

/// The default tenant's keys reload refuses a key that is a tenant's, under the keyring lock:
/// the platform signs and verifies with none of a tenant's keys. A key of its own goes in.
#[tokio::test]
async fn the_platform_keys_reload_refuses_a_tenants_key() {
    let f = Fixture::new(&["alpha"]);
    let path = f.keys.parent().unwrap().join("attenuo.toml");
    let mut config = f.config.clone();
    config.source_path = Some(path.clone());
    let state = Arc::new(AppState::from_config_with_tenancy_for_tests(&config).unwrap());
    let before = state.tenants().default_tenant().keys().issuer.key_id();
    let write = |signing: &std::path::Path| {
        std::fs::write(
            &path,
            format!(
                "[server]\nlisten = \"127.0.0.1:0\"\npublic_url = \"{PUBLIC_URL}\"\n\
                 [issuer]\nprivate_key_pem_path = {:?}\n[audit]\ncheckpoint_every = 4\n",
                signing.display().to_string()
            ),
        )
        .unwrap();
    };
    let reload = || {
        let state = Arc::clone(&state);
        async move {
            crate::routes::keys::reload_keys(
                axum::extract::State(Arc::clone(&state)),
                crate::tenant::TenantCtx::of(Arc::clone(state.tenants().default_tenant())),
                axum::Extension(AdminIdentity::legacy()),
                crate::routes::extract::Body(axum::body::Bytes::from_static(
                    br#"{"allow_mismatch": true, "allow_drop_current": true, "allow_drop_audit_key": true}"#,
                )),
            )
            .await
        }
    };
    write(&f.key_dir("alpha").join(SIGNING_FILE));
    let refused = reload().await.unwrap_err();
    assert_eq!(refused.stable_code(), "tenant_key_shared", "{refused:?}");
    assert_eq!(
        state.tenants().default_tenant().keys().issuer.key_id(),
        before
    );

    let own = f.keys.parent().unwrap().join("platform.pem");
    let key = Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    std::fs::write(&own, key.private_key_pem()).unwrap();
    write(&own);
    let answer = reload().await.unwrap().0;
    assert_eq!(answer["signing_kid"], json!(key.key_id()));
    assert_eq!(
        state.tenants().default_tenant().keys().issuer.key_id(),
        key.key_id()
    );
}

/// The platform's keys reload is the default tenant's alone: for another tenant it answers
/// `tenant_unknown` before it reads anything, and it does so as its first step.
#[test]
fn the_platform_keys_reload_answers_tenant_unknown_for_another_tenant() {
    let other = TenantId::parse("alpha").unwrap();
    let e = crate::routes::keys::platform_tenant_only(&other).unwrap_err();
    assert_eq!(e.stable_code(), "tenant_unknown");
    crate::routes::keys::platform_tenant_only(&TenantId::default_tenant()).unwrap();
    let src = include_str!("../routes/keys.rs");
    let body = &src[src.find("pub async fn reload_keys(").unwrap()..];
    let body = &body[body.find(") -> Result<").unwrap()..];
    let first = body.lines().nth(1).unwrap().trim();
    assert_eq!(first, "platform_tenant_only(tenant.id())?;");
}

/// A retired key file whose name does not end in `.pem` is refused, and the tenant fails
/// closed; names starting with `.` are left alone.
#[test]
fn a_retired_key_file_not_named_pem_is_refused() {
    let f = Fixture::new(&["alpha", "beta"]);
    for (t, name) in [("alpha", "old.key"), ("beta", ".hidden")] {
        std::fs::create_dir_all(f.key_dir(t).join(PREVIOUS_DIR)).unwrap();
        std::fs::write(f.key_dir(t).join(PREVIOUS_DIR).join(name), b"x").unwrap();
    }
    let state = f.state();
    let entry = state.tenants().tenant_keys("alpha").unwrap();
    let err = entry.keys().unwrap_err();
    assert_eq!(err.code(), "key_file_invalid", "{err}");
    assert!(err.to_string().contains("does not end in `.pem`"), "{err}");
    keys_of(&state, "beta");
}

/// A tenant's keys reload puts a changed lifetime of its spec in force even when its keys are
/// the same: the answer and the record say `config_changed`, and the issuer in force uses the
/// lifetime of the spec in force, not the one the keys were read with.
#[tokio::test]
async fn a_keys_reload_puts_a_changed_lifetime_in_force_with_the_same_keys() {
    let f = Fixture::new(&["alpha"]);
    let state = f.state();
    let kid = keys_of(&state, "alpha").issuer.key_id();
    let before = keys_of(&state, "alpha").issuer.config().default_ttl;
    let ttl = before.whole_seconds() + 77;
    std::fs::write(
        f.tenants
            .join("alpha")
            .join(crate::tenancy::spec::TENANT_FILE),
        format!("[issuer]\ndefault_ttl_seconds = {ttl}\n"),
    )
    .unwrap();
    reload_tenants(&state).await;
    // The tenants reload keeps the keys, and with them the lifetime they were read with.
    assert_eq!(keys_of(&state, "alpha").issuer.config().default_ttl, before);
    let answer = reload_tenant_keys(&state, "alpha", AdminIdentity::legacy(), Default::default())
        .await
        .unwrap();
    assert_eq!(answer["changed"], json!(false), "{answer}");
    assert_eq!(answer["config_changed"], json!(true), "{answer}");
    let now_in_force = keys_of(&state, "alpha");
    assert_eq!(now_in_force.issuer.key_id(), kid);
    assert_eq!(
        now_in_force.issuer.config().default_ttl,
        time::Duration::seconds(ttl)
    );
    let ta = TenantId::parse("alpha").unwrap();
    let head = state.unscoped_audit().chain_head(&ta).unwrap().unwrap();
    assert_eq!(
        (head.record.tool.as_str(), head.record.decision),
        ("admin.keys.reload", Decision::Allow)
    );
    // Nothing changed since: an allow that changes nothing.
    let again = reload_tenant_keys(&state, "alpha", AdminIdentity::legacy(), Default::default())
        .await
        .unwrap();
    assert_eq!(again["config_changed"], json!(false), "{again}");
}

/// An external signer that counts what it was asked to sign.
struct Counting {
    key: aws_lc_rs::signature::Ed25519KeyPair,
    asked: std::sync::atomic::AtomicUsize,
}

impl attenuo_token::ExternalSigner for Counting {
    fn backend(&self) -> &'static str {
        "counting"
    }

    fn public_key(&self) -> [u8; 32] {
        use aws_lc_rs::signature::KeyPair as _;
        self.key.public_key().as_ref().try_into().unwrap()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, attenuo_token::SignerError> {
        self.asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Ok(self.key.sign(message).as_ref().to_vec())
    }
}

/// A tenant's keys reload that reads the same key again, with another lifetime, gives its chain
/// the signer it read: the chain does not go on signing through the object the reload replaced.
/// A tenants reload, which keeps the tenant's entry, leaves the chain the signer it has.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_keys_reload_with_the_same_key_gives_the_chain_the_new_signer() {
    use base64::Engine as _;
    let f = Fixture::new(&["alpha"]);
    let state = f.state();
    let ta = TenantId::parse("alpha").unwrap();
    // alpha's key, held by a signer outside the process, as Vault holds one.
    let pem = std::fs::read_to_string(f.key_dir("alpha").join(SIGNING_FILE)).unwrap();
    let der = base64::engine::general_purpose::STANDARD
        .decode(
            pem.lines()
                .filter(|l| !l.starts_with("-----"))
                .collect::<String>(),
        )
        .unwrap();
    let old = Arc::new(Counting {
        key: aws_lc_rs::signature::Ed25519KeyPair::from_pkcs8_maybe_unchecked(&der).unwrap(),
        asked: std::sync::atomic::AtomicUsize::new(0),
    });
    let asked = || old.asked.load(std::sync::atomic::Ordering::SeqCst);
    let (config, signer) = (tenant_config(&state, "alpha"), Arc::clone(&old));
    let issuer = Issuer::with_external_signer(config, signer).unwrap();
    let kid = keys_of(&state, "alpha").issuer.key_id();
    assert_eq!(issuer.key_id(), kid);
    let entry = state.tenants().tenant_keys("alpha").unwrap();
    let entry = Arc::new(entry.with_keys(IssuerKeys::new(issuer).unwrap()));
    let before = state.tenants().keyring();
    let mut next = (*before).clone();
    next.insert("alpha".to_owned(), entry);
    {
        let _keyring = state.tenants().lock_keyring();
        crate::tenancy::put_keyring_in_force(&state, &before, next, |_| {}, || {}).unwrap();
    }
    let lifetime = |ttl: i64| {
        std::fs::write(
            f.tenants
                .join("alpha")
                .join(crate::tenancy::spec::TENANT_FILE),
            format!("[issuer]\ndefault_ttl_seconds = {ttl}\n"),
        )
        .unwrap();
    };
    lifetime(377);
    reload_tenants(&state).await;
    let checkpoint = || {
        let audit = state.unscoped_audit();
        audit.chain_checkpoint_signed(&ta, OffsetDateTime::now_utc())
    };
    let record = || {
        let own = state.stores_of(ta.clone()).audit;
        let who = AdminIdentity::legacy();
        let r = crate::routes::admin_record(
            &who,
            "admin.test",
            Decision::Allow,
            "admin_action",
            Vec::new(),
            json!({}),
            OffsetDateTime::now_utc(),
        );
        attenuo_audit::AuditSink::append(own.as_ref(), r).unwrap();
    };
    record();
    let n = asked();
    assert_eq!(checkpoint().unwrap().kid, kid);
    assert!(
        asked() > n,
        "the chain signs through the entry's own object"
    );

    let answer = reload_tenant_keys(&state, "alpha", AdminIdentity::legacy(), Default::default())
        .await
        .unwrap();
    assert_eq!(answer["changed"], json!(false), "{answer}");
    assert_eq!(answer["config_changed"], json!(true), "{answer}");
    record();
    let n = asked();
    assert_eq!(checkpoint().unwrap().kid, kid);
    assert_eq!(asked(), n, "the chain signs through the replaced object");
}

/// A tenant's keys carry its `max_ttl_seconds` (its default when unset) from the start, and a
/// keys reload puts a changed one in force with the same keys, as it does a changed default.
#[tokio::test]
async fn a_tenant_keys_carry_its_max_ttl_and_a_reload_puts_a_changed_one_in_force() {
    let f = Fixture::new(&["alpha"]);
    let file = f
        .tenants
        .join("alpha")
        .join(crate::tenancy::spec::TENANT_FILE);
    let state = f.state();
    let keys = keys_of(&state, "alpha");
    assert_eq!(keys.max_ttl(), keys.issuer.config().default_ttl);
    let default = keys.issuer.config().default_ttl.whole_seconds();
    let kid = keys.issuer.key_id();
    let max = default + 1000;
    std::fs::write(&file, format!("[issuer]\nmax_ttl_seconds = {max}\n")).unwrap();
    reload_tenants(&state).await;
    // The tenants reload keeps the keys, and with them the cap they were read with.
    assert_eq!(keys_of(&state, "alpha").max_ttl().whole_seconds(), default);
    let answer = reload_tenant_keys(&state, "alpha", AdminIdentity::legacy(), Default::default())
        .await
        .unwrap();
    assert_eq!(answer["changed"], json!(false), "{answer}");
    assert_eq!(answer["config_changed"], json!(true), "{answer}");
    let in_force = keys_of(&state, "alpha");
    assert_eq!(in_force.issuer.key_id(), kid);
    assert_eq!(in_force.max_ttl().whole_seconds(), max);
    assert_eq!(in_force.root_ttl(None).whole_seconds(), default);
    assert_eq!(
        in_force.root_ttl(Some(u64::MAX)).whole_seconds(),
        max,
        "a request above the cap is cut down to it"
    );
    // A fresh start reads the cap from the spec too.
    let again = f.state();
    assert_eq!(keys_of(&again, "alpha").max_ttl().whole_seconds(), max);
}

/// A public key of tenant beta planted among tenant acme's retired keys: at a takeover's
/// re-read the tenant that signs with the key (beta) keeps it, and the tenant that only lists
/// it (acme) is refused it and fails closed, though acme comes first by name; logged and
/// counted.
#[tokio::test]
async fn a_planted_key_fails_the_lister_closed_not_the_tenant_that_signs_with_it() {
    let f = Fixture::new(&["acme", "beta"]);
    let state = f.state();
    let beta = keys_of(&state, "beta");
    let prev = f.key_dir("acme").join(PREVIOUS_DIR);
    std::fs::create_dir_all(&prev).unwrap();
    std::fs::write(prev.join("planted.pem"), beta.issuer.public_key_pem()).unwrap();
    crate::tenancy::key_reload::reread_for_takeover(&state)
        .await
        .unwrap();
    assert_eq!(
        keys_of(&state, "beta").issuer.key_id(),
        beta.issuer.key_id()
    );
    let acme = state.tenants().tenant_keys("acme").unwrap();
    let err = acme.keys().unwrap_err();
    assert_eq!(err.code(), "tenant_key_shared", "{err}");
    assert!(
        err.to_string()
            .contains("is the signing key of tenant `beta`"),
        "{err}"
    );
    let audit = state.unscoped_audit();
    assert_eq!(
        audit.chain_signer_kid(&TenantId::parse("acme").unwrap()),
        None
    );
    assert_eq!(
        audit.chain_signer_kid(&TenantId::parse("beta").unwrap()),
        Some(beta.issuer.key_id())
    );
    assert!(state
        .metrics
        .render()
        .contains("attenuo_tenant_keys_shared_total 1\n"));
}

/// A key that moves from one tenant to another in one change of the keyring (zeta gave it up
/// on disk, alpha took it) goes in on alpha's chain, though alpha comes first by name and the
/// store refuses a key another chain still holds: alpha's chain is set again once zeta's is.
#[tokio::test]
async fn a_key_that_moves_between_tenants_goes_in_on_the_new_owners_chain() {
    let f = Fixture::new(&["alpha", "zeta"]);
    let state = f.state();
    let zeta_old = keys_of(&state, "zeta");
    std::fs::write(
        f.key_dir("alpha").join(SIGNING_FILE),
        zeta_old.issuer.private_key_pem(),
    )
    .unwrap();
    let fresh = Issuer::generate(tenant_config(&state, "zeta"));
    std::fs::write(
        f.key_dir("zeta").join(SIGNING_FILE),
        fresh.private_key_pem(),
    )
    .unwrap();
    crate::tenancy::key_reload::reread_for_takeover(&state)
        .await
        .unwrap();
    let audit = state.unscoped_audit();
    assert_eq!(
        audit.chain_signer_kid(&TenantId::parse("alpha").unwrap()),
        Some(zeta_old.issuer.key_id())
    );
    assert_eq!(
        audit.chain_signer_kid(&TenantId::parse("zeta").unwrap()),
        Some(fresh.key_id())
    );
}

/// A hook that holds the key read of `tenant` until the test ends (the returned sender is
/// dropped) and records whether the keyring lock was held when the read began.
fn hold_key_read(
    state: &Arc<AppState>,
    tenant: &'static str,
) -> (
    std::sync::mpsc::Sender<()>,
    Arc<std::sync::Mutex<Vec<bool>>>,
) {
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let wait = std::sync::Mutex::new(wait);
    let locked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = Arc::clone(&locked);
    let weak = Arc::downgrade(state);
    let hook: crate::tenancy::TestHook = Arc::new(move |name: &str| {
        if let Some(s) = weak.upgrade() {
            seen.lock().unwrap().push(s.tenants().keyring_locked());
        }
        if name == tenant {
            let _ = wait.lock().unwrap().recv();
        }
    });
    let tenancy = state.tenancy().unwrap();
    *tenancy.before_key_read.lock().unwrap() = Some(hook);
    *tenancy.key_read_deadline.lock().unwrap() = Some(std::time::Duration::from_millis(200));
    (release, locked)
}

/// A key read that does not end within its deadline (a slow Vault) fails that tenant closed,
/// logged and counted, and the takeover's re-read goes on for the others; the keys are read
/// with the keyring lock free. A tenants reload's first load is bounded the same way.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_key_read_fails_that_tenant_closed_and_the_rest_goes_on() {
    let f = Fixture::new(&["alpha", "beta"]);
    let state = f.state();
    let beta = keys_of(&state, "beta").issuer.key_id();
    let (release, locked) = hold_key_read(&state, "alpha");
    crate::tenancy::key_reload::reread_for_takeover(&state)
        .await
        .unwrap();
    let entry = state.tenants().tenant_keys("alpha").unwrap();
    let err = entry.keys().unwrap_err();
    assert!(err.to_string().contains("not read within 200 ms"), "{err}");
    assert_eq!(keys_of(&state, "beta").issuer.key_id(), beta);
    assert_eq!(
        state
            .unscoped_audit()
            .chain_signer_kid(&TenantId::parse("alpha").unwrap()),
        None
    );
    assert_eq!(
        *locked.lock().unwrap(),
        [false, false],
        "read under the keyring lock"
    );
    assert!(state
        .metrics
        .render()
        .contains("attenuo_tenant_key_reads_late_total 1\n"));
    drop(release);

    // A tenant added: its first keys are read before the keyring lock, within the deadline.
    // Alpha, left with no keys, is read again with it, and gets them.
    f.tenant("gamma");
    let (release, locked) = hold_key_read(&state, "gamma");
    reload_tenants(&state).await;
    let entry = state.tenants().tenant_keys("gamma").unwrap();
    let err = entry.keys().unwrap_err();
    assert!(err.to_string().contains("not read within 200 ms"), "{err}");
    keys_of(&state, "alpha");
    assert_eq!(*locked.lock().unwrap(), [false, false]);
    drop(release);
}

/// Chain keys the store still refuses once every other tenant's went in (another chain holds
/// one) leave that tenant's chain with no key, failing closed, not with the keys it had, and
/// the tenant is answered as refused, to be held.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_whose_chain_keys_the_store_refuses_is_left_with_no_chain_key() {
    let f = Fixture::new(&["alpha", "beta"]);
    let state = f.state();
    let (ta, tb) = (
        TenantId::parse("alpha").unwrap(),
        TenantId::parse("beta").unwrap(),
    );
    let alpha = keys_of(&state, "alpha").issuer.key_id();
    assert!(state.unscoped_audit().chain_signer_kid(&tb).is_some());
    // beta's next keys are alpha's, which alpha's chain holds and keeps.
    let pem = std::fs::read_to_string(f.key_dir("alpha").join(SIGNING_FILE)).unwrap();
    let issuer = Issuer::from_pem(keys_of(&state, "beta").issuer.config().clone(), &pem).unwrap();
    let before = state.tenants().keyring();
    let mut next = (*before).clone();
    let entry = state.tenants().tenant_keys("beta").unwrap();
    next.insert(
        "beta".to_owned(),
        Arc::new(entry.with_keys(crate::issuer_keys::IssuerKeys::new(issuer).unwrap())),
    );
    let refused = crate::state::install_chain_keys(&state, &next, &before);
    let codes: Vec<_> = refused
        .iter()
        .map(|(n, r)| (n.as_str(), r.why.code()))
        .collect();
    assert_eq!(codes, [("beta", "tenant_key_shared")]);
    let audit = state.unscoped_audit();
    assert_eq!(audit.chain_signer_kid(&tb), None, "beta's chain kept a key");
    assert_eq!(audit.chain_trust(&tb).kids().count(), 0);
    assert_eq!(audit.chain_signer_kid(&ta), Some(alpha));
}

/// A tenant whose chain trust the store refuses (it lists a key another tenant's chain signs
/// with) signs with nothing at once, not with its new signer, while it waits for the retry:
/// that signer could be a key another chain holds under a ceiling, which a chain given its
/// keys meanwhile would then leave out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_whose_chain_trust_is_refused_signs_with_nothing_meanwhile() {
    let f = Fixture::new(&["alpha", "beta"]);
    let state = f.state();
    let tb = TenantId::parse("beta").unwrap();
    let alpha: [u8; 32] = keys_of(&state, "alpha")
        .issuer
        .detached_signer()
        .public_key()
        .try_into()
        .unwrap();
    let mut issuer = Issuer::generate(keys_of(&state, "beta").issuer.config().clone());
    issuer.trust_previous_public_key(alpha).unwrap();
    let entry = state.tenants().tenant_keys("beta").unwrap();
    let next = entry.with_keys(crate::issuer_keys::IssuerKeys::new(issuer).unwrap());
    let refused = crate::state::install_chain_keys(
        &state,
        &Keyring::from([("beta".to_owned(), Arc::new(next))]),
        &Keyring::new(),
    );
    assert_eq!(refused["beta"].why.code(), "tenant_key_shared");
    assert_eq!(state.unscoped_audit().chain_signer_kid(&tb), None);
}

/// A reconnect's hold clears the chain key of every tenant it holds, one whose keyring entry
/// already had no keys included: a chain left with a signer and a trust its tenant's keys no
/// longer back would be judged under them again at the check's next run, and would sign.
/// A held tenant with keys loses them; a tenant not held keeps its own.
#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconnects_hold_clears_the_chain_key_of_a_tenant_with_no_keys_too() {
    let f = Fixture::new(&["alpha", "beta", "gamma"]);
    let state = f.state();
    let [ta, tb, tg] = ["alpha", "beta", "gamma"].map(|t| TenantId::parse(t).unwrap());
    let gamma = keys_of(&state, "gamma").issuer.key_id();
    // alpha's entry loses its keys while its chain keeps its signer and trust.
    let mut next = (*state.tenants().keyring()).clone();
    let entry = state.tenants().tenant_keys("alpha").unwrap();
    next.insert(
        "alpha".to_owned(),
        Arc::new(entry.replaced(
            entry.issuer_url().to_owned(),
            Err(crate::tenancy::keys::KeyLoadError::Unjudged("held".into())),
        )),
    );
    state
        .tenants()
        .replace_keyring(&crate::cluster::Changing::for_tests(), Arc::new(next));
    assert!(state.unscoped_audit().chain_signer_kid(&ta).is_some());

    let held = [ta.clone(), tb.clone()]
        .into_iter()
        .map(|t| (t, "a checkpoint that does not verify".to_owned()))
        .collect();
    let s = Arc::clone(&state);
    tokio::task::spawn_blocking(move || crate::tenancy::hold_tenants(&s, held))
        .await
        .unwrap();
    let audit = state.unscoped_audit();
    for t in [&ta, &tb] {
        assert_eq!(audit.chain_signer_kid(t), None, "{t}");
        assert_eq!(audit.chain_trust(t).kids().count(), 0, "{t}");
    }
    let err = state.tenants().tenant_keys("beta").unwrap();
    assert_eq!(err.keys().unwrap_err().code(), "tenant_chain_unjudged");
    assert_eq!(keys_of(&state, "gamma").issuer.key_id(), gamma);
    assert_eq!(audit.chain_signer_kid(&tg), Some(gamma));
}

/// All of one reading of tenants' keys is bounded too ([`crate::tenancy::key_reload::KEY_READS_TOTAL`]):
/// a read still running at the bound, even inside its own deadline, fails its tenant closed,
/// logged and counted, and the takeover's re-read ends with the others in force.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_reads_of_every_tenants_key_end_at_their_bound() {
    let f = Fixture::new(&["alpha", "beta"]);
    let state = f.state();
    let beta = keys_of(&state, "beta").issuer.key_id();
    let (release, _locked) = hold_key_read(&state, "alpha");
    let tenancy = state.tenancy().unwrap();
    *tenancy.key_read_deadline.lock().unwrap() = Some(std::time::Duration::from_secs(3600));
    *tenancy.key_reads_total.lock().unwrap() = Some(std::time::Duration::from_millis(200));
    crate::tenancy::key_reload::reread_for_takeover(&state)
        .await
        .unwrap();
    let entry = state.tenants().tenant_keys("alpha").unwrap();
    let err = entry.keys().unwrap_err();
    assert!(
        err.to_string()
            .contains("not read within 200 ms, the bound of reading every tenant's key"),
        "{err}"
    );
    assert_eq!(keys_of(&state, "beta").issuer.key_id(), beta);
    assert!(state
        .metrics
        .render()
        .contains("attenuo_tenant_key_reads_late_total 1\n"));
    drop(release);
}

/// The longest a test waits for what must end by its limit.
const IN_TIME: std::time::Duration = std::time::Duration::from_secs(20);
const SHORT: std::time::Duration = std::time::Duration::from_millis(300);

/// A tenant's keys reload with no overrides, which must answer: its read has a limit.
async fn reload_in_time(
    state: &Arc<AppState>,
    tenant: &str,
) -> Result<Value, crate::error::ApiError> {
    let reload = reload_tenant_keys(state, tenant, AdminIdentity::legacy(), Default::default());
    let answer = tokio::time::timeout(IN_TIME, reload).await;
    answer.expect("a keys reload waits for a read that hangs")
}

/// A tenant's keys reload whose read hangs answers within its limit, as for a key file that
/// cannot be read: the keys in force stay, its `deny` is written, and its lock is free. What
/// the read gives later changes nothing and is not recorded; the next reload reads the files
/// again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_keys_reload_ends_by_its_limit_when_its_read_hangs() {
    let f = Fixture::new(&["alpha", "beta"]);
    let state = f.state();
    let alpha = TenantId::parse("alpha").unwrap();
    let old = keys_of(&state, "alpha").issuer.key_id();
    let next = Issuer::generate(tenant_config(&state, "alpha"));
    rotate_to(&f, "alpha", &next);
    let release = crate::tenancy::key_reload::hold_reloaded_keys(&state, &["alpha"], 1, SHORT);
    let refused = reload_in_time(&state, "alpha").await.unwrap_err();
    assert_eq!(refused.status, axum::http::StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(refused.stable_code(), "key_file_unreadable");
    let detail = &refused.detail;
    assert!(
        detail.contains("reading the key files in <keys>/alpha: not done within 0.3 s"),
        "{detail}"
    );
    assert!(detail.contains("in force are unchanged"), "{detail}");
    let entry = state.tenants().tenant_keys("alpha").unwrap();
    assert!(entry.reload.try_lock().is_ok(), "the lock is still held");
    let in_force = || {
        let audit = state.unscoped_audit();
        (
            keys_of(&state, "alpha").all_kids(),
            audit.chain_signer_kid(&alpha),
            audit.chain_head(&alpha).unwrap().map(|e| e.seq),
        )
    };
    let after = in_force();
    assert_eq!((&after.0, &after.1), (&vec![old.clone()], &Some(old)));
    let head = state.unscoped_audit().chain_head(&alpha).unwrap().unwrap();
    assert_eq!(head.record.tool, "admin.keys.reload");
    assert_eq!(head.record.decision, Decision::Deny);
    assert_eq!(head.record.reason, "key_file_unreadable");
    assert!(state
        .metrics
        .render()
        .contains("attenuo_tenant_key_reads_late_total 1\n"));

    // The read ends, with the new key in its hands.
    drop(release);
    state.reload_reads.all_ended().await;
    assert_eq!(in_force(), after, "a read nobody waited for did something");

    state.reload_reads.set_limits(&[]);
    let answer = reload_in_time(&state, "alpha").await.unwrap();
    assert_eq!(answer["signing_kid"], json!(next.key_id()), "{answer}");
    assert_eq!(keys_of(&state, "alpha").issuer.key_id(), next.key_id());
}

/// Ends a read that hangs on a FIFO at this path when dropped, for a test that fails, whose
/// thread would never end: a writer that comes and goes is the end of the file.
#[cfg(unix)]
struct EndsReads(PathBuf);

#[cfg(unix)]
impl Drop for EndsReads {
    fn drop(&mut self) {
        use std::os::unix::fs::{FileTypeExt as _, OpenOptionsExt as _};
        if std::fs::symlink_metadata(&self.0).is_ok_and(|m| m.file_type().is_fifo()) {
            let flags = rustix::fs::OFlags::NONBLOCK.bits().cast_signed();
            let mut writer = std::fs::OpenOptions::new();
            let _ = writer.write(true).custom_flags(flags).open(&self.0);
        }
    }
}

/// A FIFO that nothing writes to in the place of the tenant's `signing.pem` holds no keys reload
/// up: it is refused at once as no key file, no read of it is left behind, and the next keys
/// reload reads the key that is there by then.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fifo_in_the_place_of_a_tenants_key_is_refused_at_once() {
    let f = Fixture::new(&["alpha", "beta"]);
    let state = f.state();
    let old = keys_of(&state, "alpha").issuer.key_id();
    let next = Issuer::generate(tenant_config(&state, "alpha"));
    rotate_to(&f, "alpha", &next);
    let signing = f.key_dir("alpha").join(SIGNING_FILE);
    std::fs::remove_file(&signing).unwrap();
    crate::test_mkfifo(&signing);
    let _release = EndsReads(signing.clone());
    let refused = reload_in_time(&state, "alpha").await.unwrap_err();
    assert_eq!(refused.stable_code(), "key_file_invalid");
    assert!(
        refused.detail.contains("is not a regular file"),
        "{}",
        refused.detail
    );
    let what = crate::reload_reads::keys_of_tenant("alpha");
    assert_eq!(state.reload_reads.unended(&what), 0);
    assert_eq!(keys_of(&state, "alpha").issuer.key_id(), old);

    std::fs::remove_file(&signing).unwrap();
    std::fs::write(&signing, next.private_key_pem()).unwrap();
    let answer = reload_in_time(&state, "alpha").await.unwrap();
    assert_eq!(answer["signing_kid"], json!(next.key_id()), "{answer}");
}

/// Two reads of a tenant's keys that hang are all it gets: the next keys reload is refused at
/// once, and starts none. Another tenant's keys reload and the tenants reload, which reads the
/// same tenant's other files, are not refused for them, nor is a keys reload for the tenant's
/// files that hang.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_reads_that_hang_refuse_only_the_same_tenants_keys_reload() {
    let f = Fixture::new(&["alpha", "beta"]);
    let state = f.state();
    let release = crate::tenancy::key_reload::hold_reloaded_keys(&state, &["alpha"], 100, SHORT);
    for why in [
        "not done within 0.3 s",
        "not done within 0.3 s",
        "2 earlier reads have not ended",
    ] {
        let refused = reload_in_time(&state, "alpha").await.unwrap_err();
        assert_eq!(refused.stable_code(), "key_file_unreadable");
        assert!(refused.detail.contains(why), "{why}: {}", refused.detail);
    }
    reload_in_time(&state, "beta").await.unwrap();
    f.tenant("gamma");
    std::fs::write(
        f.tenants
            .join("alpha")
            .join(crate::tenancy::spec::TENANT_FILE),
        "display_name = \"another\"\n",
    )
    .unwrap();
    let body = reload_tenants(&state).await;
    assert_eq!(body["complete"], json!(true), "{body}");
    assert_eq!(body["changes"]["changed"], json!(["alpha"]), "{body}");
    drop(release);
    state.reload_reads.all_ended().await;

    // The reverse: alpha's files hang, as often as a reload may read them, and its keys do not.
    state.reload_reads.set_limits(&[]);
    let (end, ended) = std::sync::mpsc::channel::<()>();
    let ended = Arc::new(std::sync::Mutex::new(ended));
    let what = crate::reload_reads::of_tenant("alpha");
    for _ in 0..crate::reload_reads::MAX_UNENDED_OF_TENANT {
        let ended = Arc::clone(&ended);
        let hangs = async move {
            let _ = tokio::task::spawn_blocking(move || ended.lock().unwrap().recv()).await;
        };
        let late = state.reload_reads.within(&what, SHORT, hangs).await;
        assert!(late.is_err());
    }
    let answer = reload_in_time(&state, "alpha").await;
    drop(end);
    answer.unwrap();
}

/// Hold the first `held` reads of `tenant`'s keys until the answer is dropped, whatever they are
/// for, with 300 ms for a read of each kind; how many of its reads began.
fn hold_keys(
    state: &AppState,
    tenant: &'static str,
    held: usize,
) -> (
    std::sync::mpsc::Sender<()>,
    Arc<std::sync::atomic::AtomicUsize>,
) {
    let release = crate::tenancy::key_reload::hold_reloaded_keys(state, &[tenant], held, SHORT);
    let began = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = Arc::clone(&began);
    let tenancy = state.tenancy().unwrap();
    let mut hook = tenancy.before_key_read.lock().unwrap();
    let hold = hook.take().unwrap();
    *hook = Some(Arc::new(move |name: &str| {
        if name == tenant {
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
        hold(name);
    }));
    drop(hook);
    *tenancy.key_read_deadline.lock().unwrap() = Some(SHORT);
    (release, began)
}

fn late_key_reads(state: &AppState) -> String {
    let text = state.metrics.render();
    let mut lines = text.lines();
    let line = lines.find(|l| l.starts_with("attenuo_tenant_key_reads_late_total "));
    line.unwrap().rsplit(' ').next().unwrap().to_owned()
}

/// The keys of a tenant with none, which another tenant's keys reload reads to settle its own
/// against: two such reads that hang are all there are, and the next reload is refused at once
/// as one that could not read them. Whatever the tenants' own admins left hanging this way, or
/// with keys reloads of their own tenant, a takeover reads the same keys, and so do a tenants
/// reload and the tenant's own keys reload.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn key_reads_that_tenants_admins_left_hanging_refuse_no_takeover() {
    let f = Fixture::new(&["alpha", "beta"]);
    let own = ["alpha", "beta"].map(|t| keys_of(&f.state(), t).issuer.key_id());
    let file = f.key_dir("beta").join(SIGNING_FILE);
    let pem = std::fs::read(&file).unwrap();
    for reader in ["takeover", "tenants reload", "beta's keys reload"] {
        std::fs::write(&file, "no key").unwrap();
        let state = f.state();
        std::fs::write(&file, &pem).unwrap();
        let (of_beta, began) = hold_keys(&state, "beta", 2);
        for reads in [1, 2, 2] {
            let refused = reload_in_time(&state, "alpha").await.unwrap_err();
            assert_eq!(refused.stable_code(), "tenant_keys_unsettled");
            assert_eq!(began.load(std::sync::atomic::Ordering::SeqCst), reads);
        }
        assert_eq!(late_key_reads(&state), "3");
        let (of_alpha, _) = hold_keys(&state, "alpha", 2);
        for _ in 0..2 {
            let refused = reload_in_time(&state, "alpha").await.unwrap_err();
            assert_eq!(refused.stable_code(), "key_file_unreadable");
        }
        match reader {
            "takeover" => crate::tenancy::key_reload::reread_for_takeover(&state)
                .await
                .unwrap(),
            "tenants reload" => drop(reload_tenants(&state).await),
            _ => drop(reload_in_time(&state, "beta").await.unwrap()),
        }
        for (tenant, own) in ["alpha", "beta"].into_iter().zip(&own) {
            let kid = keys_of(&state, tenant).issuer.key_id();
            assert_eq!(kid, *own, "{tenant}, {reader}");
        }
        drop((of_alpha, of_beta));
        state.reload_reads.all_ended().await;
    }
}

/// Two reads of a new tenant's first keys that hang are all that tenants reloads start: the
/// next one answers as they did, with the tenant in `without_keys`. A takeover reads its keys
/// all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_key_reads_that_hang_are_bounded_and_refuse_no_takeover() {
    let f = Fixture::new(&["alpha"]);
    let state = f.state();
    f.tenant("beta");
    let (release, began) = hold_keys(&state, "beta", 2);
    for reads in [1, 2, 2] {
        let body = reload_tenants(&state).await;
        assert!(body["without_keys"].to_string().contains("beta"), "{body}");
        assert_eq!(began.load(std::sync::atomic::Ordering::SeqCst), reads);
    }
    assert_eq!(late_key_reads(&state), "3");
    let entry = state.tenants().tenant_keys("beta").unwrap();
    let why = entry.keys().unwrap_err().to_string();
    assert!(
        why.contains("its key was not read (2 earlier reads have not ended)"),
        "{why}"
    );
    // A takeover makes no key: beta gets one as its first reload would have made it.
    std::fs::create_dir_all(f.key_dir("beta")).unwrap();
    let key = Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    let file = f.key_dir("beta").join(SIGNING_FILE);
    crate::state::write_private_key(&file, &key.private_key_pem()).unwrap();
    crate::tenancy::key_reload::reread_for_takeover(&state)
        .await
        .unwrap();
    assert_eq!(keys_of(&state, "beta").issuer.key_id(), key.key_id());
    drop(release);
    state.reload_reads.all_ended().await;
}

/// A takeover reads the keys of the tenants whose earlier reads hang after those of the others,
/// so they do not use up the reads there may be: with room for one more of 64, the tenant whose
/// keys answer gets it and keeps its keys. One tenant's hanging reads are two at most.
#[tokio::test]
async fn a_takeover_reads_the_keys_that_hung_before_last() {
    let f = Fixture::new(&["alpha", "beta"]);
    let state = f.state();
    let beta = keys_of(&state, "beta").issuer.key_id();
    for i in 0..crate::reload_reads::MAX_UNENDED_TENANTS - 2 {
        let what = crate::reload_reads::takeover_keys_of(&format!("gone-{i}"));
        let hangs = std::future::pending::<()>();
        let no_time = std::time::Duration::ZERO;
        let late = state.reload_reads.within(&what, no_time, hangs).await;
        assert!(late.is_err());
    }
    let (release, began) = hold_keys(&state, "alpha", usize::MAX);
    for _ in 0..3 {
        crate::tenancy::key_reload::reread_for_takeover(&state)
            .await
            .unwrap();
        assert!(state
            .tenants()
            .tenant_keys("alpha")
            .unwrap()
            .keys()
            .is_err());
        assert_eq!(keys_of(&state, "beta").issuer.key_id(), beta);
        let began = began.load(std::sync::atomic::Ordering::SeqCst);
        assert!((1..=2).contains(&began), "{began}");
    }
    assert_eq!(late_key_reads(&state), "3");
    drop(release);
}

/// A tenant with no keys whose keys reload is late still has none, and nothing the read gives
/// later changes that; its `deny` goes to the platform's records, and the reload repeated once
/// the files answer gives it its keys.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_keys_reload_leaves_a_tenant_with_no_keys_without_any() {
    let f = Fixture::new(&["alpha", "beta"]);
    let own = keys_of(&f.state(), "beta").issuer.key_id();
    let file = f.key_dir("beta").join(SIGNING_FILE);
    let pem = std::fs::read(&file).unwrap();
    std::fs::write(&file, "no key").unwrap();
    let state = f.state();
    let beta = TenantId::parse("beta").unwrap();
    let has_none = || {
        let entry = state.tenants().tenant_keys("beta").unwrap();
        entry.keys().is_err() && state.unscoped_audit().chain_signer_kid(&beta).is_none()
    };
    assert!(has_none());
    std::fs::write(&file, pem).unwrap();
    let release = crate::tenancy::key_reload::hold_reloaded_keys(&state, &["beta"], 1, SHORT);
    let refused = reload_in_time(&state, "beta").await.unwrap_err();
    assert_eq!(refused.stable_code(), "key_file_unreadable");
    assert!(has_none(), "a late read gave a tenant its keys");
    let audit = state.unscoped_audit();
    assert!(audit.chain_head(&beta).unwrap().is_none());
    let records =
        crate::tenancy::admin_scope_tests::platform_records_of(&state, "admin.keys.reload");
    let reasons: Vec<_> = records.iter().map(|r| r.reason.as_str()).collect();
    assert_eq!(reasons, ["key_file_unreadable"]);
    assert_eq!(records[0].decision, attenuo_core::Decision::Deny);
    drop(release);
    state.reload_reads.all_ended().await;
    assert!(has_none(), "a read nobody waited for did something");

    state.reload_reads.set_limits(&[]);
    let answer = reload_in_time(&state, "beta").await.unwrap();
    assert_eq!(answer["previous_signing_kid"], Value::Null, "{answer}");
    assert_eq!(keys_of(&state, "beta").issuer.key_id(), own);
}

/// The re-read of every tenant's keys at a takeover takes each tenant's keys reload lock, and
/// gets it once the reload that holds it has waited its limit: the read that hangs holds the
/// takeover no longer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeovers_reread_waits_for_a_keys_reload_no_longer_than_its_limit() {
    let f = Fixture::new(&["alpha", "beta"]);
    let state = f.state();
    let own = keys_of(&state, "alpha").issuer.key_id();
    let limit = std::time::Duration::from_secs(1);
    let release = crate::tenancy::key_reload::hold_reloaded_keys(&state, &["alpha"], 1, limit);
    let reload = spawn_reload(&state, "alpha");
    let lock = Arc::clone(&state.tenants().tenant_keys("alpha").unwrap().reload);
    tokio::time::timeout(IN_TIME, async {
        while lock.try_lock().is_ok() {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the keys reload takes its lock");
    let reread = crate::tenancy::key_reload::reread_for_takeover(&state);
    tokio::time::timeout(IN_TIME, reread)
        .await
        .expect("a takeover waits for a read that hangs")
        .unwrap();
    assert!(reload.await.unwrap().is_err());
    assert_eq!(keys_of(&state, "alpha").issuer.key_id(), own);
    drop(release);
}

/// A tenant's keys reload writes its records (the `allow`, and the `deny` that follows it when
/// a check under the keyring lock refuses it) with the keyring lock free: an append can wait at
/// the tenant chain's bound, and must not hold the other changes of keys off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_keys_reload_writes_its_records_outside_the_keyring_lock() {
    let f = Fixture::new(&["alpha", "beta"]);
    let state = f.state();
    let shared = Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    rotate_to(&f, "alpha", &shared);
    rotate_to(&f, "beta", &shared);
    let locked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = Arc::clone(&locked);
    let weak = Arc::downgrade(&state);
    let hook: crate::tenancy::TestHook = Arc::new(move |_: &str| {
        if let Some(s) = weak.upgrade() {
            seen.lock().unwrap().push(s.tenants().keyring_locked());
        }
    });
    *state
        .tenancy()
        .unwrap()
        .before_tenant_record
        .lock()
        .unwrap() = Some(hook);
    let pause = pause_before_keyring_lock(&state, "alpha");
    let alpha = spawn_reload(&state, "alpha");
    pause.reached.await.unwrap();
    reload_tenant_keys(&state, "beta", AdminIdentity::legacy(), Default::default())
        .await
        .unwrap();
    pause.go.send(()).unwrap();
    let refused = alpha.await.unwrap().unwrap_err();
    assert_eq!(refused.stable_code(), "tenant_key_shared");
    // beta's allow, alpha's allow, alpha's deny.
    assert_eq!(*locked.lock().unwrap(), [false, false, false]);
    let ta = TenantId::parse("alpha").unwrap();
    let head = state.unscoped_audit().chain_head(&ta).unwrap().unwrap();
    assert_eq!(head.record.reason, "tenant_key_shared");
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
        use aws_lc_rs::signature::KeyPair as _;
        use base64::Engine as _;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let issuer = format!("http://{}", listener.local_addr().unwrap());
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let pkcs8 = aws_lc_rs::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let pair = aws_lc_rs::signature::Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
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
            id_token_required_claims: Vec::new(),
            user_key_claim: None,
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

fn claim(name: &str, signing: &str, retired: &[&str]) -> crate::tenancy::keys::Claim {
    crate::tenancy::keys::Claim {
        name: name.into(),
        signing: signing.into(),
        kids: std::iter::once(signing)
            .chain(retired.iter().copied())
            .map(str::to_owned)
            .collect(),
    }
}

/// The rule for a `kid` two tenants claim needs no history: the one tenant that signs with
/// it keeps it and every tenant that only lists it is refused; with no signer, or two, every
/// claimant is refused. The answer is the same whatever the order of the claims, and a
/// tenant that only lists another's signing key refuses itself, never the signer.
#[test]
fn a_contested_kid_goes_to_its_one_signer_whatever_the_order() {
    use crate::tenancy::keys::contest;
    let refused = |claims: &[crate::tenancy::keys::Claim]| -> Vec<(String, String)> {
        let mut all = Vec::new();
        let mut claims = claims.to_vec();
        for _ in 0..claims.len() {
            claims.rotate_left(1);
            let mut back = claims.clone();
            back.reverse();
            let one: Vec<(String, String)> = contest(&claims)
                .into_iter()
                .map(|(n, e)| (n, e.to_string()))
                .collect();
            let other: Vec<(String, String)> = contest(&back)
                .into_iter()
                .map(|(n, e)| (n, e.to_string()))
                .collect();
            assert_eq!(one, other);
            all.push(one);
        }
        all.dedup();
        assert_eq!(all.len(), 1, "{all:?}");
        all.pop().unwrap()
    };
    // A lister before the signer by name, and one after it.
    let out = refused(&[
        claim("acme", "ka", &["kb"]),
        claim("beta", "kb", &[]),
        claim("zeta", "kz", &["kb"]),
    ]);
    let names: Vec<&str> = out.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, ["acme", "zeta"]);
    assert!(out[0].1.contains("signing key of tenant `beta`"), "{out:?}");
    // A retired key two tenants list, and no tenant signs with: both refused.
    let out = refused(&[claim("acme", "ka", &["kx"]), claim("beta", "kb", &["kx"])]);
    assert_eq!(out.len(), 2, "{out:?}");
    assert!(out[1].1.contains("no tenant signs with it"), "{out:?}");
    // Two tenants signing with one key: both refused.
    let out = refused(&[claim("acme", "kx", &[]), claim("beta", "kx", &[])]);
    assert_eq!(out.len(), 2, "{out:?}");
    // Nothing shared: nothing refused.
    assert!(refused(&[claim("acme", "ka", &["k0"]), claim("beta", "kb", &["k1"])]).is_empty());
}

/// Two tenants with the same files (the same agent id, secret holder name, upstream name and
/// policy), each with its own key file.
fn same_tenants(f: &Fixture, names: &[&str]) {
    let text = format!(
        "display_name = \"Same\"\n\
         [[agents]]\nid = \"coder\"\nsecret_sha256 = \"{}\"\n\
         [[upstreams]]\nname = \"github\"\nurl = \"https://mcp.example.com/github\"\n",
        "ab".repeat(32)
    );
    for n in names {
        let dir = f.tenants.join(n);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(crate::tenancy::spec::TENANT_FILE), &text).unwrap();
    }
}

fn plant(f: &Fixture, tenant: &str, file: &str, key: &Issuer) {
    let prev = f.key_dir(tenant).join(PREVIOUS_DIR);
    std::fs::create_dir_all(&prev).unwrap();
    std::fs::write(prev.join(file), key.public_key_pem()).unwrap();
}

/// A real start settles a `kid`
/// two tenants claim by the same rule as a reload and a takeover: the tenant that signs with
/// it keeps it and the tenant that lists it among its retired keys fails closed, though it
/// comes first by name; logged and counted. A start again gives the same. A retired key two
/// tenants list refuses both.
#[test]
fn a_real_start_gives_a_contested_key_to_the_tenant_that_signs_with_it() {
    let f = Fixture::new(&[]);
    same_tenants(&f, &["acme", "zeta"]);
    let platform = crate::state::issuer_config(&f.config).unwrap();
    let (ka, kz) = (
        Issuer::generate(platform.clone()),
        Issuer::generate(platform.clone()),
    );
    for (t, k) in [("acme", &ka), ("zeta", &kz)] {
        std::fs::create_dir_all(f.key_dir(t)).unwrap();
        std::fs::write(f.key_dir(t).join(SIGNING_FILE), k.private_key_pem()).unwrap();
    }
    plant(&f, "acme", "planted.pem", &kz);
    for _ in 0..2 {
        let state = start_enabled(f.keys.parent().unwrap(), &f.config).unwrap();
        assert_eq!(keys_of(&state, "zeta").issuer.key_id(), kz.key_id());
        let entry = state.tenants().tenant_keys("acme").unwrap();
        let err = entry.keys().unwrap_err();
        assert_eq!(err.code(), "tenant_key_shared", "{err}");
        assert!(
            err.to_string()
                .contains("is the signing key of tenant `zeta`"),
            "{err}"
        );
        let audit = state.unscoped_audit();
        assert_eq!(
            audit.chain_signer_kid(&TenantId::parse("acme").unwrap()),
            None
        );
        assert_eq!(
            audit.chain_signer_kid(&TenantId::parse("zeta").unwrap()),
            Some(kz.key_id())
        );
        assert!(state
            .metrics
            .render()
            .contains("attenuo_tenant_keys_shared_total 1\n"));
    }

    // A retired key both list, which no tenant signs with: both refused.
    std::fs::remove_file(f.key_dir("acme").join(PREVIOUS_DIR).join("planted.pem")).unwrap();
    let kx = Issuer::generate(platform);
    plant(&f, "acme", "x.pem", &kx);
    plant(&f, "zeta", "x.pem", &kx);
    let state = start_enabled(f.keys.parent().unwrap(), &f.config).unwrap();
    for t in ["acme", "zeta"] {
        let entry = state.tenants().tenant_keys(t).unwrap();
        let err = entry.keys().unwrap_err();
        assert_eq!(err.code(), "tenant_key_shared", "{err}");
        assert!(err.to_string().contains("no tenant signs with it"), "{err}");
    }
}

/// A tenant's keys reload that puts in force a signing key another tenant lists among its
/// retired keys takes the `kid` from the lister, which fails closed (its chain has no key);
/// the lister cannot take it back with its own reload. Two tenants with the same files.
#[tokio::test]
async fn a_keys_reload_takes_its_signing_key_from_a_tenant_that_lists_it() {
    let f = Fixture::new(&[]);
    same_tenants(&f, &["acme", "zeta"]);
    let state = f.state();
    let kn = Issuer::generate(tenant_config(&state, "zeta"));
    plant(&f, "acme", "listed.pem", &kn);
    reload_tenant_keys(&state, "acme", AdminIdentity::legacy(), Default::default())
        .await
        .unwrap();
    assert!(kids_of(&keys_of(&state, "acme")).contains(&kn.key_id()));

    rotate_to(&f, "zeta", &kn);
    reload_tenant_keys(&state, "zeta", AdminIdentity::legacy(), Default::default())
        .await
        .unwrap();
    assert_eq!(keys_of(&state, "zeta").issuer.key_id(), kn.key_id());
    let entry = state.tenants().tenant_keys("acme").unwrap();
    let err = entry.keys().unwrap_err();
    assert_eq!(err.code(), "tenant_key_shared", "{err}");
    let audit = state.unscoped_audit();
    assert_eq!(
        audit.chain_signer_kid(&TenantId::parse("acme").unwrap()),
        None
    );
    assert_eq!(
        audit.chain_signer_kid(&TenantId::parse("zeta").unwrap()),
        Some(kn.key_id())
    );
    // acme's own keys reload, with the key still listed, is refused it.
    let e = reload_tenant_keys(&state, "acme", AdminIdentity::legacy(), Default::default())
        .await
        .unwrap_err();
    assert_eq!(e.stable_code(), "tenant_key_shared", "{e:?}");
    assert_eq!(keys_of(&state, "zeta").issuer.key_id(), kn.key_id());
}

/// Who has which keys: each tenant's signing `kid` or the code of its refusal, and its chain's
/// signer.
fn keys_state(
    state: &AppState,
    names: &[&str],
) -> Vec<(String, Result<String, String>, Option<String>)> {
    names
        .iter()
        .map(|n| {
            let keys = state
                .tenants()
                .tenant_keys(n)
                .map(|e| {
                    e.keys()
                        .map(|k| k.issuer.key_id())
                        .map_err(|e| e.code().to_owned())
                })
                .unwrap_or_else(|| Err("none".into()));
            let signer = state
                .unscoped_audit()
                .chain_signer_kid(&TenantId::parse(n).unwrap());
            ((*n).to_owned(), keys, signer)
        })
        .collect()
}

/// acme signs ka; zeta lists ka among its retired keys (the platform's mistake), so zeta has
/// no keys; then acme's rotation is put on disk (k2 signs, ka retired). Answers the fixture,
/// ka and k2.
fn rotation_against_a_keyless_lister() -> (Fixture, Issuer, Issuer) {
    let f = Fixture::new(&[]);
    same_tenants(&f, &["acme", "zeta"]);
    let platform = crate::state::issuer_config(&f.config).unwrap();
    let ka = Issuer::generate(platform.clone());
    std::fs::create_dir_all(f.key_dir("acme")).unwrap();
    std::fs::write(f.key_dir("acme").join(SIGNING_FILE), ka.private_key_pem()).unwrap();
    plant(&f, "zeta", "listed.pem", &ka);
    let k2 = Issuer::generate(platform);
    (f, ka, k2)
}

/// A tenant's keys reload contests over the keys of every registered tenant, those with none
/// in force included, as a tenants reload, a takeover and a start do: acme's rotation, which
/// would leave ka listed by acme and by the keyless zeta with no tenant signing it, is refused
/// (`tenant_key_shared`), and acme keeps what it has in force. The answer names no other
/// tenant. A keys reload then a tenants reload ends as the reverse order does. A restart
/// reads acme's files as they are: with the refused rotation still on disk both are refused
/// (no tenant signs ka); with acme's files as in force, the same state as before it.
#[tokio::test]
async fn a_keys_reload_contests_over_the_keyless_tenants_as_every_other_path_does() {
    let names = ["acme", "zeta"];
    // Each order ends where it began: acme with ka in force, zeta refused.
    for keys_reload_first in [true, false] {
        let (f, ka, k2) = rotation_against_a_keyless_lister();
        let state = f.state();
        assert_eq!(keys_of(&state, "acme").issuer.key_id(), ka.key_id());
        let before = keys_state(&state, &names);
        assert_eq!(before[1].1, Err("tenant_key_shared".into()), "{before:?}");
        rotate_to(&f, "acme", &k2);
        let keys_reload = || async {
            let e = reload_tenant_keys(&state, "acme", AdminIdentity::legacy(), Default::default())
                .await
                .unwrap_err();
            assert_eq!(e.stable_code(), "tenant_key_shared", "{e:?}");
            let text = format!("{e:?}");
            assert!(!text.contains("zeta"), "{text}");
            assert!(text.contains("another tenant"), "{text}");
        };
        if keys_reload_first {
            keys_reload().await;
            reload_tenants(&state).await;
        } else {
            reload_tenants(&state).await;
            keys_reload().await;
        }
        let end = keys_state(&state, &names);
        assert_eq!(end, before, "acme keeps what it has in force");

        // A restart, through the real start: acme's files still hold the refused rotation.
        drop(state);
        let restarted = start_enabled(f.keys.parent().unwrap(), &f.config).unwrap();
        let both = keys_state(&restarted, &names);
        assert_eq!(both[0].1, Err("tenant_key_shared".into()), "{both:?}");
        assert_eq!(both[1].1, Err("tenant_key_shared".into()), "{both:?}");
        drop(restarted);
        // acme's files as in force again: the state before the rotation.
        std::fs::remove_dir_all(f.key_dir("acme").join(PREVIOUS_DIR)).unwrap();
        std::fs::write(f.key_dir("acme").join(SIGNING_FILE), ka.private_key_pem()).unwrap();
        let restarted = start_enabled(f.keys.parent().unwrap(), &f.config).unwrap();
        assert_eq!(keys_state(&restarted, &names), before);
    }
}

/// A tenant's keys reload changes only that tenant and the tenants that lose a key to it.
/// cret signs kc and lists k among its retired keys; bkey has no keys (its key file is not a
/// key) and its files are then made to sign k, with no tenants reload. acme then reloads a key
/// that has nothing to do with k: it gets it, cret keeps its keys and bkey gains none, though
/// the claims of the reload hold k signed by bkey and listed by cret. The next tenants reload,
/// which reads every tenant's files, settles k: bkey signs it and cret loses its keys.
#[tokio::test]
async fn a_keys_reload_takes_no_keys_from_a_tenant_it_takes_no_key_from() {
    let f = Fixture::new(&[]);
    same_tenants(&f, &["acme", "bkey", "cret"]);
    let platform = crate::state::issuer_config(&f.config).unwrap();
    let key = || Issuer::generate(platform.clone());
    let (ka, kc, k, k2) = (key(), key(), key(), key());
    for (tenant, signs) in [("acme", &ka), ("cret", &kc)] {
        std::fs::create_dir_all(f.key_dir(tenant)).unwrap();
        std::fs::write(
            f.key_dir(tenant).join(SIGNING_FILE),
            signs.private_key_pem(),
        )
        .unwrap();
    }
    plant(&f, "cret", "k.pem", &k);
    std::fs::create_dir_all(f.key_dir("bkey")).unwrap();
    std::fs::write(f.key_dir("bkey").join(SIGNING_FILE), b"not a key").unwrap();
    let state = f.state();
    let names = ["acme", "bkey", "cret"];
    let before = keys_state(&state, &names);
    assert_eq!(before[0].1, Ok(ka.key_id()), "{before:?}");
    assert!(before[1].1.is_err(), "{before:?}");
    assert_eq!(before[2].1, Ok(kc.key_id()), "{before:?}");
    std::fs::write(f.key_dir("bkey").join(SIGNING_FILE), k.private_key_pem()).unwrap();

    rotate_to(&f, "acme", &k2);
    reload_tenant_keys(&state, "acme", AdminIdentity::legacy(), Default::default())
        .await
        .unwrap();
    let end = keys_state(&state, &names);
    assert_eq!(end[0].1, Ok(k2.key_id()), "{end:?}");
    assert_eq!(end[1], before[1], "bkey gains nothing");
    assert_eq!(end[2], before[2], "cret keeps its keys");

    reload_tenants(&state).await;
    let settled = keys_state(&state, &names);
    assert_eq!(settled[0].1, Ok(k2.key_id()), "{settled:?}");
    assert_eq!(settled[1].1, Ok(k.key_id()), "{settled:?}");
    assert_eq!(settled[2].1, Err("tenant_key_shared".into()), "{settled:?}");
}

/// acme signs ka; zeta has no keys (its key file holds no key). Answers the fixture, its
/// state and ka.
fn acme_and_a_keyless_zeta() -> (Fixture, Arc<AppState>, Issuer) {
    let f = Fixture::new(&[]);
    same_tenants(&f, &["acme", "zeta"]);
    let ka = Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    std::fs::create_dir_all(f.key_dir("acme")).unwrap();
    std::fs::write(f.key_dir("acme").join(SIGNING_FILE), ka.private_key_pem()).unwrap();
    std::fs::create_dir_all(f.key_dir("zeta")).unwrap();
    std::fs::write(f.key_dir("zeta").join(SIGNING_FILE), b"not a key").unwrap();
    let state = f.state();
    assert!(state
        .tenants()
        .tenant_keys("zeta")
        .is_some_and(|e| e.keys().is_err()));
    (f, state, ka)
}

/// A tenant's keys reload refused for a `kid` it lists that another tenant signs with names
/// that `kid`, not one of its keys a keyless tenant lists: acme signs ky and lists kz; beta,
/// with no keys, lists ky; zeta signs kz. The answer names kz.
#[tokio::test]
async fn a_keys_reload_refused_for_a_contested_kid_names_that_kid() {
    let f = Fixture::new(&[]);
    same_tenants(&f, &["acme", "beta", "zeta"]);
    let platform = crate::state::issuer_config(&f.config).unwrap();
    let ka = Issuer::generate(platform.clone());
    // ky before kz in `kid` order, so a refusal that named the first `kid` acme shares with
    // anyone would name ky.
    let (ky, kz) = loop {
        let (y, z) = (
            Issuer::generate(platform.clone()),
            Issuer::generate(platform.clone()),
        );
        if y.key_id() < z.key_id() {
            break (y, z);
        }
    };
    for (t, k) in [("acme", &ka), ("zeta", &kz)] {
        std::fs::create_dir_all(f.key_dir(t)).unwrap();
        std::fs::write(f.key_dir(t).join(SIGNING_FILE), k.private_key_pem()).unwrap();
    }
    std::fs::create_dir_all(f.key_dir("beta")).unwrap();
    std::fs::write(f.key_dir("beta").join(SIGNING_FILE), b"not a key").unwrap();
    let state = f.state();
    assert!(state
        .tenants()
        .tenant_keys("beta")
        .is_some_and(|e| e.keys().is_err()));
    std::fs::remove_file(f.key_dir("beta").join(SIGNING_FILE)).unwrap();
    plant(&f, "beta", "y.pem", &ky);
    rotate_to(&f, "acme", &ky);
    plant(&f, "acme", "z.pem", &kz);
    let e = reload_tenant_keys(&state, "acme", AdminIdentity::legacy(), Default::default())
        .await
        .unwrap_err();
    assert_eq!(e.stable_code(), "tenant_key_shared", "{e:?}");
    let text = format!("{e:?}");
    assert!(text.contains(&format!("`{}`", kz.key_id())), "{text}");
    assert!(!text.contains(&ky.key_id()), "{text}");
    assert_eq!(keys_of(&state, "acme").issuer.key_id(), ka.key_id());
    assert_eq!(keys_of(&state, "zeta").issuer.key_id(), kz.key_id());
}

/// A tenant's keys reload claims for a keyless tenant what a tenants reload would read: zeta
/// has only retired keys on disk now (a tenants reload would make it a signing key and claim
/// them), among them kx, which acme's rotation lists too with no tenant signing it. acme's
/// reload is refused, as the next tenants reload would refuse both; no key file is made for
/// zeta.
#[tokio::test]
async fn a_keys_reload_claims_a_keyless_tenants_retired_keys_as_a_tenants_reload_would() {
    let (f, state, ka) = acme_and_a_keyless_zeta();
    let platform = crate::state::issuer_config(&f.config).unwrap();
    let (k2, kx) = (
        Issuer::generate(platform.clone()),
        Issuer::generate(platform),
    );
    std::fs::remove_file(f.key_dir("zeta").join(SIGNING_FILE)).unwrap();
    plant(&f, "zeta", "x.pem", &kx);
    rotate_to(&f, "acme", &k2);
    plant(&f, "acme", "x.pem", &kx);
    let e = reload_tenant_keys(&state, "acme", AdminIdentity::legacy(), Default::default())
        .await
        .unwrap_err();
    assert_eq!(e.stable_code(), "tenant_key_shared", "{e:?}");
    assert_eq!(keys_of(&state, "acme").issuer.key_id(), ka.key_id());
    assert!(!f.key_dir("zeta").join(SIGNING_FILE).exists());
}

/// A keys reload that cannot read a keyless tenant's key in time (a slow Vault) is refused
/// for now (`tenant_keys_unsettled`), not settled without that tenant's claim, which a
/// tenants reload might read; the answer does not name the other tenant. Once the read is in
/// time again, the reload goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_keys_reload_is_refused_while_a_keyless_tenants_key_is_late() {
    let (f, state, ka) = acme_and_a_keyless_zeta();
    let platform = crate::state::issuer_config(&f.config).unwrap();
    let (k2, kz) = (
        Issuer::generate(platform.clone()),
        Issuer::generate(platform),
    );
    std::fs::write(f.key_dir("zeta").join(SIGNING_FILE), kz.private_key_pem()).unwrap();
    rotate_to(&f, "acme", &k2);
    let (release, _) = hold_key_read(&state, "zeta");
    let e = reload_tenant_keys(&state, "acme", AdminIdentity::legacy(), Default::default())
        .await
        .unwrap_err();
    assert_eq!(e.stable_code(), "tenant_keys_unsettled", "{e:?}");
    assert!(!format!("{e:?}").contains("zeta"), "{e:?}");
    assert_eq!(keys_of(&state, "acme").issuer.key_id(), ka.key_id());
    drop(release);
    *state.tenancy().unwrap().before_key_read.lock().unwrap() = None;
    let answer = reload_tenant_keys(&state, "acme", AdminIdentity::legacy(), Default::default())
        .await
        .unwrap();
    assert_eq!(answer["signing_kid"], json!(k2.key_id()));
}

/// A tenant a tenants reload keeps can lose its keys there: acme signs ka and lists kr among
/// its retired keys, and the platform puts kr's private key in a new tenant's place. The new
/// tenant signs kr, so it gets it, and acme, which only lists it, is refused and loses all its
/// keys, not only kr: its chain is signed by nothing.
#[tokio::test]
async fn a_tenants_reload_takes_its_keys_from_a_kept_tenant_that_only_lists_a_newcomers_key() {
    let f = Fixture::new(&[]);
    same_tenants(&f, &["acme"]);
    let platform = crate::state::issuer_config(&f.config).unwrap();
    let (ka, kr) = (
        Issuer::generate(platform.clone()),
        Issuer::generate(platform),
    );
    std::fs::create_dir_all(f.key_dir("acme").join(PREVIOUS_DIR)).unwrap();
    std::fs::write(f.key_dir("acme").join(SIGNING_FILE), ka.private_key_pem()).unwrap();
    std::fs::write(
        f.key_dir("acme").join(PREVIOUS_DIR).join("r.pem"),
        kr.private_key_pem(),
    )
    .unwrap();
    let state = f.state();
    let kept = state.tenants().tenant_keys("acme").unwrap();
    assert!(kids_of(&kept.keys().unwrap()).contains(&kr.key_id()));
    same_tenants(&f, &["copy"]);
    std::fs::create_dir_all(f.key_dir("copy")).unwrap();
    std::fs::write(f.key_dir("copy").join(SIGNING_FILE), kr.private_key_pem()).unwrap();
    reload_tenants(&state).await;
    let end = keys_state(&state, &["acme", "copy"]);
    assert_eq!(end[0].1, Err("tenant_key_shared".into()), "{end:?}");
    assert_eq!(end[0].2, None, "{end:?}");
    assert_eq!(end[1].1, Ok(kr.key_id()), "{end:?}");
    assert_eq!(end[1].2, Some(kr.key_id()), "{end:?}");
    // The entry kept its reload lock: it was replaced, not made anew.
    let now = state.tenants().tenant_keys("acme").unwrap();
    assert!(Arc::ptr_eq(&now.reload, &kept.reload));
}

/// The full rollback check judges every tenant loaded from the files, the disabled ones
/// included: a disabled tenant's chain still exists, and is checked within the database and
/// logged and counted against the sink, though it has no keys.
#[cfg(feature = "postgres")]
#[test]
fn the_registered_tenants_include_the_disabled_ones() {
    let f = Fixture::new(&["alpha", "beta"]);
    std::fs::write(
        f.tenants
            .join("beta")
            .join(crate::tenancy::spec::TENANT_FILE),
        "enabled = false\n",
    )
    .unwrap();
    let state = f.state();
    let now = state.tenants().registered_check();
    let names: Vec<String> = now().iter().map(|t| t.as_str().to_owned()).collect();
    assert_eq!(names, ["alpha", "beta"]);
    assert!(state.tenants().tenant_keys("beta").is_none());
}

/// A start on a SQLite store of the fixture's own, enabled for tenancy
/// by the command before the first start (a start with tenancy on refuses a store that is not).
fn start_enabled(root: &std::path::Path, config: &Config) -> anyhow::Result<AppState> {
    let mut config = config.clone();
    let dir = root.join("store");
    if dir.exists() {
        config.audit.sqlite_path = dir.join("audit.db").to_string_lossy().into_owned();
    } else {
        std::fs::create_dir(&dir).unwrap();
        crate::tenancy::platform::platform_tests::pending_sqlite_for_tests(&mut config, &dir);
    }
    AppState::from_config(&config)
}

/// The platform key's directory is made with its missing parents, each mode 0700, and each
/// new directory's entry is synced into its parent; a directory already there is not made or
/// synced again.
#[cfg(unix)]
#[test]
fn the_platform_key_directory_is_made_private_and_synced() {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    let dir = root.join("a/b/platform");
    let _ = synced::take();
    make_key_dir(&dir).unwrap();
    assert_eq!(
        synced::take(),
        [root.clone(), root.join("a"), root.join("a/b")],
        "each new directory is synced into its parent, from the top down"
    );
    for d in [root.join("a"), root.join("a/b"), dir.clone()] {
        let mode = std::fs::metadata(&d).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "{}", d.display());
    }
    make_key_dir(&dir).unwrap();
    assert!(synced::take().is_empty(), "nothing made, nothing synced");
}

/// A platform key directory is refused when it is not a directory, owned by an account that
/// is neither the server's nor root, or writable by its group or others; reading by them is
/// allowed. A symbolic link is followed when the directory that holds it is one no other
/// account may change.
#[cfg(unix)]
#[test]
fn a_platform_key_directory_others_may_change_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let me = rustix::process::geteuid().as_raw();
    let other = me.wrapping_add(1).max(1);
    for ok in [0o40700, 0o40750, 0o40755, 0o40500, 0o42755] {
        assert_eq!(dir_refusal(true, me, ok, me), None, "{ok:o}");
        assert_eq!(dir_refusal(true, 0, ok, me), None, "root owns it: {ok:o}");
    }
    assert_eq!(
        dir_refusal(false, me, 0o100600, me),
        Some("is not a directory")
    );
    assert_eq!(
        dir_refusal(true, other, 0o40700, me),
        if other == 0 {
            None
        } else {
            Some("is owned by neither the server's user nor root")
        }
    );
    for open in [0o40720, 0o40702, 0o40775, 0o40757, 0o41777] {
        assert!(dir_refusal(true, me, open, me).is_some(), "{open:o}");
    }
    // The directory that holds a link.
    assert_eq!(link_dir_refusal(me, 0o40755, me, me), None);
    assert_eq!(
        link_dir_refusal(0, 0o41777, 0, me),
        None,
        "sticky, link root's"
    );
    assert_eq!(
        link_dir_refusal(me, 0o41777, me, me),
        None,
        "sticky, link the server's"
    );
    if other != 0 && me != other {
        assert!(
            link_dir_refusal(0, 0o41777, other, me).is_some(),
            "sticky, link another's"
        );
        assert!(
            link_dir_refusal(other, 0o40755, me, me).is_some(),
            "another's directory"
        );
    }
    assert!(
        link_dir_refusal(me, 0o40777, me, me).is_some(),
        "writable, no sticky bit"
    );
    assert!(
        link_dir_refusal(me, 0o40775, me, me).is_some(),
        "group writable"
    );
    // The same on the file system.
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let private = root.join("private");
    make_key_dir(&private).unwrap();
    check_key_dir(&private).unwrap();
    let link = root.join("link");
    std::os::unix::fs::symlink(&private, &link).unwrap();
    let found = check_key_dir(&link).unwrap().id();
    assert_eq!(
        found,
        check_key_dir(&private).unwrap().id(),
        "the link names the same"
    );
    make_key_dir(&link).unwrap();
    let refused = |d: &std::path::Path| check_key_dir(d).unwrap_err().to_string();
    let file = root.join("file");
    std::fs::write(&file, "").unwrap();
    assert_eq!(refused(&file), "is not a directory");
    let open = root.join("open");
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o770)).unwrap();
    assert!(refused(&open).contains("group or others"));
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).unwrap();
    check_key_dir(&open).unwrap();
    // A link in a directory anyone may change, without the sticky bit.
    let shared = root.join("shared");
    std::fs::create_dir(&shared).unwrap();
    std::os::unix::fs::symlink(&private, shared.join("platform")).unwrap();
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o777)).unwrap();
    assert!(refused(&shared.join("platform")).contains("symbolic link in a directory"));
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o1777)).unwrap();
    check_key_dir(&shared.join("platform")).unwrap();
    // The path that came to name another directory after the check.
    let moved = root.join("moved");
    make_key_dir(&moved).unwrap();
    let before = check_key_dir(&link).unwrap().id();
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(&moved, &link).unwrap();
    assert!(same_key_dir(&link, before)
        .unwrap_err()
        .to_string()
        .contains("changed while"));
    // Another owner, where this process may give a directory away.
    if me == 0 {
        let theirs = root.join("theirs");
        make_key_dir(&theirs).unwrap();
        std::os::unix::fs::chown(&theirs, Some(1), None).unwrap();
        assert_eq!(
            refused(&theirs),
            "is owned by neither the server's user nor root"
        );
    }
}

/// The platform key files read through the checked directory, or why they are refused.
#[cfg(unix)]
fn platform_read(dir: &std::path::Path) -> Result<(String, Vec<String>), String> {
    let opened = check_key_dir(dir).map_err(|e| e.to_string())?;
    let (_, signing) = read_signing(&opened, dir)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "no signing key file".to_owned())?;
    let previous = read_previous(&opened, dir).map_err(|e| e.to_string())?;
    let name = |p: &std::path::Path| p.file_name().unwrap().to_string_lossy().into_owned();
    Ok((
        signing.to_string(),
        previous.iter().map(|(p, _)| name(p)).collect(),
    ))
}

/// A private platform key directory, with a signing key file and one retired key file, all
/// as the server makes them; the texts stand for keys, as the read does not parse them.
#[cfg(unix)]
fn platform_tree() -> (tempfile::TempDir, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
    let dir = root.join("platform");
    make_key_dir(&dir).unwrap();
    std::fs::write(dir.join(SIGNING_FILE), "signing").unwrap();
    std::fs::create_dir(dir.join(PREVIOUS_DIR)).unwrap();
    std::fs::write(dir.join(PREVIOUS_DIR).join("old.pem"), "old").unwrap();
    for f in [
        dir.join(SIGNING_FILE),
        dir.join(PREVIOUS_DIR).join("old.pem"),
    ] {
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    std::fs::set_permissions(
        dir.join(PREVIOUS_DIR),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    (tmp, dir)
}

/// `previous/` is held to the platform key directory's rule, and each key file, the signing
/// key's and each retired key's, must be a regular file no account but the server's and
/// root's may change.
#[cfg(unix)]
#[test]
fn a_platform_key_file_or_retired_keys_directory_others_may_change_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let me = rustix::process::geteuid().as_raw();
    let set = |p: &std::path::Path, mode: u32| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap()
    };
    let (_tmp, dir) = platform_tree();
    assert_eq!(
        platform_read(&dir).unwrap(),
        ("signing".to_owned(), vec!["old.pem".to_owned()])
    );
    // Read by group and others is allowed, as for the directory.
    set(&dir.join(SIGNING_FILE), 0o644);
    set(&dir.join(PREVIOUS_DIR), 0o755);
    platform_read(&dir).unwrap();
    // The rule as a function.
    for ok in [0o100600, 0o100400, 0o100640, 0o100644] {
        assert_eq!(file_refusal(true, me, ok, me), None, "{ok:o}");
        assert_eq!(file_refusal(true, 0, ok, me), None, "root's: {ok:o}");
    }
    for open in [0o100620, 0o100602, 0o100666] {
        assert!(file_refusal(true, me, open, me).is_some(), "{open:o}");
    }
    assert_eq!(
        file_refusal(false, me, 0o40700, me),
        Some("is not a regular file")
    );
    let other = me.wrapping_add(1).max(1);
    if other != 0 {
        assert_eq!(
            file_refusal(true, other, 0o100600, me),
            Some("is owned by neither the server's user nor root")
        );
    }
    // The signing key file, writable by its group, then by others.
    for open in [0o620, 0o602] {
        set(&dir.join(SIGNING_FILE), open);
        let e = platform_read(&dir).unwrap_err();
        assert!(
            e.contains("signing.pem") && e.contains("group or others"),
            "{e}"
        );
    }
    set(&dir.join(SIGNING_FILE), 0o600);
    // A retired key file, writable by its group.
    let old = dir.join(PREVIOUS_DIR).join("old.pem");
    set(&old, 0o660);
    let e = platform_read(&dir).unwrap_err();
    assert!(
        e.contains("old.pem") && e.contains("group or others"),
        "{e}"
    );
    set(&old, 0o600);
    // `previous/` writable by its group, then by others, sticky bit or not.
    for open in [0o770, 0o707, 0o1777] {
        set(&dir.join(PREVIOUS_DIR), open);
        let e = platform_read(&dir).unwrap_err();
        assert!(
            e.contains("previous") && e.contains("group or others"),
            "{e}"
        );
    }
    set(&dir.join(PREVIOUS_DIR), 0o700);
    platform_read(&dir).unwrap();
    // Not a regular file in the signing key's place, nor a directory in `previous/`'s.
    std::fs::remove_file(dir.join(SIGNING_FILE)).unwrap();
    std::fs::create_dir(dir.join(SIGNING_FILE)).unwrap();
    let e = platform_read(&dir).unwrap_err();
    assert!(e.contains("is not a regular file"), "{e}");
    std::fs::remove_dir(dir.join(SIGNING_FILE)).unwrap();
    // The `mkfifo` command, not `rustix::fs::mkfifoat`, which rustix lacks on Apple targets.
    crate::test_mkfifo(&dir.join(SIGNING_FILE));
    let e = platform_read(&dir).unwrap_err();
    assert!(
        e.contains("is not a regular file"),
        "a FIFO is not waited on: {e}"
    );
    std::fs::remove_file(dir.join(SIGNING_FILE)).unwrap();
    std::fs::write(dir.join(SIGNING_FILE), "signing").unwrap();
    set(&dir.join(SIGNING_FILE), 0o600);
    std::fs::rename(dir.join(PREVIOUS_DIR), dir.join("kept")).unwrap();
    std::fs::write(dir.join(PREVIOUS_DIR), "").unwrap();
    let e = platform_read(&dir).unwrap_err();
    assert!(e.contains("is not a directory"), "{e}");
    std::fs::remove_file(dir.join(PREVIOUS_DIR)).unwrap();
    std::fs::rename(dir.join("kept"), dir.join(PREVIOUS_DIR)).unwrap();
    platform_read(&dir).unwrap();
    // Another owner, where this process may give a file away.
    if me == 0 {
        for f in [dir.join(SIGNING_FILE), old.clone(), dir.join(PREVIOUS_DIR)] {
            std::os::unix::fs::chown(&f, Some(1), None).unwrap();
            let e = platform_read(&dir).unwrap_err();
            assert!(e.contains("owned by neither"), "{}: {e}", f.display());
            std::os::unix::fs::chown(&f, Some(0), None).unwrap();
        }
        platform_read(&dir).unwrap();
    }
}

/// The directory that holds a real platform key directory is held to the rule of a link's:
/// whoever may rename its entries may put another directory in the key directory's place.
#[cfg(unix)]
#[test]
fn a_platform_key_directory_in_a_directory_others_may_change_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let me = rustix::process::geteuid().as_raw();
    let (tmp, dir) = platform_tree();
    let parent = dir.parent().unwrap().to_path_buf();
    let set = |mode: u32| {
        std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(mode)).unwrap()
    };
    for open in [0o770, 0o777] {
        set(open);
        let e = platform_read(&dir).unwrap_err();
        assert_eq!(e, "is in a directory its group or others may change");
    }
    // With the sticky bit only the directory's owner may rename it, and it is the server's.
    set(0o1777);
    platform_read(&dir).unwrap();
    set(0o755);
    platform_read(&dir).unwrap();
    assert_eq!(parent_refusal(me, 0o40755, me, me), None);
    let other = me.wrapping_add(1).max(1);
    if other != 0 && other != me {
        assert_eq!(
            parent_refusal(other, 0o40755, me, me),
            Some("is in a directory owned by neither the server's user nor root")
        );
        assert!(
            parent_refusal(0, 0o41777, other, me).is_some(),
            "sticky, another's"
        );
    }
    if me == 0 {
        std::os::unix::fs::chown(&parent, Some(1), None).unwrap();
        let e = platform_read(&dir).unwrap_err();
        assert_eq!(
            e,
            "is in a directory owned by neither the server's user nor root"
        );
        std::os::unix::fs::chown(&parent, Some(0), None).unwrap();
    }
    drop(tmp);
}

/// The files are read through the directory as it was opened and checked: a directory renamed
/// into the key directory's place meanwhile gives none of its files, and the path that came to
/// name it is refused.
#[cfg(unix)]
#[test]
fn a_platform_key_directory_swapped_after_the_check_gives_none_of_its_files() {
    let (_tmp, dir) = platform_tree();
    let opened = check_key_dir(&dir).unwrap();
    let swapped = dir.with_file_name("swapped");
    make_key_dir(&swapped).unwrap();
    std::fs::write(swapped.join(SIGNING_FILE), "planted").unwrap();
    std::fs::rename(&dir, dir.with_file_name("was")).unwrap();
    std::fs::rename(&swapped, &dir).unwrap();
    std::fs::create_dir(dir.join(PREVIOUS_DIR)).unwrap();
    std::fs::write(dir.join(PREVIOUS_DIR).join("planted.pem"), "planted").unwrap();
    let previous = read_previous(&opened, &dir).unwrap();
    assert_eq!(previous.len(), 1);
    assert_eq!(previous[0].1.as_str(), "old");
    assert_eq!(
        read_signing(&opened, &dir).unwrap().unwrap().1.as_str(),
        "signing",
        "the file of the directory checked"
    );
    assert!(same_key_dir(&dir, opened.id())
        .unwrap_err()
        .to_string()
        .contains("changed while"));
}

/// A key directory whose files are symbolic links into a `..data` directory, as a Secret's
/// files are where the system mounts one, is read: each link is followed when the directory
/// that holds it passes, and what it opens is checked as opened.
#[cfg(unix)]
#[test]
fn a_platform_key_directory_of_linked_files_is_read() {
    use std::os::unix::fs::PermissionsExt;
    let set = |p: &std::path::Path, mode: u32| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap()
    };
    let tmp = tempfile::tempdir().unwrap();
    let root = std::fs::canonicalize(tmp.path()).unwrap();
    set(&root, 0o700);
    let dir = root.join("platform");
    make_key_dir(&dir).unwrap();
    let data = dir.join("..2026_12_10_00_00_00.000000001");
    std::fs::create_dir_all(data.join(PREVIOUS_DIR)).unwrap();
    std::fs::write(data.join(SIGNING_FILE), "signing").unwrap();
    std::fs::write(data.join(PREVIOUS_DIR).join("old.pem"), "old").unwrap();
    for (p, mode) in [
        (data.join(SIGNING_FILE), 0o644),
        (data.join(PREVIOUS_DIR).join("old.pem"), 0o644),
        (data.join(PREVIOUS_DIR), 0o755),
        (data.clone(), 0o755),
    ] {
        set(&p, mode);
    }
    std::os::unix::fs::symlink("..2026_12_10_00_00_00.000000001", dir.join("..data")).unwrap();
    std::os::unix::fs::symlink("..data/signing.pem", dir.join(SIGNING_FILE)).unwrap();
    std::os::unix::fs::symlink("..data/previous", dir.join(PREVIOUS_DIR)).unwrap();
    set(&dir, 0o755);
    assert_eq!(
        platform_read(&dir).unwrap(),
        ("signing".to_owned(), vec!["old.pem".to_owned()])
    );
    // What a link opens is held to the rule: a key file its group may write is refused.
    set(&data.join(SIGNING_FILE), 0o664);
    let e = platform_read(&dir).unwrap_err();
    assert!(e.contains("group or others"), "{e}");
    set(&data.join(SIGNING_FILE), 0o644);
    set(&data.join(PREVIOUS_DIR), 0o775);
    let e = platform_read(&dir).unwrap_err();
    assert!(e.contains("group or others"), "{e}");
    set(&data.join(PREVIOUS_DIR), 0o755);
    platform_read(&dir).unwrap();
    // A link to a file outside, writable by others, is refused the same way.
    let outside = root.join("outside.pem");
    std::fs::write(&outside, "planted").unwrap();
    set(&outside, 0o666);
    std::fs::remove_file(dir.join(SIGNING_FILE)).unwrap();
    std::os::unix::fs::symlink(&outside, dir.join(SIGNING_FILE)).unwrap();
    let e = platform_read(&dir).unwrap_err();
    assert!(e.contains("group or others"), "{e}");
    // The key directory itself is a volume's root here only when no other account may write
    // it: a world-writable mount point is refused, sticky bit or not.
    set(&dir, 0o1777);
    let e = platform_read(&dir).unwrap_err();
    assert!(e.contains("group or others"), "{e}");
    // The rule for a link's directory, as a function: a sticky directory others may write
    // holds only links of the server's account or root.
    let me = rustix::process::geteuid().as_raw();
    assert_eq!(link_dir_refusal(0, 0o41777, 0, me), None);
    let other = me.wrapping_add(1).max(1);
    if other != 0 && other != me {
        assert!(link_dir_refusal(0, 0o41777, other, me).is_some());
    }
}

/// A key file is never written over: a key there when the step writes (made meanwhile by
/// another process) is kept, the write answers `AlreadyExists`, and no temporary file is left.
#[test]
fn a_key_file_made_meanwhile_is_kept() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().join("platform");
    make_key_dir(&dir).unwrap();
    let path = dir.join(SIGNING_FILE);
    let first = Issuer::generate(platform_issuer_config()).private_key_pem();
    write_key_file(&path, &first).unwrap();
    let second = Issuer::generate(platform_issuer_config()).private_key_pem();
    let e = write_key_file(&path, &second).unwrap_err();
    assert_eq!(e.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), first);
    assert_eq!(
        std::fs::read_dir(&dir).unwrap().count(),
        1,
        "no temporary file"
    );
}

fn platform_issuer_config() -> IssuerConfig {
    IssuerConfig {
        issuer: PUBLIC_URL.into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(5),
    }
}

/// A tenant held because its chain could not be judged keeps, for the cluster's digests, the
/// keys its entry had: the keys in force, or the keys an earlier hold kept (a hold at start of
/// a tenant already held). Any other error holds none.
#[test]
fn a_hold_keeps_the_keys_the_entry_had() {
    let keys = Arc::new(
        crate::issuer_keys::IssuerKeys::new(Issuer::generate(platform_issuer_config())).unwrap(),
    );
    let digest = crate::cluster_status::keys_digest(&keys);
    let held = Unjudged::holding(Ok(Arc::clone(&keys)), "first".into());
    assert_eq!(held.read_digest(), Some(digest.as_str()));
    let again = KeyLoadError::Unjudged(held);
    let held = Unjudged::holding(Err(&again), "second".into());
    assert_eq!(held.read_digest(), Some(digest.as_str()));
    assert_eq!(KeyLoadError::Unjudged(held).to_string(), "second");
    let shared = KeyLoadError::Shared("another tenant's".into());
    assert_eq!(
        Unjudged::holding(Err(&shared), "third".into()).read_digest(),
        None
    );
}

/// A way to spoil a tenant's key directory: its name, the change, and what the refusal says.
#[cfg(unix)]
type Spoil = (&'static str, fn(&std::path::Path), &'static str);

/// Every way the rule of a key directory is broken in a tenant's own directory, whose signing
/// key and one retired key are there and readable. The parent directory's rule has its own test
/// ([`a_tenants_key_directory_in_one_others_may_change_is_refused`]), since it is the same
/// directory for every tenant.
#[cfg(unix)]
fn spoiled_key_dirs() -> Vec<Spoil> {
    use std::os::unix::fs::PermissionsExt as _;
    fn set(p: impl AsRef<std::path::Path>, mode: u32) {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    fn give_away(p: impl AsRef<std::path::Path>) {
        std::os::unix::fs::lchown(p, Some(4242), None).unwrap();
    }
    const WRITABLE: &str = "group or others";
    const OWNER: &str = "owned by neither the server's user nor root";
    let mut all: Vec<Spoil> = vec![
        ("directory, group", |d| set(d, 0o770), WRITABLE),
        ("directory, others", |d| set(d, 0o707), WRITABLE),
        ("directory, sticky", |d| set(d, 0o1777), WRITABLE),
        (
            "key file, group",
            |d| set(d.join(SIGNING_FILE), 0o620),
            WRITABLE,
        ),
        (
            "key file, others",
            |d| set(d.join(SIGNING_FILE), 0o602),
            WRITABLE,
        ),
        (
            "retired keys, group",
            |d| set(d.join(PREVIOUS_DIR), 0o770),
            WRITABLE,
        ),
        (
            "retired key file, others",
            |d| set(d.join(PREVIOUS_DIR).join("old.pem"), 0o606),
            WRITABLE,
        ),
        (
            "a FIFO as the key file",
            |d| {
                std::fs::remove_file(d.join(SIGNING_FILE)).unwrap();
                crate::test_mkfifo(&d.join(SIGNING_FILE));
            },
            "is not a regular file",
        ),
        (
            "a FIFO as a retired key file",
            |d| crate::test_mkfifo(&d.join(PREVIOUS_DIR).join("pipe.pem")),
            "is not a regular file",
        ),
        (
            "a linked key file its group may write",
            |d| {
                let to = d.with_file_name(".elsewhere.pem");
                std::fs::rename(d.join(SIGNING_FILE), &to).unwrap();
                set(&to, 0o660);
                std::os::unix::fs::symlink(&to, d.join(SIGNING_FILE)).unwrap();
            },
            WRITABLE,
        ),
        (
            "a link to a directory its group may write",
            |d| {
                let to = d.with_file_name(".elsewhere");
                std::fs::rename(d, &to).unwrap();
                set(&to, 0o770);
                std::os::unix::fs::symlink(&to, d).unwrap();
            },
            WRITABLE,
        ),
        (
            "a file in the directory's place",
            |d| {
                std::fs::remove_dir_all(d).unwrap();
                std::fs::write(d, "x").unwrap();
            },
            "is not a directory",
        ),
    ];
    // Another owner, where this process may give a file away.
    if rustix::process::geteuid().is_root() {
        all.extend::<[Spoil; 5]>([
            ("directory, owner", |d| give_away(d), OWNER),
            (
                "key file, owner",
                |d| give_away(d.join(SIGNING_FILE)),
                OWNER,
            ),
            (
                "retired keys, owner",
                |d| give_away(d.join(PREVIOUS_DIR)),
                OWNER,
            ),
            (
                "retired key file, owner",
                |d| give_away(d.join(PREVIOUS_DIR).join("old.pem")),
                OWNER,
            ),
            (
                "another's link in a sticky directory",
                |d| {
                    let to = d.with_file_name(".elsewhere");
                    std::fs::rename(d, &to).unwrap();
                    std::os::unix::fs::symlink(&to, d).unwrap();
                    give_away(d);
                    set(d.parent().unwrap(), 0o1777);
                },
                "is a symbolic link in a directory its group or others may change",
            ),
        ]);
    }
    all
}

/// Write `tenant` a signing key and one retired key, as an operator would, and answer them.
#[cfg(unix)]
fn write_two_keys(f: &Fixture, tenant: &str) -> (Issuer, Issuer) {
    let key = || Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    let (signs, old) = (key(), key());
    let dir = f.key_dir(tenant);
    std::fs::create_dir_all(dir.join(PREVIOUS_DIR)).unwrap();
    std::fs::write(dir.join(SIGNING_FILE), signs.private_key_pem()).unwrap();
    std::fs::write(
        dir.join(PREVIOUS_DIR).join("old.pem"),
        old.private_key_pem(),
    )
    .unwrap();
    (signs, old)
}

/// Run `f` on a thread of its own and fail when it is not done in 30 seconds: a read that
/// waits on a FIFO would never be.
#[cfg(unix)]
fn in_time<T: Send + 'static>(what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    let at_work = std::thread::spawn(move || tx.send(f()));
    match rx.recv_timeout(std::time::Duration::from_secs(30)) {
        Ok(out) => {
            at_work.join().unwrap().unwrap();
            out
        }
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => panic!("{what}: still reading"),
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => panic!("{what}: panicked"),
    }
}

/// A tenant's key directory is held to the platform key directory's rules on every path that
/// reads it: the read of a start or a reload, one that may make the key, a claim, and the
/// cluster report. Each refusal is a key file error that names the file under `<keys>`.
#[cfg(unix)]
#[test]
fn a_tenants_key_directory_others_may_change_is_refused_by_every_read() {
    type Read = fn(&KeySource, &TenantId, IssuerConfig, &Arc<Metrics>) -> Option<KeyLoadError>;
    let reads: [(&str, Read); 4] = [
        ("load", |s, t, c, m| s.load(t, c, m, false).err()),
        ("load or make", |s, t, c, m| s.load(t, c, m, true).err()),
        ("claim", |s, t, c, m| s.load_for_claim(t, c, m).err()),
        ("report", |s, t, c, _| {
            s.read_files_for_report(t, c).unwrap().err()
        }),
    ];
    let alpha = TenantId::parse("alpha").unwrap();
    let metrics = Arc::new(Metrics::default());
    for (what, spoil, says) in spoiled_key_dirs() {
        let f = Fixture::new(&["alpha"]);
        write_two_keys(&f, "alpha");
        let config = platform_issuer_config();
        for (by, read) in reads {
            let source = KeySource::Directory(f.keys.clone());
            assert!(
                read(&source, &alpha, config.clone(), &metrics).is_none(),
                "{what}, {by}: readable before"
            );
        }
        spoil(&f.key_dir("alpha"));
        for (by, read) in reads {
            let (source, alpha) = (KeySource::Directory(f.keys.clone()), alpha.clone());
            let (config, metrics) = (config.clone(), Arc::clone(&metrics));
            let refused = in_time(&format!("{what}, {by}"), move || {
                read(&source, &alpha, config, &metrics)
            });
            let refused = refused.unwrap_or_else(|| panic!("{what}, {by}: read"));
            assert!(
                matches!(refused, KeyLoadError::File(..)),
                "{what}, {by}: {refused:?}"
            );
            let shown = refused.to_string();
            assert!(shown.contains(says), "{what}, {by}: {shown}");
            assert!(shown.contains("<keys>/alpha"), "{what}, {by}: {shown}");
            assert!(
                !shown.contains(&f.keys.display().to_string()),
                "{what}, {by}: {shown}"
            );
        }
    }
}

/// Every read of a tenant's key files is refused when the path came to name another directory
/// while they were read.
#[cfg(unix)]
#[test]
fn a_tenants_key_directory_swapped_during_a_read_is_refused() {
    type Read = fn(&KeySource, &TenantId, IssuerConfig, &Arc<Metrics>) -> Option<KeyLoadError>;
    let reads: [(&str, Read); 3] = [
        ("load", |s, t, c, m| s.load(t, c, m, false).err()),
        ("claim", |s, t, c, m| s.load_for_claim(t, c, m).err()),
        ("report", |s, t, c, _| {
            s.read_files_for_report(t, c).unwrap().err()
        }),
    ];
    let alpha = TenantId::parse("alpha").unwrap();
    let metrics = Arc::new(Metrics::default());
    for (by, read) in reads {
        let f = Fixture::new(&["alpha"]);
        write_two_keys(&f, "alpha");
        let source = KeySource::Directory(f.keys.clone());
        let config = platform_issuer_config();
        let (dir, was) = (f.key_dir("alpha"), f.keys.join("was"));
        meanwhile::set(move || {
            std::fs::rename(&dir, &was).unwrap();
            make_key_dir(&dir).unwrap();
        });
        let e = read(&source, &alpha, config, &metrics)
            .unwrap_or_else(|| panic!("{by}: read"))
            .to_string();
        assert!(e.contains("changed while"), "{by}: {e}");
    }
}

/// A symbolic link in a directory others may change is not followed, also when the directory
/// became so after it was checked.
#[cfg(unix)]
#[test]
fn a_link_in_a_key_directory_others_may_change_is_not_followed() {
    use std::os::unix::fs::PermissionsExt as _;
    let (_tmp, dir) = platform_tree();
    let (path, target) = (dir.join(SIGNING_FILE), dir.join("target.pem"));
    std::fs::rename(&path, &target).unwrap();
    std::os::unix::fs::symlink("target.pem", &path).unwrap();
    let opened = check_key_dir(&dir).unwrap();
    assert!(read_signing(&opened, &dir).unwrap().is_some());
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o770)).unwrap();
    let e = read_signing(&opened, &dir).err().unwrap().to_string();
    assert!(e.contains("is a symbolic link in a directory"), "{e}");
}

/// The directory that holds the tenants' key directories is held to the platform's rule too:
/// whoever may rename its entries may put another directory in a tenant's place.
#[cfg(unix)]
#[test]
fn a_tenants_key_directory_in_one_others_may_change_is_refused() {
    use std::os::unix::fs::PermissionsExt as _;
    let f = Fixture::new(&["alpha"]);
    let (signs, _) = write_two_keys(&f, "alpha");
    let alpha = TenantId::parse("alpha").unwrap();
    let metrics = Arc::new(Metrics::default());
    let source = KeySource::Directory(f.keys.clone());
    let load = |generate| source.load(&alpha, platform_issuer_config(), &metrics, generate);
    let set = |mode: u32| {
        std::fs::set_permissions(&f.keys, std::fs::Permissions::from_mode(mode)).unwrap()
    };
    for open in [0o770, 0o777] {
        set(open);
        for generate in [false, true] {
            let e = load(generate).unwrap_err();
            assert_eq!(e.code(), "key_file_unreadable");
            assert!(
                e.to_string()
                    .contains("is in a directory its group or others may change"),
                "{e}"
            );
        }
    }
    // With the sticky bit only the directory's owner may rename it, and it is the server's.
    set(0o1777);
    assert_eq!(load(false).unwrap().key_id(), signs.key_id());
    // No key is made in such a directory for a tenant that has none.
    set(0o770);
    let beta = TenantId::parse("beta").unwrap();
    let e = source
        .load(&beta, platform_issuer_config(), &metrics, true)
        .unwrap_err();
    assert_eq!(e.code(), "key_file_unreadable");
    assert!(!f.key_dir("beta").join(SIGNING_FILE).exists());
}

/// A tenant's keys mounted as a system secret is, at `keys_directory`: the tenant's directory
/// a link into the `..data` directory of a volume root with the sticky bit, its files read only
/// by the server's group. Such a mount is read, retired keys included.
#[cfg(unix)]
#[test]
fn a_tenants_keys_mounted_as_a_secret_are_read() {
    use std::os::unix::fs::PermissionsExt as _;
    let f = Fixture::new(&["alpha"]);
    let (signs, old) = write_two_keys(&f, "alpha");
    let set = |p: &std::path::Path, mode: u32| {
        std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap()
    };
    let version = f.keys.join("..2026_12_10_00_00_00.000000001");
    std::fs::create_dir(&version).unwrap();
    let data = version.join("alpha");
    std::fs::rename(f.key_dir("alpha"), &data).unwrap();
    set(&data.join(SIGNING_FILE), 0o440);
    set(&data.join(PREVIOUS_DIR).join("old.pem"), 0o440);
    for d in [&data.join(PREVIOUS_DIR), &data, &version] {
        set(d, 0o2755);
    }
    std::os::unix::fs::symlink(version.file_name().unwrap(), f.keys.join("..data")).unwrap();
    std::os::unix::fs::symlink("..data/alpha", f.key_dir("alpha")).unwrap();
    set(&f.keys, 0o3777);
    let state = f.state();
    let keys = keys_of(&state, "alpha");
    assert_eq!(keys.issuer.key_id(), signs.key_id());
    let trusted = keys.issuer.trusted_public_keys();
    assert_eq!(trusted.len(), 2);
    assert!(trusted.iter().any(|(kid, _)| *kid == old.key_id()));
}

/// A tenant's key directory that breaks the rule holds that tenant alone, at a start and at a
/// tenants reload; a tenant with keys in force keeps them when its own keys reload is refused
/// for it. Once the directory is put right, a reload serves the tenant.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenants_spoiled_key_directory_leaves_the_others_served() {
    use std::os::unix::fs::PermissionsExt as _;
    let f = Fixture::new(&["alpha", "beta", "gamma"]);
    let kids: Vec<String> = ["alpha", "beta", "gamma"]
        .iter()
        .map(|t| write_two_keys(&f, t).0.key_id())
        .collect();
    let set = |t: &str, mode: u32| {
        std::fs::set_permissions(f.key_dir(t), std::fs::Permissions::from_mode(mode)).unwrap()
    };
    set("alpha", 0o770);
    let held = Err("key_file_unreadable".to_owned());
    let names = ["alpha", "beta", "gamma"];
    // At a start.
    let state = f.state();
    let now = keys_state(&state, &names);
    assert_eq!(now[0].1, held, "{now:?}");
    assert_eq!(now[1].1, Ok(kids[1].clone()), "{now:?}");
    assert_eq!(now[2].1, Ok(kids[2].clone()), "{now:?}");
    // At a tenants reload that reads alpha again, and its own keys reload.
    reload_tenants(&state).await;
    assert_eq!(keys_state(&state, &names), now);
    let refused = |t: &'static str| {
        let state = Arc::clone(&state);
        async move {
            reload_tenant_keys(&state, t, AdminIdentity::legacy(), Default::default())
                .await
                .unwrap_err()
        }
    };
    let e = refused("alpha").await;
    assert_eq!(e.code, "key_file_unreadable");
    // A tenant with keys in force keeps them, and so do the others.
    set("beta", 0o707);
    let e = refused("beta").await;
    assert_eq!(e.code, "key_file_unreadable");
    assert!(e.detail.contains("group or others"), "{}", e.detail);
    assert_eq!(keys_state(&state, &names), now);
    // Put right.
    set("alpha", 0o700);
    set("beta", 0o700);
    reload_tenants(&state).await;
    let end = keys_state(&state, &names);
    for (i, kid) in kids.iter().enumerate() {
        assert_eq!(end[i].1, Ok(kid.clone()), "{end:?}");
    }
}

/// A tenant's key directory is made as the platform's is: private, each new directory synced
/// into its parent, and the key file written in one step.
#[cfg(unix)]
#[test]
fn a_tenants_key_directory_is_made_private_and_synced() {
    use std::os::unix::fs::PermissionsExt as _;
    let f = Fixture::new(&[]);
    let alpha = TenantId::parse("alpha").unwrap();
    let metrics = Arc::new(Metrics::default());
    let source = KeySource::Directory(f.keys.clone());
    let _ = synced::take();
    let made = source
        .load(&alpha, platform_issuer_config(), &metrics, true)
        .unwrap();
    assert_eq!(synced::take(), vec![f.keys.clone()]);
    let mode = |p: PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode(f.key_dir("alpha")), 0o700);
    assert_eq!(mode(f.key_dir("alpha").join(SIGNING_FILE)), 0o600);
    assert_eq!(
        std::fs::read_dir(f.key_dir("alpha")).unwrap().count(),
        1,
        "no temporary file"
    );
    // Read again, not made again.
    let again = source
        .load(&alpha, platform_issuer_config(), &metrics, true)
        .unwrap();
    assert_eq!(again.key_id(), made.key_id());
}
