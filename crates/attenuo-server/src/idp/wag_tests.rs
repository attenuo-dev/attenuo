//! Unit tests of [`super`]: the start-up checks of `[[wag_issuers]]`, the routing, the entry
//! match and the verifier, on inline keys made at run time (no network).

use super::*;
use crate::config::{ActorTrustConfig, AgentConfig, CapSpec, RootGrant};
use attenuo_token::DpopKey;
use jsonwebtoken::Header;
use serde_json::json;

const OURS: &str = "https://attenuo.test";
const WIP: &str = "https://agents.example.com";
const PREFIX: &str = "wag/agents.example.com/";

/// A WIP's signing key, made at run time, with its public JWK under `kid`.
struct Wip {
    key: DpopKey,
    kid: &'static str,
}

impl Wip {
    fn new(kid: &'static str) -> Self {
        Self {
            key: DpopKey::generate().unwrap(),
            kid,
        }
    }

    fn jwks(&self) -> String {
        let mut jwk = self.key.public_jwk().clone();
        jwk["kid"] = self.kid.into();
        jwk["alg"] = "EdDSA".into();
        json!({ "keys": [jwk] }).to_string()
    }

    fn sign_with(&self, header: &Value, claims: &Value) -> String {
        self.key.sign_jws(header, claims)
    }

    fn sign(&self, claims: &Value) -> String {
        self.sign_with(
            &json!({"alg": "EdDSA", "kid": self.kid, "typ": WAG_TYP}),
            claims,
        )
    }
}

fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_000_000).unwrap()
}

fn claims(sub: &str) -> Value {
    json!({
        "iss": WIP, "sub": sub, "aud": OURS, "iat": 1_000_000 - 10, "exp": 1_000_000 + 200,
        "jti": uuid::Uuid::new_v4().to_string(), "roles": ["db"], "nickname": "Robo",
    })
}

fn entry(wip: &Wip) -> WagIssuerConfig {
    WagIssuerConfig {
        profile: PROFILE_DRAFT_02.into(),
        issuer: WIP.into(),
        jwks: Some(wip.jwks()),
        jwks_url: None,
        ca_pem_path: None,
        allowed_algs: crate::config::DEFAULT_WAG_ALGS
            .iter()
            .map(|s| s.to_string())
            .collect(),
        subject_prefix: PREFIX.into(),
        client_auth: WagClientAuth::None,
        platform_client: None,
        tenant_claim: None,
        tenant_value: None,
        capabilities: vec![CapSpec::Short("tickets:read_*".into())],
        attribute_claims: vec!["roles".into()],
        max_assertion_lifetime_seconds: 300,
        max_token_ttl_seconds: 300,
        clock_skew_seconds: 60,
        jwks_ttl_seconds: 300,
    }
}

fn config(entries: Vec<WagIssuerConfig>) -> Config {
    let mut c = Config::default();
    c.issuer.issuer = OURS.into();
    c.wag_issuers = entries;
    c
}

fn refusal(c: &Config) -> String {
    match WagRegistry::from_config(c) {
        Ok(_) => panic!("the config must be refused"),
        Err(e) => e.to_string(),
    }
}

/// A one-entry config with `edit` applied to the entry, refused with a message containing
/// `says`.
fn refused_with(wip: &Wip, edit: impl FnOnce(&mut WagIssuerConfig), says: &str) {
    let mut e = entry(wip);
    edit(&mut e);
    let err = refusal(&config(vec![e]));
    assert!(err.contains(says), "{says:?} not in {err:?}");
}

#[test]
fn a_good_entry_starts_and_nothing_starts_without_one() {
    let wip = Wip::new("k1");
    WagRegistry::from_config(&config(vec![entry(&wip)])).unwrap();
    let none = WagRegistry::from_config(&config(vec![])).unwrap();
    // R27 (in part): no entry, nothing is routed to the WAG path, whatever the typ.
    assert!(!none.takes(&wip.sign(&claims("a"))));
}

/// R26: the profile is pinned; anything else, or none at all, refuses to start.
#[test]
fn the_profile_is_pinned_r26() {
    let wip = Wip::new("k1");
    for bad in [
        "",
        "draft-carleton-workload-authz-grant-01",
        "draft-carleton-workload-authz-grant-03",
    ] {
        refused_with(
            &wip,
            |e| e.profile = bad.into(),
            "is not one this server implements",
        );
    }
    // Missing: the file does not parse.
    let text = format!(
        "issuer = \"{WIP}\"\njwks_url = \"{WIP}/jwks\"\nsubject_prefix = \"p/\"\nclient_auth = \"none\"\ncapabilities = [\"a:b\"]\n"
    );
    let err = toml::from_str::<WagIssuerConfig>(&text)
        .unwrap_err()
        .to_string();
    assert!(err.contains("profile"), "{err}");
}

/// `client_auth` is required, with no default, and only two values exist; the keys of a later
/// change (`scopes`, `require_dpop`, `requests_per_minute`) are refused, not ignored.
#[test]
fn client_auth_is_required_and_unknown_keys_are_refused() {
    let base = format!(
        "profile = \"{PROFILE_DRAFT_02}\"\nissuer = \"{WIP}\"\njwks_url = \"{WIP}/jwks\"\nsubject_prefix = \"p/\"\ncapabilities = [\"a:b\"]\n"
    );
    let err = toml::from_str::<WagIssuerConfig>(&base)
        .unwrap_err()
        .to_string();
    assert!(err.contains("client_auth"), "{err}");
    for ok in ["none", "platform"] {
        toml::from_str::<WagIssuerConfig>(&format!("{base}client_auth = \"{ok}\"\n")).unwrap();
    }
    assert!(
        toml::from_str::<WagIssuerConfig>(&format!("{base}client_auth = \"secret\"\n")).is_err()
    );
    for later in [
        "require_dpop = true",
        "requests_per_minute = 600",
        "[scopes]\n\"s\" = [\"a:b\"]",
    ] {
        let text = format!("{base}client_auth = \"none\"\n{later}\n");
        assert!(toml::from_str::<WagIssuerConfig>(&text).is_err(), "{later}");
    }
}

#[test]
fn the_issuer_is_an_https_url_without_query_or_fragment() {
    let wip = Wip::new("k1");
    for bad in [
        "http://agents.example.com",
        "agents.example.com",
        "https://agents.example.com/?a=b",
        "https://agents.example.com/#f",
        "https://agents.example.com/\n",
        "",
    ] {
        refused_with(&wip, |e| e.issuer = bad.into(), "issuer");
    }
    // Plain http on loopback, for tests.
    let mut e = entry(&wip);
    e.issuer = "http://127.0.0.1:9000".into();
    WagRegistry::from_config(&config(vec![e])).unwrap();
}

#[test]
fn keys_come_from_exactly_one_source() {
    let wip = Wip::new("k1");
    refused_with(&wip, |e| e.jwks = None, "exactly one of jwks and jwks_url");
    refused_with(
        &wip,
        |e| e.jwks_url = Some(format!("{WIP}/jwks")),
        "exactly one of jwks and jwks_url",
    );
    refused_with(
        &wip,
        |e| {
            e.jwks = None;
            e.jwks_url = Some("http://agents.example.com/jwks".into());
        },
        "jwks_url",
    );
    refused_with(
        &wip,
        |e| e.ca_pem_path = Some("/nowhere.pem".into()),
        "ca_pem_path is only for",
    );
    // An inline set is read with the rules of `[[agents]] jwks`: no private member.
    let mut private = wip.key.public_jwk().clone();
    private["kid"] = "k1".into();
    private["d"] = wip.key.public_jwk()["x"].clone();
    refused_with(
        &wip,
        |e| e.jwks = Some(json!({ "keys": [private] }).to_string()),
        "private key member `d`",
    );
}

/// R11: asymmetric algorithms only.
#[test]
fn symmetric_and_unknown_algorithms_refuse_to_start_r11() {
    let wip = Wip::new("k1");
    refused_with(&wip, |e| e.allowed_algs.clear(), "allowed_algs is empty");
    for bad in ["HS256", "HS384", "HS512", "none", "XX"] {
        refused_with(&wip, |e| e.allowed_algs = vec![bad.into()], "allowed_algs");
    }
}

#[test]
fn client_auth_and_platform_client_go_together() {
    let wip = Wip::new("k1");
    refused_with(
        &wip,
        |e| e.platform_client = Some("platform".into()),
        "client_auth is \"none\"",
    );
    refused_with(
        &wip,
        |e| e.client_auth = WagClientAuth::Platform,
        "needs platform_client",
    );
    refused_with(
        &wip,
        |e| {
            e.client_auth = WagClientAuth::Platform;
            e.platform_client = Some("platform".into());
        },
        "is not an [[agents]] id",
    );
    let mut e = entry(&wip);
    e.client_auth = WagClientAuth::Platform;
    e.platform_client = Some("platform".into());
    let mut c = config(vec![e]);
    c.agents = vec![AgentConfig::with_secret_sha256("platform", "0".repeat(64))];
    WagRegistry::from_config(&c).unwrap();
    // `[token] actor_auth = "actor_token"` refuses client credentials: not with "platform".
    let mut strict = c.clone();
    strict.token.actor_auth = crate::config::ActorAuth::ActorToken;
    assert!(refusal(&strict).contains("[token] actor_auth = \"actor_token\""));
    // An agents reload that drops the platform client is refused too.
    let rules = crate::clientauth::ClientRules::from_config(&c);
    rules.check(&c.agents, &[], now()).unwrap();
    let err = rules.check(&[], &[], now()).err().unwrap().to_string();
    assert!(err.contains("platform_client `platform`"), "{err}");
}

#[test]
fn tenant_claim_and_value_go_together() {
    let wip = Wip::new("k1");
    refused_with(&wip, |e| e.tenant_claim = Some("tenant".into()), "together");
    refused_with(&wip, |e| e.tenant_value = Some("acme".into()), "together");
    refused_with(
        &wip,
        |e| {
            e.tenant_claim = Some("tenant".into());
            e.tenant_value = Some(String::new());
        },
        "tenant_value",
    );
    refused_with(
        &wip,
        |e| {
            e.tenant_claim = Some(String::new());
            e.tenant_value = Some("acme".into());
        },
        "tenant_claim",
    );
}

/// R7: at most one entry can match an assertion.
#[test]
fn overlapping_entries_refuse_to_start_r7() {
    let wip = Wip::new("k1");
    let tenant = |claim: &str, value: &str, prefix: &str| {
        let mut e = entry(&wip);
        e.tenant_claim = Some(claim.into());
        e.tenant_value = Some(value.into());
        e.subject_prefix = prefix.into();
        e
    };
    let mut second = entry(&wip);
    second.subject_prefix = "other/".into();
    for (a, b) in [
        (entry(&wip), second.clone()),
        (tenant("tenant", "acme", "a/"), second),
        (
            tenant("tenant", "acme", "a/"),
            tenant("tenant", "acme", "b/"),
        ),
        (tenant("tenant", "acme", "a/"), tenant("org", "beta", "b/")),
    ] {
        let err = refusal(&config(vec![a, b]));
        assert!(err.contains("could match both entries"), "{err}");
    }
    WagRegistry::from_config(&config(vec![
        tenant("tenant", "acme", "a/"),
        tenant("tenant", "beta", "b/"),
    ]))
    .unwrap();
}

/// R19: no two entries' prefixes overlap, and no agent id of another kind starts with one.
#[test]
fn subject_prefixes_cannot_collide_r19() {
    let wip = Wip::new("k1");
    for (bad, says) in [
        ("", "must not be empty"),
        ("a\nb/", "control character"),
        ("urn:attenuo:x/", "reserved"),
        ("urn:", "reserved"),
        // As at request time, in any case.
        ("URN:Attenuo:x/", "reserved"),
        ("Urn:", "reserved"),
        ("atten", "reserved agent id"),
        ("w\u{202e}/", "invisible formatting character"),
    ] {
        refused_with(&wip, |e| e.subject_prefix = bad.into(), says);
    }
    refused_with(
        &wip,
        |e| e.subject_prefix = "p".repeat(MAX_PREFIX_BYTES + 1),
        "longer than 128 bytes",
    );
    let mut e = entry(&wip);
    e.subject_prefix = "p".repeat(MAX_PREFIX_BYTES);
    WagRegistry::from_config(&config(vec![e])).unwrap();
    let mut other = entry(&wip);
    other.issuer = "https://other.example.com".into();
    other.subject_prefix = format!("{PREFIX}x/");
    let err = refusal(&config(vec![entry(&wip), other]));
    assert!(err.contains("overlap"), "{err}");

    let mut c = config(vec![entry(&wip)]);
    c.root_grants = vec![RootGrant {
        subject: None,
        issuer: "https://idp.example".into(),
        agent: format!("{PREFIX}planner"),
        capabilities: vec![CapSpec::Short("a:b".into())],
        attributes: Default::default(),
        may_act: None,
    }];
    assert!(refusal(&c).contains("[[root_grants]] entry 0"));

    let mut c = config(vec![entry(&wip)]);
    c.actor_trust = vec![ActorTrustConfig {
        issuer: Some("https://workload.example".into()),
        jwks_url: Some("https://workload.example/jwks".into()),
        spiffe_trust_domain: None,
        spiffe_bundle_url: None,
        ca_pem_path: None,
        audience: OURS.into(),
        subject_to_agent: SubjectToAgent::Map([("w".to_string(), format!("{PREFIX}coder"))].into()),
        allowed_algs: vec!["ES256".into()],
        jwks_ttl_seconds: 300,
        clock_skew_seconds: 0,
    }];
    assert!(refusal(&c).contains("[[actor_trust]]"));

    // A SPIFFE `[[actor_trust]]` entry in `sub` mode: its agent ids start with the trust
    // domain's ID, which a prefix may neither start nor cover. In `spiffe_path` mode they are
    // the IDs' paths alone, which the start cannot list: the request-time check refuses them.
    for mode in [SubjectToAgent::Sub, SubjectToAgent::SpiffePath] {
        let sub_mode = mode == SubjectToAgent::Sub;
        for (prefix, refused) in [
            ("spiffe://example.org/", sub_mode),
            ("spiffe://example.org/ns/", sub_mode),
            ("spiffe://", sub_mode),
            ("spiffe://example.net/", false),
            ("wag/", false),
        ] {
            let mut e = entry(&wip);
            e.subject_prefix = prefix.into();
            let mut c = config(vec![e]);
            c.actor_trust = vec![ActorTrustConfig {
                issuer: None,
                jwks_url: None,
                spiffe_trust_domain: Some("example.org".into()),
                spiffe_bundle_url: Some("https://example.org/bundle".into()),
                ca_pem_path: None,
                audience: OURS.into(),
                subject_to_agent: mode.clone(),
                allowed_algs: vec!["ES256".into()],
                jwks_ttl_seconds: 300,
                clock_skew_seconds: 0,
            }];
            let got = WagRegistry::from_config(&c);
            assert_eq!(got.is_err(), refused, "{prefix} {mode:?}");
            if let Err(err) = got {
                assert!(
                    err.to_string().contains("trust domain `example.org`"),
                    "{err}"
                );
            }
        }
    }

    // `[[agents]]`: at start and at each agents reload.
    let mut c = config(vec![entry(&wip)]);
    c.agents = vec![AgentConfig::with_secret_sha256(
        format!("{PREFIX}planner"),
        "0".repeat(64),
    )];
    let err = crate::clientauth::ClientRules::from_config(&c)
        .check(&c.agents, &[], now())
        .err()
        .unwrap()
        .to_string();
    assert!(err.contains("starts with the subject_prefix"), "{err}");
    // Without the feature the same agent id is fine.
    let mut c = config(vec![]);
    c.agents = vec![AgentConfig::with_secret_sha256(
        format!("{PREFIX}planner"),
        "0".repeat(64),
    )];
    crate::clientauth::ClientRules::from_config(&c)
        .check(&c.agents, &[], now())
        .unwrap();
}

#[test]
fn the_ceiling_is_checked_as_a_root_grant() {
    let wip = Wip::new("k1");
    refused_with(&wip, |e| e.capabilities.clear(), "capabilities is empty");
    refused_with(
        &wip,
        |e| e.capabilities = vec![CapSpec::Short("nocolon".into())],
        "capabilities",
    );
    refused_with(
        &wip,
        |e| e.capabilities = vec![CapSpec::Short("bad name:x".into())],
        "capabilities",
    );
}

/// R20 (start): `nickname`, and the claims the verifier reads, cannot be attributes.
#[test]
fn attribute_claims_cannot_name_nickname_or_checked_claims_r20() {
    let wip = Wip::new("k1");
    refused_with(
        &wip,
        |e| e.attribute_claims = vec!["nickname".into()],
        "must never decide anything",
    );
    for claim in [
        "iss", "sub", "aud", "exp", "iat", "nbf", "jti", "scope", "mfa",
    ] {
        refused_with(
            &wip,
            |e| e.attribute_claims = vec![claim.into()],
            "attribute_claims may not name",
        );
    }
}

#[test]
fn lifetimes_are_bounded() {
    let wip = Wip::new("k1");
    for bad in [0, MAX_ASSERTION_LIFETIME_CAP + 1] {
        refused_with(
            &wip,
            |e| e.max_assertion_lifetime_seconds = bad,
            "max_assertion_lifetime_seconds",
        );
    }
    refused_with(
        &wip,
        |e| e.max_token_ttl_seconds = 0,
        "max_token_ttl_seconds",
    );
    refused_with(&wip, |e| e.jwks_ttl_seconds = 0, "jwks_ttl_seconds");
    let mut e = entry(&wip);
    e.max_assertion_lifetime_seconds = MAX_ASSERTION_LIFETIME_CAP;
    WagRegistry::from_config(&config(vec![e])).unwrap();
}

/// R2 (routing): only the header `typ` routes, and only with an entry.
#[test]
fn only_the_wag_typ_is_routed() {
    let wip = Wip::new("k1");
    let reg = WagRegistry::from_config(&config(vec![entry(&wip)])).unwrap();
    let c = claims("a");
    for typ in [WAG_TYP, "application/oauth-wag+jwt", "OAUTH-WAG+JWT"] {
        let t = wip.sign_with(&json!({"alg": "EdDSA", "kid": "k1", "typ": typ}), &c);
        assert!(reg.takes(&t), "{typ}");
    }
    for typ in [Some("JWT"), Some("oauth-id-jag+jwt"), Some("at+jwt"), None] {
        let mut h = json!({"alg": "EdDSA", "kid": "k1"});
        if let Some(t) = typ {
            h["typ"] = t.into();
        }
        assert!(!reg.takes(&wip.sign_with(&h, &c)), "{typ:?}");
    }
    assert!(!reg.takes("not.a.jwt"));
}

async fn verify(reg: &WagRegistry, token: &str) -> Result<VerifiedWag, IntakeError> {
    let entry = reg.find(token)?;
    reg.verify(entry, token, now()).await
}

fn code(r: Result<VerifiedWag, IntakeError>) -> &'static str {
    r.unwrap_err().description()
}

#[tokio::test]
async fn a_good_wag_verifies_to_the_prefixed_principal() {
    let wip = Wip::new("k1");
    let reg = WagRegistry::from_config(&config(vec![entry(&wip)])).unwrap();
    let c = claims("agent-7");
    let v = verify(&reg, &wip.sign(&c)).await.unwrap();
    assert_eq!(v.principal, format!("{PREFIX}agent-7"));
    assert_eq!(v.sub, "agent-7");
    assert_eq!(v.expires_at, 1_000_200);
    assert_eq!(v.replay_until, 1_000_260);
    assert_eq!(
        v.replay_key,
        format!("wag\n{WIP}\n\n{}", c["jti"].as_str().unwrap())
    );
    let user = originating_user(&reg.entries[0], &v).unwrap();
    assert_eq!(user.subject, v.principal);
    assert_eq!(user.issuer, WIP);
    assert_eq!(user.authenticated_at.unix_timestamp(), 999_990);
    assert_eq!(user.attributes["roles"], json!(["db"]));
    assert_eq!(user.attributes["mfa"], json!(false));
    // R20: nickname is never copied.
    assert!(!user.attributes.contains_key("nickname"));
    let member = audit_member(&reg.entries[0], &v);
    assert_eq!(
        member,
        json!({"profile": PROFILE_DRAFT_02, "sub": "agent-7"})
    );
}

/// R1: the verifier checks `typ` itself; routing is not trusted to have done it.
#[tokio::test]
async fn the_verifier_checks_typ_r1() {
    let wip = Wip::new("k1");
    let reg = WagRegistry::from_config(&config(vec![entry(&wip)])).unwrap();
    let c = claims("a");
    for typ in [Some("JWT"), Some("oauth-id-jag+jwt"), Some("at+jwt"), None] {
        let mut h = json!({"alg": "EdDSA", "kid": "k1"});
        if let Some(t) = typ {
            h["typ"] = t.into();
        }
        assert_eq!(
            code(verify(&reg, &wip.sign_with(&h, &c)).await),
            "typ_mismatch",
            "{typ:?}"
        );
    }
}

/// R11: `none` and HMAC are refused, even with the public key as the secret.
#[tokio::test]
async fn none_and_hmac_are_refused_r11() {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    let wip = Wip::new("k1");
    let reg = WagRegistry::from_config(&config(vec![entry(&wip)])).unwrap();
    let c = claims("a");
    let enc = |v: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap());
    let none = format!(
        "{}.{}.",
        enc(&json!({"alg": "none", "typ": WAG_TYP})),
        enc(&c)
    );
    assert_eq!(code(verify(&reg, &none).await), "unsupported_alg");
    let secret = wip.jwks();
    let mut h = Header::new(Algorithm::HS256);
    h.kid = Some("k1".into());
    h.typ = Some(WAG_TYP.into());
    let hs = jsonwebtoken::encode(
        &h,
        &c,
        &jsonwebtoken::EncodingKey::from_secret(secret.as_bytes()),
    )
    .unwrap();
    assert_eq!(code(verify(&reg, &hs).await), "unsupported_alg");

    // An asymmetric `alg` the entry does not list is refused too, even with a good signature
    // by a key of the entry.
    let mut only_es256 = entry(&wip);
    only_es256.allowed_algs = vec!["ES256".into()];
    let reg = WagRegistry::from_config(&config(vec![only_es256])).unwrap();
    assert_eq!(
        code(verify(&reg, &wip.sign(&claims("a"))).await),
        "unsupported_alg"
    );
}

/// R13: `aud` is this server's issuer, alone.
#[tokio::test]
async fn aud_is_this_server_alone_r13() {
    let wip = Wip::new("k1");
    let reg = WagRegistry::from_config(&config(vec![entry(&wip)])).unwrap();
    for aud in [
        json!(format!("{OURS}/token")),
        json!("https://other.example"),
        json!([OURS, "https://other.example"]),
        json!([OURS]),
        json!([]),
        json!(null),
    ] {
        let mut c = claims("a");
        c["aud"] = aud.clone();
        assert_eq!(
            code(verify(&reg, &wip.sign(&c)).await),
            "audience_mismatch",
            "{aud}"
        );
    }
    verify(&reg, &wip.sign(&claims("a"))).await.unwrap();
}

/// R15: the lifetime bound, and the clock skew both ways.
#[tokio::test]
async fn lifetime_and_time_claims_r15() {
    let wip = Wip::new("k1");
    let reg = WagRegistry::from_config(&config(vec![entry(&wip)])).unwrap();
    let with = |edit: &dyn Fn(&mut Value)| {
        let mut c = claims("a");
        edit(&mut c);
        wip.sign(&c)
    };
    // exp - iat = bound: accepted; bound + 1: refused.
    let at_bound = with(&|c| {
        c["iat"] = json!(999_900);
        c["exp"] = json!(1_000_200);
    });
    verify(&reg, &at_bound).await.unwrap();
    let over = with(&|c| {
        c["iat"] = json!(999_899);
        c["exp"] = json!(1_000_200);
    });
    assert_eq!(code(verify(&reg, &over).await), "wag_lifetime_too_long");
    let future = with(&|c| {
        c["iat"] = json!(1_000_061);
        c["exp"] = json!(1_000_200);
    });
    assert_eq!(code(verify(&reg, &future).await), "not_yet_valid");
    let within_skew = with(&|c| {
        c["iat"] = json!(1_000_060);
        c["exp"] = json!(1_000_200);
    });
    verify(&reg, &within_skew).await.unwrap();
    let expired = with(&|c| {
        c["iat"] = json!(999_700);
        c["exp"] = json!(999_940);
    });
    assert_eq!(code(verify(&reg, &expired).await), "expired");
    for claim in ["iat", "exp", "aud", "sub", "jti"] {
        let t = with(&|c| {
            c.as_object_mut().unwrap().remove(claim);
        });
        let got = code(verify(&reg, &t).await);
        let want = if claim == "aud" {
            "audience_mismatch"
        } else {
            "missing_claim"
        };
        assert_eq!(got, want, "{claim}");
    }
    let empty_jti = with(&|c| c["jti"] = json!(""));
    assert_eq!(code(verify(&reg, &empty_jti).await), "missing_claim");
    // `exp` must be after `iat`.
    for (iat, exp) in [(1_000_030, 1_000_030), (1_000_030, 1_000_020)] {
        let t = with(&|c| {
            c["iat"] = json!(iat);
            c["exp"] = json!(exp);
        });
        assert_eq!(
            code(verify(&reg, &t).await),
            "wag_lifetime_invalid",
            "{iat} {exp}"
        );
    }
}

/// R18: `sub` text rules.
#[tokio::test]
async fn sub_text_rules_r18() {
    let wip = Wip::new("k1");
    let reg = WagRegistry::from_config(&config(vec![entry(&wip)])).unwrap();
    let room = MAX_PRINCIPAL_BYTES - PREFIX.len();
    for bad in [
        String::new(),
        "a\nb".into(),
        "\u{0}".into(),
        "x".repeat(room + 1),
        "x".repeat(256),
        "agent\u{202e}gpj".into(),
        "a\u{200b}b".into(),
        "a\u{2028}b".into(),
        "a\u{feff}".into(),
        " agent".into(),
        "agent ".into(),
        "agent\u{3000}".into(),
    ] {
        assert_eq!(
            code(verify(&reg, &wip.sign(&claims(&bad))).await),
            "wag_subject_invalid",
            "{bad:?}"
        );
    }
    let v = verify(&reg, &wip.sign(&claims(&"x".repeat(room))))
        .await
        .unwrap();
    assert_eq!(v.principal.len(), MAX_PRINCIPAL_BYTES);
    verify(&reg, &wip.sign(&claims("db agent 7")))
        .await
        .unwrap();
}

/// R6 and R8: the entry from the exact `iss` and the tenant claim.
#[tokio::test]
async fn entry_match_is_exact_r6_r8() {
    let wip = Wip::new("k1");
    let tenant = |value: &str, prefix: &str| {
        let mut e = entry(&wip);
        e.tenant_claim = Some("org".into());
        e.tenant_value = Some(value.into());
        e.subject_prefix = prefix.into();
        e
    };
    let reg = WagRegistry::from_config(&config(vec![tenant("acme", "a/"), tenant("beta", "b/")]))
        .unwrap();
    let mut c = claims("x");
    for iss in [
        format!("{WIP}/"),
        WIP.to_uppercase(),
        WIP.replace("https", "http"),
        format!(" {WIP}"),
    ] {
        c["iss"] = iss.clone().into();
        assert_eq!(
            code(verify(&reg, &wip.sign(&c)).await),
            "untrusted_issuer",
            "{iss}"
        );
    }
    c["iss"] = WIP.into();
    assert_eq!(code(verify(&reg, &wip.sign(&c)).await), "missing_claim");
    c["org"] = "gamma".into();
    assert_eq!(code(verify(&reg, &wip.sign(&c)).await), "tenant_mismatch");
    c["org"] = json!(7);
    assert_eq!(code(verify(&reg, &wip.sign(&c)).await), "tenant_mismatch");
    c["org"] = "beta".into();
    let v = verify(&reg, &wip.sign(&c)).await.unwrap();
    assert_eq!(v.principal, "b/x");
    // The same jti under another entry is another key (R16).
    c["org"] = "acme".into();
    let w = verify(&reg, &wip.sign(&c)).await.unwrap();
    assert_eq!(w.principal, "a/x");
    assert_ne!(v.replay_key, w.replay_key);
    let member = audit_member(reg.find(&wip.sign(&c)).unwrap(), &w);
    assert_eq!(member["tenant"], "acme");
}

/// R9 and R12: the key comes from the entry only, and its `alg` must fit.
#[tokio::test]
async fn keys_only_from_the_entry_r9_r12() {
    let wip = Wip::new("k1");
    let reg = WagRegistry::from_config(&config(vec![entry(&wip)])).unwrap();
    let c = claims("a");
    // Signed by another key that the header carries itself.
    let other = Wip::new("k1");
    let jwk = other.key.public_jwk().clone();
    let t = other.sign_with(
        &json!({"alg": "EdDSA", "kid": "k1", "typ": WAG_TYP, "jwk": jwk,
                "jku": "https://attacker.example/jwks"}),
        &c,
    );
    assert_eq!(code(verify(&reg, &t).await), "bad_signature");
    let t = other.sign_with(&json!({"alg": "EdDSA", "kid": "k9", "typ": WAG_TYP}), &c);
    assert_eq!(code(verify(&reg, &t).await), "unknown_kid");
    // An RS256 header with the EdDSA key's kid.
    let t = wip.sign_with(&json!({"alg": "RS256", "kid": "k1", "typ": WAG_TYP}), &c);
    assert_eq!(code(verify(&reg, &t).await), "unsupported_alg");
}

/// R24: a `cnf` of any value is refused.
#[test]
fn cnf_is_refused_r24() {
    let wip = Wip::new("k1");
    for cnf in [json!({"jkt": "x"}), json!(null), json!({})] {
        let mut c = claims("a");
        c["cnf"] = cnf.clone();
        assert_eq!(
            refuse_unread_claims(&wip.sign(&c))
                .unwrap_err()
                .description(),
            "wag_cnf_unsupported",
            "{cnf}"
        );
    }
    refuse_unread_claims(&wip.sign(&claims("a"))).unwrap();
}

/// R21 (the grant's scope): a `scope` claim of any value is refused until an entry can map
/// scopes, so a grant's own limit is never ignored.
#[test]
fn a_scope_claim_is_refused() {
    let wip = Wip::new("k1");
    for scope in [json!("tickets.read"), json!(""), json!(null), json!(["a"])] {
        let mut c = claims("a");
        c["scope"] = scope.clone();
        assert_eq!(
            refuse_unread_claims(&wip.sign(&c))
                .unwrap_err()
                .description(),
            "wag_scope_unsupported",
            "{scope}"
        );
    }
}

#[test]
fn the_draft_values_are_in_one_place() {
    assert_eq!(PROFILES, [PROFILE_DRAFT_02]);
    assert_eq!(WAG_TYP, "oauth-wag+jwt");
    assert_eq!(GRANT_PROFILE, "urn:ietf:params:oauth:grant-profile:wag");
}

/// The entries' workload tables: `rate_limit_max_keys` divided among the entries, at least one
/// key each; none when the limit is off.
#[test]
fn each_entry_has_a_workload_table_of_its_own() {
    let mut limits = crate::config::LimitsSection {
        token_requests_per_minute: 5,
        rate_limit_max_keys: 10,
        ..Default::default()
    };
    let t = std::time::Instant::now();
    let table = workload_table(&limits, 3).unwrap();
    for i in 0..3 {
        assert_eq!(
            table.admit(&format!("w{i}"), t),
            crate::limits::Verdict::Admit
        );
    }
    assert!(matches!(
        table.admit("w3", t),
        crate::limits::Verdict::Full { .. }
    ));
    limits.rate_limit_max_keys = 2;
    let table = workload_table(&limits, 3).unwrap();
    assert_eq!(table.admit("w0", t), crate::limits::Verdict::Admit);
    limits.token_requests_per_minute = 0;
    assert!(workload_table(&limits, 3).is_none());
}

/// An entry's share of replay markers: half the store's capacity divided among the entries; a
/// place not kept is given back, a kept one lasts until its marker expires.
#[test]
fn an_entry_holds_at_most_its_share_of_markers() {
    assert_eq!(marker_share(1), crate::replay::DEFAULT_REPLAY_CAPACITY / 2);
    assert_eq!(marker_share(4), crate::replay::DEFAULT_REPLAY_CAPACITY / 8);
    let share = Arc::new(MarkerShare::new(2));
    let a = share.take(100, 10).unwrap();
    a.keep();
    let b = share.take(200, 10).unwrap();
    assert!(share.take(300, 10).is_none());
    drop(b);
    assert_eq!(share.held(10), 1);
    share.take(200, 10).unwrap().keep();
    assert!(share.take(300, 99).is_none());
    // At 100 the first marker has expired.
    share.take(300, 100).unwrap().keep();
    assert_eq!(share.held(100), 2);
    assert_eq!(share.held(300), 0);
}

/// Through `POST /token`: a server with one `[[wag_issuers]]` entry (inline keys), its router
/// and state, and the entry's WIP.
fn wag_server(edit: impl FnOnce(&mut Config, &Wip)) -> (axum::Router, Arc<crate::AppState>, Wip) {
    let wip = Wip::new("k1");
    let mut cfg = config(vec![entry(&wip)]);
    cfg.issuer.audience = "attenuo-test".into();
    cfg.policy.catalog = std::collections::BTreeMap::from([(
        "tickets".to_string(),
        std::collections::BTreeMap::from([(
            "read_ticket".to_string(),
            attenuo_policy::ToolAttrs::new(),
        )]),
    )]);
    edit(&mut cfg, &wip);
    let (router, state) = crate::build(&cfg).unwrap();
    (router, state, wip)
}

/// A WAG for `sub`, valid now.
fn live_wag(wip: &Wip, sub: &str) -> String {
    let t = OffsetDateTime::now_utc().unix_timestamp();
    let mut c = claims(sub);
    c["iat"] = (t - 5).into();
    c["exp"] = (t + 200).into();
    wip.sign(&c)
}

/// `POST /token` with `wag`, asking for `tickets:read_ticket`: (status, body).
async fn redeem(router: &axum::Router, wag: &str) -> (u16, Value) {
    use tower::ServiceExt as _;
    let body = serde_urlencoded::to_string([
        ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
        ("assertion", wag),
        ("scope", "tickets:read_ticket"),
    ])
    .unwrap();
    let req = axum::http::Request::post("/token")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(axum::body::Body::from(body))
        .unwrap();
    let resp = router.clone().oneshot(req).await.unwrap();
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 20)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// One entry's grants cannot fill the replay store: at its share it is refused `503
/// replay_cache_full`, a WAG used before is still answered as a replay, and once a grant is
/// refused for the share nothing of it is used (the same WAG works when room comes back).
#[tokio::test]
async fn an_entry_at_its_share_of_markers_is_refused() {
    let (router, state, wip) = wag_server(|_, _| {});
    let tenant = state.tenants().default_tenant();
    let share = Arc::clone(&tenant.wags.entries[0].markers);
    share.set_cap(2);
    let first = live_wag(&wip, "a");
    for wag in [first.clone(), live_wag(&wip, "b")] {
        let got = redeem(&router, &wag).await;
        assert_eq!(got.0, 200, "{}", got.1);
    }
    let third = live_wag(&wip, "c");
    let got = redeem(&router, &third).await;
    assert_eq!(
        (got.0, got.1["error_description"].as_str()),
        (503, Some("replay_cache_full")),
        "{}",
        got.1
    );
    let got = redeem(&router, &first).await;
    assert_eq!(got.1["error_description"], "replayed", "{}", got.1);
    assert_eq!(share.held(OffsetDateTime::now_utc().unix_timestamp()), 2);
    share.set_cap(3);
    let got = redeem(&router, &third).await;
    assert_eq!(got.0, 200, "{}", got.1);
}
