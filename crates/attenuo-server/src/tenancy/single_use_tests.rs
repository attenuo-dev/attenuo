//! The single-use markers of the tokens an outside issuer signs, across tenants: a `jti` is one
//! tenant's own, and a token that two tenants accept is used once in the whole store.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_FIXED_SIGNING};
use axum::http::StatusCode;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;

use super::*;

/// An issuer on loopback that every tenant and the default tenant trust, for ID tokens, ID-JAGs
/// and actor tokens. It signs with ES256, so signing one text twice gives two signatures.
struct Issuer {
    url: String,
    pair: EcdsaKeyPair,
    _server: attenuo_proxy::testing::Spawned,
}

/// What a token of the issuer is used as.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    IdToken,
    IdJag,
    Actor,
    Approval,
}

impl Issuer {
    async fn start() -> Self {
        let pair = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let point = pair.public_key().as_ref().to_vec();
        let coordinate = |of: std::ops::Range<usize>| URL_SAFE_NO_PAD.encode(&point[of]);
        let keys = json!({"keys": [{
            "kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": "k1",
            "x": coordinate(1..33), "y": coordinate(33..65),
        }]});
        let app = axum::Router::new().route(
            "/jwks",
            axum::routing::get(move || async move { axum::Json(keys) }),
        );
        let server = attenuo_proxy::testing::spawn_router(app).await.unwrap();
        Self {
            url: format!("http://{}", server.addr),
            pair,
            _server: server,
        }
    }

    /// The signing input of a token of `kind` for `tenant`, with `claims` on top of the usual
    /// ones.
    fn text(&self, kind: Kind, tenant: &str, claims: &Value, now: time::OffsetDateTime) -> String {
        let now = now.unix_timestamp();
        let (typ, sub, aud) = match kind {
            Kind::IdToken => ("JWT", "alice", "coder".to_owned()),
            Kind::Approval => ("JWT", "alice", "planner".to_owned()),
            Kind::Actor => ("JWT", "coder", "attenuo".to_owned()),
            Kind::IdJag => (
                "oauth-id-jag+jwt",
                "alice",
                format!("{PUBLIC}{}", prefix(tenant)),
            ),
        };
        let mut all = json!({
            "iss": self.url, "sub": sub, "aud": aud, "iat": now, "exp": now + 300,
        });
        if kind == Kind::IdJag {
            all["client_id"] = json!("coder");
        }
        for (name, value) in claims.as_object().unwrap() {
            all[name] = value.clone();
        }
        let header = json!({"alg": "ES256", "typ": typ, "kid": "k1"});
        [header, all]
            .map(|part| URL_SAFE_NO_PAD.encode(part.to_string()))
            .join(".")
    }

    fn sign(&self, text: &str) -> String {
        let signature = self
            .pair
            .sign(&SystemRandom::new(), text.as_bytes())
            .unwrap();
        format!("{text}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()))
    }

    /// The sections with which a tenant trusts this issuer.
    fn sections(&self) -> String {
        let source = format!(
            "issuer = \"{0}\"\njwks_url = \"{0}/jwks\"\nallowed_algs = [\"ES256\"]\n",
            self.url
        );
        format!(
            "[[idps]]\n{source}[[actor_trust]]\n{source}audience = \"attenuo\"\n\
             [[root_grants]]\nissuer = \"{}\"\nagent = \"coder\"\n\
             capabilities = [\"github:*\"]\n",
            self.url
        )
    }
}

fn prefix(tenant: &str) -> String {
    if tenant == "default" {
        String::new()
    } else {
        format!("/t/{tenant}")
    }
}

struct Served {
    _f: Fixture,
    app: axum::Router,
    state: Arc<AppState>,
    issuer: Issuer,
}

/// A server whose tenants `alpha` and `beta` and whose default tenant trust one issuer, with
/// `limits` in `alpha`'s file.
async fn served(limits: &str) -> Served {
    served_on(limits, attenuo_core::clock::ManualClock::new(), |t| t).await
}

/// [`served`] on `clock`, with `alpha`'s sections for the issuer as `edit` leaves them.
async fn served_on(
    limits: &str,
    clock: Arc<attenuo_core::clock::ManualClock>,
    edit: impl Fn(String) -> String,
) -> Served {
    let issuer = Issuer::start().await;
    let mut f = Fixture::new();
    // The store is a file, as in a deployment.
    f.config.audit.sqlite_path = f._tmp.path().join("attenuo.sqlite").display().to_string();
    if let Some(t) = f.config.tenancy.as_mut() {
        t.egress_allow.push("127.0.0.1/32".into());
    }
    f.edit_tenant("alpha", |t| {
        format!("{t}{}{limits}", edit(issuer.sections()))
    });
    f.edit_tenant("beta", |t| format!("{t}{}", issuer.sections()));
    // The fixture's policies ask for an approval at `alpha` and the default tenant only.
    let policies = f.tenant_dir("beta").join("policies.cedar");
    std::fs::write(policies, policy("beta")).unwrap();
    #[derive(serde::Deserialize)]
    struct Trust {
        idps: Vec<crate::config::IdpConfig>,
        actor_trust: Vec<crate::config::ActorTrustConfig>,
        root_grants: Vec<crate::config::RootGrant>,
    }
    let trust: Trust = toml::from_str(&issuer.sections()).unwrap();
    f.config.idps.extend(trust.idps);
    f.config.actor_trust.extend(trust.actor_trust);
    f.config.root_grants.extend(trust.root_grants);
    let (app, state) = f.server_on(clock as Arc<dyn attenuo_core::Clock>);
    Served {
        _f: f,
        app,
        state,
        issuer,
    }
}

impl Served {
    /// Use `token` as a token of `kind` at `name`. `None` when it is accepted, else the code of
    /// the refusal.
    async fn present(&self, kind: Kind, name: &str, token: &str) -> Option<String> {
        let t = tenant(&self.state, name).await;
        let path = format!("{}/token", prefix(name));
        let a = match kind {
            Kind::IdToken => {
                let mut body = exchange_body(token, &secret(name, "coder"));
                body["subject_token_type"] = json!("urn:ietf:params:oauth:token-type:id_token");
                send(&self.app, "POST", &path, &[], Some(body)).await
            }
            Kind::IdJag => {
                let mut body = exchange_body("", &secret(name, "coder"));
                let fields = body.as_object_mut().unwrap();
                for unused in ["subject_token", "subject_token_type", "actor"] {
                    fields.remove(unused);
                }
                body["grant_type"] = json!("urn:ietf:params:oauth:grant-type:jwt-bearer");
                body["assertion"] = json!(token);
                send(&self.app, "POST", &path, &[], Some(body)).await
            }
            Kind::Actor => {
                // A new root each time: a parent token delegates to one agent once.
                let mut body = exchange_body(&mint_root(&self.state, &t).0, "");
                let fields = body.as_object_mut().unwrap();
                fields.remove("client_id");
                fields.remove("client_secret");
                body["actor_token"] = json!(token);
                body["actor_token_type"] = body["subject_token_type"].clone();
                send(&self.app, "POST", &path, &[], Some(body)).await
            }
            Kind::Approval => {
                // An approval of its own each time, asked for by a run of the issuer's user.
                let (root, _) = mint_root_of(&self.state, &t, None, &self.issuer.url);
                let ask = send(
                    &self.app,
                    "POST",
                    &format!("{}/access/v1/evaluation", prefix(name)),
                    &[("authorization", &bearer(&root))],
                    Some(authzen_body("delete_repo")),
                )
                .await
                .json();
                let id = ask["context"]["approval_id"]
                    .as_str()
                    .unwrap_or_else(|| panic!("an approval: {ask}"));
                send(
                    &self.app,
                    "POST",
                    &format!("{}/approvals/{id}", prefix(name)),
                    &[("authorization", &bearer(token))],
                    Some(json!({"decision": "grant"})),
                )
                .await
            }
        };
        (a.status != StatusCode::OK).then(|| a.code())
    }

    fn held(&self, name: &str) -> Option<usize> {
        self.state.replay.share_held(name, self.state.now())
    }
}

/// One ID token or actor token that two tenants accept is used once: whichever tenant takes it
/// first, it is a replay at the other, with another signature over the same text too. That
/// refusal writes nothing: another token with the same `jti` is still accepted there, once,
/// since a `jti` is one tenant's own.
#[tokio::test]
async fn a_token_that_two_tenants_accept_is_used_once() {
    let s = served("").await;
    let now = s.state.now();
    let pairs = [
        ("default", "alpha"),
        ("alpha", "default"),
        ("alpha", "beta"),
        ("beta", "alpha"),
    ];
    let replayed = Some("replayed".to_owned());
    for kind in [Kind::IdToken, Kind::Actor, Kind::Approval] {
        for (n, (first, second)) in pairs.into_iter().enumerate() {
            let at = format!("{kind:?}: {first}, then {second}");
            let jti = json!({ "jti": format!("{kind:?}-{n}") });
            let text = s.issuer.text(kind, first, &jti, now);
            let (token, again) = (s.issuer.sign(&text), s.issuer.sign(&text));
            assert_ne!(token, again, "two signatures of one text");
            assert_eq!(s.present(kind, first, &token).await, None, "{at}");
            let held = (s.held(first), s.held(second));
            assert_eq!(s.present(kind, second, &token).await, replayed, "{at}");
            assert_eq!(s.present(kind, second, &again).await, replayed, "{at}");
            assert_eq!((s.held(first), s.held(second)), held, "{at}");

            let mut same_jti = jti.clone();
            same_jti["note"] = json!("another token");
            let other = s.issuer.sign(&s.issuer.text(kind, second, &same_jti, now));
            assert_eq!(s.present(kind, first, &other).await, replayed, "{at}");
            assert_eq!(s.present(kind, second, &other).await, None, "{at}");
            assert_eq!(s.present(kind, second, &other).await, replayed, "{at}");
        }
        // Without a `jti` there are two markers as well.
        let no_jti = json!({ "note": format!("{kind:?}") });
        let token = s.issuer.sign(&s.issuer.text(kind, "alpha", &no_jti, now));
        let held = s.held("alpha");
        assert_eq!(s.present(kind, "alpha", &token).await, None, "{kind:?}");
        // An exchange has a marker of its own beside the actor token's.
        let more = if kind == Kind::Actor { 3 } else { 2 };
        assert_eq!(s.held("alpha"), held.map(|h| h + more), "{kind:?}");
        for name in ["beta", "default", "alpha"] {
            assert_eq!(s.present(kind, name, &token).await, replayed, "{kind:?}");
        }
    }
}

/// Each tenant says itself where an issuer's keys are. What a tenant's own key signed is another
/// token than what the issuer's key signed, also with the same text: neither uses up the other,
/// in either order, with a `jti` and without. The issuer's own token is still used once.
#[tokio::test]
async fn a_token_signed_with_a_tenants_own_key_uses_up_no_other_token() {
    let own = Issuer::start().await;
    let own_keys = |section: String| {
        let line = format!("jwks_url = \"{}/jwks\"", own.url);
        let lines = section.lines().map(|l| {
            if l.starts_with("jwks_url") {
                line.as_str()
            } else {
                l
            }
        });
        lines.map(|l| format!("{l}\n")).collect::<String>()
    };
    let clock = attenuo_core::clock::ManualClock::new();
    let s = served_on("", clock, own_keys).await;
    let now = s.state.now();
    let replayed = Some("replayed".to_owned());
    let mut cases = Vec::new();
    for kind in [Kind::IdToken, Kind::Actor, Kind::Approval] {
        for (first, second) in [("beta", "default"), ("default", "beta")] {
            for with in ["jti", "note"] {
                cases.extend(
                    [true, false].map(|alpha_first| (kind, first, second, with, alpha_first)),
                );
            }
        }
    }
    for case in cases {
        let (kind, first, second, with, alpha_first) = case;
        let at = format!("{case:?}");
        let text = s.issuer.text(kind, first, &json!({ with: at }), now);
        let (of_issuer, of_alpha) = (s.issuer.sign(&text), own.sign(&text));
        let not_its_key = s.present(kind, "alpha", &of_issuer).await;
        let refused = not_its_key.is_some_and(|code| code.ends_with("bad_signature"));
        assert!(refused, "{at}");
        let mut order = [("alpha", &of_alpha), (first, &of_issuer)];
        if !alpha_first {
            order.reverse();
        }
        for (name, token) in order {
            assert_eq!(s.present(kind, name, token).await, None, "{at}: {name}");
        }
        for (name, token) in [
            ("alpha", &of_alpha),
            (first, &of_issuer),
            (second, &of_issuer),
        ] {
            assert_eq!(s.present(kind, name, token).await, replayed, "{at}: {name}");
        }
    }
}

/// An ID-JAG names one tenant's issuer URL as its audience: its `jti` is used once in each
/// tenant, and leaves one marker.
#[tokio::test]
async fn the_jti_of_an_id_jag_is_used_once_in_each_tenant() {
    let s = served("").await;
    let (now, jti) = (s.state.now(), json!({"jti": "the-same-jti"}));
    for name in ["default", "alpha", "beta"] {
        let text = s.issuer.text(Kind::IdJag, name, &jti, now);
        for other in ["default", "alpha", "beta"].iter().filter(|o| **o != name) {
            assert_eq!(
                s.present(Kind::IdJag, other, &s.issuer.sign(&text)).await,
                Some("audience_mismatch".into()),
                "made for {name}, at {other}"
            );
        }
        let used = s.present(Kind::IdJag, name, &s.issuer.sign(&text)).await;
        assert_eq!(used, None, "{name}");
        let used = s.present(Kind::IdJag, name, &s.issuer.sign(&text)).await;
        assert_eq!(used, Some("replayed".into()), "{name}");
        let mine = (name != "default").then_some(1);
        assert_eq!(s.held(name), mine, "{name}");
    }
}

/// Both markers count against the share of the tenant whose request it is. A tenant with one
/// place left records neither, so the token it was refused for is still good at another tenant,
/// whose requests its full share does not touch.
#[tokio::test]
async fn both_markers_count_against_the_share_of_the_tenant_that_took_the_token() {
    let s = served("[limits]\nreplay_capacity = 3\n").await;
    let now = s.state.now();
    let token = |jti: &str| {
        let claims = json!({ "jti": jti });
        let text = s.issuer.text(Kind::IdToken, "alpha", &claims, now);
        s.issuer.sign(&text)
    };
    let present = |name: &'static str, token: String| {
        let s = &s;
        async move { s.present(Kind::IdToken, name, &token).await }
    };
    assert_eq!(present("alpha", token("a")).await, None);
    assert_eq!((s.held("alpha"), s.held("beta")), (Some(2), Some(0)));
    let full = Some("replay_cache_full".to_owned());
    let refused = token("b");
    assert_eq!(present("alpha", refused.clone()).await, full);
    assert_eq!(s.held("alpha"), Some(2));
    assert_eq!(present("beta", refused.clone()).await, None);
    assert_eq!((s.held("alpha"), s.held("beta")), (Some(2), Some(2)));
    assert_eq!(present("default", token("c")).await, None);
    // A full share still tells a replay from a new token.
    let replayed = Some("replayed".to_owned());
    assert_eq!(present("alpha", refused).await, replayed);
    assert_eq!(present("alpha", token("d")).await, full);
}

/// A tenant whose entry allows the longest clock skew does not take a token that another tenant
/// took just before its end: the marker both look at is kept for that skew. Only an approver's
/// ID token is taken within the skew at all: `POST /token` issues nothing for a token that has
/// ended.
#[tokio::test]
async fn a_tenant_that_allows_more_skew_does_not_take_a_used_token() {
    let clock = attenuo_core::clock::ManualClock::new();
    let longest = |t: String| t.replace("jwks_url", "clock_skew_seconds = 600\njwks_url");
    let s = served_on("", clock.clone(), longest).await;
    let now = s.state.now();
    let token = |kind, name: &str| {
        let text = s.issuer.text(kind, "alpha", &json!({ "jti": name }), now);
        s.issuer.sign(&text)
    };
    let (used, fresh) = (
        token(Kind::Approval, "used"),
        token(Kind::Approval, "fresh"),
    );
    let (id_token, actor) = (token(Kind::IdToken, "late"), token(Kind::Actor, "late"));
    // The tokens end 300 s after `now`; the entry of `beta` allows 60 s more.
    clock.advance(std::time::Duration::from_secs(290));
    assert_eq!(s.present(Kind::Approval, "beta", &used).await, None);
    // `alpha` accepts them for 10 s more. The clock goes on by itself, so no closer.
    clock.advance(std::time::Duration::from_secs(600));
    let code = |c: &str| Some(c.to_owned());
    assert_eq!(
        s.present(Kind::Approval, "beta", &fresh).await,
        code("expired")
    );
    assert_eq!(
        s.present(Kind::Approval, "alpha", &used).await,
        code("replayed")
    );
    assert_eq!(s.present(Kind::Approval, "alpha", &fresh).await, None);
    let late = s.present(Kind::IdToken, "alpha", &id_token).await;
    assert_eq!(late, code("credential_expired"));
    let late = s.present(Kind::Actor, "alpha", &actor).await;
    assert_eq!(late, code("actor_token_expired"));
}

/// The default tenant's markers from before tenancy was turned on, or stored by the last
/// release, still refuse the token there. They are no other tenant's.
#[tokio::test]
async fn a_marker_from_before_tenants_still_refuses_the_token() {
    let s = served("").await;
    let now = s.state.now();
    let default = attenuo_core::TenantId::default_tenant();
    let until = now.unix_timestamp() + 360;
    for (kind, namespace) in [
        (Kind::IdToken, "idp"),
        (Kind::IdJag, "idp"),
        (Kind::Actor, "actor"),
        (Kind::Approval, "idp"),
    ] {
        let jti = format!("old-{kind:?}");
        let stored = format!("{namespace}\n{}\n{jti}", s.issuer.url);
        s.state
            .replay
            .use_once(&default, &stored, until, now)
            .unwrap();
        for (name, refused) in [("default", Some("replayed".to_owned())), ("alpha", None)] {
            let text = s.issuer.text(kind, name, &json!({ "jti": jti }), now);
            let token = s.issuer.sign(&text);
            assert_eq!(s.present(kind, name, &token).await, refused, "{kind:?}");
        }
        if kind == Kind::IdJag {
            continue;
        }
        // Without a `jti`, the marker is of the text.
        let text = s.issuer.text(kind, "default", &json!({}), now);
        let digest = <sha2::Sha256 as sha2::Digest>::digest(text.as_bytes());
        let stored = format!("{namespace}-sha256\n{}", hex::encode(digest));
        let kept = s.state.replay.use_once(&default, &stored, until, now);
        kept.unwrap();
        let token = s.issuer.sign(&text);
        for (name, refused) in [("default", Some("replayed".to_owned())), ("alpha", None)] {
            assert_eq!(s.present(kind, name, &token).await, refused, "{kind:?}");
        }
    }
}
