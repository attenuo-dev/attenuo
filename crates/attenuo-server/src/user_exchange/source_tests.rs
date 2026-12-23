//! Tests of [`super`]: which broker a key gets, and what a signature that cannot be had means.
//! `tests/user_exchange.rs` tests the rest, through a whole server.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use attenuo_core::{Capability, SystemClock};
use attenuo_token::{ExternalSigner, Issuer, IssuerConfig, SignatureClass, SignerError};

use super::super::memory::tests::{capture, full_key};
use super::super::memory::Outcome;
use super::*;
use crate::issuer_keys::IssuerKeys;

const IDP: &str = "https://idp.test";
const JIRA: &str = "https://jira.test/mcp";
const CRM: &str = "https://crm.test/mcp";
const DOCS: &str = "https://docs.test/mcp";
/// The provider of the users of `docs`.
const OTHER_IDP: &str = "https://other-idp.test";
/// Where no connection leads.
const NOBODY: &str = "http://127.0.0.1:9";

/// Counts nothing.
struct NoCount;

impl CountOutcomes for NoCount {
    fn count(&self, _: &str, _: Outcome) {}
}

/// Gives no signature, for a reason the test sets.
struct FailingSigner {
    key: [u8; 32],
    kind: Mutex<SignerErrorKind>,
    asked: AtomicUsize,
}

impl ExternalSigner for FailingSigner {
    fn backend(&self) -> &'static str {
        "test"
    }
    fn public_key(&self) -> [u8; 32] {
        self.key
    }
    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, SignerError> {
        unreachable!("the issuer names the class");
    }
    fn sign_class(
        &self,
        class: SignatureClass,
        _: &[u8],
        _: Option<std::time::Instant>,
    ) -> Result<Vec<u8>, SignerError> {
        // It counts against `max_signatures_per_second` as a token does, and never takes the
        // share of the audit log.
        assert_eq!(class, SignatureClass::Token);
        self.asked.fetch_add(1, Ordering::SeqCst);
        Err(SignerError::new("test", *self.kind.lock().unwrap(), "no"))
    }
}

fn issuer_config() -> IssuerConfig {
    IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo-aud".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(5),
    }
}

/// `jira` with the broker `corp` and `crm` with the broker `second`, both of [`IDP`], and
/// `docs` with the broker `other` of [`OTHER_IDP`]. The brokers are paths under `at`.
fn source(issuer: Issuer, at: &str) -> (Arc<UserExchange>, Exchange) {
    let dir = tempfile::tempdir().unwrap();
    let secret = dir.path().join("broker.secret");
    std::fs::write(&secret, "s".repeat(20)).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let mut text = format!(
        "[server]\npublic_url = \"https://attenuo.test\"\n\
         [issuer]\nissuer = \"https://attenuo.test\"\naudience = \"attenuo-aud\"\n\
         [[idps]]\nissuer = {IDP:?}\n[[idps]]\nissuer = {OTHER_IDP:?}\n"
    );
    for (broker, idp, longest, upstream, url) in [
        ("corp", IDP, 30, "jira", JIRA),
        ("second", IDP, 3600, "crm", CRM),
        ("other", OTHER_IDP, 300, "docs", DOCS),
    ] {
        text += &format!(
            "[[token_brokers]]\nname = {broker:?}\ntoken_url = \"{at}/{broker}\"\n\
             grant = \"jwt_bearer\"\nassertion_audience = \"https://sso.test/{broker}\"\n\
             idp = {idp:?}\nmax_cache_seconds = {longest}\nclient_id = \"attenuo-proxy\"\n\
             client_auth = \"client_secret_basic\"\nclient_secret_path = {secret:?}\n\
             [[upstreams]]\nname = {upstream:?}\nurl = {url:?}\n\
             [upstreams.credential]\nkind = \"user_exchange\"\nbroker = {broker:?}\n\
             scope = \"{upstream}.read\"\n"
        );
    }
    let config = Config::from_toml(&text).unwrap();
    let secrets = config.check_token_brokers().unwrap();
    let keys = SharedKeys::new(IssuerKeys::new(issuer).unwrap());
    let source = UserExchange::from_config(
        &config,
        secrets,
        keys.clone(),
        Arc::new(SystemClock),
        Arc::new(NoCount),
    )
    .unwrap()
    .unwrap();
    let exchange = Exchange {
        routes: source.routes.clone(),
        keys,
        clock: Arc::new(SystemClock),
        log: LogLimit::new(LOG_EVERY),
    };
    (source, exchange)
}

fn key(upstream: &str, url: &str) -> CredentialKey {
    full_key(upstream, url, IDP, "marker-user", &["planner"])
}

/// The provider does not tell the two brokers apart, so the upstream has to, with its name and
/// its URL. A key with parts of two upstreams gets no broker and no statement.
#[tokio::test]
async fn a_key_gets_the_broker_of_the_upstream_with_its_name_and_its_url() {
    let (source, exchange) = source(Issuer::generate(issuer_config()), NOBODY);
    for (name, url, broker) in [
        ("jira", JIRA, Some(0)),
        ("crm", CRM, Some(1)),
        ("jira", CRM, None),
        ("crm", JIRA, None),
        ("jira", "https://jira.test/mcp/", None),
        ("jira", "https://JIRA.test/mcp", None),
        ("wiki", JIRA, None),
        ("JIRA", JIRA, None),
    ] {
        assert_eq!(source.serves(name, url), broker.is_some(), "{name} {url}");
        let key = key(name, url);
        assert_eq!(
            exchange.broker(&key),
            broker.map(BrokerIndex),
            "{name} {url}"
        );
        if broker.is_none() {
            assert_eq!(
                exchange.fetch(&key).await.unwrap_err(),
                FetchError::NotMade,
                "{name} {url}"
            );
            assert!(exchange.sign(&key).await.is_err(), "{name} {url}");
            assert_eq!(
                source.credential(&key).await.unwrap_err(),
                UserCredentialError::BrokerUnusable
            );
        }
    }
    // The statement for each has the `aud` of its broker.
    for (name, url, broker) in [("jira", JIRA, "corp"), ("crm", CRM, "second")] {
        let statement = exchange.sign(&key(name, url)).await.unwrap();
        let claims = statement.split('.').nth(1).unwrap();
        let claims =
            base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, claims)
                .unwrap();
        let claims: serde_json::Value = serde_json::from_slice(&claims).unwrap();
        assert_eq!(claims["aud"], format!("https://sso.test/{broker}"));
    }
    // The gate knows a user of the provider of the upstream's broker, and nobody for an
    // upstream that is not there.
    for (idp, [jira, crm, docs]) in [
        (IDP, [Some("alice"), Some("alice"), None]),
        (OTHER_IDP, [None, None, Some("alice")]),
    ] {
        let caps = [Capability::new("jira", "*")];
        let mut chain = attenuo_proxy::testing::test_chain("alice", "planner", caps);
        chain.originating_user.issuer = idp.to_owned();
        assert_eq!(source.user_key("jira", &chain), jira);
        assert_eq!(source.user_key("crm", &chain), crm);
        assert_eq!(source.user_key("docs", &chain), docs);
        assert_eq!(source.user_key("wiki", &chain), None);
    }
    // The limit of each entry is that of its own tokens.
    assert_eq!(
        source.memory.longest(),
        [30, 3600, 300].map(Duration::from_secs)
    );
}

/// What the proxy asks the source for beside a token to send: the newest one, those to search
/// for, and to drop one that the upstream refused, which is still searched for.
#[tokio::test]
async fn the_proxy_finds_the_tokens_of_the_memory_through_the_source() {
    let broker = axum::Router::new().route(
        "/corp",
        axum::routing::post(|| async {
            let token = format!("token-{}", uuid::Uuid::new_v4().simple());
            axum::Json(serde_json::json!({"access_token": token, "token_type": "Bearer"}))
        }),
    );
    let broker = attenuo_proxy::testing::spawn_router(broker).await.unwrap();
    let url = broker.url("");
    let issuer = Issuer::generate(issuer_config());
    let (source, _) = source(issuer, url.trim_end_matches('/'));
    assert_eq!(source.record_value(), "user_exchange");
    let jira = key("jira", JIRA);
    assert!(source.newest(&jira).is_none());

    source.credential(&jira).await.unwrap();
    let newest = source.newest(&jira).expect("a token to send");
    assert_eq!(source.to_search_for(jira.user()).len(), 1);
    source.refused(&newest);
    assert!(source.newest(&jira).is_none());
    assert_eq!(source.to_search_for(jira.user()).len(), 1);
    // Those of another upstream are its own.
    assert!(source.newest(&key("crm", CRM)).is_none());
    assert!(source.to_search_for(key("crm", CRM).user()).is_empty());
}

/// ADR-0046 section 5: a statement longer than the signer signs is for the operator (`502`),
/// and so is one that cannot be made at all. Every other failure of the signer passes (`503`).
/// Each is logged once a minute for an upstream, with its name and without the user's.
#[tokio::test]
async fn a_signature_that_cannot_be_had_is_for_the_operator_only_when_it_never_comes() {
    let (_guard, log) = capture();
    let public = Issuer::generate(issuer_config()).public_key_pem();
    let der: String = public.lines().filter(|l| !l.starts_with("---")).collect();
    let der = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, der).unwrap();
    let signer = Arc::new(FailingSigner {
        key: der[der.len() - 32..].try_into().unwrap(),
        kind: Mutex::new(SignerErrorKind::Unavailable),
        asked: AtomicUsize::new(0),
    });
    let issuer = Issuer::with_external_signer(issuer_config(), signer.clone()).unwrap();
    let (_source, exchange) = source(issuer, NOBODY);
    let jira = key("jira", JIRA);
    for kind in SignerErrorKind::ALL {
        *signer.kind.lock().unwrap() = kind;
        let expected = if kind == SignerErrorKind::MessageTooLarge {
            FetchError::NotMade
        } else {
            FetchError::SignerUnavailable {
                retry_after_seconds: SIGNER_RETRY_AFTER,
            }
        };
        for _ in 0..3 {
            assert_eq!(
                exchange.fetch(&jira).await.unwrap_err(),
                expected,
                "{kind:?}"
            );
        }
    }
    assert_eq!(signer.asked.load(Ordering::SeqCst), 21);
    // One line for each of the three groups.
    let text = log.text();
    let lines: Vec<_> = text
        .lines()
        .filter(|l| l.contains("no token of a user for the upstream"))
        .collect();
    assert_eq!(lines.len(), 3, "{text}");
    for (line, (level, part)) in lines.iter().zip([
        ("ERROR", "gave no usable signature"),
        ("WARN", "too many signatures"),
        ("ERROR", "cannot be made"),
    ]) {
        assert!(line.contains(level) && line.contains(part), "{line}");
        assert!(line.contains("upstream=\"jira\""), "{line}");
    }
    // Another upstream has lines of its own.
    exchange.fetch(&key("crm", CRM)).await.unwrap_err();
    assert!(log.text().contains("upstream=\"crm\""));
    assert!(!log.text().contains("marker-user"), "{}", log.text());

    // A user key that no statement may hold: the signer is not asked.
    let asked = signer.asked.load(Ordering::SeqCst);
    let broken = full_key("jira", JIRA, "https://other.test", "alice", &["planner"]);
    assert_eq!(
        exchange.fetch(&broken).await.unwrap_err(),
        FetchError::NotMade
    );
    assert_eq!(signer.asked.load(Ordering::SeqCst), asked);
}
