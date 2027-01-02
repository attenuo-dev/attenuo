//! Tests of [`super`]. The settings made here serve the other tests of this module too.

use attenuo_core::{AgentId, Capability};
use attenuo_proxy::testing::test_chain;

use super::*;

pub(in crate::user_connection) const IDP: &str = "https://idp.test";
/// Its users are named by their `oid`.
pub(in crate::user_connection) const OTHER_IDP: &str = "https://other-idp.test";
/// A provider of its own, whose users cannot sign in on the pages.
const THIRD_IDP: &str = "https://third-idp.test";

/// Two tools. `tracker` and `board` are upstreams of the first, `code` one of the second.
const FILE: &str = r#"
[server]
public_url = "https://attenuo.test"

[issuer]
issuer = "https://attenuo.test"
audience = "attenuo-aud"

[[idps]]
issuer = "https://idp.test"

[[idps]]
issuer = "https://other-idp.test"
user_key_claim = "oid"

[[idps]]
issuer = "https://third-idp.test"

[connect]
enabled = true

[[connect.sign_in]]
name = "company"
idp = "https://idp.test"
client_id = "attenuo-connect"
client_secret_path = "/none/idp.secret"

[[connect.sign_in]]
name = "partner"
idp = "https://other-idp.test"
client_id = "attenuo-at-partner"
client_secret_path = "/none/idp.secret"

[[upstream_providers]]
name = "tracker"
client_id = "attenuo-at-tracker"
client_secret_path = "/none/tracker.secret"
authorize_url = "https://auth.tracker.test/authorize"
token_url = "https://auth.tracker.test/token"
issuer = "https://auth.tracker.test"
scopes = ["read:work", "offline_access"]

[[upstream_providers]]
name = "code"
kind = "github"
client_id = "attenuo-at-code"
client_secret_path = "/none/code.secret"
allow_non_expiring = true

[[upstreams]]
name = "tracker"
url = "https://tracker.test/mcp"
[upstreams.credential]
kind = "user_connection"
provider = "tracker"

[[upstreams]]
name = "board"
url = "https://board.test/mcp"
[upstreams.credential]
kind = "user_connection"
provider = "tracker"

[[upstreams]]
name = "code"
url = "https://code.test/mcp"
[upstreams.credential]
kind = "user_connection"
provider = "code"

[[upstreams]]
name = "open"
url = "https://open.test/mcp"
"#;

/// The settings of [`FILE`] after `change`.
pub(in crate::user_connection) fn settings(change: impl FnOnce(&mut Config)) -> Settings {
    settings_with(change, |_| None)
}

fn settings_with(
    change: impl FnOnce(&mut Config),
    digest: impl Fn(&Path) -> Option<ContentSha256>,
) -> Settings {
    let mut config = Config::from_toml(FILE).unwrap();
    change(&mut config);
    Settings::of(&config, digest).unwrap()
}

/// The entry of `tracker`.
pub(in crate::user_connection) fn tracker(config: &mut Config) -> &mut UpstreamProvider {
    &mut config.upstream_providers[0]
}

/// The digest of the settings of `tracker` for a user of [`IDP`].
fn digest(settings: &Settings) -> String {
    let provider = &settings.providers["tracker"];
    provider.digest_for(IDP).unwrap().to_owned()
}

/// Each thing that decides where a token goes, or what it was given for, changed alone, gives
/// another digest, and no two give the same.
#[test]
fn every_part_of_the_digest_counts() {
    let some = |text: &str| Some(text.to_owned());
    type Change = Box<dyn FnOnce(&mut Config)>;
    let changes: Vec<(&str, Change)> = vec![
        (
            "kind",
            Box::new(|c| tracker(c).kind = crate::config::UpstreamProviderKind::Slack),
        ),
        (
            "client_id",
            Box::new(|c| tracker(c).client_id = "another".into()),
        ),
        (
            "authorize_url",
            Box::new(move |c| tracker(c).authorize_url = some("https://a.test/a")),
        ),
        (
            "token_url",
            Box::new(move |c| tracker(c).token_url = some("https://a.test/a")),
        ),
        (
            "revoke_url",
            Box::new(move |c| tracker(c).revoke_url = some("https://a.test/a")),
        ),
        (
            "base_url",
            Box::new(move |c| tracker(c).base_url = some("https://a.test/a")),
        ),
        (
            "issuer",
            Box::new(move |c| tracker(c).issuer = some("https://a.test/a")),
        ),
        (
            "resource",
            Box::new(move |c| tracker(c).resource = some("https://a.test/a")),
        ),
        (
            "scopes",
            Box::new(|c| tracker(c).scopes.push("write:work".into())),
        ),
        (
            "extra_authorize_params",
            Box::new(|c| {
                let params = &mut tracker(c).extra_authorize_params;
                params.insert("prompt".into(), "consent".into());
            }),
        ),
        (
            "an upstream's host",
            Box::new(|c| c.upstreams[1].url = "https://b.test/mcp".into()),
        ),
        (
            "its port",
            Box::new(|c| c.upstreams[1].url = "https://board.test:8443/mcp".into()),
        ),
        (
            "its scheme",
            Box::new(|c| c.upstreams[1].url = "http://board.test/mcp".into()),
        ),
        (
            "one upstream less",
            Box::new(|c| drop(c.upstreams.remove(1))),
        ),
        (
            "the claim",
            Box::new(|c| c.idps[0].user_key_claim = Some(UserKeyClaim::Oid)),
        ),
    ];
    let before = digest(&settings(|_| ()));
    assert_eq!(before.len(), 64);
    let mut seen = BTreeMap::from([(before, "as it is")]);
    for (what, change) in changes {
        let another = seen.insert(digest(&settings(change)), what);
        assert_eq!(another, None, "{what}");
    }
}

/// What does not change where a token goes keeps the digest, and still makes other settings, so
/// that a build from before a reload asks nothing more.
#[test]
fn what_does_not_move_a_token_keeps_the_digest() {
    let before = settings(|_| ());
    let same = [
        settings(|c| tracker(c).client_secret_path = "/none/other.secret".into()),
        settings(|c| {
            tracker(c).client_auth = Some(crate::config::BrokerClientAuth::ClientSecretPost)
        }),
        settings(|c| tracker(c).iss_required = true),
        settings(|c| tracker(c).pkce = Some(false)),
        settings(|c| tracker(c).ca_pem_path = Some("/none/ca.pem".into())),
        settings(|c| tracker(c).allow_non_expiring = true),
        settings(|c| c.connect.as_mut().unwrap().max_connection_days = Some(3)),
        settings_with(|_| (), |_| Some(ContentSha256::of(b"another secret"))),
    ];
    for (i, now) in same.iter().enumerate() {
        assert_eq!(digest(now), digest(&before), "{i}");
        assert!(
            now.providers["tracker"] != before.providers["tracker"],
            "{i}"
        );
    }
    // The path of an upstream, the default port and an upstream of another tool are no part, and
    // the settings of the tool are the same.
    for now in [
        settings(|c| c.upstreams[1].url = "https://board.test/v2/mcp".into()),
        settings(|c| c.upstreams[1].url = "https://board.test:443/mcp".into()),
        settings(|c| c.upstreams[2].url = "https://elsewhere.test/mcp".into()),
        settings(|c| drop(c.upstreams.pop())),
    ] {
        assert_eq!(digest(&now), digest(&before));
        assert!(now.providers["tracker"] == before.providers["tracker"]);
    }
}

/// The order of the scopes and a scope that is named twice change nothing at the tool. Another
/// scope does.
#[test]
fn the_order_of_the_scopes_is_no_part_of_the_digest() {
    let scoped = |scopes: &[&str]| {
        let scopes = scopes.iter().map(ToString::to_string).collect();
        digest(&settings(|c| tracker(c).scopes = scopes))
    };
    let one = scoped(&["read", "write"]);
    assert_eq!(scoped(&["write", "read"]), one);
    assert_eq!(scoped(&["read", "write", "read"]), one);
    assert_ne!(scoped(&["read"]), one);
    assert_ne!(scoped(&["read", "write", "admin"]), one);
    assert_ne!(scoped(&["readwrite"]), one);
}

/// The digest is for the users of one issuer, since the claim that names them is a part. A user
/// of an issuer without a sign-in on the pages has none.
#[test]
fn the_digest_is_that_of_the_users_issuer() {
    let settings = settings(|_| ());
    let provider = &settings.providers["tracker"];
    let (one, other) = (provider.digest_for(IDP), provider.digest_for(OTHER_IDP));
    assert!(one.is_some() && other.is_some() && one != other);
    assert_eq!(provider.digest_for(THIRD_IDP), None);
    assert_eq!(provider.digest_for("https://idp.test/"), None);
    let off = self::settings(|c| c.connect.as_mut().unwrap().enabled = false);
    assert_eq!(off.providers["tracker"].digest_for(IDP), None);
}

/// Only the upstreams of the kind are here, each with the provider that it names.
#[test]
fn each_upstream_has_its_own_provider() {
    let settings = settings(|_| ());
    let names: Vec<_> = settings.upstreams.keys().collect();
    assert_eq!(names, ["board", "code", "tracker"]);
    let provider = |name: &str| settings.upstreams[name].provider.entry.name.clone();
    assert_eq!(provider("board"), "tracker");
    assert_eq!(provider("code"), "code");
    assert_eq!(settings.upstreams["board"].url, "https://board.test/mcp");
    let shown = format!("{settings:?}");
    assert!(
        shown.contains("tracker") && !shown.contains("attenuo-at-tracker"),
        "{shown}"
    );
}

/// What the start checks refuse is an error here too, and no panic.
#[test]
fn settings_that_do_not_fit_together_are_refused() {
    type Change = fn(&mut Config);
    let changes: [(&str, Change); 4] = [
        ("no such provider", |c| c.upstream_providers.truncate(1)),
        ("not an [[idps]] entry", |c| c.idps.truncate(1)),
        ("not a URL", |c| c.upstreams[0].url = "tracker".into()),
        ("listed twice", |c| c.upstreams[1].name = "tracker".into()),
    ];
    for (why, change) in changes {
        let mut config = Config::from_toml(FILE).unwrap();
        change(&mut config);
        let error = Settings::of(&config, |_| None).unwrap_err().to_string();
        assert!(error.contains(why), "{error}");
    }
}

/// A user is named by the claim of the issuer, and only one of an issuer with a sign-in.
#[test]
fn the_user_key_is_the_claim_of_the_users_issuer() {
    let settings = settings(|_| ());
    let chain = |issuer: &str, subject: &str, oid: Option<&str>| {
        let mut chain = test_chain(subject, "planner", [Capability::new("*", "*")]);
        chain.hops[0].agent = AgentId::new("planner");
        chain.originating_user.issuer = issuer.into();
        if let Some(oid) = oid {
            let attributes = &mut chain.originating_user.attributes;
            attributes.insert("oid".into(), oid.into());
        }
        chain
    };
    let key = |chain: &DelegationChain| settings.user_key(chain).map(str::to_owned);
    assert_eq!(
        key(&chain(IDP, "alice", Some("a-1"))).as_deref(),
        Some("alice")
    );
    assert_eq!(
        key(&chain(OTHER_IDP, "alice", Some("a-1"))).as_deref(),
        Some("a-1")
    );
    assert_eq!(key(&chain(OTHER_IDP, "alice", None)), None);
    assert_eq!(key(&chain(THIRD_IDP, "alice", Some("a-1"))), None);
    assert_eq!(key(&chain(IDP, "a\nb", None)), None);
}
