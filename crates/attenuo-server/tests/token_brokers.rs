//! ADR-0046 sections 1 to 3: `[[token_brokers]]`, `[upstreams.credential] kind =
//! "user_exchange"` and `[[idps]] user_key_claim` on a server built from its TOML file. Every
//! mistake is refused at start with a message that names it, and a configuration without one
//! starts, with a warning that these settings are experimental. Each case changes one thing in
//! a configuration that starts, so its message can only come from that change.

mod common;

use std::cell::RefCell;
use std::io::Write;
use std::path::Path;
use std::sync::Once;

use attenuo_server::Config;
use tempfile::TempDir;

/// What a start with these settings warns of.
const EXPERIMENTAL: &str = "calling an upstream with the user's own token is experimental";

/// The parts of [`BASE`] a case names more than once.
const TOKEN_URL: &str = "token_url = \"https://sso.test/realms/corp/token\"";
const AUDIENCE: &str = "assertion_audience = \"https://sso.test/realms/corp\"";
const IDP: &str = "idp = \"https://idp.test\"";
const CLIENT_ID: &str = "client_id = \"attenuo-proxy\"";
const GRANT: &str = "grant = \"jwt_bearer\"";
const UPSTREAM_URL: &str = "url = \"https://jira.test/mcp\"";
const SCOPE: &str = "scope = \"jira.read jira.write\"";

/// Everything a user credential needs, and a second provider.
const BASE: &str = r#"
[server]
public_url = "https://attenuo.test"

[issuer]
issuer = "https://issuer.test"
audience = "attenuo-aud"
private_key_pem_path = "DIR/keys/issuer.pem"

[audit]
sqlite_path = "DIR/audit.sqlite"

[admin]
serve_on_main_listener = true
token = "broker-test-admin-0123456789abcdef"

[dev]
allow_root_mint = false

[[idps]]
issuer = "https://idp.test"
jwks_url = "https://idp.test/jwks"
attribute_claims = ["email", "oid"]

[[idps]]
issuer = "https://other-idp.test"
jwks_url = "https://other-idp.test/jwks"

[[token_brokers]]
name = "corp"
token_url = "https://sso.test/realms/corp/token"
grant = "jwt_bearer"
assertion_audience = "https://sso.test/realms/corp"
idp = "https://idp.test"
client_id = "attenuo-proxy"
client_auth = "client_secret_basic"
client_secret_path = "DIR/broker.secret"

[[upstreams]]
name = "jira"
url = "https://jira.test/mcp"

[upstreams.credential]
kind = "user_exchange"
broker = "corp"
scope = "jira.read jira.write"
"#;

/// A second broker, of the second provider.
const OTHER_BROKER: &str = r#"
[[token_brokers]]
name = "other"
token_url = "https://other-sso.test/token"
grant = "token_exchange"
assertion_audience = "https://other-sso.test"
idp = "https://other-idp.test"
client_id = "attenuo-proxy"
client_auth = "client_secret_post"
client_secret_path = "DIR/broker.secret"
"#;

/// Where [`OTHER_BROKER`] names its secret.
const OTHER_SECRET: &str =
    "client_auth = \"client_secret_post\"\nclient_secret_path = \"DIR/broker.secret\"";

/// A second upstream of the broker `corp`.
const WIKI: &str = r#"
[[upstreams]]
name = "wiki"
url = "https://wiki.test/mcp"

[upstreams.credential]
kind = "user_exchange"
broker = "corp"
scope = "wiki.read"
"#;

thread_local! {
    /// What this test's thread logged. A refused start logs on the thread that calls it.
    static LOG: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

struct Log;

impl Write for Log {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        LOG.with_borrow_mut(|log| log.extend_from_slice(bytes));
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Keep every log line in [`LOG`]. One subscriber for the whole process: with one per test, a
/// line that another test's thread reaches first, without a subscriber, stays off for all.
fn keep_the_log() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_writer(|| Log)
            .with_ansi(false)
            .finish();
        tracing::subscriber::set_global_default(subscriber).unwrap();
    });
}

/// What this thread logged since the last call.
fn logged() -> String {
    String::from_utf8(LOG.take()).unwrap()
}

/// A directory with the broker's client secret.
struct Setup {
    dir: TempDir,
    secret: String,
}

impl Setup {
    fn new() -> Self {
        keep_the_log();
        let setup = Self {
            dir: tempfile::tempdir().unwrap(),
            secret: format!("broker-{}", uuid::Uuid::new_v4().simple()),
        };
        setup.secret_file(&format!("{}\n", setup.secret));
        setup
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn secret_file(&self, text: &str) {
        let path = self.path().join("broker.secret");
        std::fs::write(&path, text).unwrap();
        set_mode(&path, 0o600);
    }

    /// Start a server from `text`, as `attenuo-server` does.
    fn start(&self, text: &str) -> anyhow::Result<()> {
        let text = text.replace("DIR", self.path().to_str().unwrap());
        let path = self.path().join("attenuo.toml");
        std::fs::write(&path, text).unwrap();
        // On this thread, so that its log is kept.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let _in_runtime = runtime.enter();
        Config::load_with_env(&path, Vec::<(String, String)>::new())
            .and_then(|(config, _)| attenuo_server::build(&config).map(drop))
    }

    /// Why a server from `text` does not start.
    fn refusal(&self, text: &str) -> String {
        let error = self.start(text).expect_err("the server started");
        // No message, in either form, has the secret, and no log line.
        LOG.with_borrow(|log| {
            let log = String::from_utf8_lossy(log);
            assert!(!log.contains(&self.secret), "{log}");
        });
        let text = format!("{error:#}");
        assert!(
            !format!("{text} {error:?}").contains(&self.secret),
            "{text}"
        );
        assert!(
            !self.path().join("audit.sqlite").exists(),
            "refused after the log was opened"
        );
        text
    }

    /// [`BASE`] with each `from` replaced by its `to` is refused with `want`.
    fn refused_with(&self, changes: &[(&str, &str)], want: &str) {
        let error = self.refusal(&changed(BASE, changes));
        assert!(error.contains(want), "{changes:?}: {error}");
    }

    /// [`BASE`] with the changes starts.
    fn passes(&self, changes: &[(&str, &str)]) {
        self.starts(&changed(BASE, changes));
    }

    /// A server from `text` starts. It leaves no audit log for [`refusal`](Self::refusal).
    fn starts(&self, text: &str) {
        if let Err(e) = self.start(text) {
            panic!("{e:#}: {text}");
        }
        LOG.with_borrow(|log| {
            let log = String::from_utf8_lossy(log);
            assert!(!log.contains(&self.secret), "{log}");
        });
        std::fs::remove_file(self.path().join("audit.sqlite")).unwrap();
    }
}

fn set_mode(path: &Path, mode: u32) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    #[cfg(not(unix))]
    let _ = (path, mode);
}

/// `text` with each `from`, which must be there, replaced by its `to`. An empty `from` puts
/// `to` at the end.
fn changed(text: &str, changes: &[(&str, &str)]) -> String {
    let mut text = text.to_owned();
    for (from, to) in changes {
        if from.is_empty() {
            text.push_str(to);
        } else {
            assert!(text.contains(from), "{from}");
            text = text.replace(from, to);
        }
    }
    text
}

/// `line` with its value changed.
fn with(line: &str, value: &str) -> String {
    format!("{} = {value:?}", line.split(" = ").next().unwrap())
}

#[test]
fn a_good_configuration_starts_and_is_called_experimental() {
    let s = Setup::new();
    let warning = |text: &str| {
        logged();
        s.starts(text);
        let log = logged();
        let lines: Vec<_> = log.lines().filter(|l| l.contains(EXPERIMENTAL)).collect();
        assert_eq!(lines.len(), 1, "{log}");
        assert!(lines[0].contains("WARN"), "{log}");
        lines[0].to_owned()
    };
    assert!(warning(BASE).contains("[[token_brokers]]"));
    // Each part alone, too.
    let idps = BASE.split_once("[[token_brokers]]").unwrap().0;
    for claim in ["sub", "oid"] {
        let line = format!("attribute_claims = [\"oid\"]\nuser_key_claim = \"{claim}\"\n");
        let text = changed(
            idps,
            &[("attribute_claims = [\"email\", \"oid\"]\n", &line)],
        );
        assert!(warning(&text).contains("user_key_claim"));
    }
    let brokers = BASE.split_once("[[upstreams]]").unwrap().0;
    assert!(warning(brokers).contains("[[token_brokers]]"));
    // Nothing of it, no warning.
    logged();
    s.starts(idps);
    let log = logged();
    assert!(!log.contains(EXPERIMENTAL), "{log}");
}

/// What the rules leave open is accepted.
#[test]
fn what_the_rules_allow_passes_every_check() {
    let s = Setup::new();
    let exchange = with(GRANT, "token_exchange");
    let audience = |value: &str| with(AUDIENCE, value);
    // The longest values there are.
    let longest = "a".repeat(2_048);
    let longest_scope = format!("scope = \"{} {}\"", "a".repeat(1_023), "b".repeat(1_024));
    // An upstream `jira` and one `wiki` that ask for the same but for one line.
    let target = |changed: &str| {
        let lines = [
            "audience = \"jira\"",
            "resource = \"https://api.test/mcp?team=a\"",
            "scope = \"jira.read\"",
        ];
        let key = |line: &str| line.split(" = ").next().unwrap().to_owned();
        lines
            .map(|line| {
                if key(line) == key(changed) {
                    changed
                } else {
                    line
                }
            })
            .join("\n")
    };
    let only_differs_in = |line: &str| {
        [
            target(""),
            WIKI.replace("scope = \"wiki.read\"", &target(line)),
        ]
    };
    let [jira, wiki_audience] = only_differs_in("audience = \"wiki\"");
    let [_, wiki_resource] = only_differs_in("resource = \"https://api.test/wiki?team=a\"");
    let [_, wiki_query] = only_differs_in("resource = \"https://api.test/mcp?team=b\"");
    let [_, wiki_scope] = only_differs_in("scope = \"wiki.read\"");
    let second = changed(
        OTHER_BROKER,
        &[
            (
                "https://other-sso.test/token",
                "https://sso.test/realms/corp/token",
            ),
            ("https://other-sso.test", "https://sso.test/realms/corp"),
            ("https://other-idp.test", "https://idp.test"),
        ],
    );
    for changes in [
        // Loopback without TLS.
        &[(
            "https://sso.test/realms/corp/token",
            "http://127.0.0.1:9/token",
        )][..],
        &[(
            "https://sso.test/realms/corp/token",
            "http://localhost:9/token",
        )],
        &[("https://jira.test/mcp", "http://[::1]:9/mcp")],
        // Another place on attenuo's own host.
        &[(AUDIENCE, &audience("https://attenuo.test/realms/corp"))],
        &[(AUDIENCE, &audience("https://attenuo.test/token"))],
        &[(AUDIENCE, &audience("https://attenuo.test/tokens/x"))],
        &[(AUDIENCE, &audience("https://attenuo.test/mcpx"))],
        &[(AUDIENCE, "assertion_audience = \"corp-sso\"")],
        // Another client id, also attenuo's URL.
        &[(CLIENT_ID, "client_id = \"https://attenuo.test\"")],
        // Each target alone, and all three.
        &[(SCOPE, "resource = \"https://jira.test/mcp\"")],
        &[(GRANT, &exchange), (SCOPE, "audience = \"jira\"")],
        &[
            (GRANT, &exchange),
            (
                SCOPE,
                "audience = \"jira\"\nresource = \"urn:jira\"\nscope = \"a\"",
            ),
        ],
        &[(
            GRANT,
            "grant = \"token_exchange\"\nsubject_token_type = \"https://corp.test/token-type\"",
        )],
        &[(GRANT, "grant = \"jwt_bearer\"\nmax_cache_seconds = 30")],
        &[(GRANT, "grant = \"jwt_bearer\"\nmax_cache_seconds = 3600")],
        // Values as long as they may be.
        &[(AUDIENCE, &audience(&longest))],
        &[(SCOPE, &longest_scope)],
        // Two upstreams whose targets differ in one part, also only in the query of the
        // resource.
        &[(GRANT, &exchange), (SCOPE, &jira), ("", &wiki_audience)],
        &[(GRANT, &exchange), (SCOPE, &jira), ("", &wiki_resource)],
        &[(GRANT, &exchange), (SCOPE, &jira), ("", &wiki_query)],
        &[(GRANT, &exchange), (SCOPE, &jira), ("", &wiki_scope)],
        // Two upstreams with different targets, one within the other.
        &[("", WIKI)],
        &[("", WIKI), ("\"wiki.read\"", "\"jira.read\"")],
        // Two brokers of two providers, one of them used by nobody.
        &[("", OTHER_BROKER)],
        // Two entries of one endpoint, for one provider.
        &[("", &second)],
        // The other provider.
        &[(IDP, "idp = \"https://other-idp.test\"")],
    ] {
        s.passes(changes);
    }
}

#[test]
fn the_names_and_values_of_a_broker_are_checked() {
    let s = Setup::new();
    let exchange_with = |extra: &str| format!("grant = \"token_exchange\"\n{extra}");
    let too_long = "a".repeat(2_049);
    let bearer_with = |extra: &str| format!("{GRANT}\n{extra}");
    for (changes, want) in [
        (
            &[("name = \"corp\"", "name = \"a b\"")][..],
            "entry 0: name must be",
        ),
        (
            &[("name = \"corp\"", "name = \"\"")],
            "entry 0: name must be",
        ),
        (
            &[("", OTHER_BROKER), ("name = \"other\"", "name = \"corp\"")],
            "the name is listed twice",
        ),
        (&[(TOKEN_URL, "token_url = \"\"")], "token_url must be"),
        (
            &[(TOKEN_URL, "token_url = \"sso.test\"")],
            "token_url: not a URL",
        ),
        (
            &[(TOKEN_URL, "token_url = \" https://sso.test/token\"")],
            "token_url must be",
        ),
        (
            &[(TOKEN_URL, "token_url = \"http://sso.test/token\"")],
            "token_url: must be https://",
        ),
        (
            &[(TOKEN_URL, "token_url = \"http://10.0.0.5/token\"")],
            "token_url: must be https://",
        ),
        (
            &[(TOKEN_URL, "token_url = \"https://sso.test/token#x\"")],
            "token_url has a fragment",
        ),
        (&[(CLIENT_ID, "client_id = \"\"")], "client_id must be"),
        (&[(CLIENT_ID, "client_id = \"a b\"")], "client_id must be"),
        (
            &[(AUDIENCE, "assertion_audience = \"\"")],
            "assertion_audience must be",
        ),
        (
            &[(AUDIENCE, "assertion_audience = \"corp \"")],
            "assertion_audience must be",
        ),
        (
            &[(AUDIENCE, &with(AUDIENCE, &too_long))],
            "assertion_audience must be",
        ),
        (
            &[(CLIENT_ID, &with(CLIENT_ID, &too_long))],
            "client_id must be",
        ),
        // The fault in the entry that is not the first.
        (
            &[
                ("", OTHER_BROKER),
                (
                    "https://other-sso.test/token",
                    "http://other-sso.test/token",
                ),
            ],
            "`other`: token_url: must be https://",
        ),
        (
            &[(GRANT, &bearer_with("max_cache_seconds = 29"))],
            "from 30 to 3600",
        ),
        (
            &[(GRANT, &bearer_with("max_cache_seconds = 3601"))],
            "from 30 to 3600",
        ),
        (
            &[(GRANT, &bearer_with("subject_token_type = \"urn:x:y\""))],
            "subject_token_type is only for",
        ),
        (
            &[(GRANT, &exchange_with("subject_token_type = \"jwt\""))],
            "subject_token_type must be an absolute URI",
        ),
        // Keys that must be there, and values out of their list.
        (
            &[("client_auth = \"client_secret_basic\"\n", "")],
            "missing field `client_auth`",
        ),
        (&[(GRANT, "")], "missing field `grant`"),
        (&[(GRANT, "grant = \"password\"")], "unknown variant"),
        (&[(IDP, "")], "missing field `idp`"),
    ] {
        s.refused_with(changes, want);
    }
}

/// Each entry has places for requests of its own, so their number is limited.
#[test]
fn a_file_has_at_most_32_brokers() {
    let s = Setup::new();
    let entries = |n: usize| -> String {
        let one = |i| OTHER_BROKER.replace("name = \"other\"", &format!("name = \"b{i}\""));
        (0..n).map(one).collect()
    };
    s.passes(&[("", &entries(31))]);
    s.refused_with(
        &[("", &entries(32))],
        "there are 33 entries, and the most is 32",
    );
}

/// Each upstream of this kind has metric series of its own, so their number is limited. Those of
/// other kinds do not count.
#[test]
fn a_file_has_at_most_128_upstreams_with_a_users_token() {
    let s = Setup::new();
    let entries = |n: usize| -> String {
        let one = |i| WIKI.replace("wiki", &format!("wiki-{i}"));
        (0..n).map(one).collect()
    };
    let other = "\n[[upstreams]]\nname = \"plain\"\nurl = \"https://plain.test/mcp\"\n";
    s.passes(&[("", &(entries(127) + other))]);
    s.refused_with(
        &[("", &entries(128))],
        "129 entries have a credential of kind = \"user_exchange\", and the most is 128",
    );
}

/// The statement's `aud` and attenuo's client id are never what a token of attenuo has as its
/// `aud`, in any spelling.
#[test]
fn the_broker_is_not_named_like_attenuo() {
    let s = Setup::new();
    let audience_is = |value: &str, want: &str| {
        let want = format!("assertion_audience is {want}");
        s.refused_with(&[(AUDIENCE, &with(AUDIENCE, value))], &want);
    };
    for value in ["attenuo-aud", "ATTENUO-aud"] {
        audience_is(value, "[issuer] audience");
    }
    for value in [
        "https://issuer.test",
        "https://issuer.test/",
        "HTTPS://ISSUER.test:443",
        "https://issuer.test./",
        "https://issuer.test/?x=1",
    ] {
        audience_is(value, "[issuer] issuer");
    }
    for value in ["https://attenuo.test", "https://attenuo.test:443//"] {
        audience_is(value, "[server] public_url");
    }
    let endpoints = [
        "https://attenuo.test/mcp/jira",
        "https://attenuo.test/mcp/jira/",
        "https://attenuo.test:443/mcp/jira",
        "https://ATTENUO.test./mcp/jira",
        "https://attenuo.test/x/../mcp/jira",
        "https://attenuo.test//mcp//jira",
        "https://attenuo.test/%6Dcp/jira",
        "https://attenuo.test/mcp%2Fjira",
        "https://attenuo.test/mcp/jira?x=1#y",
        "https://attenuo.test/mcp;x=1/jira",
        // The bare paths.
        "https://attenuo.test/mcp",
        "https://attenuo.test/mcp/",
        "https://attenuo.test/t",
        // One that is not mounted now, and a tenant's.
        "https://attenuo.test/mcp/not-yet",
        "https://attenuo.test/t/acme",
        "https://attenuo.test/t/acme/mcp/jira",
    ];
    for value in endpoints {
        audience_is(value, "an MCP endpoint");
    }
    // The client id, too: a broker may take it for the `aud`.
    for value in ["attenuo-aud", "Attenuo-Aud"] {
        s.refused_with(
            &[(CLIENT_ID, &with(CLIENT_ID, value))],
            "client_id is [issuer] audience",
        );
    }
    for value in endpoints {
        s.refused_with(
            &[(CLIENT_ID, &with(CLIENT_ID, value))],
            "client_id is an MCP endpoint",
        );
    }
}

/// A broker's users are those of one `[[idps]]` entry, and never workloads.
#[test]
fn the_provider_is_an_idps_entry_and_no_wag_issuer() {
    let s = Setup::new();
    for idp in [
        "https://idp.test/",
        "https://IDP.test",
        "https://unknown.test",
        "",
    ] {
        s.refused_with(
            &[(IDP, &with(IDP, idp))],
            "idp is not the issuer of an [[idps]]",
        );
    }
    let wag = |issuer: &str| {
        format!(
            "\n[[wag_issuers]]\nprofile = \"draft-carleton-workload-authz-grant-02\"\n\
             issuer = {issuer:?}\njwks_url = \"https://agents.test/jwks\"\n\
             subject_prefix = \"wag/\"\nclient_auth = \"none\"\n\
             capabilities = [\"jira:read_*\"]\n"
        )
    };
    for issuer in [
        "https://idp.test",
        "https://idp.test/",
        "https://IDP.test:443",
    ] {
        s.refused_with(
            &[("", &wag(issuer))],
            "idp is also the issuer of a [[wag_issuers]] entry",
        );
    }
    let agents = wag("https://agents.test");
    s.passes(&[("", &agents)]);
    // The second entry of each section.
    s.refused_with(
        &[
            ("", &agents),
            ("", &wag("https://idp.test").replace("wag/", "wag2/")),
        ],
        "idp is also the issuer of a [[wag_issuers]] entry",
    );
    s.refused_with(
        &[("", OTHER_BROKER), ("", &wag("https://other-idp.test"))],
        "[[token_brokers]] `other`: idp is also the issuer of a [[wag_issuers]] entry",
    );
    s.refused_with(
        &[
            ("", OTHER_BROKER),
            (
                "idp = \"https://other-idp.test\"",
                "idp = \"https://unknown.test\"",
            ),
        ],
        "[[token_brokers]] `other`: idp is not the issuer of an [[idps]]",
    );
}

/// Servers read a `;` and an encoded separator in a path in different ways, so a token
/// endpoint has none. Elsewhere in the URL, and as another encoded character, they are fine.
#[test]
fn a_token_url_has_a_path_every_server_reads_alike() {
    let s = Setup::new();
    let url = "https://sso.test/realms/corp/token";
    for path in [
        "/realms/corp/token;x=1",
        "/realms/corp/token;x%2Fy",
        "/realms;x%2Fcorp/token",
        "/;%2Frealms/corp/token",
        "/realms/corp/token%3Bx",
        "/realms/corp/token%3bx",
        "/realms%2fcorp/token",
        "/realms%5Ccorp/token",
        "/realms%5ccorp/token",
        "/realms/corp%252Ftoken",
    ] {
        s.refused_with(
            &[(url, &format!("https://sso.test{path}"))],
            "[[token_brokers]] `corp`: the path of token_url has a `;`, or an encoded",
        );
    }
    for path in ["/realms/my%20corp/token", "/realms/corp/token?a=b;c%2Fd"] {
        s.passes(&[(url, &format!("https://sso.test{path}"))]);
    }
}

/// A broker knows a user by the name attenuo states, so one broker has users of one provider,
/// however its two entries spell it.
#[test]
fn one_broker_has_the_users_of_one_provider() {
    let s = Setup::new();
    for url in [
        "https://sso.test/realms/corp/token",
        "https://SSO.test:443/realms/corp/token/",
        "https://sso.test./realms/x/../corp/%74oken",
        "https://sso.test/realms/corp/token?tenant=2",
    ] {
        s.refused_with(
            &[("", OTHER_BROKER), ("https://other-sso.test/token", url)],
            "it has the token_url of the entry `corp` and another idp",
        );
    }
    for audience in [
        "https://sso.test/realms/corp",
        "https://sso.test/realms/corp/",
    ] {
        s.refused_with(
            &[
                ("", OTHER_BROKER),
                (
                    "assertion_audience = \"https://other-sso.test\"",
                    &with(AUDIENCE, audience),
                ),
            ],
            "it has the assertion_audience of the entry `corp` and another idp",
        );
    }
    // Two providers whose issuers differ in a final `/` only are two, as the `iss` of a token
    // is compared.
    let one_slash = [
        ("", OTHER_BROKER),
        ("\"https://other-idp.test\"", "\"https://idp.test/\""),
    ];
    s.passes(&one_slash);
    for (key, other, corp) in [
        (
            "token_url",
            "\"https://other-sso.test/token\"",
            "\"https://sso.test/realms/corp/token\"",
        ),
        (
            "assertion_audience",
            "\"https://other-sso.test\"",
            "\"https://sso.test/realms/corp\"",
        ),
    ] {
        s.refused_with(
            &[one_slash[0], one_slash[1], (other, corp)],
            &format!("it has the {key} of the entry `corp` and another idp"),
        );
    }
    // Of three entries, the first and the last.
    let third = changed(
        OTHER_BROKER,
        &[
            ("name = \"other\"", "name = \"third\""),
            (
                "https://other-sso.test/token",
                "https://sso.test/realms/corp/token",
            ),
            ("https://other-sso.test", "https://third-sso.test"),
        ],
    );
    s.refused_with(
        &[("", OTHER_BROKER), ("", &third)],
        "[[token_brokers]] `third`: it has the token_url of the entry `corp` and another idp",
    );
    // Two names of this machine are one place.
    s.refused_with(
        &[
            ("", OTHER_BROKER),
            (
                "https://sso.test/realms/corp/token",
                "http://localhost:9/token",
            ),
            ("https://other-sso.test/token", "http://127.0.0.1:9/token"),
        ],
        "it has the token_url of the entry `corp` and another idp",
    );
}

#[test]
fn the_user_key_is_sub_or_oid_and_oid_must_be_carried() {
    let s = Setup::new();
    let claims = "attribute_claims = [\"email\", \"oid\"]";
    let set =
        |claims: &str, key: &str| format!("attribute_claims = {claims}\nuser_key_claim = {key:?}");
    s.passes(&[(claims, &set("[\"oid\"]", "oid"))]);
    s.passes(&[(claims, &set("[]", "sub"))]);
    for listed in ["[]", "[\"email\", \"OID\"]"] {
        s.refused_with(
            &[(claims, &set(listed, "oid"))],
            "user_key_claim = \"oid\" needs \"oid\" in attribute_claims",
        );
    }
    // The entry that no broker names is held to the same rule.
    let other_jwks = "jwks_url = \"https://other-idp.test/jwks\"";
    s.refused_with(
        &[(
            other_jwks,
            &format!("{other_jwks}\nuser_key_claim = \"oid\""),
        )],
        "[[idps]] `https://other-idp.test`: user_key_claim = \"oid\" needs \"oid\"",
    );
    for other in ["email", "upn", "Oid", ""] {
        s.refused_with(&[(claims, &set("[\"email\"]", other))], "user_key_claim");
        s.refused_with(&[(claims, &set("[\"email\"]", other))], "unknown variant");
    }
}

/// Each upstream names what its tokens are for, and no two the same at one endpoint.
#[test]
fn each_upstream_has_a_target_of_its_own() {
    let s = Setup::new();
    s.refused_with(
        &[(SCOPE, "")],
        "set at least one of audience, resource and scope",
    );
    s.refused_with(
        &[(SCOPE, "audience = \"jira\"")],
        "audience is refused with a broker of grant = \"jwt_bearer\"",
    );
    let same = "asks for the same audience, resource and scope as the upstream `jira`";
    for scope in ["jira.read jira.write", "jira.write jira.read"] {
        s.refused_with(&[("", WIKI), ("wiki.read", scope)], same);
    }
    // The same resource, spelled in another way.
    let resource = |url: &str| format!("resource = {url:?}");
    s.refused_with(
        &[
            (SCOPE, &resource("https://api.test/v1")),
            ("", WIKI),
            (
                "scope = \"wiki.read\"",
                &resource("https://API.test:443/v1/"),
            ),
        ],
        same,
    );
    // The same audience. Only a `resource` is compared with its query.
    let exchange = with(GRANT, "token_exchange");
    for (one, two) in [
        ("jira", "JIRA"),
        ("https://api.test/v1", "https://api.test/v1?team=a"),
        ("https://api.test/v1?team=a", "https://api.test/v1?team=b"),
    ] {
        s.refused_with(
            &[
                (GRANT, &exchange),
                (SCOPE, &format!("audience = {one:?}")),
                ("", WIKI),
                ("scope = \"wiki.read\"", &format!("audience = {two:?}")),
            ],
            same,
        );
    }
    // The same resource with its query.
    s.refused_with(
        &[
            (SCOPE, &resource("https://api.test/v1?team=a")),
            ("", WIKI),
            (
                "scope = \"wiki.read\"",
                &resource("https://api.test/v1/?team=a"),
            ),
        ],
        same,
    );
    // Through two brokers with one endpoint, however it is spelled.
    let wiki = changed(
        WIKI,
        &[
            ("broker = \"corp\"", "broker = \"other\""),
            ("wiki.read", "jira.write jira.read"),
        ],
    );
    for url in [
        "https://sso.test/realms/corp/token",
        "https://sso.test/realms/corp/token/",
        "https://SSO.test:443/realms/corp/token",
        "https://sso.test/realms/corp/token?tenant=2",
    ] {
        let second = changed(
            OTHER_BROKER,
            &[
                ("https://other-sso.test/token", url),
                ("https://other-idp.test", "https://idp.test"),
            ],
        );
        s.refused_with(&[("", &second), ("", &wiki)], same);
    }
}

/// The keys of one kind of credential are refused with another, and a user's token is sent
/// over TLS or to this machine only.
#[test]
fn a_user_credential_has_its_own_keys_and_a_safe_url() {
    let s = Setup::new();
    let broker = "broker = \"corp\"";
    s.refused_with(&[("broker = \"corp\"\n", "")], "needs broker");
    s.refused_with(
        &[(broker, "broker = \"nobody\"")],
        "broker names no [[token_brokers]] entry",
    );
    for (key, line) in [
        ("secret_env", "secret_env = \"JIRA_TOKEN\""),
        ("secret_path", "secret_path = \"DIR/broker.secret\""),
        ("header", "header = \"x-api-key\""),
        ("allow_insecure_http", "allow_insecure_http = true"),
    ] {
        s.refused_with(
            &[(broker, &format!("{broker}\n{line}"))],
            &format!("{key} is refused with kind = \"user_exchange\""),
        );
    }
    for kind in ["bearer", "header"] {
        for (key, line) in [
            ("broker", "broker = \"corp\""),
            ("scope", "scope = \"a\""),
            ("resource", "resource = \"https://jira.test\""),
            ("audience", "audience = \"jira\""),
        ] {
            let header = if kind == "header" {
                "header = \"x-k\"\n"
            } else {
                ""
            };
            let shared =
                format!("kind = \"{kind}\"\n{header}secret_path = \"DIR/broker.secret\"\n{line}");
            s.refused_with(
                &[(
                    "kind = \"user_exchange\"\nbroker = \"corp\"\nscope = \"jira.read jira.write\"",
                    &shared,
                )],
                &format!("{key} is only for kind = \"user_exchange\""),
            );
        }
    }
    for (url, want) in [
        ("http://jira.test/mcp", "the upstream url: must be https://"),
        ("http://10.0.0.5/mcp", "the upstream url: must be https://"),
        (
            "https://user@jira.test/mcp",
            "the upstream url carries user info",
        ),
    ] {
        s.refused_with(&[(UPSTREAM_URL, &with(UPSTREAM_URL, url))], want);
    }
    let long_scope = with(SCOPE, &"a".repeat(2_049));
    for (line, want) in [
        ("scope = \"\"", "scope must be"),
        ("scope = \"a  b\"", "scope must be"),
        ("scope = \" a\"", "scope must be"),
        ("scope = \"a\\tb\"", "scope must be"),
        ("scope = 'a\"b'", "scope must be"),
        ("scope = 'a\\b'", "scope must be"),
        (&long_scope, "scope must be"),
        (
            "resource = \"https://jira.test/\u{e9}\"",
            "resource must be an absolute URI",
        ),
        ("resource = \"jira\"", "resource must be an absolute URI"),
        (
            "resource = \"https://jira.test/#x\"",
            "resource must be an absolute URI",
        ),
        ("audience = \"\"", "audience must be"),
        ("audience = \"a b\"", "audience must be"),
    ] {
        s.refused_with(&[(SCOPE, line)], want);
    }
}

/// The development root mint names any user, so it does not go with a user credential.
#[test]
fn the_development_root_mint_is_refused_with_a_user_credential() {
    let s = Setup::new();
    s.refused_with(
        &[("allow_root_mint = false", "allow_root_mint = true")],
        "is refused with [dev] allow_root_mint = true",
    );
}

/// The files are read at start, by the rules of the other secret and CA files.
#[test]
fn the_files_of_a_broker_are_checked_at_start() {
    let s = Setup::new();
    let secret = "client_secret_path = \"DIR/broker.secret\"";
    s.refused_with(&[(secret, "client_secret_path = \"\"")], "must name a file");
    s.refused_with(
        &[(secret, "client_secret_path = \"DIR/none\"")],
        "client_secret_path",
    );
    for text in [
        String::new(),
        "\n".to_owned(),
        "short-secret-15".to_owned(),
        format!(" {}", s.secret),
        format!("{} ", s.secret),
        format!("{}\nsecond line", s.secret),
        format!("{}\u{e9}", s.secret),
        "s".repeat(4_097),
    ] {
        s.secret_file(&text);
        let error = s.refusal(BASE);
        assert!(error.contains("client_secret_path"), "{error}");
        assert!(!error.contains("short-secret"), "{error}");
    }
    // The shortest and the longest there may be.
    for length in [16, 4_096] {
        s.secret_file(&"s".repeat(length));
        s.passes(&[]);
    }
    s.secret_file(&s.secret);
    s.passes(&[]);
    // Those of an entry that is not the first.
    let mut second = [("", OTHER_BROKER), (OTHER_SECRET, OTHER_SECRET)];
    s.passes(&second);
    second[1].1 = "client_auth = \"client_secret_post\"\nclient_secret_path = \"DIR/none\"";
    s.refused_with(&second, "[[token_brokers]] `other`: client_secret_path");
    #[cfg(unix)]
    {
        set_mode(&s.path().join("broker.secret"), 0o644);
        s.refused_with(&[], "chmod 600");
        set_mode(&s.path().join("broker.secret"), 0o600);
    }

    s.refused_with(
        &[(secret, &format!("{secret}\nca_pem_path = \"\""))],
        "ca_pem_path must name a file",
    );
    let ca = format!("{secret}\nca_pem_path = \"DIR/ca.pem\"");
    s.refused_with(&[(secret, &ca)], "ca_pem_path");
    std::fs::write(s.path().join("ca.pem"), "not a certificate").unwrap();
    s.refused_with(&[(secret, &ca)], "ca_pem_path");
    let root = common::tls::Ca::new("broker-ca");
    root.write(s.path(), "ca.pem");
    s.passes(&[(secret, &ca)]);
}

/// A secret written where it does not belong is in no message, and the configuration holds
/// only where the secret is.
#[test]
fn no_secret_is_in_an_error_or_in_the_configuration() {
    let s = Setup::new();
    let secret = &s.secret;
    let inline = format!("{CLIENT_ID}\nclient_secret = {secret:?}");
    let in_url = format!("token_url = \"https://attenuo:{secret}@sso.test/token\"");
    let bad_port = format!("token_url = \"https://attenuo:{secret}@sso.test:x/token\"");
    let as_grant = format!("grant = {secret:?}");
    let spaced = format!("client_id = \"{secret} x\"");
    let in_upstream = format!("url = \"https://u:{secret}@jira.test/mcp\"");
    // `refusal` looks for the secret in each message.
    for (from, to, want) in [
        (
            CLIENT_ID,
            &inline,
            "key `client_secret` in [[token_brokers]]",
        ),
        (TOKEN_URL, &in_url, "token_url carries user info"),
        (TOKEN_URL, &bad_port, "token_url: not a URL"),
        (GRANT, &as_grant, "unknown variant"),
        (CLIENT_ID, &spaced, "client_id must be"),
        (UPSTREAM_URL, &in_upstream, "carries user info"),
    ] {
        s.refused_with(&[(from, to)], want);
    }

    let parse = |text: &str| Config::from_toml(&text.replace("DIR", "/run/secrets")).unwrap();
    let config = parse(BASE);
    let json = serde_json::to_string(&config).unwrap();
    for text in [format!("{config:?}"), format!("{config:#?}"), json] {
        assert!(!text.contains(secret.as_str()));
        assert!(text.contains("/run/secrets/broker.secret"));
    }
    // Written into a URL, also one that the start refuses.
    let in_urls = [
        format!("https://attenuo:{secret}@sso.test/token"),
        format!("https://attenuo:{secret}@sso.test:x/token"),
        format!("https://attenuo:{secret}@/token"),
        format!("https://attenuo:{secret}@sso .test/token"),
        format!("https://{secret}@sso.test/token"),
        format!("https://sso.test/token?client_secret={secret}"),
        format!("https://sso.test/token#{secret}"),
        format!("attenuo:{secret}@sso.test/token"),
    ];
    for url in &in_urls {
        for (line, key) in [
            (TOKEN_URL, "token_url"),
            (AUDIENCE, "assertion_audience"),
            (IDP, "idp"),
            (GRANT, "grant = \"token_exchange\"\nsubject_token_type"),
            (SCOPE, "resource"),
            (SCOPE, "audience"),
        ] {
            let config = parse(&changed(BASE, &[(line, &format!("{key} = {url:?}"))]));
            for text in [format!("{config:?}"), format!("{config:#?}")] {
                assert!(!text.contains(secret.as_str()), "{text}");
                assert!(text.contains("[not shown]"), "{text}");
            }
        }
    }
    // What is no secret is shown.
    let text = format!("{:?}", parse(BASE).token_brokers);
    for shown in [
        "https://sso.test/realms/corp/token",
        "https://sso.test/realms/corp\"",
        "https://idp.test\"",
    ] {
        assert!(text.contains(shown), "{text}");
    }
}

/// A configuration without the new keys has the section digests it had.
#[test]
fn the_new_keys_are_not_serialized_when_absent() {
    let text = "[[idps]]\nissuer = \"https://idp.test\"\n\
                [[upstreams]]\nname = \"a\"\nurl = \"https://a.test\"\n\
                [upstreams.credential]\nkind = \"bearer\"\nsecret_path = \"s\"\n";
    let json = serde_json::to_value(Config::from_toml(text).unwrap()).unwrap();
    assert!(json.get("token_brokers").is_none());
    assert!(json["idps"][0].get("user_key_claim").is_none());
    assert_eq!(
        json["upstreams"][0]["credential"],
        serde_json::json!({"kind": "bearer", "secret_path": "s"})
    );
}

/// An entry that no upstream uses is a warning, and one that is used is not.
#[test]
fn a_broker_no_upstream_uses_is_a_warning() {
    let s = Setup::new();
    s.passes(&[("", OTHER_BROKER)]);
    let text = logged();
    let lines: Vec<&str> = text
        .lines()
        .filter(|l| l.contains("no upstream uses this entry"))
        .collect();
    assert_eq!(lines.len(), 1, "{text}");
    assert!(
        lines[0].contains("WARN") && lines[0].contains("other"),
        "{text}"
    );
}
