//! `[connect]`, `[[connect.sign_in]]`, `[[upstream_providers]]` and `[upstreams.credential] kind
//! = "user_connection"` (ADR-0046 section 8), in the server's own file and in a tenant's. Every
//! mistake is refused with a message that names it, and a file without one is refused because
//! the settings are not available yet. Each case changes one thing in a file that passes every
//! check, so its message can only come from that change.

use super::*;
use crate::tenancy::routes::routes_tests::proxy_tests::Logged;

/// The sections that both kinds of file have, with everything a sign-in at a tool needs.
/// `AT/` is where the files are.
const SECTIONS: &str = r#"
[[idps]]
issuer = "https://idp.test"
jwks_url = "https://idp.test/jwks"
attribute_claims = ["email", "oid"]
client_ids = { planner = "planner-app" }

[[idps]]
issuer = "https://other-idp.test"
jwks_url = "https://other-idp.test/jwks"

[[agents]]
id = "planner"
secret_sha256 = "PLANNER"

[connect]
enabled = true

[[connect.sign_in]]
name = "company"
idp = "https://idp.test"
client_id = "attenuo-connect"
client_secret_path = "AT/idp.secret"

[[upstream_providers]]
name = "tracker"
client_id = "attenuo-at-tracker"
client_secret_path = "AT/tracker.secret"
authorize_url = "https://auth.tracker.test/authorize"
token_url = "https://auth.tracker.test/oauth/token"
issuer = "https://auth.tracker.test"
scopes = ["read:work", "offline_access"]
extra_authorize_params = { prompt = "consent" }

[[upstreams]]
name = "tracker"
url = "https://tracker.test/mcp"

[upstreams.credential]
kind = "user_connection"
provider = "tracker"
"#;

/// The sections that only the server's own file has.
const SERVER: &str = r#"
[server]
public_url = "https://attenuo.example"

[issuer]
issuer = "https://issuer.test"
audience = "attenuo-aud"
private_key_pem_path = "AT/issuer.pem"

[audit]
sqlite_path = "AT/audit.sqlite"

[encryption]
backend = "file"
key_path = "AT/kek"
"#;

/// A second sign-in, with the second provider.
const SECOND_SIGN_IN: &str = r#"
[[connect.sign_in]]
name = "partner"
idp = "https://other-idp.test"
client_id = "attenuo-at-partner"
client_secret_path = "AT/idp.secret"
"#;

/// A second tool, which no upstream uses.
const SECOND_TOOL: &str = r#"
[[upstream_providers]]
name = "wiki"
client_id = "attenuo-at-wiki"
client_secret_path = "AT/tracker.secret"
authorize_url = "https://auth.wiki.test/authorize"
token_url = "https://auth.wiki.test/token"
issuer = "https://auth.wiki.test"
"#;

/// An upstream of the second tool.
const WIKI: &str = r#"
[[upstreams]]
name = "wiki"
url = "https://wiki.test/mcp"

[upstreams.credential]
kind = "user_connection"
provider = "wiki"
"#;

const SIGN_IN: &str = "client_id = \"attenuo-connect\"";
const SIGN_IN_IDP: &str = "idp = \"https://idp.test\"";
const TOOL: &str = "client_id = \"attenuo-at-tracker\"";
const AUTHORIZE: &str = "authorize_url = \"https://auth.tracker.test/authorize\"";
const TOKEN: &str = "token_url = \"https://auth.tracker.test/oauth/token\"";
const ISSUER: &str = "issuer = \"https://auth.tracker.test\"";
const SCOPES: &str = "scopes = [\"read:work\", \"offline_access\"]";
const PARAMS: &str = "extra_authorize_params = { prompt = \"consent\" }";
const PROVIDER: &str = "provider = \"tracker\"";
const URL: &str = "url = \"https://tracker.test/mcp\"";
const ENABLED: &str = "enabled = true";
const CLAIMS: &str = "attribute_claims = [\"email\", \"oid\"]";

/// What is said of a file whose settings pass every check.
const NOT_YET: &str = "is not available yet";
/// What is said of a tenant's, whose keys are not there either.
const NO_KEYS: &str = "[connect] of a tenant needs encryption keys of that tenant's own";

/// One change: a text of the file, which must be there, and what stands there instead. An empty
/// text puts it at the end.
type Change<'a> = (&'a str, &'a str);

fn changed(text: &str, changes: &[Change<'_>]) -> String {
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

/// `line` with another value.
fn with(line: &str, value: &str) -> String {
    format!("{} = {value:?}", line.split(" = ").next().unwrap())
}

/// Both kinds of file, with the secrets they name.
struct Setup {
    f: Fixture,
    secret: String,
    /// Where the server's own file and the files it names are.
    own: PathBuf,
}

impl Setup {
    fn new() -> Self {
        let mut f = Fixture::new();
        let tenancy = f.config.tenancy.as_mut().unwrap();
        tenancy.egress_allow = [
            "*.test",
            "github.com",
            "api.github.com",
            "slack.com",
            "127.0.0.0/8",
            "::1/128",
        ]
        .map(str::to_owned)
        .into();
        let own = f.dir.with_file_name("own");
        std::fs::create_dir(&own).unwrap();
        let secret = format!("client-{}", uuid::Uuid::new_v4().simple());
        let setup = Self { f, secret, own };
        setup.write_secrets(&format!("{}\n", setup.secret));
        setup
    }

    /// Both secret files, in both places.
    fn write_secrets(&self, text: &str) {
        for name in ["idp.secret", "tracker.secret"] {
            self.write_secret(name, text);
        }
    }

    fn write_secret(&self, name: &str, text: &str) {
        let of_tenant = self.f.secret("acme", &format!("files/{name}"), text);
        std::fs::copy(of_tenant, self.own.join(name)).unwrap();
    }

    fn no_secret_in(&self, text: &str) {
        assert!(!text.contains(&self.secret), "{text}");
    }

    /// Why a server does not start from `text`, as `attenuo-server` reads it.
    fn start(&self, text: &str) -> String {
        let text = text
            .replace("AT/", &format!("{}/", self.own.display()))
            .replace("PLANNER", &hex64('a'));
        let path = self.own.join("attenuo.toml");
        std::fs::write(&path, text).unwrap();
        let error = Config::load_with_env(&path, Vec::<(String, String)>::new())
            .and_then(|(config, _)| crate::build(&config).map(drop))
            .expect_err("the server started");
        assert!(!self.own.join("audit.sqlite").exists());
        assert!(!self.own.join("issuer.pem").exists());
        let text = format!("{error:#}");
        self.no_secret_in(&format!("{text} {error:?}"));
        text
    }

    /// Why the tenant `acme` with the file `text` is refused.
    fn load(&self, text: &str) -> String {
        let text = text
            .replace("AT/", "files/")
            .replace("PLANNER", &hex64('a'));
        self.f.write("acme", &text);
        let error = self.f.load_here("acme").expect_err("the tenant loaded");
        self.no_secret_in(&error);
        error
    }

    /// Both kinds of file with the changes are refused with `want`.
    fn refused(&self, changes: &[Change<'_>], want: &str) {
        let sections = changed(SECTIONS, changes);
        for error in [
            self.start(&format!("{SERVER}{sections}")),
            self.load(&sections),
        ] {
            assert!(error.contains(want), "{changes:?}: {want}: {error}");
        }
    }

    /// Both kinds of file with the changes pass every check, and are refused for what is not
    /// there yet.
    fn passes(&self, changes: &[Change<'_>]) {
        let sections = changed(SECTIONS, changes);
        let error = self.start(&format!("{SERVER}{sections}"));
        assert!(error.contains(NOT_YET), "{changes:?}: {error}");
        let error = self.load(&sections);
        assert!(error.contains(NO_KEYS), "{changes:?}: {error}");
    }

    /// The warnings of the server's file and of a tenant's with the changes, which pass every
    /// check, without the time and the tenant.
    fn warnings(&self, changes: &[Change<'_>]) -> Vec<String> {
        let sections = changed(SECTIONS, changes);
        let of = |f: &dyn Fn() -> String| {
            let log = Logged::default();
            let error = {
                let _log = tracing::subscriber::set_default(log.subscriber());
                f()
            };
            assert!(
                error.contains(NOT_YET) || error.contains(NO_KEYS),
                "{error}"
            );
            for line in log.lines("") {
                self.no_secret_in(&line);
            }
            let lines = log.lines("[[upstream_providers]]: ").into_iter();
            lines
                .inspect(|l| assert!(l.contains(" WARN "), "{l}"))
                .collect::<Vec<_>>()
        };
        let own = of(&|| self.start(&format!("{SERVER}{sections}")));
        let tenants = of(&|| self.load(&sections));
        let plain = |lines: &[String]| -> Vec<String> {
            let text = |l: &String| {
                l.split_once("[[upstream_providers]]: ")
                    .unwrap()
                    .1
                    .to_owned()
            };
            lines
                .iter()
                .map(|l| text(l).replace(" tenant=\"acme\"", ""))
                .collect()
        };
        assert!(tenants.iter().all(|l| l.contains("tenant=\"acme\"")));
        assert!(own.iter().all(|l| !l.contains("tenant=")));
        assert_eq!(plain(&own), plain(&tenants));
        plain(&own)
    }
}

/// Every setting is refused, alone and with the others, and the message names the one it found.
#[test]
fn a_file_that_passes_every_check_is_refused_as_not_available_yet() {
    let s = Setup::new();
    s.passes(&[]);
    let before = SECTIONS.split_once("[connect]").unwrap().0;
    let provider = SECTIONS.split_once("[[upstream_providers]]").unwrap().1;
    let provider = provider.split_once("[[upstreams]]").unwrap().0;
    let provider = format!("{before}[[upstream_providers]]{provider}");
    // Nothing that is turned off is accepted either.
    for (text, setting) in [
        (format!("{before}[connect]\n"), "[connect]"),
        (format!("{before}[connect]\nenabled = false\n"), "[connect]"),
        (provider, "[[upstream_providers]]"),
    ] {
        for error in [s.start(&format!("{SERVER}{text}")), s.load(&text)] {
            assert!(error.contains(&format!("{setting} {NOT_YET}")), "{error}");
        }
    }
    let error = s.start(&format!("{SERVER}{SECTIONS}"));
    assert!(error.contains(&format!("[connect] {NOT_YET}")), "{error}");
    // With none of them the start goes on to the refusal of [encryption], and a tenant loads.
    let error = s.start(&format!("{SERVER}{before}"));
    assert!(
        error.contains("[encryption] is not accepted yet"),
        "{error}"
    );
    s.f.write("acme", &before.replace("PLANNER", &hex64('a')));
    s.f.load("acme").unwrap();
}

/// The refusal knows every setting by itself, also one that a check before it would refuse.
#[test]
fn each_setting_alone_is_refused() {
    let with = |text: &str| Config::from_toml(text).unwrap().refuse_user_connections();
    with("").unwrap();
    with("[[upstreams]]\nname = \"a\"\nurl = \"https://a.test\"\n").unwrap();
    for (text, setting) in [
        ("[connect]\n", "[connect]"),
        (
            "[[upstream_providers]]\nname = \"a\"\nclient_id = \"c\"\nclient_secret_path = \"s\"\n",
            "[[upstream_providers]]",
        ),
        (
            "[[upstreams]]\nname = \"a\"\nurl = \"https://a.test\"\n\
             [upstreams.credential]\nkind = \"user_connection\"\n",
            "[upstreams.credential] kind = \"user_connection\"",
        ),
    ] {
        let error = with(text).unwrap_err().to_string();
        assert!(
            error.starts_with(&format!("{setting} {NOT_YET}")),
            "{error}"
        );
    }
}

/// What the rules leave open passes them.
#[test]
fn what_the_rules_allow_passes_every_check() {
    let s = Setup::new();
    let oid = format!("{CLAIMS}\nuser_key_claim = \"oid\"");
    let longest = "a".repeat(2_048);
    let tool = |line: &str| format!("{TOOL}\n{line}");
    for changes in [
        &[(ENABLED, "enabled = true\nmax_connection_days = 1")][..],
        &[(ENABLED, "enabled = true\nmax_connection_days = 3650")],
        // Several of each.
        &[("", SECOND_SIGN_IN), ("", SECOND_TOOL), ("", WIKI)],
        // Scopes of a sign-in.
        &[(SIGN_IN, &format!("{SIGN_IN}\nscopes = [\"openid\"]"))],
        &[(CLAIMS, &oid)],
        &[
            (CLAIMS, &oid),
            (
                SIGN_IN,
                &format!("{SIGN_IN}\nscopes = [\"profile\", \"openid\", \"email\"]"),
            ),
        ],
        // The claim of a provider that the entry does not name.
        &[
            (
                "jwks_url = \"https://other-idp.test/jwks\"",
                "jwks_url = \"https://other-idp.test/jwks\"\n\
                 attribute_claims = [\"oid\"]\nuser_key_claim = \"oid\"",
            ),
            (SIGN_IN, &format!("{SIGN_IN}\nscopes = [\"openid\"]")),
        ],
        // Loopback without TLS.
        &[
            (AUTHORIZE, &with(AUTHORIZE, "http://127.0.0.1:9/authorize")),
            (TOKEN, &with(TOKEN, "http://localhost:9/token")),
            (ISSUER, &with(ISSUER, "http://[::1]:9")),
        ],
        &[(URL, "url = \"http://127.0.0.1:9/mcp\"")],
        // The other keys of an entry.
        &[(ISSUER, &format!("{ISSUER}\niss_required = true"))],
        &[(ISSUER, "")],
        &[(SCOPES, "")],
        &[(PARAMS, "")],
        &[(TOKEN, &with(TOKEN, "https://auth.tracker.test/token?p=1"))],
        &[(
            TOOL,
            &tool("revoke_url = \"https://auth.tracker.test/revoke\""),
        )],
        &[(TOOL, &tool("client_auth = \"client_secret_post\""))],
        &[(TOOL, &tool("client_auth = \"client_secret_basic\""))],
        &[(TOOL, &tool("resource = \"urn:tracker\""))],
        &[(TOOL, &tool("resource = \"https://tracker.test/mcp?a=b\""))],
        &[(TOOL, &tool("pkce = false"))],
        &[(TOOL, &tool("allow_non_expiring = true"))],
        &[(TOOL, &tool("kind = \"oauth\""))],
        &[(TOOL, &with(TOOL, &longest))],
        &[(SCOPES, &format!("scopes = [{longest:?}]"))],
        &[(
            PARAMS,
            &format!("extra_authorize_params = {{ access_type = \"offline\", a-B = {longest:?} }}"),
        )],
        // Two upstreams of one tool on one origin, however it is written.
        &[(
            "",
            &changed(
                WIKI,
                &[
                    (
                        "\"https://wiki.test/mcp\"",
                        "\"https://TRACKER.test:443/b\"",
                    ),
                    ("provider = \"wiki\"", PROVIDER),
                ],
            ),
        )],
    ] {
        s.passes(changes);
    }
}

/// The kinds that know their own addresses.
#[test]
fn github_and_slack_have_the_addresses_of_their_kind() {
    let s = Setup::new();
    let of = |kind: &str, extra: &[(&'static str, String)]| -> Vec<(&'static str, String)> {
        let mut all = vec![
            (TOOL, format!("{TOOL}\nkind = {kind:?}")),
            (AUTHORIZE, String::new()),
            (TOKEN, String::new()),
        ];
        all.extend_from_slice(extra);
        all
    };
    let check = |changes: &[(&'static str, String)], want: Option<&str>| {
        let changes: Vec<Change<'_>> = changes.iter().map(|(a, b)| (*a, b.as_str())).collect();
        match want {
            Some(want) => s.refused(&changes, want),
            None => s.passes(&changes),
        }
    };
    // `prompt` is attenuo's own at GitHub.
    let no_prompt = (PARAMS, String::new());
    let add = |line: &str| (SCOPES, format!("{SCOPES}\n{line}"));
    check(&of("github", std::slice::from_ref(&no_prompt)), None);
    check(&of("slack", &[]), None);
    for base in [
        "https://github.corp.test",
        "https://github.corp.test:8443/",
        "http://127.0.0.1:9",
    ] {
        check(
            &of(
                "github",
                &[no_prompt.clone(), add(&format!("base_url = {base:?}"))],
            ),
            None,
        );
    }
    for base in [
        "https://github.corp.test/api/v3",
        "https://github.corp.test/?a=b",
        "https://github.corp.test?",
        "https://github.corp.test\\",
        "https://github.corp.test/..",
        "https://github.corp.test/x/..",
        "https://github.corp.test//",
        "https:///github.corp.test",
        "https:github.corp.test",
    ] {
        check(
            &of(
                "github",
                &[no_prompt.clone(), add(&format!("base_url = {base:?}"))],
            ),
            Some("`tracker`: base_url must be scheme, host and port"),
        );
    }
    for name in ["prompt", "Prompt"] {
        let params = PARAMS.replace("prompt", name);
        check(
            &of("github", &[(PARAMS, params)]),
            Some("must not set `prompt` with kind = \"github\""),
        );
    }
    for name in ["github", "slack"] {
        for (key, value) in [
            ("authorize_url", "https://auth.tracker.test/a"),
            ("token_url", "https://auth.tracker.test/a"),
            ("revoke_url", "https://auth.tracker.test/a"),
            ("client_auth", "client_secret_post"),
        ] {
            check(
                &of(
                    name,
                    &[no_prompt.clone(), add(&format!("{key} = {value:?}"))],
                ),
                Some(&format!("`tracker`: {key} is only for kind = \"oauth\"")),
            );
        }
    }
    // An answer without `iss` can be refused where something is known to compare it with.
    let required = |base: &str| {
        let line = add(&format!("{base}\niss_required = true"));
        of(
            "github",
            &[no_prompt.clone(), (ISSUER, String::new()), line],
        )
    };
    check(&required(""), None);
    check(
        &required("base_url = \"https://github.corp.test\""),
        Some("`tracker`: iss_required = true needs issuer"),
    );
    let base = add("base_url = \"https://github.corp.test\"");
    check(
        &of("slack", std::slice::from_ref(&base)),
        Some("base_url is only for kind = \"github\""),
    );
    check(&[base], Some("base_url is only for kind = \"github\""));
    // Two scopes in one entry, at a tool that puts a comma between them.
    let comma = (SCOPES, "scopes = [\"chat:write,admin\"]".to_owned());
    check(
        &of("slack", std::slice::from_ref(&comma)),
        Some("a scope has a comma"),
    );
    check(&[comma], None);
    // The other kind has to be told.
    for (line, key) in [(AUTHORIZE, "authorize_url"), (TOKEN, "token_url")] {
        s.refused(
            &[(line, "")],
            &format!("`tracker`: kind = \"oauth\" needs {key}"),
        );
    }
    s.refused(
        &[(TOOL, &format!("{TOOL}\nkind = \"gitlab\""))],
        "unknown variant",
    );
}

/// The addresses of a GitHub, however its host is written, and its issuer where GitHub names it.
#[test]
fn each_github_has_its_own_api_and_github_com_its_issuer() {
    let entry = |lines: &str| {
        let text = format!(
            "[[upstream_providers]]\nname = \"a\"\nclient_id = \"c\"\n\
             client_secret_path = \"s\"\n{lines}"
        );
        let mut config = Config::from_toml(&text).unwrap();
        config.upstream_providers.remove(0)
    };
    let github = |base: &str| entry(&format!("kind = \"github\"\nbase_url = {base:?}\n"));
    let known = Some("https://github.com/login/oauth");
    let unset = entry("kind = \"github\"\n");
    let called = |p: &crate::config::UpstreamProvider| {
        let urls = p.called_urls().into_iter();
        urls.map(|(_, url)| url).collect::<Vec<_>>()
    };
    assert_eq!(
        called(&unset),
        ["https://github.com", "https://api.github.com"]
    );
    assert_eq!(unset.known_issuer(), known);
    for (base, origin, api, issuer) in [
        (
            "https://github.com",
            "https://github.com",
            "https://api.github.com",
            known,
        ),
        (
            "https://GitHub.com:443/",
            "https://github.com",
            "https://api.github.com",
            known,
        ),
        (
            "https://octocorp.ghe.com",
            "https://octocorp.ghe.com",
            "https://api.octocorp.ghe.com",
            None,
        ),
        (
            "https://OctoCorp.GHE.com/",
            "https://octocorp.ghe.com",
            "https://api.octocorp.ghe.com",
            None,
        ),
        (
            "https://github.corp.test:8443/",
            "https://github.corp.test:8443",
            "https://github.corp.test:8443/api/v3",
            None,
        ),
        // Names that only look like the other two.
        (
            "https://ghe.com",
            "https://ghe.com",
            "https://ghe.com/api/v3",
            None,
        ),
        (
            "https://a.octocorp.ghe.com",
            "https://a.octocorp.ghe.com",
            "https://a.octocorp.ghe.com/api/v3",
            None,
        ),
        (
            "https://octocorp-ghe.com",
            "https://octocorp-ghe.com",
            "https://octocorp-ghe.com/api/v3",
            None,
        ),
        (
            "https://github.com.corp.test",
            "https://github.com.corp.test",
            "https://github.com.corp.test/api/v3",
            None,
        ),
        (
            "http://[::1]:9",
            "http://[::1]:9",
            "http://[::1]:9/api/v3",
            None,
        ),
    ] {
        let p = github(base);
        assert_eq!(p.github_origin().as_deref(), Some(origin), "{base}");
        assert_eq!(p.github_api().as_deref(), Some(api), "{base}");
        assert_eq!(called(&p), [origin, api], "{base}");
        assert_eq!(p.known_issuer(), issuer, "{base}");
    }
    // The file's own value comes first, and no other kind has GitHub's.
    let own = entry("kind = \"github\"\nissuer = \"https://x.test\"\n");
    assert_eq!(own.known_issuer(), Some("https://x.test"));
    for kind in ["oauth", "slack"] {
        let p = entry(&format!("kind = {kind:?}\n"));
        assert_eq!(
            (p.known_issuer(), p.github_origin(), p.github_api()),
            (None, None, None)
        );
    }
}

/// Without a value the kind says whether a PKCE challenge is sent, and the file keeps that it
/// has none.
#[test]
fn pkce_without_a_value_is_up_to_the_kind() {
    let provider = |lines: &str| {
        let tool = format!("{TOOL}\n{lines}");
        Config::from_toml(&changed(SECTIONS, &[(TOOL, &tool)])).unwrap()
    };
    for (kind, sent) in [("oauth", true), ("github", true), ("slack", false)] {
        let kind = format!("kind = {kind:?}");
        let of = |line: &str| {
            let config = provider(&format!("{kind}\n{line}"));
            let digests = config.section_digests().unwrap();
            (config.upstream_providers[0].clone(), digests)
        };
        let (unset, without) = of("");
        assert_eq!((unset.pkce, unset.sends_pkce()), (None, sent), "{kind}");
        for value in [true, false] {
            let (set, with) = of(&format!("pkce = {value}"));
            assert_eq!((set.pkce, set.sends_pkce()), (Some(value), value), "{kind}");
            assert_eq!(without.differing(&with), ["[[upstream_providers]]"]);
        }
    }
}

#[test]
fn names_and_numbers_of_entries_are_checked() {
    let s = Setup::new();
    let sign_ins = |n: usize| -> String {
        (0..n)
            .map(|i| SECOND_SIGN_IN.replace("partner\"", &format!("p{i}\"")))
            .collect()
    };
    let tools = |n: usize| -> String {
        (0..n)
            .map(|i| SECOND_TOOL.replace("\"wiki\"", &format!("\"w{i}\"")))
            .collect()
    };
    s.passes(&[("", &sign_ins(31)), ("", &tools(31))]);
    // A tenant's file is refused by the bounds of its lists, which name a list after its table.
    let many = changed(SECTIONS, &[("", &sign_ins(32))]);
    for (error, list) in [
        (s.start(&format!("{SERVER}{many}")), "[[connect.sign_in]]"),
        (s.load(&many), "[connect] sign_in"),
    ] {
        let want = format!("{list} has 33 entries; at most 32 are allowed");
        assert!(error.contains(&want), "{want}: {error}");
    }
    s.refused(
        &[("", &tools(32))],
        "[[upstream_providers]] has 33 entries; at most 32 are allowed",
    );
    let name = format!("name = {:?}", "a".repeat(65));
    for bad in [
        "name = \"\"",
        "name = \"a/b\"",
        "name = \"a b\"",
        "name = \"..\"",
        &name,
    ] {
        s.refused(
            &[("name = \"company\"", bad)],
            "[[connect.sign_in]] entry 0: name must be 1 to 64",
        );
        s.refused(
            &[("", SECOND_TOOL), ("name = \"wiki\"", bad)],
            "[[upstream_providers]] entry 1: name must be 1 to 64",
        );
    }
    s.refused(
        &[("", SECOND_SIGN_IN), ("\"partner\"", "\"company\"")],
        "[[connect.sign_in]] `company`: the name is listed twice",
    );
    s.refused(
        &[("", SECOND_TOOL), ("\"wiki\"", "\"tracker\"")],
        "[[upstream_providers]] `tracker`: the name is listed twice",
    );
    // A mistake is named also while the pages are off.
    s.refused(
        &[
            (ENABLED, "enabled = false"),
            (SIGN_IN, "client_id = \"planner\""),
        ],
        "[[connect.sign_in]] `company`: client_id is the id of an [[agents]] entry",
    );
    // One client of one provider is one choice for the user. The same id at another provider is
    // another client.
    let same = |idp: &str| {
        SECOND_SIGN_IN
            .replace("attenuo-at-partner", "attenuo-connect")
            .replace("https://other-idp.test", idp)
    };
    s.refused(
        &[("", &same("https://idp.test"))],
        "[[connect.sign_in]] `partner`: idp and client_id are those of the entry `company`",
    );
    s.passes(&[("", &same("https://other-idp.test"))]);
    // As many upstreams with a login as with an exchanged token.
    let upstreams = |n: usize| -> String {
        (0..n)
            .map(|i| {
                WIKI.replace("name = \"wiki\"", &format!("name = \"u{i}\""))
                    .replace("https://wiki.test", "https://tracker.test")
                    .replace("provider = \"wiki\"", PROVIDER)
            })
            .collect()
    };
    s.passes(&[("", &upstreams(127))]);
    s.refused(
        &[("", &upstreams(128))],
        "129 entries have a credential of kind = \"user_connection\", and the most is 128",
    );
    for days in ["0", "3651"] {
        s.refused(
            &[(ENABLED, &format!("{ENABLED}\nmax_connection_days = {days}"))],
            "[connect] max_connection_days must be from 1 to 3650",
        );
    }
    s.refused(
        &[(ENABLED, "enabled = true\nmax_connection_days = -1")],
        "max_connection_days",
    );
    // Turned on, the pages need a provider.
    let sign_in = SECTIONS.split_once("[[connect.sign_in]]").unwrap().1;
    let sign_in = sign_in.split_once("[[upstream_providers]]").unwrap().0;
    let sign_in = format!("[[connect.sign_in]]{sign_in}");
    s.refused(
        &[(&sign_in, "")],
        "[connect] needs at least one [[connect.sign_in]] entry",
    );
    // Keys that nothing knows.
    for (at, key) in [
        (ENABLED, "[connect]"),
        (SIGN_IN, "sign_in"),
        (TOOL, "upstream_providers"),
    ] {
        s.refused(&[(at, &format!("{at}\nsurprise = 1"))], "unknown field");
        s.refused(&[(at, &format!("{at}\nsurprise = 1"))], key);
    }
}

/// Every address is `https://` or on this machine, and holds no user and no fragment.
#[test]
fn every_address_is_checked() {
    let s = Setup::new();
    let revoke = "revoke_url = \"https://auth.tracker.test/revoke\"";
    let base = "base_url = \"https://github.corp.test\"";
    let github = format!("{TOOL}\nkind = \"github\"\n{base}");
    let revoke_there = format!("{TOKEN}\n{revoke}");
    let github_there = [
        (TOOL, github.as_str()),
        (AUTHORIZE, ""),
        (TOKEN, ""),
        (PARAMS, ""),
    ];
    let revoke_there = [(TOKEN, revoke_there.as_str())];
    let places: [(&[Change<'_>], &str); 5] = [
        (&[], AUTHORIZE),
        (&[], TOKEN),
        (&[], ISSUER),
        (&revoke_there, revoke),
        (&github_there, base),
    ];
    for (before, line) in places {
        let key = line.split(" = ").next().unwrap();
        s.passes(before);
        for (url, want) in [
            ("http://10.0.0.5/x", "must be https://"),
            ("http://tool.test/x", "must be https://"),
            ("ftp://tool.test/x", "must be https://"),
            ("https://user@tool.test/", "carries user info"),
            ("https://user:pw@tool.test/", "carries user info"),
            ("https://tool.test/#x", "has a fragment"),
            ("https://tool.test/ x", "must be 1 to 2048 characters"),
            ("tool.test", "not a URL"),
            ("", "must be 1 to 2048 characters"),
        ] {
            let sections = changed(SECTIONS, before);
            let sections = changed(&sections, &[(line, &with(line, url))]);
            let at = format!("[[upstream_providers]] `tracker`: {key}");
            let error = s.start(&format!("{SERVER}{sections}"));
            assert!(
                error.contains(&at) && error.contains(want),
                "{url}: {error}"
            );
            // In a tenant's file the egress rule may be the first to refuse it.
            let error = s.load(&sections);
            let egress = format!("[[upstream_providers]] `tracker` {key}: the URL is refused");
            assert!(
                error.contains(&egress) || (error.contains(&at) && error.contains(want)),
                "{url}: {error}"
            );
        }
    }
    s.refused(
        &[(
            AUTHORIZE,
            &with(AUTHORIZE, "https://auth.tracker.test/authorize?state=1"),
        )],
        "`tracker`: authorize_url has a query",
    );
    s.refused(
        &[(ISSUER, &with(ISSUER, "https://auth.tracker.test/?a=b"))],
        "`tracker`: issuer has a query",
    );
    s.refused(
        &[(ISSUER, "iss_required = true")],
        "`tracker`: iss_required = true needs issuer",
    );
    for resource in [
        "tracker",
        "",
        "https://tracker.test/#x",
        "https://user@tracker.test/",
        "https://tracker.test/a b",
    ] {
        s.refused(
            &[(TOOL, &format!("{TOOL}\nresource = {resource:?}"))],
            "`tracker`: resource must be an absolute URI",
        );
    }
}

/// The address users come back to is made from `public_url`.
#[test]
fn the_pages_need_a_public_url_of_their_own_kind() {
    let mut s = Setup::new();
    let public = "public_url = \"https://attenuo.example\"";
    let start =
        |s: &Setup, line: &str| s.start(&format!("{}{SECTIONS}", SERVER.replace(public, line)));
    let error = start(&s, "");
    assert!(
        error.contains("[connect] needs [server] public_url"),
        "{error}"
    );
    for (url, want) in [
        ("http://attenuo.example", "public_url: must be https://"),
        (
            "https://user@attenuo.example",
            "public_url carries user info",
        ),
        ("https://attenuo.example/#x", "public_url has a fragment"),
        ("https://attenuo.example/?x", "public_url has a query"),
        ("https://attenuo.example//name", "begins with two slashes"),
        ("https://attenuo.example/\\name", "begins with two slashes"),
        ("https://attenuo.example//", "begins with two slashes"),
    ] {
        // `allow_insecure_http` is for the other routes.
        let line = format!("public_url = {url:?}\nallow_insecure_http = true");
        let error = start(&s, &line);
        assert!(error.contains(want), "{url}: {error}");
        s.f.config.server.public_url = Some(url.to_owned());
        let error = s.load(SECTIONS);
        assert!(error.contains(want), "{url}: {error}");
    }
    for url in [
        "http://localhost:8080",
        "https://attenuo.example/base//more/",
    ] {
        let error = start(&s, &format!("public_url = \"{url}\""));
        assert!(error.contains(NOT_YET), "{url}: {error}");
    }
    // Pages that are off need none.
    let text = format!("{}[connect]\n", SERVER.replace(public, ""));
    let error = s.start(&text);
    assert!(error.contains(NOT_YET), "{error}");
}

/// What attenuo sets in the address of a sign-in is set by nobody else.
#[test]
fn extra_parameters_are_none_of_attenuos_own() {
    let s = Setup::new();
    let set = |name: &str| format!("extra_authorize_params = {{ {name:?} = \"x\" }}");
    for name in [
        "client_id",
        "redirect_uri",
        "response_type",
        "response_mode",
        "scope",
        "state",
        "nonce",
        "code_challenge",
        "code_challenge_method",
        "code_verifier",
        "client_secret",
        "user_scope",
        "resource",
        "iss",
        "request",
        "request_uri",
        "login_hint",
    ] {
        s.refused(
            &[(PARAMS, &set(name))],
            &format!("`tracker`: extra_authorize_params must not set `{name}`"),
        );
    }
    s.refused(
        &[(PARAMS, &set("Redirect_URI"))],
        "must not set `redirect_uri`",
    );
    s.refused(
        &[(
            PARAMS,
            "extra_authorize_params = { Prompt = \"login\", prompt = \"consent\" }",
        )],
        "`tracker`: extra_authorize_params: `prompt` is there twice",
    );
    for name in [
        "",
        "user.scope",
        "scope[]",
        "a b",
        "scope ",
        &"a".repeat(65),
    ] {
        s.refused(&[(PARAMS, &set(name))], "a name must be 1 to 64 letters");
    }
    for value in ["", "\\t", "\\u00e9", &"a".repeat(2_049)] {
        s.refused(
            &[(
                PARAMS,
                &format!("extra_authorize_params = {{ prompt = \"{value}\" }}"),
            )],
            "the value of `prompt` must be 1 to 2048 characters",
        );
    }
    let many = |n: usize| {
        let all: Vec<String> = (0..n).map(|i| format!("p{i} = \"x\"")).collect();
        format!("extra_authorize_params = {{ {} }}", all.join(", "))
    };
    s.passes(&[(PARAMS, &many(16))]);
    s.refused(&[(PARAMS, &many(17))], "the most is 16 parameters");
    let long = format!("scopes = [{:?}]", "a".repeat(2_049));
    for scopes in [
        "scopes = [\"\"]",
        "scopes = [\"a b\"]",
        "scopes = ['a\"']",
        &long,
    ] {
        s.refused(
            &[(SCOPES, scopes)],
            "[[upstream_providers]] `tracker`: scopes must be a list",
        );
        s.refused(
            &[(SIGN_IN, &format!("{SIGN_IN}\n{scopes}"))],
            "[[connect.sign_in]] `company`: scopes must be a list",
        );
    }
}

/// No client id is a name that attenuo's own tokens have as their audience, and that of the
/// pages is no agent's.
#[test]
fn a_client_id_is_no_name_of_attenuo_and_the_pages_have_no_agents() {
    let s = Setup::new();
    for (line, at) in [
        (SIGN_IN, "[[connect.sign_in]] `company`"),
        (TOOL, "[[upstream_providers]] `tracker`"),
    ] {
        for value in [
            "https://attenuo.example/mcp/tracker",
            "https://ATTENUO.example:443/mcp",
            "https://attenuo.example/t/beta",
        ] {
            s.refused(
                &[(line, &with(line, value))],
                &format!("{at}: client_id is an MCP endpoint or a tenant's URL"),
            );
        }
        for value in ["", "a b"] {
            s.refused(
                &[(line, &with(line, value))],
                &format!("{at}: client_id must be"),
            );
        }
        // The audience of the server's own tokens. The platform's of a tenant's fixture is the
        // default.
        for (audience, value) in [
            ("attenuo-aud", "attenuo-aud"),
            ("attenuo-aud", "Attenuo-AUD"),
        ] {
            let sections = changed(SECTIONS, &[(line, &with(line, value))]);
            let error = s.start(&format!("{SERVER}{sections}"));
            assert!(SERVER.contains(audience));
            assert!(
                error.contains(&format!("{at}: client_id is [issuer] audience")),
                "{error}"
            );
            let error = s.load(&changed(SECTIONS, &[(line, &with(line, "attenuo"))]));
            assert!(
                error.contains(&format!("{at}: client_id is [issuer] audience")),
                "{error}"
            );
        }
    }
    s.refused(
        &[(SIGN_IN, "client_id = \"planner\"")],
        "[[connect.sign_in]] `company`: client_id is the id of an [[agents]] entry",
    );
    s.refused(
        &[(SIGN_IN, "client_id = \"planner-app\"")],
        "[[connect.sign_in]] `company`: client_id is in [[idps]] client_ids",
    );
    // Of the entry that is not the first, and in that of another provider.
    s.refused(
        &[
            ("", SECOND_SIGN_IN),
            ("\"attenuo-at-partner\"", "\"planner-app\""),
        ],
        "[[connect.sign_in]] `partner`: client_id is in [[idps]] client_ids",
    );
    // An agent may have the name of a client at a tool, which is another place.
    s.passes(&[(TOOL, "client_id = \"planner\"")]);
}

/// An agent that signs in with an actor token needs no `[[agents]]` entry, and its client at the
/// provider has its own id when `client_ids` does not name it. So the pages have the id of no
/// agent that the file names anywhere.
#[test]
fn the_pages_have_the_id_of_no_agent_that_the_file_names() {
    let s = Setup::new();
    let grant = "\n[[root_grants]]\nissuer = \"https://idp.test\"\nagent = \"writer\"\n\
                 capabilities = [\"tracker:*\"]\nmay_act = [\"reader\", \"reviewer\"]\n";
    let trust = "\n[[actor_trust]]\nissuer = \"https://agents.test\"\n\
                 jwks_url = \"https://agents.test/jwks\"\naudience = \"actor-tokens\"\n\
                 subject_to_agent = { \"job-1\" = \"builder\" }\n";
    let clients = (
        "client_ids = { planner = \"planner-app\" }",
        "client_ids = { planner = \"planner-app\", helper = \"helper-app\" }",
    );
    let all = [("", grant), ("", trust), clients];
    s.passes(&all);
    for (id, place) in [
        ("writer", "the agent of a [[root_grants]] entry"),
        ("reviewer", "the id of an agent in [[root_grants]] may_act"),
        (
            "builder",
            "the id of an agent in [[actor_trust]] subject_to_agent",
        ),
        ("helper", "the id of an agent in [[idps]] client_ids"),
        ("helper-app", "in [[idps]] client_ids, so it is"),
    ] {
        let mut changes = all.to_vec();
        let client = with(SIGN_IN, id);
        changes.push((SIGN_IN, &client));
        s.refused(
            &changes,
            &format!("[[connect.sign_in]] `company`: client_id is {place}"),
        );
    }
    // The subject of an actor token is no agent.
    s.passes(&[("", trust), (SIGN_IN, "client_id = \"job-1\"")]);
}

/// An ID token of the pages has the `iss` of the provider and the client of the pages as its
/// `aud`. No `[[actor_trust]]` entry takes a token with these two.
#[test]
fn the_pages_client_is_no_audience_of_actor_tokens() {
    let s = Setup::new();
    let trust = |issuer: &str, audience: &str| {
        format!(
            "\n[[actor_trust]]\nissuer = {issuer:?}\njwks_url = \"https://idp.test/jwks\"\n\
             audience = {audience:?}\n"
        )
    };
    let want = "[[connect.sign_in]] `company`: client_id is the audience of the [[actor_trust]] \
                entry with the same issuer";
    let idp = "https://idp.test";
    s.refused(&[("", &trust(idp, "attenuo-connect"))], want);
    s.passes(&[("", &trust(idp, "actor-tokens"))]);
    s.passes(&[("", &trust("https://agents.test", "attenuo-connect"))]);
    // Also where it is attenuo's own issuer, which a provider may know the pages by.
    let here = "https://issuer.test";
    let named = |audience: &str| {
        let sections = changed(SECTIONS, &[(SIGN_IN, &with(SIGN_IN, here))]);
        s.start(&format!("{SERVER}{sections}{}", trust(idp, audience)))
    };
    let error = named(here);
    assert!(error.contains(want), "{error}");
    let error = named("actor-tokens");
    assert!(error.contains(NOT_YET), "{error}");
    // Keys of a trust domain are not the provider's.
    s.passes(&[(
        "",
        "\n[[actor_trust]]\nspiffe_trust_domain = \"example.test\"\n\
         spiffe_bundle_url = \"https://spire.test/bundle\"\naudience = \"attenuo-connect\"\n",
    )]);
}

/// The user of the pages can be that of a run begun with an ID-JAG only when the pages use the
/// registration that the provider has for attenuo itself: the one it addresses ID-JAGs to, by
/// attenuo's issuer. Whatever its client id is, no check turns it away: an id that the provider
/// made up, attenuo's issuer itself, also where that is the audience of attenuo's tokens too, and
/// the client that the approvals use.
#[test]
fn the_providers_own_registration_of_attenuo_is_accepted() {
    let s = Setup::new();
    s.passes(&[(SIGN_IN, "client_id = \"0oa1b2c3d4e5\"")]);
    s.passes(&[("", &format!("\n[approvals]\n{SIGN_IN}\n"))]);

    let named = |issuer: &str| changed(SECTIONS, &[(SIGN_IN, &with(SIGN_IN, issuer))]);
    let own = "issuer = \"https://issuer.test\"";
    let start = |issuer: &str, audience: &str, client: &str| {
        let server = changed(
            SERVER,
            &[(own, &with(own, issuer)), ("attenuo-aud", audience)],
        );
        s.start(&format!("{server}{}", named(client)))
    };
    let public = "https://attenuo.example";
    let here = "https://issuer.test";
    for (issuer, audience) in [(here, "attenuo-aud"), (public, "attenuo-aud"), (here, here)] {
        // What the server compares the `aud` of an ID-JAG with.
        let text = format!("[issuer]\nissuer = {issuer:?}\naudience = {audience:?}\n");
        let config = Config::from_toml(&text).unwrap();
        assert_eq!(crate::state::issuer_config(&config).unwrap().issuer, issuer);
        let error = start(issuer, audience, issuer);
        assert!(error.contains(NOT_YET), "{issuer} {audience}: {error}");
    }
    // A tenant's issuer is always the audience of its tokens.
    let acme = attenuo_core::TenantId::parse("acme").unwrap();
    let issuer = crate::tenancy::keys::issuer_url(public, &acme);
    let error = s.load(&named(&issuer));
    assert!(error.contains(NO_KEYS), "{error}");
    // Only that very name, and only for the pages.
    let error = start(here, here, "https://issuer.test/");
    assert!(error.contains("client_id is [issuer] audience"), "{error}");
    let error = s.load(&named(&format!("{issuer}/")));
    assert!(error.contains("client_id is [issuer] audience"), "{error}");
    let error = s.load(&changed(SECTIONS, &[(TOOL, &with(TOOL, &issuer))]));
    assert!(error.contains("client_id is [issuer] audience"), "{error}");
    // An agent's client stays an agent's.
    let agents = named(&issuer).replace("\"planner-app\"", &format!("{issuer:?}"));
    let error = s.load(&agents);
    assert!(
        error.contains("client_id is in [[idps]] client_ids"),
        "{error}"
    );
}

/// Users come from an `[[idps]]` entry, never from where workloads come from, and the pages ask
/// for the claim that names them.
#[test]
fn the_provider_of_a_sign_in_is_one_of_people() {
    let s = Setup::new();
    for idp in [
        "https://idp.test/",
        "https://IDP.test",
        "https://unknown.test",
    ] {
        s.refused(
            &[(SIGN_IN_IDP, &with(SIGN_IN_IDP, idp))],
            "[[connect.sign_in]] `company`: idp is not the issuer of an [[idps]] entry",
        );
    }
    s.refused(
        &[
            ("", SECOND_SIGN_IN),
            (
                "idp = \"https://other-idp.test\"",
                "idp = \"https://x.test\"",
            ),
        ],
        "[[connect.sign_in]] `partner`: idp is not the issuer of an [[idps]] entry",
    );
    // A tenant's file has no [[wag_issuers]], and those of the platform are not the tenant's.
    let wag = |issuer: &str| {
        format!(
            "\n[[wag_issuers]]\nprofile = \"draft-carleton-workload-authz-grant-02\"\n\
             issuer = {issuer:?}\njwks_url = \"https://agents.test/jwks\"\n\
             subject_prefix = \"wag/\"\nclient_auth = \"none\"\n\
             capabilities = [\"tracker:read_*\"]\n"
        )
    };
    for issuer in ["https://idp.test", "https://IDP.test:443/"] {
        let error = s.start(&format!("{SERVER}{SECTIONS}{}", wag(issuer)));
        let want = "`company`: idp is also the issuer of a [[wag_issuers]] entry";
        assert!(error.contains(want), "{issuer}: {error}");
    }
    let error = s.start(&format!("{SERVER}{SECTIONS}{}", wag("https://agents.test")));
    assert!(error.contains(NOT_YET), "{error}");
    assert!(s
        .load(&format!("{SECTIONS}{}", wag("https://idp.test")))
        .contains("wag_issuers"));

    let scopes = |list: &str| format!("{SIGN_IN}\nscopes = {list}");
    for list in ["[]", "[\"profile\"]", "[\"OpenID\", \"profile\"]"] {
        s.refused(
            &[(SIGN_IN, &scopes(list))],
            "`company`: scopes must have \"openid\"",
        );
    }
    let oid = format!("{CLAIMS}\nuser_key_claim = \"oid\"");
    s.refused(
        &[
            (CLAIMS, &oid),
            (SIGN_IN, &scopes("[\"openid\", \"email\"]")),
        ],
        "`company`: scopes must have \"profile\"",
    );
    s.refused(
        &[(CLAIMS, "attribute_claims = []\nuser_key_claim = \"oid\"")],
        "user_key_claim = \"oid\" needs \"oid\" in attribute_claims",
    );
}

/// A login is stored sealed or not at all, and a tenant's is sealed with keys of its own.
#[test]
fn the_pages_need_encryption() {
    let mut s = Setup::new();
    let server = SERVER.split_once("[encryption]").unwrap().0;
    let error = s.start(&format!("{server}{SECTIONS}"));
    assert!(error.contains("[connect] needs [encryption]"), "{error}");
    let error = s.start(&format!("{server}[connect]\n"));
    assert!(error.contains(NOT_YET), "{error}");
    // The platform's keys are not the tenant's.
    let encryption = Config::from_toml(&SERVER.replace("AT/", "/run/"))
        .unwrap()
        .encryption;
    assert!(encryption.is_some());
    for section in [None, encryption] {
        s.f.config.encryption = section;
        let error = s.load(SECTIONS);
        assert!(error.contains(NO_KEYS), "{error}");
        assert!(!error.contains(NOT_YET), "{error}");
    }
}

/// The keys of an upstream with this kind, and what else it needs.
#[test]
fn an_upstream_with_a_connection_is_checked() {
    let mut s = Setup::new();
    let at = "[[upstreams]] `tracker` credential";
    s.refused(
        &[(PROVIDER, "")],
        &format!("{at}: kind = \"user_connection\" needs provider"),
    );
    s.refused(
        &[(PROVIDER, "provider = \"Tracker\"")],
        &format!("{at}: provider names no [[upstream_providers]] entry"),
    );
    for (key, line, want) in [
        (
            "secret_path",
            "secret_path = \"AT/idp.secret\"",
            "is refused with kind",
        ),
        ("header", "header = \"x-api-key\"", "is refused with kind"),
        (
            "allow_insecure_http",
            "allow_insecure_http = true",
            "is refused with kind",
        ),
        (
            "broker",
            "broker = \"corp\"",
            "is only for kind = \"user_exchange\"",
        ),
        (
            "scope",
            "scope = \"a\"",
            "is only for kind = \"user_exchange\"",
        ),
        (
            "resource",
            "resource = \"urn:a\"",
            "is only for kind = \"user_exchange\"",
        ),
        (
            "audience",
            "audience = \"a\"",
            "is only for kind = \"user_exchange\"",
        ),
    ] {
        s.refused(
            &[(PROVIDER, &format!("{PROVIDER}\n{line}"))],
            &format!("{at}: {key} {want}"),
        );
    }
    // A tenant's file has no key that names a variable at all.
    let env = changed(
        SECTIONS,
        &[(PROVIDER, &format!("{PROVIDER}\nsecret_env = \"X\""))],
    );
    let error = s.start(&format!("{SERVER}{env}"));
    assert!(
        error.contains("secret_env is refused with kind = \"user_connection\""),
        "{error}"
    );
    assert!(s.load(&env).contains("secret_env is refused"));
    // The key of this kind with another.
    for other in [
        "kind = \"bearer\"",
        "kind = \"user_exchange\"\nbroker = \"corp\"\nscope = \"a\"",
    ] {
        s.refused(
            &[("kind = \"user_connection\"", other)],
            &format!("{at}: provider is only for kind = \"user_connection\""),
        );
    }
    for (url, want) in [
        (
            "http://tracker.test/mcp",
            "the upstream url: must be https://",
        ),
        (
            "https://user@tracker.test/mcp",
            "the upstream url carries user info",
        ),
    ] {
        s.refused(&[(URL, &with(URL, url))], want);
    }
    // The pages have to be there and on.
    let needs = "needs [connect] with enabled = true";
    s.refused(&[(ENABLED, "enabled = false")], needs);
    s.refused(&[(ENABLED, "")], needs);
    let connect = SECTIONS.split_once("[connect]").unwrap().1;
    let connect = connect.split_once("[[upstream_providers]]").unwrap().0;
    s.refused(&[(&format!("[connect]{connect}"), "")], needs);
    // The development mint names any user.
    let mint = "is refused with [dev] allow_root_mint = true";
    let error = s.start(&format!(
        "{SERVER}[dev]\nallow_root_mint = true\n{SECTIONS}"
    ));
    assert!(error.contains(mint), "{error}");
    s.f.config.dev.allow_root_mint = true;
    let error = s.load(SECTIONS);
    assert!(error.contains(mint), "{error}");
}

/// One token goes to one origin.
#[test]
fn upstreams_that_share_a_provider_have_one_origin() {
    let s = Setup::new();
    let shared = changed(WIKI, &[("provider = \"wiki\"", PROVIDER)]);
    for url in [
        "https://wiki.test/mcp",
        "https://tracker.test:8443/mcp",
        "https://tracker.test.evil.test/mcp",
        "http://127.0.0.1/mcp",
    ] {
        s.refused(
            &[("", &shared), ("https://wiki.test/mcp", url)],
            "[[upstreams]] `wiki` credential: its url has another origin (scheme, host and port) \
             than that of the upstream `tracker`",
        );
    }
    // The third of three.
    let third = changed(&shared, &[("\"wiki\"", "\"third\"")]);
    s.refused(
        &[
            ("", &shared),
            ("https://wiki.test/mcp", "https://tracker.test/b"),
            ("", &third),
        ],
        "[[upstreams]] `third` credential: its url has another origin",
    );
    // An upstream of another kind is of no concern.
    let bearer = "\n[[upstreams]]\nname = \"plain\"\nurl = \"https://plain.test/mcp\"\n";
    s.passes(&[("", bearer)]);
}

/// The files are read at the check, by the rules of the other secret and CA files.
#[test]
fn the_files_are_checked() {
    let s = Setup::new();
    for (name, at) in [
        (
            "idp.secret",
            "[[connect.sign_in]] `company`: client_secret_path",
        ),
        (
            "tracker.secret",
            "[[upstream_providers]] `tracker`: client_secret_path",
        ),
    ] {
        for text in ["", "short", "a secret\nin two lines", " space at the start"] {
            s.write_secret(name, text);
            s.refused(&[], at);
        }
        s.write_secret(name, &s.secret);
        s.passes(&[]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |mode: u32| {
                for path in [s.own.join(name), s.f.root("acme").join("files").join(name)] {
                    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
                }
            };
            mode(0o644);
            s.refused(&[], at);
            mode(0o600);
        }
        let error = s.start(&format!("{SERVER}{SECTIONS}").replace(name, "none"));
        assert!(error.contains(at), "{error}");
    }
    let ca = format!("{TOOL}\nca_pem_path = \"AT/ca.pem\"");
    let error = s.start(&format!("{SERVER}{}", changed(SECTIONS, &[(TOOL, &ca)])));
    assert!(
        error.contains("[[upstream_providers]] `tracker`: ca_pem_path"),
        "{error}"
    );
    let write = |text: &str| {
        std::fs::write(s.own.join("ca.pem"), text).unwrap();
        s.f.file("acme", "files/ca.pem", text);
    };
    write("no certificate");
    s.refused(
        &[(TOOL, &ca)],
        "[[upstream_providers]] `tracker`: ca_pem_path",
    );
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    write(&params.self_signed(&key).unwrap().pem());
    s.passes(&[(TOOL, &ca)]);
}

/// A tenant's files are in its directory, the hosts it names are held to the egress rule, and
/// nothing of the platform's settings is its own.
#[test]
fn a_tenants_settings_stay_within_its_bounds() {
    let mut s = Setup::new();
    s.f.secret("beta", "beta.secret", &s.secret);
    let outside = s.f.root("beta").join("beta.secret");
    let outside = outside.display();
    for (file, at) in [
        (
            "idp.secret",
            "[[connect.sign_in]] `company` client_secret_path",
        ),
        (
            "tracker.secret",
            "[[upstream_providers]] `tracker` client_secret_path",
        ),
    ] {
        for path in [outside.to_string(), "../beta/beta.secret".to_owned()] {
            let error = s.load(&SECTIONS.replace(&format!("AT/{file}"), &path));
            assert!(error.contains(at), "{path}: {error}");
        }
    }
    let ca = format!("{TOOL}\nca_pem_path = \"{outside}\"");
    let error = s.load(&changed(SECTIONS, &[(TOOL, &ca)]));
    assert!(
        error.contains("[[upstream_providers]] `tracker` ca_pem_path"),
        "{error}"
    );
    for (at, key) in [(SIGN_IN, "client_secret_env"), (TOOL, "client_secret_env")] {
        let line = format!("{at}\n{key} = \"ATTENUO_ADMIN_TOKEN\"");
        assert!(s.load(&changed(SECTIONS, &[(at, &line)])).contains(key));
    }

    // Each host that the server itself would call.
    let elsewhere = "https://elsewhere.example/x";
    let revoke = format!("{TOKEN}\nrevoke_url = {elsewhere:?}");
    for (from, to, at) in [
        (TOKEN, with(TOKEN, elsewhere), "token_url"),
        (TOKEN, revoke, "revoke_url"),
    ] {
        let error = s.load(&changed(SECTIONS, &[(from, &to)]));
        let want = format!("[[upstream_providers]] `tracker` {at}: the URL is refused");
        assert!(error.contains(&want), "{error}");
    }
    // The sign-in page of a tool is opened by the browser alone.
    let error = s.load(&changed(
        SECTIONS,
        &[(AUTHORIZE, &with(AUTHORIZE, elsewhere))],
    ));
    assert!(error.contains(NO_KEYS), "{error}");
    let known = |kind: &str, extra: &str| {
        let tool = format!("{TOOL}\nkind = {kind:?}\n{extra}");
        changed(
            SECTIONS,
            &[(TOOL, &tool), (AUTHORIZE, ""), (TOKEN, ""), (PARAMS, "")],
        )
    };
    let base = format!("base_url = {:?}", "https://github.elsewhere.example");
    let error = s.load(&known("github", &base));
    assert!(
        error.contains("`tracker` base_url: the URL is refused"),
        "{error}"
    );
    for (host, kind) in [
        ("github.com", "github"),
        ("api.github.com", "github"),
        ("slack.com", "slack"),
    ] {
        let allow = &mut s.f.config.tenancy.as_mut().unwrap().egress_allow;
        let all = allow.clone();
        allow.retain(|h| h != host);
        let error = s.load(&known(kind, ""));
        let want = format!("`tracker` kind = \"{kind}\": the URL is refused");
        assert!(error.contains(&want), "{host}: {error}");
        s.f.config.tenancy.as_mut().unwrap().egress_allow = all;
    }
    // Written out, the default of `base_url` is the default, and each GitHub has its own API.
    let allowed = |s: &mut Setup, host: &str| {
        let allow = &mut s.f.config.tenancy.as_mut().unwrap().egress_allow;
        allow.retain(|h| !h.contains("github.com") && !h.contains("ghe.com"));
        allow.push(host.to_owned());
    };
    let all = s.f.config.tenancy.as_ref().unwrap().egress_allow.clone();
    for (host, api) in [
        ("github.com", "api.github.com"),
        ("octocorp.ghe.com", "api.octocorp.ghe.com"),
    ] {
        let text = known("github", &format!("base_url = \"https://{host}\""));
        allowed(&mut s, host);
        let error = s.load(&text);
        let want = "`tracker` base_url: the URL is refused";
        assert!(error.contains(want) && error.contains(api), "{error}");
        let allow = &mut s.f.config.tenancy.as_mut().unwrap().egress_allow;
        allow.push(api.to_owned());
        let error = s.load(&text);
        assert!(error.contains(NO_KEYS), "{error}");
    }
    s.f.config.tenancy.as_mut().unwrap().egress_allow = all;
    // The discovery document of a sign-in is at the issuer, whatever `jwks_url` says.
    let moved = SECTIONS
        .replace(
            "issuer = \"https://idp.test\"",
            "issuer = \"https://idp.elsewhere.example\"",
        )
        .replace(SIGN_IN_IDP, "idp = \"https://idp.elsewhere.example\"");
    let error = s.load(&moved);
    let want = "[[connect.sign_in]] `company` idp (its discovery document): the URL is refused";
    assert!(error.contains(want), "{error}");

    // The platform's settings are not the tenant's.
    let platform = SECTIONS
        .replace("AT/", "/run/")
        .replace("PLANNER", &hex64('a'));
    let platform = Config::from_toml(&platform).unwrap();
    s.f.config.connect = platform.connect;
    s.f.config.upstream_providers = platform.upstream_providers;
    let connect = SECTIONS.split_once("[connect]").unwrap().1;
    let connect = connect.split_once("[[upstream_providers]]").unwrap().0;
    let error = s.load(&changed(SECTIONS, &[(&format!("[connect]{connect}"), "")]));
    assert!(
        error.contains("needs [connect] with enabled = true"),
        "{error}"
    );
    let provider = SECTIONS.split_once("[[upstream_providers]]").unwrap().1;
    let provider = provider.split_once("[[upstreams]]").unwrap().0;
    let error = s.load(&changed(
        SECTIONS,
        &[(&format!("[[upstream_providers]]{provider}"), "")],
    ));
    assert!(
        error.contains("provider names no [[upstream_providers]] entry"),
        "{error}"
    );
    let without = SECTIONS.split_once("[connect]").unwrap().0;
    s.f.write("acme", &without.replace("PLANNER", &hex64('a')));
    s.f.load("acme").unwrap();
}

/// What is accepted and may be a mistake is a warning, and nothing else is one.
#[test]
fn each_warning_is_there_for_its_cause_alone() {
    let s = Setup::new();
    let one = |changes: &[Change<'_>], want: &str, names: &str| {
        let lines = s.warnings(changes);
        assert_eq!(lines.len(), 1, "{changes:?}: {lines:?}");
        assert!(
            lines[0].contains(want) && lines[0].contains(names),
            "{lines:?}"
        );
    };
    let none = |changes: &[Change<'_>]| assert_eq!(s.warnings(changes), Vec::<String>::new());
    none(&[]);
    none(&[("", SECOND_TOOL), ("", WIKI)]);
    one(
        &[("", SECOND_TOOL)],
        "no upstream uses this entry",
        "provider=wiki",
    );
    one(&[(ISSUER, "")], "has no issuer", "provider=tracker");
    one(
        &[(TOOL, &format!("{TOOL}\npkce = false"))],
        "pkce = false",
        "provider=tracker",
    );

    // The issuer of github.com is known, that of another GitHub is not, and whether `pkce` has a
    // value counts, not what the kind does without one.
    let known = |lines: &str| changed(TOOL, &[(TOOL, &format!("{TOOL}\n{lines}"))]);
    let of_kind = |lines: &str| {
        s.warnings(&[
            (TOOL, &known(lines)),
            (AUTHORIZE, ""),
            (TOKEN, ""),
            (PARAMS, ""),
            (ISSUER, ""),
        ])
    };
    let github = "kind = \"github\"";
    assert_eq!(of_kind(github), Vec::<String>::new());
    let there = format!("{github}\nbase_url = \"https://GitHub.com/\"");
    assert_eq!(of_kind(&there), Vec::<String>::new());
    let elsewhere = format!("{github}\nbase_url = \"https://ghe.test\"");
    let lines = of_kind(&elsewhere);
    assert!(
        lines.len() == 1 && lines[0].contains("has no issuer"),
        "{lines:?}"
    );
    let slack = format!("kind = \"slack\"\n{ISSUER}");
    let slack_of = |line: &str| {
        let tool = format!("{TOOL}\n{slack}{line}");
        s.warnings(&[(ISSUER, ""), (TOOL, &tool), (AUTHORIZE, ""), (TOKEN, "")])
    };
    assert_eq!(slack_of(""), Vec::<String>::new());
    assert_eq!(slack_of("\npkce = true"), Vec::<String>::new());
    let lines = slack_of("\npkce = false");
    assert!(
        lines.len() == 1 && lines[0].contains("pkce = false"),
        "{lines:?}"
    );

    // Two entries of one client at one tool, for two origins.
    let same_tool = [
        ("", SECOND_TOOL),
        ("", WIKI),
        ("attenuo-at-wiki", "attenuo-at-tracker"),
        (
            "https://auth.wiki.test/token",
            "https://AUTH.tracker.test:443/oauth/token/",
        ),
    ];
    one(
        &same_tool,
        "their upstreams have two origins",
        "provider=wiki other=tracker",
    );
    // One origin, another client, another tool, and an entry that nothing uses.
    let mut one_origin = same_tool.to_vec();
    one_origin.push(("https://wiki.test/mcp", "https://tracker.test/wiki"));
    none(&one_origin);
    none(&[same_tool[0], same_tool[1], same_tool[3]]);
    none(&same_tool[..3]);
    one(
        &[same_tool[0], same_tool[2], same_tool[3]],
        "no upstream uses this entry",
        "provider=wiki",
    );
    // At a tool whose address the kind knows.
    let github = "kind = \"github\"";
    let mut both = SECTIONS.to_owned() + SECOND_TOOL + WIKI;
    for line in [
        AUTHORIZE,
        TOKEN,
        PARAMS,
        "authorize_url = \"https://auth.wiki.test/authorize\"",
        "token_url = \"https://auth.wiki.test/token\"",
    ] {
        both = changed(&both, &[(line, "")]);
    }
    let both = both
        .replace(
            "client_id = \"attenuo-at-wiki\"",
            &format!("{TOOL}\n{github}"),
        )
        .replacen(TOOL, &format!("{TOOL}\n{github}"), 1);
    one(
        &[(SECTIONS, &both)],
        "their upstreams have two origins",
        "provider=wiki",
    );
    let elsewhere = both.replacen(
        github,
        &format!("{github}\nbase_url = \"https://ghe.test\""),
        1,
    );
    none(&[(SECTIONS, &elsewhere)]);
}

/// A tenant's quiet load logs nothing of it. What a policy reload logs in its place is the same
/// function.
#[test]
fn a_quiet_check_logs_no_warning() {
    let s = Setup::new();
    let text = changed(SECTIONS, &[("", SECOND_TOOL)])
        .replace("AT/", &format!("{}/", s.own.display()))
        .replace("PLANNER", &hex64('a'));
    let mut config =
        Config::from_toml(&format!("[encryption]\nbackend = \"file\"\n{text}")).unwrap();
    config.server.public_url = Some("https://attenuo.example".into());
    for (quiet, lines) in [(true, 0), (false, 1)] {
        let log = Logged::default();
        let _log = tracing::subscriber::set_default(log.subscriber());
        config.check_user_connections_of(None, quiet).unwrap();
        assert_eq!(log.lines("no upstream uses this entry").len(), lines);
    }
}

/// `max_connection_days` keeps apart a file with the default and one with no value: the two mean
/// something else for the connections that are there, and are two configurations.
#[test]
fn whether_the_file_has_a_number_of_days_is_kept() {
    let connect = |text: &str| Config::from_toml(text).unwrap();
    let without = connect("[connect]\nenabled = true\n");
    let default = crate::config::DEFAULT_MAX_CONNECTION_DAYS;
    let with = connect(&format!(
        "[connect]\nenabled = true\nmax_connection_days = {default}\n"
    ));
    let days = |c: &Config| c.connect.as_ref().unwrap().max_connection_days;
    assert_eq!((days(&without), days(&with)), (None, Some(180)));
    let digests = |c: &Config| c.section_digests().unwrap();
    assert_eq!(digests(&without).differing(&digests(&with)), ["[connect]"]);
}

/// A file without the new settings has the digests it had, and one with them has a digest for
/// each section, which every key changes.
#[test]
fn the_digests_know_the_new_sections_only_when_they_are_there() {
    let plain = "[[upstreams]]\nname = \"a\"\nurl = \"https://a.test\"\n\
                 [upstreams.credential]\nkind = \"bearer\"\nsecret_path = \"s\"\n";
    let config = Config::from_toml(plain).unwrap();
    let json = serde_json::to_value(&config).unwrap();
    assert!(json.get("connect").is_none() && json.get("upstream_providers").is_none());
    assert_eq!(
        json["upstreams"][0]["credential"],
        serde_json::json!({"kind": "bearer", "secret_path": "s"})
    );
    let file: spec::TenantFile = toml::from_str(plain).unwrap();
    let json = serde_json::to_value(&file).unwrap();
    assert!(json.get("connect").is_none() && json.get("upstream_providers").is_none());

    let base = Config::from_toml(SECTIONS)
        .unwrap()
        .section_digests()
        .unwrap();
    let extra = |line: &str, key: &str| format!("{line}\n{key}");
    for (from, to, section) in [
        (ENABLED, "enabled = false".to_owned(), "[connect]"),
        (SIGN_IN, with(SIGN_IN, "x"), "[connect]"),
        (
            SIGN_IN,
            extra(SIGN_IN, "scopes = [\"openid\"]"),
            "[connect]",
        ),
        ("AT/idp.secret", "AT/x".to_owned(), "[connect]"),
        (TOOL, with(TOOL, "x"), "[[upstream_providers]]"),
        (
            AUTHORIZE,
            with(AUTHORIZE, "https://x.test"),
            "[[upstream_providers]]",
        ),
        (
            TOKEN,
            with(TOKEN, "https://x.test"),
            "[[upstream_providers]]",
        ),
        (
            ISSUER,
            extra(ISSUER, "iss_required = true"),
            "[[upstream_providers]]",
        ),
        (
            PARAMS,
            PARAMS.replace("consent", "login"),
            "[[upstream_providers]]",
        ),
        (TOOL, extra(TOOL, "pkce = false"), "[[upstream_providers]]"),
        (
            TOOL,
            extra(TOOL, "allow_non_expiring = true"),
            "[[upstream_providers]]",
        ),
        (PROVIDER, "provider = \"x\"".to_owned(), "[[upstreams]]"),
    ] {
        let other = Config::from_toml(&changed(SECTIONS, &[(from, &to)])).unwrap();
        let differing = base.differing(&other.section_digests().unwrap());
        assert_eq!(differing, [section], "{to}");
    }
}

/// A secret that stands where it does not belong is in no message and in no `Debug`.
#[test]
fn a_secret_in_the_wrong_place_is_not_shown() {
    let s = Setup::new();
    let secret = &s.secret;
    let in_user = format!("https://attenuo:{secret}@tool.test/x");
    let in_query = format!("https://tool.test/x?client_secret={secret}");
    // `refused` looks for the secret in each message.
    let inline = format!("{TOOL}\nclient_secret = {secret:?}");
    s.refused(&[(TOOL, &inline)], "client_secret");
    let inline = format!("{SIGN_IN}\nclient_secret = {secret:?}");
    s.refused(&[(SIGN_IN, &inline)], "client_secret");
    s.refused(
        &[(TOKEN, &with(TOKEN, &in_user))],
        "token_url carries user info",
    );
    s.refused(
        &[(AUTHORIZE, &with(AUTHORIZE, &in_query))],
        "authorize_url has a query",
    );
    s.refused(&[(SIGN_IN_IDP, &with(SIGN_IN_IDP, &in_user))], "idp");
    let spaced = format!("{secret} x");
    s.refused(&[(TOOL, &with(TOOL, &spaced))], "client_id must be");
    s.refused(&[(SIGN_IN, &with(SIGN_IN, &spaced))], "client_id must be");
    for params in [
        format!("extra_authorize_params = {{ client_secret = {secret:?} }}"),
        format!("extra_authorize_params = {{ prompt = \"{secret}\\n\" }}"),
        format!("extra_authorize_params = {{ \"{secret}.\" = \"x\" }}"),
    ] {
        s.refused(&[(PARAMS, &params)], "extra_authorize_params");
    }

    for url in [&in_user, &in_query] {
        for (line, key) in [
            (AUTHORIZE, "authorize_url"),
            (TOKEN, "token_url"),
            (ISSUER, "issuer"),
            (SCOPES, "revoke_url"),
            (SCOPES, "base_url"),
            (SCOPES, "resource"),
            (SIGN_IN_IDP, "idp"),
        ] {
            let text = changed(SECTIONS, &[(line, &format!("{key} = {url:?}"))]);
            let config = Config::from_toml(&text).unwrap();
            let shown = format!("{:?} {:#?}", config.connect, config.upstream_providers);
            s.no_secret_in(&shown);
            assert!(shown.contains("[not shown]"), "{shown}");
        }
    }
    for (kind, key) in [("user_connection", "provider"), ("user_exchange", "broker")] {
        let text = format!(
            "[[upstreams]]\nname = \"a\"\nurl = \"https://a.test\"\n[upstreams.credential]\n\
             kind = {kind:?}\n{key} = {in_user:?}\n"
        );
        let shown = format!("{:?}", Config::from_toml(&text).unwrap().upstreams);
        s.no_secret_in(&shown);
        assert!(
            shown.contains(&format!("{key}: Some(\"[not shown]\")")),
            "{shown}"
        );
    }
    let params = format!("extra_authorize_params = {{ audience = {secret:?} }}");
    let config = Config::from_toml(&changed(SECTIONS, &[(PARAMS, &params)])).unwrap();
    let shown = format!("{config:?}");
    s.no_secret_in(&shown);
    for known in [
        "audience",
        "https://auth.tracker.test/oauth/token",
        "AT/tracker.secret",
    ] {
        assert!(shown.contains(known), "{shown}");
    }
}

/// A server that runs tenants refuses the settings in its own file, and a tenant whose file has
/// them is not served, while the others are.
#[tokio::test]
async fn beside_tenancy_the_settings_are_refused_for_the_server_and_for_each_tenant() {
    let s = Setup::new();
    let db = s.f.dir.with_file_name("tenants.sqlite");
    let server = format!(
        "[server]\nlisten = \"127.0.0.1:0\"\npublic_url = \"https://attenuo.example\"\n\
         [audit]\nsqlite_path = {:?}\n[admin]\nserve_on_main_listener = true\n\
         token = \"{}\"\n\
         [tenancy]\nenabled = true\ndirectory = {:?}\nkeys_directory = {:?}\n\
         egress_allow = [\"*.test\"]\n",
        db.display().to_string(),
        admin_token(),
        s.f.dir.display().to_string(),
        s.f.dir.with_file_name("keys").display().to_string(),
    );
    let ask = attenuo_audit::EnableCommand {
        operator: "ops".into(),
        dry_run: false,
        at: time::OffsetDateTime::now_utc(),
    };
    let config = Config::from_toml(&server).unwrap();
    // Makes the store; the start itself is refused, since the store is not marked yet.
    assert!(crate::build(&config).is_err());
    attenuo_audit::sqlite::enable_tenancy(&db, &ask).unwrap();
    let own = Config::from_toml(&format!("{server}[connect]\n")).unwrap();
    let Err(error) = crate::build(&own) else {
        panic!("a server that runs tenants started with [connect]");
    };
    let error = format!("{error:#}");
    assert!(error.contains(&format!("[connect] {NOT_YET}")), "{error}");

    // One start for all the tenants: a server that has ended lets go of its store a moment later.
    s.f.write("beta", "");
    s.f.write("corp", "[connect]\n");
    let sections = SECTIONS
        .replace("AT/", "files/")
        .replace("PLANNER", &hex64('a'));
    s.f.write("acme", &sections);
    let (app, _state) = crate::build(&config).unwrap();
    for (tenant, status) in [
        ("acme", StatusCode::NOT_FOUND),
        ("beta", StatusCode::OK),
        ("corp", StatusCode::NOT_FOUND),
    ] {
        let keys = format!("/t/{tenant}/.well-known/jwks.json");
        assert_eq!(send(&app, "GET", &keys, "").await.0, status, "{tenant}");
    }
    let (status, tenants) = send(&app, "GET", "/admin/tenants", &admin_token()).await;
    assert_eq!(status, StatusCode::OK);
    let tenants = tenants.to_string();
    for why in [NO_KEYS, &format!("[connect] {NOT_YET}")] {
        assert!(tenants.contains(why), "{why}: {tenants}");
    }
    s.no_secret_in(&tenants);
}
