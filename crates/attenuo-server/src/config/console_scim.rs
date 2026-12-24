//! `[admin_ui.scim]`: the identity provider ends console access (ADR-0045).
//!
//! **Experimental.** A start with the section logs a warning that says so. The provider can send
//! accounts and groups ([`crate::scim`]). Without the section nothing changes, and it is not
//! serialized when absent, so the section digests are as before.
//!
//! **What it settles.** `join_claim` is the ID token claim whose value is the provider's id of
//! the person (`externalId`). A sign-in and a step-up are refused when the account with that id
//! was switched off, and a session is found by it when the account is switched off later. So the
//! claim must hold a value that never changes, never passes to another person and that no person
//! can set for themselves. The names that surely do not are refused
//! ([`Config::check_console_scim`]); for the others only the operator can know.
//!
//! **Reload.** `POST /admin/operators/reload` reads `[[admin_ui.scim.tokens]]` again
//! ([`scim_tokens_from_toml`]). Every other key, and turning the section on or off, takes a
//! restart.

use std::net::SocketAddr;

use attenuo_audit::UnknownAccounts;
use serde::{Deserialize, Serialize};

use super::console_oidc::{claim_name_ok, REGISTERED_CLAIMS};
use super::{
    rfc3339_option, ClientCertificates, Config, ServerTlsSection, PLACEHOLDER_ADMIN_TOKENS,
    PLACEHOLDER_CLIENT_SECRETS,
};

/// Most entries of `[[admin_ui.scim.tokens]]`: the token in use, and the next one while it is
/// changed.
pub const MAX_SCIM_TOKENS: usize = 2;
/// The range of `max_accounts`.
pub const MAX_ACCOUNTS_RANGE: (usize, usize) = (1, 100_000);
/// The range of `max_groups`.
pub const MAX_GROUPS_RANGE: (usize, usize) = (1, 10_000);
/// The range of `max_members`.
pub const MAX_MEMBERS_RANGE: (usize, usize) = (1, 200_000);

/// The range of `requests_per_minute`.
pub const SCIM_REQUESTS_RANGE: (u64, u64) = (1, 100_000);

/// Claims with names and contact data of the person. They change, and a provider may give the
/// value to another person later, so none can be `join_claim`. Compared without ASCII case.
const CHANGING_CLAIMS: &[&str] = &[
    "email",
    "email_verified",
    "preferred_username",
    "upn",
    "unique_name",
    "name",
    "given_name",
    "family_name",
    "middle_name",
    "nickname",
    "profile",
    "picture",
    "website",
    "gender",
    "birthdate",
    "zoneinfo",
    "locale",
    "phone_number",
    "phone_number_verified",
    "address",
    "updated_at",
];

/// Claims that hold one value for a whole company, for the token or for a group of people, so
/// many people have the same one: none can be `join_claim`. Compared without ASCII case.
const SHARED_CLAIMS: &[&str] = &[
    "tid",
    "ver",
    "idp",
    "hd",
    "org_id",
    "client_id",
    "scope",
    "scp",
    "groups",
    "roles",
    "entitlements",
];

/// `[admin_ui.scim]`. See the module docs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleScimSection {
    /// The address of the listener the provider calls (the `scim` module): one of its own, never
    /// that of another listener of the server.
    pub listen: SocketAddr,
    /// The provider's name in the audit log: `[a-z0-9_-]{1,64}`, never `admin` (the rule of an
    /// operator's name).
    pub name: String,
    /// The ID token claim whose value is the provider's `externalId` of the person: `sub`, or
    /// another claim whose value never changes, never passes to another person, and that no
    /// person can set for themselves: whoever can edit it can sign in as another account, so
    /// also after their own is switched off.
    pub join_claim: String,
    /// What a sign-in gets when the provider never sent the account. No default.
    pub unknown_accounts: UnknownAccountsRule,
    /// A proxy in front of the listener ends TLS. Off loopback the listener needs this or
    /// [`tls`](Self::tls), not both.
    #[serde(default)]
    pub tls_proxy: bool,
    /// Most accounts kept, deleted ones included. Default 5000, 1 to 100000.
    #[serde(default = "default_max_accounts")]
    pub max_accounts: usize,
    /// Most groups kept. Default 500, 1 to 10000.
    #[serde(default = "default_max_groups")]
    pub max_groups: usize,
    /// Most memberships kept, over all groups. Default 20000, 1 to 200000.
    #[serde(default = "default_max_members")]
    pub max_members: usize,
    /// Most calls of the provider a minute, 429 above it. Default 600, 1 to 100000. Calls that
    /// take access away (an `active: false`, a delete, a change that can take someone out of a
    /// group) are counted apart, with as many of their own, so that no number of other calls
    /// holds them up. Each node counts on its own; only
    /// the leader answers.
    #[serde(default = "default_requests_per_minute")]
    pub requests_per_minute: u64,
    /// `[admin_ui.scim.tls]`: the listener speaks TLS with this certificate and key. The keys
    /// are those of `[server.tls]`, but the listener asks for no client certificate.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<ServerTlsSection>,
    /// `[[admin_ui.scim.tokens]]`: the bearer tokens the provider may use, one or two.
    #[serde(default)]
    pub tokens: Vec<ConsoleScimToken>,
}

/// `[admin_ui.scim] unknown_accounts`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnknownAccountsRule {
    /// The sign-in is refused.
    Refuse,
    /// The sign-in goes on to the role check: for the time until the provider has sent every
    /// account.
    Allow,
}

impl From<UnknownAccountsRule> for UnknownAccounts {
    fn from(rule: UnknownAccountsRule) -> Self {
        match rule {
            UnknownAccountsRule::Refuse => Self::Refuse,
            UnknownAccountsRule::Allow => Self::Allow,
        }
    }
}

/// One `[[admin_ui.scim.tokens]]` entry. The file holds only the token's digest, as in
/// `[[admin.operators]]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsoleScimToken {
    /// SHA-256 of the bearer token, 64 lowercase hex characters.
    pub token_sha256: String,
    /// When the token stops working: an RFC 3339 time with an offset, as `expires_at` of an
    /// `[[admin.operators]]` entry. Without it the token works until the entry is removed.
    #[serde(
        default,
        with = "rfc3339_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub expires_at: Option<time::OffsetDateTime>,
}

fn default_max_accounts() -> usize {
    5_000
}
fn default_max_groups() -> usize {
    500
}
fn default_max_members() -> usize {
    20_000
}
fn default_requests_per_minute() -> u64 {
    600
}

/// Whether `list` holds `claim`, without regard to ASCII case.
fn holds(list: &[&str], claim: &str) -> bool {
    list.iter().any(|c| c.eq_ignore_ascii_case(claim))
}

/// The rules of `join_claim`: a well-formed name of a claim that may hold an id of one person.
fn check_join_claim(claim: &str) -> anyhow::Result<()> {
    const USE: &str = "Use \"sub\", or another claim whose value the provider never changes, \
                       never gives to another person and lets no person set for themselves";
    if !claim_name_ok(claim) {
        anyhow::bail!(
            "[admin_ui.scim] join_claim must be a claim name of 1 to 128 bytes with no control \
             character"
        );
    }
    if claim == "sub" {
        return Ok(());
    }
    if holds(REGISTERED_CLAIMS, claim) {
        anyhow::bail!(
            "[admin_ui.scim] join_claim = \"{claim}\" does not name the person: it is about the \
             provider, the token or the sign-in (claim names are case-sensitive; the subject is \
             \"sub\"). {USE}"
        );
    }
    if holds(CHANGING_CLAIMS, claim) {
        anyhow::bail!(
            "[admin_ui.scim] join_claim = \"{claim}\" can change or pass to another person, so \
             switching an account off could miss its session or block someone else. {USE}"
        );
    }
    if holds(SHARED_CLAIMS, claim) {
        anyhow::bail!(
            "[admin_ui.scim] join_claim = \"{claim}\" has the same value for many people, so \
             it cannot tell one account from another. {USE}"
        );
    }
    Ok(())
}

/// Whether `digest` is that of the empty token or of a token or secret that examples and docs
/// use ([`PLACEHOLDER_ADMIN_TOKENS`], [`PLACEHOLDER_CLIENT_SECRETS`]).
fn is_example_token(digest: &[u8; 32]) -> bool {
    use sha2::Digest as _;
    std::iter::once(&"")
        .chain(PLACEHOLDER_ADMIN_TOKENS)
        .chain(PLACEHOLDER_CLIENT_SECRETS)
        .any(|t| sha2::Sha256::digest(t.as_bytes()).as_slice() == digest)
}

/// The rules of `[[admin_ui.scim.tokens]]` that need nothing else of the config: one or two
/// entries, each digest well formed and of no example token, the two different.
///
/// # Errors
///
/// The first rule broken. The message names the entry by its number, never a digest.
pub(crate) fn check_scim_tokens(tokens: &[ConsoleScimToken]) -> anyhow::Result<()> {
    if tokens.is_empty() || tokens.len() > MAX_SCIM_TOKENS {
        anyhow::bail!(
            "[admin_ui.scim] needs one or {MAX_SCIM_TOKENS} [[admin_ui.scim.tokens]] entries, \
             not {}",
            tokens.len()
        );
    }
    let mut seen = Vec::with_capacity(tokens.len());
    for (i, t) in tokens.iter().enumerate() {
        let at = i + 1;
        let digest = crate::operators::parse_token_sha256(&t.token_sha256)
            .map_err(|e| anyhow::anyhow!("[[admin_ui.scim.tokens]] entry {at}: {e}"))?;
        if seen.contains(&digest) {
            anyhow::bail!(
                "[[admin_ui.scim.tokens]] entry {at} has the token_sha256 of an entry before \
                 it; give each entry a token of its own"
            );
        }
        if is_example_token(&digest) {
            anyhow::bail!(
                "[[admin_ui.scim.tokens]] entry {at} is the digest of an empty token or of one \
                 that examples use; make a token of its own, for example with `openssl rand \
                 -hex 32`"
            );
        }
        seen.push(digest);
    }
    Ok(())
}

/// `[[admin_ui.scim.tokens]]` as a config file's text has them, for
/// `POST /admin/operators/reload`: `Ok(None)` when the file has no `[admin_ui.scim]`. Only the
/// entries are read; the other keys are not looked at (they take a restart).
///
/// # Errors
///
/// The text is not TOML, or the entries are not well formed or break a rule of
/// `check_scim_tokens`. An error names the line and key and quotes no value.
pub fn scim_tokens_from_toml(text: &str) -> anyhow::Result<Option<Vec<ConsoleScimToken>>> {
    #[derive(Deserialize)]
    struct Doc {
        #[serde(default)]
        admin_ui: Option<Ui>,
    }
    #[derive(Deserialize)]
    struct Ui {
        #[serde(default)]
        scim: Option<Scim>,
    }
    #[derive(Deserialize)]
    struct Scim {
        #[serde(default)]
        tokens: Vec<ConsoleScimToken>,
    }
    let doc: Doc =
        toml::from_str(text).map_err(|e| anyhow::anyhow!(super::toml_error_text(text, &e)))?;
    let Some(scim) = doc.admin_ui.and_then(|u| u.scim) else {
        return Ok(None);
    };
    check_scim_tokens(&scim.tokens)?;
    Ok(Some(scim.tokens))
}

impl ConsoleScimSection {
    /// The rules that need nothing outside the section.
    fn check_alone(&self) -> anyhow::Result<()> {
        crate::operators::check_operator_name(&self.name)
            .map_err(|e| anyhow::anyhow!("[admin_ui.scim] name: {e}"))?;
        check_join_claim(&self.join_claim)?;
        for (key, value, (least, most)) in [
            ("max_accounts", self.max_accounts, MAX_ACCOUNTS_RANGE),
            ("max_groups", self.max_groups, MAX_GROUPS_RANGE),
            ("max_members", self.max_members, MAX_MEMBERS_RANGE),
        ] {
            if !(least..=most).contains(&value) {
                anyhow::bail!("[admin_ui.scim] {key} must be {least} to {most}, not {value}");
            }
        }
        let (least, most) = SCIM_REQUESTS_RANGE;
        if !(least..=most).contains(&self.requests_per_minute) {
            anyhow::bail!(
                "[admin_ui.scim] requests_per_minute must be {least} to {most}, not {}",
                self.requests_per_minute
            );
        }
        match &self.tls {
            Some(tls) if tls.client_certificates != ClientCertificates::Off => anyhow::bail!(
                "[admin_ui.scim.tls] client_certificates = \"optional\" is not supported: the \
                 provider is known by its bearer token. Remove the key"
            ),
            Some(_) if self.tls_proxy => anyhow::bail!(
                "[admin_ui.scim] tls_proxy = true and [admin_ui.scim.tls] contradict each \
                 other: TLS ends at a proxy or at the listener. Keep one of the two"
            ),
            None if !self.tls_proxy && !self.listen.ip().is_loopback() => anyhow::bail!(
                "[admin_ui.scim] listen = {} is not a loopback address and the provider's \
                 bearer token would cross the network without TLS. Set [admin_ui.scim.tls], or \
                 tls_proxy = true when a proxy in front of this address ends TLS",
                self.listen
            ),
            _ => {}
        }
        check_scim_tokens(&self.tokens)
    }
}

impl Config {
    /// Startup check of `[admin_ui.scim]` (call it after [`apply_env`](Self::apply_env) and
    /// [`check_admin_operators`](Self::check_admin_operators)): the rules of its own keys; it
    /// needs `[admin_ui] enabled` and `[admin_ui.oidc]`; there is no `[encryption]`; `listen` is
    /// no other listener's address; and no entry of `[[admin_ui.scim.tokens]]` is the digest of
    /// `[admin] token` or of an `[[admin.operators]]` entry, expired or not. Nothing without the
    /// section.
    ///
    /// # Errors
    ///
    /// The first rule broken. The message never holds a digest or a token.
    pub fn check_console_scim(&self) -> anyhow::Result<()> {
        let Some(scim) = &self.admin_ui.scim else {
            return Ok(());
        };
        if !self.admin_ui.enabled || self.admin_ui.oidc.is_none() {
            anyhow::bail!(
                "[admin_ui.scim] needs console sign-in: set [admin_ui] enabled = true and \
                 [admin_ui.oidc]"
            );
        }
        if self.encryption.is_some() {
            anyhow::bail!(
                "[admin_ui.scim] and [encryption] cannot be used together yet: the accounts and \
                 groups the provider sends are stored in clear. Remove one of the two"
            );
        }
        scim.check_alone()?;
        let forwarded = self.server.forwarded_client_cert.as_ref();
        let others = [
            Some(("[server] listen", self.server.listen)),
            self.admin.listen.map(|a| ("[admin] listen", a)),
            Some(("[admin_ui] listen", self.admin_ui.listen)),
            (self.metrics.enabled).then_some(("[metrics] listen", self.metrics.listen)),
            forwarded.map(|f| ("[server.forwarded_client_cert] listen", f.listen)),
        ];
        for (name, addr) in others.into_iter().flatten() {
            if crate::forwarded::same_socket(scim.listen, addr) {
                anyhow::bail!(
                    "[admin_ui.scim] listen = {} is {name} too: the provider's calls need an \
                     address of their own (for example 127.0.0.1:9104)",
                    scim.listen
                );
            }
        }
        let admin = crate::operators::AdminCredentials::from_config(&self.admin)?;
        crate::console_scim::ScimTokens::from_entries(&scim.tokens)?.check_apart(&admin)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::operators::token_sha256_hex;
    use serde_json::json;

    /// A digest of `[[admin_ui.scim.tokens]]`, made here so that none is in the source.
    fn digest(of: &str) -> String {
        token_sha256_hex(of)
    }

    /// A config the section is accepted in.
    fn config() -> Config {
        let mut cfg = Config::default();
        cfg.admin.token = Some("legacy".into());
        cfg.admin_ui.enabled = true;
        cfg.admin_ui.oidc = Some(
            serde_json::from_value(json!({
                "issuer": "https://idp.example",
                "client_id": "console",
                "redirect_uri": "https://console.example/admin/ui/callback",
            }))
            .unwrap(),
        );
        cfg.admin_ui.scim = Some(section(json!({})).unwrap());
        cfg
    }

    /// The section with the required keys, and `with` over them.
    fn section(with: serde_json::Value) -> Result<ConsoleScimSection, serde_json::Error> {
        let mut v = json!({
            "listen": "127.0.0.1:9104",
            "name": "corp-idp",
            "join_claim": "sub",
            "unknown_accounts": "refuse",
            "tokens": [{ "token_sha256": digest("one") }],
        });
        for (k, x) in with.as_object().unwrap() {
            v[k] = x.clone();
        }
        serde_json::from_value(v)
    }

    /// Why the config with the section changed by `with` is refused; it is never empty of a
    /// reason, and holds no digest.
    fn refused(with: serde_json::Value) -> String {
        let mut cfg = config();
        cfg.admin_ui.scim = Some(section(with.clone()).unwrap());
        let e = cfg
            .check_console_scim()
            .expect_err(&with.to_string())
            .to_string();
        for secret in ["one", "two", "legacy", "alice-token"] {
            assert!(!e.contains(&digest(secret)), "{e}");
        }
        e
    }

    fn accepted(with: serde_json::Value) {
        let mut cfg = config();
        cfg.admin_ui.scim = Some(section(with.clone()).unwrap());
        cfg.check_console_scim()
            .unwrap_or_else(|e| panic!("{with}: {e}"));
    }

    /// The commented sections of `config/example.toml` for the console's provider start a server
    /// once they are taken out of their comments and hold a digest.
    #[test]
    fn the_example_config_has_a_section_that_is_accepted() {
        let example = include_str!("../../../../config/example.toml");
        let lines: Vec<&str> = example
            .lines()
            .skip_while(|l| *l != "# [admin_ui.oidc]")
            .map_while(|l| l.strip_prefix("# "))
            .filter(|l| {
                let key = l.split_once(" = ").map_or("", |(key, _)| key);
                l.starts_with('[') || (!key.is_empty() && !key.contains(' '))
            })
            .collect();
        let text = format!("[admin_ui]\nenabled = true\n{}\n", lines.join("\n"))
            .replace("<64 hex characters>", &digest("one"));
        let cfg: Config = toml::from_str(&text).unwrap_or_else(|e| panic!("{e}: {text}"));
        cfg.check_console_scim().unwrap();
        let scim = cfg.admin_ui.scim.unwrap();
        assert_eq!(
            (scim.max_accounts, scim.max_groups, scim.max_members),
            (
                default_max_accounts(),
                default_max_groups(),
                default_max_members()
            )
        );
        assert!(scim.tokens[0].expires_at.is_some());
        assert_eq!(cfg.admin_ui.oidc.unwrap().roles.len(), 1);
    }

    /// The file's form, with its defaults; and what is required: `unknown_accounts` has no
    /// default, so that nobody lets unknown accounts in without saying so.
    #[test]
    fn the_section_is_read_with_its_defaults() {
        let text = format!(
            "[admin_ui.scim]\nlisten = \"127.0.0.1:9104\"\nname = \"corp-idp\"\n\
             join_claim = \"sub\"\nunknown_accounts = \"allow\"\n\
             [[admin_ui.scim.tokens]]\ntoken_sha256 = \"{}\"\n\
             [[admin_ui.scim.tokens]]\ntoken_sha256 = \"{}\"\n\
             expires_at = 2027-01-31T00:00:00Z\n",
            digest("one"),
            digest("two"),
        );
        let scim = Config::from_toml(&text).unwrap().admin_ui.scim.unwrap();
        assert_eq!(scim.unknown_accounts, UnknownAccountsRule::Allow);
        assert_eq!(
            UnknownAccounts::from(scim.unknown_accounts),
            UnknownAccounts::Allow
        );
        assert_eq!(
            UnknownAccounts::from(UnknownAccountsRule::Refuse),
            UnknownAccounts::Refuse
        );
        assert_eq!(
            (scim.max_accounts, scim.max_groups, scim.max_members),
            (5_000, 500, 20_000)
        );
        assert!(!scim.tls_proxy && scim.tls.is_none());
        assert_eq!(scim.tokens.len(), 2);
        assert!(scim.tokens[0].expires_at.is_none() && scim.tokens[1].expires_at.is_some());
        for key in ["listen", "name", "join_claim", "unknown_accounts"] {
            let without: String = text
                .lines()
                .filter(|l| !l.starts_with(key))
                .map(|l| format!("{l}\n"))
                .collect();
            let e = format!("{:#}", Config::reparse(&without, no_env()).unwrap_err());
            assert!(e.contains(key), "{key}: {e}");
        }
        for (from, to) in [
            ("\"allow\"", "\"maybe\""),
            ("\"allow\"", "true"),
            ("name =", "nome ="),
            ("expires_at =", "expires ="),
            ("2027-01-31T00:00:00Z", "\"next year\""),
        ] {
            assert!(
                Config::from_toml(&text.replace(from, to)).is_err(),
                "{from} -> {to}"
            );
        }
    }

    fn no_env() -> std::iter::Empty<(String, String)> {
        std::iter::empty()
    }

    /// Without the section nothing is serialized, so the section digests of a config without it
    /// are as before. With it, a change of the tokens alone is not a change that needs a
    /// restart (the operators reload reads them), and any other key is.
    #[test]
    fn the_section_digests_leave_the_tokens_out() {
        let none = Config::default();
        let v = serde_json::to_value(&none).unwrap();
        assert!(v["admin_ui"].get("scim").is_none(), "{v}");

        let base = config();
        let differs = |f: &dyn Fn(&mut ConsoleScimSection)| {
            let mut other = base.clone();
            f(other.admin_ui.scim.as_mut().unwrap());
            base.section_digests()
                .unwrap()
                .differing(&other.section_digests().unwrap())
        };
        assert!(differs(&|s| s.tokens[0].token_sha256 = digest("two")).is_empty());
        assert_eq!(differs(&|s| s.join_claim = "oid".into()), ["[admin_ui]"]);
        assert_eq!(differs(&|s| s.max_groups = 7), ["[admin_ui]"]);
        let mut off = base.clone();
        off.admin_ui.scim = None;
        assert_eq!(
            base.section_digests()
                .unwrap()
                .differing(&off.section_digests().unwrap()),
            ["[admin_ui]"]
        );
    }

    /// `join_claim`: `sub`, and other claims that may hold an id, are accepted. A claim about
    /// the token, a name or an address that changes or passes on, and one that many people
    /// share are refused, in any case, and the message says what to use.
    #[test]
    fn the_join_claim_must_be_able_to_name_one_person() {
        for ok in [
            "sub",
            "oid",
            "employee_id",
            "https://idp.example/claims/user-id",
            "externalId",
        ] {
            accepted(json!({ "join_claim": ok }));
        }
        // Spelled out here, so that a name lost from a list of the code fails this test.
        let refused_claims = [
            // The provider, the token and the sign-in.
            "iss",
            "aud",
            "exp",
            "iat",
            "nbf",
            "jti",
            "nonce",
            "azp",
            "auth_time",
            "acr",
            "amr",
            "at_hash",
            "c_hash",
            "s_hash",
            "sid",
            // Names and contact data.
            "email",
            "email_verified",
            "preferred_username",
            "upn",
            "unique_name",
            "name",
            "given_name",
            "family_name",
            "middle_name",
            "nickname",
            "profile",
            "picture",
            "website",
            "gender",
            "birthdate",
            "zoneinfo",
            "locale",
            "phone_number",
            "phone_number_verified",
            "address",
            "updated_at",
            // One value for a company or a token.
            "tid",
            "ver",
            "idp",
            "hd",
            "org_id",
            "client_id",
            "scope",
            "scp",
            // One value for a group of people.
            "groups",
            "roles",
            "entitlements",
        ];
        for claim in refused_claims {
            let mut mixed = claim.to_owned();
            mixed[..1].make_ascii_uppercase();
            for c in [claim.to_owned(), claim.to_ascii_uppercase(), mixed] {
                let e = refused(json!({ "join_claim": c }));
                assert!(e.contains(&format!("join_claim = \"{c}\"")), "{e}");
                assert!(e.contains("Use \"sub\""), "{e}");
            }
        }
        // `sub` in another case is another claim: refused rather than read as `sub`.
        assert!(refused(json!({ "join_claim": "Sub" })).contains("case-sensitive"));
        for bad in [String::new(), "x".repeat(129), "a\nb".into(), "a\0".into()] {
            assert!(refused(json!({ "join_claim": bad })).contains("a claim name of 1 to 128"));
        }
        accepted(json!({ "join_claim": "x".repeat(128) }));
    }

    /// The name is an operator's name, and the three bounds have ranges.
    #[test]
    fn the_name_and_the_bounds_are_checked() {
        for bad in ["", "admin", "Corp", "a b", "a.b"] {
            assert!(
                refused(json!({ "name": bad })).contains("[admin_ui.scim] name"),
                "{bad}"
            );
        }
        for (key, most) in [
            ("max_accounts", 100_000),
            ("max_groups", 10_000),
            ("max_members", 200_000),
        ] {
            accepted(json!({ key: 1 }));
            accepted(json!({ key: most }));
            for bad in [0, most + 1] {
                let e = refused(json!({ key: bad }));
                assert!(e.contains(&format!("{key} must be 1 to {most}")), "{e}");
            }
        }
    }

    /// Off loopback the provider's token must not cross the network in clear: TLS at the
    /// listener, or at a proxy the operator names, never both.
    #[test]
    fn the_listener_needs_tls_off_loopback() {
        let tls = json!({ "cert_pem_path": "a.crt", "key_pem_path": "a.key" });
        for listen in ["10.0.0.5:9104", "0.0.0.0:9104", "[::]:9104"] {
            let e = refused(json!({ "listen": listen }));
            assert!(e.contains("not a loopback address"), "{e}");
            accepted(json!({ "listen": listen, "tls_proxy": true }));
            accepted(json!({ "listen": listen, "tls": tls }));
        }
        accepted(json!({ "tls": tls }));
        for listen in ["127.0.0.1:9104", "10.0.0.5:9104"] {
            let e = refused(json!({ "listen": listen, "tls": tls, "tls_proxy": true }));
            assert!(e.contains("contradict"), "{e}");
        }
        let mut asks = tls;
        asks["client_certificates"] = json!("optional");
        let e = refused(json!({ "tls": asks }));
        assert!(e.contains("client_certificates"), "{e}");
    }

    /// The listener has an address of its own: another listener's is refused, also when one of
    /// the two is the unspecified address on the same port.
    #[test]
    fn the_listener_has_an_address_of_its_own() {
        type Set = fn(&mut Config, SocketAddr);
        let others: [(&str, Set); 5] = [
            ("[server] listen", |c, a| c.server.listen = a),
            ("[admin] listen", |c, a| c.admin.listen = Some(a)),
            ("[admin_ui] listen", |c, a| c.admin_ui.listen = a),
            ("[metrics] listen", |c, a| {
                c.metrics.enabled = true;
                c.metrics.listen = a;
            }),
            ("[server.forwarded_client_cert] listen", |c, a| {
                c.server.forwarded_client_cert = Some(crate::config::ForwardedClientCertSection {
                    listen: a,
                    trusted_peers: vec!["127.0.0.1".into()],
                });
            }),
        ];
        for (name, set) in others {
            for addr in ["127.0.0.1:9104", "0.0.0.0:9104"] {
                let mut cfg = config();
                set(&mut cfg, addr.parse().unwrap());
                let e = cfg.check_console_scim().expect_err(name).to_string();
                assert!(e.contains(&format!("is {name} too")), "{e}");
            }
            let mut cfg = config();
            set(&mut cfg, "127.0.0.1:9105".parse().unwrap());
            cfg.check_console_scim().unwrap();
        }
        // A listener that is off has no address.
        let mut cfg = config();
        cfg.metrics.listen = "127.0.0.1:9104".parse().unwrap();
        cfg.check_console_scim().unwrap();
    }

    /// It needs the console and its sign-in.
    #[test]
    fn it_needs_console_sign_in() {
        let mut no_oidc = config();
        no_oidc.admin_ui.oidc = None;
        let mut no_console = config();
        no_console.admin_ui.enabled = false;
        for cfg in [no_oidc, no_console] {
            let e = cfg.check_console_scim().unwrap_err().to_string();
            assert!(e.contains("needs console sign-in"), "{e}");
        }
        Config::default().check_console_scim().unwrap();
    }

    /// The accounts are stored in clear, so it does not go with `[encryption]`: the message names
    /// both. Without the section `[encryption]` is no matter of this check.
    #[test]
    fn it_does_not_go_with_encryption() {
        let mut cfg = config();
        cfg.encryption = Some(serde_json::from_value(json!({ "backend": "file" })).unwrap());
        let e = cfg.check_console_scim().unwrap_err().to_string();
        assert!(
            e.contains("[admin_ui.scim] and [encryption] cannot be used together"),
            "{e}"
        );
        cfg.admin_ui.scim = None;
        cfg.check_console_scim().unwrap();
    }

    /// One or two entries, well formed and different, and none the token of `[admin] token` or
    /// of an operator, also one that has expired, nor an empty one or one from an example.
    #[test]
    fn the_tokens_are_the_providers_alone() {
        let entry = |of: &str| json!({ "token_sha256": digest(of) });
        accepted(json!({ "tokens": [entry("one"), entry("two")] }));
        for tokens in [
            json!([]),
            json!([entry("one"), entry("two"), entry("three")]),
        ] {
            assert!(refused(json!({ "tokens": tokens })).contains("one or 2"));
        }
        let e = refused(json!({ "tokens": [entry("one"), entry("one")] }));
        assert!(
            e.contains("entry 2 has the token_sha256 of an entry"),
            "{e}"
        );
        let e = refused(json!({ "tokens": [{ "token_sha256": digest("one").to_uppercase() }] }));
        assert!(e.contains("entry 1") && e.contains("lowercase hex"), "{e}");
        let e = refused(json!({ "tokens": [entry("one"), entry("legacy")] }));
        assert!(e.contains("entry 2") && e.contains("`admin`"), "{e}");

        for example in ["", "change-me", "planner-secret-change-me"] {
            let e = refused(json!({ "tokens": [entry("one"), entry(example)] }));
            assert!(e.contains("entry 2") && e.contains("examples use"), "{e}");
            assert!(!e.contains(&digest(example)), "{e}");
        }

        for expires_at in [None, Some(time::OffsetDateTime::UNIX_EPOCH)] {
            let mut cfg = config();
            cfg.admin.operators = vec![crate::config::AdminOperator {
                name: "alice".into(),
                token_sha256: digest("one"),
                role: crate::operators::AdminRole::Viewer,
                expires_at,
                scope: None,
                tenant: None,
            }];
            let e = cfg.check_console_scim().unwrap_err().to_string();
            assert!(e.contains("entry 1") && e.contains("`alice`"), "{e}");
            assert!(!e.contains(&digest("one")), "{e}");
        }
    }

    /// What a reload reads: the entries alone, checked; `None` without the section; an error
    /// that quotes no value.
    #[test]
    fn a_reload_reads_the_tokens_alone() {
        assert!(scim_tokens_from_toml("").unwrap().is_none());
        assert!(scim_tokens_from_toml("[admin_ui]\nenabled = true\n")
            .unwrap()
            .is_none());
        let text = format!(
            "[admin_ui.scim]\njoin_claim = 7\n[[admin_ui.scim.tokens]]\ntoken_sha256 = \"{}\"\n",
            digest("one")
        );
        assert_eq!(scim_tokens_from_toml(&text).unwrap().unwrap().len(), 1);
        assert!(scim_tokens_from_toml("[admin_ui.scim]\nname = \"x\"\n").is_err());
        let bad = format!("{text}role = \"{}\"\n", digest("two"));
        let e = scim_tokens_from_toml(&bad).unwrap_err().to_string();
        assert!(
            !e.contains(&digest("one")) && !e.contains(&digest("two")),
            "{e}"
        );
    }
}
