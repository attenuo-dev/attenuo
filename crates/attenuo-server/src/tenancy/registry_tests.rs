//! Tests of the tenant registry: loading, the `tenant.toml` rules, the reload and its routes.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::Value;

use super::*;
use crate::config::{Config, TenancySection};

#[path = "connect_settings_tests.rs"]
mod connect_settings_tests;

/// A tenants directory, a platform config with tenancy on over it, and helpers.
struct Fixture {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
    config: Config,
}

/// The admin token of the fixture's server, made at run time.
fn admin_token() -> String {
    format!("fixture-admin-{}", "0123456789".repeat(4))
}

/// A digest-shaped value made at run time, for `secret_sha256`.
fn hex64(c: char) -> String {
    std::iter::repeat_n(c, 64).collect()
}

impl Fixture {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(tmp.path()).unwrap().join("tenants");
        std::fs::create_dir(&dir).unwrap();
        let keys = dir.with_file_name("keys");
        std::fs::create_dir(&keys).unwrap();
        let mut config = Config::from_toml(&format!(
            "[server]\nlisten = \"127.0.0.1:0\"\npublic_url = \"https://attenuo.example\"\n\
             [admin]\nserve_on_main_listener = true\ntoken = \"{}\"\n",
            admin_token()
        ))
        .unwrap();
        config.tenancy = Some(TenancySection {
            enabled: true,
            directory: Some(dir.clone()),
            egress_allow: vec![
                "mcp.example.com".into(),
                "idp.example.com".into(),
                "hooks.example.com".into(),
                "10.0.0.0/8".into(),
            ],
            keys_directory: Some(keys),
            max_live_leases: Some(1000),
            ..TenancySection::default()
        });
        Self {
            _tmp: tmp,
            dir,
            config,
        }
    }

    fn root(&self, tenant: &str) -> PathBuf {
        self.dir.join(tenant)
    }

    /// Write `tenant`'s `tenant.toml` (and its directory).
    fn write(&self, tenant: &str, toml: &str) -> PathBuf {
        let root = self.root(tenant);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join(spec::TENANT_FILE), toml).unwrap();
        root
    }

    fn file(&self, tenant: &str, name: &str, content: &str) -> PathBuf {
        let p = self.root(tenant).join(name);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, content).unwrap();
        p
    }

    /// A secret file, readable by its owner only (as the credential check requires).
    fn secret(&self, tenant: &str, name: &str, content: &str) -> PathBuf {
        let p = self.file(tenant, name, content);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        p
    }

    fn tenancy(&self) -> Tenancy {
        Tenancy::from_config(&self.config).unwrap().unwrap()
    }

    fn scan(&self) -> Scan {
        self.tenancy()
            .scan(time::OffsetDateTime::now_utc(), None)
            .unwrap()
    }

    /// The same after its tokens were compared with those of a server that has none.
    fn compared(&self) -> Compared {
        compare_tokens(self.scan(), &Default::default(), None)
    }

    /// Load one tenant: its spec, or why it is refused.
    fn load(&self, tenant: &str) -> Result<spec::TenantSpec, String> {
        self.scan()
            .tenants
            .remove(tenant)
            .unwrap_or_else(|| panic!("`{tenant}` was not read as a tenant"))
    }

    /// [`load`](Self::load) on this thread, where a scan's tenants are loaded on others: for a
    /// test that sets, or reads, what a load keeps for its own thread.
    fn load_here(&self, tenant: &str) -> Result<spec::TenantSpec, String> {
        let id = attenuo_core::TenantId::parse(tenant).unwrap();
        let tenancy = self.tenancy();
        let cx = tenancy.load_context(time::OffsetDateTime::now_utc(), None);
        spec::load(&self.dir, &id, &cx)
    }

    fn refused(&self, tenant: &str) -> String {
        match self.load(tenant) {
            Ok(_) => panic!("`{tenant}` loaded"),
            Err(e) => e,
        }
    }
}

const POLICY: &str = "permit(principal, action, resource);";

/// A tenant file that uses most sections, with its files.
fn full_tenant(f: &Fixture, tenant: &str) {
    f.file(tenant, "policy.cedar", POLICY);
    f.secret(
        tenant,
        "secrets/upstream.secret",
        "upstream-credential-value\n",
    );
    f.write(
        tenant,
        &format!(
            r#"
display_name = "Acme Corp"

[issuer]
default_ttl_seconds = 600
lease_interval_seconds = 120

[policy]
policies_path = "policy.cedar"

[[idps]]
issuer = "https://idp.example.com"
jwks_url = "https://idp.example.com/jwks"

[[agents]]
id = "coder"
secret_sha256 = "{agent}"

[[root_grants]]
issuer = "https://idp.example.com"
agent = "coder"
capabilities = ["github:*"]

[[upstreams]]
name = "github"
url = "https://mcp.example.com/mcp"

[upstreams.credential]
kind = "bearer"
secret_path = "secrets/upstream.secret"

[approvals]
ttl_seconds = 60

[limits]
max_in_flight = 4
max_live_leases = 10
"#,
            agent = hex64('a'),
        ),
    );
}

#[test]
fn a_tenant_file_with_every_allowed_section_loads() {
    let f = Fixture::new();
    full_tenant(&f, "acme");
    let spec = f.load("acme").unwrap();
    assert!(spec.enabled);
    assert_eq!(spec.file.display_name.as_deref(), Some("Acme Corp"));
    // Every path is now the canonical path inside the tenant directory.
    assert_eq!(
        spec.file.policy.policies_path.as_deref(),
        Some(f.root("acme").join("policy.cedar").as_path())
    );
    // The digest covers the file and every file it names, the file first.
    let names: Vec<&str> = spec.files.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(
        names,
        ["tenant.toml", "policy.cedar", "secrets/upstream.secret"]
    );
    // The caps: the platform's, lowered by the file.
    assert_eq!(spec.caps.max_in_flight, 4);
    assert_eq!(spec.caps.max_live_leases, Some(10));
    // A change of a named file changes the digest.
    f.file(
        "acme",
        "policy.cedar",
        "forbid(principal, action, resource);",
    );
    assert_ne!(f.load("acme").unwrap().files, spec.files);
}

/// The tenants reload checks a tenant's sections from the very bytes it digests: a file
/// swapped on disk after it was read and digested, and before the checks, is neither checked
/// nor digested, so no loaded tenant has a digest over bytes its checks never saw.
#[test]
fn a_reload_checks_the_bytes_it_digests() {
    let f = Fixture::new();
    full_tenant(&f, "acme");
    let before = f.load("acme").unwrap().files;
    let policy = f.root("acme").join("policy.cedar");
    let swap = policy.clone();
    spec::AFTER_DIGEST.with(|h| {
        *h.borrow_mut() = Some(Box::new(move || {
            std::fs::write(&swap, "this is not a policy").unwrap();
        }));
    });
    let loaded = f.load_here("acme");
    spec::AFTER_DIGEST.with(|h| *h.borrow_mut() = None);
    assert_eq!(
        std::fs::read_to_string(&policy).unwrap(),
        "this is not a policy"
    );
    // Checked and digested from the bytes read before the swap.
    assert_eq!(loaded.unwrap().files, before);
    // The next reload reads the new bytes, and refuses them.
    let e = f.refused("acme");
    assert!(e.contains("polic"), "{e}");
}

/// The load-time checks build a tenant's key sources as its state does: under the tenant's
/// own egress rule, never the platform's.
#[test]
fn the_load_checks_build_key_sources_under_the_tenants_rule() {
    let f = Fixture::new();
    full_tenant(&f, "acme");
    // An agent with a `jwks_url`, so an agent's key source is checked too.
    let file = f.root("acme").join("tenant.toml");
    let text = std::fs::read_to_string(&file).unwrap();
    std::fs::write(
        &file,
        format!("{text}\n[[agents]]\nid = \"keyed\"\njwks_url = \"https://idp.example.com/agent-keys\"\n"),
    )
    .unwrap();
    spec::CHECKED_SOURCES.with(|s| s.borrow_mut().clear());
    f.load_here("acme").unwrap();
    let seen = spec::CHECKED_SOURCES.with(|s| s.borrow().clone());
    // The IdP's key cache and the agent's.
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert!(
        seen.iter().all(|b| b.as_deref() == Some("acme")),
        "{seen:?}"
    );
}

/// A tenant file that sets a platform-only section is refused, naming the tenant, the section
/// and the rule.
#[test]
fn a_platform_only_section_is_refused() {
    let f = Fixture::new();
    for section in spec::PLATFORM_ONLY {
        f.write("acme", &format!("[{section}]\n"));
        let e = f.refused("acme");
        assert!(
            e.starts_with("tenant `acme`: ")
                && e.contains(&format!("[{section}] is platform-only"))
                && e.contains("ADR-0039 section 2"),
            "{section}: {e}"
        );
    }
    // The platform keys of the two sections a tenant shares.
    for (toml, key) in [
        (
            "[leases]\nretention_seconds = 5\n",
            "[leases] retention_seconds is platform-only",
        ),
        (
            "[audit]\nsqlite_path = \"x.db\"\n",
            "[audit] sqlite_path is platform-only",
        ),
        (
            "[audit.sink]\nkind = \"file\"\n",
            "[audit] sink is platform-only",
        ),
    ] {
        f.write("acme", toml);
        let e = f.refused("acme");
        assert!(e.contains(key), "{e}");
    }
}

/// An unknown section, and an unknown key in an allowed one, are refused, not ignored.
#[test]
fn an_unknown_section_or_key_is_refused() {
    let f = Fixture::new();
    f.write("acme", "[surprise]\nx = 1\n");
    let e = f.refused("acme");
    assert!(
        e.contains("`surprise` is not a section a tenant.toml may hold"),
        "{e}"
    );
    f.write("acme", "enable = false\n");
    let e = f.refused("acme");
    assert!(e.contains("`enable` is not a section"), "{e}");
    f.write("acme", "[policy]\npolicies_paht = \"p.cedar\"\n");
    let e = f.refused("acme");
    assert!(e.starts_with("tenant `acme`: tenant.toml: "), "{e}");
    assert!(e.contains("policies_paht"), "{e}");
    f.write("acme", "[limits]\nmax_in_flight = 1\nmax_inflight = 2\n");
    assert!(f.refused("acme").contains("max_inflight"));
    // A section the ADR lists that no release defines yet.
    f.write("acme", "[audit.retention]\nprune = \"off\"\n");
    let e = f.refused("acme");
    assert!(
        e.contains("[audit.retention]") && e.contains("not accepted"),
        "{e}"
    );
}

/// `[[wag_issuers]]` is not accepted in a `tenant.toml` yet, and a tenant's config never
/// carries the platform's entries (ADR-0042; `spec::as_config`).
#[test]
fn wag_issuers_stay_the_platforms() {
    let f = Fixture::new();
    f.write(
        "acme",
        "[[wag_issuers]]\nprofile = \"draft-carleton-workload-authz-grant-02\"\n",
    );
    let e = f.refused("acme");
    assert!(
        e.contains(
            "[[wag_issuers]] (Workload Authorization Grant intake, experimental) is not \
             accepted in a tenant.toml yet"
        ),
        "{e}"
    );

    let platform = Config {
        wag_issuers: vec![toml::from_str(
            "profile = \"draft-carleton-workload-authz-grant-02\"\n\
             issuer = \"https://wip.example\"\njwks_url = \"https://wip.example/jwks\"\n\
             subject_prefix = \"wag/\"\nclient_auth = \"none\"\ncapabilities = [\"a:b\"]\n",
        )
        .unwrap()],
        ..Config::default()
    };
    let file: spec::TenantFile = toml::from_str("").unwrap();
    assert!(spec::as_config(&platform, &file).wag_issuers.is_empty());
}

/// A tenant's `[[operators]]` act in that tenant only: an entry with `scope` or `tenant` (a
/// platform operator, or one of another tenant) is refused, and so is a role the ADR does not
/// have; a well-formed entry loads (ADR-0039 section 4).
#[test]
fn a_tenant_file_cannot_define_a_platform_operator() {
    let f = Fixture::new();
    let digest = "a".repeat(64);
    for (extra, needle) in [
        (
            "scope = \"platform\"\n",
            "cannot define a platform operator",
        ),
        (
            "tenant = \"default\"\n",
            "cannot define a platform operator",
        ),
        ("tenant = \"other\"\n", "cannot define a platform operator"),
        ("scope = \"tenant\"\n", "cannot define a platform operator"),
    ] {
        f.write(
            "acme",
            &format!(
                "[[operators]]\nname = \"ops\"\ntoken_sha256 = \"{digest}\"\nrole = \"admin\"\n{extra}"
            ),
        );
        let e = f.refused("acme");
        assert!(
            e.contains("[[operators]]") && e.contains(needle),
            "{extra}: {e}"
        );
    }
    f.write(
        "acme",
        &format!("[[operators]]\nname = \"ops\"\ntoken_sha256 = \"{digest}\"\nrole = \"root\"\n"),
    );
    f.refused("acme");
    f.write(
        "acme",
        &format!("[[operators]]\nname = \"ops\"\ntoken_sha256 = \"{digest}\"\nrole = \"admin\"\n"),
    );
    f.load("acme").unwrap();
}

/// A tenant's `[[console_roles]]` give roles in that tenant only (ADR-0039 section 9): an entry with `scope` or `tenant` is refused, and so is an empty
/// claim or value, a claim name with a control character or over 128 bytes, an unknown role,
/// an unknown key and more than 32 entries; a well-formed list loads.
#[test]
fn a_tenant_file_cannot_map_a_console_role_outside_the_tenant() {
    let f = Fixture::new();
    let entry = "[[console_roles]]\nclaim = \"groups\"\nvalue = \"ops\"\nrole = \"admin\"\n";
    for extra in [
        "scope = \"platform\"\n",
        "tenant = \"default\"\n",
        "tenant = \"other\"\n",
    ] {
        f.write("acme", &format!("{entry}{extra}"));
        let e = f.refused("acme");
        assert!(
            e.contains("[[console_roles]]") && e.contains("in that tenant only"),
            "{extra}: {e}"
        );
    }
    for (toml, needle) in [
        (
            "[[console_roles]]\nclaim = \"\"\nvalue = \"ops\"\nrole = \"admin\"\n",
            "claim and value must not be empty",
        ),
        (
            "[[console_roles]]\nclaim = \"groups\"\nvalue = \"\"\nrole = \"admin\"\n",
            "claim and value must not be empty",
        ),
        (
            "[[console_roles]]\nclaim = \"groups\"\nvalue = \"ops\"\nrole = \"root\"\n",
            "expected one of",
        ),
        (
            "[[console_roles]]\nclaim = \"groups\"\nvalue = \"ops\"\nrole = \"admin\"\nwho = 1\n",
            "who",
        ),
    ] {
        f.write("acme", toml);
        let e = f.refused("acme");
        assert!(e.contains(needle), "{toml}: {e}");
    }
    // A claim name with a control character, or longer than 128 bytes.
    for claim in ["gro\\nups".to_owned(), "g".repeat(129)] {
        f.write(
            "acme",
            &format!("[[console_roles]]\nclaim = \"{claim}\"\nvalue = \"ops\"\nrole = \"admin\"\n"),
        );
        let e = f.refused("acme");
        assert!(
            e.contains("a name of 1 to 128 bytes with no control character"),
            "{e}"
        );
    }
    f.write(
        "acme",
        &format!(
            "[[console_roles]]\nclaim = \"{}\"\nvalue = \"ops\"\nrole = \"admin\"\n",
            "g".repeat(128)
        ),
    );
    f.load("acme").unwrap();
    f.write("acme", &entry.repeat(33));
    assert!(f.refused("acme").contains("at most 32"));
    f.write("acme", &entry.repeat(32));
    let mut f = f;
    f.config.admin_ui.oidc = Some(oidc_listing(&["groups"]));
    let spec = f.load("acme").unwrap();
    assert_eq!(spec.file.console_roles.len(), 32);
    assert_eq!(spec.console_roles_refused, None);
    assert_eq!(
        spec.file.console_roles[0].role,
        crate::operators::AdminRole::Admin
    );
}

/// A tenant's `[[console_roles]]` are in its digest (`tenant:<name>` of the cluster's digests,
/// in force and on disk), so two nodes whose `tenant.toml` map other roles differ there, as
/// for any change of its files; the platform's own mappings and `tenant_claims` are the
/// `console_roles` set (finding C of the outside audit).
#[test]
fn a_tenants_console_roles_are_in_its_digest() {
    let mut f = Fixture::new();
    f.config.admin_ui.oidc = Some(oidc_listing(&["groups"]));
    let id = attenuo_core::TenantId::parse("acme").unwrap();
    let mut seen = Vec::new();
    for role in ["admin", "viewer"] {
        f.write(
            "acme",
            &format!("[[console_roles]]\nclaim = \"groups\"\nvalue = \"ops\"\nrole = \"{role}\"\n"),
        );
        let spec = f.load("acme").unwrap();
        assert_eq!(spec.file.console_roles.len(), 1);
        assert_eq!(spec::file_digests(&f.dir, &id).unwrap(), spec.files);
        seen.push(spec.files);
    }
    assert_ne!(seen[0], seen[1]);
}

/// The platform's `[admin_ui.oidc] tenant_claims` names the claims a tenant may map: a tenant
/// whose `[[console_roles]]` read another claim (or any, when the platform lists none) is
/// still served, with no console role and the reason on its spec; listing the claim gives the
/// roles back.
#[test]
fn a_tenant_mapping_a_claim_the_platform_does_not_list_has_no_console_role() {
    let mut f = Fixture::new();
    f.write(
        "acme",
        "[[console_roles]]\nclaim = \"groups\"\nvalue = \"ops\"\nrole = \"admin\"\n\
         [[console_roles]]\nclaim = \"email\"\nvalue = \"a@example.com\"\nrole = \"viewer\"\n",
    );
    // No sign-in section at all, so no claim is listed.
    let spec = f.load("acme").unwrap();
    assert!(spec.file.console_roles.is_empty());
    let why = spec.console_roles_refused.expect("the reason");
    assert!(
        why.contains("entry 0") && why.contains("\"groups\"") && why.contains("which lists none"),
        "{why}"
    );
    // One of the two claims listed: the first unlisted one is named, and nothing is kept.
    f.config.admin_ui.oidc = Some(oidc_listing(&["groups"]));
    let spec = f.load("acme").unwrap();
    assert!(spec.file.console_roles.is_empty());
    let why = spec.console_roles_refused.expect("the reason");
    assert!(
        why.contains("entry 1") && why.contains("\"email\"") && why.contains("([\"groups\"])"),
        "{why}"
    );
    // Both listed: both kept.
    f.config.admin_ui.oidc = Some(oidc_listing(&["groups", "email"]));
    let spec = f.load("acme").unwrap();
    assert_eq!(spec.file.console_roles.len(), 2);
    assert_eq!(spec.console_roles_refused, None);
}

/// A sign-in section that lists `claims` in `tenant_claims`.
fn oidc_listing(claims: &[&str]) -> crate::config::ConsoleOidcSection {
    serde_json::from_value(serde_json::json!({
        "issuer": "https://idp.example.com",
        "client_id": "attenuo",
        "client_secret_file": "/nonexistent",
        "redirect_uri": "https://attenuo.example/console/callback",
        "tenant_claims": claims,
    }))
    .unwrap()
}

/// `[issuer]` holds lifetimes only: no issuer, audience or key location.
#[test]
fn a_tenant_file_naming_a_key_location_is_refused() {
    let f = Fixture::new();
    f.file("acme", "key.pem", "");
    for (toml, needle) in [
        ("[issuer]\nprivate_key_pem_path = \"key.pem\"\n", "cannot say where its signing key is"),
        ("[issuer]\nprevious_key_paths = [\"key.pem\"]\n", "cannot say where its signing key is"),
        ("[issuer]\nprevious_audit_key_paths = [\"key.pem\"]\n", "cannot say where its signing key is"),
        (
            "[issuer.vault]\naddress = \"https://vault.example\"\nkey = \"k\"\nkey_version = 1\nexpected_kids = []\n",
            "cannot say where its signing key is",
        ),
        (
            "[issuer.gcp_kms]\nkey = \"k\"\nkey_version = 1\n",
            "cannot say where its signing key is",
        ),
        (
            "[issuer.pkcs11]\nmodule_path = \"/usr/lib/hsm.so\"\nslot_label = \"a\"\n",
            "cannot say where its signing key is",
        ),
        ("[issuer]\nissuer = \"https://other\"\n", "derived from its name"),
        ("[issuer]\naudience = \"x\"\n", "derived from its name"),
        ("[issuer]\nmax_depth = 3\n", "holds lifetimes only"),
    ] {
        f.write("acme", toml);
        let e = f.refused("acme");
        assert!(e.contains("[issuer]") && e.contains(needle), "{toml}: {e}");
    }
    f.write("acme", "[issuer]\ndefault_ttl_seconds = 0\n");
    assert!(f
        .refused("acme")
        .contains("default_ttl_seconds must be positive"));
    f.write("acme", "[issuer]\ndefault_ttl_seconds = 60\n");
    f.load("acme").unwrap();
}

/// A tenant's `[issuer] max_ttl_seconds`: its own, else the platform's, else its own
/// `default_ttl_seconds`; refused below the tenant's default, also when inherited.
#[test]
fn a_tenant_max_ttl_is_its_own_else_the_platforms_else_its_default() {
    let mut f = Fixture::new();
    let max = |f: &Fixture| {
        let spec = f.load("acme").unwrap();
        crate::tenancy::keys::max_ttl(&f.config, &spec)
            .unwrap()
            .whole_seconds()
    };
    // Neither sets one: the tenant's default.
    f.write("acme", "[issuer]\ndefault_ttl_seconds = 600\n");
    assert_eq!(max(&f), 600);
    // Its own.
    f.write(
        "acme",
        "[issuer]\ndefault_ttl_seconds = 600\nmax_ttl_seconds = 1800\n",
    );
    assert_eq!(max(&f), 1800);
    // Below its default: refused.
    f.write(
        "acme",
        "[issuer]\ndefault_ttl_seconds = 600\nmax_ttl_seconds = 599\n",
    );
    let e = f.refused("acme");
    assert!(
        e.contains("max_ttl_seconds (599) is below issuer.default_ttl_seconds (600)"),
        "{e}"
    );
    // The platform's, when the tenant sets none.
    f.config.issuer.max_ttl_seconds = Some(3600);
    f.write("acme", "[issuer]\ndefault_ttl_seconds = 600\n");
    assert_eq!(max(&f), 3600);
    // A tenant default above the platform's cap needs a cap of its own.
    f.write("acme", "[issuer]\ndefault_ttl_seconds = 7200\n");
    let e = f.refused("acme");
    assert!(
        e.contains("max_ttl_seconds (3600) is below issuer.default_ttl_seconds (7200)"),
        "{e}"
    );
    f.write(
        "acme",
        "[issuer]\ndefault_ttl_seconds = 7200\nmax_ttl_seconds = 7200\n",
    );
    assert_eq!(max(&f), 7200);
}

/// A tenant file may not read the platform's environment.
#[test]
fn a_key_naming_an_environment_variable_is_refused() {
    let f = Fixture::new();
    for (toml, needle) in [
        (
            "[[upstreams]]\nname = \"g\"\nurl = \"https://mcp.example.com\"\n[upstreams.credential]\nkind = \"bearer\"\nsecret_env = \"ATTENUO_ADMIN_TOKEN\"\n",
            "secret_env is refused",
        ),
        (
            "[[audit.export]]\nname = \"s\"\nformat = \"webhook\"\nurl = \"https://hooks.example.com\"\ntoken_env = \"X\"\n",
            "token_env is refused",
        ),
        (
            "[approvals.notify]\nurl = \"https://hooks.example.com\"\nsecret_env = \"X\"\n",
            "[approvals.notify] secret_env is refused",
        ),
        (
            "[leases.notify]\nurl = \"https://hooks.example.com\"\n[leases.notify.headers]\nauthorization = \"ATTENUO_ADMIN_TOKEN\"\n",
            "[leases.notify] headers is refused",
        ),
    ] {
        f.write("acme", toml);
        let e = f.refused("acme");
        assert!(e.contains(needle), "{e}");
    }
}

/// Every entry of the directory is a tenant directory with a valid name, or starts with `.`:
/// reserved and malformed names, files and links are refused by name; the others load.
/// `Beta` is an upper-case name; `Acme` is also the upper-case twin of a tenant, which a
/// case-insensitive file system (macOS by default) keeps as the one directory `acme`, so
/// it is refused as an entry of its own only where the file system lists it apart.
#[test]
fn reserved_and_malformed_names_are_refused() {
    let f = Fixture::new();
    f.write("acme", "");
    for name in [
        "default",
        "platform",
        "attenuo-x",
        "Acme",
        "Beta",
        "1abc",
        "a_b",
        "-a",
    ] {
        f.write(name, "");
    }
    std::fs::write(f.dir.join("README"), "notes").unwrap();
    std::fs::create_dir(f.dir.join(".git")).unwrap();
    let case_twin_apart = std::fs::read_dir(&f.dir)
        .unwrap()
        .any(|e| e.unwrap().file_name() == "Acme");
    let scan = f.scan();
    assert_eq!(scan.tenants.keys().collect::<Vec<_>>(), ["acme"]);
    assert!(scan.tenants["acme"].is_ok());
    let refused: Vec<&str> = scan.refused.iter().map(|(n, _)| n.as_str()).collect();
    let mut want = vec![
        "-a",
        "1abc",
        "Beta",
        "README",
        "a_b",
        "attenuo-x",
        "default",
        "platform",
    ];
    if case_twin_apart {
        want.insert(2, "Acme");
    }
    assert_eq!(refused, want);
    let why = |n: &str| scan.refused.iter().find(|(x, _)| x == n).unwrap().1.clone();
    assert!(why("default").contains("reserved"), "{}", why("default"));
    assert!(why("attenuo-x").contains("reserved"));
    assert!(why("Beta").contains("not a tenant name"), "{}", why("Beta"));
    if case_twin_apart {
        assert!(why("Acme").contains("not a tenant name"), "{}", why("Acme"));
    }
    // A file with a valid name is read as a tenant, and refused there.
    std::fs::write(f.dir.join("notes"), "x").unwrap();
    assert!(f.refused("notes").contains("not a directory"));
}

/// The path rule through a `tenant.toml`: absolute, `..` and links out of the tenant's
/// directory (at file and at directory level) are refused; a link inside is fine.
#[cfg(unix)]
#[test]
fn paths_outside_the_tenant_directory_are_refused() {
    let f = Fixture::new();
    f.write("other", "");
    let theirs = f.file("other", "policy.cedar", POLICY);
    f.file("acme", "policy.cedar", POLICY);
    let cases = [
        (format!("{}", theirs.display()), "is absolute"),
        ("../other/policy.cedar".to_owned(), "holds `..`"),
        (
            "link.cedar".to_owned(),
            "resolves outside the tenant's directory",
        ),
        (
            "shared/policy.cedar".to_owned(),
            "resolves outside the tenant's directory",
        ),
    ];
    std::os::unix::fs::symlink(&theirs, f.root("acme").join("link.cedar")).unwrap();
    std::os::unix::fs::symlink(f.root("other"), f.root("acme").join("shared")).unwrap();
    for (path, needle) in cases {
        f.write("acme", &format!("[policy]\npolicies_path = \"{path}\"\n"));
        let e = f.refused("acme");
        assert!(
            e.starts_with("tenant `acme`: [policy] policies_path") && e.contains(needle),
            "{path}: {e}"
        );
    }
    // The same rule for every path field, a CA file of an agent here.
    f.write(
        "acme",
        &format!(
            "[[agents]]\nid = \"coder\"\njwks_url = \"https://idp.example.com/k\"\nca_pem_path = \"link.cedar\"\nsecret_sha256 = \"{}\"\n",
            hex64('b')
        ),
    );
    let e = f.refused("acme");
    assert!(e.contains("[[agents]] `coder` ca_pem_path"), "{e}");
    // A link that stays inside is followed: the rule is where the path ends.
    std::os::unix::fs::symlink(
        f.root("acme").join("policy.cedar"),
        f.root("acme").join("alias.cedar"),
    )
    .unwrap();
    f.write("acme", "[policy]\npolicies_path = \"alias.cedar\"\n");
    let spec = f.load("acme").unwrap();
    assert_eq!(
        spec.file.policy.policies_path.as_deref(),
        Some(f.root("acme").join("policy.cedar").as_path())
    );
    // tenant.toml itself may not be a link, even to a file of its own directory.
    f.file("acme", "real.toml", "");
    std::fs::remove_file(f.root("acme").join("tenant.toml")).unwrap();
    std::os::unix::fs::symlink(
        f.root("acme").join("real.toml"),
        f.root("acme").join("tenant.toml"),
    )
    .unwrap();
    assert!(f.refused("acme").contains("tenant.toml is a symbolic link"));
    // Nor may the tenant's directory.
    let elsewhere = tempfile::tempdir().unwrap();
    std::fs::write(elsewhere.path().join("tenant.toml"), "").unwrap();
    std::os::unix::fs::symlink(elsewhere.path(), f.dir.join("linked")).unwrap();
    assert!(f
        .refused("linked")
        .contains("its directory is a symbolic link"));
}

/// `/t/{tenant}/mcp/<name>` leads to one upstream, so a tenant may use a name once.
#[test]
fn two_upstreams_of_one_name_are_refused_at_load() {
    let f = Fixture::new();
    let entry = "[[upstreams]]\nname = \"g\"\nurl = \"https://mcp.example.com/mcp\"\n";
    f.write("acme", &entry.repeat(2));
    let e = f.refused("acme");
    assert!(e.contains("the name `g` is listed twice"), "{e}");
}

/// The skew an `[[idps]]` entry of a tenant may have is bounded, as the platform's are.
#[test]
fn a_long_clock_skew_of_an_idp_is_refused_at_load() {
    let f = Fixture::new();
    let with = |skew: u64| {
        f.file("acme", "policy.cedar", POLICY);
        f.write(
            "acme",
            &format!(
                "[policy]\npolicies_path = \"policy.cedar\"\n[[idps]]\n\
                 issuer = \"https://idp.example.com\"\nclock_skew_seconds = {skew}\n"
            ),
        );
    };
    with(600);
    assert!(f.load("acme").is_ok());
    with(601);
    let e = f.refused("acme");
    let says = "[[idps]] `https://idp.example.com`: clock_skew_seconds must be at most 600";
    assert!(e.contains(says), "{e}");
}

/// Every URL a tenant file names is checked against `egress_allow` at load.
#[test]
fn a_url_outside_egress_allow_is_refused_at_load() {
    let f = Fixture::new();
    for (toml, field) in [
        (
            "[[upstreams]]\nname = \"g\"\nurl = \"https://internal.corp/mcp\"\n".to_owned(),
            "[[upstreams]] `g` url",
        ),
        (
            "[[upstreams]]\nname = \"g\"\nurl = \"http://192.168.1.10/mcp\"\n".to_owned(),
            "[[upstreams]] `g` url",
        ),
        (
            "[[idps]]\nissuer = \"https://idp.example.com\"\njwks_url = \"https://metadata.internal/jwks\"\n".to_owned(),
            "[[idps]] `https://idp.example.com` jwks_url",
        ),
        (
            "[[idps]]\nissuer = \"https://login.other.example\"\n".to_owned(),
            "issuer (its discovery document)",
        ),
        (
            format!("[[agents]]\nid = \"c\"\njwks_url = \"https://keys.other.example/k\"\nsecret_sha256 = \"{}\"\n", hex64('c')),
            "[[agents]] `c` jwks_url",
        ),
        (
            "[[actor_trust]]\nspiffe_trust_domain = \"example.org\"\nspiffe_bundle_url = \"https://spire.other.example/b\"\naudience = \"x\"\n".to_owned(),
            "[[actor_trust]] `example.org` spiffe_bundle_url",
        ),
        (
            "[approvals.notify]\nurl = \"https://hooks.other.example/x\"\n".to_owned(),
            "[approvals.notify] url",
        ),
        (
            "[leases.notify]\nurl = \"http://localhost:9000/x\"\n".to_owned(),
            "[leases.notify] url",
        ),
        (
            "[[audit.export]]\nname = \"s\"\nformat = \"webhook\"\nurl = \"https://siem.other.example/in\"\n".to_owned(),
            "[[audit.export]] `s` url",
        ),
    ] {
        f.write("acme", &toml);
        let e = f.refused("acme");
        assert!(
            e.contains(field) && e.contains("the URL is refused") && e.contains("egress_allow"),
            "{toml}: {e}"
        );
    }
    // Inside the list: by name, or by a literal address in a range.
    f.write(
        "acme",
        "[[upstreams]]\nname = \"g\"\nurl = \"https://mcp.example.com/mcp\"\n\n[[upstreams]]\nname = \"h\"\nurl = \"http://10.1.2.3:8080/mcp\"\n",
    );
    f.load("acme").unwrap();
}

/// A key URL of a tenant holds no user info, as one of the platform's: the tenant does not
/// load, and the message does not show what stood there.
#[test]
fn a_key_url_with_user_info_is_refused_at_load() {
    let f = Fixture::new();
    let url = "https://u:s3cret@idp.example.com/k";
    let spiffe = "tls_client_auth_san_uri = \"spiffe://example.org/a\"";
    for toml in [
        format!("[[idps]]\nissuer = \"https://idp.example.com\"\njwks_url = \"{url}\"\n"),
        "[[idps]]\nissuer = \"https://u:s3cret@idp.example.com\"\n".to_owned(),
        format!("[[agents]]\nid = \"c\"\njwks_url = \"{url}\"\n"),
        format!("[[peps]]\nid = \"p\"\njwks_url = \"{url}\"\n"),
        format!("[[agents]]\nid = \"c\"\ntls_client_spiffe_bundle_url = \"{url}\"\n{spiffe}\n"),
        format!(
            "[[actor_trust]]\nissuer = \"https://idp.example.com\"\njwks_url = \"{url}\"\n\
             audience = \"x\"\n"
        ),
        format!(
            "[[actor_trust]]\nspiffe_trust_domain = \"example.org\"\n\
             spiffe_bundle_url = \"{url}\"\naudience = \"x\"\n"
        ),
    ] {
        f.write("acme", &toml);
        let e = f.refused("acme");
        assert!(e.contains("carries user info"), "{toml}: {e}");
        assert!(!e.contains("s3cret"), "{toml}: {e}");
    }
}

/// Whatever an `[[idps]]` entry of a tenant is refused for, the message does not show the user
/// info of its issuer.
#[test]
fn a_refused_idps_entry_of_a_tenant_shows_no_user_info() {
    let f = Fixture::new();
    for (host, more, want) in [
        (
            "login.other.example",
            "",
            "issuer (its discovery document): the URL is refused",
        ),
        (
            "idp.example.com",
            "jwks_url = \"https://login.other.example/k\"",
            "jwks_url: the URL is refused",
        ),
        (
            "idp.example.com",
            "ca_pem_path = \"/nowhere.pem\"",
            "ca_pem_path",
        ),
        (
            "idp.example.com",
            "user_key_claim = \"oid\"",
            "needs \"oid\"",
        ),
        (
            "idp.example.com",
            "allowed_algs = []",
            "allowed_algs is empty",
        ),
    ] {
        let toml = format!("[[idps]]\nissuer = \"https://u:s3cret@{host}\"\n{more}\n");
        f.write("acme", &toml);
        let e = f.refused("acme");
        assert!(e.contains(want), "{toml}: {e}");
        assert!(
            e.contains("https://***@") && !e.contains("s3cret"),
            "{toml}: {e}"
        );
    }
    // Nor does a refusal of another entry that names the issuer.
    let issuer = "issuer = \"https://u:s3cret@idp.example.com\"";
    for (more, want) in [
        (
            format!("[[root_grants]]\n{issuer}\nagent = \"a\"\ncapabilities = [\"github\"]\n"),
            "[[root_grants]] entry 0 (issuer \"https://***@idp.example.com/\"",
        ),
        (
            format!("[[actor_trust]]\n{issuer}\naudience = \"x\"\njwks_url = \"https://login.other.example/k\"\n"),
            "[[actor_trust]] `https://***@idp.example.com/` jwks_url: the URL is refused",
        ),
        (
            format!("[[actor_trust]]\n{issuer}\naudience = \"x\"\nca_pem_path = \"/nowhere.pem\"\n"),
            "[[actor_trust]] `https://***@idp.example.com/` ca_pem_path",
        ),
        (
            format!("[[actor_trust]]\n{issuer}\naudience = \"x\"\n"),
            "[[actor_trust]] `https://***@idp.example.com/`: set exactly one of",
        ),
    ] {
        f.write("acme", &more);
        let e = f.refused("acme");
        assert!(e.contains(want) && !e.contains("s3cret"), "{more}: {e}");
    }
}

/// A tenants reload refuses a key URL with user info: the tenant stays served as its earlier
/// files say.
#[tokio::test]
async fn a_reload_refuses_a_key_url_with_user_info_and_keeps_the_earlier_files() {
    let f = Fixture::new();
    full_tenant(&f, "acme");
    let (app, state) = server(&f);
    let digests = || {
        let tenants = state.tenants().others();
        tenants.entries["acme"].spec.clone().unwrap().files.clone()
    };
    let before = digests();
    f.write(
        "acme",
        "[[idps]]\nissuer = \"https://idp.example.com\"\n\
         jwks_url = \"https://u:s3cret@idp.example.com/k\"\n",
    );
    let (status, body) = send(&app, "POST", "/admin/tenants/reload", &admin_token()).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let refused = &body["changes"]["refused"][0];
    assert_eq!(refused["name"], "acme", "{body}");
    assert_eq!(refused["kept_previous"], true, "{body}");
    let why = refused["reason"].as_str().unwrap();
    assert!(why.contains("carries user info"), "{why}");
    assert!(!why.contains("s3cret"), "{why}");
    assert_eq!(digests(), before);
}

/// A tenant's `[[actor_trust]]` entry sets `token_types` by the rules of the server's own
/// config: the same lists are refused, and that tenant does not load.
#[test]
fn a_tenants_token_types_are_checked_at_load() {
    let f = Fixture::new();
    let load = |source: &str, types: &str| {
        f.write(
            "acme",
            &format!("[[actor_trust]]\n{source}audience = \"x\"\ntoken_types = {types}\n"),
        );
        f.load("acme")
    };
    let issuer =
        "issuer = \"https://idp.example.com\"\njwks_url = \"https://idp.example.com/jwks\"\n";
    let spiffe = "spiffe_trust_domain = \"example.org\"\n\
                  spiffe_bundle_url = \"https://idp.example.com/bundle\"\n";
    let refused = |source: &str, types: &str, why: &str| {
        let e = load(source, types).expect_err(types);
        assert!(e.contains("token_types") && e.contains(why), "{types}: {e}");
    };
    load(issuer, r#"["vendor+jwt", "vendor-id"]"#).unwrap();
    for kind in attenuo_token::jose::SIGNED_TYPES.iter().chain(&[
        "oauth-id-jag+jwt",
        "at+jwt",
        "oauth-wag+jwt",
    ]) {
        for typ in [
            (*kind).to_owned(),
            kind.to_ascii_uppercase(),
            format!("application/{kind}"),
        ] {
            refused(issuer, &format!("[{typ:?}]"), "never an actor token");
        }
    }
    for (types, why) in [
        ("[]", "is empty"),
        (r#"["JWT"]"#, "every entry accepts"),
        (r#"["application/jose"]"#, "every entry accepts"),
        (r#"[""]"#, "not a media type name"),
        (r#"["application/vendor+jwt"]"#, "not a media type name"),
        (r#"["vendor+jwt", "VENDOR+jwt"]"#, "twice"),
    ] {
        refused(issuer, types, why);
    }
    refused(spiffe, r#"["vendor+jwt"]"#, "spiffe_trust_domain");
}

/// A tenant's `[limits]` may only lower the platform's caps.
#[test]
fn a_tenant_may_only_lower_its_caps() {
    let f = Fixture::new();
    f.write("acme", "[limits]\nmax_live_leases = 1001\n");
    let e = f.refused("acme");
    assert!(
        e.contains("[limits] max_live_leases = 1001 is above the platform's cap"),
        "{e}"
    );
    f.write("acme", "[limits]\nmax_in_flight = 100000000\n");
    assert!(f.refused("acme").contains("may only lower"));
    f.write("acme", "[limits]\nmax_pending_approvals = 0\n");
    assert!(f.refused("acme").contains("at least 1"));
    f.write(
        "acme",
        "[limits]\nmax_pending_approvals = 5\nmax_live_leases = 3\n",
    );
    let spec = f.load("acme").unwrap();
    assert_eq!(spec.caps.max_pending_approvals, Some(5));
    assert_eq!(spec.caps.max_live_leases, Some(3));
}

/// The platform's per-tenant overrides and the session share are the platform's: a tenant's
/// own file cannot set `[tenancy]` (its overrides included) or `[proxy]`, and its `[limits]`
/// may only lower the caps the platform gave it, its override included. A tenant with no
/// override gets `[tenancy]`'s caps.
#[test]
fn a_tenant_cannot_raise_its_own_limits_or_set_its_override() {
    let mut f = Fixture::new();
    for (toml, want) in [
        (
            "[tenancy.overrides.acme]\nmax_sessions = 99999\nmax_in_flight = 99999\n",
            "[tenancy] is platform-only",
        ),
        (
            "[tenancy]\nmax_sessions = 99999\n",
            "[tenancy] is platform-only",
        ),
        (
            "[proxy]\nmax_sessions = 99999\n",
            "[proxy] is platform-only",
        ),
        (
            "[limits]\nmax_sessions = 99999999\n",
            "[limits] max_sessions = 99999999 is above the platform's cap",
        ),
        (
            "[limits]\nmax_sessions = 0\n",
            "[limits] max_sessions must be at least 1",
        ),
    ] {
        f.write("acme", toml);
        let e = f.refused("acme");
        assert!(e.contains(want), "{toml}: {e}");
    }
    f.write("acme", "[limits]\nmax_sessions = 5\n");
    let spec = f.load("acme").unwrap();
    assert_eq!(spec.caps.max_sessions, 5);
    // A tenant's own value bounds its share and nothing else: it is not set by hand, so it
    // takes no part of the tenants' total from the others.
    let own = spec.caps.explicit;
    assert!(
        !own.max_sessions && !own.max_in_flight && !own.replay_capacity && !own.audit_queue_max,
        "a tenant's own [limits] value is not a share set by hand"
    );
    // The platform's override for acme: in_flight raised above `[tenancy]`'s, sessions set to
    // 3. Acme's own file may lower them, never raise them, also back to `[tenancy]`'s.
    f.write("other", "");
    f.config.tenancy.as_mut().unwrap().max_in_flight = Some(2);
    f.config.tenancy.as_mut().unwrap().overrides.insert(
        "acme".into(),
        crate::config::TenantOverride {
            max_in_flight: Some(10),
            max_sessions: Some(3),
            ..Default::default()
        },
    );
    let e = f.refused("acme");
    assert!(
        e.contains("[limits] max_sessions = 5 is above the platform's cap (3)"),
        "{e}"
    );
    f.write("acme", "[limits]\nmax_in_flight = 11\n");
    let e = f.refused("acme");
    assert!(
        e.contains("max_in_flight = 11 is above the platform's cap (10)"),
        "{e}"
    );
    f.write("acme", "[limits]\nmax_sessions = 2\n");
    let spec = f.load("acme").unwrap();
    assert_eq!((spec.caps.max_in_flight, spec.caps.max_sessions), (10, 2));
    let other = f.load("other").unwrap();
    let platform = f.config.tenancy.as_ref().unwrap().caps(&f.config).unwrap();
    assert_eq!(other.caps, platform);
    assert_eq!(other.caps.max_in_flight, 2);
}

/// The sections are checked by the platform's own code: a policy that does not parse, an
/// agent with a bad digest and a capability that does not parse each refuse the tenant.
#[test]
fn the_sections_are_checked_as_the_platform_checks_its_own() {
    let f = Fixture::new();
    f.file(
        "acme",
        "policy.cedar",
        "permit(principal, action, resource) when {",
    );
    f.write("acme", "[policy]\npolicies_path = \"policy.cedar\"\n");
    assert!(f.load("acme").is_err());
    f.write("acme", "[[agents]]\nid = \"c\"\nsecret_sha256 = \"zz\"\n");
    assert!(f.refused("acme").contains("[[agents]]"));
    f.write(
        "acme",
        "[[root_grants]]\nissuer = \"https://idp.example.com\"\nagent = \"c\"\ncapabilities = [\"no-colon\"]\n",
    );
    assert!(f.refused("acme").contains("[[root_grants]]"));
    f.write("acme", "display_name = \"\"\n");
    assert!(f.refused("acme").contains("display_name"));
}

/// `at_rest`: which tenants with no keys are expected to have none, for what the full rollback
/// check logs and counts. A mistake that answers yes for more of them hides a tenant that should
/// be served.
#[cfg(feature = "postgres")]
#[test]
fn only_a_tenant_that_is_not_to_be_served_is_at_rest() {
    use attenuo_audit::NameState::{Retired, Served};
    let f = Fixture::new();
    f.write("off", "enabled = false\n");
    f.write("on", "");
    f.write("taken", "enabled = false\n");
    f.write("unread", "[server]\n");
    let now = time::OffsetDateTime::now_utc();
    let named = |names: &[(&str, attenuo_audit::NameState)]| {
        let names = names.iter().map(|(n, s)| ((*n).to_owned(), *s));
        Arc::new(names.collect::<std::collections::BTreeMap<_, _>>())
    };
    let names = [
        ("gone", Served),
        ("off", Served),
        ("on", Served),
        ("retired", Retired),
        ("taken", Retired),
        ("unread", Served),
    ];
    let every = ["gone", "new", "off", "on", "retired", "taken", "unread"];
    let at_rest = |tenants: &Tenants| {
        let mut every = every.to_vec();
        every.retain(|n| crate::tenancy::at_rest(tenants, n));
        every.join(" ")
    };
    let (mut first, _) = merge(&Tenants::default(), f.compared(), now);
    // As the name guard leaves a directory whose name is retired.
    let taken = first.entries.get_mut("taken").unwrap();
    taken.spec = None;
    taken.last_error = Some("retired".to_owned());
    assert_eq!(at_rest(&first), "off", "no name of the store is known");
    first.names = named(&names);
    assert_eq!(at_rest(&first), "gone off retired taken");

    // A disabled tenant enabled again by files that are refused keeps its old spec, and is not
    // at rest: it may be meant to be served. The names stay.
    f.write("off", "enabled = true\n[server]\n");
    f.write("on", "enabled = false\n");
    let (second, _) = merge(&first, f.compared(), now);
    let off = &second.entries["off"];
    assert!(off.spec.as_ref().is_some_and(|s| !s.enabled));
    assert!(!crate::tenancy::at_rest(&second, "off"));
    assert!(crate::tenancy::at_rest(&second, "on"));
    assert!(crate::tenancy::at_rest(&second, "gone"));

    // A retire whose outcome is not known took a tenant that was not served.
    let mut third = second.clone();
    let off = third.entries.get_mut("off").unwrap();
    off.spec = None;
    let had_directory = true;
    off.retire_unknown = Some(crate::tenancy::RetireUnknown { had_directory });
    assert!(crate::tenancy::at_rest(&third, "off"));
}

/// `merge`: a tenant whose files are refused keeps its old spec; the others load; a removed
/// directory removes the tenant; `enabled = false` is recorded.
#[test]
fn a_refused_tenant_keeps_its_old_state() {
    let f = Fixture::new();
    full_tenant(&f, "acme");
    f.write("beta", "");
    let now = time::OffsetDateTime::now_utc();
    let (first, changes) = merge(&Tenants::default(), f.compared(), now);
    assert_eq!(changes.added, ["acme", "beta"]);
    assert!(changes.complete());
    let beta_digest = first.entries["beta"].spec.as_ref().unwrap().files.clone();

    // Break beta, change acme, add gamma.
    f.write("beta", "[server]\nlisten = \"0.0.0.0:1\"\n");
    f.file(
        "acme",
        "policy.cedar",
        "forbid(principal, action, resource);",
    );
    f.write("gamma", "");
    let (second, changes) = merge(&first, f.compared(), now);
    assert_eq!(changes.changed, ["acme"]);
    assert_eq!(changes.added, ["gamma"]);
    assert_eq!(changes.refused.len(), 1);
    assert_eq!(changes.refused[0].name, "beta");
    assert!(changes.refused[0].kept_previous);
    assert!(changes.refused[0]
        .reason
        .contains("[server] is platform-only"));
    let beta = &second.entries["beta"];
    assert_eq!(
        beta.spec.as_ref().unwrap().files,
        beta_digest,
        "the old state stays"
    );
    assert!(beta
        .last_error
        .as_deref()
        .unwrap()
        .contains("platform-only"));
    assert!(beta.enabled());

    // Disable acme, remove gamma, fix beta.
    let toml = std::fs::read_to_string(f.root("acme").join("tenant.toml")).unwrap();
    f.write("acme", &format!("enabled = false\n{toml}"));
    std::fs::remove_dir_all(f.root("gamma")).unwrap();
    f.write("beta", "");
    let (third, changes) = merge(&second, f.compared(), now);
    assert_eq!(changes.disabled, ["acme"]);
    assert_eq!(changes.removed, ["gamma"]);
    assert_eq!(changes.unchanged, ["beta"]);
    assert!(changes.complete());
    assert!(!third.entries["acme"].enabled());
    assert!(
        third.entries["acme"].spec.is_some(),
        "a disabled tenant stays recorded"
    );
    assert!(!third.entries.contains_key("gamma"));
    assert!(third.entries["beta"].last_error.is_none());

    // A tenant refused on its first reading is recorded without a spec.
    f.write("delta", "[store]\n");
    let (fourth, changes) = merge(&third, f.compared(), now);
    let delta = changes.refused.iter().find(|r| r.name == "delta").unwrap();
    assert!(!delta.kept_previous);
    assert!(fourth.entries["delta"].spec.is_none());
    assert!(!fourth.entries["delta"].enabled());
}

/// A tenant file with one entry of `section` whose secret is one the shipped configs and docs
/// publish.
fn with_a_published_secret(section: &str) -> String {
    use sha2::Digest as _;
    let published = crate::config::PLACEHOLDER_CLIENT_SECRETS[0];
    let digest = hex::encode(sha2::Sha256::digest(published.as_bytes()));
    format!("[[{section}]]\nid = \"told\"\nsecret_sha256 = \"{digest}\"\n")
}

/// A tenant's `[[agents]]` or `[[peps]]` entry with a published example secret is refused
/// while the server is reachable from another host, as the platform's own entries are. On
/// loopback it is taken, with a warning that names the tenant.
#[test]
fn a_tenants_published_example_secret_is_refused_off_loopback() {
    for section in ["agents", "peps"] {
        let mut f = Fixture::new();
        let public_url = f
            .config
            .server
            .public_url
            .replace("http://localhost:8080".into());
        f.write("acme", &with_a_published_secret(section));
        let (loaded, text) =
            crate::tenancy::platform::platform_tests::logged(|| f.load("acme").map(drop));
        assert_eq!(loaded, Ok(()), "{section}");
        let warned = text
            .lines()
            .find(|l| l.contains("published example secret"))
            .unwrap_or_else(|| panic!("no warning: {text}"));
        assert!(warned.contains(" WARN "), "{warned}");
        assert!(warned.contains("tenant=acme"), "{warned}");
        assert!(
            warned.contains(&format!("[[{section}]] `told`")),
            "{warned}"
        );

        f.config.server.listen = "0.0.0.0:0".parse().unwrap();
        let why = f.refused("acme");
        assert!(why.contains("published example secret"), "{why}");
        assert!(why.contains(&format!("[[{section}]] `told`")), "{why}");
        // Another listener off loopback counts as well, as for the platform.
        f.config.server.listen = "127.0.0.1:0".parse().unwrap();
        f.config.admin.listen = Some("0.0.0.0:0".parse().unwrap());
        let why = f.refused("acme");
        assert!(why.contains("[admin] listen"), "{why}");
        // So does a public URL there.
        f.config.admin.listen = None;
        f.config.server.public_url = public_url;
        let why = f.refused("acme");
        assert!(why.contains("[server] public_url"), "{why}");
    }
}

// ---- The routes ----

async fn send(app: &axum::Router, method: &str, path: &str, token: &str) -> (StatusCode, Value) {
    use tower::ServiceExt as _;
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(if method == "POST" { "{}" } else { "" }))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let bytes = axum::body::to_bytes(resp.into_body(), 1 << 22)
        .await
        .unwrap();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body)
}

fn server(f: &Fixture) -> (axum::Router, Arc<crate::AppState>) {
    let state = Arc::new(crate::AppState::from_config_with_tenancy_for_tests(&f.config).unwrap());
    let mut plain = f.config.clone();
    plain.tenancy = None;
    (crate::router(state.clone(), Vec::new(), &plain), state)
}

fn tenant<'a>(body: &'a Value, name: &str) -> &'a Value {
    body["tenants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == name)
        .unwrap_or_else(|| panic!("{name} in {body}"))
}

/// Off loopback a tenants reload refuses a tenant whose files now hold a published example
/// secret: the tenant stays served as its earlier files say, and the answer names it.
#[tokio::test]
async fn a_reload_refuses_a_published_example_secret_and_keeps_the_earlier_files() {
    for section in ["agents", "peps"] {
        let mut f = Fixture::new();
        f.config.server.listen = "0.0.0.0:0".parse().unwrap();
        full_tenant(&f, "acme");
        let (app, state) = server(&f);
        let spec = || {
            state.tenants().others().entries["acme"]
                .spec
                .clone()
                .unwrap()
        };
        let before = spec();
        f.write("acme", &with_a_published_secret(section));
        let (status, body) = send(&app, "POST", "/admin/tenants/reload", &admin_token()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let refused = &body["changes"]["refused"][0];
        assert_eq!(refused["name"], "acme", "{body}");
        assert_eq!(refused["kept_previous"], true, "{body}");
        let why = refused["reason"].as_str().unwrap();
        assert!(why.contains("published example secret"), "{why}");
        assert_eq!(spec().files, before.files, "{section}");
        assert!(spec().enabled);
        assert_eq!(spec().file.agents[0].id, "coder");
    }
}

/// The two routes with tenancy on: the list, and a reload that breaks one tenant, keeps the
/// others, names the failed one, and records itself before the swap.
#[tokio::test]
async fn the_reload_route_keeps_the_others_and_names_the_failed_tenant() {
    let f = Fixture::new();
    full_tenant(&f, "acme");
    f.write("beta", "");
    f.write("Bad", "");
    // beta's key cannot be read: its place in the keys directory is a file.
    std::fs::write(f.dir.with_file_name("keys").join("beta"), "").unwrap();
    let (app, state) = server(&f);
    let token = admin_token();

    let (status, body) = send(&app, "GET", "/admin/tenants", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let acme = tenant(&body, "acme");
    assert_eq!(acme["loaded"], true);
    assert_eq!(acme["enabled"], true);
    assert_eq!(acme["display_name"], "Acme Corp");
    let acme_digest = acme["digest"].as_str().unwrap().to_owned();
    let beta_digest = tenant(&body, "beta")["digest"].as_str().unwrap().to_owned();
    assert_eq!(acme["files"][0]["name"], "tenant.toml");
    assert_eq!(body["refused_entries"][0]["name"], "Bad");
    // No contents and no path outside the tenants directory: not even the directory's own.
    let text = body.to_string();
    assert!(!text.contains(POLICY), "{text}");
    assert!(!text.contains(&f.dir.display().to_string()), "{text}");

    // Break beta, change acme, add gamma, then reload.
    f.write("beta", "[admin]\ntoken = \"x\"\n");
    f.file(
        "acme",
        "policy.cedar",
        "forbid(principal, action, resource);",
    );
    f.write("gamma", "");
    let (status, body) = send(&app, "POST", "/admin/tenants/reload", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["complete"], false);
    assert_eq!(body["changes"]["changed"], serde_json::json!(["acme"]));
    assert_eq!(body["changes"]["added"], serde_json::json!(["gamma"]));
    let refused = body["changes"]["refused"].as_array().unwrap();
    let beta = refused.iter().find(|r| r["name"] == "beta").unwrap();
    assert_eq!(beta["kept_previous"], true);
    assert!(beta["reason"]
        .as_str()
        .unwrap()
        .contains("tenant `beta`: [admin] is platform-only"));
    assert!(refused.iter().any(|r| r["name"] == "Bad"));
    // beta keeps its old files' state; acme has its new one.
    assert_eq!(tenant(&body, "beta")["digest"], beta_digest.as_str());
    assert!(tenant(&body, "beta")["last_error"]
        .as_str()
        .unwrap()
        .contains("platform-only"));
    assert_ne!(tenant(&body, "acme")["digest"], acme_digest.as_str());
    // The record was written, in the platform chain.
    let audit_id = body["audit_id"].as_str().unwrap().to_owned();
    let (status, record) = send(
        &app,
        "GET",
        &format!("/admin/platform/audit/records/{audit_id}"),
        &token,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{record}");
    assert!(record.to_string().contains(admin::RELOAD_TOOL), "{record}");
    // What the registry holds is what was answered.
    let others = state.tenants().others();
    assert_eq!(
        others.entries["beta"]
            .spec
            .as_ref()
            .unwrap()
            .shown(state.tenant_file_key().unwrap())
            .digest(),
        beta_digest
    );
    // Requests still resolve to the default tenant only.
    assert_eq!(state.tenants().all().len(), 1);

    // Disable acme, remove gamma, fix beta.
    let toml = std::fs::read_to_string(f.root("acme").join("tenant.toml")).unwrap();
    f.write("acme", &format!("enabled = false\n{toml}"));
    std::fs::remove_dir_all(f.root("gamma")).unwrap();
    f.write("beta", "");
    std::fs::remove_dir_all(f.root("Bad")).unwrap();
    let (status, body) = send(&app, "POST", "/admin/tenants/reload", &token).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["changes"]["refused"], serde_json::json!([]), "{body}");
    // beta, the one enabled, is named for the key it does not have.
    let beta = serde_json::json!([{"name": "beta", "code": "key_file_unreadable"}]);
    assert_eq!(body["without_keys"], beta, "{body}");
    assert_eq!(body["complete"], false, "{body}");
    assert_eq!(body["changes"]["disabled"], serde_json::json!(["acme"]));
    assert_eq!(body["changes"]["removed"], serde_json::json!(["gamma"]));
    assert_eq!(tenant(&body, "acme")["enabled"], false);
    assert_eq!(tenant(&body, "acme")["loaded"], true);
    assert!(body["tenants"]
        .as_array()
        .unwrap()
        .iter()
        .all(|t| t["name"] != "gamma"));

    // A host that lets a file get a second name in a tenant's directory: no tenant is read and
    // nothing changes.
    for said in [hardlinks::fake::off(), hardlinks::fake::unread()] {
        f.write("late", "");
        let _said = hardlinks::fake::system_says(said);
        let (status, body) = send(&app, "POST", "/admin/tenants/reload", &token).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
        assert_eq!(body["code"], "hardlinks_unprotected");
        assert!(!state.tenants().others().entries.contains_key("late"));
    }
    std::fs::remove_dir_all(f.root("late")).unwrap();

    // The directory gone: nothing changes, and the answer says why.
    let before = state.tenants().others();
    std::fs::remove_dir_all(&f.dir).unwrap();
    let (status, body) = send(&app, "POST", "/admin/tenants/reload", &token).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["code"], "tenants_directory_unreadable");
    assert_eq!(state.tenants().others().entries.len(), before.entries.len());
}

/// The routes need the `admin` role.
#[tokio::test]
async fn the_routes_need_the_admin_role() {
    let mut f = Fixture::new();
    f.write("acme", "");
    let viewer = format!("viewer-{}", "abcdefghij".repeat(4));
    f.config.admin.operators.push(crate::config::AdminOperator {
        name: "ann".into(),
        token_sha256: crate::operators::token_sha256_hex(&viewer),
        role: crate::operators::AdminRole::Viewer,
        expires_at: None,
        scope: Some("platform".into()),
        tenant: None,
    });
    let (app, _) = server(&f);
    for (method, path) in [
        ("GET", "/admin/tenants"),
        ("POST", "/admin/tenants/reload"),
        ("POST", "/admin/guard/reload"),
        ("POST", "/admin/tenants/acme/access"),
    ] {
        let (status, body) = send(&app, method, path, &viewer).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}: {body}");
        assert_eq!(body["code"], "admin_role_insufficient");
    }
}

/// With no `[tenancy]` nothing changes: the routes are not mounted, so they answer as any
/// unknown path, and `GET /admin/cluster` shows the sets it always did.
#[tokio::test]
async fn without_tenancy_the_routes_are_absent() {
    let f = Fixture::new();
    let mut plain = f.config.clone();
    plain.tenancy = None;
    let (app, state) = crate::build(&plain).unwrap();
    assert!(state.tenancy().is_none());
    // The store's rules run with tenancy off, and the platform chain has no key.
    assert!(state.store_rules().is_some_and(|r| !r.tenancy_on));
    assert!(!state.platform_records_required());
    assert_eq!(
        state
            .unscoped_audit()
            .chain_signer_kid(&attenuo_core::TenantId::platform()),
        None
    );
    let token = admin_token();
    for (method, path) in [
        ("GET", "/admin/tenants"),
        ("POST", "/admin/tenants/reload"),
        ("POST", "/admin/guard/reload"),
        ("POST", "/admin/tenants/acme/access"),
        ("POST", "/admin/tenants/acme/retire"),
    ] {
        let (status, _) = send(&app, method, path, &token).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path}");
    }
    let (status, unknown) = send(&app, "GET", "/admin/no-such-route", &token).await;
    let (_, tenants) = send(&app, "GET", "/admin/tenants", &token).await;
    assert_eq!(unknown, tenants, "{status}");
    let (status, cluster) = send(&app, "GET", "/admin/cluster", &token).await;
    assert_eq!(status, StatusCode::OK);
    let sets: Vec<&String> = cluster["in_memory"]["digests"]
        .as_object()
        .unwrap()
        .keys()
        .collect();
    let mut expected = crate::cluster_status::SETS.to_vec();
    expected.push("config");
    expected.sort_unstable();
    assert_eq!(sets, expected);
    // No series of the name guard either.
    assert!(!state
        .metrics
        .render()
        .contains("tenant_name_reuse_refused_total"));
    // `[tenancy] enabled = false` is the same as no section.
    let mut off = f.config.clone();
    off.tenancy.as_mut().unwrap().enabled = false;
    let (app, state) = crate::build(&off).unwrap();
    assert!(state.tenancy().is_none());
    assert_eq!(
        send(&app, "GET", "/admin/tenants", &token).await.0,
        StatusCode::NOT_FOUND
    );
}

/// `[tenancy] enabled = true` from a config file is taken by the start of a server that ships:
/// on a store that is not enabled the store is named; once `store enable-tenancy` marked it,
/// `[encryption]` beside it is still refused, and without that the server starts and serves
/// the tenant.
#[tokio::test]
async fn tenancy_on_in_a_config_file_starts_on_an_enabled_store() {
    let f = Fixture::new();
    f.write("acme", "");
    let db = f.dir.with_file_name("audit.sqlite");
    let text = format!(
        "[server]\nlisten = \"127.0.0.1:0\"\npublic_url = \"https://attenuo.example\"\n\
         [audit]\nsqlite_path = {:?}\n[admin]\nserve_on_main_listener = true\ntoken = \"{}\"\n\
         [tenancy]\nenabled = true\ndirectory = {:?}\nkeys_directory = {:?}\n\
         egress_allow = [\"10.0.0.0/8\"]\n",
        db.display().to_string(),
        admin_token(),
        f.dir.display().to_string(),
        f.dir.with_file_name("keys").display().to_string(),
    );
    let config = Config::from_toml(&text).unwrap();
    let Err(e) = crate::build(&config) else {
        panic!("a server started on a store that is not enabled for tenancy");
    };
    let e = format!("{e:#}");
    assert!(e.contains("tenancy_store_not_enabled"), "{e}");
    assert!(e.contains("`attenuo store enable-tenancy`"), "{e}");

    let ask = attenuo_audit::EnableCommand {
        operator: "ops".into(),
        dry_run: false,
        at: time::OffsetDateTime::now_utc(),
    };
    attenuo_audit::sqlite::enable_tenancy(&db, &ask).unwrap();
    // `[encryption]` is still refused, also beside tenancy and on a store enabled for it.
    let sealed =
        format!("{text}[encryption]\nbackend = \"file\"\nkey_path = \"/run/attenuo/kek\"\n");
    let Err(e) = crate::build(&Config::from_toml(&sealed).unwrap()) else {
        panic!("a server started with `[encryption]` beside tenancy");
    };
    let e = format!("{e:#}");
    assert!(e.contains("[encryption] is not accepted yet"), "{e}");
    let (app, state) = crate::build(&config).unwrap();
    assert!(state.tenancy().is_some());
    let keys = |tenant: &str| format!("/t/{tenant}/.well-known/jwks.json");
    assert_eq!(send(&app, "GET", &keys("acme"), "").await.0, StatusCode::OK);
    assert_eq!(
        send(&app, "GET", &keys("beta"), "").await.0,
        StatusCode::NOT_FOUND
    );
}

/// A path in a tenant file is never followed through a link it wrote: what the loaded config
/// holds is the canonical file that was checked, while its name is the one written. The same
/// content at another place is the same file by its digest: a build is given it under the place
/// that was checked, until the tenant is loaded again. Another content there is refused.
#[cfg(unix)]
#[test]
fn the_loaded_config_holds_the_checked_path() {
    let f = Fixture::new();
    f.file("acme", "real/policy.cedar", POLICY);
    std::os::unix::fs::symlink(f.root("acme").join("real"), f.root("acme").join("via")).unwrap();
    f.write("acme", "[policy]\npolicies_path = \"via/policy.cedar\"\n");
    let spec = f.load("acme").unwrap();
    let p: &Path = spec.file.policy.policies_path.as_deref().unwrap();
    assert_eq!(p, f.root("acme").join("real/policy.cedar"));
    assert_eq!(spec.files.iter().nth(1).unwrap().name, "via/policy.cedar");

    f.file("acme", "other/policy.cedar", POLICY);
    std::fs::remove_file(f.root("acme").join("via")).unwrap();
    std::os::unix::fs::symlink(f.root("acme").join("other"), f.root("acme").join("via")).unwrap();
    let files = spec::read_checked(&f.dir, &spec).unwrap();
    crate::tenancy::files::with_checked(std::sync::Arc::new(files), || {
        assert_eq!(crate::tenancy::files::read_to_string(p).unwrap(), POLICY);
        let there = f.root("acme").join("other/policy.cedar");
        assert!(crate::tenancy::files::read_to_string(&there).is_err());
    });
    f.file("acme", "other/policy.cedar", &format!("{POLICY}\n"));
    let why = spec::read_checked(&f.dir, &spec).err().unwrap().to_string();
    assert!(why.contains("not the files that were checked"), "{why}");
    f.file("acme", "other/policy.cedar", POLICY);
    let again = f.load("acme").unwrap();
    assert_eq!(again.files, spec.files);
    assert!(!again.same_places(&spec));
    assert!(spec::read_checked(&f.dir, &again).is_ok());
}

/// Each loaded tenant has a digest next to the sets (`tenant:<name>`), in memory and on disk:
/// a changed tenant file shows as that tenant differing; a tenant whose files the reload
/// would refuse keeps its digest in force; the takeover's reload puts the files in force.
#[tokio::test]
async fn the_digests_name_each_loaded_tenant() {
    let f = Fixture::new();
    full_tenant(&f, "acme");
    f.write("beta", "");
    let (_, state) = server(&f);
    let memory = crate::cluster_status::in_memory(&state);
    let others = state.tenants().others();
    for name in ["acme", "beta"] {
        let spec = others.entries[name].spec.as_ref().unwrap();
        assert_eq!(
            memory.0.get(&format!("tenant:{name}")),
            Some(&spec.shown(state.tenant_file_key().unwrap()).digest()),
            "{memory:?}"
        );
    }
    let disk = crate::cluster_status::on_disk(&state).await.unwrap();
    assert_eq!(disk.digests, memory);

    // acme's policy changes, gamma's policy no longer parses as Cedar, and beta names a file
    // outside its directory, on disk only. The report digests bytes: acme and gamma have
    // their new digests (nothing is validated, so gamma's bad policy is just bytes), and
    // beta, whose files cannot be found through the path rule, is `unreadable` with why.
    f.file(
        "acme",
        "policy.cedar",
        "forbid(principal, action, resource);",
    );
    f.file("gamma", "policy.cedar", POLICY);
    f.write("gamma", "[policy]\npolicies_path = \"policy.cedar\"\n");
    let state = {
        // gamma joins with a valid policy first.
        let (_, s) = server(&f);
        s
    };
    let memory = crate::cluster_status::in_memory(&state);
    f.file("gamma", "policy.cedar", "this is not cedar (");
    f.write(
        "beta",
        "[policy]\npolicies_path = \"../acme/policy.cedar\"\n",
    );
    let disk = crate::cluster_status::on_disk(&state).await.unwrap();
    // beta's keys digest is `unreadable` on disk too: its `tenant.toml` cannot be read, so
    // whether it enables beta cannot be told.
    assert_eq!(
        memory.differing(&disk.digests),
        ["tenant:beta", "tenant:gamma", "tenant-keys:beta"]
    );
    assert_eq!(
        disk.digests.0["tenant:beta"],
        crate::cluster_status::UNREADABLE
    );
    let why = &disk.tenant_errors["beta"];
    assert!(why.contains("tenant `beta`"), "{why}");
    assert!(!why.contains(&f.dir.display().to_string()), "{why}");
    let id = attenuo_core::TenantId::parse("gamma").unwrap();
    let files = spec::file_digests(&f.dir, &id).unwrap();
    let gamma = &disk.digests.0["tenant:gamma"];
    assert_ne!(gamma, crate::cluster_status::UNREADABLE);
    assert_eq!(
        gamma,
        &files.shown(state.tenant_file_key().unwrap(), &id).digest()
    );

    // The report's digest of unchanged files is the load's: after the takeover's reload
    // (which keeps beta's and gamma's old versions, refused) only beta differs, its files
    // and, with them unreadable, its keys.
    f.file("gamma", "policy.cedar", POLICY);
    crate::takeover::reload_files(&state).await.unwrap();
    let after = crate::cluster_status::in_memory(&state);
    let disk = crate::cluster_status::on_disk(&state).await.unwrap();
    assert_eq!(
        after.differing(&disk.digests),
        ["tenant:beta", "tenant-keys:beta"]
    );
    assert!(state.tenants().others().entries["beta"]
        .last_error
        .is_some());
}

/// A tenant's upstream credential may not use a header a proxy states facts with: the
/// forwarded client certificate headers the server reads, `Forwarded`, `X-Real-IP`, any
/// `X-Forwarded-*` or `X-Envoy-*`, in any case. The tenant does not load. Another header name
/// loads, and the default tenant's rule (the platform's) is unchanged.
#[test]
fn a_tenant_credential_header_a_proxy_states_facts_with_is_refused() {
    let f = Fixture::new();
    f.secret("acme", "upstream.secret", "upstream-credential-value\n");
    let with_header = |name: &str| {
        format!(
            "[[upstreams]]\nname = \"g\"\nurl = \"https://mcp.example.com/mcp\"\n\
             [upstreams.credential]\nkind = \"header\"\nheader = \"{name}\"\n\
             secret_path = \"upstream.secret\"\n"
        )
    };
    let mut refused: Vec<&str> = crate::forwarded::READ_HEADERS.to_vec();
    refused.extend([
        "Client-Cert",
        "Forwarded",
        "X-Real-IP",
        "X-Forwarded-For",
        "x-forwarded-proto",
        "X-Forwarded-Client-Cert",
        "X-Envoy-Original-Path",
        "x-envoy-auth-partial-body",
    ]);
    for name in refused {
        f.write("acme", &with_header(name));
        let e = f.refused("acme");
        assert!(e.contains("cannot use the header"), "{name}: {e}");
    }
    for name in ["x-api-key", "X-Forwarded", "x-real-ip-not"] {
        f.write("acme", &with_header(name));
        f.load("acme")
            .unwrap_or_else(|e| panic!("{name} refused: {e}"));
    }
    // The default tenant's credential goes through the platform's rule, which allows them.
    for name in ["x-forwarded-for", "forwarded", "x-envoy-original-path"] {
        attenuo_proxy::credential::credential_header(name).unwrap();
    }
}

/// A tenant URL that names one of this server's own listeners does not load, whatever
/// `egress_allow` lists: the main listener's address and port, a loopback name with that port,
/// the forwarding, admin, metrics and console listeners, and any address of this host with the
/// port of a listener bound to the unspecified address. The same address with another port,
/// and a listener that is off, do not count.
#[test]
fn a_tenant_url_at_one_of_the_servers_own_listeners_is_refused_at_load() {
    let mut f = Fixture::new();
    f.config.server.listen = "127.0.0.1:18080".parse().unwrap();
    f.config.admin.listen = Some("0.0.0.0:18090".parse().unwrap());
    f.config.metrics.enabled = true;
    f.config.metrics.listen = "127.0.0.1:18100".parse().unwrap();
    f.config.admin_ui.enabled = false;
    f.config.admin_ui.listen = "127.0.0.1:18101".parse().unwrap();
    f.config.server.forwarded_client_cert = Some(crate::config::ForwardedClientCertSection {
        listen: "[::1]:18110".parse().unwrap(),
        trusted_peers: vec!["127.0.0.1".into()],
    });
    if let Some(t) = f.config.tenancy.as_mut() {
        t.egress_allow.extend([
            "127.0.0.0/8".to_owned(),
            "::1/128".to_owned(),
            "0.0.0.0/32".to_owned(),
        ]);
    }
    let with_url = |url: &str| format!("[[upstreams]]\nname = \"g\"\nurl = \"{url}\"\n");
    for url in [
        "http://127.0.0.1:18080/mcp",
        "http://localhost:18080/mcp",
        "http://[::ffff:127.0.0.1]:18080/mcp",
        "http://127.0.0.1:18090/mcp",
        "http://127.0.0.2:18090/mcp",
        "http://0.0.0.0:18080/mcp",
        "http://127.0.0.1:18100/mcp",
        "http://[::1]:18110/mcp",
        "http://localhost:18110/mcp",
    ] {
        f.write("acme", &with_url(url));
        let e = f.refused("acme");
        assert!(e.contains("this server's own listeners"), "{url}: {e}");
    }
    for url in [
        "http://127.0.0.1:18081/mcp",
        "http://127.0.0.1:18101/mcp",
        "http://127.0.0.1:18110/mcp",
    ] {
        f.write("acme", &with_url(url));
        f.load("acme")
            .unwrap_or_else(|e| panic!("{url} refused: {e}"));
    }
}

/// A load for a tenant's own route reads `tenant.toml` once and uses it only when it has the
/// digest the route checked, and answers a URL the egress rule refuses without the reason;
/// a tenants reload's load still gives the reason to the platform.
#[test]
fn a_load_for_a_tenant_route_uses_the_checked_file_and_names_no_egress_reason() {
    use crate::tenancy::digests::ContentSha256;
    let f = Fixture::new();
    full_tenant(&f, "acme");
    let t = f.tenancy();
    let id = attenuo_core::TenantId::parse("acme").unwrap();
    let now = time::OffsetDateTime::now_utc();
    let path = f.root("acme").join(spec::TENANT_FILE);
    let sha = |p: &Path| ContentSha256::of(&std::fs::read(p).unwrap());
    t.read_for_tenant_route(&id, now, None, &sha(&path))
        .map(drop)
        .unwrap();
    // Another `tenant.toml` than the one checked: only that, whatever it holds.
    assert_eq!(
        t.read_for_tenant_route(&id, now, None, &ContentSha256::of(b"another"))
            .map(drop)
            .unwrap_err(),
        spec::RouteLoadError::FilesChanged
    );
    // A URL the rule refuses: a literal address outside the list.
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(
        &path,
        text.replace(
            "https://mcp.example.com/mcp",
            "https://192.168.9.9:8443/mcp",
        ),
    )
    .unwrap();
    let platform = f.refused("acme");
    assert!(platform.contains("the URL is refused"), "{platform}");
    let spec::RouteLoadError::Refused(why) = t
        .read_for_tenant_route(&id, now, None, &sha(&path))
        .map(drop)
        .unwrap_err()
    else {
        panic!("refused for its files");
    };
    assert!(why.contains(crate::tenancy::egress::REFUSED), "{why}");
    assert!(!why.contains("the URL is refused"), "{why}");
    let reason = platform.split("the URL is refused: ").nth(1).unwrap();
    assert!(!why.contains(reason), "{why}");
}

/// A tenant with everything a user credential needs (ADR-0046).
const EXCHANGE_TENANT: &str = r#"
[[idps]]
issuer = "https://idp.example.com"
jwks_url = "https://idp.example.com/jwks"

[[token_brokers]]
name = "corp"
token_url = "https://idp.example.com/realms/corp/token"
grant = "jwt_bearer"
assertion_audience = "https://idp.example.com/realms/corp"
idp = "https://idp.example.com"
client_id = "attenuo-proxy"
client_auth = "client_secret_basic"
client_secret_path = "secrets/broker.secret"

[[upstreams]]
name = "jira"
url = "https://mcp.example.com/mcp"

[upstreams.credential]
kind = "user_exchange"
broker = "corp"
scope = "jira.read"
"#;

/// `[[token_brokers]]` in a tenant's file: every check of the platform's start is made, with
/// the tenant's own names beside the platform's, and a file that passes them all loads.
#[test]
fn a_tenants_token_broker_loads_when_it_passes_every_check() {
    let mut f = Fixture::new();
    f.config.issuer.issuer = "https://issuer.example".into();
    f.config.issuer.audience = "platform-audience".into();
    let secret = format!("broker-{}", "0123456789".repeat(3));
    f.secret("acme", "secrets/broker.secret", &secret);
    let refused = |f: &Fixture, from: &str, to: &str| {
        assert!(EXCHANGE_TENANT.contains(from), "{from}");
        f.write("acme", &EXCHANGE_TENANT.replace(from, to));
        let e = f.refused("acme");
        assert!(!e.contains(&secret), "{e}");
        e
    };
    f.write("acme", EXCHANGE_TENANT);
    let spec = f.load("acme").unwrap();
    assert_eq!(spec.file.token_brokers[0].name, "corp");
    let shown = format!("{spec:?}");
    assert!(!shown.contains(&secret), "{shown}");

    let audience = "assertion_audience = \"https://idp.example.com/realms/corp\"";
    let client = "client_id = \"attenuo-proxy\"";
    let set = |key: &str, value: &str| format!("{key} = {value:?}");
    // The tenant's issuer URL is the audience of its tokens.
    for own in [
        "https://attenuo.example/t/acme",
        "https://ATTENUO.example:443/t/acme/",
    ] {
        let e = refused(&f, audience, &set("assertion_audience", own));
        assert!(
            e.contains("assertion_audience is [issuer] issuer"),
            "{own}: {e}"
        );
        let e = refused(&f, client, &set("client_id", own));
        assert!(e.contains("client_id is [issuer] audience"), "{own}: {e}");
    }
    // A token endpoint in a spelling that servers read in different ways.
    for end in [";x=1", "%2fx"] {
        let e = refused(
            &f,
            "https://idp.example.com/realms/corp/token",
            &format!("https://idp.example.com/realms/corp/token{end}"),
        );
        assert!(e.contains("the path of token_url has a `;`"), "{end}: {e}");
    }
    // An endpoint of the tenant, of another tenant and of the platform.
    for own in [
        "https://attenuo.example/t/acme/mcp/jira",
        "https://attenuo.example/t/beta",
        "https://attenuo.example/mcp/jira",
    ] {
        for (from, key) in [(audience, "assertion_audience"), (client, "client_id")] {
            let e = refused(&f, from, &set(key, own));
            assert!(
                e.contains(&format!("{key} is an MCP endpoint")),
                "{own}: {e}"
            );
        }
    }
    // The platform's names.
    for (own, want) in [
        ("platform-audience", "[issuer] audience"),
        ("https://issuer.example/", "[issuer] issuer"),
        ("https://attenuo.example", "[server] public_url"),
    ] {
        let e = refused(&f, audience, &set("assertion_audience", own));
        assert!(e.contains(&format!("assertion_audience is {want}")), "{e}");
    }

    // The provider is the tenant's own, not one of the platform.
    f.config.idps = vec![serde_json::from_value(serde_json::json!({
        "issuer": "https://platform-idp.example",
    }))
    .unwrap()];
    let idp = "idp = \"https://idp.example.com\"";
    let e = refused(&f, idp, "idp = \"https://platform-idp.example\"");
    assert!(
        e.contains("idp is not the issuer of an [[idps]] entry"),
        "{e}"
    );
    // And the broker too.
    let brokers = EXCHANGE_TENANT.split_once("[[token_brokers]]").unwrap().1;
    let brokers = brokers.split_once("[[upstreams]]").unwrap().0;
    f.config.token_brokers = toml::from_str::<Config>(&format!("[[token_brokers]]{brokers}"))
        .unwrap()
        .token_brokers;
    f.write(
        "acme",
        &EXCHANGE_TENANT.replace(&format!("[[token_brokers]]{brokers}"), ""),
    );
    let e = f.refused("acme");
    assert!(e.contains("broker names no [[token_brokers]] entry"), "{e}");
    f.config.token_brokers.clear();

    // The rest, one rule of each group.
    let kind = "kind = \"user_exchange\"";
    for (from, to, want) in [
        (
            idp,
            "idp = \"https://idp.example.com\"\nmax_cache_seconds = 5",
            "from 30 to 3600",
        ),
        ("scope = \"jira.read\"", "", "set at least one of"),
        (
            "jwks_url = \"https://idp.example.com/jwks\"",
            "user_key_claim = \"oid\"",
            "needs \"oid\" in attribute_claims",
        ),
        (
            kind,
            "kind = \"user_exchange\"\nsecret_env = \"X\"",
            "secret_env is refused",
        ),
        (
            kind,
            "kind = \"user_exchange\"\nallow_insecure_http = true",
            "allow_insecure_http is refused",
        ),
    ] {
        let e = refused(&f, from, to);
        assert!(e.contains(want), "{want}: {e}");
    }

    // The development root mint is the platform's switch and mints for the default tenant only. A
    // tenant with a user credential is refused with it all the same.
    f.config.dev.allow_root_mint = true;
    let e = refused(&f, "corp", "corp");
    assert!(e.contains("is refused with [dev] allow_root_mint"), "{e}");
}

/// A tenant's token endpoint is held to the egress rule, and its files are in its directory.
#[test]
fn a_tenants_token_broker_stays_within_the_tenants_bounds() {
    let f = Fixture::new();
    f.secret("acme", "secrets/broker.secret", &"s".repeat(20));
    f.secret("beta", "broker.secret", &"s".repeat(20));
    let outside = f.root("beta").join("broker.secret");
    let url = "token_url = \"https://idp.example.com/realms/corp/token\"";
    let secret = "client_secret_path = \"secrets/broker.secret\"";
    for (from, to, want) in [
        (
            url,
            "token_url = \"https://sso.elsewhere.example/token\"".to_owned(),
            "[[token_brokers]] `corp` token_url: the URL is refused",
        ),
        (
            url,
            "token_url = \"http://127.0.0.1:9/token\"".to_owned(),
            "[[token_brokers]] `corp` token_url: the URL is refused",
        ),
        (
            secret,
            format!("client_secret_path = {outside:?}"),
            "[[token_brokers]] `corp` client_secret_path",
        ),
        (
            secret,
            "client_secret_path = \"../beta/broker.secret\"".to_owned(),
            "[[token_brokers]] `corp` client_secret_path",
        ),
        (
            secret,
            format!("{secret}\nca_pem_path = {outside:?}"),
            "[[token_brokers]] `corp` ca_pem_path",
        ),
        (
            secret,
            "client_secret_env = \"ATTENUO_ADMIN_TOKEN\"".to_owned(),
            "client_secret_env",
        ),
    ] {
        f.write("acme", &EXCHANGE_TENANT.replace(from, &to));
        let e = f.refused("acme");
        assert!(e.contains(want), "{want}: {e}");
    }
}

/// Two tenants may use one token endpoint with one audience for two providers: each signs as
/// an issuer of its own, so the broker tells their users apart. The rule holds within one.
#[test]
fn a_brokers_provider_is_compared_within_one_tenant() {
    let f = Fixture::new();
    let other = EXCHANGE_TENANT
        .replace(
            "issuer = \"https://idp.example.com\"",
            "issuer = \"https://hooks.example.com\"",
        )
        .replace(
            "idp = \"https://idp.example.com\"",
            "idp = \"https://hooks.example.com\"",
        );
    for (tenant, text) in [("acme", EXCHANGE_TENANT), ("beta", other.as_str())] {
        f.secret(tenant, "secrets/broker.secret", &"s".repeat(20));
        f.write(tenant, text);
    }
    for tenant in ["acme", "beta"] {
        f.load(tenant).unwrap();
    }
    let second = EXCHANGE_TENANT
        .replace("name = \"corp\"", "name = \"two\"")
        .replace(
            "idp = \"https://idp.example.com\"",
            "idp = \"https://hooks.example.com\"",
        );
    let broker = second.split_once("[[token_brokers]]").unwrap().1;
    let broker = broker.split_once("[[upstreams]]").unwrap().0;
    f.write(
        "acme",
        &format!(
            "{EXCHANGE_TENANT}\n[[idps]]\nissuer = \"https://hooks.example.com\"\n\
             [[token_brokers]]{broker}"
        ),
    );
    let e = f.refused("acme");
    assert!(e.contains("and another idp"), "{e}");
}

/// How many signatures of a key service a start and a tenants reload ask for: two for each
/// tenant whose keys go in force, and none for a tenant whose keys are in force already.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_asks_for_signatures_for_the_new_tenants_only() {
    let mut started_with = Vec::new();
    for n in [1, 3] {
        let vault = crate::vault_for_tests::TestVault::start();
        let names: Vec<String> = (0..2 * n).map(|i| format!("t{i}")).collect();
        let mut f = Fixture::new();
        f.config.issuer.vault = Some(vault.issuer());
        let tenancy = f.config.tenancy.as_mut().unwrap();
        tenancy.keys_directory = None;
        let pinned: Vec<&str> = names.iter().map(String::as_str).collect();
        tenancy.vault = Some(vault.tenancy(&pinned));
        for name in &names[..n] {
            f.write(name, "");
        }
        let (app, state) = server(&f);
        started_with.push(vault.signs());
        for (add, signs) in [(0, 0), (n, 2 * n)] {
            for name in &names[n..n + add] {
                f.write(name, "");
            }
            let before = vault.signs();
            let (status, body) = send(&app, "POST", "/admin/tenants/reload", &admin_token()).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["complete"], true, "{body}");
            assert_eq!(state.tenants().others().entries.len(), n + add);
            assert_eq!(vault.signs() - before, signs, "{n} tenants and {add} more");
        }
    }
    // Two tenants more at a start: four signatures more.
    assert_eq!(started_with[1] - started_with[0], 4, "{started_with:?}");
}

/// Every kind of file a tenant can name beside its policies: the field, as a refusal names it,
/// and what `tenant.toml` holds for it, with `{}` for the path. Each follows a `[policy]
/// policies_path`.
pub(super) fn files_beside_the_policies() -> Vec<(String, String)> {
    let mut all: Vec<(String, String)> = [
        ("[policy] catalog_path", "catalog_path = \"{}\""),
        ("[policy] schema_path", "schema_path = \"{}\""),
        (
            "[[idps]] `https://idp.example.com` ca_pem_path",
            "[[idps]]\nissuer = \"https://idp.example.com\"\nca_pem_path = \"{}\"",
        ),
        (
            "[[actor_trust]] `https://idp.example.com` ca_pem_path",
            "[[actor_trust]]\nissuer = \"https://idp.example.com\"\naudience = \"attenuo\"\n\
             ca_pem_path = \"{}\"",
        ),
        (
            "[[upstreams]] `github` credential secret_path",
            "[[upstreams]]\nname = \"github\"\nurl = \"https://mcp.example.com/mcp\"\n\
             [upstreams.credential]\nkind = \"bearer\"\nsecret_path = \"{}\"",
        ),
        (
            "[approvals.notify] secret_path",
            "[approvals.notify]\nurl = \"https://hooks.example.com/a\"\nsecret_path = \"{}\"",
        ),
        (
            "[leases.notify] secret_path",
            "[leases.notify]\nurl = \"https://hooks.example.com/l\"\nsecret_path = \"{}\"",
        ),
    ]
    .map(|(field, toml)| (field.to_owned(), toml.to_owned()))
    .to_vec();
    for (key, other) in [
        ("client_secret_path", ""),
        ("ca_pem_path", "client_secret_path = \"other\"\n"),
    ] {
        all.push((
            format!("[[token_brokers]] `sts` {key}"),
            format!(
                "[[token_brokers]]\nname = \"sts\"\nidp = \"https://idp.example.com\"\n\
                 token_url = \"https://idp.example.com/token\"\nclient_id = \"attenuo\"\n\
                 grant = \"token_exchange\"\nclient_auth = \"client_secret_basic\"\n\
                 assertion_audience = \"https://idp.example.com\"\n{other}{key} = \"{{}}\""
            ),
        ));
    }
    all.push((
        "[[connect.sign_in]] `company` client_secret_path".to_owned(),
        "[[connect.sign_in]]\nname = \"company\"\nidp = \"https://idp.example.com\"\n\
         client_id = \"attenuo\"\nclient_secret_path = \"{}\""
            .to_owned(),
    ));
    for (key, other) in [
        ("client_secret_path", ""),
        ("ca_pem_path", "client_secret_path = \"other\"\n"),
    ] {
        all.push((
            format!("[[upstream_providers]] `tracker` {key}"),
            format!(
                "[[upstream_providers]]\nname = \"tracker\"\nclient_id = \"attenuo\"\n\
                 {other}{key} = \"{{}}\""
            ),
        ));
    }
    for section in ["agents", "peps"] {
        for key in [
            "ca_pem_path",
            "tls_client_ca_pem_path",
            "tls_client_crl_issuer_pem_path",
            "tls_client_spiffe_bundle_ca_pem_path",
            "tls_client_spiffe_bundle_bootstrap_path",
            // The server writes this one, so it is in no digest.
            "tls_client_spiffe_bundle_state_path",
            "tls_client_crl_paths",
        ] {
            let path = if key == "tls_client_crl_paths" {
                "[\"other\", \"{}\"]"
            } else {
                "\"{}\""
            };
            all.push((
                format!("[[{section}]] `coder` {key}"),
                format!("[[{section}]]\nid = \"coder\"\n{key} = {path}"),
            ));
        }
    }
    for key in [
        "token_path",
        "hmac_secret_path",
        "ca_pem_path",
        "client_cert_pem_path",
        "client_key_pem_path",
    ] {
        all.push((
            format!("[[audit.export]] `siem` {key}"),
            format!(
                "[[audit.export]]\nname = \"siem\"\nformat = \"webhook\"\n\
                 url = \"https://hooks.example.com/e\"\n{key} = \"{{}}\""
            ),
        ));
    }
    all
}

const OWN_FILE: &str = "a tenant's policy file must be a file of its own";

/// A tenant's policy file is no other file of the tenant, whatever that other file is for: the
/// tenant is refused at load, and by the reading of its files that a policy reload and a node's
/// report make. With a file of its own for each, both take the paths.
#[test]
fn a_policy_file_that_is_another_file_of_the_tenant_too_is_refused() {
    let f = Fixture::new();
    let id = attenuo_core::TenantId::parse("acme").unwrap();
    f.write("acme", "");
    f.secret("acme", "policy.cedar", POLICY);
    f.secret("acme", "other", "of its own");
    f.secret("acme", "own", "of its own too");
    for (field, toml) in files_beside_the_policies() {
        let with = |path: &str| {
            let toml = toml.replace("{}", path);
            f.write(
                "acme",
                &format!("[policy]\npolicies_path = \"policy.cedar\"\n{toml}\n"),
            );
        };
        with("own");
        let read = spec::file_digests(&f.dir, &id).unwrap_or_else(|e| panic!("{field}: {e}"));
        assert_eq!(
            read.iter()
                .skip(1)
                .filter(|f| f.name == "policy.cedar")
                .count(),
            1
        );
        if let Err(e) = f.load("acme") {
            assert!(!e.contains(OWN_FILE), "{field}: {e}");
        }
        for same in ["policy.cedar", "./policy.cedar"] {
            with(same);
            let want = format!(
                "tenant `acme`: {field} `{same}` is the file of [policy] policies_path too: \
                 {OWN_FILE}"
            );
            for e in [
                f.refused("acme"),
                spec::file_digests(&f.dir, &id).unwrap_err(),
            ] {
                assert!(e.starts_with(&want), "{field}: {e}");
            }
        }
    }
    f.write("acme", "[policy]\npolicies_path = \"tenant.toml\"\n");
    let e = f.refused("acme");
    assert!(
        e.contains("is the tenant's tenant.toml") && e.contains(OWN_FILE),
        "{e}"
    );
    // Without a policy file there is nothing it could be, and two other fields may share one.
    f.write(
        "acme",
        "[policy]\ncatalog_path = \"own\"\nschema_path = \"own\"\n",
    );
    spec::file_digests(&f.dir, &id).unwrap();
}

/// A tenant that uses each secret a policy file could be loads whole when each has its own file,
/// also when that file holds the very bytes of the policy file.
#[test]
fn a_tenant_whose_secrets_have_files_of_their_own_loads() {
    let f = Fixture::new();
    f.write("acme", "");
    // Printable, with no space, and long enough: a policy that is a secret by every other rule.
    let both = "forbid(principal,action,resource);";
    let toml = |approvals: &str, leases: &str, sink: &str, upstream: &str| {
        format!(
            "[policy]\npolicies_path = \"policy.cedar\"\n\
             [[upstreams]]\nname = \"github\"\nurl = \"https://mcp.example.com/mcp\"\n\
             [upstreams.credential]\nkind = \"bearer\"\nsecret_path = \"{upstream}\"\n\
             [approvals.notify]\nurl = \"https://hooks.example.com/a\"\n\
             secret_path = \"{approvals}\"\n\
             [leases.notify]\nurl = \"https://hooks.example.com/l\"\n\
             secret_path = \"{leases}\"\n\
             [[audit.export]]\nname = \"siem\"\nformat = \"webhook\"\n\
             url = \"https://hooks.example.com/e\"\nhmac_secret_path = \"{sink}\"\n"
        )
    };
    for name in ["policy.cedar", "a", "l", "s", "u"] {
        f.secret("acme", name, both);
    }
    f.write("acme", &toml("a", "l", "s", "u"));
    f.load("acme").unwrap();
    for (paths, field) in [
        (
            ["policy.cedar", "l", "s", "u"],
            "[approvals.notify] secret_path",
        ),
        (
            ["a", "policy.cedar", "s", "u"],
            "[leases.notify] secret_path",
        ),
        (
            ["a", "l", "policy.cedar", "u"],
            "[[audit.export]] `siem` hmac_secret_path",
        ),
        (
            ["a", "l", "s", "policy.cedar"],
            "[[upstreams]] `github` credential secret_path",
        ),
    ] {
        f.write("acme", &toml(paths[0], paths[1], paths[2], paths[3]));
        let e = f.refused("acme");
        assert!(e.contains(field) && e.contains(OWN_FILE), "{field}: {e}");
    }
}

/// A link to the policy file is the policy file, whichever of the two paths is the link and
/// wherever on the way it is, and so is a hard link to it, which no path shows. A link to another
/// file is that file.
#[cfg(unix)]
#[test]
fn a_link_to_the_policy_file_is_the_policy_file() {
    use std::os::unix::fs::symlink;
    let f = Fixture::new();
    f.write("acme", "");
    let root = f.root("acme");
    f.secret("acme", "real/policy.cedar", &format!("{POLICY}\n"));
    f.secret("acme", "real/secret", &hex64('s'));
    symlink("real/policy.cedar", root.join("to-policy")).unwrap();
    symlink("to-policy", root.join("to-link")).unwrap();
    symlink("real", root.join("dir")).unwrap();
    symlink("real/secret", root.join("to-secret")).unwrap();
    let names = |policy: &str, secret: &str| {
        f.write(
            "acme",
            &format!(
                "[policy]\npolicies_path = \"{policy}\"\n\
                 [approvals.notify]\nurl = \"https://hooks.example.com/a\"\n\
                 secret_path = \"{secret}\"\n"
            ),
        );
    };
    for policy in ["real/policy.cedar", "to-policy", "dir/policy.cedar"] {
        names(policy, "to-secret");
        f.load("acme").unwrap();
        for secret in [
            "real/policy.cedar",
            "to-policy",
            "to-link",
            "dir/policy.cedar",
        ] {
            names(policy, secret);
            let e = f.refused("acme");
            let want = format!(
                "[approvals.notify] secret_path `{secret}` is the file of [policy] \
                 policies_path too: {OWN_FILE}"
            );
            assert!(e.contains(&want), "{policy}, {secret}: {e}");
        }
    }
    std::fs::hard_link(root.join("real/policy.cedar"), root.join("hard")).unwrap();
    names("real/policy.cedar", "hard");
    let e = f.refused("acme");
    let want = "[approvals.notify] secret_path `hard` is the file of [policy] policies_path too";
    assert!(e.contains(want), "{e}");
}

/// Where the file system ignores case, another spelling of the policy file is the policy file.
#[cfg(target_os = "macos")]
#[test]
fn another_spelling_of_the_policy_file_is_the_policy_file() {
    let f = Fixture::new();
    f.write("acme", "");
    f.secret("acme", "policy.cedar", POLICY);
    let root = f.root("acme");
    if !root.join("Policy.cedar").exists() {
        eprintln!("not run: this file system tells the two spellings apart");
        return;
    }
    for (policy, catalog) in [
        ("policy.cedar", "Policy.cedar"),
        ("Policy.cedar", "policy.cedar"),
        ("Tenant.toml", "policy.cedar"),
    ] {
        f.write(
            "acme",
            &format!("[policy]\npolicies_path = \"{policy}\"\ncatalog_path = \"{catalog}\"\n"),
        );
        let e = f.refused("acme");
        assert!(e.contains(OWN_FILE), "{policy}, {catalog}: {e}");
    }
}

/// A start warns of a tenants directory, or one above it, that another account can change. A
/// sticky directory above it is no concern: only the owner of an entry may rename it there.
#[cfg(unix)]
#[test]
fn a_start_warns_of_who_can_change_the_tenants_directory() {
    use std::os::unix::fs::PermissionsExt as _;
    let f = Fixture::new();
    let above = f.dir.parent().unwrap().to_path_buf();
    // Those above the fixture are not the test's.
    let all = |config: &Config| {
        let tenancy = crate::tenancy::Tenancy::from_config(config).unwrap();
        tenancy.unwrap().start_warnings()
    };
    let warnings = |config: &Config| {
        let mut all = all(config);
        all.retain(|w| w.contains(above.to_str().unwrap()) || !w.contains("can change"));
        all
    };
    let mode = |dir: &Path, mode| {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    mode(&above, 0o700);
    mode(&f.dir, 0o755);
    assert_eq!(warnings(&f.config), Vec::<String>::new());
    for (dir, bits, warned) in [
        (&f.dir, 0o775, true),
        (&f.dir, 0o757, true),
        (&f.dir, 0o1777, true),
        (&above, 0o777, true),
        (&above, 0o1777, false),
    ] {
        mode(dir, bits);
        let told = warnings(&f.config);
        assert_eq!(told.len(), usize::from(warned), "{bits:o} {told:?}");
        let named = format!("can change {},", dir.display());
        assert!(!warned || told[0].contains(&named), "{told:?}");
        mode(dir, 0o755);
    }
    // The directories that hold a link of the path as the config writes it.
    let linked = above.join("linked");
    std::fs::create_dir(&linked).unwrap();
    std::os::unix::fs::symlink(&f.dir, linked.join("tenants")).unwrap();
    mode(&linked, 0o777);
    let mut through = f.config.clone();
    through.tenancy.as_mut().unwrap().directory = Some(linked.join("tenants"));
    let told = warnings(&through);
    let named = format!("can change {},", linked.display());
    assert!(told.len() == 1 && told[0].contains(&named), "{told:?}");
    // The owner: the server's account and root are the platform's, any other is not.
    for (owner, others) in [(0, false), (7, false), (8, true)] {
        for above in [false, true] {
            assert_eq!(super::others_can_change(owner, 0o1755, 7, above), others);
        }
    }
}

/// `n` `[[section]]` entries, each with an id or name of its own and what `more` adds.
fn entries(section: &str, key: &str, n: usize, more: impl Fn(usize) -> String) -> String {
    (0..n)
        .map(|i| format!("[[{section}]]\n{key} = \"e{i:05}\"\n{}\n", more(i)))
        .collect()
}

/// A tenant's file with a list over its bound is refused with the list and the bound, before a
/// path it names is opened, and for the cluster report too. The other tenants load, and the
/// same list in the platform's own config is not bounded.
#[test]
fn a_tenant_file_with_too_long_a_list_is_refused_and_the_others_load() {
    let mut f = Fixture::new();
    full_tenant(&f, "acme");
    let missing = |_| "ca_pem_path = \"no-such-file.pem\"".to_owned();
    f.write("globex", &entries("agents", "id", 10_001, missing));
    let why = f.refused("globex");
    assert!(
        why.contains("[[agents]] has 10001 entries; at most 10000 are allowed"),
        "{why}"
    );
    let id = attenuo_core::TenantId::parse("globex").unwrap();
    let reported = spec::files_state(&f.dir, &id).unwrap_err();
    assert!(reported.contains("at most 10000"), "{reported}");
    f.load("acme").unwrap();

    f.config.agents = (0..10_001)
        .map(|i| crate::config::AgentConfig::with_secret_sha256(format!("e{i}"), hex64('a')))
        .collect();
    crate::clientauth::ClientRules::from_config(&f.config)
        .check(&f.config.agents, &[], time::OffsetDateTime::now_utc())
        .unwrap();
    f.load("acme").unwrap();
}

/// A tenant whose file names a path, or an agent an id, of many megabytes is refused or warned
/// about in few words: the reason keeps its start and its end, for a load, for the cluster report
/// and for a build.
#[test]
fn a_reason_with_a_path_of_many_megabytes_is_short() {
    let f = Fixture::new();
    let long = "A".repeat(3 * 1024 * 1024);
    f.write(
        "acme",
        &format!("[policy]\npolicies_path = \"../{long}\"\n"),
    );
    let starts = "tenant `acme`: [policy] policies_path `../AAAA";
    let ends = "AAAA` holds `..`: a tenant file names only files inside its own directory";
    let fits = |why: &str| {
        assert!(why.len() < 1_200, "{} bytes", why.len());
        assert!(why.starts_with(starts) && why.ends_with(ends), "{why}");
        assert!(why.contains("characters left out"), "{why}");
    };
    fits(&f.refused("acme"));
    fits(&f.load_here("acme").unwrap_err());
    let id = attenuo_core::TenantId::parse("acme").unwrap();
    fits(&spec::files_state(&f.dir, &id).unwrap_err());

    // A refusal by the checks of the sections, which name an entry by its id.
    let twice = format!("[[agents]]\nid = \"{}\"\n", "b".repeat(1024 * 1024)).repeat(2);
    f.write("acme", &twice);
    let why = f.refused("acme");
    assert!(why.len() < 1_200, "{} bytes", why.len());
    assert!(why.contains("[[agents]]"), "{why}");

    // A build finds another file than the one that was loaded.
    full_tenant(&f, "beta");
    let spec = f.load("beta").unwrap();
    f.write(
        "beta",
        &format!("[policy]\npolicies_path = \"../{long}\"\n"),
    );
    let Err(e) = spec::read_checked(&f.dir, &spec) else {
        panic!("the other file is taken");
    };
    assert!(e.to_string().len() < 1_200);
}

/// The files of one tenant have at most 64 MiB together, `tenant.toml` included: with more, no
/// byte of the file that would pass it is read, for a load, for the cluster report and for a
/// build. The files here are sparse, as a file of a tenant may be. Each is counted once,
/// whatever number of keys name it, and the other tenants load.
#[test]
fn the_files_of_a_tenant_have_a_bound_together() {
    use crate::tenancy::paths::AFTER_SIZE;
    const MIB: u64 = 1024 * 1024;
    let f = Fixture::new();
    full_tenant(&f, "beta");
    let id = attenuo_core::TenantId::parse("acme").unwrap();
    let sized = |name: &str, len: u64| {
        let file = std::fs::File::create(f.root("acme").join(name)).unwrap();
        file.set_len(len).unwrap();
    };
    let agents = |files: &[&str]| -> String {
        let of = |(i, name): (usize, &&str)| {
            format!("[[agents]]\nid = \"a{i}\"\nca_pem_path = \"{name}\"\n")
        };
        files.iter().enumerate().map(of).collect()
    };
    let report = || spec::files_state(&f.dir, &id).map(|s| s.files.iter().count());
    // How many files were opened and found small enough to read.
    let read = |run: &dyn Fn()| {
        let n = std::rc::Rc::new(std::cell::Cell::new(0));
        let counted = std::rc::Rc::clone(&n);
        AFTER_SIZE
            .with(|h| *h.borrow_mut() = Some(Box::new(move || counted.set(counted.get() + 1))));
        run();
        AFTER_SIZE.with(|h| *h.borrow_mut() = None);
        n.get()
    };
    let too_much = "with it the tenant's files have more than 67108864 bytes together, which is \
                    the most for tenant.toml and all the files it names";

    // `tenant.toml` counts once, also where a key names it.
    let toml = agents(&["a", "b", "c", "tenant.toml", "d"]);
    f.write("acme", &toml);
    for name in ["a", "b", "c"] {
        sized(name, 16 * MIB);
    }
    sized("d", 16 * MIB - toml.len() as u64);
    assert_eq!(report(), Ok(5));
    // Its second read, the fifth of all, takes no more than the first one did.
    let (path, calls) = (f.root("acme").join("tenant.toml"), std::cell::Cell::new(0));
    AFTER_SIZE.with(|h| {
        *h.borrow_mut() = Some(Box::new(move || {
            calls.set(calls.get() + 1);
            if calls.get() == 4 {
                let file = std::fs::File::options().write(true).open(&path).unwrap();
                file.set_len(MIB).unwrap();
            }
        }));
    });
    let grown = report();
    AFTER_SIZE.with(|h| *h.borrow_mut() = None);
    let changed = "tenant `acme`: tenant.toml changed while the tenant's files were read";
    assert_eq!(grown, Err(changed.to_owned()));

    // Room to the last byte: three files of 16 MiB, one of them named twice, and the rest.
    let toml = agents(&["a", "b", "a", "c", "d"]);
    f.write("acme", &toml);
    for name in ["a", "b", "c"] {
        sized(name, 16 * MIB);
    }
    let rest = 16 * MIB - toml.len() as u64;
    sized("d", rest);
    assert_eq!(report(), Ok(5));

    // One byte more.
    sized("d", rest + 1);
    let want = format!("tenant `acme`: `d`: {too_much}");
    let reads = read(&|| assert_eq!(report(), Err(want.clone())));
    assert_eq!(reads, 4, "tenant.toml, a, b and c");
    let reads = read(&|| assert_eq!(f.load_here("acme").unwrap_err(), want));
    assert_eq!(reads, 4, "tenant.toml, a, b and c");
    f.load("beta").unwrap();

    // A file that grows once its size was taken is not read on.
    sized("d", rest);
    let (d, calls) = (f.root("acme").join("d"), std::cell::Cell::new(0));
    AFTER_SIZE.with(|h| {
        *h.borrow_mut() = Some(Box::new(move || {
            calls.set(calls.get() + 1);
            if calls.get() == 5 {
                let file = std::fs::File::options().write(true).open(&d).unwrap();
                file.set_len(64 * MIB).unwrap();
            }
        }));
    });
    let grown = report();
    AFTER_SIZE.with(|h| *h.borrow_mut() = None);
    assert_eq!(
        grown,
        Err("tenant `acme`: `d` grew while it was read".to_owned())
    );

    // A file that the server writes counts for a load, which reads it.
    let toml =
        format!("{toml}[[agents]]\nid = \"s\"\ntls_client_spiffe_bundle_state_path = \"state\"\n");
    f.write("acme", &toml);
    sized("d", 16 * MIB - toml.len() as u64 - 10);
    f.secret("acme", "state", "0123456789");
    let why = f.load_here("acme").unwrap_err();
    assert!(!why.contains(too_much), "{why}");
    f.secret("acme", "state", "0123456789a");
    let want = format!("tenant `acme`: `state`: {too_much}");
    assert_eq!(f.load_here("acme").unwrap_err(), want);

    // The build of a tenant that was loaded, whose files changed since.
    let upstream = |name: &str| {
        f.secret("beta", name, "upstream-credential-value\n");
        format!(
            "[[upstreams]]\nname = \"{name}\"\nurl = \"https://mcp.example.com/mcp\"\n\
             [upstreams.credential]\nkind = \"bearer\"\nsecret_path = \"{name}\"\n"
        )
    };
    let names = ["a", "b", "c", "d"];
    f.write("beta", &names.map(upstream).concat());
    let spec = f.load("beta").unwrap();
    spec::read_checked(&f.dir, &spec).unwrap();
    for name in names {
        let mut file = std::fs::File::options();
        let file = file.write(true).open(f.root("beta").join(name)).unwrap();
        file.set_len(16 * MIB).unwrap();
    }
    match spec::read_checked(&f.dir, &spec) {
        Err(spec::NotAsChecked::Refused(why)) => assert!(why.ends_with(too_much), "{why}"),
        other => panic!("{:?}", other.map(|_| ())),
    }
    // Its `tenant.toml` has too long a list now: no path of it is followed.
    let many = "[[agents]]\nid = \"a\"\nca_pem_path = \"no-such-file\"\n".repeat(10_001);
    f.write("beta", &many);
    match spec::read_checked(&f.dir, &spec) {
        Err(spec::NotAsChecked::Refused(why)) => {
            assert_eq!(
                why,
                "[[agents]] has 10001 entries; at most 10000 are allowed"
            );
        }
        other => panic!("{:?}", other.map(|_| ())),
    }
}

/// A file with the most entries of every list that is compared with another one loads in a few
/// seconds, also in a build without optimisations. The bound is far above that, for a busy
/// machine. That no list is walked once for each entry of another is for a test with longer
/// ones: `clientauth::tests::a_long_list_of_clients_is_checked_and_searched_in_bounded_time`.
#[test]
fn the_longest_lists_of_a_tenant_file_load_in_bounded_time() {
    let f = Fixture::new();
    f.file("acme", "policy.cedar", POLICY);
    let sha = |i| format!("secret_sha256 = \"{i:064x}\"");
    for i in 0..1_024 {
        f.secret("acme", &format!("s/{i}"), "upstream-credential-value\n");
    }
    let mut toml = String::from("[policy]\npolicies_path = \"policy.cedar\"\n");
    toml += &entries("agents", "id", 10_000, sha);
    toml += &entries("peps", "id", 10_000, |i| sha(i + 10_000));
    toml += &entries("root_grants", "agent", 10_000, |_| {
        "issuer = \"https://idp.example.com/0\"\ncapabilities = [\"github:*\"]".to_owned()
    });
    for i in 0..32 {
        toml += &format!(
            "[[idps]]\nissuer = \"https://idp.example.com/{i}\"\n\
             jwks_url = \"https://idp.example.com/{i}/jwks\"\n[idps.client_ids]\n"
        );
        // The last agents, as many as the parts of the file allow.
        for a in 8_600..10_000 {
            toml += &format!("e{a:05} = \"c\"\n");
        }
    }
    toml += &entries("upstreams", "name", 1_024, |i| {
        format!(
            "url = \"https://mcp.example.com/mcp\"\n[upstreams.credential]\n\
             kind = \"bearer\"\nsecret_path = \"s/{i}\""
        )
    });
    f.write("acme", &toml);
    let started = std::time::Instant::now();
    let spec = f.load("acme").unwrap();
    let took = started.elapsed();
    assert_eq!(spec.file.agents.len(), 10_000);
    assert!(took < std::time::Duration::from_secs(60), "{took:?}");
    eprintln!("loaded in {took:?}");
}

/// A `tenant.toml` of 4 MiB loads, one with a byte more is not read, and the refusal says how
/// large it is: at a load, for the cluster report and when the tenant's state is built.
#[test]
fn a_tenant_toml_has_at_most_4_mib() {
    let f = Fixture::new();
    full_tenant(&f, "acme");
    let toml = f.root("acme").join(spec::TENANT_FILE);
    let text = std::fs::read_to_string(&toml).unwrap() + "\n# ";
    let id = attenuo_core::TenantId::parse("acme").unwrap();
    let of = |bytes: usize| {
        std::fs::write(&toml, text.clone() + &"x".repeat(bytes - text.len())).unwrap();
    };
    of(4 * 1024 * 1024);
    let loaded = f.load("acme").unwrap();
    spec::files_state(&f.dir, &id).unwrap();
    spec::read_checked(&f.dir, &loaded).map(drop).unwrap();

    of(4 * 1024 * 1024 + 1);
    let why = "tenant.toml is larger than 4194304 bytes (it has 4194305)";
    assert!(f.refused("acme").ends_with(why), "{}", f.refused("acme"));
    assert!(spec::files_state(&f.dir, &id)
        .map(drop)
        .unwrap_err()
        .ends_with(why));
    let now = spec::read_checked(&f.dir, &loaded).map(drop).unwrap_err();
    assert!(now.to_string().contains(why), "{now}");
}

/// The tool catalog and the schema of a tenant's policies have the bound of `tenant.toml` too, and
/// another file has the one of every file.
#[test]
fn the_catalog_and_the_schema_of_a_tenant_have_at_most_4_mib() {
    let f = Fixture::new();
    f.file("acme", "policy.cedar", POLICY);
    for (key, name, text) in [
        ("catalog_path", "tools.json", "{}".to_owned()),
        (
            "schema_path",
            "s.cedarschema",
            attenuo_policy::DEFAULT_SCHEMA.to_owned(),
        ),
    ] {
        let of = |bytes: usize| {
            let text = text.clone() + &" ".repeat(bytes - text.len());
            f.file("acme", name, &text);
        };
        f.write(
            "acme",
            &format!("[policy]\npolicies_path = \"policy.cedar\"\n{key} = \"{name}\"\n"),
        );
        of(4 * 1024 * 1024);
        f.load("acme").unwrap();
        of(4 * 1024 * 1024 + 1);
        let why = format!("`{name}` is larger than 4194304 bytes (it has 4194305)");
        assert!(f.refused("acme").ends_with(&why), "{}", f.refused("acme"));
    }
}

/// A path counts as long as the file it leads to has it, for each entry that names it.
#[cfg(unix)]
#[test]
fn the_resolved_paths_of_a_tenant_have_a_bound_together() {
    let f = Fixture::new();
    let ca = rcgen::generate_simple_self_signed(["ca.test".to_owned()]).unwrap();
    let deep = format!("{}/", "d".repeat(127)).repeat(8) + "ca.pem";
    std::fs::create_dir_all(f.root("acme").join(&deep).parent().unwrap()).unwrap();
    f.file("acme", &deep, &ca.cert.pem());
    std::os::unix::fs::symlink(&deep, f.root("acme").join("ca")).unwrap();
    let agents = |n: usize| {
        entries("agents", "id", n, |i| {
            format!("jwks_url = \"https://idp.example.com/{i}\"\nca_pem_path = \"ca\"")
        })
    };
    assert_eq!(deep.len(), 1_030);
    let most = 4 * 1024 * 1024 / deep.len();
    f.write("acme", &agents(most));
    f.load("acme").unwrap();
    f.write("acme", &agents(most + 1));
    let why = f.refused("acme");
    let bytes = (most + 1) * deep.len();
    assert!(
        why.contains(&format!(
            "tenant.toml names files whose paths, with links resolved, take {bytes} bytes up to \
             [[agents]] `"
        )) && why.ends_with("ca_pem_path; at most 4194304 are allowed for all of them"),
        "{why}"
    );
}

/// The entries that check CRLs the same way count once, however their paths are written.
#[test]
fn a_tenant_has_a_bounded_number_of_crl_settings() {
    let mut f = Fixture::new();
    f.config.server.forwarded_client_cert = Some(crate::config::ForwardedClientCertSection {
        listen: "[::1]:18110".parse().unwrap(),
        trusted_peers: vec!["127.0.0.1".into()],
    });
    for name in (0..32).map(|i| format!("{i}.crl")).chain(["ca.pem".into()]) {
        f.file("acme", &name, "not read yet");
    }
    let list = |section: &str, n: usize, keys: &dyn Fn(usize) -> String| {
        entries(section, "id", n, |i| {
            format!("tls_client_ca_pem_path = \"ca.pem\"\n{}", keys(i))
        })
    };
    // The file, then the two rules: 32 times 4.
    let of = |i: usize| {
        let rule = |bit: usize| ["refuse", "allow"][i / bit % 2];
        format!(
            "tls_client_crl_paths = [\"{}{}.crl\"]\ntls_client_crl_stale = \"{}\"\n\
             tls_client_crl_missing = \"{}\"",
            ["", "./"][i / 128 % 2],
            i % 32,
            rule(32),
            rule(64)
        )
    };
    let refused = |toml: String| {
        f.write("acme", &toml);
        f.refused("acme")
    };
    let over = "different sets of CRL settings";
    let why = refused(list("agents", 1_000, &of));
    assert!(!why.contains(over), "{why}");
    let two = |_: usize| "tls_client_crl_paths = [\"0.crl\", \"1.crl\"]".to_owned();
    let pep = list("peps", 1, &two).replace("id = \"e", "id = \"p");
    let why = refused(list("agents", 128, &of) + &pep);
    assert!(
        why.ends_with(
            "tenant.toml has 129 different sets of CRL settings (tls_client_ca_pem_path with the \
             tls_client_crl_ keys of an entry); at most 128 are allowed"
        ),
        "{why}"
    );
    let why = refused(list("agents", 127, &of) + &pep);
    assert!(!why.contains(over), "{why}");
    // The rules that an entry leaves out are the ones it has: 32 files under both defaults, then
    // as often under neither, and 64 pairs of files.
    let plain = |i: usize| of(i).lines().next().unwrap().to_owned();
    let without = |i: usize| match i {
        0..32 => of(i),
        32..64 => of(i + 64),
        _ => format!(
            "tls_client_crl_paths = [\"{}.crl\", \"{}.crl\"]",
            i % 32,
            (i + i / 32) % 32
        ),
    };
    let same = list("peps", 32, &plain).replace("id = \"e", "id = \"p");
    let why = refused(list("agents", 128, &without) + &same);
    assert!(!why.contains(over), "{why}");
    let why = refused(list("agents", 128, &without) + &pep.replace("1.crl", "9.crl"));
    assert!(why.contains(over), "{why}");
}

/// What names a path in a refusal is made for each path, so it has no more of an id than an
/// operator reads.
#[test]
fn the_name_of_a_path_field_is_short() {
    let long = "i".repeat(1_000_000);
    let file: spec::TenantFile = toml::from_str(&format!(
        "[[agents]]\nid = \"{long}\"\ntls_client_crl_paths = [\"a\", \"b\"]\n\
         ca_pem_path = \"c\"\n[[token_brokers]]\nname = \"{long}\"\n\
         token_url = \"https://idp.example.com/t\"\ngrant = \"jwt_bearer\"\n\
         assertion_audience = \"a\"\nidp = \"i\"\nclient_id = \"x\"\n\
         client_auth = \"client_secret_basic\"\nclient_secret_path = \"s\"\n\
         ca_pem_path = \"c\"\n[[audit.export]]\nname = \"{long}\"\nformat = \"webhook\"\n\
         url = \"https://idp.example.com/e\"\nca_pem_path = \"c\"\n"
    ))
    .unwrap();
    let marks = spec::path_marks_for_tests(&file);
    assert_eq!(marks.len(), 5, "{}", marks.len());
    assert!(marks.keys().all(|field| field.len() < 500));
}

/// The bound on the parts of a file holds wherever it is parsed, before it is: this one has more
/// parts than are allowed and would not parse. The other tenants load, and the platform's own
/// config is not counted.
#[test]
fn a_tenant_toml_is_counted_before_it_is_parsed() {
    let mut f = Fixture::new();
    full_tenant(&f, "acme");
    full_tenant(&f, "globex");
    let id = attenuo_core::TenantId::parse("globex").unwrap();
    let loaded = f.load("globex").unwrap();
    f.write("globex", &format!("a = [{}", "[],".repeat(100_000)));
    let why = "tenant.toml has 200002 parts (each key, entry of a list and table is one); at most \
               200000 are allowed";
    assert!(
        f.refused("globex").ends_with(why),
        "{}",
        f.refused("globex")
    );
    assert!(spec::files_state(&f.dir, &id)
        .map(drop)
        .unwrap_err()
        .ends_with(why));
    let now = spec::read_checked(&f.dir, &loaded).map(drop).unwrap_err();
    assert!(now.to_string().contains(why), "{now}");
    f.load("acme").unwrap();

    let grant = |_| {
        let tools = "\"github:read\",".repeat(250);
        format!("issuer = \"https://idp.example.com\"\ncapabilities = [{tools}]")
    };
    let text = entries("root_grants", "agent", 1_000, grant);
    let own: toml::Table = text.parse().unwrap();
    assert!(crate::tenancy::bounds::check(&own).is_err());
    f.config.root_grants = Config::from_toml(&text).unwrap().root_grants;
    f.load("acme").unwrap();
}

/// 1,024 HTTP clients with a CA file of their own for one tenant and no more: the entries of a
/// list that name one file, under any name, share its client, and another list has its own.
#[test]
fn a_tenant_has_a_bounded_number_of_clients_with_their_own_roots() {
    let mut f = Fixture::new();
    // For the entries with a TLS client certificate.
    f.config.server.forwarded_client_cert = Some(crate::config::ForwardedClientCertSection {
        listen: "[::1]:18110".parse().unwrap(),
        trusted_peers: vec!["127.0.0.1".into()],
    });
    let ca = rcgen::generate_simple_self_signed(["ca.test".to_owned()]).unwrap();
    for i in 0..600 {
        f.file("acme", &format!("ca{i}.pem"), &ca.cert.pem());
    }
    let list = |section: &str, n: usize, file: &dyn Fn(usize) -> String| {
        entries(section, "id", n, |i| {
            format!(
                "jwks_url = \"https://idp.example.com/{section}/{i}\"\nca_pem_path = \"{}\"",
                file(i)
            )
        })
    };
    let made = |toml: &str| {
        f.write("acme", toml);
        let count = || crate::idp::jwks::CA_CLIENTS_MADE.with(std::cell::Cell::get);
        let before = count();
        f.load_here("acme").map(|_| count() - before)
    };
    let own = |i: usize| format!("ca{i}.pem");
    let peps = |n| list("peps", n, &own).replace("id = \"e", "id = \"p");
    assert_eq!(made(&(list("agents", 600, &own) + &peps(424))), Ok(1_024));
    let why = made(&(list("agents", 600, &own) + &peps(425))).unwrap_err();
    assert!(
        why.ends_with(
            "tenant.toml needs 1025 HTTP clients, one for each file that ca_pem_path, \
             tls_client_spiffe_bundle_ca_pem_path and tls_client_spiffe_bundle_state_path name \
             in a list, and one for each token broker, upstream provider, export sink and entry \
             of [[connect.sign_in]] with a ca_pem_path; at most 1024 are allowed"
        ),
        "{why}"
    );

    // One file under three names.
    #[cfg(unix)]
    std::os::unix::fs::symlink("ca0.pem", f.root("acme").join("link.pem")).unwrap();
    #[cfg(not(unix))]
    f.file("acme", "link.pem", &ca.cert.pem());
    let names = ["ca0.pem", "./ca0.pem", "link.pem"];
    let one = |i: usize| names[i % 3].to_owned();
    assert_eq!(made(&list("agents", 2_000, &one)), Ok(1));
    let twice = |i: usize| format!("{}ca{}.pem", ["", "./"][i / 600], i % 600);
    assert_eq!(made(&list("agents", 1_200, &twice)), Ok(600));

    // A token broker, an upstream provider and an export sink have a client each, whatever file
    // they name.
    let sinks = |n| {
        entries("audit.export", "name", n, |i| {
            format!("format = \"webhook\"\nurl = \"https://idp.example.com/{i}\"\nca_pem_path = \"ca0.pem\"")
        })
    };
    let broker = "[[token_brokers]]\nname = \"b\"\ngrant = \"jwt_bearer\"\n\
                  token_url = \"https://idp.example.com/t\"\nassertion_audience = \"a\"\n\
                  idp = \"i\"\nclient_id = \"x\"\nclient_auth = \"client_secret_basic\"\n\
                  client_secret_path = \"ca1.pem\"\nca_pem_path = \"ca0.pem\"\n";
    let keys = list("agents", 600, &own) + &peps(420);
    let why =
        made(&(keys.clone() + &sinks(3) + broker + &broker.replace("\"b\"", "\"c\""))).unwrap_err();
    assert!(why.contains("needs 1025 HTTP clients"), "{why}");
    let why = made(&(keys.clone() + &sinks(3) + broker)).unwrap_err();
    assert!(!why.contains("HTTP clients"), "{why}");
    let provider = "[[upstream_providers]]\nname = \"p\"\nclient_id = \"x\"\n\
                    client_secret_path = \"ca1.pem\"\nca_pem_path = \"ca0.pem\"\n";
    let why = made(&(keys + &sinks(3) + broker + provider)).unwrap_err();
    assert!(why.contains("needs 1025 HTTP clients"), "{why}");

    // The sign-in pages have a client for each CA file of their providers and one for each entry,
    // apart from the one that the `[[idps]]` have
    // (`the_pages_make_a_client_for_each_ca_file_and_one_for_each_entry`).
    let pages = |n: usize| {
        let idps = entries("idps", "issuer", n, |i| {
            format!("ca_pem_path = \"{}\"", names[i % 2])
        });
        let idps = idps.replace("issuer = \"", "issuer = \"https://idp.example.com/");
        let sign_ins = entries("connect.sign_in", "name", n, |i| {
            format!("idp = \"https://idp.example.com/e{i:05}\"\nclient_id = \"c{i}\"\nclient_secret_path = \"ca1.pem\"")
        });
        format!("{idps}[connect]\nenabled = true\n{sign_ins}")
    };
    let keys = |n| list("agents", 600, &own) + &peps(n);
    let why = made(&(keys(420) + &pages(3))).unwrap_err();
    assert!(why.contains("needs 1025 HTTP clients"), "{why}");
    let why = made(&(keys(419) + &pages(3))).unwrap_err();
    assert!(!why.contains("HTTP clients"), "{why}");

    // A state file that the server writes means a client of its own too.
    let states = |n| {
        entries("agents", "id", n, |i| {
            format!("tls_client_spiffe_bundle_state_path = \"state{i}.json\"")
        })
    };
    let why = made(&states(1_025)).unwrap_err();
    assert!(why.contains("needs 1025 HTTP clients"), "{why}");
    let why = made(&states(1_024)).unwrap_err();
    assert!(!why.contains("HTTP clients"), "{why}");
    // And the CA file of a SPIFFE bundle endpoint: one for the entries that name it, also where
    // the other list does, apart from the one that a key fetch has with the same file.
    let bundles = |n, file: &dyn Fn(usize) -> String| {
        entries("agents", "id", n, |i| {
            format!(
                "tls_client_auth_san_uri = \"spiffe://e{i}.example/a\"\n\
                 tls_client_spiffe_bundle_url = \"https://idp.example.com/b{i}\"\n\
                 tls_client_spiffe_bundle_ca_pem_path = \"{}\"",
                file(i)
            )
        })
    };
    assert_eq!(made(&bundles(50, &one)), Ok(1));
    assert_eq!(made(&bundles(50, &own)), Ok(50));
    assert_eq!(made(&(bundles(50, &one) + &peps(1))), Ok(2));
    let why = made(&(bundles(600, &own) + &peps(425))).unwrap_err();
    assert!(why.contains("needs 1025 HTTP clients"), "{why}");
}
