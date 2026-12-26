//! [`held_kids`] against what a started server holds, and each config it refuses rather than
//! answer with fewer keys. Nothing it reads is changed or made.

use std::path::PathBuf;

use attenuo_token::Issuer;

use super::*;
use crate::config::TenancySection;
use crate::state::AppState;

struct Fixture {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    config: Config,
}

impl Fixture {
    /// Tenancy on with keys in files: an `[issuer]` key with two retired ones and one for the audit log only, and the
    /// tenants `alpha` and `beta`. No key of a chain is made yet.
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        for d in ["tenants", "keys", "store"] {
            std::fs::create_dir(root.join(d)).unwrap();
        }
        let path = |name: &str| root.join(name).display().to_string();
        let mut config = Config::from_toml(&format!(
            "[server]\nlisten = \"127.0.0.1:0\"\npublic_url = \"https://attenuo.example\"\n\
             [issuer]\nissuer = \"https://attenuo.example\"\naudience = \"attenuo\"\n\
             private_key_pem_path = {:?}\nprevious_key_paths = [{:?}, {:?}]\n\
             previous_audit_key_paths = [{:?}]\n",
            path("issuer.pem"),
            path("old-1.pem"),
            path("old-2.pem"),
            path("old-audit.pem"),
        ))
        .unwrap();
        config.tenancy = Some(TenancySection {
            enabled: true,
            directory: Some(root.join("tenants")),
            egress_allow: vec!["mcp.example.com".into()],
            keys_directory: Some(root.join("keys")),
            ..TenancySection::default()
        });
        let mut f = Self {
            _tmp: tmp,
            root,
            config,
        };
        for name in ["issuer.pem", "old-1.pem", "old-2.pem", "old-audit.pem"] {
            f.key(name);
        }
        f.tenant("alpha", "");
        f.tenant("beta", "");
        crate::tenancy::platform::platform_tests::pending_sqlite_for_tests(
            &mut f.config,
            &f.root.join("store"),
        );
        f
    }

    /// A new key at `name`; its `kid`.
    fn key(&self, name: &str) -> String {
        let key = Issuer::generate(crate::state::issuer_config(&self.config).unwrap());
        std::fs::write(self.root.join(name), key.private_key_pem()).unwrap();
        key.key_id()
    }

    fn tenant(&self, name: &str, more: &str) {
        std::fs::create_dir(self.root.join("tenants").join(name)).unwrap();
        self.write_tenant(name, more);
    }

    fn write_tenant(&self, name: &str, more: &str) {
        let dir = self.root.join("tenants").join(name);
        std::fs::write(
            dir.join(crate::tenancy::spec::TENANT_FILE),
            format!("display_name = \"{name}\"\n{more}"),
        )
        .unwrap();
    }

    /// A server's start, which makes the keys that are missing.
    fn start(&self) -> AppState {
        AppState::from_config(&self.config).unwrap()
    }

    fn remove(&self, name: &str) {
        std::fs::remove_file(self.root.join(name)).unwrap();
    }

    fn section(&mut self) -> &mut TenancySection {
        self.config.tenancy.as_mut().unwrap()
    }

    fn held(&self) -> Result<BTreeMap<String, String>, HeldKidsError> {
        held_kids(&self.config, &gamma()).map(|h| h.all)
    }

    /// Every path under the fixture with what it is, its mode, its time and its bytes.
    fn listing(&self) -> BTreeMap<PathBuf, String> {
        fn walk(dir: &Path, out: &mut BTreeMap<PathBuf, String>) {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                let meta = std::fs::symlink_metadata(&path).unwrap();
                let bytes = meta.is_file().then(|| std::fs::read(&path).unwrap());
                out.insert(
                    path.clone(),
                    format!(
                        "{:?} {:?} {:?}",
                        meta.permissions(),
                        meta.modified().unwrap(),
                        bytes
                    ),
                );
                if meta.is_dir() {
                    walk(&path, out);
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(&self.root, &mut out);
        out
    }
}

fn gamma() -> TenantId {
    TenantId::parse("gamma").unwrap()
}

#[track_caller]
fn config_error<T: std::fmt::Debug>(r: Result<T, HeldKidsError>, part: &str) {
    match r {
        Err(HeldKidsError::Config(why)) => assert!(why.contains(part), "{part}: {why}"),
        other => panic!("expected a config error with {part:?}, got {other:?}"),
    }
}

#[track_caller]
fn keys_error(r: Result<BTreeMap<String, String>, HeldKidsError>, part: &str) {
    match r {
        Err(HeldKidsError::Keys(why)) => assert!(why.contains(part), "{part}: {why}"),
        other => panic!("expected a keys error with {part:?}, got {other:?}"),
    }
}

/// The kids are those a started server holds: of `[issuer]` with its retired keys, of the
/// platform chain, and of each tenant with its retired keys. The reading changes no file and
/// makes none.
#[test]
fn the_kids_are_those_a_started_server_holds() {
    let f = Fixture::new();
    drop(f.start());
    // A retired key of `alpha`, beside the signing key the first start made.
    let previous = f.root.join("keys/alpha/previous");
    std::fs::create_dir(&previous).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(
        &previous,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let retired = f.key("keys/alpha/previous/2025.pem");

    let before = f.listing();
    let held = f.held().unwrap();
    assert_eq!(f.listing(), before, "a reading changes nothing");

    let state = f.start();
    let mut expected: BTreeMap<String, String> = BTreeMap::new();
    let issuer = state.tenants().default_tenant().keys().all_kids();
    assert_eq!(issuer.len(), 4, "the signing key and three retired ones");
    for kid in issuer {
        expected.insert(kid, "the [issuer] section".into());
    }
    for (name, entry) in state.tenants().keyring().iter() {
        for kid in entry.keys().expect("the tenant's keys").all_kids() {
            expected.insert(kid, format!("tenant `{name}`"));
        }
    }
    let platform = state
        .unscoped_audit()
        .chain_signer_kid(&TenantId::platform())
        .expect("the platform chain has a signer");
    assert_eq!(
        held_kids(&f.config, &gamma()).unwrap().platform,
        [platform.clone()].into(),
        "the platform chain's keys are told apart"
    );
    expected.insert(platform, "the platform chain".into());
    assert_eq!(held, expected);
    assert_eq!(held[&retired], "tenant `alpha`");
    assert_eq!(held.len(), 8);
}

/// A tenant whose directory is gone from the tenants directory still has a chain signed by its
/// key: a key directory left behind counts, and one with no key in it is refused, since the
/// key that signed the chain cannot be told.
#[test]
fn a_tenant_with_only_a_key_directory_is_read_or_refused() {
    let f = Fixture::new();
    drop(f.start());
    std::fs::remove_dir_all(f.root.join("tenants/alpha")).unwrap();
    let held = f.held().unwrap();
    assert!(held.values().any(|h| h == "tenant `alpha`"), "{held:?}");
    f.remove("keys/alpha/signing.pem");
    keys_error(f.held(), "remove the directory");
    std::fs::remove_dir_all(f.root.join("keys/alpha")).unwrap();
    f.held().unwrap();
}

/// A tenant disabled after it was served has its key all the same. One disabled from the start
/// has none, no server makes it, and that is no refusal; a key directory with no key is.
#[test]
fn a_disabled_tenants_key_is_held_when_it_has_one() {
    let f = Fixture::new();
    drop(f.start());
    let before = f.held().unwrap();
    f.write_tenant("beta", "enabled = false\n");
    assert_eq!(f.held().unwrap(), before);
    f.tenant("delta", "enabled = false\n");
    drop(f.start());
    assert!(!f.root.join("keys/delta").exists(), "a start makes no key");
    assert_eq!(f.held().unwrap(), before);
    // The same tenant enabled, or with a file that does not say.
    for file in ["", "enabled = 7\n"] {
        f.write_tenant("delta", file);
        keys_error(f.held(), "tenant `delta` has no key");
    }
    f.write_tenant("delta", "enabled = false\n");
    std::fs::create_dir(f.root.join("keys/delta")).unwrap();
    assert!(matches!(f.held(), Err(HeldKidsError::Keys(_))));
}

/// A key a server would make at its start is not made: a missing key of the platform chain or
/// of a tenant is refused. Only the tenant being imported may have none, and a key it has
/// already is held.
#[test]
fn a_missing_key_is_refused_and_not_made() {
    let f = Fixture::new();
    let before = f.listing();
    keys_error(f.held(), "has no key at <keys>/");
    assert_eq!(f.listing(), before, "no key is made");

    drop(f.start());
    let platform = std::fs::read(f.root.join("keys/platform/signing.pem")).unwrap();
    f.remove("keys/platform/signing.pem");
    keys_error(f.held(), "the platform chain has no key");
    std::fs::write(f.root.join("keys/platform/signing.pem"), platform).unwrap();
    f.remove("keys/beta/signing.pem");
    let before = f.listing();
    keys_error(
        f.held(),
        "tenant `beta` has no key at <keys>/beta/signing.pem",
    );
    assert_eq!(f.listing(), before);

    let f = Fixture::new();
    drop(f.start());
    let without = f.held().unwrap();
    f.tenant("gamma", "");
    assert_eq!(f.held().unwrap(), without, "gamma's key may be missing");
    std::fs::create_dir(f.root.join("keys/gamma")).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(
        f.root.join("keys/gamma"),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let kid = f.key("keys/gamma/signing.pem");
    assert_eq!(f.held().unwrap()[&kid], "tenant `gamma`");

    // Its retired keys count with no signing key beside them, as at the start that makes one,
    // and a file there that is no key is refused.
    f.remove("keys/gamma/signing.pem");
    let previous = f.root.join("keys/gamma/previous");
    std::fs::create_dir(&previous).unwrap();
    #[cfg(unix)]
    std::fs::set_permissions(
        &previous,
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .unwrap();
    let retired = f.key("keys/gamma/previous/old.pem");
    let mut with = without;
    with.insert(retired.clone(), "tenant `gamma`".into());
    assert_eq!(f.held().unwrap(), with);
    drop(f.start());
    let state = f.start();
    let served = state.tenants().keyring();
    assert!(served.iter().any(|(name, e)| {
        name.as_str() == "gamma" && e.keys().is_ok_and(|k| k.all_kids().contains(&retired))
    }));
    drop(state);
    f.remove("keys/gamma/signing.pem");
    std::fs::write(previous.join("old.pem"), "no key").unwrap();
    keys_error(f.held(), "the key of tenant `gamma` cannot be read");
}

/// A key file or directory that cannot be read as a server reads it is refused, and the
/// message quotes nothing of the file.
#[test]
fn a_key_that_cannot_be_read_is_refused() {
    let secret = "not a key but some secret text";
    for name in [
        "issuer.pem",
        "old-2.pem",
        "keys/platform/signing.pem",
        "keys/alpha/signing.pem",
    ] {
        let f = Fixture::new();
        drop(f.start());
        std::fs::write(f.root.join(name), secret).unwrap();
        match f.held() {
            Err(HeldKidsError::Keys(why)) => assert!(!why.contains(secret), "{name}: {why}"),
            other => panic!("{name}: {other:?}"),
        }
        if name.ends_with("issuer.pem") || name.starts_with("old") {
            f.remove(name);
            keys_error(f.held(), name);
        }
    }

    let f = Fixture::new();
    drop(f.start());
    std::fs::rename(f.root.join("keys"), f.root.join("elsewhere")).unwrap();
    assert!(matches!(f.held(), Err(HeldKidsError::Keys(_))));
    assert!(!f.root.join("keys").exists(), "the directory is not made");
    std::fs::rename(f.root.join("elsewhere"), f.root.join("keys")).unwrap();
    std::fs::remove_dir_all(f.root.join("tenants")).unwrap();
    config_error(f.held(), "tenants directory cannot be read");

    // A key directory others may write to is refused, as a start refuses it.
    #[cfg(unix)]
    {
        let f = Fixture::new();
        drop(f.start());
        let open = std::os::unix::fs::PermissionsExt::from_mode(0o777);
        std::fs::set_permissions(f.root.join("keys/alpha"), open).unwrap();
        keys_error(f.held(), "the key of tenant `alpha` cannot be read");
    }
}

/// A P-256 key is refused in each list of retired keys, as a start with tenancy on refuses it.
#[test]
fn a_p256_key_is_refused_in_each_list() {
    let p256 = attenuo_token::testing::Es256Key::generate();
    for (name, says) in [
        ("old-2.pem", "with tenancy on, only Ed25519 keys"),
        ("old-audit.pem", "signs tokens and never the audit log"),
        (
            "keys/alpha/previous/p256.pem",
            "with tenancy on, only Ed25519 keys",
        ),
    ] {
        let f = Fixture::new();
        drop(f.start());
        f.held().unwrap();
        let path = f.root.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, p256.public().to_public_pem()).unwrap();
        match f.held() {
            Err(HeldKidsError::Keys(why)) => {
                assert!(why.contains(says), "{name}: {why}");
            }
            other => panic!("{name}: {other:?}"),
        }
        if !name.starts_with("keys/") {
            let refused = AppState::from_config(&f.config);
            let e = format!("{:#}", refused.map(|_| ()).unwrap_err());
            assert!(e.contains(says), "{name}: {e}");
        }
    }
}

/// The same for a tenant that has retired keys and no signing key file yet: in what is read for
/// the tenant that is imported, and in the key a claim makes.
#[test]
fn a_p256_key_is_refused_before_a_tenant_has_a_signing_key() {
    let f = Fixture::new();
    drop(f.start());
    let keys = f.root.join("keys");
    std::fs::create_dir_all(keys.join("gamma/previous")).unwrap();
    let claim = || {
        let config = crate::state::issuer_config(&f.config).unwrap();
        let source = KeySource::Directory(keys.clone());
        let issuer = source.load_for_claim(&gamma(), config, &Default::default());
        issuer.map(|i| i.issuer_public_keys().len())
    };
    f.held().unwrap();
    assert_eq!(claim().unwrap(), 1);
    let public = attenuo_token::testing::Es256Key::generate().public();
    std::fs::write(keys.join("gamma/previous/p256.pem"), public.to_public_pem()).unwrap();
    let says = "with tenancy on, only Ed25519 keys";
    match f.held() {
        Err(HeldKidsError::Keys(why)) => assert!(why.contains(says), "{why}"),
        other => panic!("{other:?}"),
    }
    let e = claim().unwrap_err().to_string();
    assert!(e.contains(says), "{e}");
}

/// A config of no server with tenancy on, or one that does not say what its keys are.
#[test]
fn a_config_that_does_not_name_its_keys_is_refused() {
    let mut f = Fixture::new();
    drop(f.start());
    f.section().enabled = false;
    config_error(f.held(), "no [tenancy] section with enabled = true");
    f.config.tenancy = None;
    config_error(f.held(), "no [tenancy] section with enabled = true");

    let mut f = Fixture::new();
    drop(f.start());
    f.config.issuer.private_key_pem_path = None;
    config_error(f.held(), "[issuer] names no signing key");

    // A key at Google is refused as it is at a start, not left out.
    let gcp = toml::from_str(
        "key = \"projects/p-1/locations/global/keyRings/r/cryptoKeys/k\"\nkey_version = 1\n\
         expected_kids = []\ntoken_signing = \"direct\"\nmax_signatures_per_second = 50\n\
         credentials = \"metadata\"\n",
    );
    f.config.issuer.gcp_kms = Some(gcp.unwrap());
    config_error(
        f.held(),
        "[issuer.gcp_kms] is not supported with [tenancy] enabled = true",
    );

    // Nor is a key in an HSM.
    f.config.issuer.gcp_kms = None;
    let hsm = toml::from_str(
        "module_path = \"/usr/lib/hsm.so\"\nmodule_sha256 = \"00\"\nslot_label = \"attenuo\"\n\
         pin_path = \"pin\"\nexpected_kids = []\n",
    );
    f.config.issuer.pkcs11 = Some(hsm.unwrap());
    config_error(
        f.held(),
        "[issuer.pkcs11] is not supported with [tenancy] enabled = true",
    );

    let mut f = Fixture::new();
    f.section().keys_directory = None;
    config_error(f.held(), "keys");
}

/// Keys in Vault are answered from the config's pins, with no request to Vault: the address
/// is one nothing listens on. A pin list that is empty is refused.
#[test]
fn keys_in_vault_are_the_pins_of_the_config() {
    let config = |issuer: &str, platform: &str, alpha: &str| {
        Config::from_toml(&format!(
            r#"
[server]
listen = "127.0.0.1:0"
public_url = "https://attenuo.example"
[issuer]
issuer = "https://attenuo.example"
audience = "attenuo"
[issuer.vault]
address = "https://127.0.0.1:1"
mount = "transit"
key = "attenuo"
key_version = 1
expected_kids = {issuer}
token_env = "ATTENUO_TEST_NO_SUCH_VARIABLE"
[tenancy]
enabled = true
directory = "/nonexistent/tenants"
egress_allow = ["mcp.example.com"]
[tenancy.vault]
key_prefix = "tenant-"
[tenancy.vault.platform]
key_version = 1
expected_kids = {platform}
[tenancy.vault.tenants.alpha]
key_version = 2
expected_kids = {alpha}
"#
        ))
        .unwrap()
    };
    let full = config(r#"["i1", "i2"]"#, r#"["p1"]"#, r#"["a1", "a2"]"#);
    let HeldKids {
        all: held,
        platform,
    } = held_kids(&full, &gamma()).unwrap();
    assert_eq!(platform, ["p1".to_owned()].into());
    let expected = [
        ("i1", "the [issuer] section"),
        ("i2", "the [issuer] section"),
        ("p1", "the platform chain"),
        ("a1", "tenant `alpha`"),
        ("a2", "tenant `alpha`"),
    ];
    assert_eq!(
        held,
        expected
            .map(|(k, h)| (k.to_owned(), h.to_owned()))
            .into_iter()
            .collect()
    );
    for (c, part) in [
        (config("[]", r#"["p1"]"#, r#"["a1"]"#), "[issuer.vault]"),
        (config(r#"["i1"]"#, "[]", r#"["a1"]"#), "platform"),
        (config(r#"["i1"]"#, r#"["p1"]"#, "[]"), "alpha"),
    ] {
        config_error(held_kids(&c, &gamma()), part);
    }
}
