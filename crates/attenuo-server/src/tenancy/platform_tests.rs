//! The store's tenancy rules at a start on SQLite, through the tests' seam: the refusals, the
//! step that finishes turning tenancy on, and a stop between each of its steps, after which a
//! start either finishes the step or refuses with nothing changed.

use std::path::PathBuf;

use attenuo_audit::{
    AuditChainsIn as _, AuditError, AuditSink as _, AuditTenancy as _, EnablePoint, SqliteAudit,
    TenancyState,
};
use attenuo_core::TenantId;

use super::*;
use crate::config::{Config, TenancySection};
use crate::state::AppState;

/// Tests: point `config` at a new SQLite store in `dir`, enabled for tenancy by the command
/// (pending: the step is left to the start), and read it as a build that reads tenancy
/// records. Answers the store's place.
pub(crate) fn pending_sqlite_for_tests(
    config: &mut crate::config::Config,
    dir: &std::path::Path,
) -> String {
    let path = dir.join("audit.db");
    drop(SqliteAudit::open(&path).expect("a new store"));
    let ask = attenuo_audit::EnableCommand {
        operator: "test-operator".into(),
        dry_run: false,
        at: time::OffsetDateTime::now_utc(),
    };
    attenuo_audit::sqlite::enable_tenancy(&path, &ask).expect("enabled");
    let place = std::fs::canonicalize(&path)
        .expect("the store")
        .to_string_lossy()
        .into_owned();
    attenuo_audit::read_as_tenancy_build_for_tests(&place);
    config.audit.sqlite_path = path.to_string_lossy().into_owned();
    place
}

struct Fixture {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    config: Config,
}

impl Fixture {
    /// Tenancy on over an empty tenants directory, with the tenants' keys in files and the
    /// default tenant's key in a file of its own (the same key at every start).
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        for d in ["tenants", "keys", "store"] {
            std::fs::create_dir(root.join(d)).unwrap();
        }
        let key = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
            issuer: "https://attenuo.example".into(),
            audience: "attenuo".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        });
        std::fs::write(root.join("issuer.pem"), key.private_key_pem()).unwrap();
        let mut config = Config::from_toml(&format!(
            "[server]\nlisten = \"127.0.0.1:0\"\npublic_url = \"https://attenuo.example\"\n\
             [issuer]\nissuer = \"https://attenuo.example\"\naudience = \"attenuo\"\n\
             private_key_pem_path = {:?}\n[audit]\ncheckpoint_every = 4\n",
            root.join("issuer.pem").display().to_string()
        ))
        .unwrap();
        config.tenancy = Some(TenancySection {
            enabled: true,
            directory: Some(root.join("tenants")),
            egress_allow: vec!["mcp.example.com".into()],
            keys_directory: Some(root.join("keys")),
            ..TenancySection::default()
        });
        config.audit.sqlite_path = root.join("store/audit.db").to_string_lossy().into_owned();
        Self {
            _tmp: tmp,
            root,
            config,
        }
    }

    /// The store made and enabled by the command: pending. Answers its place.
    fn pending(mut self) -> (Self, String) {
        let dir = self.root.join("store");
        let place = pending_sqlite_for_tests(&mut self.config, &dir);
        (self, place)
    }

    fn db(&self) -> PathBuf {
        PathBuf::from(&self.config.audit.sqlite_path)
    }

    /// A store made at this build's schema, not enabled.
    fn plain_store(&self) {
        drop(SqliteAudit::open(self.db()).unwrap());
    }

    fn start(&self) -> anyhow::Result<AppState> {
        AppState::from_config_accepting_tenancy_for_tests(&self.config)
    }

    fn key_file(&self) -> PathBuf {
        self.root.join("keys/platform/signing.pem")
    }

    /// The store, read with no server on it.
    fn store(&self) -> SqliteAudit {
        SqliteAudit::open(self.db()).unwrap()
    }

    /// What the store holds of the step: the state, the platform chain's head seq, and how
    /// many records of each step there are.
    fn written(&self) -> (&'static str, Option<u64>, usize, usize) {
        let log = self.store();
        let state = log.tenancy_state().unwrap().as_str();
        let platform = TenantId::platform();
        let head = log.chain_head(&platform).unwrap().map(|e| e.seq);
        let p = log
            .chain_range(&platform, 1, 1000)
            .unwrap()
            .iter()
            .filter(|e| e.record.tool == attenuo_audit::enable::ENABLE_TOOL)
            .count();
        let d = log
            .range(1, 1000)
            .unwrap()
            .iter()
            .filter(|e| e.record.tool == attenuo_audit::enable::ENABLE_TOOL)
            .count();
        (state, head, p, d)
    }

    fn kid_on_disk(&self) -> String {
        let pem = std::fs::read_to_string(self.key_file()).unwrap();
        attenuo_token::Issuer::from_pem(crate::state::issuer_config(&self.config).unwrap(), &pem)
            .unwrap()
            .key_id()
    }
}

fn refused_with(r: anyhow::Result<AppState>, code: &str) -> String {
    let e = format!("{:#}", r.err().expect("refused"));
    assert!(e.contains(code), "{code}: {e}");
    e
}

#[test]
fn a_start_with_tenancy_on_refuses_a_store_not_enabled() {
    let f = Fixture::new();
    f.plain_store();
    refused_with(f.start(), TENANCY_STORE_NOT_ENABLED);
    assert!(
        !f.key_file().exists(),
        "no key is made for a store not enabled"
    );
    assert_eq!(f.written(), ("not_enabled", None, 0, 0));
    // `:memory:` is never enabled.
    let mut memory = f.config.clone();
    memory.audit.sqlite_path = ":memory:".into();
    refused_with(
        AppState::from_config_accepting_tenancy_for_tests(&memory),
        TENANCY_STORE_NOT_ENABLED,
    );
}

#[test]
fn a_start_with_tenancy_off_refuses_a_store_enabled_for_it() {
    let (f, _) = Fixture::new().pending();
    let mut off = f.config.clone();
    off.tenancy = None;
    refused_with(
        AppState::from_config_accepting_tenancy_for_tests(&off),
        TENANCY_REQUIRED_BY_STORE,
    );
    assert_eq!(f.written(), ("pending", None, 0, 0));
    drop(f.start().unwrap());
    refused_with(
        AppState::from_config_accepting_tenancy_for_tests(&off),
        TENANCY_REQUIRED_BY_STORE,
    );
}

/// After the command, the first start makes the platform key (a file of mode 0600 in a
/// directory of mode 0700), puts it on the platform chain and writes both records; the next
/// start writes nothing and reads the same key.
#[test]
fn the_first_start_finishes_turning_tenancy_on() {
    let (f, _) = Fixture::new().pending();
    let state = f.start().unwrap();
    let kid = f.kid_on_disk();
    let audit = state.unscoped_audit();
    let platform = TenantId::platform();
    assert_eq!(audit.chain_signer_kid(&platform), Some(kid.clone()));
    let TenancyState::Enabled(p) = audit.tenancy_state().unwrap() else {
        panic!("not enabled");
    };
    assert_eq!(p.platform_kid(), Some(kid.as_str()));
    drop(state);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&f.key_file()), 0o600);
        assert_eq!(mode(f.key_file().parent().unwrap()), 0o700);
        let left: Vec<_> = std::fs::read_dir(f.key_file().parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(
            left,
            [std::ffi::OsString::from("signing.pem")],
            "no temporary file"
        );
    }
    assert_eq!(f.written(), ("enabled", Some(1), 1, 1));
    let again = f.start().unwrap();
    assert_eq!(
        again.unscoped_audit().chain_signer_kid(&platform),
        Some(kid.clone())
    );
    drop(again);
    assert_eq!(f.kid_on_disk(), kid);
    assert_eq!(f.written().2, 1);
    assert_eq!(f.written().3, 1);
}

/// A stop between the steps (made by a test hook, as a crash would stop it): the start
/// refuses, and the next start finishes with the key the first made and each record once.
#[test]
fn a_stop_between_the_steps_is_finished_by_the_next_start() {
    for (point, after_stop) in [
        (EnablePoint::BeforePlatform, ("pending", None, 0, 0)),
        (EnablePoint::AfterPlatform, ("pending", Some(1), 1, 0)),
        (EnablePoint::AfterDefault, ("enabled", Some(1), 1, 1)),
    ] {
        let (f, place) = Fixture::new().pending();
        hooks::set(
            &place,
            Box::new(move |p, _| {
                if p == point {
                    Err(AuditError::Storage("stopped here".into()))
                } else {
                    Ok(())
                }
            }),
        );
        let e = refused_with(f.start(), "stopped here");
        assert!(!e.contains("BEGIN"), "{e}");
        assert!(
            f.key_file().exists(),
            "{point:?}: the key is made before the records"
        );
        let kid = f.kid_on_disk();
        assert_eq!(f.written(), after_stop, "{point:?}");
        let state = f.start().unwrap();
        assert_eq!(
            state
                .unscoped_audit()
                .chain_signer_kid(&TenantId::platform()),
            Some(kid.clone()),
            "{point:?}"
        );
        drop(state);
        assert_eq!(f.kid_on_disk(), kid, "{point:?}: the key is not made again");
        assert_eq!(f.written(), ("enabled", Some(1), 1, 1), "{point:?}");
    }
}

/// The platform key is made only while the platform chain is empty: once its first record is
/// written, a missing key refuses the start, and none is made.
#[test]
fn a_missing_platform_key_after_the_first_record_refuses_the_start() {
    // Enabled.
    let (f, _) = Fixture::new().pending();
    drop(f.start().unwrap());
    std::fs::remove_file(f.key_file()).unwrap();
    let e = refused_with(f.start(), PLATFORM_KEY_UNAVAILABLE);
    assert!(!e.contains(&f.root.display().to_string()), "{e}");
    assert!(!f.key_file().exists());
    // Pending, the platform chain's record written.
    let (f, place) = Fixture::new().pending();
    hooks::set(
        &place,
        Box::new(|p, _| {
            if p == EnablePoint::AfterPlatform {
                Err(AuditError::Storage("stopped here".into()))
            } else {
                Ok(())
            }
        }),
    );
    refused_with(f.start(), "stopped here");
    std::fs::remove_file(f.key_file()).unwrap();
    refused_with(f.start(), PLATFORM_KEY_UNAVAILABLE);
    assert!(!f.key_file().exists());
    assert_eq!(f.written(), ("pending", Some(1), 1, 0));
}

/// Another key in the platform key's place: refused, the platform chain's record names its
/// own.
#[test]
fn another_platform_key_refuses_the_start() {
    let (f, _) = Fixture::new().pending();
    drop(f.start().unwrap());
    let other = attenuo_token::Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    std::fs::write(f.key_file(), other.private_key_pem()).unwrap();
    refused_with(f.start(), PLATFORM_KEY_MISMATCH);
    assert_eq!(f.written(), ("enabled", Some(1), 1, 1));
}

/// The default tenant's key put in the platform key's place: refused before anything is
/// written; the platform chain signs with a key of its own only.
#[test]
fn the_default_tenants_key_is_not_the_platform_key() {
    let (f, _) = Fixture::new().pending();
    std::fs::create_dir_all(f.key_file().parent().unwrap()).unwrap();
    std::fs::copy(f.root.join("issuer.pem"), f.key_file()).unwrap();
    refused_with(f.start(), PLATFORM_KEY_SHARED);
    assert_eq!(f.written(), ("pending", None, 0, 0));
}

/// A tenant chain on a store without a marker refuses the start, whether tenancy is on or
/// off: deleting the marker never reads as "not enabled".
#[test]
fn tenant_rows_without_a_marker_refuse_the_start() {
    let f = Fixture::new();
    f.plain_store();
    let genesis = attenuo_audit::genesis_v2("acme");
    f.store()
        .with_connection(|c| {
            c.execute_batch(&format!(
                "INSERT INTO chain_meta (tenant, genesis_version, v2_from_seq, genesis_hash) \
                 VALUES ('acme', 2, 1, '{genesis}')"
            ))
            .map_err(AuditError::from)
        })
        .unwrap();
    refused_with(
        f.start(),
        attenuo_audit::enable::TENANT_ROWS_WITHOUT_TENANCY,
    );
    let mut off = f.config.clone();
    off.tenancy = None;
    refused_with(
        AppState::from_config_accepting_tenancy_for_tests(&off),
        attenuo_audit::enable::TENANT_ROWS_WITHOUT_TENANCY,
    );
}

/// A marker changed after the step (written over behind the store's back): its digest is not
/// the one the records carry, and the start refuses.
#[test]
fn a_marker_that_differs_from_its_records_refuses_the_start() {
    let (f, _) = Fixture::new().pending();
    drop(f.start().unwrap());
    let log = f.store();
    let marker = log
        .tenancy_state()
        .unwrap()
        .progress()
        .unwrap()
        .marker
        .clone();
    let changed = attenuo_audit::TenancyMarker {
        at: marker.at + time::Duration::seconds(1),
        ..marker
    };
    log.with_connection(|c| {
        c.execute_batch("DROP TRIGGER audit_meta_markers_update")
            .map_err(AuditError::from)?;
        c.execute(
            "UPDATE audit_meta SET value = ?1 WHERE key = 'tenancy'",
            [changed.to_text()],
        )
        .map_err(AuditError::from)?;
        Ok(())
    })
    .unwrap();
    drop(log);
    refused_with(f.start(), attenuo_audit::enable::TENANCY_MARKER_MISMATCH);
}

/// What the rules read is what the start installed: the platform key's kids are claimed, so
/// no tenant may sign with them.
#[test]
fn the_platform_keys_kids_are_held_from_the_tenants() {
    let (f, _) = Fixture::new().pending();
    let state = f.start().unwrap();
    let kid = f.kid_on_disk();
    let held = crate::tenancy::key_reload::platform_kids(&state);
    assert!(held.contains(&kid), "{held:?}");
}

/// On Vault, the platform chain's key is `<key_prefix>platform`, pinned by
/// `[tenancy.vault.platform]`: without the pin it has none, and the server never makes it.
#[test]
fn a_vault_platform_key_is_pinned_and_never_made() {
    use crate::config::{TenantVaultKey, VaultSignerSection};
    use crate::tenancy::keys::KeySource;
    let connection: VaultSignerSection = toml::from_str(
        "address = \"https://vault.example:8200\"\nmount = \"transit\"\nkey = \"main\"\n\
         key_version = 1\nexpected_kids = [\"main-kid\"]\ntoken_env = \"VAULT_TOKEN\"\n",
    )
    .unwrap();
    let pin = TenantVaultKey {
        key_version: crate::config::VaultKeyVersion::Number(2),
        expected_kids: vec!["platform-kid".into()],
    };
    let source = |platform: Option<TenantVaultKey>| KeySource::Vault {
        prefix: "tenant-".into(),
        pins: Default::default(),
        platform,
        connection: Some(Box::new(connection.clone())),
    };
    let platform = TenantId::platform();
    let pinned = source(Some(pin)).vault_section(&platform).unwrap();
    assert_eq!(pinned.key, "tenant-platform");
    assert_eq!(pinned.expected_kids, vec!["platform-kid".to_string()]);
    assert_eq!(
        pinned.key_version,
        crate::config::VaultKeyVersion::Number(2)
    );
    let e = source(None).vault_section(&platform).unwrap_err();
    assert!(e.to_string().contains("[tenancy.vault.platform]"), "{e}");
    let f = Fixture::new();
    let metrics = crate::metrics::Metrics::new();
    let e = make_key(&source(None), &f.config, &metrics).unwrap_err();
    assert!(format!("{e:#}").contains(PLATFORM_KEY_UNAVAILABLE), "{e:#}");
}

/// Rules 5 and 7 on their own, below the start: each refuses by itself what the start's
/// later steps would refuse too, so a start alone does not show it.
#[test]
fn each_rule_refuses_on_its_own() {
    let f = Fixture::new();
    f.plain_store();
    let on = StoreRules {
        tenancy_on: true,
        place: String::new(),
    };
    let e = check_store(&f.store(), &on).unwrap_err();
    assert!(
        format!("{e:#}").contains(TENANCY_STORE_NOT_ENABLED),
        "{e:#}"
    );

    let (f, _) = Fixture::new().pending();
    let state = f.start().unwrap();
    let tenancy = state.tenancy().unwrap();
    let read = || read_key(tenancy.key_source(), tenancy.platform(), &state.metrics);
    let enabled = state.unscoped_audit().tenancy_state().unwrap();
    let kid = f.kid_on_disk();
    assert!(check_key(&enabled, read(), &BTreeSet::new()).is_ok());
    let Err(e) = check_key(&enabled, read(), &[kid].into()) else {
        panic!("a key the other chains hold was taken");
    };
    assert!(format!("{e:#}").contains(PLATFORM_KEY_SHARED), "{e:#}");
}

/// A tenant whose signing key is the platform chain's key gets no keys at a start, and the
/// platform chain keeps its signer.
#[test]
fn a_tenant_cannot_sign_with_the_platform_key_at_a_start() {
    let (f, _) = Fixture::new().pending();
    drop(f.start().unwrap());
    let dir = f.root.join("tenants/acme");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join(crate::tenancy::spec::TENANT_FILE),
        "display_name = \"acme\"\n",
    )
    .unwrap();
    // A tenant with keys of its own starts with them: the files are right.
    let beta = f.root.join("tenants/beta");
    std::fs::create_dir_all(&beta).unwrap();
    std::fs::write(
        beta.join(crate::tenancy::spec::TENANT_FILE),
        "display_name = \"beta\"\n",
    )
    .unwrap();
    let keys = f.root.join("keys/acme");
    std::fs::create_dir_all(&keys).unwrap();
    std::fs::copy(f.key_file(), keys.join("signing.pem")).unwrap();
    let state = f.start().unwrap();
    let keyring = state.tenants().keyring();
    assert!(keyring["beta"].keys().is_ok(), "beta has its keys");
    let Err(e) = keyring["acme"].keys() else {
        panic!("a tenant took the platform key");
    };
    assert_eq!(e.code(), "tenant_key_shared");
    assert_eq!(
        state
            .unscoped_audit()
            .chain_signer_kid(&TenantId::platform()),
        Some(f.kid_on_disk())
    );
}
