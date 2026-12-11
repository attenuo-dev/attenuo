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

    /// The platform key's directory, made as the server makes it (mode 0700).
    fn private_key_dir(&self) {
        let dir = self.key_file().parent().unwrap().to_path_buf();
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        b.create(dir).unwrap();
    }

    /// A new key of this fixture's issuer settings, as PEM text.
    fn new_key_pem(&self) -> zeroize::Zeroizing<String> {
        let key =
            attenuo_token::Issuer::generate(crate::state::issuer_config(&self.config).unwrap());
        zeroize::Zeroizing::new(key.private_key_pem())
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
    f.private_key_dir();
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

/// The platform key rotated between the two records (the key the first record names moved to
/// `previous/`, a new signing key in its place): the next start finishes the step, and the
/// default chain's record names the key the first record names.
#[test]
fn a_key_rotated_between_the_records_finishes_the_step() {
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
    let first = f.kid_on_disk();
    let previous = f.key_file().parent().unwrap().join("previous");
    std::fs::create_dir(&previous).unwrap();
    std::fs::rename(f.key_file(), previous.join("1.pem")).unwrap();
    std::fs::write(f.key_file(), f.new_key_pem().as_bytes()).unwrap();
    let second = f.kid_on_disk();
    assert_ne!(first, second);
    let state = f.start().unwrap();
    assert_eq!(
        state
            .unscoped_audit()
            .chain_signer_kid(&TenantId::platform()),
        Some(second)
    );
    drop(state);
    assert_eq!(f.written(), ("enabled", Some(1), 1, 1));
    let log = f.store();
    let TenancyState::Enabled(p) = log.tenancy_state().unwrap() else {
        panic!("not enabled");
    };
    assert_eq!(p.platform_kid(), Some(first.as_str()));
    let e =
        attenuo_audit::AuditLog::entry_by_record_id(&log, &p.marker.default_record_id.to_string())
            .unwrap()
            .unwrap();
    assert_eq!(e.record.tenancy.unwrap().platform_kid, first);
}

/// A key found where the step makes it (made meanwhile, or put there) is held to rule 7 like
/// a key read: the default tenant's key there is refused.
#[test]
fn a_key_found_where_the_step_makes_it_is_checked() {
    let (f, _) = Fixture::new().pending();
    let state = f.start().unwrap();
    let tenancy = state.tenancy().unwrap();
    let (g, _) = Fixture::new().pending();
    let pending = g.store().tenancy_state().unwrap();
    assert!(matches!(pending, TenancyState::Pending(_)));
    std::fs::copy(f.root.join("issuer.pem"), f.key_file()).unwrap();
    let default_kid = f.kid_on_disk();
    let Err(e) = make_checked(
        &pending,
        tenancy.key_source(),
        tenancy.platform(),
        &state.metrics,
        &[default_kid].into(),
    ) else {
        panic!("refused");
    };
    assert!(format!("{e:#}").contains(PLATFORM_KEY_SHARED), "{e:#}");
    // And a key the first record does not name.
    let enabled = state.unscoped_audit().tenancy_state().unwrap();
    std::fs::write(f.key_file(), f.new_key_pem().as_bytes()).unwrap();
    let Err(e) = make_checked(
        &enabled,
        tenancy.key_source(),
        tenancy.platform(),
        &state.metrics,
        &BTreeSet::new(),
    ) else {
        panic!("refused");
    };
    assert!(format!("{e:#}").contains(PLATFORM_KEY_MISMATCH), "{e:#}");
}

/// Once the platform chain's first record is not kept (a prune past it), no key can be told
/// to be the one the chain was started with: refused.
#[test]
fn a_platform_chain_without_its_first_record_refuses_every_key() {
    let (f, _) = Fixture::new().pending();
    let state = f.start().unwrap();
    let tenancy = state.tenancy().unwrap();
    let read = || read_key(tenancy.key_source(), tenancy.platform(), &state.metrics);
    let TenancyState::Enabled(mut p) = state.unscoped_audit().tenancy_state().unwrap() else {
        panic!("not enabled");
    };
    assert!(check_key(&TenancyState::Enabled(p.clone()), read(), &BTreeSet::new()).is_ok());
    p.platform_record = None;
    let Err(e) = check_key(&TenancyState::Enabled(p), read(), &BTreeSet::new()) else {
        panic!("a key was taken for a chain whose first record is gone");
    };
    assert!(format!("{e:#}").contains(PLATFORM_KEY_MISMATCH), "{e:#}");
}

/// A key already there on a store whose platform chain is empty is taken up, with a log line
/// that names its kid.
#[test]
fn a_key_taken_up_is_logged_with_its_kid() {
    use std::io::Write as _;
    #[derive(Clone, Default)]
    struct Lines(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Lines {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let (f, _) = Fixture::new().pending();
    f.private_key_dir();
    std::fs::write(f.key_file(), f.new_key_pem().as_bytes()).unwrap();
    let kid = f.kid_on_disk();
    let pending = f.store().tenancy_state().unwrap();
    let metrics = crate::metrics::Metrics::new();
    let source = crate::tenancy::keys::KeySource::Directory(f.root.join("keys"));
    let lines = Lines::default();
    let writer = lines.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    let key = tracing::subscriber::with_default(subscriber, || {
        check_key(
            &pending,
            read_key(&source, &f.config, &metrics),
            &BTreeSet::new(),
        )
    })
    .unwrap();
    assert!(matches!(key, PlatformKey::Use(_)));
    let mut out = lines.0.lock().unwrap().clone();
    out.flush().unwrap();
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("taken up") && text.contains(&kid), "{text}");
    assert!(!text.contains("PRIVATE"), "{text}");
}

/// A platform key directory that its group or others may write, or that is owned by another
/// account, refuses the start; no key is made through it and the path is not shown. A
/// directory others may read (a secret mounted by the system, mode 0755) is taken.
#[cfg(unix)]
#[test]
fn a_platform_key_directory_others_may_change_refuses_the_start() {
    use std::os::unix::fs::PermissionsExt;
    let (f, _) = Fixture::new().pending();
    f.private_key_dir();
    let dir = f.key_file().parent().unwrap().to_path_buf();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o775)).unwrap();
    let e = refused_with(f.start(), PLATFORM_KEY_UNAVAILABLE);
    assert!(e.contains("group or others"), "{e}");
    assert!(!e.contains(&f.root.display().to_string()), "{e}");
    assert!(!f.key_file().exists());
    assert_eq!(f.written(), ("pending", None, 0, 0));
    // Readable by others, written by the owner only: the start goes on.
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    drop(f.start().unwrap());
    assert_eq!(f.written(), ("enabled", Some(1), 1, 1));
    // A key read, not made, from a directory others may write later: refused too.
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o757)).unwrap();
    let e = refused_with(f.start(), PLATFORM_KEY_UNAVAILABLE);
    assert!(e.contains("group or others"), "{e}");
    // Owned by another account, where this process may give it away.
    if rustix::process::geteuid().is_root() {
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::os::unix::fs::chown(&dir, Some(4242), None).unwrap();
        let e = refused_with(f.start(), PLATFORM_KEY_UNAVAILABLE);
        assert!(e.contains("neither the server's user nor root"), "{e}");
    }
}

/// The platform key mounted as a system secret is: `platform` a symbolic link into a
/// directory the system made (`..data/platform`, mode 0755), in a directory with the sticky
/// bit. The link is followed and the key taken; a link in a directory others may change
/// without the sticky bit is refused.
#[cfg(unix)]
#[test]
fn a_platform_key_mounted_as_a_secret_is_taken() {
    use std::os::unix::fs::PermissionsExt;
    let (f, _) = Fixture::new().pending();
    let keys = f.root.join("keys");
    let data = keys.join("..2026_12_10_00_00_00.000000001/platform");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::set_permissions(&data, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(data.join("signing.pem"), f.new_key_pem().as_bytes()).unwrap();
    std::os::unix::fs::symlink("..2026_12_10_00_00_00.000000001", keys.join("..data")).unwrap();
    std::os::unix::fs::symlink("..data/platform", keys.join("platform")).unwrap();
    std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o1777)).unwrap();
    let kid = f.kid_on_disk();
    let state = f.start().unwrap();
    assert_eq!(
        state
            .unscoped_audit()
            .chain_signer_kid(&TenantId::platform()),
        Some(kid)
    );
    drop(state);
    assert_eq!(f.written(), ("enabled", Some(1), 1, 1));
    // Without the sticky bit, anyone could put another link there.
    std::fs::set_permissions(&keys, std::fs::Permissions::from_mode(0o777)).unwrap();
    let e = refused_with(f.start(), PLATFORM_KEY_UNAVAILABLE);
    assert!(e.contains("symbolic link in a directory"), "{e}");
}

/// A tenant's key put in the platform key's place before the first start is refused at that
/// start, before anything is written: the start holds the platform key against the kids of
/// every tenant's key it read, not only the default tenant's.
#[test]
fn a_tenants_key_is_not_the_platform_key_at_a_start() {
    let (f, _) = Fixture::new().pending();
    let dir = f.root.join("tenants/acme");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join(crate::tenancy::spec::TENANT_FILE),
        "display_name = \"acme\"\n",
    )
    .unwrap();
    let acme = f.root.join("keys/acme");
    std::fs::create_dir_all(&acme).unwrap();
    std::fs::write(acme.join("signing.pem"), f.new_key_pem().as_bytes()).unwrap();
    f.private_key_dir();
    std::fs::copy(acme.join("signing.pem"), f.key_file()).unwrap();
    let e = refused_with(f.start(), PLATFORM_KEY_SHARED);
    assert!(e.contains("of a tenant"), "{e}");
    assert_eq!(f.written(), ("pending", None, 0, 0));
}

/// The platform chain never keeps a signer without the trust that goes with it: when the
/// trust is refused (it holds a key of a tenant's chain, taken by the tenant after the check
/// of `install`, which the test skips by calling `set_keys`), the signer just set is taken
/// off again, and the trust refused is not in force.
#[test]
fn a_platform_key_whose_trust_is_refused_leaves_no_signer() {
    let (f, _) = Fixture::new().pending();
    let dir = f.root.join("tenants/acme");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join(crate::tenancy::spec::TENANT_FILE),
        "display_name = \"acme\"\n",
    )
    .unwrap();
    let acme = f.root.join("keys/acme");
    std::fs::create_dir_all(&acme).unwrap();
    std::fs::write(acme.join("signing.pem"), f.new_key_pem().as_bytes()).unwrap();
    let state = f.start().unwrap();
    let audit = state.unscoped_audit();
    let platform = TenantId::platform();
    let before = audit.chain_signer_kid(&platform);
    assert!(before.is_some());
    let trust_before = audit.chain_trust(&platform);
    // A new signing key, with acme's key among its retired ones.
    let other = f.root.join("other");
    std::fs::create_dir_all(&other).unwrap();
    std::fs::write(other.join("signing.pem"), f.new_key_pem().as_bytes()).unwrap();
    let issuer = crate::issuer_keys::read_key_files_blocking(
        crate::state::issuer_config(&f.config).unwrap(),
        &other.join("signing.pem"),
        &[acme.join("signing.pem")],
    )
    .unwrap();
    let keys = crate::issuer_keys::IssuerKeys::new(issuer).unwrap();
    // `install` refuses the keys at its check, before anything is set.
    let e = install(&**audit, &keys).unwrap_err();
    assert!(format!("{e:#}").contains(PLATFORM_KEY_SHARED), "{e:#}");
    assert_eq!(audit.chain_signer_kid(&platform), before);
    assert_eq!(
        audit.chain_trust(&platform).kids().collect::<Vec<_>>(),
        trust_before.kids().collect::<Vec<_>>()
    );
    // Past the check, the trust step refuses them, and the signer step is undone.
    let e = set_keys(&**audit, &keys).unwrap_err();
    assert!(format!("{e:#}").contains(PLATFORM_KEY_SHARED), "{e:#}");
    assert_eq!(
        audit.chain_signer_kid(&platform),
        None,
        "no signer is left alone"
    );
    // The trust refused is not in force: it still holds the key in force before, and never
    // acme's key (on SQLite, setting the signer also adds its own key to the trust).
    let acme_kid = crate::issuer_keys::read_key_files_blocking(
        crate::state::issuer_config(&f.config).unwrap(),
        &acme.join("signing.pem"),
        &[],
    )
    .unwrap()
    .key_id();
    let trusted: Vec<String> = audit
        .chain_trust(&platform)
        .kids()
        .map(str::to_owned)
        .collect();
    assert!(trusted.contains(before.as_ref().unwrap()), "{trusted:?}");
    assert!(!trusted.contains(&acme_kid), "{trusted:?}");
    // The trust is the one in force before, exactly: not the new signing key either.
    assert_eq!(
        trusted,
        trust_before.kids().map(str::to_owned).collect::<Vec<_>>(),
        "the trust is put back as it was"
    );
    assert!(!trusted.contains(&keys.issuer.key_id()), "{trusted:?}");
}

/// The routes' scope gate and the platform records' chain key on one predicate: a state that
/// turns tenancy on over store rules that run with tenancy off is refused at its build.
#[test]
fn tenancy_on_needs_the_store_rules_on_too() {
    let rules = |tenancy_on| StoreRules {
        tenancy_on,
        place: String::new(),
    };
    assert!(crate::state::same_tenancy_predicate(Some(&rules(true))).is_ok());
    let e = crate::state::same_tenancy_predicate(Some(&rules(false))).unwrap_err();
    assert!(
        format!("{e:#}").contains("tenancy rules run with tenancy off"),
        "{e:#}"
    );
    // The tests' older seam: no store rules at all.
    assert!(crate::state::same_tenancy_predicate(None).is_ok());
}

/// A tenant `gamma` brought into the store of `f` as `attenuo tenant import` leaves it, with
/// the store stopped: the chain of a single-tenant store signed by `source` (its head signed),
/// as an imported chain, and its import marker. Answers the marker.
fn imported_by_hand(
    f: &Fixture,
    source: &attenuo_token::Issuer,
    change: impl FnOnce(&mut attenuo_audit::tenant_import::TenantImportMarker),
) -> attenuo_audit::tenant_import::TenantImportMarker {
    use attenuo_audit::AuditLog as _;
    let single = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(source.detached_signer(), 2);
    for i in 0..4 {
        single.append(source_record(i)).unwrap();
        single.settle_checkpoints().unwrap();
    }
    single
        .checkpoint_signed(time::OffsetDateTime::now_utc())
        .unwrap();
    let import = attenuo_audit::ChainImport {
        entries: single.range(1, 100).unwrap(),
        checkpoints: single.checkpoints_between(0, u64::MAX).unwrap(),
        anchors: Vec::new(),
    };
    let head = import.entries.last().unwrap().clone();
    let jwks = source_jwks(source);
    let keys = attenuo_audit::CheckpointKeys::from_jwks(&jwks).unwrap();
    let gamma = TenantId::parse("gamma").unwrap();
    let store = f.store();
    store.chain_import(&gamma, &import, &keys).unwrap();
    drop(store);
    let mut marker = attenuo_audit::tenant_import::TenantImportMarker {
        state: "done".into(),
        source_head_seq: head.seq,
        source_head_hash: head.entry_hash,
        source_digest: "ab".repeat(32),
        source_kids: vec![source.key_id()],
        source_jwks: jwks,
        operator: "ops".into(),
        at: time::OffsetDateTime::now_utc()
            .replace_nanosecond(0)
            .unwrap(),
        tenant_record_id: uuid::Uuid::new_v4(),
        platform_record_id: uuid::Uuid::new_v4(),
    };
    change(&mut marker);
    let c = rusqlite::Connection::open(f.db()).unwrap();
    c.execute(
        "INSERT INTO audit_meta (key, value) VALUES ('tenant_import:gamma', ?1)",
        [marker.to_text()],
    )
    .unwrap();
    marker
}

/// A record of the single-tenant store, the `i`th.
fn source_record(i: usize) -> attenuo_core::DecisionRecord {
    use attenuo_core::{
        AgentId, Capability, CapabilitySet, Decision, DelegationChain, LeaseId, OriginatingUser,
        ToolCall,
    };
    let now = time::OffsetDateTime::now_utc();
    let user = OriginatingUser {
        subject: "alice".into(),
        issuer: "https://idp.example".into(),
        authenticated_at: now,
        attributes: Default::default(),
    };
    let chain = DelegationChain::root(
        user,
        AgentId::new("planner"),
        CapabilitySet::from_iter([Capability::new("github", "read_file")]),
        now,
        time::Duration::hours(1),
        LeaseId::new(format!("source-{i}")),
    )
    .unwrap();
    let call = ToolCall::new("github", "read_file", serde_json::json!({ "i": i }));
    attenuo_core::DecisionRecord::new(now, Decision::Allow, "ok", &chain, &call, Vec::new())
}

/// The public JWK Set of `issuer`, as an operator gives it to the import.
fn source_jwks(issuer: &attenuo_token::Issuer) -> serde_json::Value {
    use base64::Engine as _;
    let pem = issuer.public_key_pem();
    let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .unwrap();
    serde_json::json!({"keys": [{
        "kty": "OKP",
        "crv": "Ed25519",
        "kid": issuer.key_id(),
        "x": base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&der[12..]),
    }]})
}

/// The tenant `gamma` in the tenants directory, its signing key the PEM `key`.
fn gamma_with_key(f: &Fixture, key: &str) {
    let dir = f.root.join("tenants/gamma");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join(crate::tenancy::spec::TENANT_FILE),
        "display_name = \"gamma\"\n",
    )
    .unwrap();
    let keys = f.root.join("keys/gamma");
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(&keys).unwrap();
    std::fs::write(keys.join("signing.pem"), key).unwrap();
}

/// An imported tenant with a key of its own: the start writes its `tenant.import` record at
/// the first seq of its own section and the twin in the platform chain, and serves it; its
/// chain trusts the source's key for the imported section only, given again from the marker
/// at every start; the source's key is not among the tenant's keys. A second start writes
/// nothing more.
#[test]
fn a_tenant_with_an_import_marker_is_held_until_both_import_records_exist() {
    let (f, _) = Fixture::new().pending();
    drop(f.start().unwrap());
    let source = attenuo_token::Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    let marker = imported_by_hand(&f, &source, |_| {});
    gamma_with_key(&f, &f.new_key_pem());
    let gamma = TenantId::parse("gamma").unwrap();
    for start in 0..2 {
        let state = f.start().unwrap();
        let keyring = state.tenants().keyring();
        let keys = keyring["gamma"].keys().expect("gamma is served");
        assert!(
            !crate::tenancy::keys::kids_of(&keys).contains(&source.key_id()),
            "the source's key never verifies a token of the tenant"
        );
        let audit = state.unscoped_audit();
        assert_eq!(
            attenuo_audit::tenant_import::import_progress(&**audit, &gamma).unwrap(),
            attenuo_audit::tenant_import::ImportProgress::Done(Box::new(marker.clone())),
            "start {start}"
        );
        let first = audit.chain_range(&gamma, 5, 1).unwrap().remove(0);
        assert_eq!(first.record.id, marker.tenant_record_id);
        // The source's key is in the chain's trust, as a source's: the chain verifies.
        let trust = audit.chain_trust(&gamma);
        assert!(trust.kids().any(|k| k == source.key_id()));
        let r = audit
            .chain_verify_signed(&gamma, &trust.uncapped_keys())
            .unwrap();
        assert!(r.ok, "start {start}: {r:?}");
        let platform = audit.chain_range(&TenantId::platform(), 1, 100).unwrap();
        assert_eq!(
            platform
                .iter()
                .filter(|e| e.record.tool == attenuo_audit::tenant_import::IMPORT_TOOL)
                .count(),
            1,
            "start {start}"
        );
        drop(state);
    }
}

/// An imported tenant whose signing key is the source's key is held with no keys
/// (`tenant_key_imported`), its chain is given no key, and nothing is written for it.
#[test]
fn an_imported_key_as_the_tenants_signer_is_refused() {
    let (f, _) = Fixture::new().pending();
    drop(f.start().unwrap());
    let source = attenuo_token::Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    imported_by_hand(&f, &source, |_| {});
    gamma_with_key(&f, &source.private_key_pem());
    let state = f.start().unwrap();
    let keyring = state.tenants().keyring();
    let Err(e) = keyring["gamma"].keys() else {
        panic!("a tenant signs with its source's key");
    };
    assert_eq!(e.code(), "tenant_key_imported");
    let gamma = TenantId::parse("gamma").unwrap();
    let audit = state.unscoped_audit();
    assert_eq!(audit.chain_signer_kid(&gamma), None);
    assert!(matches!(
        attenuo_audit::tenant_import::import_progress(&**audit, &gamma).unwrap(),
        attenuo_audit::tenant_import::ImportProgress::Pending {
            tenant_done: false,
            platform_done: false,
            ..
        }
    ));
}

/// An imported tenant whose marker does not agree with its chain (another head) is held with
/// no keys (`tenant_import_mismatch`), and nothing is written for it.
#[test]
fn an_import_marker_that_differs_from_its_chain_holds_the_tenant() {
    let (f, _) = Fixture::new().pending();
    drop(f.start().unwrap());
    let source = attenuo_token::Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    imported_by_hand(&f, &source, |m| m.source_head_seq += 1);
    gamma_with_key(&f, &f.new_key_pem());
    let state = f.start().unwrap();
    let keyring = state.tenants().keyring();
    let Err(e) = keyring["gamma"].keys() else {
        panic!("a tenant whose marker differs is served");
    };
    assert_eq!(e.code(), "tenant_import_mismatch");
    let gamma = TenantId::parse("gamma").unwrap();
    assert_eq!(state.unscoped_audit().chain_signer_kid(&gamma), None);
    assert_eq!(
        state
            .unscoped_audit()
            .chain_range(&gamma, 5, 1)
            .unwrap()
            .len(),
        0
    );
}

/// Wherever a served imported tenant's chain is given keys that hold a key of its source (a
/// reload, a keys reload, a takeover's re-read: the paths with no screen of the keyring), the
/// chain gets no signer, and keeps none of the source's keys as a key of its own rows.
#[test]
fn keys_holding_a_source_key_give_an_imported_chain_no_signer() {
    let (f, _) = Fixture::new().pending();
    drop(f.start().unwrap());
    let config = crate::state::issuer_config(&f.config).unwrap();
    let source = attenuo_token::Issuer::generate(config.clone());
    imported_by_hand(&f, &source, |_| {});
    gamma_with_key(&f, &f.new_key_pem());
    let state = f.start().unwrap();
    let gamma = TenantId::parse("gamma").unwrap();
    let audit = state.unscoped_audit();
    let entry = state.tenants().keyring()["gamma"].clone();
    let own = entry.keys().expect("gamma is served").issuer.key_id();
    assert_eq!(audit.chain_signer_kid(&gamma), Some(own.clone()));
    // The tenant's keys swapped for its source's.
    let copy = attenuo_token::Issuer::from_pem(config, &source.private_key_pem()).unwrap();
    let stolen = entry.with_keys(crate::issuer_keys::IssuerKeys::new(copy).unwrap());
    crate::state::install_chain_key_on(&**audit, "gamma", Some(&stolen));
    assert_eq!(
        audit.chain_signer_kid(&gamma),
        None,
        "a source's key signs nothing of the tenant's"
    );
    // Its own keys again: served as before, the source's key for the imported section only.
    crate::state::install_chain_key_on(&**audit, "gamma", Some(&entry));
    assert_eq!(audit.chain_signer_kid(&gamma), Some(own));
    let r = audit
        .chain_verify_signed(&gamma, &audit.chain_trust(&gamma).uncapped_keys())
        .unwrap();
    assert!(r.ok, "{r:?}");
}
