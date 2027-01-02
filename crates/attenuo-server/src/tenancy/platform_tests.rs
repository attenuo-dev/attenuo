//! The store's tenancy rules at a start on SQLite (`AppState::from_config`): the refusals, the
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
/// (pending: the step is left to the start). Answers the store's place.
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
    config.audit.sqlite_path = path.to_string_lossy().into_owned();
    place
}

struct Fixture {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    config: Config,
    /// Whether [`Fixture::start`] pins each import marker of the store as it finds it, as an
    /// operator who copied the lines of each import has it. A name `config` pins itself is
    /// left as it is.
    pins_as_stored: bool,
}

/// Pin in `config` each marker of `markers` (key and value of `audit_meta`) whose tenant has no
/// pin yet, with the lines the import prints.
pub(crate) fn pin_as_stored(config: &mut Config, markers: Vec<(String, String)>) {
    let section = config.tenancy.as_mut().expect("a [tenancy] section");
    for (key, text) in markers {
        let tenant = key
            .strip_prefix(attenuo_audit::tenant_import::IMPORT_MARKER_PREFIX)
            .expect("a marker's key");
        let pin = crate::config::PinnedImport {
            marker: format!(
                "sha256:{}",
                attenuo_core::digest::sha256_bytes(text.as_bytes())
            ),
        };
        section.imports.entry(tenant.to_owned()).or_insert(pin);
    }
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
        // Reachable from another host by its `public_url`, so the start wants a strong token
        // and `serve_on_main_listener`.
        config.admin.token = Some("0123456789abcdef0123456789abcdef".into());
        config.admin.serve_on_main_listener = true;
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
            pins_as_stored: true,
        }
    }

    /// The import markers the store holds, by key.
    fn markers(&self) -> Vec<(String, String)> {
        let c = rusqlite::Connection::open(self.db()).unwrap();
        c.busy_timeout(std::time::Duration::from_secs(10)).unwrap();
        let mut stored = c
            .prepare("SELECT key, value FROM audit_meta WHERE key LIKE 'tenant_import:%'")
            .unwrap();
        let rows = stored
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        rows.collect::<Result<_, _>>().unwrap()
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
        let mut config = self.config.clone();
        if self.pins_as_stored && self.db().exists() {
            pin_as_stored(&mut config, self.markers());
        }
        AppState::from_config(&config)
    }

    /// The configs of a server without tenancy on this store: no `[tenancy]`, and
    /// `[tenancy] enabled = false`.
    fn tenancy_off(&self) -> [Config; 2] {
        let mut none = self.config.clone();
        none.tenancy = None;
        let mut disabled = self.config.clone();
        disabled.tenancy.as_mut().unwrap().enabled = false;
        [none, disabled]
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
    refused_with(AppState::from_config(&memory), TENANCY_STORE_NOT_ENABLED);
}

#[test]
fn a_start_with_tenancy_off_refuses_a_pending_store() {
    let (f, _) = Fixture::new().pending();
    let before = std::fs::read(f.db()).unwrap();
    // No `[tenancy]`, and `[tenancy] enabled = false`: the same server.
    for off in f.tenancy_off() {
        let e = refused_with(AppState::from_config(&off), TENANCY_REQUIRED_BY_STORE);
        // The cause and both ways out.
        for part in [
            "attenuo store enable-tenancy",
            "cannot be undone",
            "Set [tenancy] enabled = true, with the directory of the tenants",
            "restore the backup made before it was enabled",
        ] {
            assert!(e.contains(part), "{part}: {e}");
        }
    }
    assert_eq!(std::fs::read(f.db()).unwrap(), before, "nothing written");
    assert_eq!(f.written(), ("pending", None, 0, 0));
    assert!(!f.key_file().exists(), "no platform key is made");
}

/// The same over a store whose first start with tenancy on finished the step.
#[test]
fn a_start_with_tenancy_off_refuses_a_store_enabled_for_it() {
    let (f, _) = Fixture::new().pending();
    drop(f.start().unwrap());
    let before = f.written();
    assert_eq!(before.0, "enabled");
    for off in f.tenancy_off() {
        refused_with(AppState::from_config(&off), TENANCY_REQUIRED_BY_STORE);
    }
    assert_eq!(f.written(), before, "nothing written");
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

/// A store the first start finished is a whole one to the commands that read it offline: a
/// backup of it is consistent and it compacts, with the platform chain walked in both.
#[test]
fn an_enabled_store_is_backed_up_and_compacted() {
    let (f, _) = Fixture::new().pending();
    drop(f.start().unwrap());
    let copy = attenuo_audit::backup(&f.db(), &f.root.join("copy.sqlite")).unwrap();
    assert!(copy.consistent(), "{copy:?}");
    let chains = |s: &attenuo_audit::CompactState| -> Vec<(String, bool)> {
        s.tenant_chains
            .iter()
            .map(|c| (c.tenant.clone(), c.chain.ok))
            .collect()
    };
    let platform = [("platform".to_owned(), true)];
    assert_eq!(chains(&copy.state), platform);
    let options = attenuo_audit::CompactOptions::default();
    let report = attenuo_audit::compact(&f.db(), options).unwrap();
    assert_eq!(chains(&report.before), platform);
    assert_eq!(
        Some(&report.before.tenant_chains),
        report.after.as_ref().map(|a| &a.tenant_chains)
    );
    // And a start goes on from it.
    drop(f.start().unwrap());
}

/// A start on a restored backup of an enabled store writes its record in the platform chain,
/// and none in the default chain.
#[test]
fn a_restored_enabled_store_is_recorded_in_the_platform_chain() {
    let (f, _) = Fixture::new().pending();
    drop(f.start().unwrap());
    let copy = f.root.join("copy.sqlite");
    attenuo_audit::backup(&f.db(), &copy).unwrap();
    for beside in ["audit.db-wal", "audit.db-shm"] {
        let _ = std::fs::remove_file(f.root.join("store").join(beside));
    }
    std::fs::copy(&copy, f.db()).unwrap();
    let before = f.written();
    let state = f.start().unwrap();
    let log = state.unscoped_audit();
    let head = log.chain_head(&TenantId::platform()).unwrap().unwrap();
    assert_eq!(head.record.tool, crate::restored::RESTORE_TOOL);
    assert_eq!(head.record.reason, crate::restored::ACCESS_ENDED);
    let default = log.range(1, 100).unwrap();
    assert!(default
        .iter()
        .all(|e| e.record.tool != crate::restored::RESTORE_TOOL));
    drop(state);
    let one_more = before.1.map(|seq| seq + 1);
    assert_eq!(f.written().1, one_more);
    drop(f.start().unwrap());
    assert_eq!(f.written().1, one_more, "recorded once");
}

/// The record of that start counts the sign-ins at tools of every tenant's users, and no
/// tenant's chain gets a record of it.
#[test]
fn the_record_of_a_restored_enabled_store_counts_the_sign_ins_of_every_tenant() {
    let (f, _) = Fixture::new().pending();
    drop(f.start().unwrap());
    let sql = rusqlite::Connection::open(f.db()).unwrap();
    for (n, tenant) in [(1, "default"), (2, "acme"), (3, "zeta")] {
        sql.execute(
            "INSERT INTO user_connections (tenant, id, provider, user_tag, user_info, \
             credential, state, version, created_at, updated_at) VALUES (?1, \
             printf('%032x', ?2), 'github', 't1:' || printf('%032x', ?2), '{\"ct\":\"AA\"}', \
             '{\"ct\":\"AB\"}', 'connected', 1, '2026-12-10T00:00:00Z', '2026-12-10T00:00:00Z')",
            rusqlite::params![tenant, n],
        )
        .unwrap();
    }
    sql.execute_batch(
        "INSERT INTO leases (tenant, id, expires_at) \
         VALUES ('default', 'l', '2100-01-01T00:00:00Z')",
    )
    .unwrap();
    drop(sql);
    let copy = f.root.join("copy.sqlite");
    attenuo_audit::backup(&f.db(), &copy).unwrap();
    for beside in ["audit.db-wal", "audit.db-shm"] {
        let _ = std::fs::remove_file(f.root.join("store").join(beside));
    }
    std::fs::copy(&copy, f.db()).unwrap();
    let show = attenuo_audit::BackupMarkAsk::Show;
    let mark = attenuo_audit::backup_mark(&f.db(), show).unwrap().mark;
    let mark = mark.unwrap();

    let state = f.start().unwrap();
    let log = state.unscoped_audit();
    let head = log.chain_head(&TenantId::platform()).unwrap().unwrap();
    assert_eq!(head.record.tool, crate::restored::RESTORE_TOOL);
    let sql = rusqlite::Connection::open(f.db()).unwrap();
    let text = |query: &str| -> String { sql.query_row(query, [], |r| r.get(0)).unwrap() };
    let details = serde_json::json!({
        "taken_at": mark.taken_at,
        "head_seq": mark.head_seq,
        "head_hash": mark.head_hash,
        "ended": {
            "at": text("SELECT revoked_at FROM leases WHERE id = 'l'"),
            "leases": 1,
            "console_sessions": 0,
            "user_connections": 3,
        },
    });
    let server = head.record.server.clone();
    let call = attenuo_core::ToolCall::new(server, crate::restored::RESTORE_TOOL, details);
    assert_eq!(head.record.arguments_digest, call.arguments_digest());
    for none_left in [
        "SELECT CAST(count(*) AS TEXT) FROM user_connections",
        "SELECT CAST(count(*) AS TEXT) FROM tenant_audit WHERE tenant <> 'platform'",
    ] {
        assert_eq!(text(none_left), "0", "{none_left}");
    }
}

/// The checkpoint timer signs the platform chain's head when it moved, with the platform's
/// key, and leaves it when it did not.
#[test]
fn the_checkpoint_timer_signs_the_platform_chain() {
    let (f, _) = Fixture::new().pending();
    let state = f.start().unwrap();
    let platform = TenantId::platform();
    let log = state.unscoped_audit();
    let newest = || {
        let of_chain = log.chain_checkpoints_before(&platform, u64::MAX, 1);
        of_chain.unwrap().into_iter().next().map(|c| (c.seq, c.kid))
    };
    let tick = || {
        let (default, chains) = crate::checkpoint_tick(&state);
        default.unwrap();
        chains.unwrap()
    };
    tick();
    let head = log.chain_head(&platform).unwrap().unwrap();
    let kid = log.chain_signer_kid(&platform).unwrap();
    assert_eq!(newest(), Some((head.seq, kid.clone())));
    // A second record of the platform, as a later step of an operator leaves one.
    let mut record = head.record;
    record.id = uuid::Uuid::new_v4();
    let opts = attenuo_audit::ChainOptions {
        slack: false,
        synced: false,
    };
    let next = log.chain_append(&platform, record, opts).unwrap();
    assert_eq!(tick(), 1, "the platform chain alone moved");
    assert_eq!(newest(), Some((next.seq, kid)));
    assert_eq!(tick(), 0);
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
        AppState::from_config(&off),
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
        limiter: crate::external_signer::limiter::Limiter::of(None),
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
    // A reconnect runs on the lease's thread: it reads key files again, and asks Vault nothing.
    #[cfg(feature = "postgres")]
    {
        use crate::rollback::When;
        let files = KeySource::Directory("/tenant-keys".into());
        assert!(may_read_again(&files, When::Reconnect).is_ok());
        assert!(may_read_again(&source(None), When::Takeover).is_ok());
        let e = may_read_again(&source(None), When::Reconnect).unwrap_err();
        assert!(e.to_string().contains("[tenancy.vault.platform]"), "{e}");
    }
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

/// A step that stops on a fault of the store is refused with what failed: the step, and not
/// the read of the store's state.
#[test]
fn a_step_that_fails_says_that_it_could_not_be_finished() {
    let (f, place) = Fixture::new().pending();
    hooks::set(&place, Box::new(|_, _| Err(AuditError::NoCheckpointSigner)));
    let e = refused_with(
        f.start(),
        "the step that turns tenancy on for this store could not be finished",
    );
    assert!(!e.contains("could not be read"), "{e}");
}

/// The first start finishes the step on a store whose default chain is past its bound of
/// unsigned entries, as one is whose `checkpoint_every` was lowered. This shows how a start on
/// SQLite behaves, and does not depend on the record being held to no bound: the signer runs
/// before the step there, and shortens the tail. The takeover on Postgres is the case that does
/// (`a_takeover_finishes_the_step_past_the_bound_of_unsigned_entries`).
#[test]
fn a_start_finishes_the_step_past_the_bound_of_unsigned_entries() {
    let (mut f, _) = Fixture::new().pending();
    let before = f.store();
    for i in 0..5 {
        let record = crate::routes::admin_record(
            &crate::takeover::who(),
            "admin.test.activity",
            attenuo_core::Decision::Allow,
            crate::routes::REASON_ADMIN_ACTION,
            Vec::new(),
            serde_json::json!({ "i": i }),
            time::OffsetDateTime::now_utc(),
        );
        before.append(record).unwrap();
    }
    drop(before);
    f.config.audit.checkpoint_every = 1;
    drop(f.start().unwrap());
    assert_eq!(f.written(), ("enabled", Some(1), 1, 1));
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

/// Run `f` and answer what it logged on this thread.
pub(crate) fn logged<T>(f: impl FnOnce() -> T) -> (T, String) {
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
    let lines = Lines::default();
    let writer = lines.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    let out = tracing::subscriber::with_default(subscriber, f);
    let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
    (out, text)
}

/// A key already there on a store whose platform chain is empty is taken up, with a log line
/// that names its kid.
#[test]
fn a_key_taken_up_is_logged_with_its_kid() {
    let (f, _) = Fixture::new().pending();
    f.private_key_dir();
    std::fs::write(f.key_file(), f.new_key_pem().as_bytes()).unwrap();
    let kid = f.kid_on_disk();
    let pending = f.store().tenancy_state().unwrap();
    let metrics = crate::metrics::Metrics::new();
    let source = crate::tenancy::keys::KeySource::Directory(f.root.join("keys"));
    let (key, text) = logged(|| {
        check_key(
            &pending,
            read_key(&source, &f.config, &metrics),
            &BTreeSet::new(),
        )
    });
    assert!(matches!(key.unwrap(), PlatformKey::Use(_)));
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
        &crate::issuer_keys::RetiredKeyFiles {
            previous: vec![acme.join("signing.pem")],
            audit: Vec::new(),
        },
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
        &Default::default(),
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
    // Nor over a store whose rules did not run.
    assert!(crate::state::same_tenancy_predicate(None).is_err());
}

/// A tenant `gamma` brought into the store of `f` as `attenuo tenant import` leaves it, with
/// the store stopped: the chain of a single-tenant store signed by `source` (its head signed),
/// as an imported chain, and its import marker. Answers the marker.
fn imported_by_hand(
    f: &Fixture,
    source: &attenuo_token::Issuer,
    change: impl FnOnce(&mut attenuo_audit::tenant_import::TenantImportMarker),
) -> attenuo_audit::tenant_import::TenantImportMarker {
    imported_with(f, source, 4, change)
}

/// [`imported_by_hand`] of a store with `records` records.
fn imported_with(
    f: &Fixture,
    source: &attenuo_token::Issuer,
    records: usize,
    change: impl FnOnce(&mut attenuo_audit::tenant_import::TenantImportMarker),
) -> attenuo_audit::tenant_import::TenantImportMarker {
    use attenuo_audit::AuditLog as _;
    let single = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(source.detached_signer(), 2);
    for i in 0..records {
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
    tenant_with_key(f, "gamma", key);
}

/// The tenant `name` in the tenants directory, its signing key the PEM `key`.
fn tenant_with_key(f: &Fixture, name: &str, key: &str) {
    let dir = f.root.join("tenants").join(name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join(crate::tenancy::spec::TENANT_FILE),
        format!("display_name = \"{name}\"\n"),
    )
    .unwrap();
    let keys = f.root.join("keys").join(name);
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
fn a_start_writes_an_imported_tenants_import_records_and_serves_it() {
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
            progress_on(&state, None).unwrap(),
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

/// The verify route of an imported tenant checks the imported section too: the source's keys
/// that the import marker holds verify its checkpoints, and the tenant's own key the rest. An
/// imported checkpoint that none of them signed fails it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_verify_route_of_an_imported_tenant_knows_the_sources_keys() {
    let (f, _) = Fixture::new().pending();
    drop(tokio::task::block_in_place(|| f.start()).unwrap());
    let source = attenuo_token::Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    imported_by_hand(&f, &source, |_| {});
    gamma_with_key(&f, &f.new_key_pem());
    let state = std::sync::Arc::new(tokio::task::block_in_place(|| f.start()).unwrap());
    let tenant = crate::tenancy::routes::resolve(&state, &gamma()).await;
    let ctx = crate::tenant::TenantCtx::of(tenant.expect("gamma is served"));
    let verify = || async {
        let view = crate::routes::admin::ChainView::of_tenant(&ctx);
        let answer = crate::routes::admin::audit_verify_in(&state, view).await;
        serde_json::to_value(answer.expect("an answer").0).unwrap()
    };
    // The tenant's own key signs the head, above the four imported records.
    let audit = std::sync::Arc::clone(&ctx.stores.audit);
    let now = time::OffsetDateTime::now_utc();
    let own = tokio::task::spawn_blocking(move || {
        attenuo_audit::AuditLog::checkpoint_signed(&*audit, now)
    });
    let own = own.await.unwrap().unwrap();
    assert!(own.seq > 4 && own.kid != source.key_id(), "{own:?}");
    let r = verify().await;
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["last_signed_seq"], own.seq, "{r}");
    assert!(r["checkpoints"].as_u64().unwrap() >= 2, "{r}");
    let c = rusqlite::Connection::open(f.db()).unwrap();
    c.execute_batch("DROP TRIGGER IF EXISTS tenant_checkpoints_no_update")
        .unwrap();
    let changed = c
        .execute(
            "UPDATE tenant_checkpoints SET signature = 'x' WHERE tenant = 'gamma' AND seq = 2",
            [],
        )
        .unwrap();
    assert_eq!(changed, 1);
    let r = verify().await;
    assert_eq!(r["ok"], false, "{r}");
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
        progress_on(&state, None).unwrap(),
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
    let given = |entry: Arc<crate::tenancy::keys::TenantKeys>| {
        let next = crate::tenancy::keys::Keyring::from([("gamma".to_owned(), entry)]);
        crate::state::install_chain_keys(&state, &next, &crate::tenancy::keys::Keyring::new())
    };
    let refused = given(Arc::new(stolen));
    assert_eq!(refused["gamma"].why.code(), "tenant_key_imported");
    assert_eq!(
        audit.chain_signer_kid(&gamma),
        None,
        "a source's key signs nothing of the tenant's"
    );
    // Its own keys again: served as before, the source's key for the imported section only.
    let refused = given(entry);
    assert!(refused.is_empty(), "{refused:?}");
    assert_eq!(audit.chain_signer_kid(&gamma), Some(own));
    let r = audit
        .chain_verify_signed(&gamma, &audit.chain_trust(&gamma).uncapped_keys())
        .unwrap();
    assert!(r.ok, "{r:?}");
}

/// A stopped single-tenant server's SQLite file at `path`, signed by `source`: four records,
/// the head signed.
pub(crate) fn single_tenant_store(path: &std::path::Path, source: &attenuo_token::Issuer) {
    use attenuo_audit::AuditLog as _;
    let single = SqliteAudit::open(path)
        .unwrap()
        .with_checkpointing(source.detached_signer(), 2);
    for i in 0..4 {
        single.append(source_record(i)).unwrap();
        single.settle_checkpoints().unwrap();
    }
    single
        .checkpoint_signed(time::OffsetDateTime::now_utc())
        .unwrap();
    single.settle_checkpoints().unwrap();
    drop(single);
    drop(attenuo_audit::SqliteLeaseStore::open(path).unwrap());
}

/// The import of a new single-tenant store of `source`'s, made in `dir`, as the tenant
/// `name` into `target`, as the command's library makes it: the marker it left.
pub(crate) fn import_as(
    name: &str,
    target: attenuo_audit::tenant_import::TenantImportTarget<'_>,
    dir: &std::path::Path,
    source: &attenuo_token::Issuer,
) -> attenuo_audit::tenant_import::TenantImportMarker {
    use attenuo_audit::tenant_import::{tenant_import, TenantImport, TenantImportReport};
    let path = dir.join(format!("single-{name}.db"));
    single_tenant_store(&path, source);
    // The marker's times have whole seconds, and are never before the source's records.
    let at = time::OffsetDateTime::now_utc() + time::Duration::seconds(1);
    let ask = TenantImport::new(name, &path, source_jwks(source), "ops", at);
    match tenant_import(target, &ask).expect("the import") {
        TenantImportReport::Imported(marker, _) => *marker,
        other => panic!("not imported: {other:?}"),
    }
}

/// Where the import into `gamma` stands on `state`'s store, under the pins of its config.
fn progress_on(
    state: &AppState,
    own: Option<&attenuo_audit::CheckpointTrust>,
) -> Result<attenuo_audit::tenant_import::ImportProgress, AuditError> {
    attenuo_audit::tenant_import::import_progress(
        &**state.unscoped_audit(),
        crate::state::import_pins_of(state),
        &gamma(),
        own,
    )
}

fn gamma() -> TenantId {
    TenantId::parse("gamma").unwrap()
}

/// The records of the import into `gamma` in `audit`: those in its own section (from seq 5),
/// and the twins in the platform chain.
pub(crate) fn import_records(audit: &dyn attenuo_audit::AuditStore) -> (usize, usize) {
    let of = |tenant: &TenantId, from: u64| {
        audit
            .chain_range(tenant, from, 1000)
            .unwrap()
            .iter()
            .filter(|e| e.record.tool == attenuo_audit::tenant_import::IMPORT_TOOL)
            .count()
    };
    (of(&gamma(), 5), of(&TenantId::platform(), 1))
}

async fn reload_tenants(state: &std::sync::Arc<AppState>) {
    let _answer = crate::tenancy::admin::reload_tenants(
        axum::extract::State(std::sync::Arc::clone(state)),
        axum::Extension(crate::operators::AdminIdentity::legacy()),
    )
    .await
    .expect("the tenants reload");
}

async fn reload_gammas_keys(
    state: &std::sync::Arc<AppState>,
) -> Result<serde_json::Value, crate::error::ApiError> {
    crate::tenancy::key_reload::reload_tenant_keys(
        state,
        "gamma",
        crate::operators::AdminIdentity::legacy(),
        Default::default(),
    )
    .await
}

/// Why `gamma` has no keys on `state`, `None` when it has them.
pub(crate) fn held(state: &AppState) -> Option<(&'static str, String)> {
    let keyring = state.tenants().keyring();
    let why = keyring["gamma"].keys().err()?;
    Some((why.code(), why.to_string()))
}

/// `gamma` is served: it has keys, its chain a signer, and its import both records, once.
#[track_caller]
pub(crate) fn served_with_its_records(
    state: &AppState,
    marker: &attenuo_audit::tenant_import::TenantImportMarker,
) {
    assert_eq!(held(state), None);
    let audit = state.unscoped_audit();
    assert!(audit.chain_signer_kid(&gamma()).is_some());
    assert!(state.tenants().routable(&gamma()).is_some(), "not routed");
    assert_eq!(import_records(&**audit), (1, 1));
    assert_eq!(
        progress_on(state, None).unwrap(),
        attenuo_audit::tenant_import::ImportProgress::Done(Box::new(marker.clone())),
    );
    let trust = audit.chain_trust(&gamma()).uncapped_keys();
    let r = audit.chain_verify_signed(&gamma(), &trust).unwrap();
    assert!(r.ok, "{r:?}");
}

/// The operator's flow: import into the stopped server's store, start it, and only then add
/// the tenant's directory and key and reload the tenants. The start writes nothing for the
/// import, which is no fault; the reload ends with the tenant served with its two records,
/// and later reloads and starts write no other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_import_then_a_tenants_reload_serves_the_tenant_with_its_records() {
    let (f, _) = Fixture::new().pending();
    drop(tokio::task::block_in_place(|| f.start()).unwrap());
    let source = attenuo_token::Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    let marker = import_as(
        "gamma",
        attenuo_audit::tenant_import::TenantImportTarget::Sqlite(&f.db()),
        &f.root,
        &source,
    );
    let state = std::sync::Arc::new(tokio::task::block_in_place(|| f.start()).unwrap());
    assert_eq!(import_records(&**state.unscoped_audit()), (0, 0));
    assert!(state
        .tenancy()
        .unwrap()
        .import_faults
        .lock()
        .unwrap()
        .is_empty());
    gamma_with_key(&f, &f.new_key_pem());
    reload_tenants(&state).await;
    served_with_its_records(&state, &marker);
    reload_tenants(&state).await;
    reload_gammas_keys(&state).await.expect("the keys reload");
    served_with_its_records(&state, &marker);
    // A new key, the old one retired: the source's key is not a key the reload drops.
    let key = f.root.join("keys/gamma/signing.pem");
    let retired = f.root.join("keys/gamma/previous");
    std::fs::create_dir(&retired).unwrap();
    std::fs::rename(&key, retired.join("old.pem")).unwrap();
    std::fs::write(&key, &**f.new_key_pem()).unwrap();
    reload_gammas_keys(&state).await.expect("a new key");
    served_with_its_records(&state, &marker);
    drop(state);
    let state = tokio::task::block_in_place(|| f.start()).unwrap();
    served_with_its_records(&state, &marker);
}

/// The steps the command prints for a SQLite file, in their order: its config lines, the
/// tenant's files, one start. The server makes the tenant's key, writes the two records and
/// serves the tenant. Without the lines the same start holds it.
#[test]
fn after_an_import_one_start_with_its_lines_serves_the_tenant() {
    let (mut f, _) = Fixture::new().pending();
    drop(f.start().unwrap());
    let source = attenuo_token::Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    let marker = import_as(
        "gamma",
        attenuo_audit::tenant_import::TenantImportTarget::Sqlite(&f.db()),
        &f.root,
        &source,
    );
    let dir = f.root.join("tenants/gamma");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join(crate::tenancy::spec::TENANT_FILE), "").unwrap();
    f.pins_as_stored = false;
    let state = f.start().unwrap();
    let (code, _) = held(&state).expect("held with no lines");
    assert_eq!(code, attenuo_audit::tenant_import::TENANT_IMPORT_UNPINNED);
    assert_eq!(import_records(&**state.unscoped_audit()), (0, 0));
    drop(state);

    let lines = marker.config_lines(&gamma()).join("\n");
    let pasted: toml::Table = lines.parse().unwrap();
    let section: TenancySection = pasted["tenancy"].clone().try_into().unwrap();
    f.config.tenancy.as_mut().unwrap().imports = section.imports;
    for _ in 0..2 {
        served_with_its_records(&f.start().unwrap(), &marker);
    }
    assert!(f.root.join("keys/gamma/signing.pem").exists());
}

/// A tenant held because its import does not agree (another head in the marker, no marker at
/// all), or because its key is its source's, stays held through a tenants reload and through
/// its own keys reload, which is refused with the hold's code: no keys, no signer on its
/// chain, no record in it, and the refusal recorded in the platform chain.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_keys_reload_and_a_tenants_reload_do_not_lift_an_import_hold() {
    use attenuo_audit::tenant_import::{
        TENANT_IMPORT_MISMATCH, TENANT_IMPORT_UNRECORDED, TENANT_KEY_IMPORTED,
    };
    for code in [
        TENANT_IMPORT_MISMATCH,
        TENANT_IMPORT_UNRECORDED,
        TENANT_KEY_IMPORTED,
    ] {
        let (f, _) = Fixture::new().pending();
        drop(tokio::task::block_in_place(|| f.start()).unwrap());
        let config = crate::state::issuer_config(&f.config).unwrap();
        let source = attenuo_token::Issuer::generate(config);
        imported_by_hand(&f, &source, |m| {
            if code == TENANT_IMPORT_MISMATCH {
                m.source_head_seq += 1;
            }
        });
        if code == TENANT_IMPORT_UNRECORDED {
            without_the_import_marker(&f);
        }
        if code == TENANT_KEY_IMPORTED {
            gamma_with_key(&f, &source.private_key_pem());
        } else {
            gamma_with_key(&f, &f.new_key_pem());
        }
        let state = std::sync::Arc::new(tokio::task::block_in_place(|| f.start()).unwrap());
        let still_held = |after: &str| {
            assert_eq!(held(&state).map(|h| h.0), Some(code), "{after}");
            let audit = state.unscoped_audit();
            assert_eq!(audit.chain_signer_kid(&gamma()), None, "{code}: {after}");
            assert!(state.tenants().routable(&gamma()).is_none());
            assert_eq!(import_records(&**audit), (0, 0), "{code}: {after}");
            let own = audit.chain_range(&gamma(), 5, 10).unwrap();
            assert!(own.is_empty(), "{code}: {after}: {own:?}");
        };
        still_held("the start");
        reload_tenants(&state).await;
        still_held("a tenants reload");
        let refused = reload_gammas_keys(&state).await.expect_err(code);
        assert_eq!(refused.status.as_u16(), 422, "{refused:?}");
        assert_eq!(refused.code, code, "{refused:?}");
        still_held("a keys reload");
        let platform = state
            .unscoped_audit()
            .chain_range(&TenantId::platform(), 1, 1000)
            .unwrap();
        let denied = platform.iter().filter(|e| {
            e.record.decision == attenuo_core::Decision::Deny && e.record.reason == code
        });
        assert_eq!(denied.count(), 1, "{code}: the refusal is recorded");
    }
}

/// The store without the import marker of `gamma`, as a writer of the file with its triggers
/// off leaves it.
fn without_the_import_marker(f: &Fixture) {
    with_triggers_off(
        &f.db(),
        "audit_meta",
        "DELETE FROM audit_meta WHERE key = 'tenant_import:gamma'",
    );
}

/// Run `sql`, which changes one row of `table`, on the file `db` with the table's triggers
/// off, as a writer of the file can.
fn with_triggers_off(db: &std::path::Path, table: &str, sql: &str) {
    let c = rusqlite::Connection::open(db).unwrap();
    c.busy_timeout(std::time::Duration::from_secs(10)).unwrap();
    let triggers: Vec<(String, String)> = c
        .prepare("SELECT name, sql FROM sqlite_schema WHERE type = 'trigger' AND tbl_name = ?1")
        .unwrap()
        .query_map([table], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    for (name, _) in &triggers {
        c.execute_batch(&format!("DROP TRIGGER \"{name}\""))
            .unwrap();
    }
    assert_eq!(c.execute(sql, []).unwrap(), 1, "{sql}");
    for (_, sql) in &triggers {
        c.execute_batch(sql).unwrap();
    }
}

/// A tenant whose import records cannot be written is held (`tenant_import_pending`), at a
/// start, at a tenants reload and at its keys reload (`503`), and no reload gives it keys
/// while they are missing. Once the store takes them, the next reload of either kind writes
/// both and serves it, with no restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_finishes_an_import_whose_records_could_not_be_written() {
    use attenuo_audit::tenant_import::TENANT_IMPORT_PENDING;
    for by_keys_reload in [true, false] {
        let (f, _) = Fixture::new().pending();
        drop(tokio::task::block_in_place(|| f.start()).unwrap());
        let source =
            attenuo_token::Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
        let marker = imported_by_hand(&f, &source, |_| {});
        gamma_with_key(&f, &f.new_key_pem());
        let c = rusqlite::Connection::open(f.db()).unwrap();
        c.busy_timeout(std::time::Duration::from_secs(10)).unwrap();
        c.execute_batch(
            "CREATE TRIGGER full BEFORE INSERT ON tenant_audit WHEN NEW.tenant = 'gamma' \
             BEGIN SELECT RAISE(ABORT, 'no room'); END",
        )
        .unwrap();
        let state = std::sync::Arc::new(tokio::task::block_in_place(|| f.start()).unwrap());
        let still_held = |after: &str| {
            assert_eq!(
                held(&state).map(|h| h.0),
                Some(TENANT_IMPORT_PENDING),
                "{after}"
            );
            let audit = state.unscoped_audit();
            assert_eq!(audit.chain_signer_kid(&gamma()), None, "{after}");
            assert_eq!(import_records(&**audit), (0, 0), "{after}");
        };
        still_held("the start");
        reload_tenants(&state).await;
        still_held("a tenants reload");
        let refused = reload_gammas_keys(&state).await.expect_err("pending");
        assert_eq!(refused.status.as_u16(), 503, "{refused:?}");
        assert_eq!(refused.description, Some(TENANT_IMPORT_PENDING));
        assert!(!refused.detail.contains("no room"), "{refused:?}");
        still_held("a keys reload");
        c.execute_batch("DROP TRIGGER full").unwrap();
        if by_keys_reload {
            reload_gammas_keys(&state).await.expect("the keys reload");
        } else {
            reload_tenants(&state).await;
        }
        served_with_its_records(&state, &marker);
    }
}

/// A start and a tenants reload check every import of the store, not only those of tenants
/// with keys: an import that does not agree is kept as a fault for a tenant with no
/// directory, for one that is disabled and for one whose key does not load, and so is a
/// marker with no chain. The server starts, and none of them is served. An import whose
/// records are only not written yet is no fault.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_and_a_tenants_reload_check_the_imports_of_tenants_with_no_keys() {
    let faults = |state: &AppState| {
        state
            .tenancy()
            .unwrap()
            .import_faults
            .lock()
            .unwrap()
            .clone()
    };
    for differs in [true, false] {
        let (f, _) = Fixture::new().pending();
        drop(tokio::task::block_in_place(|| f.start()).unwrap());
        let source =
            attenuo_token::Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
        let marker = imported_by_hand(&f, &source, |m| {
            if differs {
                m.source_head_seq += 1;
            }
        });
        if differs {
            let c = rusqlite::Connection::open(f.db()).unwrap();
            c.execute(
                "INSERT INTO audit_meta (key, value) VALUES ('tenant_import:zeta', ?1)",
                [marker.to_text()],
            )
            .unwrap();
        }
        let check = |state: &AppState, at: &str| {
            let found = faults(state);
            if !differs {
                assert!(found.is_empty(), "{at}: {found:?}");
                return;
            }
            let names: Vec<&str> = found.keys().map(String::as_str).collect();
            assert_eq!(names, ["gamma", "zeta"], "{at}");
            for why in found.values() {
                assert!(why.why.contains("tenant_import_mismatch"), "{at}: {why:?}");
            }
            assert!(state.tenants().routable(&gamma()).is_none(), "{at}");
        };
        // No directory.
        let state = std::sync::Arc::new(tokio::task::block_in_place(|| f.start()).unwrap());
        check(&state, "a start, no directory");
        // A key that does not load, found by the reload and by a start.
        gamma_with_key(&f, "not a key");
        state
            .tenancy()
            .unwrap()
            .import_faults
            .lock()
            .unwrap()
            .clear();
        reload_tenants(&state).await;
        check(&state, "a tenants reload, no key");
        drop(state);
        let state = tokio::task::block_in_place(|| f.start()).unwrap();
        check(&state, "a start, no key");
        drop(state);
        // Disabled.
        std::fs::write(
            f.root
                .join("tenants/gamma")
                .join(crate::tenancy::spec::TENANT_FILE),
            "enabled = false\n",
        )
        .unwrap();
        let state = tokio::task::block_in_place(|| f.start()).unwrap();
        check(&state, "a start, disabled");
        assert_eq!(import_records(&**state.unscoped_audit()), (0, 0));
    }
}

/// A tenant imported and never served can be retired: its chain takes its import record
/// first, then the retire's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retire_of_an_imported_tenant_never_served_records_its_import_first() {
    let (f, _) = Fixture::new().pending();
    drop(tokio::task::block_in_place(|| f.start()).unwrap());
    let source = attenuo_token::Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    let marker = imported_by_hand(&f, &source, |_| {});
    gamma_with_key(&f, &f.new_key_pem());
    std::fs::write(
        f.root
            .join("tenants/gamma")
            .join(crate::tenancy::spec::TENANT_FILE),
        "enabled = false\n",
    )
    .unwrap();
    let state = std::sync::Arc::new(tokio::task::block_in_place(|| f.start()).unwrap());
    assert_eq!(import_records(&**state.unscoped_audit()), (0, 0));
    // The source's signatures are not the tenant's: nothing is written without the operator's word.
    let plain = br#"{"reason": "the contract ended"}"#;
    let refused = retire_gamma_with(&state, plain)
        .await
        .expect_err("unsigned");
    assert_eq!(refused.stable_code(), "tenant_chain_unsigned");
    assert_eq!(import_records(&**state.unscoped_audit()), (0, 0));
    let answer = retire_gamma(&state).await.expect("the retire");
    assert_eq!(
        answer["signed_through"],
        serde_json::Value::Null,
        "{answer}"
    );
    let audit = state.unscoped_audit();
    assert_eq!(import_records(&**audit), (1, 1));
    let own = audit.chain_range(&gamma(), 5, 10).unwrap();
    assert_eq!(own[0].record.id, marker.tenant_record_id);
    assert_eq!(own.len(), 2, "{own:?}");
}

/// A tenant is refused every key of the platform key this node loaded, a retired one the
/// store's own trust no longer holds too (a swap whose trust could not be put back leaves
/// the platform chain trusting its signing key alone), at a tenants reload and at its keys
/// reload.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_is_refused_a_retired_platform_key_the_store_does_not_hold() {
    let (f, _) = Fixture::new().pending();
    drop(tokio::task::block_in_place(|| f.start()).unwrap());
    let retired = f.new_key_pem();
    let previous = f.root.join("keys/platform/previous");
    std::fs::create_dir(&previous).unwrap();
    std::fs::write(previous.join("old.pem"), &**retired).unwrap();
    let state = std::sync::Arc::new(tokio::task::block_in_place(|| f.start()).unwrap());
    let config = crate::state::issuer_config(&f.config).unwrap();
    let kid = attenuo_token::Issuer::from_pem(config.clone(), &retired)
        .unwrap()
        .key_id();
    let platform = TenantId::platform();
    let audit = state.unscoped_audit();
    let trusts = || audit.chain_trust(&platform).kids().any(|k| k == kid);
    assert!(trusts(), "the start gave the chain its retired key");
    let signing = std::fs::read_to_string(f.key_file()).unwrap();
    let signing = attenuo_token::Issuer::from_pem(config, &signing).unwrap();
    let signing = crate::issuer_keys::IssuerKeys::new(signing).unwrap();
    audit
        .chain_apply_trust(
            &platform,
            attenuo_audit::CheckpointTrust::of_keys(&signing.checkpoint_keys),
        )
        .unwrap();
    assert!(!trusts());
    gamma_with_key(&f, &retired);
    reload_tenants(&state).await;
    assert_eq!(held(&state).map(|h| h.0), Some("tenant_key_shared"));
    let refused = reload_gammas_keys(&state).await.expect_err("shared");
    assert_eq!(refused.code, "tenant_key_shared", "{refused:?}");
    assert_eq!(audit.chain_signer_kid(&gamma()), None);
}

/// `config` pins the marker `text` for the tenant `name`, as the lines of its import do.
fn pin(f: &mut Fixture, name: &str, marker: &attenuo_audit::tenant_import::TenantImportMarker) {
    let lines = marker
        .config_lines(&TenantId::parse(name).unwrap())
        .join("\n");
    // The printed lines, read as the config file is.
    let parsed: TenancySection = toml::from_str(&lines.replace("[tenancy.", "[")).unwrap();
    let section = f.config.tenancy.as_mut().unwrap();
    section.imports.extend(parsed.imports);
    section.import_pins().expect("the lines printed are taken");
}

/// `gamma` is held with `code`, and nothing was written for it: no record in its own section
/// and no twin in the platform chain; and `beta` is served.
#[track_caller]
fn held_alone(state: &AppState, code: &str, after: &str) {
    not_served(state, code, after);
    let audit = state.unscoped_audit();
    assert_eq!(import_records(&**audit), (0, 0), "{after}");
    let beta = TenantId::parse("beta").unwrap();
    assert!(state.tenants().routable(&beta).is_some(), "{after}");
    assert!(audit.chain_signer_kid(&beta).is_some(), "{after}");
}

/// `gamma` stays held with `code` on every path of a running server that judges its import:
/// two tenants reloads, its keys reload and, disabled, a retire of its name.
async fn held_on_every_path(f: &Fixture, state: &std::sync::Arc<AppState>, code: &str) {
    held_alone(state, code, "the start");
    reload_tenants(state).await;
    held_alone(state, code, "a tenants reload");
    let refused = reload_gammas_keys(state).await.expect_err(code);
    assert_eq!(refused.status.as_u16(), 422, "{refused:?}");
    assert_eq!(refused.code, code, "{refused:?}");
    held_alone(state, code, "a keys reload");
    disable_gamma(f, state).await;
    let refused = retire_gamma(state).await.expect_err(code);
    assert_eq!(
        refused.stable_code(),
        "admin_action_not_audited",
        "{refused:?}"
    );
    let audit = state.unscoped_audit();
    assert_eq!(import_records(&**audit), (0, 0), "a retire");
    assert!(audit.chain_range(&gamma(), 5, 1).unwrap().is_empty());
}

/// An imported tenant whose marker the platform's config does not pin is held
/// (`tenant_import_unpinned`), on every path, and the other tenants are served; with the lines
/// the import printed, the next start serves it. `GET /admin/cluster` shows the pins, and no
/// leader to compare them with: this node is the only one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_import_with_no_pin_is_held_and_its_printed_lines_serve_it() {
    let (mut f, _) = Fixture::new().pending();
    drop(tokio::task::block_in_place(|| f.start()).unwrap());
    f.pins_as_stored = false;
    let source = attenuo_token::Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    let marker = imported_by_hand(&f, &source, |_| {});
    gamma_with_key(&f, &f.new_key_pem());
    tenant_with_key(&f, "beta", &f.new_key_pem());
    let state = std::sync::Arc::new(tokio::task::block_in_place(|| f.start()).unwrap());
    held_on_every_path(&f, &state, "tenant_import_unpinned").await;
    let shows = async |state: &std::sync::Arc<AppState>, pins: serde_json::Value| {
        let state = axum::extract::State(std::sync::Arc::clone(state));
        let body = crate::cluster_status::cluster_status(state)
            .await
            .unwrap()
            .0;
        assert_eq!(body["import_pins"], pins, "{body}");
        let differing = body.get("import_pins_differing");
        assert_eq!(differing, Some(&serde_json::Value::Null), "{body}");
    };
    shows(&state, serde_json::json!({})).await;
    drop(state);
    pin(&mut f, "gamma", &marker);
    gamma_with_key(&f, &f.new_key_pem());
    let state = std::sync::Arc::new(tokio::task::block_in_place(|| f.start()).unwrap());
    served_with_its_records(&state, &marker);
    let pinned = format!("sha256:{}", marker.digest());
    shows(&state, serde_json::json!({ "gamma": pinned })).await;
}

/// Whoever can write a SQLite file can put another import in the place of the one the command
/// made: another party's keys with a chain they signed, or the source's real keys with an
/// older head they signed too. The config pins the marker of the real import, so both are
/// held (`tenant_import_mismatch`), on every path, and the other tenants are served. So is one
/// whose first own record is in the chain already: the store writes that record itself under
/// the marker it finds, and has no config to hold it to.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_planted_import_is_held() {
    for (planted_key, records) in [(true, 4), (false, 2)] {
        let config = crate::state::issuer_config(&Fixture::new().config).unwrap();
        let source = attenuo_token::Issuer::generate(config.clone());
        let real = {
            let (f, _) = Fixture::new().pending();
            drop(tokio::task::block_in_place(|| f.start()).unwrap());
            imported_by_hand(&f, &source, |_| {})
        };
        for recorded in [false, true] {
            let (mut f, _) = Fixture::new().pending();
            drop(tokio::task::block_in_place(|| f.start()).unwrap());
            let other = attenuo_token::Issuer::generate(config.clone());
            let signer = if planted_key { &other } else { &source };
            let planted = imported_with(&f, signer, records, |m| {
                m.tenant_record_id = real.tenant_record_id;
                m.platform_record_id = real.platform_record_id;
            });
            let first_own = records as u64 + 1;
            if recorded {
                use attenuo_audit::tenant_import::{import_record, ImportRecord};
                let now = time::OffsetDateTime::now_utc();
                let record = import_record(&planted, &gamma(), ImportRecord::Tenant, now);
                let taken = f
                    .store()
                    .chain_append(&gamma(), record, Default::default())
                    .expect("the store takes the record its own marker names");
                assert_eq!(taken.seq, first_own);
            }
            pin(&mut f, "gamma", &real);
            gamma_with_key(&f, &f.new_key_pem());
            tenant_with_key(&f, "beta", &f.new_key_pem());
            let state = std::sync::Arc::new(tokio::task::block_in_place(|| f.start()).unwrap());
            let code = "tenant_import_mismatch";
            let own = chain_rows(&f, "gamma");
            not_served(&state, code, "the start");
            let beta = TenantId::parse("beta").unwrap();
            assert!(state.tenants().routable(&beta).is_some());
            reload_tenants(&state).await;
            not_served(&state, code, "a tenants reload");
            let refused = reload_gammas_keys(&state).await.expect_err(code);
            assert_eq!(refused.code, code, "{refused:?}");
            not_served(&state, code, "a keys reload");
            disable_gamma(&f, &state).await;
            retire_gamma(&state).await.expect_err(code);
            assert_eq!(
                chain_rows(&f, "gamma"),
                own,
                "nothing is written in its chain"
            );
            let twins = state
                .unscoped_audit()
                .chain_range(&TenantId::platform(), 1, 1000)
                .unwrap()
                .iter()
                .filter(|e| e.record.tool == attenuo_audit::tenant_import::IMPORT_TOOL)
                .count();
            assert_eq!(twins, 0, "no record of it in the platform chain");
        }
    }
}

/// A marker that is not pinned says nothing of any key: a planted one that names the key of
/// another tenant takes that tenant nothing.
#[test]
fn an_unpinned_marker_takes_no_key_from_another_tenant() {
    let (mut f, _) = Fixture::new().pending();
    drop(f.start().unwrap());
    f.pins_as_stored = false;
    let source = attenuo_token::Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    imported_by_hand(&f, &source, |_| {});
    tenant_with_key(&f, "beta", &source.private_key_pem());
    let state = f.start().unwrap();
    let beta = state.tenants().keyring()["beta"].clone();
    assert!(beta.keys().is_ok(), "{:?}", beta.keys().err());
}

/// A pin for a tenant the store has no import for refuses the start and names the tenant, and
/// nothing is written: a mistyped name does not pass, and neither does a marker deleted while
/// the server was stopped.
#[test]
fn a_pin_with_no_import_refuses_the_start() {
    let (mut f, _) = Fixture::new().pending();
    drop(f.start().unwrap());
    let source = attenuo_token::Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    let marker = imported_by_hand(&f, &source, |_| {});
    gamma_with_key(&f, &f.new_key_pem());
    pin(&mut f, "gamma", &marker);
    pin(&mut f, "gama", &marker);
    let written = f.written();
    let refused = |f: &Fixture, name: &str| {
        let e = format!("{:#}", f.start().err().expect("a start"));
        assert!(e.contains(&format!("[tenancy.imports.{name}]")), "{e}");
        assert!(e.contains("has no import for that name"), "{e}");
        assert_eq!(f.written(), written, "nothing is written");
        assert_eq!(chain_rows(f, "gamma"), 4);
    };
    refused(&f, "gama");
    f.config.tenancy.as_mut().unwrap().imports.remove("gama");
    without_the_import_marker(&f);
    refused(&f, "gamma");
}

/// Deleting the marker of a served tenant is no way round its pin: also when the chain is made
/// one that was never imported, each judging of a running server finds the pin with no import.
/// So does the pass over the tenants with no keys.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pinned_tenant_whose_import_is_gone_from_the_store_is_held() {
    let (f, state, _) = gamma_served().await;
    with_triggers_off(
        &f.db(),
        "chain_meta",
        "UPDATE chain_meta SET genesis_version = 2, v2_from_seq = 1, base_seq = 0 \
         WHERE tenant = 'gamma'",
    );
    without_the_import_marker(&f);
    reload_tenants(&state).await;
    not_served(&state, "tenant_import_mismatch", "a tenants reload");
    let why = held(&state).unwrap().1;
    assert!(
        why.contains("the store has no import for that name"),
        "{why}"
    );
    let refused = reload_gammas_keys(&state).await.expect_err("held");
    assert_eq!(refused.code, "tenant_import_mismatch", "{refused:?}");
    disable_gamma(&f, &state).await;
    let faults = state
        .tenancy()
        .unwrap()
        .import_faults
        .lock()
        .unwrap()
        .clone();
    assert!(faults["gamma"].why.contains("has no import"), "{faults:?}");
    retire_gamma(&state).await.expect_err("nothing is written");
}

/// A tenant that is held for its import loses the state it is served from with the hold, whichever
/// path holds it, and not only with a later step of that path: the tenants reload waits here right
/// after its hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_held_for_its_import_loses_its_built_state() {
    let soon = std::time::Duration::from_secs(20);
    for path in ["tenants", "keys", "takeover"] {
        let (f, state, _) = gamma_served().await;
        let built = crate::tenancy::routes::resolve(&state, &gamma()).await;
        let built = std::sync::Arc::downgrade(&built.expect("gamma is served"));
        assert!(built.strong_count() > 0);
        without_the_import_marker(&f);
        let (go, may_go) = std::sync::mpsc::channel::<()>();
        let mut reloading = None;
        match path {
            "tenants" => {
                let may_go = std::sync::Mutex::new(may_go);
                let hook: crate::tenancy::TestHook = std::sync::Arc::new(move |_: &str| {
                    let _ = may_go.lock().unwrap().recv_timeout(soon);
                });
                *state.tenancy().unwrap().before_keyring_lock.lock().unwrap() = Some(hook);
                let state = std::sync::Arc::clone(&state);
                reloading = Some(tokio::spawn(async move { reload_tenants(&state).await }));
            }
            "keys" => {
                reload_gammas_keys(&state).await.expect_err("held");
            }
            _ => state
                .blocking(crate::tenancy::imports::finish_takeover)
                .await
                .unwrap(),
        }
        let deadline = tokio::time::Instant::now() + soon / 2;
        while built.strong_count() > 0 {
            assert!(tokio::time::Instant::now() < deadline, "{path}: it stays");
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        not_served(&state, "tenant_import_mismatch", path);
        drop(go);
        if let Some(reloading) = reloading {
            reloading.await.unwrap();
        }
    }
}

/// A served tenant's marker changed while the server was stopped, in what neither the chain nor
/// the records hold: the pin finds it at the start.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_marker_changed_between_two_starts_holds_its_tenant() {
    let (mut f, _) = Fixture::new().pending();
    drop(tokio::task::block_in_place(|| f.start()).unwrap());
    let source = attenuo_token::Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    let marker = imported_by_hand(&f, &source, |_| {});
    pin(&mut f, "gamma", &marker);
    gamma_with_key(&f, &f.new_key_pem());
    drop(tokio::task::block_in_place(|| f.start()).unwrap());
    with_triggers_off(&f.db(), "audit_meta", ANOTHER_MARKER);
    let state = tokio::task::block_in_place(|| f.start()).unwrap();
    not_served(&state, "tenant_import_mismatch", "a start");
    let faults = |s: &AppState| s.tenancy().unwrap().import_faults.lock().unwrap().clone();
    assert!(faults(&state)["gamma"].why.contains("is not the one"));
    drop(state);
    // With no directory: no tenant with keys stands for it, and the start names it.
    std::fs::remove_dir_all(f.root.join("tenants/gamma")).unwrap();
    let state = tokio::task::block_in_place(|| f.start()).unwrap();
    assert!(faults(&state)["gamma"].why.contains("is not the one"));
}

/// `gamma` imported and served by a started state, with its two records.
async fn gamma_served() -> (Fixture, std::sync::Arc<AppState>, attenuo_token::Issuer) {
    let (f, _) = Fixture::new().pending();
    drop(tokio::task::block_in_place(|| f.start()).unwrap());
    let source = attenuo_token::Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    let marker = imported_by_hand(&f, &source, |_| {});
    gamma_with_key(&f, &f.new_key_pem());
    let state = std::sync::Arc::new(tokio::task::block_in_place(|| f.start()).unwrap());
    served_with_its_records(&state, &marker);
    (f, state, source)
}

/// `gamma` is held with `code`: no keys, no route, no signer and no trust on its chain.
#[track_caller]
fn not_served(state: &AppState, code: &str, after: &str) {
    assert_eq!(held(state).map(|h| h.0), Some(code), "{after}");
    assert!(state.tenants().routable(&gamma()).is_none(), "{after}");
    let audit = state.unscoped_audit();
    assert_eq!(audit.chain_signer_kid(&gamma()), None, "{after}");
    assert_eq!(audit.chain_trust(&gamma()).kids().count(), 0, "{after}");
}

/// `gamma` is served: it has keys and a route, and its chain a signer and a trust.
#[track_caller]
fn still_served(state: &AppState, after: &str) {
    assert_eq!(held(state), None, "{after}");
    assert!(state.tenants().routable(&gamma()).is_some(), "{after}");
    let audit = state.unscoped_audit();
    assert!(audit.chain_signer_kid(&gamma()).is_some(), "{after}");
    assert!(audit.chain_trust(&gamma()).kids().count() > 0, "{after}");
}

/// Four ways the import of a served `gamma` stops agreeing in the store `db`, each with the
/// code of the hold: its marker gone, its marker naming another head, its import record
/// not readable (a store fault), and another marker in its place that agrees with the chain
/// and both records, so that only the pin of the config tells them apart.
const SPOILED: [(&str, &str, &str); 4] = [
    (
        "tenant_import_mismatch",
        "audit_meta",
        "DELETE FROM audit_meta WHERE key = 'tenant_import:gamma'",
    ),
    (
        "tenant_import_mismatch",
        "audit_meta",
        "UPDATE audit_meta SET value = json_set(value, '$.source_head_seq', 9) \
         WHERE key = 'tenant_import:gamma'",
    ),
    (
        "tenant_import_pending",
        "tenant_audit",
        "UPDATE tenant_audit SET record_json = 'spoiled' WHERE tenant = 'gamma' AND seq = 5",
    ),
    ("tenant_import_mismatch", "audit_meta", ANOTHER_MARKER),
];

/// Put another marker in the place of gamma's: it agrees with the chain and with both records,
/// which do not hold the time of the import.
const ANOTHER_MARKER: &str =
    "UPDATE audit_meta SET value = json_set(value, '$.at', '2020-01-01T00:00:00Z') \
     WHERE key = 'tenant_import:gamma'";

/// A tenants reload checks the import of a tenant that is served too: one that no longer
/// agrees, or cannot be read, holds the tenant, which is then not routed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenants_reload_holds_a_served_tenant_whose_import_stops_agreeing() {
    for (code, table, sql) in SPOILED {
        let (f, state, _) = gamma_served().await;
        with_triggers_off(&f.db(), table, sql);
        reload_tenants(&state).await;
        not_served(&state, code, "a tenants reload");
        reload_tenants(&state).await;
        not_served(&state, code, "a second one");
    }
}

/// An import that stops agreeing between a reload's check and its swap: the tenant's chain is
/// refused its keys, and the tenant is held with them, never served with a chain nothing
/// signs. So with a tenants reload and with the tenant's keys reload, which answers why. A
/// keys reload asks before it puts anything in force, so when it cannot read the import, which
/// says nothing of it, the tenant keeps the keys it had.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_whose_chain_is_refused_its_keys_for_its_import_is_held() {
    for by_keys_reload in [true, false] {
        for (code, table, sql) in SPOILED {
            let (f, state, _) = gamma_served().await;
            let db = f.db();
            let once = std::sync::Once::new();
            let hook: crate::tenancy::TestHook = std::sync::Arc::new(move |_: &str| {
                once.call_once(|| with_triggers_off(&db, table, sql));
            });
            *state.tenancy().unwrap().before_keyring_lock.lock().unwrap() = Some(hook);
            if by_keys_reload {
                let key = f.root.join("keys/gamma/signing.pem");
                let retired = f.root.join("keys/gamma/previous");
                std::fs::create_dir(&retired).unwrap();
                std::fs::rename(&key, retired.join("old.pem")).unwrap();
                std::fs::write(&key, &**f.new_key_pem()).unwrap();
                let refused = reload_gammas_keys(&state).await.expect_err(code);
                assert_eq!(refused.stable_code(), code, "{refused:?}");
                let kept = code == "tenant_import_pending";
                assert_eq!(refused.detail.contains("unchanged"), kept, "{refused:?}");
                if kept {
                    still_served(&state, "its keys reload");
                    continue;
                }
            } else {
                reload_tenants(&state).await;
            }
            not_served(&state, code, "the reload");
        }
    }
}

/// A tenant whose new key signed the store another tenant was imported from is refused it by
/// its keys reload, and the answer, which its own admin reads, does not name that tenant.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_keys_reload_names_no_other_tenant() {
    let (f, _, source) = gamma_served().await;
    tenant_with_key(&f, "zeta", &f.new_key_pem());
    let state = std::sync::Arc::new(tokio::task::block_in_place(|| f.start()).unwrap());
    tenant_with_key(&f, "zeta", &source.private_key_pem());
    let refused = crate::tenancy::key_reload::reload_tenant_keys(
        &state,
        "zeta",
        crate::operators::AdminIdentity::legacy(),
        Default::default(),
    )
    .await
    .expect_err("a key of an import");
    assert_eq!(refused.code, "tenant_key_shared", "{refused:?}");
    assert!(!refused.detail.contains("gamma"), "{refused:?}");
    assert!(state
        .tenants()
        .routable(&TenantId::parse("zeta").unwrap())
        .is_some());
}

/// The refusals of a keys reload of the served `gamma` in the ways of [`SPOILED`], each with the
/// state after it, the code and what the store said.
async fn refused_for_a_spoiled_import(
    n: usize,
) -> (
    Fixture,
    std::sync::Arc<AppState>,
    crate::error::ApiError,
    String,
) {
    let (code, table, sql) = SPOILED[n];
    let (f, state, _) = gamma_served().await;
    with_triggers_off(&f.db(), table, sql);
    let keys = state.tenants().keyring()["gamma"].keys().unwrap();
    let own = attenuo_audit::CheckpointTrust::of_keys(&keys.checkpoint_keys);
    let why = progress_on(&state, Some(&own)).expect_err(code);
    // What the store says, without the code the server's own answer has too.
    let said = match why {
        attenuo_audit::AuditError::Tenancy { detail, .. } => detail,
        e => e.to_string(),
    };
    let refused = reload_gammas_keys(&state).await.expect_err(code);
    assert_eq!(refused.stable_code(), code, "{refused:?}");
    (f, state, refused, said)
}

/// The answer of a refused keys reload holds no text of the store's: not its error, and not
/// what differs in the import. Read in the body the caller gets, against the parts of what the
/// store said and the names of what it reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_keys_reload_shows_no_text_of_the_store() {
    for (n, (code, ..)) in SPOILED.iter().enumerate() {
        let (_f, _state, refused, said) = refused_for_a_spoiled_import(n).await;
        let answer = axum::response::IntoResponse::into_response(refused);
        let body = axum::body::to_bytes(answer.into_body(), 64 * 1024)
            .await
            .unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        assert!(body.contains(code), "{body}");
        assert!(!body.contains(&said), "{said:?} in {body}");
        // Every run of three words of it.
        let words: Vec<&str> = said.split_whitespace().collect();
        assert!(words.len() >= 3, "{said}");
        for part in words.windows(3) {
            let part = part.join(" ");
            assert!(!body.contains(&part), "{part:?} in {body}");
        }
        for name in [
            "audit_meta",
            "record_json",
            "spoiled",
            "seq",
            "line 1",
            "column",
            "could not be checked",
        ] {
            assert!(!body.contains(name), "{name:?} in {body}");
        }
    }
}

/// A served tenant's keys reload that finds its import does not agree, or finds no marker,
/// holds the tenant and says so. When the import cannot be read, which says nothing of it, the
/// tenant keeps what it has.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_keys_reload_holds_a_tenant_whose_import_does_not_agree() {
    for (n, (code, ..)) in SPOILED.into_iter().enumerate() {
        let (_f, state, refused, _) = refused_for_a_spoiled_import(n).await;
        if code == "tenant_import_pending" {
            assert_eq!(held(&state), None);
            assert!(state.tenants().routable(&gamma()).is_some());
            let audit = state.unscoped_audit();
            assert!(audit.chain_signer_kid(&gamma()).is_some());
            assert!(refused.detail.contains("unchanged"), "{refused:?}");
        } else {
            not_served(&state, code, "its keys reload");
            assert!(refused.detail.contains("is held"), "{refused:?}");
            assert!(!refused.detail.contains("unchanged"), "{refused:?}");
        }
    }
}

/// A `deny` of a refused keys reload goes in the platform chain, not in the chain of the
/// tenant the reload held, though that chain has own records already: the store would take it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_tenants_chain_takes_no_deny() {
    for (n, (code, ..)) in SPOILED.into_iter().enumerate() {
        if code == "tenant_import_pending" {
            continue;
        }
        let (f, state, ..) = refused_for_a_spoiled_import(n).await;
        let deny = |tenant: &str| -> i64 {
            rusqlite::Connection::open(f.db())
                .unwrap()
                .query_row(
                    "SELECT count(*) FROM tenant_audit WHERE tenant = ?1 AND reason = ?2",
                    [tenant, code],
                    |r| r.get(0),
                )
                .unwrap()
        };
        assert_eq!((deny("gamma"), deny("platform")), (0, 1), "{code}");
        // Held now: its next keys reload is refused the same way.
        reload_gammas_keys(&state).await.expect_err(code);
        assert_eq!((deny("gamma"), deny("platform")), (0, 2), "{code}");
    }
}

/// So for a tenant held because its chain cannot be judged, or because another chain holds one
/// of its keys: a `deny` of its keys reload goes in the platform chain.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_tenants_chain_takes_no_deny_whatever_holds_it() {
    use crate::tenancy::keys::KeyLoadError;
    for why in [
        KeyLoadError::Unjudged("held".into()),
        KeyLoadError::Shared("held".to_owned()),
        KeyLoadError::NotInForce("held".to_owned()),
    ] {
        let code = why.code();
        let (f, state, _) = gamma_served().await;
        {
            let _keyring = state.tenants().lock_keyring();
            crate::tenancy::hold_one(&state, "gamma", why);
        }
        std::fs::write(f.root.join("keys/gamma/signing.pem"), "no key").unwrap();
        let refused = reload_gammas_keys(&state).await.expect_err("no key");
        assert_eq!(refused.stable_code(), "key_file_invalid", "{refused:?}");
        let deny = |chain: &TenantId| {
            let of = state.unscoped_audit().chain_range(chain, 1, 1000).unwrap();
            of.iter()
                .filter(|e| e.record.reason == "key_file_invalid")
                .count()
        };
        assert_eq!(
            (deny(&gamma()), deny(&TenantId::platform())),
            (0, 1),
            "{code}"
        );
    }
}

/// A tenant's policy reload that waited behind a tenants reload which held the tenant is
/// refused: nothing is written in the chain of the tenant, and its policies stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_policy_reload_behind_a_reload_that_holds_the_tenant_is_refused() {
    let (f, state, _) = gamma_served().await;
    let dir = f.root.join("tenants/gamma");
    std::fs::write(
        dir.join("policy.cedar"),
        "permit(principal, action, resource);\n",
    )
    .unwrap();
    std::fs::write(
        dir.join(crate::tenancy::spec::TENANT_FILE),
        "[policy]\npolicies_path = \"policy.cedar\"\nunknown_tools = \"allow\"\n",
    )
    .unwrap();
    reload_tenants(&state).await;
    assert_eq!(held(&state), None);
    let policies = |s: &AppState| {
        let others = s.tenants().others();
        let spec = others.entries["gamma"].spec.clone().unwrap();
        spec.files.clone()
    };
    let (before, rows) = (policies(&state), chain_rows(&f, "gamma"));

    let queued = std::sync::Arc::new(std::sync::Mutex::new(None));
    let (kept, s, db) = (
        std::sync::Arc::clone(&queued),
        std::sync::Arc::clone(&state),
        f.db(),
    );
    let (runtime, once) = (tokio::runtime::Handle::current(), std::sync::Once::new());
    // The tenants reload holds the reload lock here, past its own check of the import.
    let hook: crate::tenancy::TestHook = std::sync::Arc::new(move |_: &str| {
        once.call_once(|| {
            // New policies, written after the tenants reload read the files.
            let policy = "forbid(principal, action, resource);\n";
            std::fs::write(dir.join("policy.cedar"), policy).unwrap();
            let s = std::sync::Arc::clone(&s);
            *kept.lock().unwrap() = Some(runtime.spawn(async move {
                let who = crate::operators::AdminIdentity::legacy();
                crate::tenancy::policy_reload::reload_tenant_policies(&s, "gamma", who).await
            }));
            // It is at the lock by then; behind it either way.
            std::thread::sleep(std::time::Duration::from_millis(200));
            with_triggers_off(&db, "tenant_checkpoints", CHAIN_FAULT);
        });
    });
    *state.tenancy().unwrap().before_keyring_lock.lock().unwrap() = Some(hook);
    reload_tenants(&state).await;
    not_served(&state, crate::tenancy::keys::TENANT_CHAIN_UNKEYED, "held");
    let waited = queued.lock().unwrap().take().expect("it was sent");
    let refused = waited.await.unwrap().expect_err("the tenant is held");
    assert_eq!(refused.status.as_u16(), 404, "{refused:?}");
    assert_eq!(refused.stable_code(), "tenant_unknown", "{refused:?}");
    assert_eq!(chain_rows(&f, "gamma"), rows, "a record in a held chain");
    assert_eq!(policies(&state), before, "the new policies are in force");
}

/// The rows of the chain of `tenant` in the store of `f`.
fn chain_rows(f: &Fixture, tenant: &str) -> i64 {
    rusqlite::Connection::open(f.db())
        .unwrap()
        .query_row(
            "SELECT count(*) FROM tenant_audit WHERE tenant = ?1",
            [tenant],
            |r| r.get(0),
        )
        .unwrap()
}

/// A tenant that keeps its keys, whose chain is refused them because another chain holds one,
/// is held like for any other cause.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_kept_tenant_whose_key_another_chain_holds_is_held() {
    let (_f, state, _) = gamma_served().await;
    let once = std::sync::Once::new();
    let s = std::sync::Arc::clone(&state);
    let hook: crate::tenancy::TestHook = std::sync::Arc::new(move |_: &str| {
        once.call_once(|| {
            let keys = s.tenants().keyring()["gamma"].keys().unwrap();
            let audit = s.unscoped_audit();
            crate::state::close_chain(&s, "gamma");
            audit
                .chain_set_signer(
                    &TenantId::parse("other").unwrap(),
                    Some(keys.issuer.detached_signer()),
                )
                .unwrap();
        });
    });
    *state.tenancy().unwrap().before_keyring_lock.lock().unwrap() = Some(hook);
    reload_tenants(&state).await;
    not_served(&state, "tenant_key_shared", "a tenants reload");
}

/// The answer of a tenants reload names each tenant that is held, with its code, and is not
/// `complete` then; one that holds none is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenants_reload_names_the_tenants_it_held() {
    let answer = |state: &std::sync::Arc<AppState>| {
        crate::tenancy::admin::reload_tenants(
            axum::extract::State(std::sync::Arc::clone(state)),
            axum::Extension(crate::operators::AdminIdentity::legacy()),
        )
    };
    for (code, table, sql) in SPOILED {
        let (f, state, _) = gamma_served().await;
        tenant_with_key(&f, "zeta", &f.new_key_pem());
        let fine = answer(&state).await.unwrap().0;
        assert_eq!(fine["held"], serde_json::json!([]), "{fine}");
        assert_eq!(fine["complete"], true, "{fine}");
        with_triggers_off(&f.db(), table, sql);
        for _ in 0..2 {
            let body = answer(&state).await.unwrap().0;
            let want = serde_json::json!([{"name": "gamma", "code": code}]);
            assert_eq!(body["held"], want, "{body}");
            assert_eq!(body["complete"], false, "{body}");
        }
    }
}

/// A row of the imported section of `gamma` whose `kid` does not read: the store fails as it
/// puts a signer or a trust on that chain, and nothing else reads it on the way there.
const CHAIN_FAULT: &str =
    "UPDATE tenant_checkpoints SET kid = x'00' WHERE tenant = 'gamma' AND seq = 2";

/// Run `sql` on the store of `f` in the next reload, right before it takes the keyring lock.
fn before_the_keyring_lock(f: &Fixture, state: &AppState, table: &'static str, sql: &'static str) {
    let (db, once) = (f.db(), std::sync::Once::new());
    let hook: crate::tenancy::TestHook = std::sync::Arc::new(move |_: &str| {
        once.call_once(|| with_triggers_off(&db, table, sql));
    });
    *state.tenancy().unwrap().before_keyring_lock.lock().unwrap() = Some(hook);
}

/// The signing key of `gamma` retired and a new one in its place.
fn rotate_gammas_key(f: &Fixture) {
    let key = f.root.join("keys/gamma/signing.pem");
    let retired = f.root.join("keys/gamma/previous");
    std::fs::create_dir(&retired).unwrap();
    std::fs::rename(&key, retired.join("old.pem")).unwrap();
    std::fs::write(&key, &**f.new_key_pem()).unwrap();
}

/// A store fault as a tenant's keys are put on its chain holds the tenant, at a start, at a
/// tenants reload that leaves its keys as they are, at one that gives it its first keys, and at
/// its own keys reload, whose answer shows nothing of the store. The next tenants reload with
/// the store back serves it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_store_fault_as_a_chain_gets_its_keys_holds_the_tenant() {
    const CODE: &str = crate::tenancy::keys::TENANT_CHAIN_UNKEYED;
    for path in ["start", "kept", "first", "keys"] {
        let (f, mut state, _) = gamma_served().await;
        let file = f
            .root
            .join("tenants/gamma")
            .join(crate::tenancy::spec::TENANT_FILE);
        let kid: String = rusqlite::Connection::open(f.db())
            .unwrap()
            .query_row(
                "SELECT kid FROM tenant_checkpoints WHERE tenant = 'gamma' AND seq = 2",
                [],
                |r| r.get(0),
            )
            .unwrap();
        match path {
            "start" => {
                drop(state);
                with_triggers_off(&f.db(), "tenant_checkpoints", CHAIN_FAULT);
                state = std::sync::Arc::new(tokio::task::block_in_place(|| f.start()).unwrap());
            }
            "kept" => {
                before_the_keyring_lock(&f, &state, "tenant_checkpoints", CHAIN_FAULT);
                reload_tenants(&state).await;
            }
            "first" => {
                let enabled = std::fs::read_to_string(&file).unwrap();
                std::fs::write(&file, "enabled = false\n").unwrap();
                reload_tenants(&state).await;
                assert!(state.tenants().routable(&gamma()).is_none());
                std::fs::write(&file, enabled).unwrap();
                before_the_keyring_lock(&f, &state, "tenant_checkpoints", CHAIN_FAULT);
                reload_tenants(&state).await;
            }
            _ => {
                rotate_gammas_key(&f);
                before_the_keyring_lock(&f, &state, "tenant_checkpoints", CHAIN_FAULT);
                let refused = reload_gammas_keys(&state).await.expect_err(CODE);
                assert_eq!(refused.status.as_u16(), 503, "{refused:?}");
                assert_eq!(refused.stable_code(), CODE, "{refused:?}");
                assert!(refused.detail.contains("is held"), "{refused:?}");
                assert!(!refused.detail.contains("kid"), "{refused:?}");
            }
        }
        not_served(&state, CODE, path);
        with_triggers_off(
            &f.db(),
            "tenant_checkpoints",
            &format!(
                "UPDATE tenant_checkpoints SET kid = '{kid}' WHERE tenant = 'gamma' AND seq = 2"
            ),
        );
        reload_tenants(&state).await;
        assert_eq!(held(&state), None, "{path}");
        assert!(state.tenants().routable(&gamma()).is_some(), "{path}");
        assert!(state.unscoped_audit().chain_signer_kid(&gamma()).is_some());
    }
}

/// While a tenants reload puts keys on the chains, a tenant that gets its first keys is not
/// routable yet, and one that keeps its keys is served with its signer in place. Both are
/// served after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_tenant_is_routable_before_its_chain_has_its_keys() {
    let (f, state, _) = gamma_served().await;
    tenant_with_key(&f, "zeta", &f.new_key_pem());
    let zeta = TenantId::parse("zeta").unwrap();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let look = {
        let zeta = zeta.clone();
        move |s: &AppState| {
            [gamma(), zeta.clone()].map(|t| {
                let signed = s.unscoped_audit().chain_signer_kid(&t).is_some();
                (s.tenants().routable(&t).is_some(), signed)
            })
        }
    };
    let (kept, at) = (std::sync::Arc::clone(&seen), look.clone());
    let hook: crate::tenancy::TestHook = std::sync::Arc::new(move |_: &str| {
        let (kept, at) = (std::sync::Arc::clone(&kept), at.clone());
        crate::tenancy::before_keys_in_force(Box::new(move |s| {
            kept.lock().unwrap().push(at(s));
        }));
    });
    *state.tenancy().unwrap().before_keyring_lock.lock().unwrap() = Some(hook);
    reload_tenants(&state).await;
    assert_eq!(*seen.lock().unwrap(), [[(true, true), (false, false)]]);
    assert_eq!(look(&state), [(true, true), (true, true)]);
}

/// A held tenant whose keys reload gives it keys is not routable until its chain has them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_tenant_is_routable_only_once_its_keys_reload_gave_its_chain_its_keys() {
    let (_f, state, _) = gamma_served().await;
    {
        let _keyring = state.tenants().lock_keyring();
        let why = crate::tenancy::keys::KeyLoadError::Chain(
            crate::tenancy::keys::TENANT_CHAIN_UNKEYED,
            "held".into(),
        );
        crate::tenancy::hold_one(&state, "gamma", why);
    }
    let seen = std::sync::Arc::new(std::sync::Mutex::new(None));
    let kept = std::sync::Arc::clone(&seen);
    let hook: crate::tenancy::TestHook = std::sync::Arc::new(move |_: &str| {
        let kept = std::sync::Arc::clone(&kept);
        crate::tenancy::before_keys_in_force(Box::new(move |s| {
            *kept.lock().unwrap() = Some(s.tenants().routable(&gamma()).is_some());
        }));
    });
    *state.tenancy().unwrap().before_keyring_lock.lock().unwrap() = Some(hook);
    reload_gammas_keys(&state).await.expect("the keys reload");
    assert_eq!(*seen.lock().unwrap(), Some(false));
    assert!(state.tenants().routable(&gamma()).is_some());
    assert!(state.unscoped_audit().chain_signer_kid(&gamma()).is_some());
}

/// A tenant's keys reload refused for its import under the keyring lock never puts the new keys
/// in force: the entry it had keeps the old ones, and is replaced by the hold when the import
/// does not agree. When it cannot be read, the tenant goes on with the old keys.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_keys_reload_decides_the_hold_before_the_new_keys_are_in_force() {
    for (code, table, sql) in SPOILED {
        let (f, state, _) = gamma_served().await;
        let entry = state.tenants().tenant_keys("gamma").unwrap();
        let old = entry
            .keys()
            .unwrap_or_else(|e| panic!("{e}"))
            .issuer
            .key_id();
        rotate_gammas_key(&f);
        before_the_keyring_lock(&f, &state, table, sql);
        reload_gammas_keys(&state).await.expect_err(code);
        if code == "tenant_import_pending" {
            still_served(&state, "its keys reload");
            let signer = state.unscoped_audit().chain_signer_kid(&gamma());
            assert_eq!(signer, Some(old.clone()));
        } else {
            not_served(&state, code, "its keys reload");
        }
        let now = entry.keys().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(now.issuer.key_id(), old, "{code}: the new keys were served");
    }
}

/// A tenants reload that finds an import that does not agree holds the tenant also when the
/// reload is refused after that: its record cannot be written. Everything else of the reload
/// is undone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hold_found_by_a_refused_tenants_reload_stays() {
    for (code, table, sql) in SPOILED {
        let (f, state, _) = gamma_served().await;
        with_triggers_off(&f.db(), table, sql);
        tenant_with_key(&f, "zeta", &f.new_key_pem());
        let c = rusqlite::Connection::open(f.db()).unwrap();
        c.busy_timeout(std::time::Duration::from_secs(10)).unwrap();
        c.execute_batch(
            "CREATE TRIGGER full BEFORE INSERT ON tenant_audit WHEN NEW.tenant = 'platform' \
             BEGIN SELECT RAISE(ABORT, 'no room'); END",
        )
        .unwrap();
        let refused = crate::tenancy::admin::reload_tenants(
            axum::extract::State(std::sync::Arc::clone(&state)),
            axum::Extension(crate::operators::AdminIdentity::legacy()),
        )
        .await
        .expect_err("no record");
        assert_eq!(refused.stable_code(), "admin_action_not_audited", "{code}");
        not_served(&state, code, "a refused tenants reload");
        assert!(state.tenants().tenant_keys("zeta").is_none(), "{code}");
        c.execute_batch("DROP TRIGGER full").unwrap();
        reload_tenants(&state).await;
        not_served(&state, code, "the next one");
        let zeta = TenantId::parse("zeta").unwrap();
        assert!(state.tenants().routable(&zeta).is_some(), "{code}");
    }
}

/// A tenant whose import no longer agrees is not retired, though its chain has own records and
/// the store would take the retire's: nothing is written in its chain, and its name stays
/// served. So when the import cannot be read, with an answer that says to try again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retire_writes_nothing_in_a_chain_whose_import_does_not_agree() {
    for (code, table, sql) in SPOILED {
        let (f, state, _) = gamma_served().await;
        std::fs::write(
            f.root
                .join("tenants/gamma")
                .join(crate::tenancy::spec::TENANT_FILE),
            "enabled = false\n",
        )
        .unwrap();
        reload_tenants(&state).await;
        with_triggers_off(&f.db(), table, sql);
        let before = chain_rows(&f, "gamma");
        let refused = crate::tenancy::names::retire(
            axum::extract::State(std::sync::Arc::clone(&state)),
            axum::extract::Path("gamma".to_owned()),
            axum::Extension(crate::operators::AdminIdentity::legacy()),
            crate::routes::extract::Body(axum::body::Bytes::from_static(
                br#"{"reason": "the contract ended", "accept_unsigned": true}"#,
            )),
        )
        .await
        .expect_err(code);
        assert_eq!(refused.stable_code(), "admin_action_not_audited", "{code}");
        // A store fault says nothing of the import: the same request may pass later.
        let status = if code == "tenant_import_pending" {
            503
        } else {
            500
        };
        assert_eq!(refused.status.as_u16(), status, "{code}: {refused:?}");
        assert_eq!(chain_rows(&f, "gamma"), before, "{code}");
        let names = state.unscoped_audit().tenant_names().unwrap();
        let row = names.iter().find(|r| r.tenant == gamma()).unwrap();
        assert_eq!(row.state, attenuo_audit::names::NameState::Served, "{code}");
    }
}

/// Own records in the chain of `gamma` with a signed checkpoint over them, then a prune
/// through it, so past the import record: its anchor stored, signed with the chain's key, and
/// its rows deleted when `delete`.
pub(crate) fn prune_gamma(state: &AppState, delete: bool) {
    let now = time::OffsetDateTime::now_utc();
    let record = |tool: &str, arguments: &serde_json::Value| {
        crate::routes::admin_record(
            &crate::operators::AdminIdentity::legacy(),
            tool,
            attenuo_core::Decision::Allow,
            "admin_action",
            Vec::new(),
            arguments.clone(),
            now,
        )
    };
    let audit = state.unscoped_audit();
    let own = state.stores_of(gamma()).audit;
    for _ in 0..3 {
        attenuo_audit::AuditSink::append(&*own, record("admin.test", &serde_json::json!({})))
            .unwrap();
    }
    let through = audit.chain_checkpoint_signed(&gamma(), now).unwrap().seq;
    assert!(through > 5, "the prune covers the import record");
    let limits = attenuo_audit::PruneLimits {
        min_age: time::Duration::ZERO,
        sink: None,
        now,
    };
    let chain = audit.chain_retention(&gamma()).unwrap();
    chain
        .prune_through_expecting(through, None, &Default::default(), &limits, &|args| {
            record(attenuo_audit::PRUNE_TOOL, args)
        })
        .unwrap();
    if delete {
        finish_gammas_prune(state);
    }
}

/// The rows of a prune [`prune_gamma`] stored are deleted.
pub(crate) fn finish_gammas_prune(state: &AppState) {
    let chain = state.unscoped_audit().chain_retention(&gamma()).unwrap();
    while !chain.prune_step(100).unwrap().done {}
}

/// Whether the row of gamma's import record is there.
fn import_row(f: &Fixture) -> bool {
    let c = rusqlite::Connection::open(f.db()).unwrap();
    let sql = "SELECT count(*) FROM tenant_audit WHERE tenant = 'gamma' AND seq = 5";
    c.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap() == 1
}

/// gamma's keys reload, with every flag that waives a refusal when `flags`.
async fn reload_gammas_keys_with(
    state: &std::sync::Arc<AppState>,
    flags: bool,
) -> Result<serde_json::Value, crate::error::ApiError> {
    crate::tenancy::key_reload::reload_tenant_keys(
        state,
        "gamma",
        crate::operators::AdminIdentity::legacy(),
        crate::tenancy::key_reload::TenantKeysReloadBody {
            allow_drop_current: flags,
            allow_drop_audit_key: flags,
            allow_hold_unjudged: flags,
        },
    )
    .await
}

/// gamma's keys reload is refused for the key of the anchor over its import record, and gamma
/// is served as before, with the keys it had. The answer names no key: the log line does.
async fn anchors_key_refused(state: &std::sync::Arc<AppState>, flags: bool) {
    let audit = std::sync::Arc::clone(state.unscoped_audit());
    let signer = audit.chain_signer_kid(&gamma());
    let kids = |s: &AppState| {
        crate::tenancy::keys::kids_of(&s.tenants().keyring()["gamma"].keys().unwrap())
    };
    let had = kids(state);
    let refused = reload_gammas_keys_with(state, flags)
        .await
        .expect_err("the anchor's key is left out");
    assert!(
        had.iter().all(|k| !refused.detail.contains(k.as_str())),
        "{refused:?}"
    );
    assert_eq!(
        refused.stable_code(),
        "keys_reload_drops_audit_key",
        "{refused:?}"
    );
    assert_eq!(refused.status.as_u16(), 422, "{refused:?}");
    assert!(refused.detail.contains("unchanged"), "{refused:?}");
    assert!(refused.detail.contains("prune anchor"), "{refused:?}");
    assert_eq!(held(state), None);
    assert!(state.tenants().routable(&gamma()).is_some());
    assert_eq!(kids(state), had);
    assert_eq!(audit.chain_signer_kid(&gamma()), signer);
}

/// The signing key of `gamma` replaced by a new one and kept nowhere; answers the old one.
fn replace_gammas_key(f: &Fixture) -> String {
    let key = f.root.join("keys/gamma/signing.pem");
    let old = std::fs::read_to_string(&key).unwrap();
    std::fs::write(&key, &**f.new_key_pem()).unwrap();
    old
}

/// Run `then` once, in gamma's next keys reload, before the import is read for the `nth` time
/// under `what` ([`crate::tenancy::imports::ASKS_NEW`] or `ASKS_IN_FORCE`).
fn before_the_import_is_read(
    state: &AppState,
    what: &'static str,
    nth: usize,
    then: impl Fn() + Send + Sync + 'static,
) {
    let seen = std::sync::atomic::AtomicUsize::new(0);
    let hook: crate::tenancy::TestHook = std::sync::Arc::new(move |asked: &str| {
        if asked == what && seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1 == nth {
            then();
        }
    });
    *state.tenancy().unwrap().before_import_read.lock().unwrap() = Some(hook);
}

/// A prune over the import record that is stored and has deleted nothing yet already needs its
/// anchor's key: a keys reload that leaves it out is refused, whatever flag is sent, so the
/// tenant stays served once the prune deletes the record. A later prune signed with a key that
/// stays frees the old one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_keys_reload_keeps_the_key_of_a_prune_that_deleted_nothing_yet() {
    let (f, state, _) = gamma_served().await;
    prune_gamma(&state, false);
    assert!(import_row(&f), "nothing is deleted yet");
    let old = replace_gammas_key(&f);
    let signer = state.unscoped_audit().chain_signer_kid(&gamma()).unwrap();
    for flags in [false, true] {
        let logged = crate::tenancy::routes::routes_tests::proxy_tests::Logged::default();
        let log = tracing::subscriber::set_default(logged.subscriber());
        anchors_key_refused(&state, flags).await;
        drop(log);
        let lines = logged.lines("leave out the key of the prune anchor");
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains(&signer), "{lines:?}");
    }
    finish_gammas_prune(&state);
    assert!(!import_row(&f));
    reload_tenants(&state).await;
    assert_eq!(held(&state), None, "the anchor's key is in force");
    anchors_key_refused(&state, true).await;

    // Kept for an overlap, until a prune signed with the new key covers the record too.
    let retired = f.root.join("keys/gamma/previous");
    std::fs::create_dir(&retired).unwrap();
    std::fs::write(retired.join("old.pem"), old).unwrap();
    reload_gammas_keys(&state).await.expect("the key is kept");
    prune_gamma(&state, true);
    std::fs::remove_dir_all(&retired).unwrap();
    reload_gammas_keys_with(&state, true)
        .await
        .expect("a later anchor needs only the new key");
    assert_eq!(held(&state), None);
    reload_tenants(&state).await;
    assert_eq!(held(&state), None);
    assert!(state.tenants().routable(&gamma()).is_some());
}

/// An older anchor over the import record that the new keys verify does not stand for a newer
/// one they do not: the newer prune deletes rows past the older anchor, and then nothing shows
/// that the rows between were pruned.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_keys_reload_keeps_the_key_of_the_newest_anchor() {
    let (f, state, _) = gamma_served().await;
    prune_gamma(&state, true);
    let old = replace_gammas_key(&f);
    let retired = f.root.join("keys/gamma/previous");
    std::fs::create_dir(&retired).unwrap();
    std::fs::write(retired.join("old.pem"), &old).unwrap();
    reload_gammas_keys(&state).await.expect("the key is kept");
    prune_gamma(&state, false);

    // Back to the old key alone.
    std::fs::remove_dir_all(&retired).unwrap();
    std::fs::write(f.root.join("keys/gamma/signing.pem"), &old).unwrap();
    for flags in [false, true] {
        anchors_key_refused(&state, flags).await;
    }
    finish_gammas_prune(&state);
    reload_tenants(&state).await;
    assert_eq!(held(&state), None);
}

/// A prune over the import record made while a keys reload runs, after its first check: the
/// reload is refused at its next one, before its record or under the keyring lock, whether the
/// prune has deleted the record by then or not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_prune_made_while_a_keys_reload_runs_keeps_its_key() {
    for before_its_record in [true, false] {
        for delete in [true, false] {
            let (f, state, _) = gamma_served().await;
            replace_gammas_key(&f);
            let s = std::sync::Arc::downgrade(&state);
            let once = std::sync::Once::new();
            let prune = move || once.call_once(|| prune_gamma(&s.upgrade().unwrap(), delete));
            if before_its_record {
                let what = crate::tenancy::imports::ASKS_NEW;
                before_the_import_is_read(&state, what, 2, prune);
            } else {
                let hook: crate::tenancy::TestHook = std::sync::Arc::new(move |_: &str| prune());
                *state.tenancy().unwrap().before_keyring_lock.lock().unwrap() = Some(hook);
            }
            anchors_key_refused(&state, true).await;
            assert_eq!(import_row(&f), !delete, "the prune ran");
            // The reload's own record is written only right before the last check.
            let written = keys_reloads_recorded(&state);
            assert_eq!(written, usize::from(!before_its_record));
        }
    }
}

/// The same prune made in the reload's last question, under the keyring lock, after the import
/// was judged under the new keys and before the newest anchors under both are compared: the
/// reload is still refused, and the tenant is not held for the anchor its chain has by then.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_prune_made_in_the_last_question_of_a_keys_reload_keeps_its_key() {
    let (f, state, _) = gamma_served().await;
    replace_gammas_key(&f);
    let s = std::sync::Arc::downgrade(&state);
    let what = crate::tenancy::imports::ASKS_IN_FORCE;
    before_the_import_is_read(&state, what, 3, move || {
        prune_gamma(&s.upgrade().unwrap(), false);
    });
    anchors_key_refused(&state, true).await;
    assert!(import_row(&f));
    let anchors = state.unscoped_audit().chain_retention(&gamma()).unwrap();
    assert!(anchors.newest_anchor().unwrap().unwrap().anchor.through_seq > 5);
}

/// Made in the first of the reload's questions, in the same moment: the log names the anchor's
/// key too, though the import agreed under the new keys just before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_prune_made_after_the_import_was_judged_has_its_key_named_in_the_log() {
    let (f, state, _) = gamma_served().await;
    replace_gammas_key(&f);
    let signer = state.unscoped_audit().chain_signer_kid(&gamma()).unwrap();
    let s = std::sync::Arc::downgrade(&state);
    let what = crate::tenancy::imports::ASKS_IN_FORCE;
    before_the_import_is_read(&state, what, 1, move || {
        prune_gamma(&s.upgrade().unwrap(), false);
    });
    let logged = crate::tenancy::routes::routes_tests::proxy_tests::Logged::default();
    let log = tracing::subscriber::set_default(logged.subscriber());
    anchors_key_refused(&state, true).await;
    drop(log);
    let lines = logged.lines("leave out the key of the prune anchor");
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains(&signer), "{lines:?}");
}

/// The keys reloads the chain of `gamma` records as made.
fn keys_reloads_recorded(state: &AppState) -> usize {
    let audit = state.unscoped_audit();
    let from = audit.chain_range(&gamma(), 6, 1000).unwrap();
    from.iter()
        .filter(|e| {
            e.record.tool == "admin.keys.reload"
                && e.record.decision == attenuo_core::Decision::Allow
        })
        .count()
}

/// The import does not agree under the new keys, and the store fails as it is asked under the
/// keys in force: that says nothing of the import, so the keys reload is refused for now and
/// the tenant keeps what it has.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_store_fault_under_the_keys_in_force_holds_no_tenant() {
    let (f, state, _) = gamma_served().await;
    prune_gamma(&state, true);
    replace_gammas_key(&f);
    let db = f.db();
    let what = crate::tenancy::imports::ASKS_IN_FORCE;
    before_the_import_is_read(&state, what, 1, move || {
        with_triggers_off(
            &db,
            "tenant_audit_anchors",
            "UPDATE tenant_audit_anchors SET kid = x'00' WHERE tenant = 'gamma'",
        );
    });
    let signer = state.unscoped_audit().chain_signer_kid(&gamma());
    let refused = reload_gammas_keys_with(&state, true)
        .await
        .expect_err("a store fault");
    assert_eq!(refused.status.as_u16(), 503, "{refused:?}");
    assert_eq!(
        refused.stable_code(),
        "tenant_import_pending",
        "{refused:?}"
    );
    assert!(refused.detail.contains("unchanged"), "{refused:?}");
    assert_eq!(held(&state), None);
    assert!(state.tenants().routable(&gamma()).is_some());
    assert_eq!(state.unscoped_audit().chain_signer_kid(&gamma()), signer);
}

/// An import that stops agreeing after the first check of a keys reload: the reload is refused
/// at its second one, before it records anything, with the tenant held; one that cannot be read
/// then leaves the tenant what it has.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_import_that_stops_agreeing_after_the_first_check_is_found_at_the_second() {
    for (code, table, sql) in SPOILED {
        let (f, state, _) = gamma_served().await;
        rotate_gammas_key(&f);
        let db = f.db();
        let what = crate::tenancy::imports::ASKS_IN_FORCE;
        before_the_import_is_read(&state, what, 1, move || with_triggers_off(&db, table, sql));
        let rows = chain_rows(&f, "gamma");
        let refused = reload_gammas_keys(&state).await.expect_err(code);
        assert_eq!(refused.stable_code(), code, "{refused:?}");
        if code == "tenant_import_pending" {
            assert!(refused.detail.contains("unchanged"), "{refused:?}");
            assert_eq!(held(&state), None);
            assert!(state.tenants().routable(&gamma()).is_some());
            assert_eq!(keys_reloads_recorded(&state), 0, "found before its record");
        } else {
            assert!(refused.detail.contains("is held"), "{refused:?}");
            not_served(&state, code, "its keys reload");
            assert_eq!(chain_rows(&f, "gamma"), rows, "found before its record");
        }
    }
}

/// A tenant with no keys in force has none to compare with: enabled again with files that leave
/// out the key of the newest anchor over its import record it is held, whether that prune has
/// deleted the record or nothing yet. So at the next tenants reload and at a start. With the
/// key back among its retired keys it is served, and the prune finishes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_whose_first_keys_lack_its_anchors_key_is_held() {
    for delete in [false, true] {
        let (f, state, _) = gamma_served().await;
        prune_gamma(&state, delete);
        assert_eq!(import_row(&f), !delete);
        let file = f.root.join("tenants/gamma/tenant.toml");
        let enabled = std::fs::read_to_string(&file).unwrap();
        std::fs::write(&file, "enabled = false\n").unwrap();
        reload_tenants(&state).await;
        assert!(state.tenants().tenant_keys("gamma").is_none());
        let old = replace_gammas_key(&f);
        std::fs::write(&file, enabled).unwrap();
        let code = "tenant_import_mismatch";
        for after in ["enabled again", "the next tenants reload"] {
            reload_tenants(&state).await;
            not_served(&state, code, &format!("{after}, deleted: {delete}"));
        }
        drop(state);
        let state = tokio::task::block_in_place(|| f.start()).expect("a start holds one tenant");
        let state = std::sync::Arc::new(state);
        not_served(&state, code, &format!("a start, deleted: {delete}"));
        assert_eq!(import_row(&f), !delete);

        let retired = f.root.join("keys/gamma/previous");
        std::fs::create_dir(&retired).unwrap();
        std::fs::write(retired.join("old.pem"), old).unwrap();
        reload_tenants(&state).await;
        still_served(&state, "the key is back");
        if !delete {
            finish_gammas_prune(&state);
        }
        assert!(!import_row(&f));
        reload_tenants(&state).await;
        still_served(&state, "the prune is finished");
    }
}

/// An older anchor over the import record that a tenant's first keys verify does not stand for
/// a newer one they do not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_whose_first_keys_lack_its_newest_anchors_key_is_held() {
    let (f, state, _) = gamma_served().await;
    prune_gamma(&state, true);
    let old = replace_gammas_key(&f);
    let retired = f.root.join("keys/gamma/previous");
    std::fs::create_dir(&retired).unwrap();
    std::fs::write(retired.join("old.pem"), &old).unwrap();
    reload_gammas_keys(&state).await.expect("the key is kept");
    prune_gamma(&state, false);
    drop(state);
    // Back to the old key alone.
    std::fs::remove_dir_all(&retired).unwrap();
    std::fs::write(f.root.join("keys/gamma/signing.pem"), &old).unwrap();
    let state = tokio::task::block_in_place(|| f.start()).expect("a start holds one tenant");
    not_served(&state, "tenant_import_mismatch", "a start");
}

/// The keys a takeover reads again replace those in memory with nobody to refuse them to: a
/// tenant whose files leave out the key of an anchor over its import record is held, also
/// while that prune has deleted nothing yet, and keeps the digest of the keys read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keys_read_again_that_lack_the_anchors_key_hold_the_tenant() {
    use crate::tenancy::imports::{Imports, Unwritten};
    for delete in [false, true] {
        let (f, state, _) = gamma_served().await;
        prune_gamma(&state, delete);
        let before = state.tenants().keyring();
        let audit = state.unscoped_audit();
        let imports = Imports::read(&**audit, crate::state::import_pins_of(&state)).unwrap();
        let read = |issuer: attenuo_token::Issuer| {
            let keys = crate::issuer_keys::IssuerKeys::new(issuer).unwrap();
            let read = [("gamma".to_owned(), (String::new(), Ok(keys)))].into();
            let mut checked = imports.check_reads(&**audit, &before, read, Unwritten::Later);
            checked.remove("gamma").unwrap().1
        };
        let config = || crate::state::issuer_config(&f.config).unwrap();
        let next = attenuo_token::Issuer::generate(config());
        let next_pem = next.private_key_pem();
        let digest = {
            let same = attenuo_token::Issuer::from_pem(config(), &next_pem).unwrap();
            crate::cluster_status::keys_digest(&crate::issuer_keys::IssuerKeys::new(same).unwrap())
        };
        let why = read(next).expect_err("the anchor's key is left out");
        assert_eq!(why.code(), "tenant_import_mismatch", "deleted: {delete}");
        // The hold and its log line name the key to put back.
        let (text, old) = (why.to_string(), audit.chain_signer_kid(&gamma()).unwrap());
        assert!(text.contains(&format!("{old:?}")), "{text}");
        let crate::tenancy::keys::KeyLoadError::Import(_, kept) = &why else {
            panic!("{why:?}");
        };
        assert_eq!(kept.read_digest(), Some(digest.as_str()));
        let pem = std::fs::read_to_string(f.root.join("keys/gamma/signing.pem")).unwrap();
        read(attenuo_token::Issuer::from_pem(config(), &pem).unwrap()).expect("the same key");
    }
}

/// A tenant held by another path while a tenants reload runs stays held: the reload puts no
/// keys in force that it did not read, its answer names the hold, and the digest of the
/// tenant's keys stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hold_set_while_a_tenants_reload_runs_stays() {
    use crate::tenancy::keys::{KeyLoadError, Unjudged, TENANT_CHAIN_UNKEYED};
    let (f, state, _) = gamma_served().await;
    tenant_with_key(&f, "zeta", &f.new_key_pem());
    let digest = |s: &AppState| {
        let source = s.tenancy().unwrap().key_source();
        let entry = s.tenants().tenant_keys("gamma").unwrap();
        crate::cluster_status::tenant_keys_digest(source, "gamma", &entry)
    };
    let served = digest(&state);
    let s = std::sync::Arc::downgrade(&state);
    let once = std::sync::Once::new();
    let hook: crate::tenancy::TestHook = std::sync::Arc::new(move |_: &str| {
        once.call_once(|| {
            let s = s.upgrade().unwrap();
            let _keyring = s.tenants().lock_keyring();
            let entry = s.tenants().tenant_keys("gamma").unwrap();
            let held = Unjudged::holding(entry.keys(), "held meanwhile".into());
            crate::tenancy::hold_one(&s, "gamma", KeyLoadError::Chain(TENANT_CHAIN_UNKEYED, held));
        });
    });
    *state.tenancy().unwrap().before_keyring_lock.lock().unwrap() = Some(hook);
    let answer = || {
        crate::tenancy::admin::reload_tenants(
            axum::extract::State(std::sync::Arc::clone(&state)),
            axum::Extension(crate::operators::AdminIdentity::legacy()),
        )
    };
    let body = answer().await.unwrap().0;
    let want = serde_json::json!([{"name": "gamma", "code": TENANT_CHAIN_UNKEYED}]);
    assert_eq!(body["held"], want, "{body}");
    assert_eq!(body["complete"], false, "{body}");
    not_served(&state, TENANT_CHAIN_UNKEYED, "the reload");
    assert_eq!(digest(&state), served);
    let zeta = TenantId::parse("zeta").unwrap();
    assert!(
        state.tenants().routable(&zeta).is_some(),
        "the others go on"
    );
    // The next one reads its keys and serves it.
    let body = answer().await.unwrap().0;
    assert_eq!(body["held"], serde_json::json!([]), "{body}");
    assert_eq!(body["complete"], true, "{body}");
    assert_eq!(held(&state), None);
    assert_eq!(digest(&state), served);
}

/// So does the hold of a tenant that had no keys when the reload began and whose keys it read:
/// the entry another path put in force meanwhile is newer than what the reload saw.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_newer_hold_of_a_tenant_whose_keys_a_tenants_reload_read_stays() {
    use crate::tenancy::keys::{KeyLoadError, Unjudged, TENANT_CHAIN_UNKEYED};
    let (_f, state, _) = gamma_served().await;
    let first = KeyLoadError::Unjudged("held before".into());
    crate::tenancy::hold_one(&state, "gamma", first);
    let before = state.tenants().tenant_keys("gamma").unwrap();
    let s = std::sync::Arc::downgrade(&state);
    let once = std::sync::Once::new();
    let hook: crate::tenancy::TestHook = std::sync::Arc::new(move |_: &str| {
        once.call_once(|| {
            let s = s.upgrade().unwrap();
            let _keyring = s.tenants().lock_keyring();
            let held = Unjudged::from("held meanwhile");
            crate::tenancy::hold_one(&s, "gamma", KeyLoadError::Chain(TENANT_CHAIN_UNKEYED, held));
        });
    });
    *state.tenancy().unwrap().before_keyring_lock.lock().unwrap() = Some(hook);
    let answer = || {
        crate::tenancy::admin::reload_tenants(
            axum::extract::State(std::sync::Arc::clone(&state)),
            axum::Extension(crate::operators::AdminIdentity::legacy()),
        )
    };
    let body = answer().await.unwrap().0;
    let want = serde_json::json!([{"name": "gamma", "code": TENANT_CHAIN_UNKEYED}]);
    assert_eq!(body["held"], want, "{body}");
    assert_eq!(body["complete"], false, "{body}");
    not_served(&state, TENANT_CHAIN_UNKEYED, "the reload");
    let after = state.tenants().tenant_keys("gamma").unwrap();
    assert!(!std::sync::Arc::ptr_eq(&before, &after));
    // The next one reads its keys again and serves it.
    let body = answer().await.unwrap().0;
    assert_eq!(body["held"], serde_json::json!([]), "{body}");
    still_served(&state, "the next reload");
}

/// The answer of a tenants reload names each enabled tenant whose keys could not be read, with
/// its code, apart from the tenants held, and is not `complete` until they are.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenants_reload_names_the_tenants_without_keys() {
    let (f, state, _) = gamma_served().await;
    let answer = || {
        crate::tenancy::admin::reload_tenants(
            axum::extract::State(std::sync::Arc::clone(&state)),
            axum::Extension(crate::operators::AdminIdentity::legacy()),
        )
    };
    tenant_with_key(&f, "zeta", "no key");
    for _ in 0..2 {
        let body = answer().await.unwrap().0;
        let want = serde_json::json!([{"name": "zeta", "code": "key_file_invalid"}]);
        assert_eq!(body["without_keys"], want, "{body}");
        assert_eq!(body["held"], serde_json::json!([]), "{body}");
        assert_eq!(body["changes"]["refused"], serde_json::json!([]), "{body}");
        assert_eq!(body["complete"], false, "{body}");
    }
    // A disabled tenant has no keys to read, which is no fault.
    let file = f.root.join("tenants/zeta/tenant.toml");
    std::fs::write(&file, "enabled = false\n").unwrap();
    let body = answer().await.unwrap().0;
    assert_eq!(body["without_keys"], serde_json::json!([]), "{body}");
    assert_eq!(body["complete"], true, "{body}");
    tenant_with_key(&f, "zeta", &f.new_key_pem());
    let body = answer().await.unwrap().0;
    assert_eq!(body["without_keys"], serde_json::json!([]), "{body}");
    assert_eq!(body["complete"], true, "{body}");
}

/// An import whose record is gone cannot be judged for a tenant with no keys: a pass over the
/// imports says so in one warning, with the tenant and the code, once for as long as it stays
/// so, and calls it no import that does not agree.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_import_that_is_not_judged_is_one_warning() {
    let (f, state, _) = gamma_served().await;
    prune_gamma(&state, true);
    let file = f.root.join("tenants/gamma/tenant.toml");
    std::fs::write(file, "enabled = false\n").unwrap();
    reload_tenants(&state).await;
    let audit = state.unscoped_audit();
    let imports =
        crate::tenancy::imports::Imports::read(&**audit, crate::state::import_pins_of(&state))
            .unwrap();
    let known = std::sync::Mutex::default();
    let pass = || logged(|| imports.note_others(&**audit, &state.tenants().keyring(), &known)).1;
    let text = pass();
    let warned: Vec<&str> = text.lines().filter(|l| l.contains(" WARN ")).collect();
    assert_eq!(warned.len(), 1, "{text}");
    assert!(warned[0].contains("gamma"), "{text}");
    assert!(warned[0].contains("tenant_chain_unjudged"), "{text}");
    assert!(!text.contains("ERROR"), "{text}");
    assert_eq!(pass(), "", "said once");
}

/// An import record that is gone needs the tenant's own keys to be judged. A record of the
/// server's in that chain is refused for good while they cannot be read, and with an answer
/// that says to try again when they may be read later.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_record_before_which_the_keys_may_be_read_later_may_be_tried_again() {
    use crate::tenancy::imports::{finish_before_record, KeysUnread};
    let (_f, state, _) = gamma_served().await;
    prune_gamma(&state, true);
    let now = time::OffsetDateTime::now_utc();
    for retry in [true, false] {
        let unread = || {
            let why = "not read".to_owned();
            Err(KeysUnread { why, retry })
        };
        let no = finish_before_record(&state, &gamma(), &unread, now).expect_err("not judged");
        assert_eq!((no.code, no.retry), ("tenant_chain_unjudged", retry));
    }
    let keys = state.tenants().keyring()["gamma"].keys().unwrap();
    let own = || Ok(keys.checkpoint_keys.clone());
    finish_before_record(&state, &gamma(), &own, now).expect("judged under its keys");
}

/// A retire that needs the tenant's own keys to judge its import, with the keys in Vault:
/// `503` while Vault does not serve them, or a node of it cannot serve yet, and `500` for what
/// Vault refuses until someone changes it. Nothing is written in the chain either way.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retire_says_to_try_again_only_when_vault_may_answer_later() {
    use crate::tenancy::names_tests::{Reply, Transit};
    let (f, state, source) = gamma_served().await;
    prune_gamma(&state, true);
    let file = f.root.join("tenants/gamma/tenant.toml");
    std::fs::write(file, "enabled = false\n").unwrap();
    drop(state);
    let mut state = tokio::task::block_in_place(|| f.start()).unwrap();
    let transit = Transit::start();
    let mut pinned = f.config.clone();
    pin_as_stored(&mut pinned, f.markers());
    let config = transit.config(&pinned, &f.root, "gamma", &source.key_id());
    let vault = crate::tenancy::Tenancy::from_config(&config).unwrap();
    state.set_tenancy_for_tests(vault.unwrap());
    let state = std::sync::Arc::new(state);
    let rows = chain_rows(&f, "gamma");
    let later = [503, 429, 412, 472, 473].map(|answer| (answer, 503));
    let refused = [403, 404].map(|answer| (answer, 500));
    for (answer, status) in later.into_iter().chain(refused) {
        let said = Reply::Text(answer, "{}".to_owned());
        transit.say(said.clone(), said);
        let refused = crate::tenancy::names::retire(
            axum::extract::State(std::sync::Arc::clone(&state)),
            axum::extract::Path("gamma".to_owned()),
            axum::Extension(crate::operators::AdminIdentity::legacy()),
            crate::routes::extract::Body(axum::body::Bytes::from_static(
                br#"{"reason": "the contract ended", "accept_unsigned": true}"#,
            )),
        )
        .await
        .expect_err("not judged");
        assert_eq!(refused.stable_code(), "admin_action_not_audited");
        assert_eq!(refused.status.as_u16(), status, "Vault answers {answer}");
        assert_eq!(chain_rows(&f, "gamma"), rows);
    }
}

/// A confirmed reuse of a retired name whose old chain's import cannot be read now is refused
/// for that directory only, with a code and a text that say the next tenants reload tries
/// again; that one, with the import readable, serves the name. One whose import marker is not
/// the one the config pins is refused as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reuse_whose_import_cannot_be_read_is_done_by_a_later_reload() {
    let (mut f, state, _) = gamma_served().await;
    // A checkpoint of its own, which proves its key at the reuse.
    let now = time::OffsetDateTime::now_utc();
    let audit = state.unscoped_audit();
    assert!(audit.chain_checkpoint_signed(&gamma(), now).unwrap().seq > 4);
    let file = f.root.join("tenants/gamma/tenant.toml");
    let enabled = std::fs::read_to_string(&file).unwrap();
    std::fs::write(&file, "enabled = false\n").unwrap();
    reload_tenants(&state).await;
    let _answer = crate::tenancy::names::retire(
        axum::extract::State(std::sync::Arc::clone(&state)),
        axum::extract::Path("gamma".to_owned()),
        axum::Extension(crate::operators::AdminIdentity::legacy()),
        crate::routes::extract::Body(axum::body::Bytes::from_static(
            br#"{"reason": "the contract ended", "accept_unsigned": true}"#,
        )),
    )
    .await
    .expect("the retire");
    drop(state);
    std::fs::write(&file, enabled).unwrap();
    let last_error = |s: &AppState| s.tenants().others().entries["gamma"].last_error.clone();
    let state = tokio::task::block_in_place(|| f.start()).unwrap();
    let why = last_error(&state).expect("a retired name");
    drop(state);
    let at = why.find("confirm = \"").expect(&why) + "confirm = \"".len();
    let reuse = crate::config::ReuseName {
        name: "gamma".into(),
        confirm: why[at..at + 64].to_owned(),
    };
    f.config.tenancy.as_mut().unwrap().reuse_names = vec![reuse];
    let state = std::sync::Arc::new(tokio::task::block_in_place(|| f.start()).unwrap());
    let c = rusqlite::Connection::open(f.db()).unwrap();
    let text = |sql: &str| c.query_row(sql, [], |r| r.get::<_, String>(0)).unwrap();
    // Another marker in its place, that agrees with the chain and its records.
    let marker = text("SELECT value FROM audit_meta WHERE key = 'tenant_import:gamma'");
    let rows = chain_rows(&f, "gamma");
    with_triggers_off(&f.db(), "audit_meta", ANOTHER_MARKER);
    reload_tenants(&state).await;
    let why = last_error(&state).expect("another marker than the one pinned");
    assert!(why.contains("tenant_import_mismatch"), "{why}");
    assert_eq!(chain_rows(&f, "gamma"), rows, "nothing is written in it");
    assert!(state.tenants().routable(&gamma()).is_none());
    let back = format!(
        "UPDATE audit_meta SET value = '{}' WHERE key = 'tenant_import:gamma'",
        marker.replace('\'', "''")
    );
    with_triggers_off(&f.db(), "audit_meta", &back);

    let record = text("SELECT record_json FROM tenant_audit WHERE tenant = 'gamma' AND seq = 5");
    let (code, table, spoil) = SPOILED[2];
    with_triggers_off(&f.db(), table, spoil);
    let rows = chain_rows(&f, "gamma");
    reload_tenants(&state).await;
    let why = last_error(&state).expect("its import cannot be read");
    assert!(why.contains(code), "{why}");
    assert!(why.contains("the next tenants reload tries again"), "{why}");
    assert_eq!(chain_rows(&f, "gamma"), rows, "nothing is written in it");
    assert!(state.tenants().routable(&gamma()).is_none());
    let quoted = record.replace('\'', "''");
    let back = format!(
        "UPDATE tenant_audit SET record_json = '{quoted}' WHERE tenant = 'gamma' AND seq = 5"
    );
    with_triggers_off(&f.db(), table, &back);
    reload_tenants(&state).await;
    assert_eq!(last_error(&state), None);
    still_served(&state, "the import reads again");
}

/// A retire that cannot judge the import because the tenant's key file is broken is refused
/// for good: the same request does no better.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retire_with_a_broken_key_file_is_not_to_be_tried_again() {
    let (f, state, _) = gamma_served().await;
    prune_gamma(&state, true);
    let file = f.root.join("tenants/gamma/tenant.toml");
    std::fs::write(file, "enabled = false\n").unwrap();
    reload_tenants(&state).await;
    std::fs::write(f.root.join("keys/gamma/signing.pem"), "no key").unwrap();
    let rows = chain_rows(&f, "gamma");
    let refused = crate::tenancy::names::retire(
        axum::extract::State(std::sync::Arc::clone(&state)),
        axum::extract::Path("gamma".to_owned()),
        axum::Extension(crate::operators::AdminIdentity::legacy()),
        crate::routes::extract::Body(axum::body::Bytes::from_static(
            br#"{"reason": "the contract ended", "accept_unsigned": true}"#,
        )),
    )
    .await
    .expect_err("nothing vouches for the import");
    assert_eq!(refused.status.as_u16(), 500, "{refused:?}");
    assert_eq!(chain_rows(&f, "gamma"), rows);
}

/// So is one whose record is still there, under an anchor stored by a prune that has deleted
/// nothing: whether it verifies cannot be told. With no anchor over the record nothing hangs on
/// the keys, and the retire goes on without them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retire_with_a_broken_key_file_goes_on_only_with_no_anchor_over_the_import_record() {
    for anchored in [true, false] {
        let (f, state, _) = gamma_served().await;
        if anchored {
            prune_gamma(&state, false);
        }
        assert!(import_row(&f));
        disable_gamma(&f, &state).await;
        std::fs::write(f.root.join("keys/gamma/signing.pem"), "no key").unwrap();
        let rows = chain_rows(&f, "gamma");
        match retire_gamma(&state).await {
            Err(refused) if anchored => {
                assert_eq!(refused.status.as_u16(), 500, "{refused:?}");
                assert_eq!(refused.stable_code(), "admin_action_not_audited");
                assert_eq!(chain_rows(&f, "gamma"), rows);
            }
            Ok(retired) if !anchored => {
                assert_eq!(retired["state"], "retired", "{retired}");
                assert_eq!(chain_rows(&f, "gamma"), rows + 1);
            }
            other => panic!("anchored: {anchored}: {other:?}"),
        }
    }
}

/// The server writes no record in the chain of a tenant whose newest anchor over its import
/// record its key files do not verify, from the moment the anchor is stored: a retire is
/// refused while the record's row is still there as it is once the row is deleted, and is made
/// with the key back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retire_under_a_newest_anchor_its_keys_do_not_verify_writes_nothing() {
    for delete in [false, true] {
        let (f, state, _) = gamma_served().await;
        prune_gamma(&state, delete);
        assert_eq!(import_row(&f), !delete);
        let old = replace_gammas_key(&f);
        disable_gamma(&f, &state).await;
        let rows = chain_rows(&f, "gamma");
        let refused = retire_gamma(&state).await.expect_err("the key is gone");
        assert_eq!(refused.status.as_u16(), 500, "{refused:?}");
        assert_eq!(refused.stable_code(), "admin_action_not_audited");
        assert_eq!(chain_rows(&f, "gamma"), rows, "deleted: {delete}");
        let retired = f.root.join("keys/gamma/previous");
        std::fs::create_dir(&retired).unwrap();
        std::fs::write(retired.join("old.pem"), old).unwrap();
        let answer = retire_gamma(&state).await.expect("the key is back");
        assert_eq!(answer["state"], "retired", "{answer}");
        assert_eq!(chain_rows(&f, "gamma"), rows + 1, "deleted: {delete}");
    }
}

/// gamma's directory says that it is disabled, and a tenants reload read it.
async fn disable_gamma(f: &Fixture, state: &std::sync::Arc<AppState>) {
    let file = f.root.join("tenants/gamma/tenant.toml");
    std::fs::write(file, "enabled = false\n").unwrap();
    reload_tenants(state).await;
}

/// Retire `gamma`, also when nothing of its own signed its chain: the source's signatures do not
/// count.
async fn retire_gamma(
    state: &std::sync::Arc<AppState>,
) -> Result<serde_json::Value, crate::error::ApiError> {
    let body = br#"{"reason": "the contract ended", "accept_unsigned": true}"#;
    retire_gamma_with(state, body).await
}

async fn retire_gamma_with(
    state: &std::sync::Arc<AppState>,
    body: &'static [u8],
) -> Result<serde_json::Value, crate::error::ApiError> {
    crate::tenancy::names::retire(
        axum::extract::State(std::sync::Arc::clone(state)),
        axum::extract::Path("gamma".to_owned()),
        axum::Extension(crate::operators::AdminIdentity::legacy()),
        crate::routes::extract::Body(axum::body::Bytes::from_static(body)),
    )
    .await
    .map(|j| j.0)
}

/// An import record that was pruned is vouched for by the prune's anchor, so by the key that
/// signed it. A keys reload that leaves that key out is refused and changes nothing, also with
/// the flags that drop a key; the tenant is retired only while its files hold the key; and a
/// start with files that lack it holds the tenant.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pruned_import_record_needs_the_key_that_signed_its_anchor() {
    let (f, state, _) = gamma_served().await;
    let audit = std::sync::Arc::clone(state.unscoped_audit());
    prune_gamma(&state, true);
    let old = std::fs::read_to_string(f.root.join("keys/gamma/signing.pem")).unwrap();
    reload_tenants(&state).await;
    assert_eq!(held(&state), None, "the anchor covers the record");

    // The old key left out, whatever flag is sent.
    rotate_gammas_key(&f);
    let previous = f.root.join("keys/gamma/previous/old.pem");
    std::fs::remove_file(&previous).unwrap();
    let signer = audit.chain_signer_kid(&gamma());
    for flags in [false, true] {
        anchors_key_refused(&state, flags).await;
        assert_eq!(audit.chain_signer_kid(&gamma()), signer);
    }
    // Kept among the retired keys, it is no hindrance.
    std::fs::write(&previous, &old).unwrap();
    reload_gammas_keys(&state).await.expect("the key is kept");
    assert_eq!(held(&state), None);

    // A start with files that lack it: nothing shows that the record was pruned.
    std::fs::remove_file(&previous).unwrap();
    drop((audit, state));
    let state = std::sync::Arc::new(tokio::task::block_in_place(|| f.start()).unwrap());
    not_served(&state, "tenant_import_mismatch", "a start");

    // A retire asks the same.
    let file = f.root.join("tenants/gamma").join("tenant.toml");
    std::fs::write(file, "enabled = false\n").unwrap();
    reload_tenants(&state).await;
    let retire = || {
        crate::tenancy::names::retire(
            axum::extract::State(std::sync::Arc::clone(&state)),
            axum::extract::Path("gamma".to_owned()),
            axum::Extension(crate::operators::AdminIdentity::legacy()),
            crate::routes::extract::Body(axum::body::Bytes::from_static(
                br#"{"reason": "the contract ended", "accept_unsigned": true}"#,
            )),
        )
    };
    let rows = chain_rows(&f, "gamma");
    let refused = retire().await.expect_err("nothing vouches for the import");
    assert_eq!(refused.stable_code(), "admin_action_not_audited");
    assert_eq!(chain_rows(&f, "gamma"), rows);
    std::fs::write(&previous, &old).unwrap();
    let retired = retire().await.expect("the key is back").0;
    assert_eq!(retired["state"], "retired", "{retired}");
}

/// While a takeover holds its records back, the step that writes an import's records before
/// another record of the server's writes nothing.
#[test]
fn no_import_record_is_written_while_a_takeover_holds() {
    let (f, _) = Fixture::new().pending();
    drop(f.start().unwrap());
    let source = attenuo_token::Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    imported_by_hand(&f, &source, |_| {});
    let state = f.start().unwrap();
    let asked = std::cell::Cell::new(0);
    let unread = || {
        asked.set(asked.get() + 1);
        let why = "not read".to_owned();
        Err(crate::tenancy::imports::KeysUnread { why, retry: false })
    };
    let before = || {
        assert_eq!(
            crate::tenancy::imports::finish_before_record(&state, &gamma(), &unread, state.now()),
            Ok(())
        );
        import_records(&**state.unscoped_audit())
    };
    let takeover = crate::cluster::Scope::Takeover {
        term: 1,
        epoch: 1,
        attempt: 1,
    };
    crate::cluster::Scope::run(Some(takeover), || {
        crate::cluster_status::begin_holding(&state);
        assert_eq!(before(), (0, 0));
        assert_eq!(asked.get(), 0, "the keys are not asked for");
        crate::cluster_status::end_holding(&state);
    });
    assert_eq!(before(), (1, 1));
}

/// The default tenant's keys reload is refused a key of the platform key a takeover read and
/// has not put on the platform chain yet.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_default_tenant_is_refused_the_platform_key_a_takeover_read() {
    let (f, _) = Fixture::new().pending();
    let mut state = tokio::task::block_in_place(|| f.start()).unwrap();
    let path = f.root.join("attenuo.toml");
    std::fs::write(
        &path,
        format!(
            "[server]\nlisten = \"127.0.0.1:0\"\npublic_url = \"https://attenuo.example\"\n\
             [issuer]\nissuer = \"https://attenuo.example\"\n\
             private_key_pem_path = {:?}\n",
            f.root.join("issuer.pem").display().to_string()
        ),
    )
    .unwrap();
    state.config_path = Some(path);
    let state = std::sync::Arc::new(state);
    let next = f.new_key_pem();
    let config = crate::state::issuer_config(&f.config).unwrap();
    let kid = attenuo_token::Issuer::from_pem(config, &next)
        .unwrap()
        .key_id();
    std::fs::write(f.root.join("issuer.pem"), &**next).unwrap();
    state.platform_chain().set_read([kid.clone()].into());
    let refused = crate::routes::keys::reload_keys(
        axum::extract::State(std::sync::Arc::clone(&state)),
        crate::tenant::TenantCtx::of(std::sync::Arc::clone(state.tenants().default_tenant())),
        axum::Extension(crate::operators::AdminIdentity::legacy()),
        crate::routes::extract::Body(axum::body::Bytes::from_static(
            br#"{"allow_drop_current": true, "allow_drop_audit_key": true, "allow_mismatch": true}"#,
        )),
    )
    .await
    .expect_err("the platform's key");
    assert_eq!(refused.code, "tenant_key_shared", "{refused:?}");
    assert!(refused.detail.contains(&kid), "{refused:?}");
}

/// A hold decided on keys checked before takes only those keys away: a tenant given other keys
/// since, by a reload that checked them, keeps them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hold_takes_only_the_keys_that_were_checked() {
    let (f, state, _) = gamma_served().await;
    let refused = || {
        let entry = state.tenants().tenant_keys("gamma").unwrap();
        let keys = entry.keys().unwrap_or_else(|e| panic!("{e}"));
        let why = crate::tenancy::imports::own_source_key();
        [(
            "gamma".to_owned(),
            crate::tenancy::imports::Refused { keys, why },
        )]
        .into()
    };
    let before = refused();
    std::fs::write(f.root.join("keys/gamma/signing.pem"), &**f.new_key_pem()).unwrap();
    crate::tenancy::key_reload::reload_tenant_keys(
        &state,
        "gamma",
        crate::operators::AdminIdentity::legacy(),
        serde_json::from_str(r#"{"allow_drop_current": true, "allow_drop_audit_key": true}"#)
            .unwrap(),
    )
    .await
    .unwrap();
    let mut next = (*state.tenants().keyring()).clone();
    assert!(crate::tenancy::imports::hold_in(&mut next, before).is_empty());
    assert!(next["gamma"].keys().is_ok());
    let held = crate::tenancy::imports::hold_in(&mut next, refused());
    assert_eq!(held, ["gamma"]);
    assert!(next["gamma"].keys().is_err());
}

/// A tenants reload finds a served tenant's key among the keys of another tenant's import, whose
/// marker was not the one pinned when the tenant got its key and is now: the tenant is held.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenants_reload_holds_a_served_tenant_whose_key_an_import_brings() {
    let (mut f, _) = Fixture::new().pending();
    drop(tokio::task::block_in_place(|| f.start()).unwrap());
    let source = attenuo_token::Issuer::generate(crate::state::issuer_config(&f.config).unwrap());
    let marker = imported_by_hand(&f, &source, |_| {});
    pin(&mut f, "gamma", &marker);
    with_triggers_off(&f.db(), "audit_meta", ANOTHER_MARKER);
    tenant_with_key(&f, "zeta", &source.private_key_pem());
    let state = std::sync::Arc::new(tokio::task::block_in_place(|| f.start()).unwrap());
    let zeta = TenantId::parse("zeta").unwrap();
    assert!(state.tenants().routable(&zeta).is_some());
    let back = format!(
        "UPDATE audit_meta SET value = '{}' WHERE key = 'tenant_import:gamma'",
        marker.to_text()
    );
    with_triggers_off(&f.db(), "audit_meta", &back);
    reload_tenants(&state).await;
    let entry = state.tenants().tenant_keys("zeta").unwrap();
    let Err(why) = entry.keys() else {
        panic!("zeta is held");
    };
    assert_eq!(why.code(), "tenant_key_shared", "{why}");
    assert!(state.tenants().routable(&zeta).is_none());
    assert_eq!(state.unscoped_audit().chain_signer_kid(&zeta), None);
}

/// What a store holds after a start, without what differs from one server to the next (ids,
/// times, hashes and signatures): how many rows each table has, and the seq, tool, decision
/// and reason of each record of the default chain.
fn store_holds(db: &std::path::Path) -> (std::collections::BTreeMap<String, i64>, Vec<String>) {
    let conn = rusqlite::Connection::open(db).unwrap();
    let mut names = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
        .unwrap();
    let rows = names
        .query_map([], |r| r.get::<_, String>(0))
        .unwrap()
        .map(|name| {
            let name = name.unwrap();
            let n = conn
                .query_row(&format!("SELECT count(*) FROM \"{name}\""), [], |r| {
                    r.get(0)
                })
                .unwrap();
            (name, n)
        })
        .collect();
    let records = SqliteAudit::open(db)
        .unwrap()
        .range(1, 1000)
        .unwrap()
        .iter()
        .map(|e| {
            format!(
                "{} {} {:?} {}",
                e.seq, e.record.tool, e.record.decision, e.record.reason
            )
        })
        .collect();
    (rows, records)
}

/// The names of the series `state` writes, in order.
fn series(state: &AppState) -> Vec<String> {
    state
        .metrics
        .render()
        .lines()
        .filter_map(|l| l.strip_prefix("# TYPE "))
        .map(ToOwned::to_owned)
        .collect()
}

/// The answer to `GET path` without a credential.
async fn probe(app: axum::Router, path: &str) -> (u16, serde_json::Value) {
    use tower::ServiceExt as _;
    let req = axum::http::Request::builder()
        .uri(path)
        .body(axum::body::Body::empty())
        .unwrap();
    let res = app.oneshot(req).await.unwrap();
    let status = res.status().as_u16();
    let bytes = axum::body::to_bytes(res.into_body(), 1 << 20)
        .await
        .unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

/// A server without tenancy on a store never enabled for it is the server it was before the
/// rules ran on every start: held against a start with no rules at all, at the first start on
/// a new file and at the next one, it writes the same rows and records, has the same metric
/// series and answers `/readyz` the same.
#[tokio::test]
async fn a_server_without_tenancy_on_a_store_never_enabled_is_as_before() {
    let f = Fixture::new();
    let [mut now, _] = f.tenancy_off();
    let token = format!("as-before-admin-{}", "pass".repeat(6));
    now.admin.token = Some(token.clone());
    let policies = f.root.join("default.cedar");
    std::fs::write(&policies, "permit (principal, action, resource);\n").unwrap();
    now.policy.policies_path = Some(policies);
    let mut before = now.clone();
    now.audit.sqlite_path = f.root.join("store/now.db").to_string_lossy().into_owned();
    before.audit.sqlite_path = f
        .root
        .join("store/before.db")
        .to_string_lossy()
        .into_owned();
    for start in ["the first start", "the next start"] {
        let with_rules = AppState::from_config(&now).unwrap();
        let without = AppState::from_config_without_store_rules_for_tests(&before).unwrap();
        assert!(with_rules.store_rules().is_some_and(|r| !r.tenancy_on));
        assert!(without.store_rules().is_none());
        assert!(with_rules.platform_records().is_none());
        let mut seen = Vec::new();
        for (state, config) in [(with_rules, &now), (without, &before)] {
            let state = std::sync::Arc::new(state);
            crate::takeover::install(&state);
            let app = crate::router(
                std::sync::Arc::clone(&state),
                config.upstreams.clone(),
                config,
            );
            let ready = probe(app.clone(), "/readyz").await;
            // An admin action, which records.
            let reload = axum::http::Request::builder()
                .method("POST")
                .uri("/admin/policies/reload")
                .header("authorization", format!("Bearer {token}"))
                .body(axum::body::Body::empty())
                .unwrap();
            let done = tower::ServiceExt::oneshot(app, reload).await.unwrap();
            assert_eq!(done.status(), 200, "{start}");
            seen.push((
                store_holds(std::path::Path::new(&config.audit.sqlite_path)),
                series(&state),
                ready,
            ));
        }
        let (rules, none) = (&seen[0], &seen[1]);
        assert_eq!(rules.0, none.0, "{start}: the store");
        assert!(!rules.0 .1.is_empty(), "{start}: the action is recorded");
        assert_eq!(rules.1, none.1, "{start}: the metrics");
        assert_eq!(rules.2, none.2, "{start}: /readyz");
        // Fenced, and not ready yet, right after the restart: both of them.
        let fenced = rules.2 .1["checks"].get("dpop_restart_fence").is_some();
        assert_eq!(rules.2 .0, if fenced { 503 } else { 200 }, "{start}");
        assert!(rules.2 .1["checks"].get("platform_chain").is_none());
        assert!(!rules.1.iter().any(|s| s.contains("tenancy_store_state")));
    }
    assert!(!f.key_file().exists(), "no platform key is read or made");
}

/// The rules fail closed: a store whose schema has the tables of the tenants' chains, and
/// which does not answer their read, is not taken for one never enabled for tenancy. Nothing
/// is written.
#[test]
fn a_store_whose_tenancy_cannot_be_read_refuses_the_start() {
    for table in ["chain_meta", "tenant_audit", "tenant_audit_anchors"] {
        let f = Fixture::new();
        let [off, _] = f.tenancy_off();
        drop(AppState::from_config(&off).unwrap());
        rusqlite::Connection::open(f.db())
            .unwrap()
            .execute_batch(&format!("ALTER TABLE {table} RENAME TO {table}_gone"))
            .unwrap();
        let e = refused_with(AppState::from_config(&off), table);
        assert!(!e.contains(TENANCY_REQUIRED_BY_STORE), "{e}");
    }
}

/// What the config alone can get wrong with tenancy on is refused before the store opens: the
/// marked store stays byte for byte as the command left it, with no file beside it, and no
/// key of a tenant or of the platform is made. The same config without the fault starts.
#[test]
fn a_config_fault_leaves_a_pending_store_as_it_was() {
    type Fault = fn(&mut Config, &std::path::Path);
    let faults: [(&str, &str, Fault); 6] = [
        (
            "a user key claim that no token carries",
            "[[idps]] `https://idp.test`: user_key_claim = \"oid\" needs \"oid\"",
            |c, _| {
                c.idps.push(
                    serde_json::from_value(serde_json::json!({
                        "issuer": "https://idp.test", "user_key_claim": "oid"
                    }))
                    .unwrap(),
                );
            },
        ),
        (
            "an operator with no scope",
            "[[admin.operators]] with tenancy on",
            |c, _| {
                c.admin.operators.push(crate::config::AdminOperator {
                    name: "ops".into(),
                    token_sha256: crate::operators::token_sha256_hex("ops-op-pass"),
                    role: crate::operators::AdminRole::Admin,
                    expires_at: None,
                    scope: None,
                    tenant: None,
                });
            },
        ),
        ("a guard that is not there", "guard_policies", |c, root| {
            c.tenancy.as_mut().unwrap().guard_policies = Some(root.join("no-guard.cedar"));
        }),
        (
            "a default set over the policy bound",
            "the default tenant's policies with tenancy on",
            |c, root| {
                let file = root.join("default.cedar");
                std::fs::write(
                    &file,
                    "@id(\"own\")\npermit (principal, action, resource);\n",
                )
                .unwrap();
                c.policy.policies_path = Some(file);
                c.tenancy.as_mut().unwrap().max_policy_bytes = 8;
            },
        ),
        (
            "a default set with an id kept for the guard",
            "the default tenant's policies with tenancy on",
            |c, root| {
                let own = root.join("default.cedar");
                std::fs::write(
                    &own,
                    "@id(\"platform:one\")\npermit (principal, action, resource);\n",
                )
                .unwrap();
                c.policy.policies_path = Some(own);
            },
        ),
        (
            "a tenants directory that is not there",
            "no-tenants",
            |c, root| {
                c.tenancy.as_mut().unwrap().directory = Some(root.join("no-tenants"));
            },
        ),
    ];
    let (f, _) = Fixture::new().pending();
    // A tenant whose key the start would make.
    let acme = f.root.join("tenants/acme");
    std::fs::create_dir(&acme).unwrap();
    std::fs::write(acme.join(crate::tenancy::spec::TENANT_FILE), "").unwrap();
    let files = |dir: &str| -> Vec<(std::ffi::OsString, Vec<u8>)> {
        let mut all: Vec<_> = std::fs::read_dir(f.root.join(dir))
            .unwrap()
            .map(|e| {
                let e = e.unwrap();
                let bytes = std::fs::read(e.path()).unwrap_or_default();
                (e.file_name(), bytes)
            })
            .collect();
        all.sort();
        all
    };
    let before = files("store");
    for (what, says, fault) in faults {
        let mut config = f.config.clone();
        fault(&mut config, &f.root);
        let e = AppState::from_config(&config)
            .err()
            .unwrap_or_else(|| panic!("{what}: started"));
        let e = format!("{e:#}");
        assert!(e.contains(says), "{what}: {e}");
        assert!(files("store") == before, "{what}: the store changed");
        assert!(files("keys").is_empty(), "{what}: a key was made");
    }
    drop(f.start().unwrap());
    assert_eq!(f.written().0, "enabled");
    assert!(f.key_file().exists());
}

/// A store put back from a backup made before the command, with no sink to say what was lost,
/// is a store never enabled for tenancy: a server without tenancy starts on it, and one with
/// tenancy refuses it until the command ran again. Nothing of the platform chain survives, and
/// the platform key made for the lost chain is not touched. (With a sink the start finds the
/// lost records on Postgres: `tenancy::cluster_tests`. A SQLite store asks no reference.)
#[test]
fn restoring_a_pre_enable_backup_without_a_sink_is_a_store_not_enabled() {
    let mut f = Fixture::new();
    let [off, _] = f.tenancy_off();
    drop(AppState::from_config(&off).unwrap());
    let backup = f.root.join("backup.db");
    std::fs::copy(f.db(), &backup).unwrap();
    pending_sqlite_for_tests(&mut f.config, &f.root.join("store"));
    drop(f.start().unwrap());
    assert_eq!(f.written().0, "enabled");
    let key = std::fs::read(f.key_file()).unwrap();
    refused_with(AppState::from_config(&off), TENANCY_REQUIRED_BY_STORE);

    for beside in ["audit.db-wal", "audit.db-shm"] {
        let _ = std::fs::remove_file(f.root.join("store").join(beside));
    }
    std::fs::copy(&backup, f.db()).unwrap();
    refused_with(f.start(), TENANCY_STORE_NOT_ENABLED);
    assert_eq!(f.written(), ("not_enabled", None, 0, 0));
    let state = AppState::from_config(&off).expect("a server without tenancy starts");
    assert!(state.platform_records().is_none());
    drop(state);
    assert_eq!(f.written(), ("not_enabled", None, 0, 0));
    assert_eq!(std::fs::read(f.key_file()).unwrap(), key);
}

/// With tenancy on, `/readyz` shows the platform chain and the metrics the store's state:
/// `ok` and `2` once the start finished the step; `error` and `503` while the chain's head
/// cannot be read, or its read does not answer in time, and `ok` again after.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn readyz_and_the_metrics_show_the_platform_chain() {
    let (f, _) = Fixture::new().pending();
    let state = std::sync::Arc::new(f.start().unwrap());
    let app = crate::router(std::sync::Arc::clone(&state), Vec::new(), &f.config);
    let gauge = || {
        state
            .metrics
            .render()
            .lines()
            .find(|l| l.starts_with("attenuo_tenancy_store_state "))
            .map(ToOwned::to_owned)
    };
    assert_eq!(gauge().as_deref(), Some("attenuo_tenancy_store_state 2"));
    let (status, body) = probe(app.clone(), "/readyz").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["checks"]["platform_chain"], "ok", "{body}");

    let tenancy = state.tenancy().unwrap();
    *tenancy.before_head_read.lock().unwrap() = Some(std::sync::Arc::new(|chain: &str| {
        assert_eq!(chain, "platform");
        Err("the store is closed".into())
    }));
    let (status, body) = probe(app.clone(), "/readyz").await;
    assert_eq!(status, 503, "{body}");
    assert_eq!(body["ready"], false, "{body}");
    assert_eq!(body["checks"]["platform_chain"], "error", "{body}");
    // The store's own error stays in the log.
    assert!(!body.to_string().contains("closed"), "{body}");

    // A read that stalls: bounded, and not started again while it lasts.
    let (release, released) = std::sync::mpsc::channel::<()>();
    let released = std::sync::Mutex::new(released);
    *tenancy.head_read_timeout.lock().unwrap() = Some(std::time::Duration::from_millis(100));
    *tenancy.before_head_read.lock().unwrap() = Some(std::sync::Arc::new(move |_: &str| {
        let _ = released.lock().unwrap().recv();
        Ok(())
    }));
    for _ in 0..2 {
        let (status, body) = probe(app.clone(), "/readyz").await;
        assert_eq!(status, 503, "{body}");
        assert_eq!(body["checks"]["platform_chain"], "error", "{body}");
    }
    assert_eq!(tenancy.head_reads.lock().unwrap().len(), 1);
    *tenancy.before_head_read.lock().unwrap() = None;
    *tenancy.head_read_timeout.lock().unwrap() = None;
    release.send(()).unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    while !tenancy.head_reads.lock().unwrap().is_empty() {
        assert!(std::time::Instant::now() < deadline, "the read did not end");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    let (status, body) = probe(app, "/readyz").await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(body["checks"]["platform_chain"], "ok", "{body}");
}
