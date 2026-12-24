//! Each start rule, broken and kept, and the one in force through a server's own start. On
//! Postgres that is in `tests/cluster_postgres.rs`.

use std::path::Path;

use attenuo_audit::{
    AuditError, EncryptionRow, EncryptionState, KeyRowsIn as _, SetValuesSealed as _,
    SqliteLeaseStore,
};
use attenuo_core::TenantId;
use attenuo_kms::process::Dumpable;
use time::OffsetDateTime;

use super::start::*;
use crate::config::EncryptionSection;
use crate::{AppState, Config};

#[track_caller]
fn refused(result: anyhow::Result<()>, words: &[&str]) {
    let e = format!("{:#}", result.expect_err("refused"));
    for w in words {
        assert!(e.contains(w), "{w}: {e}");
    }
}

fn section(key: &Path) -> EncryptionSection {
    toml::from_str(&format!("backend = \"file\"\nkey_path = {key:?}")).unwrap()
}

#[test]
fn a_config_without_the_section_is_judged_by_the_stores_rows() {
    without_encryption(None).unwrap();
    let row = EncryptionRow {
        table: "encryption_keys",
        tenant: "acme".into(),
    };
    refused(
        without_encryption(Some(&row)),
        &["tenant `acme`", "`encryption_keys`", "section back"],
    );
}

/// The rule in force: through a server's own start, over its own database file.
#[tokio::test]
async fn a_server_without_encryption_refuses_a_sealed_store() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("attenuo.sqlite");
    let mut cfg = Config::default();
    cfg.issuer.private_key_pem_path = Some(dir.path().join("keys/issuer.pem"));
    cfg.audit.sqlite_path = path.to_string_lossy().into_owned();
    cfg.dev.allow_root_mint = true;
    // A new store and one that was used start.
    for _ in 0..2 {
        drop(AppState::from_config(&cfg).unwrap());
    }
    let sealed = |t: &TenantId| {
        let store = SqliteLeaseStore::open(&path).unwrap();
        let at = Some(OffsetDateTime::UNIX_EPOCH);
        store.set_values_sealed_at_for_tests(t, at).unwrap();
        assert!(store.values_sealed_at(t).unwrap().is_some());
    };
    let start = || AppState::from_config(&cfg).map(|_| ());
    sealed(&TenantId::parse("acme").unwrap());
    // Twice: a refused start releases the file, and leaves it as it was.
    for _ in 0..2 {
        refused(start(), &["tenant `acme`", "[encryption] section"]);
    }
    sealed(&TenantId::default_tenant());
    refused(start(), &["tenant `acme`"]);
    // The section itself is still refused, over any store.
    cfg.encryption = Some(section(Path::new("/keys/kek.b64")));
    refused(
        AppState::from_config(&cfg).map(|_| ()),
        &["[encryption] is not accepted yet"],
    );
}

#[test]
fn encryption_and_tenancy_exclude_each_other() {
    let mut cfg = Config::default();
    tenancy_is_off(&cfg).unwrap();
    cfg.tenancy = Some(toml::from_str("enabled = false").unwrap());
    tenancy_is_off(&cfg).unwrap();
    cfg.tenancy = Some(toml::from_str("enabled = true").unwrap());
    refused(tenancy_is_off(&cfg), &["[encryption]", "[tenancy]"]);
}

/// At a start and, through [`check_config`], beside every other rule about the config.
#[test]
fn encryption_and_console_scim_exclude_each_other() {
    let mut cfg = Config::default();
    console_scim_is_off(&cfg).unwrap();
    cfg.admin_ui.scim = Some(scim_section());
    let of = section(Path::new("/keys/kek.b64"));
    for r in [console_scim_is_off(&cfg), check_config(&cfg, &of, None)] {
        refused(r, &["[encryption]", "[admin_ui.scim]", "not stored sealed"]);
    }
}

/// `[admin_ui.scim]` with what it requires.
fn scim_section() -> crate::config::ConsoleScimSection {
    let digest = "0".repeat(64);
    toml::from_str(&format!(
        "listen = \"127.0.0.1:9104\"\nname = \"corp-idp\"\njoin_claim = \"sub\"\n\
         unknown_accounts = \"refuse\"\ntokens = [{{ token_sha256 = \"{digest}\" }}]\n"
    ))
    .unwrap()
}

#[test]
fn a_store_with_console_accounts_is_refused() {
    no_console_accounts(None).unwrap();
    refused(
        no_console_accounts(Some("console_groups")),
        &["`console_groups`", "[encryption]"],
    );
}

#[test]
fn a_process_that_may_be_dumped_is_refused() {
    assert!(judge_dumpable(Ok(Dumpable::Marked)).unwrap());
    assert!(!judge_dumpable(Ok(Dumpable::Unsupported)).unwrap());
    let e = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
    refused(judge_dumpable(Err(e)).map(|_| ()), &["not dumpable"]);
}

#[test]
fn a_store_that_was_not_enabled_is_refused() {
    use EncryptionState::*;
    was_enabled(Enabled).unwrap();
    let command = "`attenuo store enable-encryption`";
    refused(was_enabled(NotEnabled), &["never turned on", command]);
    refused(was_enabled(Unfinished), &["did not end", command]);
    was_not_begun(NotEnabled).unwrap();
    for state in [Unfinished, Enabled] {
        refused(was_not_begun(state), &["began", "[encryption] section"]);
    }
}

/// The one call about the config asks every rule of it.
#[test]
fn every_rule_of_the_config_is_asked() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("db/attenuo.sqlite");
    let good = section(&dir.path().join("keys/kek.b64"));
    let cfg = Config::default();
    check_config(&cfg, &good, Some(&db)).unwrap();
    let mut bad = good.clone();
    bad.key_path = None;
    refused(check_config(&cfg, &bad, Some(&db)), &["key_path"]);
    let beside = section(&dir.path().join("db/kek.b64"));
    refused(check_config(&cfg, &beside, Some(&db)), &["directory of"]);
    // A store in memory or on Postgres has no directory.
    check_config(&cfg, &beside, None).unwrap();
    let mut tenants = cfg.clone();
    tenants.tenancy = Some(toml::from_str("enabled = true").unwrap());
    refused(check_config(&tenants, &good, Some(&db)), &["[tenancy]"]);
}

/// A store that answers as told.
#[derive(Clone)]
struct Says {
    row: Option<EncryptionRow>,
    state: EncryptionState,
    accounts: Option<&'static str>,
}

impl StoreAnswers for Says {
    fn sealed_row(&self) -> Result<Option<EncryptionRow>, AuditError> {
        Ok(self.row.clone())
    }
    fn state(&self) -> Result<EncryptionState, AuditError> {
        Ok(self.state)
    }
    fn console_accounts(&self) -> Result<Option<&'static str>, AuditError> {
        Ok(self.accounts)
    }
}

/// The one call about the store asks every rule of it: with the section, and without.
#[test]
fn every_rule_of_the_store_is_asked() {
    let place = "every_rule_of_the_store_is_asked";
    let clear = Says {
        row: None,
        state: EncryptionState::NotEnabled,
        accounts: Some("console_accounts"),
    };
    check_store(false, place, &clear).unwrap();
    refused(check_store(true, place, &clear), &["`console_accounts`"]);
    let never = Says {
        accounts: None,
        ..clear.clone()
    };
    refused(check_store(true, place, &never), &["never turned on"]);
    let begun = Says {
        state: EncryptionState::Unfinished,
        ..never.clone()
    };
    refused(check_store(true, place, &begun), &["did not end"]);
    let sealed = Says {
        state: EncryptionState::Enabled,
        row: Some(EncryptionRow {
            table: "encryption_keys",
            tenant: "default".into(),
        }),
        ..never
    };
    check_store(true, place, &sealed).unwrap();
    refused(check_store(false, place, &sealed), &["`encryption_keys`"]);
    // A build that does not read sealed records does not ask: such a store never opens there.
    check_store(false, place, &begun).unwrap();
    attenuo_audit::read_as_sealed_build_for_tests(place);
    refused(check_store(false, place, &begun), &["began"]);
    check_store(false, place, &clear).unwrap();
}

#[cfg(unix)]
#[test]
fn the_key_file_is_kept_out_of_the_databases_directory() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().unwrap();
    let at = |p: &str| tmp.path().join(p);
    for dir in ["db/below", "real", "keys", "db-keys"] {
        std::fs::create_dir_all(at(dir)).unwrap();
    }
    for file in ["db/a.sqlite", "real/r.sqlite", "keys/kek", "db/k", "real/k"] {
        std::fs::write(at(file), "").unwrap();
    }
    // Links: to a key in the directory, to one that is not there yet, to the directory
    // itself, from the directory to a key elsewhere, and a database that is a link.
    symlink(at("db/k"), at("keys/to-db")).unwrap();
    symlink("../db/later", at("keys/to-later")).unwrap();
    symlink(at("db"), at("alias")).unwrap();
    symlink(at("keys/kek"), at("db/to-keys")).unwrap();
    symlink(at("real/r.sqlite"), at("db/l.sqlite")).unwrap();
    symlink("loop-b", at("keys/loop-a")).unwrap();
    symlink("loop-a", at("keys/loop-b")).unwrap();

    let judge = |key: &str, db: &str| key_is_apart(&at(key), &at(db));
    for key in [
        "keys/kek",
        "keys/later",
        "db-keys/kek",
        "nowhere/kek",
        "kek",
    ] {
        for db in ["db/a.sqlite", "alias/a.sqlite", "db/new.sqlite"] {
            judge(key, db).unwrap();
        }
    }
    for key in [
        "db/k",
        "db/later",
        "db/below/kek",
        "db/nowhere/kek",
        "keys/../db/k",
        "keys/to-db",
        "keys/to-later",
        "alias/k",
        "alias/nowhere/kek",
        "db/to-keys",
    ] {
        for db in ["db/a.sqlite", "alias/a.sqlite"] {
            refused(judge(key, db), &["key_path", "directory of the database"]);
        }
    }
    // The database's own files are where its link leads, and the link is in a directory too.
    judge("real/k", "db/a.sqlite").unwrap();
    refused(judge("real/k", "db/l.sqlite"), &["real"]);
    refused(judge("db/k", "db/l.sqlite"), &["key_path"]);
    // What cannot be resolved is not let through.
    refused(judge("keys/loop-a", "db/a.sqlite"), &["key_path"]);
    refused(judge("nowhere/../db/k", "db/a.sqlite"), &["key_path"]);
    // A path with no directory is in the working one.
    refused(
        key_is_apart(Path::new("kek"), Path::new("a.sqlite")),
        &["key_path"],
    );
}
