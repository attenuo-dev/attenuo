//! `store import --config` of a file that the step encrypted: what the config of the target's
//! servers gives the import. The checks of the keys come before the target is connected to, so
//! no Postgres is needed: an import whose checks passed fails at an address nobody listens on.

use std::ffi::OsString;

use attenuo_audit::postgres::{import_sqlite, ImportError, ImportOptions};
use attenuo_audit::CheckpointKeys;
use attenuo_kms::process::Dumpable;

use super::*;
use crate::cli::StoreImportArgs;
use crate::import_key::{kept_out_of_dumps, Accepts};
use crate::store_cmd::{import_options, postgres_config, NOT_AVAILABLE};

/// Port 9 of this host, which nobody listens on.
const NOWHERE: &str = "postgres://nobody@127.0.0.1:9/nowhere";
const STORE: &str =
    "[store]\nbackend = \"postgres\"\nurl = \"postgres://app@127.0.0.1:9/nowhere\"\n";
const YES: Accepts = |_| Ok(());

fn import_args(f: &File, config: Option<&Path>) -> StoreImportArgs {
    let db = f.db();
    let mut argv = vec!["attenuo", "store", "import", "--url", NOWHERE, "--dry-run"];
    argv.extend(["--jwks", "unused.json", "--from", db.to_str().unwrap()]);
    if let Some(config) = config {
        argv.extend(["--config", config.to_str().unwrap()]);
    }
    let Command::Store(StoreCmd::Import(args)) = Cli::try_parse_from(argv).unwrap().command else {
        panic!("another command");
    };
    args
}

fn env(vars: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
    let pair = |(k, v): &(&str, &str)| (k.into(), v.into());
    vars.iter().map(pair).collect()
}

/// What `args` ask of an import, and the warnings before it runs.
fn options(
    args: &StoreImportArgs,
    vars: &[(&str, &str)],
    accepts: Accepts,
) -> (Result<ImportOptions, ImportError>, Vec<String>) {
    let mut warnings = Vec::new();
    let options = import_options(args, env(vars), accepts, &mut |w| warnings.push(w));
    // A system without this mark says so for each config with a section.
    warnings.retain(|w| !w.contains("core dumps"));
    (options, warnings)
}

/// The import of `f` with `config`, as a build that reads sealed records.
fn import(f: &File, config: Option<&Path>) -> ImportError {
    let args = import_args(f, config);
    let (options, warnings) = options(&args, &[], YES);
    assert_eq!(warnings, [""; 0]);
    let keys = CheckpointKeys::from_jwks(&json!({"keys": []})).unwrap();
    let options = options.unwrap().reading_for_tests(3);
    import_sqlite(&args.from, &postgres_config(&args.pg), &keys, options).unwrap_err()
}

/// What `config` is refused with before the file is opened.
#[track_caller]
fn refused(f: &File, accepts: Accepts, code: &str, text: &str) {
    let args = import_args(f, Some(&f.keys.config()));
    let (Err(e), _) = options(&args, &[], accepts) else {
        panic!("{code}: not refused");
    };
    assert_eq!(e.code(), Some(code), "{e}");
    assert!(e.to_string().contains(text), "{e}");
}

/// The keys of the file are held to the key that the target's config names: the servers' own
/// key passes, another is refused, and so is a file with keys when no key is named.
#[test]
fn an_import_holds_the_files_keys_to_the_key_of_the_config() {
    let f = File::new();
    f.run(REAL);
    let config = f.keys.config();
    f.keys
        .write_config(&format!("{STORE}{}", f.keys.section(&f.keys.key())));
    let passed = import(&f, Some(&config));
    assert!(matches!(passed, ImportError::Failed(_)), "{passed}");

    f.keys.new_key();
    let other = import(&f, Some(&config));
    assert_eq!(other.code(), Some("key_not_unwrapped"), "{other}");

    let none = import(&f, None);
    assert_eq!(none.code(), Some("encryption_not_configured"), "{none}");
    f.keys.write_config(STORE);
    let none = import(&f, Some(&config));
    assert_eq!(none.code(), Some("encryption_not_configured"), "{none}");
}

/// This release refuses the section before it reads anything the section names, as a server
/// refuses to start with it.
#[test]
fn this_release_refuses_a_config_with_the_section() {
    let f = File::new();
    let missing = f.keys.section(Path::new("/nowhere/kek"));
    f.keys.write_config(&format!("{STORE}{missing}"));
    refused(
        &f,
        EncryptionSection::refuse_at_start,
        NOT_AVAILABLE,
        "[encryption] is not accepted yet",
    );
}

#[test]
fn a_config_that_does_not_do_is_refused_before_the_file_is_opened() {
    let f = File::new();
    let section = f.keys.section(&f.keys.key());
    f.keys.write_config(&section);
    refused(&f, YES, "config_invalid", "store is a SQLite file");
    f.keys
        .write_config(&format!("{STORE}{section}max_cached_keys = 1\n"));
    refused(&f, YES, "config_invalid", "max_cached_keys");
    // What a server with the section refuses at its start.
    for (more, with) in [
        ("[tenancy]\nenabled = true\n", "[tenancy] enabled = true"),
        (&console_scim(), "[admin_ui.scim]"),
    ] {
        f.keys.write_config(&format!("{STORE}{section}{more}"));
        let text = format!("[encryption] cannot be used with {with} yet");
        refused(&f, YES, "config_invalid", &text);
    }
    std::fs::remove_file(f.keys.key()).unwrap();
    f.keys.write_config(&format!("{STORE}{section}"));
    refused(&f, YES, "key_service", "key_path");
}

/// A config that does not read is refused by its line, without what stands there.
#[test]
fn a_refused_config_is_not_quoted() {
    let f = File::new();
    let word = format!("w{}", uuid::Uuid::new_v4().simple());
    f.keys.write_config(&format!("{STORE}password = {word}\n"));
    let args = import_args(&f, Some(&f.keys.config()));
    let (Err(e), _) = options(&args, &[], YES) else {
        panic!("not refused");
    };
    assert_eq!(e.code(), Some("config_invalid"), "{e}");
    assert!(!e.to_string().contains(&word), "{e}");
    assert!(e.to_string().contains("line 4"), "{e}");
}

/// A key service that does not answer is told before the file is opened, also for a file that
/// may hold no keys.
#[test]
fn a_key_service_that_does_not_answer_is_told_at_once() {
    let f = File::new();
    let token = f.keys.config().with_file_name("token");
    std::fs::copy(f.keys.key(), &token).unwrap();
    std::fs::set_permissions(&token, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    f.keys.write_config(&format!(
        "{STORE}[encryption]\nbackend = \"vault\"\n[encryption.vault]\n\
         address = \"http://127.0.0.1:9\"\nkey = \"kek\"\ntoken_path = {token:?}\n"
    ));
    refused(&f, YES, "key_service", "request failed");
}

/// The config is read as a server reads it, with the variables of the environment. Another
/// database or schema than the target's is told and stops nothing, and it is told too when the
/// key cannot be opened.
#[test]
fn the_config_is_read_with_the_environment_and_another_schema_is_told() {
    let f = File::new();
    f.keys.write_config(STORE);
    let args = import_args(&f, Some(&f.keys.config()));
    let schema = ("ATTENUO__STORE__SCHEMA", "other");
    let url = ("ATTENUO__STORE__URL", "postgres://app@127.0.0.1/nowhere");
    let told = |vars: &[(&str, &str)], want: &[&str]| {
        let (asked, warnings) = options(&args, vars, YES);
        assert_eq!(warnings.len(), want.len(), "{warnings:?}");
        for (w, want) in warnings.iter().zip(want) {
            assert!(w.contains(want) && !w.contains("app@"), "{w}");
        }
        asked.is_ok()
    };
    let (other_url, other_schema) = ("[store] url does not name", "[store] schema is other");
    assert!(told(&[], &[]));
    assert!(told(&[schema], &[other_schema]));
    assert!(told(&[url], &[other_url]));
    let missing = f.keys.section(Path::new("/nowhere/kek"));
    f.keys.write_config(&format!("{STORE}{missing}"));
    assert!(!told(&[schema, url], &[other_url, other_schema]));
}

/// A system that has no mark is told and stops nothing; one that refuses it stops the import.
#[test]
fn a_process_that_is_not_kept_out_of_core_dumps_is_told() {
    let mut told = Vec::new();
    let mut warn = |w| told.push(w);
    kept_out_of_dumps(Ok(Dumpable::Marked), &mut warn).unwrap();
    kept_out_of_dumps(Ok(Dumpable::Unsupported), &mut warn).unwrap();
    let e = kept_out_of_dumps(Err(std::io::Error::other("no")), &mut warn).unwrap_err();
    assert_eq!(e.code(), Some("key_service"), "{e}");
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(told[0].contains("turn core dumps off"), "{told:?}");
}

/// The process is kept out of core dumps before a key is in it. The mark is for the whole process
/// and stays, so the test runs once more in a process of its own.
#[cfg(target_os = "linux")]
#[test]
fn the_import_is_kept_out_of_core_dumps() {
    use attenuo_kms::process::is_dumpable;
    const ALONE: &str = "ATTENUO_TEST_ALONE";
    if std::env::var_os(ALONE).is_none() {
        let name = std::thread::current().name().unwrap().to_owned();
        let run = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name])
            .env(ALONE, "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&run.stdout);
        assert!(run.status.success(), "{said}");
        assert!(said.contains("1 passed"), "{said}");
        return;
    }
    let f = File::new();
    let args = import_args(&f, Some(&f.keys.config()));
    f.keys.write_config(STORE);
    let before = is_dumpable();
    assert!(options(&args, &[], YES).0.is_ok());
    assert_eq!(is_dumpable(), before, "no key is read");
    let missing = f.keys.section(Path::new("/nowhere/kek"));
    f.keys.write_config(&format!("{STORE}{missing}"));
    refused(&f, YES, "key_service", "key_path");
    assert_eq!(is_dumpable(), Some(false), "before the key is opened");
}
