//! `attenuo store`: set up a Postgres store offline (ADR-0037; plan PR 9): `migrate`, `import`
//! (a stopped server's SQLite file, `attenuo_audit::postgres::import_sqlite`) and
//! `activate-format`. Built only with the `postgres` feature; without it each command says so
//! and exits 1. `enable-tenancy` ([`crate::enable_cmd`]) is in every build and is not available
//! yet: it answers the refusal `not_available` and exits 2, having checked and written nothing.
//! So is `enable-encryption` ([`crate::enable_encryption_cmd`]), and with it the three commands on
//! the keys of an encrypted store: `rewrap-keys` ([`crate::rewrap_cmd`]), and `restore-keys` and
//! `purge-replaced-keys` (`crate::replaced_keys_cmd`, Postgres only).
//!
//! Exit status: 0 when done (or a dry run passed), 2 when an import check refused and nothing
//! was written, 3 when an import failed after it marked the schema (no server opens it until
//! an import finishes; run it again), 4 when the copy's commit was not confirmed (its answer
//! lost, or Postgres's not-replicated warning: the copy may be in the target), 1 on any
//! other error. Nothing printed holds a password:
//! the URL is refused when it carries one, and errors keep only Postgres's code and message.

use crate::cli::{EnableEncryptionArgs, EnableTenancyArgs, StoreCmd, TenantImportArgs};
use crate::Outcome;

/// The exit status of an import that failed after it marked the schema `pending`.
#[cfg_attr(not(feature = "postgres"), allow(dead_code))]
pub(crate) const UNFINISHED: u8 = 3;

/// The exit status of an import whose commit was not confirmed.
#[cfg_attr(not(feature = "postgres"), allow(dead_code))]
pub(crate) const NOT_CONFIRMED: u8 = 4;

/// Whether `store enable-tenancy` runs. `false` until a server takes `[tenancy] enabled =
/// true`: a store marked before that would be opened by no server.
const ENABLE_TENANCY_AVAILABLE: bool = false;

/// The refusal `store enable-tenancy` answers in this release.
pub(crate) const NOT_AVAILABLE: &str = "not_available";

/// `store enable-tenancy` ([`crate::enable_cmd`]), once it is available.
fn enable_tenancy(args: &EnableTenancyArgs, json: bool) -> anyhow::Result<Outcome> {
    if !ENABLE_TENANCY_AVAILABLE {
        return enable_tenancy_not_available(json);
    }
    crate::enable_cmd::run(args, json)
}

/// `store enable-tenancy`: not available in this release, in every build. It checks nothing
/// and writes nothing.
fn enable_tenancy_not_available(json: bool) -> anyhow::Result<Outcome> {
    let detail = "turning tenancy on is not available in this release: nothing was checked or \
                  written";
    not_available("store enable-tenancy", detail, json)
}

/// Whether `store enable-encryption` runs. `false` until a server takes `[encryption]` and reads
/// sealed records: a store enabled before that would be opened by no server.
const ENABLE_ENCRYPTION_AVAILABLE: bool = false;

/// `store enable-encryption` ([`crate::enable_encryption_cmd`]), once it is available. Until then it
/// checks nothing, in every build: neither the config nor the key nor the store is opened.
fn enable_encryption(args: &EnableEncryptionArgs, json: bool) -> anyhow::Result<Outcome> {
    if !ENABLE_ENCRYPTION_AVAILABLE {
        let detail = "turning encryption on is not available in this release: nothing was \
                      checked or written";
        return not_available("store enable-encryption", detail, json);
    }
    crate::enable_encryption_cmd::run(args, json)
}

/// `cmd`, one of the commands on the keys of an encrypted store, once `store enable-encryption` is
/// available: no store has such keys before that. Until then nothing is opened, in every build.
fn on_keys(cmd: StoreCmd, json: bool) -> anyhow::Result<Outcome> {
    let (command, what) = match &cmd {
        StoreCmd::RewrapKeys(_) => ("rewrap-keys", "wrapping the keys of a store again is"),
        StoreCmd::RestoreKeys(_) => ("restore-keys", "putting replaced keys back is"),
        _ => ("purge-replaced-keys", "deleting replaced keys is"),
    };
    if !ENABLE_ENCRYPTION_AVAILABLE {
        let detail =
            format!("{what} not available in this release: nothing was checked or written");
        return not_available(&format!("store {command}"), &detail, json);
    }
    match cmd {
        StoreCmd::RewrapKeys(args) => crate::rewrap_cmd::run(&args, json),
        #[cfg(feature = "postgres")]
        StoreCmd::RestoreKeys(args) => crate::replaced_keys_cmd::restore(args, json),
        #[cfg(feature = "postgres")]
        StoreCmd::PurgeReplacedKeys(args) => crate::replaced_keys_cmd::purge(args, json),
        _ => Err(anyhow::anyhow!(
            "this attenuo was built without Postgres support (the `postgres` cargo feature), so \
             `attenuo store {command}` is not available; use a build with it \
             (`cargo install attenuo-cli --features postgres`)"
        )),
    }
}

/// The refusal of `command`, which this release does not have.
fn not_available(command: &str, detail: &str, json: bool) -> anyhow::Result<Outcome> {
    if json {
        crate::print_json(&serde_json::json!({
            "ok": false,
            "refused": {"code": NOT_AVAILABLE, "detail": detail},
        }))?;
    } else {
        errln!("{command} refused ({NOT_AVAILABLE}): {detail}");
    }
    Ok(Outcome::No)
}

/// Whether `tenant import` runs. `false` until a server takes `[tenancy] enabled = true`: only
/// such a server makes a store the import can write to.
const TENANT_IMPORT_AVAILABLE: bool = false;

/// `tenant import` ([`crate::import_cmd`]), once it is available.
fn tenant_import(args: &TenantImportArgs, json: bool) -> anyhow::Result<Outcome> {
    if !TENANT_IMPORT_AVAILABLE {
        return tenant_import_not_available(json);
    }
    crate::import_cmd::run(args, json)
}

/// `tenant import` on a blocking thread: the Postgres store runs its own runtime per connection.
pub(crate) async fn run_tenant_import(
    args: TenantImportArgs,
    json: bool,
) -> anyhow::Result<Outcome> {
    tokio::task::spawn_blocking(move || tenant_import(&args, json))
        .await
        .map_err(|e| anyhow::anyhow!("the import stopped: {e}"))?
}

/// `tenant import`: not available in this release, in every build. It reads nothing (not the
/// source, not the target, not the config) and writes nothing.
fn tenant_import_not_available(json: bool) -> anyhow::Result<Outcome> {
    let detail = "importing a tenant is not available in this release: nothing was read or \
                  written";
    not_available("tenant import", detail, json)
}

/// Run `cmd` on a blocking thread: the Postgres store runs its own runtime per connection.
pub(crate) async fn run(cmd: StoreCmd, json: bool) -> anyhow::Result<Outcome> {
    // In every build: they work on a SQLite file too.
    let cmd = match cmd {
        StoreCmd::EnableTenancy(args) => {
            return tokio::task::spawn_blocking(move || enable_tenancy(&args, json))
                .await
                .map_err(|e| anyhow::anyhow!("the store command stopped: {e}"))?;
        }
        StoreCmd::EnableEncryption(args) => {
            return tokio::task::spawn_blocking(move || enable_encryption(&args, json))
                .await
                .map_err(|e| anyhow::anyhow!("the store command stopped: {e}"))?;
        }
        cmd @ (StoreCmd::RewrapKeys(_)
        | StoreCmd::RestoreKeys(_)
        | StoreCmd::PurgeReplacedKeys(_)) => {
            return tokio::task::spawn_blocking(move || on_keys(cmd, json))
                .await
                .map_err(|e| anyhow::anyhow!("the store command stopped: {e}"))?;
        }
        cmd => cmd,
    };
    #[cfg(feature = "postgres")]
    {
        tokio::task::spawn_blocking(move || imp::run(cmd, json))
            .await
            .map_err(|e| anyhow::anyhow!("the store command stopped: {e}"))?
    }
    #[cfg(not(feature = "postgres"))]
    {
        let _ = (cmd, json);
        Err(anyhow::anyhow!(
            "this attenuo was built without Postgres support (the `postgres` cargo feature), \
             so `attenuo store` is not available; use a build with it \
             (`cargo install attenuo-cli --features postgres`)"
        ))
    }
}

/// The store's config from the connection flags.
#[cfg(feature = "postgres")]
pub(crate) use imp::config as postgres_config;
#[cfg(all(test, feature = "postgres"))]
pub(crate) use imp::import_options;

#[cfg(feature = "postgres")]
mod imp {
    use std::ffi::OsString;

    use anyhow::{Context, Result};
    use attenuo_audit::postgres::{
        import_sqlite, ChainKeys, ImportError, ImportOptions, ImportReport,
        POSTGRES_SCHEMA_VERSION, READER_VERSION,
    };
    use attenuo_audit::{
        CheckpointKeys, PasswordSource, PostgresConfig, PostgresLeaseStore, TlsSetting,
    };
    use attenuo_encryption::EncryptionSection;
    use serde_json::{json, Value};

    use super::{NOT_CONFIRMED, UNFINISHED};
    use crate::cli::{PostgresArgs, StoreCmd, StoreImportArgs};
    use crate::{import_key, print_json, render, Outcome};

    pub(super) fn run(cmd: StoreCmd, json: bool) -> Result<Outcome> {
        match cmd {
            StoreCmd::Migrate {
                pg,
                step_timeout_seconds,
            } => migrate(
                &config(&pg),
                std::time::Duration::from_secs(step_timeout_seconds),
                json,
            ),
            StoreCmd::Import(args) => import_file(&args, json),
            StoreCmd::ActivateFormat { pg, reader_version } => {
                activate(&config(&pg), reader_version, json)
            }
            StoreCmd::EnableTenancy(args) => super::enable_tenancy(&args, json),
            StoreCmd::EnableEncryption(args) => super::enable_encryption(&args, json),
            cmd @ (StoreCmd::RewrapKeys(_)
            | StoreCmd::RestoreKeys(_)
            | StoreCmd::PurgeReplacedKeys(_)) => super::on_keys(cmd, json),
        }
    }

    /// `store import` with `args`.
    fn import_file(args: &StoreImportArgs, json: bool) -> Result<Outcome> {
        let keys = keys(&args.jwks)?;
        let options = match import_options(
            args,
            std::env::vars_os(),
            EncryptionSection::refuse_at_start,
            &mut |w| errln!("warning: {w}"),
        ) {
            Ok(options) => options,
            Err(e) => return refused(&e, &args.pg.schema, json),
        };
        import(&args.from, &config(&args.pg), &keys, options, json)
    }

    /// What `args` ask of the import. `accepts` answers for the `[encryption]` section of the
    /// target's servers; `warn` gets what is told before the import runs and stops nothing.
    pub(crate) fn import_options(
        args: &StoreImportArgs,
        env: impl IntoIterator<Item = (OsString, OsString)>,
        accepts: import_key::Accepts,
        warn: &mut dyn FnMut(String),
    ) -> Result<ImportOptions, ImportError> {
        let chain_keys = match &args.jwks_dir {
            Some(dir) => ChainKeys::from_dir(dir)?,
            None => ChainKeys::new(),
        };
        let key_check = match &args.config {
            Some(path) => import_key::key_check(path, env, &args.pg, accepts, warn)?,
            None => None,
        };
        let mut options = ImportOptions::default()
            .dry_run(args.dry_run)
            .batch_rows(usize::try_from(args.batch_rows).unwrap_or(usize::MAX))
            .chain_keys(chain_keys)
            .on_notice(|line| errln!("{line}"));
        if let Some(check) = key_check {
            options = options.key_check(check);
        }
        Ok(options)
    }

    /// The store's config from the flags.
    pub(crate) fn config(a: &PostgresArgs) -> PostgresConfig {
        let mut c = PostgresConfig::new(a.url.clone());
        c.schema = a.schema.clone();
        c.password = match (&a.password_file, &a.password_env) {
            (Some(f), _) => PasswordSource::File(f.clone()),
            (None, Some(v)) => PasswordSource::Env(v.clone()),
            (None, None) => PasswordSource::None,
        };
        if let Some(ca) = &a.ca_file {
            c.tls = TlsSetting::VerifyFull {
                ca_file: ca.clone(),
                client: a.client_cert.clone().zip(a.client_key.clone()),
            };
        }
        c
    }

    fn keys(path: &std::path::Path) -> Result<CheckpointKeys> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let jwks: Value = serde_json::from_str(&text)
            .with_context(|| format!("{} is not JSON", path.display()))?;
        Ok(CheckpointKeys::from_jwks(&jwks)?)
    }

    fn migrate(c: &PostgresConfig, step: std::time::Duration, json: bool) -> Result<Outcome> {
        let v = PostgresLeaseStore::migrate_with_step_timeout(c, step)
            .with_context(|| format!("migrating the Postgres schema {}", c.schema))?;
        if json {
            print_json(&json!({
                "ok": true,
                "schema": c.schema,
                "version": v.version,
                "migrated_from": v.migrated_from,
            }))?;
        } else {
            match v.migrated_from {
                Some(from) => outln!(
                    "schema {} migrated from version {from} to {}",
                    c.schema,
                    v.version
                )?,
                None => outln!("schema {} is current (version {})", c.schema, v.version)?,
            }
        }
        Ok(Outcome::Ok)
    }

    fn activate(c: &PostgresConfig, version: u32, json: bool) -> Result<Outcome> {
        let a = PostgresLeaseStore::activate_format(c, version)
            .with_context(|| format!("activating record format {version} on {}", c.schema))?;
        if json {
            print_json(&json!({
                "ok": true,
                "schema": c.schema,
                "min_reader_version_before": a.before,
                "min_reader_version": a.after,
                "this_build_reads": READER_VERSION,
            }))?;
        } else if a.before == a.after {
            outln!(
                "schema {}: min_reader_version is {} already; nothing changed",
                c.schema,
                a.after
            )?;
        } else {
            outln!(
                "schema {}: min_reader_version raised from {} to {}; nodes of a build that \
                 reads less refuse it from now on",
                c.schema,
                a.before,
                a.after
            )?;
        }
        Ok(Outcome::Ok)
    }

    /// The report of an import with `--json`: its fields, `ok`, and in `config_lines` the lines
    /// that pin the import markers copied, without the sentence before them in the text.
    fn report_json(report: &ImportReport) -> Result<Value> {
        let mut v = serde_json::to_value(report)?;
        v["ok"] = Value::Bool(true);
        v["config_lines"] = json!(report.pin_lines().get(1..).unwrap_or_default());
        Ok(v)
    }

    fn import(
        from: &std::path::Path,
        c: &PostgresConfig,
        keys: &CheckpointKeys,
        options: ImportOptions,
        json: bool,
    ) -> Result<Outcome> {
        match import_sqlite(from, c, keys, options) {
            Ok(report) => {
                if json {
                    print_json(&report_json(&report)?)?;
                } else {
                    // The lines escape what they quote from the file; this catches anything
                    // else, and leaves the backslashes of those escapes alone.
                    for line in report_lines(&report) {
                        outln!("{}", render::escape_quoted(&line))?;
                    }
                }
                Ok(Outcome::Ok)
            }
            Err(e @ ImportError::Refused { .. }) => refused(&e, &c.schema, json),
            Err(e @ ImportError::Unfinished(_)) => {
                let (v, lines) = unfinished(&e, &c.schema);
                if json {
                    print_json(&v)?;
                } else {
                    for l in lines {
                        errln!("{l}");
                    }
                }
                Ok(Outcome::Exit(UNFINISHED))
            }
            Err(e @ ImportError::NotConfirmed { committed, .. }) => {
                let text = render::escape_quoted(&e.to_string());
                if json {
                    print_json(&json!({"ok": false, "not_confirmed": text,
                                       "committed": committed}))?;
                } else {
                    errln!("THE IMPORT'S COMMIT WAS NOT CONFIRMED: {text}");
                }
                Ok(Outcome::Exit(NOT_CONFIRMED))
            }
            Err(ImportError::Failed(e)) => Err(anyhow::Error::new(e).context(format!(
                "importing {} into {}",
                from.display(),
                c.schema
            ))),
        }
    }

    /// A refusal before anything was written: exit 2. Its text quotes the SQLite file and the
    /// keys directory (a tenant's name, a file's name, a value's start): escaped as every
    /// offline command's error text is.
    fn refused(e: &ImportError, schema: &str, json: bool) -> Result<Outcome> {
        let code = e.code().unwrap_or_default();
        let text = render::escape_quoted(&e.to_string());
        if json {
            print_json(&json!({"ok": false, "refused": {"code": code, "detail": text}}))?;
        } else {
            errln!("import refused: {text}");
            errln!("nothing was written to the Postgres schema {schema}");
        }
        Ok(Outcome::No)
    }

    fn report_lines(r: &ImportReport) -> Vec<String> {
        let mut out = Vec::new();
        if r.dry_run {
            out.push(format!(
                "dry run: every step and check passed, then the copy was rolled back; the \
                 schema {} was not changed",
                r.schema
            ));
        } else {
            out.push(format!(
                "imported {} into the schema {}",
                render::escape_controls(&r.source.display().to_string()),
                r.schema
            ));
        }
        out.push(format!(
            "source:        {} bytes (with its -wal), not changed",
            r.source_bytes
        ));
        out.push(format!(
            "schema:        version {} (this build: {POSTGRES_SCHEMA_VERSION})",
            r.schema_version
        ));
        match &r.head {
            Some((seq, hash)) => out.push(format!("head:          seq {seq}, hash {hash}")),
            None => out.push("head:          no retained entry".into()),
        }
        if let Some(p) = r.pruned_through {
            out.push(format!(
                "pruned:        through seq {p} (the newest anchor)"
            ));
        }
        let v = &r.verify;
        out.push(format!(
            "verified:      {} entries, {} checkpoints, {} anchors, newest signed seq {}, {} \
             unsigned at the end; the same on both sides",
            v.entries,
            v.checkpoints,
            v.anchors,
            v.last_signed_seq
                .map_or_else(|| "none".to_string(), |s| s.to_string()),
            v.unsigned_tail
        ));
        if v.unsigned_tail > 0 {
            out.push(format!(
                "warning:       the {} newest entries are not signed by a checkpoint: they are \
                 copied as they are, and the first leader signs them in its first checkpoint. \
                 Their times were checked against this host's clock only",
                v.unsigned_tail
            ));
        }
        out.push(format!(
            "copied:        {} bytes of values in {} ms (with the check after it)",
            r.bytes_copied, r.copy_millis
        ));
        for t in &r.tables {
            out.push(format!(
                "  {:<22} {:>9} rows  sha256 {}",
                t.table, t.rows, t.sha256
            ));
        }
        if let Some(state) = &r.tenancy {
            out.push(format!(
                "tenancy:       {}, the same on both sides; markers copied: {}",
                render::escape_controls(state),
                render::escape_controls(&r.markers.join(", "))
            ));
        }
        for c in &r.chains {
            let v = &c.verify;
            out.push(format!(
                "chain {}:{}{} entries, {} checkpoints, {} anchors, newest signed seq {}, {} \
                 unsigned at the end, head {}; signed verify under its own keys passed, the same \
                 on both sides",
                render::escape_controls(&c.tenant),
                if c.genesis_version == 1 {
                    format!(
                        " imported (base seq {}, its own from seq {}); ",
                        c.base_seq, c.v2_from_seq
                    )
                } else {
                    " ".to_string()
                },
                v.entries,
                v.checkpoints,
                v.anchors,
                v.last_signed_seq
                    .map_or_else(|| "none".to_string(), |s| s.to_string()),
                v.unsigned_tail,
                c.head
                    .as_ref()
                    .map_or_else(|| "none".to_string(), |(s, _)| format!("seq {s}"))
            ));
            if v.unsigned_tail > 0 {
                out.push(format!(
                    "warning:       the {} newest entries of the chain of {} are not signed by a \
                     checkpoint: they are copied as they are, and the first leader signs them. \
                     Their times were checked against this host's clock only",
                    v.unsigned_tail,
                    render::escape_controls(&c.tenant)
                ));
            }
        }
        let l = &r.leases;
        out.push(format!(
            "leases:        {} active, {} expired, {} revoked; {} of the active ones expire \
             within the copy's time from now",
            l.active, l.expired, l.revoked, l.expire_within_estimate
        ));
        out.push("not carried over:".into());
        for n in &r.not_copied {
            out.push(format!("  - {n}"));
        }
        out.extend(
            r.pin_lines()
                .iter()
                .map(|line| render::escape_controls(line)),
        );
        out
    }

    /// What an import that failed after it marked the schema prints: the JSON answer and the
    /// lines for a person. A check that refused inside the copy (finding D5) keeps exit 3,
    /// as the marker is `pending`, but gives the refusal's advice: a new schema would not help.
    pub(super) fn unfinished(e: &ImportError, schema: &str) -> (Value, Vec<String>) {
        let ImportError::Unfinished(inner) = e else {
            unreachable!("only an unfinished import is printed so")
        };
        if let ImportError::Refused { .. } = **inner {
            let code = inner.code().unwrap_or_default();
            let text = render::escape_quoted(&inner.to_string());
            let v = json!({"ok": false, "code": code,
                           "unfinished": format!("a check refused during the copy: {text}"),
                           "refused": {"code": code, "detail": text}});
            return (
                v,
                vec![
                    format!("THE IMPORT DID NOT FINISH, a check refused during the copy: {text}"),
                    format!(
                        "This run's copy was rolled back and wrote nothing to the Postgres \
                         schema {schema} but the import's marker, which no server opens while \
                         it is pending. Fix what the refusal names, then run the import again \
                         (it starts over). The SQLite file was not changed."
                    ),
                ],
            );
        }
        let text = render::escape_quoted(&e.to_string());
        (
            json!({"ok": false, "unfinished": text, "code": e.code()}),
            vec![
                format!("THE IMPORT DID NOT FINISH: {text}"),
                format!(
                    "The Postgres schema {schema} holds only the import's marker (pending): no \
                     server opens it. Run the import again (it starts over), or drop the \
                     schema and migrate it again. The SQLite file was not changed."
                ),
            ],
        )
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn a_refusal_inside_the_copy_gives_its_own_advice_not_a_new_schema() {
            let refused = ImportError::Unfinished(Box::new(ImportError::Refused {
                code: "copy_differs",
                detail: "the copy read back differs".into(),
            }));
            let (v, lines) = unfinished(&refused, "s1");
            assert_eq!(v["refused"]["code"], "copy_differs");
            assert_eq!(v["code"], "copy_differs");
            let all = lines.join("\n");
            assert!(all.contains("Fix what the refusal names"), "{all}");
            assert!(!all.contains("drop the schema"), "{all}");

            let failed = ImportError::Unfinished(Box::new(ImportError::Failed(
                attenuo_audit::AuditError::Storage("gone".into()),
            )));
            let (v, lines) = unfinished(&failed, "s1");
            assert!(v.get("refused").is_none());
            assert!(lines.join("\n").contains("drop the schema"));
        }

        #[test]
        fn an_import_with_an_unsigned_tail_warns() {
            let verify = |tail: u64| -> attenuo_audit::SignedVerifyReport {
                serde_json::from_value(json!({"entries": 5, "ok": true, "first_bad_seq": null,
                    "checkpoints": 1, "last_signed_seq": 5 - tail, "unsigned_tail": tail,
                    "bad_checkpoints": [], "pruned_through": null}))
                .unwrap()
            };
            let report = |tail| ImportReport {
                source: "a.db".into(),
                source_bytes: 1,
                dry_run: false,
                schema: "s1".into(),
                schema_version: 1,
                head: None,
                pruned_through: None,
                verify: verify(tail),
                tables: Vec::new(),
                bytes_copied: 0,
                dpop_max_iat: None,
                copy_millis: 0,
                leases: Default::default(),
                not_copied: Vec::new(),
                chains: Vec::new(),
                tenancy: None,
                markers: Vec::new(),
                import_markers: Default::default(),
            };
            let warned = |tail| {
                report_lines(&report(tail))
                    .iter()
                    .any(|l| l.starts_with("warning:"))
            };
            assert!(warned(2));
            assert!(!warned(0));
            // A chain other than the default: its own line, and its own warning when its
            // newest entries are not signed.
            let with_chain = |tail| {
                let mut r = report(0);
                r.chains.push(attenuo_audit::postgres::ChainReport {
                    tenant: "acme".into(),
                    genesis_version: 2,
                    base_seq: 0,
                    v2_from_seq: 1,
                    head: Some((5, "ab".repeat(32))),
                    pruned_through: None,
                    verify: verify(tail),
                });
                report_lines(&r)
            };
            let lines = with_chain(3);
            assert!(
                lines
                    .iter()
                    .any(|l| l.starts_with("chain acme:") && l.contains("3 unsigned at the end")),
                "{lines:?}"
            );
            assert!(
                lines
                    .iter()
                    .any(|l| l.starts_with("warning:") && l.contains("the chain of acme")),
                "{lines:?}"
            );
            assert!(!with_chain(0).iter().any(|l| l.starts_with("warning:")));
            // It ends with the config lines that pin the import markers copied, each as the
            // config takes it.
            assert!(!report_lines(&report(0))
                .join("\n")
                .contains("tenancy.imports"));
            let mut r = report(0);
            r.import_markers = [("acme".to_owned(), "ab".repeat(32))].into();
            let lines = report_lines(&r);
            let pin = format!("marker = \"sha256:{}\"", "ab".repeat(32));
            assert_eq!(
                lines[lines.len() - 2..],
                ["[tenancy.imports.acme]".to_owned(), pin.clone()]
            );
            // The JSON has the same lines, and none for a store with no imported tenant.
            let v = report_json(&r).unwrap();
            assert_eq!(v["config_lines"], json!(["[tenancy.imports.acme]", pin]));
            assert_eq!(v["ok"], true);
            let v = report_json(&report(0)).unwrap();
            assert_eq!(v["config_lines"], json!([]));
        }

        /// What the report quotes from outside the CLI is escaped: the source's path, a
        /// chain's tenant and the markers' keys. (A tenant name and an import marker's key
        /// are held to `[a-z][a-z0-9-]` by the import before a report is made, so no control
        /// reaches them from a file; the lines escape them all the same.)
        #[test]
        fn the_import_report_escapes_what_it_quotes() {
            let hostile = "x\u{1b}[2K\u{7}\u{202e}y";
            let mut r = ImportReport {
                source: format!("/tmp/{hostile}.db").into(),
                source_bytes: 1,
                dry_run: false,
                schema: "s1".into(),
                schema_version: 1,
                head: None,
                pruned_through: None,
                verify: serde_json::from_value(json!({"entries": 1, "ok": true,
                    "first_bad_seq": null, "checkpoints": 1, "last_signed_seq": 1,
                    "unsigned_tail": 0, "bad_checkpoints": [], "pruned_through": null}))
                .unwrap(),
                tables: Vec::new(),
                bytes_copied: 0,
                dpop_max_iat: None,
                copy_millis: 0,
                leases: Default::default(),
                not_copied: Vec::new(),
                chains: Vec::new(),
                tenancy: Some("enabled".into()),
                markers: vec![format!("tenant_import:{hostile}")],
                import_markers: [(hostile.to_owned(), "ab".repeat(32))].into(),
            };
            r.chains.push(attenuo_audit::postgres::ChainReport {
                tenant: hostile.into(),
                genesis_version: 2,
                base_seq: 0,
                v2_from_seq: 1,
                head: Some((1, "ab".repeat(32))),
                pruned_through: None,
                verify: serde_json::from_value(json!({"entries": 2, "ok": true,
                    "first_bad_seq": null, "checkpoints": 1, "last_signed_seq": 1,
                    "unsigned_tail": 1, "bad_checkpoints": [], "pruned_through": null}))
                .unwrap(),
            });
            let all = report_lines(&r).join("\n");
            assert!(
                !all.contains(['\u{1b}', '\u{7}', '\u{202e}']),
                "a control character was printed raw: {all:?}"
            );
            for at in [
                "imported /tmp/x",
                "chain x",
                "tenant_import:x",
                "the chain of x",
            ] {
                assert!(all.contains(at), "{at}: {all}");
            }
        }
    }
}
