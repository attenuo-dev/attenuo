//! `attenuo tenant import`: bring a stopped single-tenant server's SQLite file into a store
//! with tenancy on, a SQLite file or a Postgres schema, as one tenant (the tenancy design,
//! section 4.2; [`attenuo_audit::tenant_import`] makes the checks and the copy). This module
//! reads the flags, the source's keys and the target servers' config, runs the import, and says
//! what was copied and what comes next. It ends with the config lines that pin the import.
//! `store_cmd` decides whether the command runs at all.
//!
//! The config is read by the server's own code ([`attenuo_server::tenancy::held_kids`]), for
//! one thing: the ids of the keys the target's servers hold, since a key of the source among
//! them would serve two chains. It makes no key, writes nothing and asks no key service.
//!
//! Exit status: 0 when the source was imported, was imported as this tenant already, or a dry
//! run passed; 2 when a check refused and nothing was written; 3 when the import failed after
//! it began writing, and everything was rolled back; 4 when the commit was not confirmed (run it
//! again, it reads the marker); 1 on any other error. The source comes from another party:
//! every text of it is escaped and cut before it is printed.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::io::Read as _;
use std::path::Path;

use anyhow::{Context, Result};
use attenuo_audit::tenant_import::{
    codes, tenant_import, ImportedRows, TenantImport, TenantImportError, TenantImportMarker,
    TenantImportReport, TenantImportTarget, TOKENS_NOTE,
};
use attenuo_core::TenantId;
use attenuo_server::config::{Config, EnvOverride};
use attenuo_server::tenancy::{held_kids, HeldKidsError};
use serde_json::{json, Value};
use time::OffsetDateTime;

use crate::cli::{AnyStore, TenantImportArgs};
use crate::enable_cmd::{name, shown, store_json, Answer};
use crate::{render, Outcome};

/// The refusal of a config that is not one of the target's servers, or that does not say what
/// keys they hold.
const CONFIG_INVALID: &str = "config_invalid";

/// The refusal of a key the config names that is missing or cannot be read.
const KEYS_UNREADABLE: &str = "keys_unreadable";

/// The most a `--jwks` file may hold.
const MAX_JWKS_BYTES: u64 = 1024 * 1024;

/// `tenant import` with `args`: run it and print its answer.
pub(crate) fn run(args: &TenantImportArgs, json: bool) -> Result<Outcome> {
    let (now, reader) = (OffsetDateTime::now_utc(), attenuo_audit::READER_VERSION);
    answer(args, std::env::vars_os(), now, reader)?.print(json)
}

/// Run the command at `now` in the environment `env`, as a build that reads the records of
/// version `reader`: everything but the printing. `Err` is exit status 1.
fn answer(
    args: &TenantImportArgs,
    env: impl IntoIterator<Item = (OsString, OsString)>,
    now: OffsetDateTime,
    reader: u32,
) -> Result<Answer> {
    let target = args
        .target
        .store()
        .context("name the target: --db PATH or --url URL")?;
    let tenant = match TenantId::parse(&args.tenant) {
        Ok(t) => t,
        Err(e) => {
            let why = format!("the name given is not a tenant name: {e}");
            return Ok(refused(&target, codes::BAD_NAME, &why));
        }
    };
    let jwks = match read_jwks(&args.jwks) {
        Ok(v) => v,
        Err(why) => return Ok(refused(&target, codes::JWKS_INVALID, &why)),
    };
    let servers = match Servers::read(&args.config, env, &tenant, &target) {
        Ok(s) => s,
        Err((code, why)) => return Ok(refused(&target, code, &why)),
    };
    let mut ask = TenantImport::new(&args.tenant, &args.from, jwks, &args.operator, now);
    ask.reader = reader;
    ask.dry_run = args.dry_run;
    ask.max_rows = args.max_rows;
    ask.delegated_keys_out.clone_from(&args.delegated_keys_out);
    ask.held_kids.clone_from(&servers.kids);
    ask.platform_kids = Some(servers.platform_kids.clone());
    let result = match &target {
        AnyStore::Sqlite(db) => tenant_import(TenantImportTarget::Sqlite(db), &ask),
        AnyStore::Postgres(pg) => on_postgres(pg, &ask)?,
    };
    match result {
        Ok(report) => Ok(reported(args, &target, &tenant, &servers, &report)),
        Err(e) => failed(args, &target, e),
    }
}

#[cfg(feature = "postgres")]
fn on_postgres(
    pg: &crate::cli::PostgresArgs,
    ask: &TenantImport,
) -> Result<Result<TenantImportReport, TenantImportError>> {
    let config = crate::store_cmd::postgres_config(pg);
    Ok(tenant_import(TenantImportTarget::Postgres(&config), ask))
}

#[cfg(not(feature = "postgres"))]
fn on_postgres(
    _: &crate::cli::PostgresArgs,
    _: &TenantImport,
) -> Result<Result<TenantImportReport, TenantImportError>> {
    Err(anyhow::anyhow!(
        "this attenuo was built without Postgres support (the `postgres` cargo feature), so \
         `attenuo tenant import --url` is not available; use a build with it \
         (`cargo install attenuo-cli --features postgres`). An import into a SQLite file (--db) \
         works in every build"
    ))
}

/// The JSON of the file `path`, or why it is not one to take.
fn read_jwks(path: &Path) -> Result<Value, String> {
    let shown = path.display();
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_JWKS_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| format!("--jwks {shown} cannot be read: {e}"))?;
    if bytes.len() as u64 > MAX_JWKS_BYTES {
        return Err(format!(
            "--jwks {shown} is larger than {MAX_JWKS_BYTES} bytes"
        ));
    }
    // The parser's own words quote nothing of the file.
    serde_json::from_slice(&bytes).map_err(|e| format!("--jwks {shown} is not JSON: {e}"))
}

/// What the import takes from the config of the target's servers.
#[derive(Debug)]
struct Servers {
    /// The keys they hold, by `kid`, each with what holds it.
    kids: BTreeMap<String, String>,
    /// Those of the platform chain.
    platform_kids: BTreeSet<String>,
    /// The tenants' keys are in Vault (`[tenancy.vault]`), not in files.
    in_vault: bool,
    /// The keys of the config that `ATTENUO__` variables of this process set.
    overrides: Vec<EnvOverride>,
    /// Where the config's store is not the target named, which may be right.
    warnings: Vec<String>,
}

impl Servers {
    /// Read `path` with the overrides of `env`, for an import into `target` as `tenant`.
    fn read(
        path: &Path,
        env: impl IntoIterator<Item = (OsString, OsString)>,
        tenant: &TenantId,
        target: &AnyStore,
    ) -> Result<Self, (&'static str, String)> {
        let (config, overrides) =
            Config::load_with_env(path, env).map_err(|e| (CONFIG_INVALID, format!("{e:#}")))?;
        let mut warnings = Vec::new();
        match target {
            AnyStore::Sqlite(_) if config.store.is_postgres() => {
                return Err((
                    CONFIG_INVALID,
                    "the config's store is Postgres and the target given is a SQLite file: give \
                     the config of the target's own servers"
                        .into(),
                ))
            }
            AnyStore::Postgres(_) if !config.store.is_postgres() => {
                return Err((
                    CONFIG_INVALID,
                    "the config's store is a SQLite file and the target given is a Postgres \
                     schema: give the config of the target's own servers"
                        .into(),
                ))
            }
            AnyStore::Sqlite(db) => {
                let named = Path::new(&config.audit.sqlite_path);
                if !same_file(named, db) {
                    warnings.push(format!(
                        "the config's [audit] sqlite_path is {}, not the target given: check \
                         that the config is the one of the servers that will open this file",
                        shown(&named.display().to_string())
                    ));
                }
            }
            AnyStore::Postgres(pg) => {
                if config.store.schema != pg.schema {
                    warnings.push(format!(
                        "the config's [store] schema is {}, not the target given: check that \
                         the config is the one of the servers that will use this schema",
                        shown(&config.store.schema)
                    ));
                }
            }
        }
        let held = held_kids(&config, tenant).map_err(|e| {
            let why = e.to_string();
            match e {
                HeldKidsError::Config(_) => (CONFIG_INVALID, why),
                HeldKidsError::Keys(_) => (
                    KEYS_UNREADABLE,
                    format!(
                        "{why}. The import must know every key the target's servers hold: run \
                         it on a server's machine, as the server's account and from the \
                         directory the server starts in"
                    ),
                ),
            }
        })?;
        Ok(Self {
            kids: held.all,
            platform_kids: held.platform,
            in_vault: config.tenancy.as_ref().is_some_and(|t| t.vault.is_some()),
            overrides,
            warnings,
        })
    }
}

/// Whether `a` and `b` name one file. A path that cannot be resolved is compared as written.
fn same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

/// A refusal: nothing was written. Exit status 2.
fn refused(target: &AnyStore, code: &str, detail: &str) -> Answer {
    let detail = shown(detail);
    Answer {
        json: json!({"ok": false, "refused": {"code": code, "detail": detail}}),
        lines: vec![
            format!("tenant import refused ({code}): {detail}"),
            format!("nothing was written to {}", name(target)),
        ],
        outcome: Outcome::No,
    }
}

/// The answer to an error of the import. `Err` for one that is neither a refusal, nor a
/// failure rolled back, nor a commit not confirmed.
fn failed(args: &TenantImportArgs, target: &AnyStore, e: TenantImportError) -> Result<Answer> {
    let exit = Outcome::Exit(e.exit_code());
    let from = path(&args.from);
    let place = name(target);
    match e {
        TenantImportError::Refused { code, detail } => Ok(refused(target, code, &detail)),
        TenantImportError::Failed(e) => {
            let text = shown(&e.to_string());
            Ok(Answer {
                json: json!({"ok": false, "failed": text}),
                lines: vec![
                    format!("THE IMPORT FAILED after it began writing: {text}"),
                    format!("it was rolled back: nothing of {from} was kept in {place}"),
                ],
                outcome: exit,
            })
        }
        TenantImportError::NotConfirmed(detail) => {
            let text = shown(&detail);
            Ok(Answer {
                json: json!({"ok": false, "not_confirmed": text}),
                lines: vec![
                    format!("THE COMMIT WAS NOT CONFIRMED: {text}"),
                    format!(
                        "{from} may or may not be in {place}. Start no server; once the target \
                         answers again, run this command again: it reads the import's marker and \
                         says which, and imports when it is not there."
                    ),
                ],
                outcome: exit,
            })
        }
        TenantImportError::Error(e) => Err(anyhow::anyhow!("{}", shown(&e.to_string()))
            .context(format!("importing {from} into {place}"))),
    }
}

/// `p` in a sentence.
fn path(p: &Path) -> String {
    render::escape_controls(&p.display().to_string())
}

/// The report of a run that was not refused. Exit status 0.
fn reported(
    args: &TenantImportArgs,
    target: &AnyStore,
    tenant: &TenantId,
    servers: &Servers,
    report: &TenantImportReport,
) -> Answer {
    // A dry run's marker is never written: its time and its record ids are not the import's.
    let (state, marker, kept, rows) = match report {
        TenantImportReport::Imported(m, rows) => ("imported", m, true, rows),
        TenantImportReport::Already(m, rows) => ("already_imported", m, true, rows),
        TenantImportReport::DryRun(m, rows) => ("not_imported", m, false, rows),
    };
    let written = matches!(report, TenantImportReport::Imported(..));
    // Without a file the source would have been refused; a dry run made none.
    let keys_out = args
        .delegated_keys_out
        .as_deref()
        .filter(|_| kept && rows.delegated_keys > 0);
    // Refused for a new import; one made before may have got such a key since.
    let shared: Vec<String> = marker
        .source_kids
        .iter()
        .filter_map(|k| servers.kids.get(k).map(|holder| (k, holder)))
        .map(|(kid, holder)| {
            format!(
                "the key {} signed the source and is now a key of {}: a server refuses it there \
                 and gives a tenant no keys because of it. Take it out of there",
                shown(kid),
                shown(holder)
            )
        })
        .collect();
    let warnings: Vec<&String> = servers.warnings.iter().chain(&shared).collect();
    let tokens = TOKENS_NOTE.replace("<TENANT>", tenant.as_str());
    let next = next_steps(target, tenant, kept, servers.in_vault);
    // The sentence, then the lines to paste (none after a dry run).
    let mut pins: Vec<String> = report
        .pin_lines(tenant)
        .iter()
        .map(|l| render::escape_controls(l).replace("<TENANT>", tenant.as_str()))
        .collect();
    let pin_note = pins.remove(0);

    let json = json!({
        "ok": true,
        "tenant": tenant.as_str(),
        "source": args.from.display().to_string(),
        "store": store_json(target),
        "config": {
            "path": args.config.display().to_string(),
            "overrides": servers.overrides.iter().map(|o| &o.variable).collect::<Vec<_>>(),
            "keys": servers.kids.len(),
        },
        "dry_run": args.dry_run,
        "written": written,
        "state": state,
        "source_chain": chain_json(marker, rows),
        "tables": rows.tables,
        "delegated_keys": {
            "rows": rows.delegated_keys,
            "path": keys_out.map(|p| p.display().to_string()),
        },
        "marker": kept.then(|| marker_json(marker)),
        "warnings": warnings,
        "tokens_note": tokens,
        "next_steps": next,
        "config_note": pin_note,
        "config_lines": pins,
    });

    let from = path(&args.from);
    let place = name(target);
    let mut lines = vec![match report {
        TenantImportReport::Imported(..) => {
            format!("imported {from} into {place} as tenant {tenant}")
        }
        TenantImportReport::Already(..) => format!(
            "{from} was imported into {place} as tenant {tenant} already; nothing was written"
        ),
        TenantImportReport::DryRun(..) => format!(
            "dry run: every check and the copy passed, then the copy was rolled back; nothing \
             was written to {place}"
        ),
    }];
    lines.extend(chain_lines(marker, rows));
    if rows.delegated_keys > 0 {
        lines.push(format!(
            "token keys:      {} certificate(s) of delegated token keys, not copied{}",
            rows.delegated_keys,
            keys_out.map_or_else(
                || "; the import writes them to the file of --delegated-keys-out".to_owned(),
                |p| format!(": they are in {}, to be kept with the audit log", path(p)),
            )
        ));
    }
    lines.push(format!(
        "target's keys:   {} key id(s) read with {}{}{}",
        servers.kids.len(),
        path(&args.config),
        if servers.overrides.is_empty() {
            ", no environment override".to_owned()
        } else {
            let names: Vec<&str> = servers
                .overrides
                .iter()
                .map(|o| o.variable.as_str())
                .collect();
            format!(" and the environment's {}", shown(&names.join(", ")))
        },
        if shared.is_empty() {
            "; none of them signed the source"
        } else {
            ""
        }
    ));
    if kept {
        lines.push(format!(
            "marker:          by {} at {}; the first server writes the records {} (tenant) and \
             {} (platform)",
            marker.operator,
            render::fmt_time(marker.at),
            marker.tenant_record_id,
            marker.platform_record_id
        ));
    }
    lines.push(format!("tokens:          {tokens}"));
    lines.extend(warnings.iter().map(|w| format!("warning:         {w}")));
    lines.push("next:".into());
    lines.extend(
        next.iter()
            .enumerate()
            .map(|(i, s)| format!("  {}. {s}", i + 1)),
    );
    lines.push(pin_note);
    lines.extend(pins);
    Answer {
        json,
        lines,
        outcome: Outcome::Ok,
    }
}

fn chain_json(m: &TenantImportMarker, rows: &ImportedRows) -> Value {
    json!({
        "head_seq": m.source_head_seq,
        "head_hash": m.source_head_hash,
        "pruned_through": rows.pruned_through,
        "entries": rows.entries,
        "checkpoints": rows.checkpoints,
        "anchors": rows.anchors,
        "kids": m.source_kids.iter().map(|k| shown(k)).collect::<Vec<_>>(),
        "key_history_left": rows.key_history_left,
    })
}

fn marker_json(m: &TenantImportMarker) -> Value {
    json!({
        "sha256": m.digest(),
        "operator": m.operator,
        "at": render::fmt_time(m.at),
        "tenant_record_id": m.tenant_record_id.to_string(),
        "platform_record_id": m.platform_record_id.to_string(),
    })
}

fn chain_lines(m: &TenantImportMarker, rows: &ImportedRows) -> Vec<String> {
    let mut out = vec![
        format!(
            "audit log:       {} record(s){}, {} checkpoint(s), {} prune anchor(s); it verifies \
             under the keys given, and so does the copy",
            rows.entries,
            match rows.pruned_through {
                Some(p) => format!(" after seq {p}, through which it was pruned"),
                None => " from the first on".to_owned(),
            },
            rows.checkpoints,
            rows.anchors
        ),
        format!(
            "its head:        seq {}, hash {}",
            m.source_head_seq,
            shown(&m.source_head_hash)
        ),
        format!("signed by:       kid {}", shown(&m.source_kids.join(", "))),
        "other rows:".to_owned(),
    ];
    out.extend(rows.tables.iter().map(|t| {
        format!(
            "  {:<22} {:>9} row(s)  sha256 {}",
            t.table, t.rows, t.sha256
        )
    }));
    if rows.key_history_left > 0 {
        out.push(format!(
            "not copied:      {} row(s) of the source's key history (key_history), which speak of \
             the source's own keys; the source's file keeps them",
            rows.key_history_left
        ));
    }
    out
}

/// What the operator does next, in order. `kept`: the import is in the target. `in_vault`: the
/// tenants' keys are in Vault, where the config pins each, so the key comes before the start
/// that reads the pin.
fn next_steps(target: &AnyStore, tenant: &TenantId, kept: bool, in_vault: bool) -> Vec<String> {
    if !kept {
        return vec![
            "keep the source's server and every server of the target stopped, and back the \
             target up: no command takes an import out again"
                .to_owned(),
            "run this again without --dry-run; it ends with the lines to add to the config"
                .to_owned(),
        ];
    }
    let pins = "add the config lines at the end of this report to the platform's config of every \
                server of the target. A server reads them only when it starts"
        .to_owned();
    let own = "the tenant needs a signing key of its own, never a key of the source";
    let files = format!(
        "write the tenant's files in the directory {tenant} of [tenancy] directory: a \
         tenant.toml with the source's agents, PEPs, identity providers, upstreams and policies, \
         as a tenant's file has them"
    );
    let check = format!(
        "check in GET /admin/tenants that {tenant} is served, then give its agents new tokens"
    );
    let mut steps = vec![pins];
    if in_vault {
        steps.push(format!(
            "{own}: make it in Vault, and pin it in [tenancy.vault.tenants.{tenant}] of the \
             platform's config of every server, which is read only at a start too"
        ));
    }
    match target {
        AnyStore::Sqlite(_) => {
            if !in_vault {
                steps.push(format!(
                    "{own}: the server makes one in [tenancy] keys_directory when it first \
                     loads the tenant, or put yours there as {tenant}/signing.pem"
                ));
            }
            steps.push(files);
            steps.push(
                "start the server: it writes the import's two records, then serves the tenant"
                    .to_owned(),
            );
        }
        // Files added while no node runs change what the next leader compares, so the nodes
        // start first.
        AnyStore::Postgres(_) => {
            steps.push("start the nodes and wait until one leads and is ready".to_owned());
            if !in_vault {
                steps.push(format!(
                    "{own}: put the same Ed25519 private key on every node, as \
                     {tenant}/signing.pem in [tenancy] keys_directory"
                ));
            }
            steps.push(files + ". The same files on every node");
            steps.push(
                "reload the tenants on the node that leads (POST /admin/tenants/reload): it writes \
                 the import's two records, then serves the tenant. The other nodes refuse a \
                 reload; they read the files when they take the lead. Files added while no node \
                 runs need --accept-cluster-digests at the next takeover"
                    .to_owned(),
            );
        }
    }
    steps.push(check);
    steps
}

#[cfg(test)]
mod tests;
