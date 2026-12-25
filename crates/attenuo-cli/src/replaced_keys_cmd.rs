//! `attenuo store restore-keys` and `attenuo store purge-replaced-keys`, on a Postgres schema and
//! with its owner's login (ADR-0040, amendment of 2026-12-25 on the stores).
//!
//! A rewrap on Postgres keeps every wrapped key it replaces in a table that no login of the server
//! reaches. The first command looks for keys that do not open and puts back what stood in their
//! place before ([`attenuo_server::encryption::restore`]); the second deletes the kept rows that
//! are older than an age. `store_cmd` decides whether they run at all.
//!
//! Exit status: 0 when every key opens, now or as it was, and after a purge; 2 when a check refused
//! and nothing was written; 4 when a commit was not confirmed (run it again); 1 when a key is lost,
//! which is named, and on any other error. A text of the store or of the key service is escaped and
//! cut before it is printed.

use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use attenuo_audit::postgres::PostgresReplacedKeys;
use attenuo_audit::{EnableCommandError, PostgresConfig};
use attenuo_server::config::EncryptionSection;
use attenuo_server::encryption::offline::{newest_version, open_key, KeyWrapper};
use attenuo_server::encryption::restore::{look, Fault, Restore, RunLimits};
use attenuo_server::encryption::start;
use attenuo_server::Config;
use serde_json::json;

use crate::cli::{AnyStore, PurgeReplacedKeysArgs, RestoreKeysArgs};
use crate::enable_cmd::{because, name, shown, store_json, Answer};
use crate::enable_encryption_cmd::{
    check_config, failed, refused_by, text, KEY_SERVICE, OTHER_KEY,
};
use crate::rewrap_cmd::ENCRYPTION_NOT_ON;
use crate::store_cmd::postgres_config;
use crate::Outcome;

/// `store restore-keys` with `args`: run it and print its answer.
pub(crate) fn restore(args: RestoreKeysArgs, json: bool) -> Result<Outcome> {
    start::not_dumpable()?;
    restored(args, open_key)?.print(json)
}

/// `store purge-replaced-keys` with `args`: run it and print its answer.
pub(crate) fn purge(args: PurgeReplacedKeysArgs, json: bool) -> Result<Outcome> {
    purged(args)?.print(json)
}

/// The answer of `command` on `store` to what it could not do. `Err` is exit status 1.
fn could_not(command: &str, store: &AnyStore, e: EnableCommandError) -> Result<Answer> {
    match e {
        EnableCommandError::Refused { code, detail } => {
            Ok(refused_by(command, store, &[], code, &detail))
        }
        e @ EnableCommandError::NotConfirmed(_) => {
            let text = shown(&e.to_string());
            Ok(Answer {
                json: json!({"ok": false, "not_confirmed": text}),
                lines: vec![
                    format!("A COMMIT WAS NOT CONFIRMED: {text}"),
                    format!(
                        "It may or may not have been made in {}. Run this command again: it reads \
                         the store.",
                        name(store)
                    ),
                ],
                outcome: Outcome::Exit(e.exit_code()),
            })
        }
        EnableCommandError::Failed(e) => {
            Err(because(e).context(format!("store {command} on {}", name(store))))
        }
    }
}

const RESTORE: &str = "restore-keys";
const PURGE: &str = "purge-replaced-keys";

/// Run the first command, with the key that `open` opens: everything but the printing.
fn restored(
    args: RestoreKeysArgs,
    open: impl FnOnce(&EncryptionSection) -> Result<Arc<dyn KeyWrapper>>,
) -> Result<Answer> {
    let (config, dry_run) = (args.config, args.dry_run);
    let postgres = postgres_config(&args.pg);
    let store = AnyStore::Postgres(args.pg);
    put_back(&store, &postgres, &config, dry_run, open).or_else(|e| could_not(RESTORE, &store, e))
}

fn put_back(
    store: &AnyStore,
    postgres: &PostgresConfig,
    config: &std::path::Path,
    dry_run: bool,
    open: impl FnOnce(&EncryptionSection) -> Result<Arc<dyn KeyWrapper>>,
) -> Result<Answer, EnableCommandError> {
    let config = Config::load_with_env(config, std::env::vars_os())
        .map(|(config, _)| config)
        .map_err(failed)?;
    let refused = |code, detail: &str| Ok(refused_by(RESTORE, store, &[], code, detail));
    let (section, checks) = check_config(&config, store);
    let bad = checks.iter().find(|c| c.refused.is_some());
    let section = match (section, bad) {
        (Some(section), None) => section,
        (_, bad) => {
            let bad = bad.map(|c| (c.code, c.refused.as_deref().unwrap_or_default()));
            let (code, detail) = bad.unwrap_or((KEY_SERVICE, "there is no key"));
            return refused(code, detail);
        }
    };
    let step = PostgresReplacedKeys::begin(postgres)?;
    let held = step.held()?;
    if held.keys.is_empty() {
        return refused(ENCRYPTION_NOT_ON, "it holds no key");
    }
    if held.clear {
        return refused(
            ENCRYPTION_NOT_ON,
            "`attenuo store enable-encryption` stopped halfway on it: run that again first",
        );
    }
    let opened = open(section).and_then(|k| Ok((newest_version(&*k)?, k)));
    let (newest, wrapper) = match opened {
        Ok(opened) => opened,
        Err(e) => return refused(KEY_SERVICE, &text(&e)),
    };
    let found = match look(&*wrapper, newest, &held, &step) {
        Ok(found) => found,
        Err(Fault::KeyService(e)) => return refused(KEY_SERVICE, &e.to_string()),
        Err(Fault::Store(e)) => return Err(e),
    };
    if found.open == 0 && found.back.keys.is_empty() {
        let detail = format!(
            "no key of it opens with {} {}, and none that was replaced does: this is not the key \
             it was encrypted with, or a version of it that is needed is disabled",
            wrapper.backend(),
            wrapper.key_ref()
        );
        return refused(OTHER_KEY, &detail);
    }
    if !dry_run && !(found.back.keys.is_empty() && found.back.run_limits.is_none()) {
        step.put_back(&found.back)?;
    }
    Ok(told(store, &found, dry_run))
}

/// What the restore found, and did unless it was a dry run.
fn told(store: &AnyStore, found: &Restore<'_>, dry_run: bool) -> Answer {
    let place = name(store);
    let lost = !found.lost.is_empty() || found.run_limits == RunLimits::Lost;
    let nothing = found.back.keys.is_empty() && found.back.run_limits.is_none();
    let state = match (lost, nothing, dry_run) {
        (true, ..) => "keys_lost",
        (false, true, _) => "all_open",
        (false, false, true) => "can_be_restored",
        (false, false, false) => "restored",
    };
    let mut lines = vec![match state {
        "keys_lost" => {
            format!("{place} has keys that do not open, and nothing kept opens for them")
        }
        "all_open" => format!("every key of {place} opens; nothing was written"),
        "can_be_restored" => {
            format!("dry run: every key of {place} that does not open can be put back")
        }
        _ => format!("every key of {place} opens again"),
    }];
    lines.push(format!("open as they are: {}", found.open));
    let put = if dry_run {
        "can be put back"
    } else {
        "put back"
    };
    for (row, kept) in &found.back.keys {
        lines.push(format!(
            "{put}: {}, as it was before {}, wrapped with version {}",
            shown(&row.id),
            time_text(kept.replaced_at),
            kept.kek_version
        ));
        if found.too_new.contains(&row.id) {
            lines.push(format!(
                "  what stands there names version {}, which the key service does not know. If the \
                 key was rotated a moment ago, wait and run this again",
                row.kek_version.unwrap_or_default()
            ));
        }
    }
    if let Some((_, kept)) = &found.back.run_limits {
        lines.push(format!(
            "{put}: the keys of the run limits, as they were before {}",
            time_text(kept.replaced_at)
        ));
    }
    lines.extend(found.lost.iter().map(|id| format!("lost: {}", shown(id))));
    if found.run_limits == RunLimits::Lost {
        lines.push("lost: the keys of the run limits".to_owned());
    }
    lines.extend(found.unused.iter().map(|id| {
        format!(
            "not a key of the store: {} does not open, and the audit log has no record of it, so \
             nothing is sealed under it",
            shown(id)
        )
    }));
    if let Some(version) = found.needs {
        lines.push(format!(
            "version {version} of the key is needed: keep it and those after it enabled, and run \
             `attenuo store rewrap-keys`"
        ));
    }
    if lost {
        lines.push(
            "enable the older versions of the key and run this again. A key that is lost with every \
             version enabled comes back only with a backup of the store"
                .to_owned(),
        );
    }
    Answer {
        json: json!({
            "ok": !lost,
            "store": store_json(store),
            "dry_run": dry_run,
            "state": state,
            "open": found.open,
            "put_back": found
                .back
                .keys
                .iter()
                .map(|(row, kept)| json!({
                    "key_id": row.id,
                    "kek_version": kept.kek_version,
                    "replaced_at": time_text(kept.replaced_at),
                    "too_new": found.too_new.contains(&row.id),
                }))
                .collect::<Vec<_>>(),
            "run_limit_keys": match found.run_limits {
                RunLimits::Open => "open",
                RunLimits::PutBack => "put_back",
                RunLimits::Lost => "lost",
            },
            "lost": found.lost,
            "not_keys": found.unused,
            "oldest_version_needed": found.needs,
        }),
        lines,
        outcome: if lost { Outcome::Exit(1) } else { Outcome::Ok },
    }
}

fn time_text(at: time::OffsetDateTime) -> String {
    at.format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

fn purged(args: PurgeReplacedKeysArgs) -> Result<Answer> {
    let (days, dry_run) = (args.older_than_days, args.dry_run);
    let postgres = postgres_config(&args.pg);
    let store = AnyStore::Postgres(args.pg);
    let age = Duration::from_secs(u64::from(days) * 24 * 3600);
    let purged = PostgresReplacedKeys::begin(&postgres).and_then(|step| step.purge(age, dry_run));
    let rows = match purged {
        Ok(rows) => rows,
        Err(e) => return could_not(PURGE, &store, e),
    };
    let did = if dry_run {
        "dry run: nothing was deleted from"
    } else {
        "deleted from"
    };
    Ok(Answer {
        json: json!({
            "ok": true,
            "store": store_json(&store),
            "dry_run": dry_run,
            "older_than_days": days,
            "rows": rows,
        }),
        lines: vec![format!(
            "{did} {}: {rows} kept rows that were replaced more than {days} days ago",
            name(&store)
        )],
        outcome: Outcome::Ok,
    })
}

#[cfg(test)]
mod tests;
