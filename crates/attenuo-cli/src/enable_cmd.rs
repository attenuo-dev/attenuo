//! `attenuo store enable-tenancy`: turn tenancy on for a stopped store, a SQLite file or a
//! Postgres schema (ADR-0039 section 7; [`attenuo_audit::sqlite::enable_tenancy`] and its
//! Postgres twin make the checks and the write). This module reads the flags, runs the step
//! and says what was checked, what was written and what comes next.
//!
//! Exit status: 0 when the store was marked, when it was pending or enabled already, or when a
//! dry run passed; 2 when a check refused and nothing was written; 4 when the commit was not
//! confirmed (run it again, it reads the marker); 1 on any other error. A refusal's
//! text and a stored key id come from the store: they are escaped and cut before they are
//! printed.

use anyhow::{Context, Result};
use attenuo_audit::enable::{
    marker_digest, REFUSED_CHAIN_BROKEN, REFUSED_IMPORT_PENDING, REFUSED_IN_USE, REFUSED_LATCHED,
    REFUSED_NETWORK_FILESYSTEM, REFUSED_NOT_OWNER, REFUSED_PRUNE_UNFINISHED,
    REFUSED_SCHEMA_NOT_CURRENT, REFUSED_TENANT_ROWS,
};
use attenuo_audit::enable_encryption::{
    REFUSED_CONSOLE_ACCOUNTS, REFUSED_PENDING_RECORDS, REFUSED_TENANCY,
};
use attenuo_audit::{
    AuditError, EnableCommand, EnableCommandError, EnableReport, TenancyMarker, TenancyProgress,
    TenancyState,
};
use serde_json::{json, Value};
use time::OffsetDateTime;

use crate::cli::{AnyStore, EnableTenancyArgs, PostgresArgs};
use crate::{print_json, render, Outcome};

/// The refusal of a real run without `--acknowledge-no-way-back`, made before the store is
/// opened.
pub(crate) const NOT_ACKNOWLEDGED: &str = "not_acknowledged";

/// `store enable-tenancy` with `args`: run it and print its answer.
pub(crate) fn run(args: &EnableTenancyArgs, json: bool) -> Result<Outcome> {
    answer(args, OffsetDateTime::now_utc())?.print(json)
}

/// What an offline command says and its exit status.
#[derive(Debug)]
pub(crate) struct Answer {
    /// The answer with `--json`.
    pub(crate) json: Value,
    /// The answer for a person: standard output for a report, standard error for a refusal.
    pub(crate) lines: Vec<String>,
    pub(crate) outcome: Outcome,
}

impl Answer {
    pub(crate) fn print(self, json: bool) -> Result<Outcome> {
        if json {
            print_json(&self.json)?;
        } else if self.outcome == Outcome::Ok {
            for l in &self.lines {
                outln!("{l}")?;
            }
        } else {
            for l in &self.lines {
                errln!("{l}");
            }
        }
        Ok(self.outcome)
    }
}

/// Run the command at `now`: everything but the printing. `Err` is exit status 1.
fn answer(args: &EnableTenancyArgs, now: OffsetDateTime) -> Result<Answer> {
    let store = args
        .store
        .store()
        .context("name the store: --db PATH or --url URL")?;
    if !args.dry_run && !args.acknowledge_no_way_back {
        return Ok(refused(
            &store,
            NOT_ACKNOWLEDGED,
            "tenancy cannot be turned off again for a store: the only way back is a backup made \
             before. Back the store up, make the checks with --dry-run, then run this again with \
             --acknowledge-no-way-back",
        ));
    }
    let ask = EnableCommand {
        operator: args.operator.clone(),
        dry_run: args.dry_run,
        at: now,
    };
    let result = match &store {
        AnyStore::Sqlite(db) => attenuo_audit::sqlite::enable_tenancy(db, &ask),
        AnyStore::Postgres(pg) => on_postgres(pg, &ask)?,
    };
    match result {
        Ok(report) => Ok(reported(&store, &report, args.dry_run)),
        Err(e) => failed(&store, e),
    }
}

#[cfg(feature = "postgres")]
fn on_postgres(
    pg: &PostgresArgs,
    ask: &EnableCommand,
) -> Result<Result<EnableReport, EnableCommandError>> {
    Ok(attenuo_audit::postgres::enable_tenancy(
        &crate::store_cmd::postgres_config(pg),
        ask,
    ))
}

#[cfg(not(feature = "postgres"))]
fn on_postgres(
    _: &PostgresArgs,
    _: &EnableCommand,
) -> Result<Result<EnableReport, EnableCommandError>> {
    Err(anyhow::anyhow!(
        "this attenuo was built without Postgres support (the `postgres` cargo feature), so \
         `attenuo store enable-tenancy --url` is not available; use a build with it \
         (`cargo install attenuo-cli --features postgres`)"
    ))
}

/// The answer to an error of the step: a refusal, a commit not confirmed, or `Err` for any
/// other error.
fn failed(store: &AnyStore, e: EnableCommandError) -> Result<Answer> {
    let exit = e.exit_code();
    match e {
        EnableCommandError::Refused { code, detail } => Ok(refused(store, code, &detail)),
        EnableCommandError::NotConfirmed(detail) => {
            let text = shown(&detail);
            Ok(Answer {
                json: json!({"ok": false, "not_confirmed": text}),
                lines: vec![
                    format!("THE COMMIT WAS NOT CONFIRMED: {text}"),
                    format!(
                        "Tenancy may or may not be turned on for {}. Start no server; run this \
                         command again: it reads the marker and says which, and writes it when \
                         it is not there.",
                        name(store)
                    ),
                ],
                outcome: Outcome::Exit(exit),
            })
        }
        EnableCommandError::Failed(e) => {
            Err(because(e).context(format!("turning tenancy on for {}", name(store))))
        }
    }
}

/// The store's error, its text escaped and cut: it may quote the store.
pub(crate) fn because(e: AuditError) -> anyhow::Error {
    anyhow::anyhow!("{}", shown(&e.to_string()))
}

/// A refusal: nothing was written. Exit status 2.
fn refused(store: &AnyStore, code: &str, detail: &str) -> Answer {
    let detail = shown(detail);
    Answer {
        json: json!({"ok": false, "refused": {"code": code, "detail": detail}}),
        lines: vec![
            format!("store enable-tenancy refused ({code}): {detail}"),
            format!("nothing was written to {}", name(store)),
        ],
        outcome: Outcome::No,
    }
}

/// What the store is called in a sentence: its file, or its schema.
pub(crate) fn name(store: &AnyStore) -> String {
    match store {
        AnyStore::Sqlite(db) => render::escape_controls(&db.display().to_string()),
        AnyStore::Postgres(pg) => format!("the schema {}", render::escape_controls(&pg.schema)),
    }
}

/// The store in a report's JSON.
pub(crate) fn store_json(store: &AnyStore) -> Value {
    match store {
        AnyStore::Sqlite(db) => json!({"kind": "sqlite", "path": db.display().to_string()}),
        AnyStore::Postgres(pg) => json!({"kind": "postgres", "schema": pg.schema}),
    }
}

/// The refusal codes of the checks the store passed. A store found marked was held to the
/// first of them only: the rest are checks of a store before its mark.
fn checks_passed(store: &AnyStore, marked_before: bool) -> Vec<&'static str> {
    let (first, rest): (&[&str], &[&str]) = match store {
        AnyStore::Sqlite(_) => (
            &[
                REFUSED_NETWORK_FILESYSTEM,
                REFUSED_IN_USE,
                REFUSED_SCHEMA_NOT_CURRENT,
            ],
            &[REFUSED_LATCHED, REFUSED_TENANT_ROWS, REFUSED_CHAIN_BROKEN],
        ),
        AnyStore::Postgres(_) => (
            &[
                REFUSED_NOT_OWNER,
                REFUSED_IN_USE,
                REFUSED_SCHEMA_NOT_CURRENT,
                REFUSED_IMPORT_PENDING,
            ],
            &[
                REFUSED_TENANT_ROWS,
                REFUSED_PRUNE_UNFINISHED,
                REFUSED_CHAIN_BROKEN,
            ],
        ),
    };
    let rest = if marked_before { &[] } else { rest };
    first.iter().chain(rest).copied().collect()
}

/// What a check that passed says, in words.
pub(crate) fn check_in_words<'a>(store: &AnyStore, code: &'a str) -> &'a str {
    match code {
        // A standby holds nothing a check could see.
        REFUSED_IN_USE if matches!(store, AnyStore::Postgres(_)) => {
            "no node leads it, and no other store command runs on it"
        }
        REFUSED_IN_USE => "no server runs on it",
        REFUSED_TENANCY => "tenancy is off for it",
        REFUSED_CONSOLE_ACCOUNTS => "it holds no console accounts or groups",
        REFUSED_PENDING_RECORDS => "every record that waits for its audit log can go into it",
        REFUSED_NETWORK_FILESYSTEM => "it is not known to be on a network filesystem",
        REFUSED_PRUNE_UNFINISHED => "no prune of it stopped halfway",
        REFUSED_SCHEMA_NOT_CURRENT => "its schema is this build's",
        REFUSED_NOT_OWNER => "the login has its owner's rights",
        REFUSED_IMPORT_PENDING => "no import into it is unfinished",
        REFUSED_LATCHED => "its single-writer latch is open",
        REFUSED_TENANT_ROWS => "it holds no tenant chain",
        REFUSED_CHAIN_BROKEN => "its audit log verifies by hash from the last prune on",
        other => other,
    }
}

/// The report of a run that was not refused. Exit status 0.
fn reported(store: &AnyStore, report: &EnableReport, dry_run: bool) -> Answer {
    let place = name(store);
    // A marker just written has none of its records yet.
    let fresh;
    let (state, marked): (&str, Option<&TenancyProgress>) = match report {
        EnableReport::DryRun => (TenancyState::NotEnabled.as_str(), None),
        EnableReport::Marked(marker) => {
            fresh = TenancyState::Pending(TenancyProgress {
                marker: marker.clone(),
                marker_digest: marker_digest(&marker.to_text()),
                platform_record: None,
                platform_done: false,
                default_done: false,
            });
            (fresh.as_str(), fresh.progress())
        }
        EnableReport::Already(state) => (state.as_str(), state.progress()),
    };
    let written = matches!(report, EnableReport::Marked(_));
    let checks = checks_passed(store, matches!(report, EnableReport::Already(_)));
    let next = next_steps(store, report);
    let json = json!({
        "ok": true,
        "store": store_json(store),
        "dry_run": dry_run,
        "written": written,
        "state": state,
        "checks_passed": checks,
        "marker": marked.map(|p| marker_json(&p.marker, &p.marker_digest)),
        "records": marked.map(records_json),
        "next_steps": next,
    });

    let mut lines = vec![match (report, state) {
        (EnableReport::DryRun, _) => {
            format!("dry run: every check passed; nothing was written to {place}")
        }
        (EnableReport::Marked(_), _) => format!(
            "{place} is marked for tenancy (state {state}); the first server that starts with \
             tenancy on finishes it"
        ),
        (EnableReport::Already(_), "pending") => format!(
            "{place} was marked for tenancy already (state {state}), and no server finished it \
             yet; nothing was written"
        ),
        (EnableReport::Already(_), _) => {
            format!("tenancy is on for {place} already (state {state}); nothing was written")
        }
    }];
    lines.push(format!(
        "checked:         {}",
        checks
            .iter()
            .map(|c| check_in_words(store, c))
            .collect::<Vec<_>>()
            .join("; ")
    ));
    if let Some(p) = marked {
        lines.extend(marked_lines(p));
    }
    lines.push("next:".into());
    lines.extend(
        next.iter()
            .enumerate()
            .map(|(i, s)| format!("  {}. {s}", i + 1)),
    );
    Answer {
        json,
        lines,
        outcome: Outcome::Ok,
    }
}

fn marker_json(m: &TenancyMarker, digest: &str) -> Value {
    json!({
        "sha256": digest,
        "operator": m.operator,
        "at": render::fmt_time(m.at),
        "min_reader_version_before": m.reader_before,
        "min_reader_version": attenuo_core::RECORD_FORMAT_TENANCY,
        "default_head_seq": m.default_head,
        "digests_in_force": m.pre_enable_in_force.map(|f| json!({"epoch": f.epoch, "seq": f.seq})),
    })
}

/// The two records the first server writes, each with its id and whether it is there, and the
/// id of the platform chain's key, which the first of them names.
fn records_json(p: &TenancyProgress) -> Value {
    json!({
        "platform": {
            "id": p.marker.platform_record_id.to_string(),
            "written": p.platform_done,
            "kid": p.platform_kid().map(shown),
        },
        "default": {
            "id": p.marker.default_record_id.to_string(),
            "written": p.default_done,
        },
    })
}

fn marked_lines(p: &TenancyProgress) -> Vec<String> {
    let m = &p.marker;
    let done = |d: bool| if d { "written" } else { "not written yet" };
    let mut out = vec![
        format!(
            "marker:          sha256 {}, by {} at {}",
            p.marker_digest,
            m.operator,
            render::fmt_time(m.at)
        ),
        format!(
            "reader version:  {} (it was {}): an attenuo that reads less refuses this store",
            attenuo_core::RECORD_FORMAT_TENANCY,
            m.reader_before
        ),
        format!("audit log head:  seq {} when it was marked", m.default_head),
    ];
    if let Some(f) = m.pre_enable_in_force {
        out.push(format!(
            "in force:        the cluster's digests of epoch {}, seq {}, are the last ones the \
             [issuer] key may vouch for",
            f.epoch, f.seq
        ));
    }
    out.push(format!(
        "platform record: {} {} (the platform chain's first)",
        m.platform_record_id,
        done(p.platform_done)
    ));
    out.push(format!(
        "default record:  {} {} (in the default chain)",
        m.default_record_id,
        done(p.default_done)
    ));
    out.push(match p.platform_kid() {
        Some(kid) => format!("platform key:    kid {}", shown(kid)),
        None if p.platform_done => {
            "platform key:    not known here: the platform chain's first record is not kept".into()
        }
        None => {
            "platform key:    none named yet; the platform chain's first record will name it".into()
        }
    });
    out
}

/// What the operator does next, in order.
fn next_steps(store: &AnyStore, report: &EnableReport) -> Vec<String> {
    let postgres = matches!(store, AnyStore::Postgres(_));
    let backup = "back up the platform key at once: no server starts on this store without it. \
                  With [tenancy] keys_directory the first server made it, in \
                  <keys_directory>/platform/signing.pem; with [tenancy.vault], back Vault up"
        .to_owned();
    let config = "[server] public_url, a place for the admin API ([admin] listen) when its host \
                  is not loopback, the [tenancy] section with its directory, egress_allow and \
                  the place of the keys, and a scope or a tenant on every \
                  [[admin.operators]] entry";
    let vault = "with [tenancy.vault], make the platform chain's key in Vault and pin it in the \
                 config of every server before the first start: a server never makes a key there";
    let finish = || {
        let mut out = vec![
            format!(
                "set [tenancy] enabled = true in the config of every server of this store, \
                 with what a start then asks for: {config}. A server without it, or a build \
                 that does not read record format 2, refuses this store from now on"
            ),
            vault.to_owned(),
        ];
        if postgres {
            out.push(
                "start one node and wait until it leads and is ready: it finishes turning \
                 tenancy on"
                    .to_owned(),
            );
            out.push(backup.clone());
            out.push(
                "give every other node the same platform key, then start it: with \
                 keys_directory, share it between the nodes or copy platform/signing.pem from \
                 the first one; with [tenancy.vault], every node has the same pin"
                    .to_owned(),
            );
        } else {
            out.push("start the server: it finishes turning tenancy on".to_owned());
            out.push(backup.clone());
        }
        out.push(
            "keep the backup made before this step: it is the only way back to a store without \
             tenancy"
                .to_owned(),
        );
        out
    };
    match report {
        EnableReport::DryRun => vec![
            "keep every server stopped, and back the store up: it is the only way back".to_owned(),
            format!("have the config ready that the first start will ask for: {config}"),
            format!(
                "run this again with --acknowledge-no-way-back in place of --dry-run. It reads \
                 the whole audit log again{}",
                if postgres {
                    ", and until it ends no node can take the lead"
                } else {
                    ""
                }
            ),
        ],
        EnableReport::Marked(_) => finish(),
        EnableReport::Already(state) => match **state {
            TenancyState::Enabled(_) => vec![backup],
            _ => finish(),
        },
    }
}

/// `text` of the store, or of an error that may quote it, as it is printed: one line, escaped
/// and cut as the library's own errors are ([`attenuo_core::display_text::bounded`]).
pub(crate) fn shown(text: &str) -> String {
    const MAX: usize = 1024;
    attenuo_core::display_text::bounded(text, MAX)
}

#[cfg(test)]
pub(crate) mod tests;
