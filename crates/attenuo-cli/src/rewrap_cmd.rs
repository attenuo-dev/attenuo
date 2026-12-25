//! `attenuo store rewrap-keys`: wrap every key of a stopped store again with the newest version of
//! its KEK, a SQLite file or a Postgres schema (ADR-0040 section 3, plan PR 10). A running server
//! does the same with `POST /admin/encryption/rewrap`; both are one run
//! ([`attenuo_server::encryption::rewrap`]). `store_cmd` decides whether the command runs at all.
//!
//! The store is held as `store enable-encryption` holds it, and the same checks are made first
//! ([`Step`]): no server runs meanwhile. What is left to do is read from the key rows, so a run that
//! was cut off is gone on with by the next one.
//!
//! Exit status: 0 when no key needs an older version, also when that was so before, and when a dry
//! run passed; 2 when a check refused and nothing was written; 1 when a key is left, which is
//! named, and on any other error. A text of the store or of the key service is escaped and cut
//! before it is printed.

use std::collections::BTreeMap;
use std::sync::Arc;

use anyhow::{Context, Result};
use attenuo_audit::enable::check_operator;
use attenuo_audit::{
    EnableCommandError, EncryptionCheck, EncryptionState, KeyRow, ENABLE_ENCRYPTION_SUBJECT_PREFIX,
};
use attenuo_core::TenantId;
use attenuo_server::config::EncryptionSection;
use attenuo_server::encryption::offline::{newest_version, open_key, Command, KeyWrapper};
use attenuo_server::encryption::rewrap::{End, RewrapRun};
use attenuo_server::encryption::start;
use attenuo_server::Config;
use serde_json::json;

use crate::cli::{AnyStore, RewrapKeysArgs};
use crate::enable_cmd::{because, name, shown, store_json, Answer};
use crate::enable_encryption_cmd::{
    check, check_config, failed, in_words, passed, passed_codes, refusal, refused_by, text, Step,
    KEY_SERVICE,
};
use crate::Outcome;

/// A check's refusal: encryption is not on for the store, or was not turned on to the end.
pub(crate) const ENCRYPTION_NOT_ON: &str = "encryption_not_on";

/// `store rewrap-keys` with `args`: run it and print its answer.
pub(crate) fn run(args: &RewrapKeysArgs, json: bool) -> Result<Outcome> {
    start::not_dumpable()?;
    answer(args, open_key)?.print(json)
}

/// Run the command, with the key that `open` opens: everything but the printing. `Err` is exit
/// status 1.
pub(crate) fn answer(
    args: &RewrapKeysArgs,
    open: impl FnOnce(&EncryptionSection) -> Result<Arc<dyn KeyWrapper>>,
) -> Result<Answer> {
    let store = args
        .store
        .store()
        .context("name the store: --db PATH or --url URL")?;
    match check_and_rewrap(args, &store, open) {
        Ok(answer) => Ok(answer),
        Err(EnableCommandError::Refused { code, detail }) => {
            Ok(refused(&store, &[], code, &detail))
        }
        Err(EnableCommandError::NotConfirmed(e)) => {
            Err(anyhow::anyhow!("{}: run it again", shown(&e)))
        }
        Err(EnableCommandError::Failed(e)) => {
            Err(because(e).context(format!("wrapping the keys of {} again", name(&store))))
        }
    }
}

fn refused(store: &AnyStore, checks: &[EncryptionCheck], code: &str, detail: &str) -> Answer {
    refused_by("rewrap-keys", store, checks, code, detail)
}

fn check_and_rewrap(
    args: &RewrapKeysArgs,
    store: &AnyStore,
    open: impl FnOnce(&EncryptionSection) -> Result<Arc<dyn KeyWrapper>>,
) -> Result<Answer, EnableCommandError> {
    check_operator(&args.operator)?;
    let config = Config::load_with_env(&args.config, std::env::vars_os())
        .map(|(config, _)| config)
        .map_err(failed)?;
    let (section, mut checks) = check_config(&config, store);
    let step = Step::begin(store, Command::RewrapKeys)?;
    checks.extend(Step::begun_checks(store).iter().map(|code| passed(code)));
    checks.extend_from_slice(step.checks());
    checks.push(match step.state() {
        Some(EncryptionState::Enabled) => passed(ENCRYPTION_NOT_ON),
        Some(EncryptionState::Unfinished) => refusal(
            ENCRYPTION_NOT_ON,
            "`attenuo store enable-encryption` stopped halfway on it: run that again first".into(),
        ),
        Some(EncryptionState::NotEnabled) => refusal(
            ENCRYPTION_NOT_ON,
            "encryption is not on for it: there is no key to wrap again".into(),
        ),
        // The check of the schema or of a prune says why.
        None => refusal(
            ENCRYPTION_NOT_ON,
            "how far it is encrypted is not known".into(),
        ),
    });
    let mut key = None;
    if let Some(section) = section {
        let opened = open(section).and_then(|k| Ok((newest_version(&*k)?, k)));
        checks.push(check(KEY_SERVICE, opened.as_ref().err().map(text)));
        key = opened
            .ok()
            .map(|(newest, wrapper)| (section, newest, wrapper));
    }
    let first = checks
        .iter()
        .find_map(|c| Some((c.code, c.refused.clone()?)));
    let (Some((section, newest, wrapper)), None) = (key, &first) else {
        let (code, detail) = first.unwrap_or((KEY_SERVICE, "the key was not opened".into()));
        return Ok(refused(store, &checks, code, &detail));
    };

    if args.dry_run {
        return Ok(dry_run(store, &checks, &step.key_rows()?, newest));
    }
    step.lead()?;
    let (ring, run_limits) = step
        .ring(Command::RewrapKeys, section, wrapper)
        .map_err(failed)?;
    let by = format!("{ENABLE_ENCRYPTION_SUBJECT_PREFIX}{}", args.operator);
    let run = ring.rewrap(&*run_limits, &by);
    report(store, run)
}

/// What a run would do: how many keys are wrapped with which version.
fn dry_run(store: &AnyStore, checks: &[EncryptionCheck], rows: &[KeyRow], newest: u32) -> Answer {
    let mut versions = BTreeMap::<u32, usize>::new();
    for row in rows {
        *versions.entry(row.kek_version).or_default() += 1;
    }
    let due: usize = versions.range(..newest).map(|(_, n)| n).sum();
    let told: Vec<_> = versions
        .iter()
        .map(|(version, n)| format!("{n} with version {version}"))
        .collect();
    let words: Vec<_> = checks.iter().map(|c| words(store, c.code)).collect();
    Answer {
        json: json!({
            "ok": true,
            "store": store_json(store),
            "dry_run": true,
            "state": if due == 0 { "nothing_to_do" } else { "keys_left" },
            "kek_version": newest,
            "left": due,
            "checks_passed": passed_codes(checks),
        }),
        lines: vec![
            format!(
                "dry run: every check passed; nothing was written to {}",
                name(store)
            ),
            format!("checked:         {}", words.join("; ")),
            format!("newest version:  {newest}"),
            format!("keys:            {}", told.join(", ")),
            format!("to wrap again:   {due}"),
        ],
        outcome: Outcome::Ok,
    }
}

fn words<'a>(store: &AnyStore, code: &'a str) -> &'a str {
    match code {
        ENCRYPTION_NOT_ON => "encryption is on for it",
        code => in_words(store, code),
    }
}

/// What `run` did.
fn report(store: &AnyStore, run: RewrapRun) -> Result<Answer, EnableCommandError> {
    let place = name(store);
    let state = match run.end {
        End::Finished => "finished",
        End::AtItsBounds | End::RowsLeft => "keys_left",
        End::Stopped(why) => {
            // What it did stands, and the error says so with the number.
            let why = why.into_store_error(&TenantId::default_tenant());
            return Err(failed(format!(
                "{} keys were wrapped again and {} are left; run it again to go on: {why}",
                run.rewrapped, run.left
            )));
        }
    };
    let finished = state == "finished";
    let version = run.version.unwrap_or_default();
    let mut lines = vec![if finished {
        format!(
            "every key of {place} is wrapped with version {version} of the key (state finished)"
        )
    } else {
        format!(
            "{} keys of {place} still need an older version of the key (state keys_left)",
            run.left
        )
    }];
    lines.push(format!("wrapped again:   {}", run.rewrapped));
    lines.push(format!("still left:      {}", run.left));
    // A key with one version has nothing to record.
    if finished && version > 1 {
        lines.push(format!(
            "in the log:      encryption.rewrap, version {version}"
        ));
    }
    lines.extend(run.not_rewrapped.iter().map(|row| {
        format!(
            "left:            {}, wrapped with version {}: {}",
            shown(&row.id),
            row.kek_version,
            shown(&row.why.to_string())
        )
    }));
    let next = next_steps(finished, version, matches!(store, AnyStore::Postgres(_)));
    if !next.is_empty() {
        lines.push("next:".into());
        lines.extend(
            next.iter()
                .enumerate()
                .map(|(i, s)| format!("  {}. {s}", i + 1)),
        );
    }
    Ok(Answer {
        json: json!({
            "ok": finished,
            "store": store_json(store),
            "dry_run": false,
            "state": state,
            "kek_version": version,
            "rewrapped": run.rewrapped,
            "left": run.left,
            "not_rewrapped": run
                .not_rewrapped
                .iter()
                .map(|row| json!({
                    "key_id": row.id,
                    "kek_version": row.kek_version,
                    "reason": row.why.code(),
                    "detail": shown(&row.why.to_string()),
                }))
                .collect::<Vec<_>>(),
            "next_steps": next,
        }),
        lines,
        outcome: if finished {
            Outcome::Ok
        } else {
            Outcome::Exit(1)
        },
    })
}

/// What the operator does next, in order.
fn next_steps(finished: bool, version: u32, postgres: bool) -> Vec<String> {
    if !finished {
        let mut next = vec![
            "keep every older version of the key enabled: what is sealed under a key that is left \
             opens with nothing else"
                .to_owned(),
        ];
        if postgres {
            next.push(
                "look with `attenuo store restore-keys --dry-run` whether a key that is left can \
                 be put back as it was"
                    .to_owned(),
            );
        }
        next.push("run this again once the reasons above are dealt with".to_owned());
        return next;
    }
    // A key with one version has none before it.
    if version <= 1 {
        return Vec::new();
    }
    let mut next = vec![
        "before you turn anything off, run this once more a few minutes from now: it has to say \
         finished with 0 wrapped again, since a part of the key service can see a new version late"
            .to_owned(),
        format!(
            "disable the versions of the key before {version}, and do not destroy them: no key of \
             the store names one of them, but a backup of the store made before now needs them"
        ),
        "give out a new key bundle to everyone who has one: an older one opens only with the \
         version it was made with"
            .to_owned(),
        format!(
            "destroy a version before {version} only when no backup and no copy of the store that \
             needs it is kept"
        ),
    ];
    if postgres {
        next.push(
            "before that, and before `attenuo store purge-replaced-keys`, see that `attenuo store \
             restore-keys --dry-run` says all_open and names no older version"
                .to_owned(),
        );
    }
    next
}

#[cfg(test)]
pub(crate) mod tests;
