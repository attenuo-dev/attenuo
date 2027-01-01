//! `attenuo store enable-encryption`: turn encryption with a customer-held key on for a stopped
//! store, a SQLite file or a Postgres schema (ADR-0040 section 8, plan PR 7). `attenuo-audit`
//! checks and writes the store ([`SqliteEncryptionStep`] and its Postgres twin),
//! `attenuo-server` opens the key and makes the first keys
//! ([`attenuo_server::encryption::offline`]). This module reads the flags and the config, puts
//! the two together and says what was checked, what was written and what comes next. `store_cmd`
//! decides whether the command runs at all.
//!
//! Every check is made before the first write, and one that refuses keeps no other from being
//! made, so a dry run names all that has to be put right. Then, each safe to run again:
//!
//! 1. the record of the step and the raised `min_reader_version`, in one transaction;
//! 2. the first index key and a data key of this process, by the key ring, with their records;
//! 3. the keys of the run limits, sealed under that data key, whose row is then retired.
//!
//! A run that stops between them leaves a store no server starts on, and the next run goes on
//! from what the store holds.
//!
//! Exit status: 0 when encryption is on, now or already, or when a dry run passed; 2 when a
//! check refused and nothing was written; 4 when a commit was not confirmed (run it again, it
//! reads the store); 1 on any other error, also one after the first write. A text of the store
//! or of the key service is escaped and cut before it is printed.

use std::sync::Arc;

use anyhow::{Context, Result};
use attenuo_audit::enable::{check_operator, REFUSED_IN_USE, REFUSED_NETWORK_FILESYSTEM};
use attenuo_audit::enable_encryption::{REFUSED_HMAC_KEYS, REFUSED_TENANCY};
use attenuo_audit::record_seal::ChainKeyRecords;
use attenuo_audit::sqlite::SqliteEncryptionStep;
use attenuo_audit::value_seal::TenantSealer;
use attenuo_audit::{
    enable_encryption_record, EnableCommandError, EncryptionCheck, EncryptionState, KeyRow,
    RunLimitKeysIn, SqliteAudit, SqliteLeaseStore,
};
use attenuo_core::DecisionRecord;
use attenuo_server::config::EncryptionSection;
use attenuo_server::encryption::offline::{
    open_key, opens_rows, Command, KeyWrapper, OfflineRing, RowsNotOpened,
};
use attenuo_server::encryption::start;
use attenuo_server::Config;
use serde_json::{json, Value};
use time::OffsetDateTime;

use crate::cli::{AnyStore, EnableEncryptionArgs};
use crate::enable_cmd::{
    because, check_in_words, name, shown, store_json, Answer, NOT_ACKNOWLEDGED,
};
use crate::Outcome;

/// A check's refusal: the config has no usable `[encryption]` section.
pub(crate) const ENCRYPTION_SECTION: &str = "encryption_section";
/// A check's refusal: the config turns tenancy on.
pub(crate) const TENANCY_CONFIG: &str = "tenancy_config";
/// A check's refusal: the config lets an identity provider send console accounts.
pub(crate) const CONSOLE_SCIM_CONFIG: &str = "console_scim_config";
/// A check's refusal: the key file is in the directory of the store it protects.
pub(crate) const KEY_BESIDE_STORE: &str = "key_beside_store";
/// A check's refusal: the key service cannot be used now, or does not wrap keys.
pub(crate) const KEY_SERVICE: &str = "key_service";
/// A check's refusal: the keys an earlier run left in the store are another key's.
pub(crate) const OTHER_KEY: &str = "other_key";

/// `store enable-encryption` with `args`: run it and print its answer.
pub(crate) fn run(args: &EnableEncryptionArgs, json: bool) -> Result<Outcome> {
    start::not_dumpable()?;
    answer(args, OffsetDateTime::now_utc())?.print(json)
}

/// Run the command at `now`: everything but the printing. `Err` is exit status 1.
fn answer(args: &EnableEncryptionArgs, now: OffsetDateTime) -> Result<Answer> {
    answer_with(args, now, open_key)
}

/// Run it with the key that `open` opens.
pub(crate) fn answer_with(
    args: &EnableEncryptionArgs,
    now: OffsetDateTime,
    open: impl FnOnce(&EncryptionSection) -> Result<Arc<dyn KeyWrapper>>,
) -> Result<Answer> {
    let store = args
        .store
        .store()
        .context("name the store: --db PATH or --url URL")?;
    if !args.dry_run && !args.acknowledge_no_way_back {
        return Ok(refused(
            &store,
            &[],
            NOT_ACKNOWLEDGED,
            "encryption cannot be turned off again for a store, and without its key nothing \
             sealed can be read: the only way back is a backup made before. Back the store up \
             and the key too, make the checks with --dry-run, then run this again with \
             --acknowledge-no-way-back",
        ));
    }
    match check_and_write(args, &store, now, open) {
        Ok(answer) => Ok(answer),
        Err(EnableCommandError::Refused { code, detail }) => {
            Ok(refused(&store, &[], code, &detail))
        }
        Err(e @ EnableCommandError::NotConfirmed(_)) => {
            let exit = e.exit_code();
            Ok(not_confirmed(&store, &e, exit))
        }
        Err(EnableCommandError::Failed(e)) => {
            Err(because(e).context(format!("turning encryption on for {}", name(&store))))
        }
    }
}

/// The answer to `args` on `store`; a refusal of a write is an `Err`.
fn check_and_write(
    args: &EnableEncryptionArgs,
    store: &AnyStore,
    now: OffsetDateTime,
    open: impl FnOnce(&EncryptionSection) -> Result<Arc<dyn KeyWrapper>>,
) -> Result<Answer, EnableCommandError> {
    check_operator(&args.operator)?;
    let config = Config::load_with_env(&args.config, std::env::vars_os())
        .map(|(config, _)| config)
        .map_err(failed)?;
    let (section, mut checks) = check_config(&config, store);

    let step = match Step::begin(store, Command::EnableEncryption) {
        Ok(step) => Some(step),
        Err(EnableCommandError::Refused { code, detail }) => {
            checks.push(refusal(code, detail));
            None
        }
        Err(e) => return Err(e),
    };
    if let Some(step) = &step {
        let begun = Step::begun_checks(store).iter().map(|code| passed(code));
        checks.extend(begun);
        if step.state() == Some(EncryptionState::Enabled) {
            // The rest are checks of a store before the step, and the key is the servers' to
            // open.
            let held = Step::begun_checks(store);
            let done = Report::Already {
                dry_run: args.dry_run,
                wal_left: !args.dry_run && !step.empty_wal()?,
            };
            return Ok(report(store, &done, held, None));
        }
        checks.extend_from_slice(step.checks());
    }
    let mut key = None;
    if let Some(section) = section {
        let opened = open(section);
        checks.push(check(KEY_SERVICE, opened.as_ref().err().map(text)));
        key = opened.ok().map(|wrapper| (section, wrapper));
    }
    if let (Some(step), Some((_, wrapper))) = (&step, &key) {
        // An older schema has no table of them.
        if step.state().is_some() {
            checks.push(rows_check(&**wrapper, &step.key_rows()?));
        }
    }

    let (Some(step), Some((section, wrapper)), None) =
        (step, key, checks.iter().find(|c| c.refused.is_some()))
    else {
        let first = checks
            .iter()
            .find_map(|c| Some((c.code, c.refused.clone()?)));
        // A key that was not opened and a store that was not begun each left a refusal.
        let (code, detail) = first.unwrap_or((KEY_SERVICE, "the key was not opened".into()));
        return Ok(refused(store, &checks, code, &detail));
    };
    let about = Key {
        backend: wrapper.backend().to_owned(),
        key_ref: wrapper.key_ref().to_owned(),
    };
    let codes: Vec<&str> = checks.iter().map(|c| c.code).collect();
    if args.dry_run {
        let begun = step.state() == Some(EncryptionState::Unfinished);
        return Ok(report(
            store,
            &Report::DryRun { begun },
            &codes,
            Some(&about),
        ));
    }

    let record = enable_encryption_record(
        &args.operator,
        &about.backend,
        &about.key_ref,
        uuid::Uuid::new_v4(),
        now,
    )?;
    write(&step, section, &wrapper, record)?;
    // The step is done, so an error here is not one of the run: the next step says what is left.
    let done = Report::Enabled {
        wal_left: !step.empty_wal().unwrap_or(false),
    };
    Ok(report(store, &done, &codes, Some(&about)))
}

/// Every write of the step, once its checks passed. A node that led after them is the refusal
/// `in_use`, before the first write.
fn write(
    step: &Step,
    section: &EncryptionSection,
    wrapper: &Arc<dyn KeyWrapper>,
    record: DecisionRecord,
) -> Result<(), EnableCommandError> {
    // A store its own handles refuse is not left half done: they are opened once before the first
    // write, and again after it, on what it left.
    step.lead()?;
    let command = Command::EnableEncryption;
    drop(
        step.ring(command, section, wrapper.clone())
            .map_err(failed)?,
    );
    step.record(record)?;
    // From here on no server starts on the store until the step is finished, whatever fails.
    let unfinished = |e: EnableCommandError| match e {
        EnableCommandError::NotConfirmed(_) => e,
        e => failed(format!(
            "it began and is not finished: no server starts on the store until this command, \
             run again, finishes it: {e}"
        )),
    };
    let (ring, _) = step
        .ring(command, section, wrapper.clone())
        .map_err(|e| unfinished(failed(e)))?;
    step.seal_hmac_keys(&**ring.sealer()).map_err(unfinished)?;
    Ok(())
}

/// An error with the text `e`, which is escaped and cut when it is printed.
pub(crate) fn failed(e: impl std::fmt::Display) -> EnableCommandError {
    EnableCommandError::Failed(attenuo_audit::AuditError::Storage(format!("{e:#}")))
}

pub(crate) fn text(e: &anyhow::Error) -> String {
    format!("{e:#}")
}

pub(crate) fn check(code: &'static str, refused: Option<String>) -> EncryptionCheck {
    EncryptionCheck { code, refused }
}

pub(crate) fn refusal(code: &'static str, detail: String) -> EncryptionCheck {
    check(code, Some(detail))
}

pub(crate) fn passed(code: &'static str) -> EncryptionCheck {
    check(code, None)
}

/// The checks of the config, and its `[encryption]` section when that can be used.
pub(crate) fn check_config<'a>(
    config: &'a Config,
    store: &AnyStore,
) -> (Option<&'a EncryptionSection>, Vec<EncryptionCheck>) {
    let held = match &config.encryption {
        None => Err(
            "the config has no [encryption] section: it names the key, and every server of the \
             store needs it from now on"
                .to_owned(),
        ),
        Some(section) => section.check().map(|()| section).map_err(|e| text(&e)),
    };
    let mut checks = vec![
        check(ENCRYPTION_SECTION, held.as_ref().err().cloned()),
        check(
            TENANCY_CONFIG,
            start::tenancy_is_off(config).err().as_ref().map(text),
        ),
        check(
            CONSOLE_SCIM_CONFIG,
            start::console_scim_is_off(config).err().as_ref().map(text),
        ),
    ];
    let section = held.ok();
    if let (Some(key), AnyStore::Sqlite(db)) = (section.and_then(|s| s.key_path.as_ref()), store) {
        checks.push(check(
            KEY_BESIDE_STORE,
            start::key_is_apart(key, db).err().as_ref().map(text),
        ));
    }
    (section, checks)
}

/// The check that `wrapper` is the key of `rows`, which an earlier run left: with another one
/// the store would hold keys of both, and an operator who gave the wrong file would learn it
/// too late.
pub(crate) fn rows_check(wrapper: &dyn KeyWrapper, rows: &[KeyRow]) -> EncryptionCheck {
    rows_answer(opens_rows(wrapper, rows))
}

/// See [`rows_check`]: a key service that cannot be asked says nothing about the key.
fn rows_answer(answer: Result<(), RowsNotOpened>) -> EncryptionCheck {
    match answer {
        Ok(()) => passed(OTHER_KEY),
        Err(RowsNotOpened::Refused { id, kek_ref }) => refusal(
            OTHER_KEY,
            format!(
                "the key `{id}`, which an earlier run of this command left in the store, was \
                 wrapped by another key (`{kek_ref}`), or its row was changed: run it with the \
                 key of that run"
            ),
        ),
        Err(RowsNotOpened::Unavailable(e)) => refusal(
            KEY_SERVICE,
            format!("the keys an earlier run left in the store could not be checked: {e}"),
        ),
    }
}

/// The key, as it is told.
struct Key {
    backend: String,
    key_ref: String,
}

/// The store's side of the step, and of a rewrap (`rewrap_cmd`), which works on a store that the
/// step is finished on.
pub(crate) enum Step {
    Sqlite(SqliteEncryptionStep),
    #[cfg(feature = "postgres")]
    Postgres(
        Box<attenuo_audit::postgres::PostgresEncryptionStep>,
        Box<attenuo_audit::PostgresConfig>,
    ),
}

/// Call the method of the same name of either side.
macro_rules! either {
    ($self:ident, $s:ident => $call:expr) => {
        match $self {
            Step::Sqlite($s) => $call,
            #[cfg(feature = "postgres")]
            Step::Postgres($s, _) => $call,
        }
    };
}

impl Step {
    /// Hold `store` for `command` and make every check of it.
    pub(crate) fn begin(store: &AnyStore, command: Command) -> Result<Self, EnableCommandError> {
        // Its name is that of a node in the leader lease, which a file has not.
        let node = command.node();
        match store {
            AnyStore::Sqlite(db) => SqliteEncryptionStep::begin(db).map(Self::Sqlite),
            #[cfg(feature = "postgres")]
            AnyStore::Postgres(pg) => {
                let config = crate::store_cmd::postgres_config(pg);
                attenuo_audit::postgres::PostgresEncryptionStep::begin_as(&config, node)
                    .map(|step| Self::Postgres(Box::new(step), Box::new(config)))
            }
            #[cfg(not(feature = "postgres"))]
            AnyStore::Postgres(_) => Err(failed(format!(
                "this attenuo was built without Postgres support (the `postgres` cargo \
                 feature), so `attenuo {} --url` is not available; use a build with it \
                 (`cargo install attenuo-cli --features postgres`)",
                node.replacen('-', " ", 1)
            ))),
        }
    }

    /// The checks a step that began has passed by that, beside the ones it lists.
    pub(crate) fn begun_checks(store: &AnyStore) -> &'static [&'static str] {
        match store {
            AnyStore::Sqlite(_) => &[REFUSED_NETWORK_FILESYSTEM, REFUSED_IN_USE],
            AnyStore::Postgres(_) => &[attenuo_audit::enable::REFUSED_NOT_OWNER, REFUSED_IN_USE],
        }
    }

    pub(crate) fn state(&self) -> Option<EncryptionState> {
        either!(self, s => s.state())
    }

    pub(crate) fn checks(&self) -> &[EncryptionCheck] {
        either!(self, s => s.checks())
    }

    pub(crate) fn key_rows(&self) -> Result<Vec<KeyRow>, EnableCommandError> {
        either!(self, s => s.key_rows())
    }

    /// Lead the store from here on, on Postgres: a refusal because a node leads keeps its code.
    pub(crate) fn lead(&self) -> Result<(), EnableCommandError> {
        match self {
            Self::Sqlite(_) => Ok(()),
            #[cfg(feature = "postgres")]
            Self::Postgres(step, _) => step.fence().map(drop),
        }
    }

    /// Whether the file has no write-ahead log that can hold a key from before, tried again. On
    /// Postgres it is not the command's to empty: [`clear_copies`] tells the operator of it.
    fn empty_wal(&self) -> Result<bool, EnableCommandError> {
        match self {
            Self::Sqlite(step) => step.empty_wal(),
            #[cfg(feature = "postgres")]
            Self::Postgres(..) => Ok(true),
        }
    }

    fn record(&self, record: DecisionRecord) -> Result<bool, EnableCommandError> {
        either!(self, s => s.record(record))
    }

    fn seal_hmac_keys(&self, sealer: &dyn TenantSealer) -> Result<bool, EnableCommandError> {
        either!(self, s => s.seal_hmac_keys(sealer))
    }

    /// The key ring of `command` over handles of its own on the store, after the record of the step
    /// is there, and the handle that has the keys of the run limits.
    pub(crate) fn ring(
        &self,
        command: Command,
        section: &EncryptionSection,
        wrapper: Arc<dyn KeyWrapper>,
    ) -> Result<(OfflineRing, Arc<dyn RunLimitKeysIn>)> {
        match self {
            Self::Sqlite(step) => {
                let log: Arc<dyn ChainKeyRecords> = Arc::new(SqliteAudit::open(step.path())?);
                let rows = SqliteLeaseStore::open_for_key_rows(step.path(), Default::default())?;
                let rows = Arc::new(rows);
                let may_write = Arc::new(|| Ok(()));
                let ring =
                    OfflineRing::new(command, section, wrapper, log, rows.clone(), 0, may_write)?;
                Ok((ring, rows))
            }
            #[cfg(feature = "postgres")]
            Self::Postgres(step, config) => {
                use attenuo_audit::{AuditError, PostgresAudit, PostgresLeaseStore};
                let fence = step.fence()?;
                let epoch = fence.held_epoch().unwrap_or_default();
                let log: Arc<dyn ChainKeyRecords> = Arc::new(PostgresAudit::open(config, &fence)?);
                let rows = Arc::new(PostgresLeaseStore::open_for_key_rows(config, &fence)?);
                let may_write = Arc::new(move || match fence.epoch() {
                    Some(_) => Ok(()),
                    None => Err(AuditError::LeaderFenced {
                        epoch: fence.held_epoch(),
                    }),
                });
                let ring = OfflineRing::new(
                    command,
                    section,
                    wrapper,
                    log,
                    rows.clone(),
                    epoch,
                    may_write,
                )?;
                Ok((ring, rows))
            }
        }
    }
}

/// A refusal of this command.
fn refused(store: &AnyStore, checks: &[EncryptionCheck], code: &str, detail: &str) -> Answer {
    refused_by("enable-encryption", store, checks, code, detail)
}

/// A refusal of `store <command>`: nothing was written. Exit status 2. `checks` are all that were
/// made.
pub(crate) fn refused_by(
    command: &str,
    store: &AnyStore,
    checks: &[EncryptionCheck],
    code: &str,
    detail: &str,
) -> Answer {
    let detail = shown(detail);
    let others: Vec<(&str, String)> = checks
        .iter()
        .filter_map(|c| Some((c.code, shown(c.refused.as_deref()?))))
        .collect();
    let mut lines = vec![format!("store {command} refused ({code}): {detail}")];
    lines.extend(
        others
            .iter()
            .filter(|(c, _)| *c != code)
            .map(|(c, d)| format!("also refused ({c}): {d}")),
    );
    lines.push(format!("nothing was written to {}", name(store)));
    Answer {
        json: json!({
            "ok": false,
            "refused": {"code": code, "detail": detail},
            "checks_refused": others
                .iter()
                .map(|(c, d)| json!({"code": c, "detail": d}))
                .collect::<Vec<_>>(),
            "checks_passed": passed_codes(checks),
        }),
        lines,
        outcome: Outcome::No,
    }
}

pub(crate) fn passed_codes(checks: &[EncryptionCheck]) -> Vec<&'static str> {
    let passed = checks.iter().filter(|c| c.refused.is_none());
    passed.map(|c| c.code).collect()
}

fn not_confirmed(store: &AnyStore, e: &EnableCommandError, exit: u8) -> Answer {
    let text = shown(&e.to_string());
    Answer {
        json: json!({"ok": false, "not_confirmed": text}),
        lines: vec![
            format!("A COMMIT WAS NOT CONFIRMED: {text}"),
            format!(
                "Encryption may or may not be turned on for {}, or only begun. Start no server; \
                 run this command again: it reads the store and finishes what is missing.",
                name(store)
            ),
        ],
        outcome: Outcome::Exit(exit),
    }
}

/// What a run that was not refused did.
enum Report {
    /// Every check passed; `begun`: an earlier run stopped halfway.
    DryRun {
        /// See the variant.
        begun: bool,
    },
    /// Encryption is on, by this run (and an earlier one that began).
    Enabled {
        /// The write-ahead log of the file could not be emptied.
        wal_left: bool,
    },
    /// It was on before.
    Already {
        /// The run was a dry run.
        dry_run: bool,
        /// See [`Report::Enabled`].
        wal_left: bool,
    },
}

/// What a check that passed says, in words.
pub(crate) fn in_words<'a>(store: &AnyStore, code: &'a str) -> &'a str {
    match code {
        ENCRYPTION_SECTION => "the config has an [encryption] section that holds together",
        // One word for the config and the store.
        TENANCY_CONFIG => "the config does not turn tenancy on",
        CONSOLE_SCIM_CONFIG => "the config has no [admin_ui.scim]",
        REFUSED_TENANCY => "the store holds no tenant",
        KEY_BESIDE_STORE => "the key file is not in the store's directory",
        KEY_SERVICE => "the key service wraps a key and gives it back",
        OTHER_KEY => "no key of another key service is in it",
        REFUSED_HMAC_KEYS => "the three keys of its run limits are whole",
        code => check_in_words(store, code),
    }
}

/// The report of a run that was not refused. Exit status 0.
fn report(store: &AnyStore, what: &Report, checks: &[&str], key: Option<&Key>) -> Answer {
    let place = name(store);
    let state = match what {
        Report::DryRun { begun: true } => EncryptionState::Unfinished,
        Report::DryRun { begun: false } => EncryptionState::NotEnabled,
        Report::Enabled { .. } | Report::Already { .. } => EncryptionState::Enabled,
    }
    .as_str();
    let next = next_steps(store, what, key);
    let json = json!({
        "ok": true,
        "store": store_json(store),
        "dry_run": matches!(what, Report::DryRun { .. } | Report::Already { dry_run: true, .. }),
        "written": matches!(what, Report::Enabled { .. }),
        "state": state,
        "checks_passed": checks,
        "key": key.map_or(Value::Null, |k| {
            json!({"backend": k.backend, "key_ref": k.key_ref})
        }),
        "next_steps": next,
    });
    let mut lines = vec![match what {
        Report::DryRun { begun: false } => {
            format!("dry run: every check passed; nothing was written to {place}")
        }
        Report::DryRun { begun: true } => format!(
            "dry run: every check passed; an earlier run of this command stopped halfway on \
             {place}, and the next one finishes it; nothing was written"
        ),
        Report::Enabled { .. } => format!("encryption is on for {place} (state {state})"),
        Report::Already { .. } => {
            format!("encryption is on for {place} already (state {state}); nothing was written")
        }
    }];
    lines.push(format!(
        "checked:         {}",
        checks
            .iter()
            .map(|c| in_words(store, c))
            .collect::<Vec<_>>()
            .join("; ")
    ));
    if let Some(k) = key {
        lines.push(format!(
            "key:             {} {}",
            k.backend,
            shown(&k.key_ref)
        ));
    }
    lines.push("next:".into());
    lines.extend(
        next.iter()
            .enumerate()
            .map(|(i, s)| format!("  {}. {}", i + 1, shown(s))),
    );
    Answer {
        json,
        lines,
        outcome: Outcome::Ok,
    }
}

/// What the operator does next, in order.
fn next_steps(store: &AnyStore, what: &Report, key: Option<&Key>) -> Vec<String> {
    let keep_key = match key {
        Some(k) if k.backend == "file" => format!(
            "keep a copy of the key file {} apart from every backup of the store: without it \
             nothing that is sealed can be read again, by anyone",
            k.key_ref
        ),
        _ => "keep a backup of the key service (the key itself, not only its name) apart from \
              every backup of the store: without the key nothing that is sealed can be read \
              again, by anyone"
            .to_owned(),
    };
    let everywhere = "have the [encryption] section in the config of every server of this \
                      store: a server without it, or a build that does not read sealed records, \
                      refuses the store";
    let mut out = Vec::new();
    match what {
        Report::DryRun { .. } => {
            out.push(
                "keep every server stopped, and back the store up: it is the only way back"
                    .to_owned(),
            );
            out.push(keep_key);
            // On Postgres there is nothing to do before the step that need not be done after it.
            if let AnyStore::Sqlite(_) = store {
                out.push(format!(
                    "run `attenuo audit compact --db {}`: the free pages of the file can hold rows \
                     that were deleted before, and they stay readable without the key",
                    name(store)
                ));
            }
            out.push(
                "run this again with --acknowledge-no-way-back in place of --dry-run".to_owned(),
            );
        }
        Report::Enabled { wal_left } => {
            if *wal_left {
                out.push(empty_the_wal(store));
            }
            out.extend(clear_copies(store));
            out.push(keep_key);
            out.push(everywhere.to_owned());
            out.push(match store {
                AnyStore::Sqlite(_) => "start the server".to_owned(),
                AnyStore::Postgres(_) => {
                    "start one node, wait until it leads and is ready, then start the others"
                        .to_owned()
                }
            });
            out.push(
                "what was stored before stays readable without the key: the records of the log \
                 before this step, and every backup made before it, which also holds the keys of \
                 the run limits"
                    .to_owned(),
            );
        }
        Report::Already { wal_left, .. } => {
            if *wal_left {
                out.push(empty_the_wal(store));
            }
            // The run that finished the step may have ended before it said so.
            out.extend(clear_copies(store));
            out.push(everywhere.to_owned());
        }
    }
    out
}

/// What the store's own files still hold in the clear after the step, and how each copy goes. The
/// records and the backups from before are told apart from these: nothing takes them away.
fn clear_copies(store: &AnyStore) -> Vec<String> {
    match store {
        AnyStore::Sqlite(_) => vec![format!(
            "if you did not run `attenuo audit compact --db {}` before this step, run it now, \
             before a server starts: the free pages of the file can hold rows that were deleted \
             before, and they stay readable without the key",
            name(store)
        )],
        AnyStore::Postgres(pg) => vec![
            format!(
                "run `{}` in the database as the owner of {}, and again until it says `0 dead row \
                 versions cannot be removed yet`: until then the file of that table and the \
                 statistics on it can hold the keys of the run limits in the clear. What keeps \
                 old rows is an older transaction on the Postgres server, in any database, a \
                 prepared one too, a query on a standby, or a replication slot. A warning that \
                 the table was skipped says that the login is not the owner. The guide on \
                 encrypting stored data says what the file of `pg_statistic` can still hold",
                crate::render::escape_controls(&vacuum_of(&pg.schema)),
                name(store)
            ),
            "the write-ahead log, its archive and what a standby or a tool made of them hold the \
             same old rows for as long as they are kept: keep them for a shorter time, or wait \
             it out"
                .to_owned(),
        ],
    }
}

/// The statement after which the file of `budget_meta` in `schema` and the statistics on it hold
/// no key in the clear.
///
/// `FULL` writes a new file: a plain `VACUUM` leaves the bytes of an old row where no other row
/// comes to lie, as after an import that was rolled back. `ANALYZE` makes the statistics anew,
/// which can hold the values of a table as they were. `VERBOSE` shows whether old rows were kept:
/// an older transaction keeps them, and the statement ends as usual.
///
/// It names the table. Without a name, and for a login that is no superuser, `VACUUM` looks up
/// the rights on every table of the database. It ends with an error when one of them is dropped
/// in that moment, also one that is not attenuo's.
fn vacuum_of(schema: &str) -> String {
    format!(
        "VACUUM (FULL, VERBOSE, ANALYZE) \"{}\".budget_meta",
        schema.replace('"', "\"\"")
    )
}

/// The step after a run that found a program reading the file.
fn empty_the_wal(store: &AnyStore) -> String {
    format!(
        "end every program that reads {} and run this command again, before a server starts: the \
         file's write-ahead log (`-wal`) could not be emptied, and can hold the keys of the run \
         limits as they were before",
        name(store)
    )
}

#[cfg(test)]
pub(crate) mod tests;
