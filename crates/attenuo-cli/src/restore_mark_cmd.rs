//! `attenuo audit restore-mark`: show the mark of a restored backup in the server's SQLite
//! file, and set or change it, offline, with the server stopped
//! (`attenuo_audit::backup_mark`).
//!
//! Exit status: 0 when it did what was asked, 2 when `--keep-access` found no access to keep or
//! the server holds the file, 1 on any other error.

use std::path::Path;

use anyhow::Result;
use attenuo_audit::{AuditError, BackupMarkAsk, BackupMarkReport, RestoredAccess};
use serde_json::{json, Value};

use crate::{print_json, render, Outcome};

/// `audit restore-mark --db PATH [--end-access | --keep-access]`.
pub(crate) fn audit_restore_mark(
    db: &Path,
    end_access: bool,
    keep_access: bool,
    json: bool,
) -> Result<Outcome> {
    let ask = match (end_access, keep_access) {
        (true, _) => BackupMarkAsk::EndAccess,
        (_, true) => BackupMarkAsk::KeepAccess,
        _ => BackupMarkAsk::Show,
    };
    let report = match attenuo_audit::backup_mark(db, ask) {
        Ok(r) => r,
        Err(AuditError::Fenced { lock, .. }) => {
            let detail = format!(
                "the database is in use; stop the server first ({} is held)",
                lock.display()
            );
            return refused("in_use", &detail, json);
        }
        Err(e) => {
            return Err(anyhow::Error::new(e).context(format!("reading {}", db.display())));
        }
    };
    let kept = report
        .mark
        .as_ref()
        .is_some_and(|m| m.access == RestoredAccess::Keep);
    if keep_access && !kept {
        let detail = if report.mark.is_some() {
            "a server has ended the access in this file already"
        } else {
            "the file has no mark of a restored backup, so a server keeps its access anyway"
        };
        return refused("nothing_to_keep", detail, json);
    }
    if json {
        print_json(&report_json(&report))?;
    } else {
        for line in report_lines(&report) {
            outln!("{line}")?;
        }
    }
    Ok(Outcome::Ok)
}

fn refused(code: &str, detail: &str, json: bool) -> Result<Outcome> {
    let detail = render::escape_quoted(detail);
    if json {
        print_json(&json!({"ok": false, "refused": {"code": code, "detail": detail}}))?;
    } else {
        errln!("refused: {code}: {detail}");
        errln!("the file was not changed");
    }
    Ok(Outcome::No)
}

/// Every text from the file goes through this: a planted row may hold terminal escapes.
fn esc(s: &str) -> String {
    render::escape_controls(s)
}

/// What the next server does with the access in the file.
fn next(r: &BackupMarkReport) -> &'static str {
    match &r.mark {
        None => "no_mark",
        Some(m) if m.ends_access() => "end",
        Some(m) if m.access == RestoredAccess::Keep => "keep",
        Some(_) => "ended",
    }
}

fn report_json(r: &BackupMarkReport) -> Value {
    json!({
        "ok": true,
        "path": r.path,
        "access": next(r),
        "changed": r.changed,
        "taken_at": r.mark.as_ref().and_then(|m| m.taken_at.as_deref()).map(esc),
        "head_seq": r.mark.as_ref().and_then(|m| m.head_seq),
        "head_hash": r.mark.as_ref().and_then(|m| m.head_hash.as_deref()).map(esc),
        "ended": r.mark.as_ref().and_then(|m| m.ended.as_ref()).map(|e| json!({
            "at": esc(&e.at),
            "leases": e.leases,
            "console_sessions": e.console_sessions,
            "user_connections": e.user_connections,
        })),
    })
}

fn report_lines(r: &BackupMarkReport) -> Vec<String> {
    let path = esc(&r.path.display().to_string());
    let Some(m) = &r.mark else {
        return vec![
            format!("{path}: no mark of a restored backup; a server keeps the leases in it"),
            "if you restored it from a copy that `attenuo audit backup` did not mark, or one \
             that --keep-access was run on, run again with --end-access"
                .to_owned(),
        ];
    };
    let mut lines = vec![format!("{path}: RESTORED BACKUP")];
    lines.push(format!(
        "taken at:        {}",
        m.taken_at.as_deref().map_or("unknown".to_owned(), esc)
    ));
    if let (Some(seq), Some(hash)) = (m.head_seq, &m.head_hash) {
        lines.push(format!("audit log head:  seq {seq} ({})", esc(hash)));
    }
    lines.push(match (&m.ended, m.access) {
        (Some(e), _) => format!(
            "a server revoked {} lease(s), ended {} console session(s) and deleted {} sign-in(s) \
             of users at tools at {}; its audit record is not written yet, the next server writes \
             it",
            e.leases,
            e.console_sessions,
            e.user_connections,
            esc(&e.at)
        ),
        (None, RestoredAccess::End) => {
            "the next server revokes every lease in it, ends every console session and deletes \
             every user's sign-in at a tool"
                .to_owned()
        }
        (None, RestoredAccess::Keep) => {
            "the next server keeps the leases, the console sessions and the users' sign-ins at \
             tools in it, and records that. Any of them that was ended after the backup was taken \
             is live again. Run again with --end-access if anything was written after it"
                .to_owned()
        }
    });
    lines
}
