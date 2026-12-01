//! `attenuo audit single-writer`: show the single-writer latch marker of the server's SQLite
//! file, and clear it, offline, with the server stopped (ADR-0038,
//! `attenuo_audit::single_writer_latch`).
//!
//! Exit status: 0 when there is no marker or it was cleared, 2 when a marker is there and was
//! not cleared (no acknowledgement, or one with the wrong seq) or the server holds the file,
//! 1 on any other error.

use std::path::Path;

use anyhow::Result;
use attenuo_audit::{Acknowledged, AuditError, SingleWriterReport};
use serde_json::{json, Value};

use crate::{print_json, render, Outcome};

/// `audit single-writer --db PATH [--acknowledge-found-seq N]`.
pub(crate) fn audit_single_writer(
    db: &Path,
    acknowledge: Option<u64>,
    json: bool,
) -> Result<Outcome> {
    let report = match attenuo_audit::single_writer_latch(db, acknowledge) {
        Ok(r) => r,
        Err(AuditError::Fenced { lock, .. }) => {
            let detail = format!(
                "the database is in use; stop the server first ({} is held)",
                lock.display()
            );
            let detail = render::escape_controls(&detail);
            if json {
                print_json(&json!({"ok": false, "refused": {"code": "in_use", "detail": detail}}))?;
            } else {
                errln!("refused: in_use: {detail}");
                errln!("the file was not changed");
            }
            return Ok(Outcome::No);
        }
        Err(e) => {
            return Err(anyhow::Error::new(e).context(format!("reading {}", db.display())));
        }
    };
    if json {
        print_json(&report_json(&report))?;
    } else {
        for line in report_lines(&report) {
            outln!("{line}")?;
        }
    }
    Ok(match (&report.marker, report.outcome) {
        (None, _) | (Some(_), Acknowledged::Cleared) => Outcome::Ok,
        (Some(_), _) => Outcome::No,
    })
}

fn outcome_name(a: Acknowledged) -> &'static str {
    match a {
        Acknowledged::NotAsked => "not_asked",
        Acknowledged::NoMarker => "no_marker",
        Acknowledged::WrongSeq => "wrong_seq",
        Acknowledged::Cleared => "cleared",
    }
}

fn report_json(r: &SingleWriterReport) -> Value {
    json!({
        "ok": true,
        "path": r.path,
        "latched": r.marker.is_some() && r.outcome != Acknowledged::Cleared,
        "marker": r.marker.as_ref().map(|m| json!({
            "expected_seq": m.expected_seq,
            "expected_hash": m.expected_hash,
            "found_seq": m.found_seq,
            "found_hash": m.found_hash,
            "at": render::escape_controls(&m.at),
        })),
        "head_seq": r.head.as_ref().map(|h| h.0),
        "head_hash": r.head.as_ref().map(|h| h.1.clone()),
        "rows_after_expected": r.rows_after_expected,
        "expected_row_intact": r.expected_row_intact,
        "acknowledgement": outcome_name(r.outcome),
    })
}

fn report_lines(r: &SingleWriterReport) -> Vec<String> {
    let mut lines = Vec::new();
    let Some(m) = &r.marker else {
        lines.push(format!(
            "{}: no single-writer latch marker; a server starts clean on this file",
            r.path.display()
        ));
        return lines;
    };
    let head = r.head.as_ref().map_or_else(
        || "empty log".to_string(),
        |(seq, hash)| format!("seq {seq} ({hash})"),
    );
    lines.push(format!("{}: LATCHED (single writer)", r.path.display()));
    lines.push(format!(
        "latched at:      {}",
        render::escape_controls(&m.at)
    ));
    lines.push(format!(
        "server's head:   seq {} ({})",
        m.expected_seq, m.expected_hash
    ));
    lines.push(format!(
        "found instead:   seq {} ({})",
        m.found_seq, m.found_hash
    ));
    lines.push(format!("head now:        {head}"));
    lines.push(format!(
        "rows after seq {}: {} (the other writer's, and anything after them)",
        m.expected_seq, r.rows_after_expected
    ));
    if !r.expected_row_intact {
        lines.push(format!(
            "the row at seq {} no longer has the server's hash: the head moved back or its \
             row was replaced",
            m.expected_seq
        ));
    }
    match r.outcome {
        Acknowledged::NotAsked => {
            lines.push(format!(
                "the file was not changed. Look at the rows after seq {} (attenuo audit export \
                 on a copy) and verify the copy; to let the next server append onto the log as \
                 it is, run again with --acknowledge-found-seq {}",
                m.expected_seq, m.found_seq
            ));
        }
        Acknowledged::WrongSeq => {
            lines.push(format!(
                "refused: --acknowledge-found-seq must be the found seq, {}; the file was not \
                 changed",
                m.found_seq
            ));
        }
        Acknowledged::Cleared => {
            lines.push(
                "cleared: the marker is removed, and the next server starts on the log as it is"
                    .to_string(),
            );
        }
        Acknowledged::NoMarker => {}
    }
    lines
}
