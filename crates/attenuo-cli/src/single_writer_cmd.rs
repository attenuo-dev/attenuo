//! `attenuo audit single-writer`: show the single-writer latch marker of the server's SQLite
//! file, and acknowledge it, offline, with the server stopped (ADR-0038,
//! `attenuo_audit::single_writer_latch`).
//!
//! Exit status: 0 when there is no marker or it was acknowledged, 2 when a marker is there and
//! was not acknowledged (no acknowledgement, the wrong head seq, or an unreadable marker not
//! named as such) or the server holds the file, 1 on any other error.

use std::path::Path;

use anyhow::Result;
use attenuo_audit::{Acknowledged, AuditError, SingleWriterAck, SingleWriterReport};
use serde_json::{json, Value};

use crate::{print_json, render, Outcome};

/// `audit single-writer --db PATH [--acknowledge-head-seq N [--acknowledge-unreadable]]`.
pub(crate) fn audit_single_writer(
    db: &Path,
    head_seq: Option<u64>,
    unreadable: bool,
    json: bool,
) -> Result<Outcome> {
    let ask = match (head_seq, unreadable) {
        (None, _) => SingleWriterAck::Show,
        (Some(h), false) => SingleWriterAck::Head(h),
        (Some(h), true) => SingleWriterAck::HeadUnreadable(h),
    };
    let report = match attenuo_audit::single_writer_latch(db, ask) {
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
    let marked = report.marker.is_some() || report.unreadable_marker.is_some();
    Ok(if !marked || report.outcome == Acknowledged::Acknowledged {
        Outcome::Ok
    } else {
        Outcome::No
    })
}

fn outcome_name(a: Acknowledged) -> &'static str {
    match a {
        Acknowledged::NotAsked => "not_asked",
        Acknowledged::NoMarker => "no_marker",
        Acknowledged::WrongHead => "wrong_head",
        Acknowledged::UnreadableNotNamed => "unreadable_not_named",
        Acknowledged::Acknowledged => "acknowledged",
    }
}

/// Every text from the file goes through this: a planted row may hold terminal escapes.
fn esc(s: &str) -> String {
    render::escape_controls(s)
}

fn report_json(r: &SingleWriterReport) -> Value {
    let marked = r.marker.is_some() || r.unreadable_marker.is_some();
    json!({
        "ok": true,
        "path": r.path,
        "latched": marked && r.outcome != Acknowledged::Acknowledged,
        "marker": r.marker.as_ref().map(|m| json!({
            "expected_seq": m.expected_seq,
            "expected_hash": esc(&m.expected_hash),
            "found_seq": m.found_seq,
            "found_hash": esc(&m.found_hash),
            "at": esc(&m.at),
            "chain": m.chain.as_deref().map(esc),
        })),
        "unreadable_marker": r.unreadable_marker.as_deref().map(esc),
        "head_seq": r.head.as_ref().map(|h| h.0),
        "head_hash": r.head.as_ref().map(|h| esc(&h.1)),
        "rows_after_expected": r.rows_after_expected,
        "foreign_rows": r.foreign_rows.iter().map(|f| json!({
            "seq": f.seq,
            "entry_hash": esc(&f.entry_hash),
            "at": esc(&f.at),
            "kind": esc(&f.kind),
            "tool": esc(&f.tool),
            "decision": esc(&f.decision),
        })).collect::<Vec<_>>(),
        "expected_row_intact": r.expected_row_intact,
        "pending_acknowledgements": r.pending_acknowledgements,
        "acknowledgement": outcome_name(r.outcome),
    })
}

fn report_lines(r: &SingleWriterReport) -> Vec<String> {
    let mut lines = Vec::new();
    let path = esc(&r.path.display().to_string());
    let head_seq = r.head.as_ref().map_or(0, |h| h.0);
    let head = r.head.as_ref().map_or_else(
        || "empty log".to_string(),
        |(seq, hash)| format!("seq {seq} ({})", esc(hash)),
    );
    if let Some(raw) = &r.unreadable_marker {
        lines.push(format!(
            "{path}: LATCHED (single writer), marker unreadable"
        ));
        lines.push(format!("marker row:      {}", esc(raw)));
        lines.push(format!("head now:        {head}"));
    } else if let Some(m) = &r.marker {
        lines.push(format!("{path}: LATCHED (single writer)"));
        lines.push(format!("latched at:      {}", esc(&m.at)));
        if let Some(chain) = &m.chain {
            if chain == attenuo_core::tenant::PLATFORM {
                lines.push("chain:           platform".to_string());
            } else {
                lines.push(format!("chain:           tenant `{}`", esc(chain)));
            }
        }
        lines.push(format!(
            "server's head:   seq {} ({})",
            m.expected_seq,
            esc(&m.expected_hash)
        ));
        lines.push(format!(
            "found instead:   seq {} ({})",
            m.found_seq,
            esc(&m.found_hash)
        ));
        lines.push(format!("head now:        {head}"));
        lines.push(format!(
            "rows after seq {}: {} (the other writer's, and anything after them)",
            m.expected_seq, r.rows_after_expected
        ));
        for f in &r.foreign_rows {
            lines.push(format!(
                "  seq {} {} {} {} {} ({})",
                f.seq,
                esc(&f.at),
                esc(&f.kind),
                esc(&f.tool),
                esc(&f.decision),
                esc(&f.entry_hash)
            ));
        }
        if r.rows_after_expected > r.foreign_rows.len() as u64 {
            lines.push(format!(
                "  ... {} more (attenuo audit export on a copy shows them all)",
                r.rows_after_expected - r.foreign_rows.len() as u64
            ));
        }
        if !r.expected_row_intact {
            lines.push(format!(
                "the row at seq {} no longer has the server's hash: the head moved back or its \
                 row was replaced",
                m.expected_seq
            ));
        }
    } else {
        lines.push(format!(
            "{path}: no single-writer latch marker; a server starts clean on this file"
        ));
    }
    if r.pending_acknowledgements > 0 && r.outcome != Acknowledged::Acknowledged {
        lines.push(format!(
            "{} acknowledgement(s) not yet written into the log; the next server writes them \
             first",
            r.pending_acknowledgements
        ));
    }
    match r.outcome {
        Acknowledged::NotAsked if r.marker.is_some() || r.unreadable_marker.is_some() => {
            let unreadable = if r.unreadable_marker.is_some() {
                " --acknowledge-unreadable"
            } else {
                ""
            };
            lines.push(format!(
                "the file was not changed. Look at the rows above (attenuo audit export on a \
                 copy) and verify the copy. To let the next server go on from the head as it \
                 is, run again with --acknowledge-head-seq {head_seq}{unreadable}: the next \
                 server then writes the acknowledgement into the log and signs these rows with \
                 its key"
            ));
        }
        Acknowledged::NotAsked | Acknowledged::NoMarker => {}
        Acknowledged::WrongHead => lines.push(format!(
            "refused: --acknowledge-head-seq must be the head seq now, {head_seq}; the file was \
             not changed"
        )),
        Acknowledged::UnreadableNotNamed => lines.push(
            "refused: the marker row is not a marker; add --acknowledge-unreadable to remove \
             it; the file was not changed"
                .to_string(),
        ),
        Acknowledged::Acknowledged => lines.push(format!(
            "acknowledged: the marker is replaced by an acknowledgement of head seq \
             {head_seq}. The next server writes it into the audit log as its first record, \
             goes on from that head, and signs the other writer's rows with its key"
        )),
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(chain: Option<&str>) -> SingleWriterReport {
        SingleWriterReport {
            path: "audit.sqlite".into(),
            marker: Some(attenuo_audit::SingleWriterMarker {
                expected_seq: 3,
                expected_hash: "a".repeat(64),
                found_seq: 4,
                found_hash: "b".repeat(64),
                at: "2026-12-01T10:00:00Z".into(),
                chain: chain.map(str::to_owned),
            }),
            unreadable_marker: None,
            head: Some((4, "b".repeat(64))),
            rows_after_expected: 1,
            foreign_rows: Vec::new(),
            expected_row_intact: true,
            pending_acknowledgements: 0,
            outcome: attenuo_audit::Acknowledged::NotAsked,
        }
    }

    /// The chain a marker names: a tenant by name, the platform chain as the platform's.
    #[test]
    fn the_chain_a_marker_names_is_shown_plainly() {
        let line = |chain| {
            report_lines(&report(chain))
                .into_iter()
                .find(|l| l.starts_with("chain:"))
        };
        assert_eq!(line(None), None);
        assert_eq!(
            line(Some("acme")).as_deref(),
            Some("chain:           tenant `acme`")
        );
        assert_eq!(
            line(Some("platform")).as_deref(),
            Some("chain:           platform")
        );
    }
}
