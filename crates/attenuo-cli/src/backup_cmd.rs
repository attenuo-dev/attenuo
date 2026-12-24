//! `attenuo audit backup`: a consistent copy of the server's SQLite file while it runs
//! (`attenuo_audit::backup`, guide `docs/guides/backup-restore.md`).
//!
//! Exit status: 0 when the copy was written, each hash chain of it verifies and its stored
//! checkpoints and anchors fit its entries (checked without keys: the signatures are checked
//! only by `audit verify`); 2 when a check refused (nothing written) or the copy did not match
//! (deleted), and also 2 when the copy was written but a chain or a checkpoint does not
//! fit (kept as evidence), or when only span counts differ (the copy is usable: the server
//! recounts them when it opens the file); 1 on any other error, including one after the copy
//! was placed (the message says the copy is there).

use std::path::Path;

use anyhow::Result;
use attenuo_audit::{BackupError, BackupReport};
use serde_json::{json, Value};

use crate::{print_json, render, Outcome};

/// `audit backup --db PATH --out PATH`.
pub(crate) fn audit_backup(db: &Path, out: &Path, json: bool) -> Result<Outcome> {
    match attenuo_audit::backup(db, out) {
        Ok(report) => {
            let consistent = report.consistent();
            if json {
                print_json(&report_json(&report))?;
            } else {
                for line in report_lines(&report) {
                    outln!("{line}")?;
                }
            }
            if consistent {
                Ok(Outcome::Ok)
            } else {
                if !json {
                    if !report.state.chain.ok {
                        errln!(
                            "THE HASH CHAIN OF THIS SNAPSHOT DOES NOT VERIFY (first bad seq {}).",
                            report
                                .state
                                .chain
                                .first_bad_seq
                                .map_or_else(|| "unknown".into(), |s| s.to_string())
                        );
                    }
                    for c in broken_chains(&report) {
                        errln!(
                            "THE HASH CHAIN OF {} IN THIS SNAPSHOT DOES NOT VERIFY (first bad seq \
                             {}).",
                            chain_name(&c.tenant),
                            c.chain
                                .first_bad_seq
                                .map_or_else(|| "unknown".into(), |s| s.to_string())
                        );
                    }
                    for p in &report.checkpoint_problems {
                        errln!("CHECKPOINT DOES NOT FIT: {}", render::escape_controls(p));
                    }
                    for m in &report.span_count_problems {
                        errln!(
                            "SPAN COUNT DOES NOT FIT: run {} records {}, its span index holds {}",
                            render::escape_controls(&m.chain_id),
                            m.recorded,
                            m.counted
                        );
                    }
                    errln!("{}", advice(&report));
                }
                Ok(Outcome::No)
            }
        }
        Err(BackupError::Refused { code, detail }) => {
            let detail = render::escape_quoted(&detail);
            if json {
                print_json(&json!({"ok": false, "refused": {"code": code, "detail": detail}}))?;
            } else {
                errln!("backup refused: {code}: {detail}");
                errln!("nothing was written");
            }
            Ok(Outcome::No)
        }
        Err(BackupError::Mismatch { mismatches }) => {
            let mismatches: Vec<String> = mismatches
                .iter()
                .map(|m| render::escape_quoted(m))
                .collect();
            if json {
                print_json(&json!({"ok": false, "copy_mismatch": mismatches}))?;
            } else {
                errln!("the copy did not match the database, and was deleted:");
                for m in &mismatches {
                    errln!("  {m}");
                }
            }
            Ok(Outcome::No)
        }
        Err(BackupError::Failed(e)) => {
            Err(anyhow::Error::new(e).context(format!("backing up {}", db.display())))
        }
    }
}

/// The chains of the copy other than the default one that do not verify.
fn broken_chains(r: &BackupReport) -> impl Iterator<Item = &attenuo_audit::TenantChainWalk> {
    r.state.tenant_chains.iter().filter(|c| !c.chain.ok)
}

/// The chain kept under `name`: the platform chain, or a tenant's.
fn chain_name(name: &str) -> String {
    if name == attenuo_core::tenant::PLATFORM {
        "THE PLATFORM".to_owned()
    } else {
        format!("TENANT `{}`", render::escape_quoted(name))
    }
}

/// What to do with a copy that is not [`consistent`](BackupReport::consistent). A span count
/// that differs is lease-store state the server recounts from the copy's own span index when it
/// opens the file, so a copy whose only problem it is can be restored; a chain or checkpoint
/// problem cannot be repaired that way.
fn advice(r: &BackupReport) -> &'static str {
    if r.state.chain.ok && broken_chains(r).next().is_none() && r.checkpoint_problems.is_empty() {
        "Only span counts differ: the copy is usable. A server that opens it (a restore \
         included) recounts them from the copy's span index, and logs an error for each run. \
         Restart the server to recount its own file."
    } else {
        "The copy was kept as evidence; do not restore it as a good state. Run \
         `attenuo audit verify` against the server."
    }
}

fn report_json(r: &BackupReport) -> Value {
    let s = &r.state;
    json!({
        "ok": r.consistent(),
        "source": r.source,
        "out": r.out,
        "bytes": r.bytes,
        "sha256": r.sha256,
        "schema_version": s.schema_version,
        "entries": s.entries,
        "head_seq": s.head_seq,
        "head_hash": s.head_hash,
        "pruned_through": s.pruned_through,
        "newest_checkpoint": r.newest_checkpoint.as_ref().map(|(seq, hash)| json!({"seq": seq, "head_hash": hash})),
        "chain": s.chain,
        "tenant_chains": s.tenant_chains,
        "checkpoint_problems": r.checkpoint_problems,
        "span_count_problems": r.span_count_problems,
        "removed_partials": r.removed_partials,
        "tables": s.tables.iter().map(|t| json!({"name": t.name, "rows": t.rows})).collect::<Vec<_>>(),
    })
}

fn report_lines(r: &BackupReport) -> Vec<String> {
    let s = &r.state;
    let head = match (&s.head_seq, &s.head_hash) {
        (Some(seq), Some(hash)) => format!("seq {seq}, hash {hash}"),
        _ => "empty log".to_string(),
    };
    let checkpoint = r.newest_checkpoint.as_ref().map_or_else(
        || {
            if r.checkpoint_problems.is_empty() {
                "none".to_owned()
            } else {
                "none that reads".to_owned()
            }
        },
        |(seq, hash)| format!("seq {seq}, head hash {hash}"),
    );
    let rows = |name: &str| {
        s.tables
            .iter()
            .find(|t| t.name == name)
            .map_or(0, |t| t.rows)
    };
    let mut lines = vec![
        format!("backed up {} to {}", r.source.display(), r.out.display()),
        format!("size:              {} bytes", r.bytes),
        format!("sha256:            {}", r.sha256),
        format!("schema version:    {}", s.schema_version),
        format!("audit entries:     {} (head {head})", s.entries),
        format!("newest checkpoint: {checkpoint}"),
        format!(
            "leases:            {}, approvals: {}, audit export cursors: {}",
            rows("leases"),
            rows("approvals"),
            rows("audit_export_cursors")
        ),
        format!(
            "hash chain:        {}",
            if s.chain.ok {
                "verifies (no keys: the signatures are checked by `audit verify`)"
            } else {
                "DOES NOT VERIFY"
            }
        ),
        "checked:           integrity; schema version, entry count and chain head match the \
         snapshot"
            .to_string(),
        format!(
            "checkpoints:       {}",
            if r.checkpoint_problems.is_empty() {
                "every stored checkpoint and anchor fits the entries (no keys: not the signatures)"
                    .to_string()
            } else {
                format!("{} DO NOT FIT", r.checkpoint_problems.len())
            }
        ),
        format!(
            "span counts:       {}",
            if r.span_count_problems.is_empty() {
                "every run's count fits its span index".to_string()
            } else {
                format!("{} runs DO NOT FIT", r.span_count_problems.len())
            }
        ),
        "next:              run `attenuo audit verify` against the server next to each backup: \
         only it checks the signatures"
            .to_string(),
        "not copied:        the issuer key, the config, the policy, TLS files: back them up \
         too"
        .to_string(),
    ];
    // Only a store with tenancy on has other chains.
    if !s.tenant_chains.is_empty() {
        let broken = broken_chains(r).count();
        let line = format!(
            "other chains:      {} (the platform's and the tenants'): {}",
            s.tenant_chains.len(),
            if broken == 0 {
                "each verifies".to_owned()
            } else {
                format!("{broken} DO NOT VERIFY")
            }
        );
        let at = lines
            .iter()
            .position(|l| l.starts_with("checked:"))
            .unwrap_or(lines.len());
        lines.insert(at, line);
    }
    for p in &r.removed_partials {
        lines.push(format!(
            "removed:           {} (left by an earlier backup whose process died)",
            p.display()
        ));
    }
    lines
}
