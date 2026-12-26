//! Checkpoints shipped off the host (SR-21), and the cross-check of an export against them.
//!
//! A signed checkpoint proves the log prefix `1..=seq` hashed to `head_hash`, but it is signed
//! with the server's own key. An attacker who holds the host and that key can rewrite the
//! SQLite log and sign fresh checkpoints over the rewritten history; the export then verifies
//! against the JWKS. What they cannot change is a copy of the original checkpoint that already
//! left the host. The server's checkpoint sink (`[audit.sink]`) sends every checkpoint it
//! creates to a webhook, an append-only file or an S3 bucket as a [`ShippedCheckpoint`], and
//! [`cross_check`] compares an export with those copies: a checkpoint with the same `seq` but
//! a different `head_hash`, `at`, `kid` or `signature` was signed again after it was shipped.
//!
//! A shipped line is RFC 8785 canonical JSON:
//!
//! ```text
//! {"checkpoint":{"at":"..","head_hash":"..","kid":"..","seq":100,"signature":".."},
//!  "checkpoint_sha256":"..","format":"attenuo-shipped-checkpoint-v1","kid":"..",
//!  "public_url":"https://attenuo.example","signature":".."}
//! ```
//!
//! (one line in the file; wrapped here). `checkpoint_sha256` is the hex SHA-256 of the
//! canonical JSON of `checkpoint`, so a receiver can index and deduplicate on it; `kid` and
//! `signature` repeat the checkpoint's own fields for receivers that do not parse it.
//!
//! A prune of the log (audit retention) also ships its signed [`Anchor`], through the same
//! sink, as a [`ShippedAnchor`] envelope of its own format, [`SHIPPED_ANCHOR_FORMAT`]:
//!
//! ```text
//! {"anchor":{"archive_sha256":"..","at":"..","kid":"..","previous_through_seq":null,
//!  "prune_entry_hash":"..","prune_seq":1041231,"signature":"..","through_hash":"..",
//!  "through_seq":1000000},"anchor_sha256":"..","format":"attenuo-shipped-anchor-v1",
//!  "kid":"..","public_url":null,"signature":".."}
//! ```
//!
//! In a file sink it is one more line of the same file, told apart by its `anchor` member.
//! [`parse_shipped`] skips such lines, so a cross-check of checkpoints reads a file that holds
//! anchors as before; [`parse_shipped_anchors`] reads them.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::checkpoint::{Anchor, Checkpoint, CheckpointKeys};
use crate::error::AuditError;
use crate::export::Export;
use crate::strict_json::strict_json_values;

/// Value of a shipped checkpoint's `format` field.
pub const SHIPPED_FORMAT: &str = "attenuo-shipped-checkpoint-v1";

/// One checkpoint as the sink sends it: the webhook body, one line of the file sink, one S3
/// object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShippedCheckpoint {
    /// The envelope version, [`SHIPPED_FORMAT`].
    pub format: String,
    /// The signed checkpoint itself.
    pub checkpoint: Checkpoint,
    /// The checkpoint's `kid`, repeated.
    pub kid: String,
    /// The checkpoint's `signature`, repeated.
    pub signature: String,
    /// `[server] public_url` of the server that signed it, when set: which log this is.
    #[serde(default)]
    pub public_url: Option<String>,
    /// Hex SHA-256 of the RFC 8785 canonical JSON of `checkpoint`.
    pub checkpoint_sha256: String,
}

/// Value of a shipped anchor's `format` field.
pub const SHIPPED_ANCHOR_FORMAT: &str = "attenuo-shipped-anchor-v1";

/// One prune anchor as the sink sends it, next to the checkpoints: the webhook body, one line
/// of the file sink, one S3 object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShippedAnchor {
    /// The envelope version, [`SHIPPED_ANCHOR_FORMAT`].
    pub format: String,
    /// The signed anchor itself.
    pub anchor: Anchor,
    /// The anchor's `kid`, repeated.
    pub kid: String,
    /// The anchor's `signature`, repeated.
    pub signature: String,
    /// `[server] public_url` of the server that signed it, when set.
    #[serde(default)]
    pub public_url: Option<String>,
    /// Hex SHA-256 of the RFC 8785 canonical JSON of `anchor`.
    pub anchor_sha256: String,
}

impl ShippedAnchor {
    /// The envelope for `a`; `public_url` is the signing server's `[server] public_url`.
    pub fn new(a: &Anchor, public_url: Option<String>) -> Self {
        let bytes = attenuo_core::jcs::to_vec(a).expect("anchors have a canonical form");
        Self {
            format: SHIPPED_ANCHOR_FORMAT.to_string(),
            kid: a.kid.clone(),
            signature: a.signature.clone(),
            public_url,
            anchor_sha256: hex::encode(Sha256::digest(bytes)),
            anchor: a.clone(),
        }
    }

    /// The canonical JSON bytes (the webhook body, the S3 object).
    pub fn to_canonical_json(&self) -> Vec<u8> {
        attenuo_core::jcs::to_vec(self).expect("shipped anchors have a canonical form")
    }

    /// One JSONL line, newline included (the file sink).
    pub fn to_line(&self) -> String {
        let mut s = String::from_utf8(self.to_canonical_json()).expect("JSON is UTF-8");
        s.push('\n');
        s
    }
}

/// Every shipped anchor in a file of shipped lines, with its 1-based line number; other lines
/// are skipped.
///
/// # Errors
///
/// [`AuditError::Export`] naming the line when a non-blank line cannot be read, since it may
/// hold an anchor (it is not JSON, or [`strict_json`](crate::strict_json) refuses it), or when a
/// value with an `anchor` member is not a shipped anchor.
pub fn parse_shipped_anchors(text: &str) -> Result<Vec<(usize, ShippedAnchor)>, AuditError> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let at = |e: serde_json::Error| {
            AuditError::Export(format!("shipped anchors, line {}: {e}", n + 1))
        };
        let values = strict_json_values(line).map_err(at)?;
        for v in values.into_iter().filter(|v| v.get("anchor").is_some()) {
            let a: ShippedAnchor = serde_json::from_value(v).map_err(at)?;
            out.push((n + 1, a));
        }
    }
    Ok(out)
}

/// Hex SHA-256 of the canonical JSON of `cp` (all five fields).
pub fn checkpoint_sha256(cp: &Checkpoint) -> String {
    let bytes = attenuo_core::jcs::to_vec(cp).expect("checkpoints have a canonical form");
    hex::encode(Sha256::digest(bytes))
}

impl ShippedCheckpoint {
    /// The envelope for `cp`; `public_url` is the signing server's `[server] public_url`, if set.
    pub fn new(cp: &Checkpoint, public_url: Option<String>) -> Self {
        Self {
            format: SHIPPED_FORMAT.to_string(),
            kid: cp.kid.clone(),
            signature: cp.signature.clone(),
            public_url,
            checkpoint_sha256: checkpoint_sha256(cp),
            checkpoint: cp.clone(),
        }
    }

    /// The canonical JSON bytes (the webhook body, the S3 object).
    pub fn to_canonical_json(&self) -> Vec<u8> {
        attenuo_core::jcs::to_vec(self).expect("shipped checkpoints have a canonical form")
    }

    /// One JSONL line, newline included (the file sink).
    pub fn to_line(&self) -> String {
        let mut s = String::from_utf8(self.to_canonical_json()).expect("JSON is UTF-8");
        s.push('\n');
        s
    }

    /// Why the envelope disagrees with its own checkpoint, if it does.
    pub fn inconsistency(&self) -> Option<String> {
        if self.format != SHIPPED_FORMAT {
            return Some(format!("unsupported format `{}`", self.format));
        }
        if self.kid != self.checkpoint.kid || self.signature != self.checkpoint.signature {
            return Some("`kid` or `signature` differs from the checkpoint's own".into());
        }
        if self.checkpoint_sha256 != checkpoint_sha256(&self.checkpoint) {
            return Some("`checkpoint_sha256` does not match the checkpoint".into());
        }
        None
    }
}

/// One line of a shipped-checkpoint file: the sink's envelope, or a bare checkpoint (an export's
/// `checkpoint` line, or `GET /admin/audit/checkpoint` saved by an operator's own job).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShippedLine {
    /// 1-based line number in the file.
    pub line: usize,
    /// The checkpoint the line carries.
    pub checkpoint: Checkpoint,
    /// Set when the line was an envelope that does not match its own checkpoint.
    pub inconsistency: Option<String>,
}

/// Parse a JSONL file of shipped checkpoints. Blank lines, and the shipped anchors a prune adds
/// to the same file ([`ShippedAnchor`], read by [`parse_shipped_anchors`]), are skipped.
///
/// # Errors
///
/// [`AuditError::Export`] naming the line when a non-blank line cannot be read (it is not JSON,
/// or [`strict_json`](crate::strict_json) refuses it), or is neither an envelope nor a
/// checkpoint.
pub fn parse_shipped(text: &str) -> Result<Vec<ShippedLine>, AuditError> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let at =
            |e: String| AuditError::Export(format!("shipped checkpoints, line {}: {e}", n + 1));
        // Usually one value, or several objects written back to back (S3 objects joined with
        // `cat`, which adds no newline between them).
        for mut v in strict_json_values(line).map_err(|e| at(e.to_string()))? {
            if v.get("anchor").is_some()
                && v.get("format").and_then(Value::as_str) == Some(SHIPPED_ANCHOR_FORMAT)
            {
                continue;
            }
            let parsed = if v.get("checkpoint").is_some() {
                let s: ShippedCheckpoint =
                    serde_json::from_value(v).map_err(|e| at(e.to_string()))?;
                ShippedLine {
                    line: n + 1,
                    inconsistency: s.inconsistency(),
                    checkpoint: s.checkpoint,
                }
            } else {
                if let Some(obj) = v.as_object_mut() {
                    match obj.remove("type") {
                        None => {}
                        Some(Value::String(t)) if t == "checkpoint" => {}
                        Some(t) => return Err(at(format!("not a checkpoint line (type {t})"))),
                    }
                }
                ShippedLine {
                    line: n + 1,
                    checkpoint: serde_json::from_value(v).map_err(|e| at(e.to_string()))?,
                    inconsistency: None,
                }
            };
            out.push(parsed);
        }
    }
    Ok(out)
}

/// Why [`cross_check`] and [`cross_check_anchors`] refuse a checkpoint or anchor that names a
/// tenant: they check the default chain only.
const TENANT_REFUSED: &str = "the cross-check takes the default chain only; a tenant's \
     chain is checked with its chain form and with the keys of its imported section marked as \
     the source's";

/// A mismatch at line 0 when the checkpoints or the header anchor of `export` name a tenant:
/// the export is of a tenant's chain, which [`cross_check`] and [`cross_check_anchors`] do not
/// check.
fn export_of_a_tenant(export: &Export) -> Option<ShippedMismatch> {
    let anchor = export.header.as_ref().and_then(|h| h.anchor.as_ref());
    export
        .checkpoints
        .iter()
        .map(|c| (c.seq, c.tenant.as_deref()))
        .chain(anchor.map(|a| (a.through_seq, a.tenant.as_deref())))
        .find_map(|(seq, t)| t.map(|t| (seq, t)))
        .map(|(seq, t)| ShippedMismatch {
            seq,
            line: 0,
            reason: format!("the export names tenant `{t}`: {TENANT_REFUSED}"),
        })
}

/// A shipped checkpoint the export disagrees with, or one that is unusable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShippedMismatch {
    /// The shipped checkpoint's `seq`.
    pub seq: u64,
    /// Line of the shipped file.
    pub line: usize,
    /// What disagrees, or why the checkpoint cannot be used.
    pub reason: String,
}

/// Result of [`cross_check`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossCheckReport {
    /// Lines in the shipped file.
    pub shipped: u64,
    /// Shipped checkpoints whose seq lies in the export header's `from..=to` (checked).
    pub in_range: u64,
    /// Of those, the ones the export agrees with.
    pub matched: u64,
    /// Shipped checkpoints past the export's range: counted, and not checked unless the export
    /// is to run to the head of the log ([`CrossCheckOptions::expect_head`]); each is a mismatch
    /// then.
    pub beyond_range: u64,
    /// Shipped checkpoints before the export's range: not checked against its entries. An
    /// export of a pruned log's retained part has them; one whose header carries an anchor
    /// checks the shipped checkpoint at the anchor's `through_seq` against it.
    #[serde(default)]
    pub below_range: u64,
    /// Highest seq in the shipped file.
    pub last_shipped_seq: Option<u64>,
    /// Each shipped checkpoint the export disagrees with, or that is unusable.
    pub mismatches: Vec<ShippedMismatch>,
    /// No mismatches.
    pub ok: bool,
}

/// What the caller knows about an export that the file does not prove. The default accepts an
/// export that ends anywhere.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CrossCheckOptions {
    /// The export is to run to the head of the log (the CLI's `--expect-head`). A shipped item
    /// that shows a longer log is then a mismatch: a checkpoint past the export's end, or a
    /// prune anchor whose prune record is past it. So is a shipped file with no checkpoint of
    /// an entry, since nothing in it shows how far the log ran. An export with no entry ends at
    /// seq 0, whatever range its header names, so every shipped checkpoint of an entry is past
    /// its end. An export that starts after the newest shipped checkpoint has to follow it: its
    /// header holds the anchor of the prune before it, or its first entry links to the one that
    /// checkpoint signs. Take the shipped copies first and the export after them: a checkpoint
    /// signed in between is past the export's end too.
    pub expect_head: bool,
}

/// The first seq of `export` and its last one, as its header names them. An export that is to run
/// to the head of the log and holds no entry ends at seq 0: its header is not signed, and nothing
/// in the file bears out the range it names.
fn range_of(export: &Export, options: CrossCheckOptions) -> (u64, u64) {
    let (from, to) = export.header.as_ref().map_or((1, 0), |h| (h.from, h.to));
    if options.expect_head && export.entries.is_empty() {
        (from, 0)
    } else {
        (from, to)
    }
}

/// Why `export`, which holds entries and is to run to the head of the log, does not go on from
/// `cp`, the newest shipped checkpoint, at `seq`: `None` when that is not before the export's
/// start (it is compared there) or is at seq 0 (it is of no entry), or when something ties the
/// start to the log it is of. That is the header's own anchor, which
/// [`cross_check_anchors_with`] wants among the shipped ones, or a first entry that links to the
/// one the checkpoint signs.
fn newest_before(
    export: &Export,
    seq: u64,
    cp: &Checkpoint,
    keys: &CheckpointKeys,
) -> Option<String> {
    let header = export.header.as_ref();
    let from = header.map_or(1, |h| h.from);
    if seq >= from || seq == 0 {
        return None;
    }
    let anchor = header.and_then(|h| h.anchor.as_ref());
    if anchor.is_some_and(|a| a.through_seq.saturating_add(1) == from) {
        return None;
    }
    let links = export
        .entries
        .first()
        .is_some_and(|e| e.prev_hash == cp.head_hash);
    if seq.saturating_add(1) == from && links {
        return keys
            .verify(cp)
            .err()
            .map(|reason| format!("shipped checkpoint does not verify: {reason}"));
    }
    Some(format!(
        "it is the newest one shipped, the export starts after it, at seq {from}, and nothing ties \
         that start to it: an export that is to run to the head of the log holds the newest \
         shipped checkpoint, or its first entry follows the one that checkpoint signs"
    ))
}

/// [`cross_check_with`] and the default options: shipped checkpoints past the export's end are
/// counted in `beyond_range` and not checked.
pub fn cross_check(
    export: &Export,
    shipped: &[ShippedLine],
    keys: &CheckpointKeys,
) -> CrossCheckReport {
    cross_check_with(export, shipped, keys, CrossCheckOptions::default())
}

/// Compare `export` with checkpoints shipped off the host.
///
/// For each shipped checkpoint whose seq is inside the export's declared range:
///
/// - it must verify against `keys` (a shipped copy that does not verify is reported, since the
///   check below would otherwise trust a forgery);
/// - the export must hold a checkpoint at that seq, identical in every field: a different one
///   was **signed again after shipping**; none at all means it was deleted;
/// - the export's entry at that seq must hash to the shipped `head_hash`.
///
/// With [`CrossCheckOptions::expect_head`] a shipped checkpoint past the export's end must
/// verify too, and is reported in either case; so is a shipped file with no checkpoint of an
/// entry, and so is the newest shipped checkpoint when the export starts after it and is not tied
/// to it.
///
/// Two different shipped checkpoints for the same seq are reported too (the server signed
/// that seq twice, which it never does on its own), as is an envelope whose `kid`,
/// `signature` or `checkpoint_sha256` disagree with its checkpoint. This does not replace
/// [`verify_export_with`](crate::verify_export_with): run both.
///
/// The check is for the default chain only: a shipped checkpoint that
/// names a tenant, and an export whose checkpoints or header anchor name one, are reported
/// and not checked. `keys` carry no chain form, so they cannot tell a tenant's own section
/// from a section imported from a source store, whose keys vouch for that section only.
pub fn cross_check_with(
    export: &Export,
    shipped: &[ShippedLine],
    keys: &CheckpointKeys,
    options: CrossCheckOptions,
) -> CrossCheckReport {
    let (from, to) = range_of(export, options);
    let exported: BTreeMap<u64, &Checkpoint> =
        export.checkpoints.iter().map(|c| (c.seq, c)).collect();
    let entry_hash: BTreeMap<u64, &str> = export
        .entries
        .iter()
        .map(|e| (e.seq, e.entry_hash.as_str()))
        .collect();
    let mut first_by_seq: BTreeMap<u64, &ShippedLine> = BTreeMap::new();
    let mut mismatches = Vec::new();
    let (mut in_range, mut matched, mut beyond, mut below) = (0u64, 0u64, 0u64, 0u64);
    let anchor = export.header.as_ref().and_then(|h| h.anchor.as_ref());
    if let Some(m) = export_of_a_tenant(export) {
        mismatches.push(m);
    }
    // One at seq 0 is of the empty log: it shows no entry.
    if options.expect_head && shipped.iter().all(|s| s.checkpoint.seq == 0) {
        mismatches.push(ShippedMismatch {
            seq: to,
            line: 0,
            reason: "the shipped file holds no checkpoint of an entry, so nothing shows that the \
                     export runs to the head of the log"
                .to_string(),
        });
    }
    for s in shipped {
        let cp = &s.checkpoint;
        let mut fail = |reason: String| {
            mismatches.push(ShippedMismatch {
                seq: cp.seq,
                line: s.line,
                reason,
            })
        };
        if let Some(t) = &cp.tenant {
            fail(format!(
                "the shipped checkpoint names tenant `{t}`: {TENANT_REFUSED}"
            ));
            continue;
        }
        if let Some(why) = &s.inconsistency {
            fail(format!("shipped envelope is inconsistent: {why}"));
            continue;
        }
        let retried = first_by_seq.contains_key(&cp.seq);
        match first_by_seq.get(&cp.seq) {
            Some(prev) if prev.checkpoint != *cp => {
                fail(format!(
                    "the sink holds two different checkpoints for this seq (lines {} and {}): \
                     the seq was signed again after the first was shipped",
                    prev.line, s.line
                ));
                continue;
            }
            Some(_) => {} // a retried delivery: same content
            None => {
                first_by_seq.insert(cp.seq, s);
            }
        }
        if cp.seq > to {
            beyond += 1;
            // Once for a checkpoint that was delivered twice.
            if options.expect_head && !retried {
                fail(match keys.verify(cp) {
                    Err(reason) => format!("shipped checkpoint does not verify: {reason}"),
                    Ok(()) => format!(
                        "it is past the export's end at seq {to}, and the export is to run to \
                         the head of the log: the export is cut short or older than this \
                         checkpoint, or the log is shorter than what was shipped"
                    ),
                });
            }
            continue;
        }
        if cp.seq < from && !(cp.seq == 0 && from <= 1) {
            below += 1;
            if let Some(a) = anchor.filter(|a| a.through_seq == cp.seq) {
                if let Err(reason) = keys.verify(cp) {
                    fail(format!("shipped checkpoint does not verify: {reason}"));
                } else if cp.head_hash != a.through_hash {
                    fail(
                        "the shipped checkpoint at the anchor's through_seq names another hash \
                         than the anchor (history rewritten before the prune)"
                            .to_string(),
                    );
                }
            }
            continue;
        }
        in_range += 1;
        if let Err(reason) = keys.verify(cp) {
            fail(format!("shipped checkpoint does not verify: {reason}"));
            continue;
        }
        let mut problems = Vec::new();
        match exported.get(&cp.seq) {
            None => problems.push(
                "the export has no checkpoint at this seq (deleted after shipping)".to_string(),
            ),
            Some(e) if *e != cp => {
                let mut diff = Vec::new();
                if e.head_hash != cp.head_hash {
                    diff.push("head_hash");
                }
                if e.signature != cp.signature {
                    diff.push("signature");
                }
                if e.at != cp.at {
                    diff.push("at");
                }
                if e.kid != cp.kid {
                    diff.push("kid");
                }
                problems.push(format!(
                    "RE-SIGNED after shipping: the export's checkpoint at this seq differs in {}",
                    diff.join(", ")
                ));
            }
            Some(_) => {}
        }
        if cp.seq > 0 {
            match entry_hash.get(&cp.seq) {
                Some(h) if *h != cp.head_hash => problems.push(
                    "the export's entry at this seq does not hash to the shipped head_hash \
                     (history rewritten after shipping)"
                        .to_string(),
                ),
                Some(_) => {}
                None => problems.push("the export has no entry at this seq".to_string()),
            }
        }
        if problems.is_empty() {
            matched += 1;
        } else {
            fail(problems.join("; "));
        }
    }
    if options.expect_head && !export.entries.is_empty() {
        if let Some((seq, s)) = first_by_seq.last_key_value() {
            if let Some(reason) = newest_before(export, *seq, &s.checkpoint, keys) {
                mismatches.push(ShippedMismatch {
                    seq: *seq,
                    line: s.line,
                    reason,
                });
            }
        }
    }
    CrossCheckReport {
        shipped: shipped.len() as u64,
        in_range,
        matched,
        beyond_range: beyond,
        below_range: below,
        last_shipped_seq: shipped.iter().map(|s| s.checkpoint.seq).max(),
        ok: mismatches.is_empty(),
        mismatches,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cp(seq: u64) -> Checkpoint {
        Checkpoint {
            seq,
            head_hash: format!("h{seq}"),
            at: "2026-10-23T00:00:00Z".into(),
            kid: "k1".into(),
            signature: "sig".into(),
            tenant: None,
        }
    }

    #[test]
    fn envelope_round_trips_and_is_canonical() {
        let s = ShippedCheckpoint::new(&cp(7), Some("https://ob.example".into()));
        let line = s.to_line();
        assert!(line.starts_with("{\"checkpoint\":{\"at\":"));
        assert!(line.ends_with("}\n"));
        let parsed = parse_shipped(&line).unwrap();
        assert_eq!(parsed[0].checkpoint, cp(7));
        assert_eq!(parsed[0].inconsistency, None);
        assert_eq!(s.checkpoint_sha256.len(), 64);
    }

    #[test]
    fn tampered_envelope_and_bare_lines() {
        let mut s = ShippedCheckpoint::new(&cp(7), None);
        s.checkpoint.head_hash = "other".into();
        let parsed = parse_shipped(&s.to_line()).unwrap();
        assert!(parsed[0]
            .inconsistency
            .as_deref()
            .unwrap()
            .contains("checkpoint_sha256"));

        let bare = "{\"at\":\"2026-10-23T00:00:00Z\",\"head_hash\":\"h1\",\"kid\":\"k1\",\"seq\":1,\"signature\":\"sig\",\"type\":\"checkpoint\"}\n\n";
        assert_eq!(parse_shipped(bare).unwrap()[0].checkpoint, cp(1));
        assert!(parse_shipped("{\"type\":\"entry\",\"seq\":1}").is_err());
        assert!(parse_shipped("not json").is_err());
    }

    /// `line` with a member of its first object before the others.
    fn with_member(line: &str, member: &str) -> String {
        format!("{{{member},{}", &line[1..])
    }

    #[test]
    fn a_shipped_line_reads_one_way_only() {
        let cp_line = ShippedCheckpoint::new(&cp(7), None).to_line();
        let anchor = Anchor {
            through_seq: 3,
            through_hash: "h3".into(),
            prune_seq: 5,
            prune_entry_hash: "h5".into(),
            previous_through_seq: None,
            archive_sha256: None,
            at: "2026-10-23T00:00:00Z".into(),
            kid: "k1".into(),
            signature: "sig".into(),
            tenant: None,
        };
        let anchor_line = ShippedAnchor::new(&anchor, None).to_line();
        let good = format!("{cp_line}{anchor_line}");
        assert_eq!(parse_shipped(&good).unwrap().len(), 1);
        assert_eq!(parse_shipped_anchors(&good).unwrap().len(), 1);

        let twice = r#""kid":"k1""#;
        let reserved = r#""$serde_json::private::RawValue":"{}""#;
        for (member, why) in [(twice, "duplicate member"), (reserved, "reserved member")] {
            let cp_bad = with_member(&cp_line, member);
            let anchor_bad = with_member(&anchor_line, member);
            for bad in [
                format!("{cp_line}{cp_bad}"),
                // Back to back with another object.
                format!("\n{}{cp_bad}", cp_line.trim_end()),
                format!("{cp_line}{anchor_bad}"),
            ] {
                let err = parse_shipped(&bad).unwrap_err().to_string();
                assert!(err.contains(", line 2: "), "{err}");
                assert!(err.contains(why), "{err}");
            }
            let err = parse_shipped_anchors(&format!("{cp_line}{anchor_bad}")).unwrap_err();
            assert!(err.to_string().contains("shipped anchors, line 2"), "{err}");
            assert!(err.to_string().contains(why), "{err}");
        }
        // Nor is a line skipped that cannot be read.
        let deep = format!("{}{}", "[".repeat(127), "]".repeat(127));
        for bad in [
            "not json".to_owned(),
            with_member(&anchor_line, &format!("\"note\":{deep}")),
        ] {
            let err = parse_shipped_anchors(&format!("{cp_line}{bad}")).unwrap_err();
            assert!(err.to_string().contains("shipped anchors, line 2"), "{err}");
        }
    }
}

/// Result of [`cross_check_anchors`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorCheckReport {
    /// Anchor lines in the shipped file.
    pub shipped: u64,
    /// Shipped anchors whose prune record lies at or before the export's end: the export was
    /// taken after that prune, so it must account for it (checked).
    pub checked: u64,
    /// Of those, the ones the export accounts for.
    pub matched: u64,
    /// Shipped anchors whose prune record is past the export's end (an archive, or an export
    /// taken before that prune): not checked. Each is a mismatch when the export is to run to
    /// the head of the log ([`CrossCheckOptions::expect_head`]).
    pub beyond_range: u64,
    /// Each shipped anchor the export does not account for, or that is unusable; `seq` is the
    /// anchor's `through_seq`. Also the export header's own anchor when the shipped file holds
    /// no anchor for its boundary or another one.
    pub mismatches: Vec<ShippedMismatch>,
    /// No mismatches.
    pub ok: bool,
}

/// [`cross_check_anchors_with`] and the default options: an anchor whose prune record is past
/// the export's end is counted in `beyond_range`.
pub fn cross_check_anchors(
    export: &Export,
    shipped: &[(usize, ShippedAnchor)],
    keys: &CheckpointKeys,
) -> AnchorCheckReport {
    cross_check_anchors_with(export, shipped, keys, CrossCheckOptions::default())
}

/// Compare `export` with the prune anchors shipped off the host (ADR-0015), the anchors that
/// [`parse_shipped_anchors`] reads from the same file as the checkpoints.
///
/// Each shipped anchor must verify against `keys`, and its envelope must agree with it. Then,
/// for an anchor whose prune record (`prune_seq`) is at or before the export's last seq (the
/// export was taken after that prune):
///
/// - an anchor for a boundary below the export's start (`through_seq < from - 1`) is an older
///   prune, accounted for;
/// - the anchor of the boundary right before the export's start (`through_seq == from - 1`)
///   must be the export header's anchor, member for member;
/// - an anchor whose boundary is at or past the export's start says entries the export holds
///   were pruned: the log was **rewound** to before that prune (a restored backup, or the
///   anchor row removed), and it is reported;
/// - the export's entry at `prune_seq`, when it holds one, must hash to the anchor's
///   `prune_entry_hash`.
///
/// An anchor whose prune record is past the export's end is not checked (an archive, or an
/// export taken before that prune), except when its boundary lies inside the export and is
/// not its last entry: the export then holds entries a later prune removed, so it is older
/// than that prune or the log was rewound, and it is reported. With
/// [`CrossCheckOptions::expect_head`] every anchor whose prune record is past the export's end
/// is reported: the log ran at least to that record.
///
/// An export whose header carries an anchor needs that anchor in the shipped file: none, or
/// another one for the same boundary, is a mismatch. With no anchor line in the shipped file
/// at all and no anchor in the header, the report is empty and `ok`.
///
/// For the default chain only, as [`cross_check`]: a shipped anchor that names a tenant, and
/// an export of a tenant's chain, are reported and not checked.
pub fn cross_check_anchors_with(
    export: &Export,
    shipped: &[(usize, ShippedAnchor)],
    keys: &CheckpointKeys,
    options: CrossCheckOptions,
) -> AnchorCheckReport {
    let (from, to) = range_of(export, options);
    let last = export.entries.last().map_or(to, |e| e.seq.max(to));
    let header_anchor = export.header.as_ref().and_then(|h| h.anchor.as_ref());
    let entry_hash: BTreeMap<u64, &str> = export
        .entries
        .iter()
        .map(|e| (e.seq, e.entry_hash.as_str()))
        .collect();
    let mut mismatches = Vec::new();
    let (mut checked, mut matched, mut beyond) = (0u64, 0u64, 0u64);
    let mut first_by_through: BTreeMap<u64, (usize, &Anchor)> = BTreeMap::new();
    let mut header_seen = false;
    if let Some(m) = export_of_a_tenant(export) {
        mismatches.push(m);
    }
    for (line, s) in shipped {
        let a = &s.anchor;
        let mut fail = |reason: String| {
            mismatches.push(ShippedMismatch {
                seq: a.through_seq,
                line: *line,
                reason,
            })
        };
        if let Some(t) = &a.tenant {
            fail(format!(
                "the shipped anchor names tenant `{t}`: {TENANT_REFUSED}"
            ));
            continue;
        }
        let canonical = attenuo_core::jcs::to_vec(a).expect("anchors have a canonical form");
        if s.format != SHIPPED_ANCHOR_FORMAT {
            fail(format!(
                "shipped envelope is inconsistent: unsupported format `{}`",
                s.format
            ));
            continue;
        }
        if s.kid != a.kid || s.signature != a.signature {
            fail(
                "shipped envelope is inconsistent: `kid` or `signature` differs from the \
                 anchor's own"
                    .to_string(),
            );
            continue;
        }
        if s.anchor_sha256 != hex::encode(Sha256::digest(&canonical)) {
            fail(
                "shipped envelope is inconsistent: `anchor_sha256` does not match the anchor"
                    .to_string(),
            );
            continue;
        }
        if let Err(reason) = keys.verify_anchor(a) {
            fail(format!("shipped anchor does not verify: {reason}"));
            continue;
        }
        match first_by_through.get(&a.through_seq) {
            Some((prev, p)) if *p != a => {
                fail(format!(
                    "the sink holds two different anchors for this boundary (lines {prev} and \
                     {line}): the log was pruned through this seq twice"
                ));
                continue;
            }
            Some(_) => continue, // a retried delivery: same content, counted once
            None => {
                first_by_through.insert(a.through_seq, (*line, a));
            }
        }
        // The boundary right before the export's start: its header's anchor, wherever the
        // export ends.
        let at_start = a.through_seq.saturating_add(1) == from;
        let past_end = a.prune_seq > last;
        let past_the_head = || {
            format!(
                "the record of this prune is at seq {}, past the export's end at seq {last}, and \
                 the export is to run to the head of the log: the export is cut short or older \
                 than this prune, or the log is shorter than what was shipped",
                a.prune_seq
            )
        };
        if past_end && !at_start {
            // An archive ends at its prune's boundary; a boundary strictly inside the export
            // says the export holds entries that a later prune removed.
            let end = export.entries.last().map(|e| e.seq);
            if a.through_seq >= from && a.through_seq <= last && Some(a.through_seq) != end {
                checked += 1;
                fail(format!(
                    "the shipped prune through seq {} (its record at seq {} is past this \
                     export's end at seq {last}) has its boundary inside this export: the \
                     export was taken before that prune, or the log was rewound to before it; \
                     check an export taken now",
                    a.through_seq, a.prune_seq
                ));
                continue;
            }
            beyond += 1;
            if options.expect_head {
                fail(past_the_head());
            }
            continue;
        }
        checked += 1;
        // The export holds the record of this prune: it is the one the anchor signs.
        let another_record = entry_hash
            .get(&a.prune_seq)
            .is_some_and(|h| *h != a.prune_entry_hash);
        let not_that_record = || {
            format!(
                "the export's entry at seq {} is not the record of this prune that the shipped \
                 anchor signs (history rewritten after shipping)",
                a.prune_seq
            )
        };
        if a.through_seq.saturating_add(1) < from {
            if another_record {
                fail(not_that_record());
            } else {
                matched += 1;
            }
        } else if at_start {
            header_seen = true;
            match header_anchor {
                Some(h) if h == a && past_end && options.expect_head => fail(past_the_head()),
                Some(h) if h == a && another_record => fail(not_that_record()),
                Some(h) if h == a => matched += 1,
                Some(_) => fail(
                    "the export's header carries another anchor for this boundary than the \
                     one shipped"
                        .to_string(),
                ),
                None => fail(
                    "the export starts right after this shipped anchor's boundary, but its \
                     header carries no anchor"
                        .to_string(),
                ),
            }
        } else {
            fail(format!(
                "REWOUND: the shipped anchor says the log was pruned through seq {}, but the \
                 export holds entries from seq {from} (a restored backup, or the anchor row \
                 removed)",
                a.through_seq
            ));
        }
    }
    if let Some(h) = header_anchor {
        if !header_seen {
            mismatches.push(ShippedMismatch {
                seq: h.through_seq,
                line: 0,
                reason: "the export's header anchor is not in the shipped file (it was not \
                         shipped, or the file is incomplete)"
                    .to_string(),
            });
        }
    }
    AnchorCheckReport {
        shipped: shipped.len() as u64,
        checked,
        matched,
        beyond_range: beyond,
        ok: mismatches.is_empty(),
        mismatches,
    }
}
