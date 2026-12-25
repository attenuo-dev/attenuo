//! SR-21: an export cross-checked against checkpoints that were shipped off the host. An
//! attacker holding the signing key can rewrite the log and re-sign every checkpoint (the
//! export then verifies on its own); the shipped copies still catch it.

mod common;
mod logs;

use attenuo_audit::{
    checkpoint_line, cross_check, entry_line, header_line, parse_export, parse_shipped,
    verify_export, AuditLog, AuditSink, CheckpointKeys, ExportHeader, ShippedCheckpoint,
    SqliteAudit,
};
use attenuo_token::{Issuer, IssuerConfig};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use common::record;
use serde_json::{json, Value};
use time::Duration;

fn issuer() -> Issuer {
    Issuer::generate(IssuerConfig {
        issuer: "https://attenuo.test".into(),
        audience: "attenuo".into(),
        max_depth: 4,
        default_ttl: Duration::minutes(5),
    })
}

fn keys(issuer: &Issuer) -> CheckpointKeys {
    let keys: Vec<Value> = issuer
        .trusted_public_keys()
        .into_iter()
        .map(|(kid, pem)| {
            let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
            let der = STANDARD.decode(b64).unwrap();
            json!({"kty": "OKP", "crv": "Ed25519", "kid": kid,
                   "x": URL_SAFE_NO_PAD.encode(&der[der.len() - 32..])})
        })
        .collect();
    CheckpointKeys::from_jwks(&json!({ "keys": keys })).unwrap()
}

/// A log of `n` entries starting at record `offset`, checkpointed every 2.
fn log(issuer: &Issuer, offset: usize, n: usize) -> SqliteAudit {
    let log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(issuer.detached_signer(), 2);
    for i in offset..offset + n {
        log.append(record(i)).unwrap();
        // Checkpoints are signed after the commit: wait for each one, so every boundary
        // gets its own.
        log.settle_checkpoints().unwrap();
    }
    log
}

fn export_text(log: &SqliteAudit, from: u64, to: u64) -> String {
    let mut out = header_line(&ExportHeader::new(from, to, "2026-10-23T00:00:00Z".into()));
    for e in log.range(from, (to - from + 1) as usize).unwrap() {
        out.push_str(&entry_line(&e));
    }
    for c in log.checkpoints_between(from, to).unwrap() {
        out.push_str(&checkpoint_line(&c));
    }
    out
}

/// What the file sink would have written for `log`'s checkpoints.
fn shipped_text(log: &SqliteAudit, to: u64) -> String {
    log.checkpoints_between(0, to)
        .unwrap()
        .iter()
        .map(|c| ShippedCheckpoint::new(c, Some("https://ob.example".into())).to_line())
        .collect()
}

#[test]
fn a_genuine_export_matches_what_was_shipped_sr21() {
    let iss = issuer();
    let a = log(&iss, 0, 6);
    let export = parse_export(&export_text(&a, 1, 6)).unwrap();
    let shipped = parse_shipped(&shipped_text(&a, 6)).unwrap();
    let r = cross_check(&export, &shipped, &keys(&iss));
    assert!(r.ok, "{r:?}");
    assert_eq!(
        (r.shipped, r.in_range, r.matched, r.beyond_range),
        (3, 3, 3, 0)
    );
    assert_eq!(r.last_shipped_seq, Some(6));
    // A retried delivery (the same line twice) is fine.
    let twice = format!("{0}{0}", shipped_text(&a, 6));
    assert!(cross_check(&export, &parse_shipped(&twice).unwrap(), &keys(&iss)).ok);
}

#[test]
fn a_rewritten_and_re_signed_log_is_caught_by_the_shipped_copies_sr21() {
    let iss = issuer();
    let original = log(&iss, 0, 6);
    let shipped = parse_shipped(&shipped_text(&original, 6)).unwrap();
    // The attacker rewrites history and signs fresh checkpoints with the same key.
    let forged = log(&iss, 100, 6);
    let export = parse_export(&export_text(&forged, 1, 6)).unwrap();
    assert!(
        verify_export(&export, &keys(&iss)).unwrap().report.ok,
        "verifies on its own"
    );

    let r = cross_check(&export, &shipped, &keys(&iss));
    assert!(!r.ok);
    assert_eq!(r.mismatches.len(), 3);
    for m in &r.mismatches {
        assert!(m.reason.contains("RE-SIGNED after shipping"), "{m:?}");
        assert!(m.reason.contains("head_hash"), "{m:?}");
        assert!(m.reason.contains("history rewritten"), "{m:?}");
    }
}

#[test]
fn deleted_forged_and_duplicate_shipped_checkpoints_are_reported_sr21() {
    let iss = issuer();
    let a = log(&iss, 0, 6);
    let shipped_a = shipped_text(&a, 6);

    // The export lost its checkpoint at seq 4.
    let text: String = export_text(&a, 1, 6)
        .lines()
        .filter(|l| !(l.contains("\"type\":\"checkpoint\"") && l.contains("\"seq\":4,")))
        .map(|l| format!("{l}\n"))
        .collect();
    let r = cross_check(
        &parse_export(&text).unwrap(),
        &parse_shipped(&shipped_a).unwrap(),
        &keys(&iss),
    );
    assert_eq!(r.mismatches.len(), 1);
    assert_eq!(r.mismatches[0].seq, 4);
    assert!(r.mismatches[0].reason.contains("deleted after shipping"));

    let export = parse_export(&export_text(&a, 1, 6)).unwrap();
    // The sink got a second, different checkpoint for seq 2 (re-signed and shipped again).
    let b = log(&iss, 100, 2);
    let dup = format!("{shipped_a}{}", shipped_text(&b, 2));
    let r = cross_check(&export, &parse_shipped(&dup).unwrap(), &keys(&iss));
    assert_eq!(r.mismatches.len(), 1);
    assert_eq!(r.mismatches[0].line, 4);
    assert!(r.mismatches[0].reason.contains("two different checkpoints"));

    // A shipped copy signed by a key the JWKS does not hold is not trusted.
    let other = issuer();
    let foreign = shipped_text(&log(&other, 0, 2), 2);
    let r = cross_check(&export, &parse_shipped(&foreign).unwrap(), &keys(&iss));
    assert!(r.mismatches[0].reason.contains("does not verify"), "{r:?}");
}

#[test]
fn shipped_checkpoints_past_the_export_are_counted_not_checked_sr21() {
    let iss = issuer();
    let a = log(&iss, 0, 6);
    let export = parse_export(&export_text(&a, 1, 4)).unwrap();
    let r = cross_check(
        &export,
        &parse_shipped(&shipped_text(&a, 6)).unwrap(),
        &keys(&iss),
    );
    assert!(r.ok);
    assert_eq!((r.in_range, r.matched, r.beyond_range), (2, 2, 1));
}

/// The cross-checks take the default chain only: an export of a tenant's chain, and a shipped
/// checkpoint or anchor that names a tenant, are reported as such and not judged. The keys
/// they are given carry no chain form, so they could not tell a tenant's own section from one
/// imported from a source store, whose keys vouch for that section only.
#[test]
fn the_cross_checks_take_the_default_chain_only() {
    use attenuo_audit::{
        cross_check_anchors, parse_shipped_anchors, Anchor, AuditChainsIn, ChainOptions, ChainRef,
        Checkpoint, ShippedAnchor,
    };
    let iss = issuer();
    let acme = attenuo_core::TenantId::parse("acme").unwrap();
    let tenant_log = SqliteAudit::open_in_memory()
        .unwrap()
        .with_checkpointing(iss.detached_signer(), 2);
    tenant_log.start_checkpoint_signer();
    let plain = ChainOptions {
        slack: false,
        synced: false,
    };
    for i in 0..4 {
        tenant_log.chain_append(&acme, record(i), plain).unwrap();
    }
    tenant_log.chain_settle_checkpoints(&acme).unwrap();
    let mut out = Vec::new();
    tenant_log
        .chain_retention(&acme)
        .unwrap()
        .write_export(1, 4, "2026-10-23T00:00:00Z".into(), &mut out)
        .unwrap();
    let tenant_export = parse_export(&String::from_utf8(out).unwrap()).unwrap();
    assert!(!tenant_export.checkpoints.is_empty());
    let names_tenant = |reasons: Vec<String>| {
        assert!(
            reasons.iter().any(|r| r.contains("names tenant `acme`")),
            "{reasons:?}"
        );
    };
    let r = cross_check(&tenant_export, &[], &keys(&iss));
    assert!(!r.ok);
    assert_eq!(r.mismatches[0].line, 0);
    names_tenant(r.mismatches.into_iter().map(|m| m.reason).collect());
    let r = cross_check_anchors(&tenant_export, &[], &keys(&iss));
    assert!(!r.ok);
    names_tenant(r.mismatches.into_iter().map(|m| m.reason).collect());

    // A shipped checkpoint or anchor that names a tenant, next to a genuine default export:
    // well signed, but not this chain's.
    let a = log(&iss, 0, 6);
    let export = parse_export(&export_text(&a, 1, 6)).unwrap();
    let head = a.range(4, 1).unwrap().remove(0);
    let signer = iss.detached_signer();
    let now = time::OffsetDateTime::now_utc();
    let cp = Checkpoint::sign_in(&signer, &ChainRef::of(&acme), 4, &head.entry_hash, now).unwrap();
    assert_eq!(keys(&iss).verify(&cp), Ok(()));
    let shipped = ShippedCheckpoint::new(&cp, None).to_line();
    let r = cross_check(&export, &parse_shipped(&shipped).unwrap(), &keys(&iss));
    assert!(!r.ok);
    names_tenant(r.mismatches.into_iter().map(|m| m.reason).collect());
    let anchor = Anchor::sign_in(
        &signer,
        &ChainRef::of(&acme),
        4,
        &head.entry_hash,
        5,
        &head.entry_hash,
        None,
        None,
        now,
    )
    .unwrap();
    assert_eq!(keys(&iss).verify_anchor(&anchor), Ok(()));
    let shipped = ShippedAnchor::new(&anchor, None).to_line();
    let r = cross_check_anchors(
        &export,
        &parse_shipped_anchors(&shipped).unwrap(),
        &keys(&iss),
    );
    assert!(!r.ok);
    names_tenant(r.mismatches.into_iter().map(|m| m.reason).collect());
    // The default export alone, with nothing shipped, is fine.
    assert!(cross_check(&export, &[], &keys(&iss)).ok);
    assert!(cross_check_anchors(&export, &[], &keys(&iss)).ok);
}

/// What a chain owes: the `through_seq` of its anchors; the seq and the tenant of its checkpoint.
type Owed = (Vec<u64>, Option<(u64, Option<String>)>);

/// What a SQLite log holds for the sink: the newest checkpoint of each chain that verifies,
/// each time it is asked (this log is given no sink, so it notes no delivery), and each anchor
/// that verifies. The default chain is judged under the keys given, a tenant's under its own.
#[test]
fn a_sqlite_log_answers_the_newest_checkpoint_of_each_chain() {
    use attenuo_audit::{
        AuditChainsIn, AuditRetention, ChainOptions, CheckpointTrust, PruneLimits, PRUNE_TOOL,
    };
    use attenuo_core::{RecordKind, TenantId, ToolCall};
    let (iss, own) = (issuer(), issuer());
    let default = TenantId::default_tenant();
    let [acme, beta] = ["acme", "beta"].map(|n| TenantId::parse(n).unwrap());
    let a = log(&iss, 0, 7);
    a.chains_require_own_keys();
    a.chain_set_signer(&acme, Some(own.detached_signer()))
        .unwrap();
    let plain = ChainOptions {
        slack: false,
        synced: false,
    };
    let now = time::OffsetDateTime::now_utc();
    // More of them than one page of the read holds.
    for i in 0..70 {
        a.chain_append(&acme, record(i), plain).unwrap();
        a.chain_checkpoint_signed(&acme, now).unwrap();
    }
    let asked = [default, acme.clone(), beta];
    let read = |keys: &CheckpointKeys| -> Vec<Owed> {
        let owed = a.chains_owed(&asked, keys).unwrap();
        owed.into_iter()
            .map(|o| {
                let o = o.unwrap();
                let anchors = o.anchors.iter().map(|a| a.anchor.through_seq);
                let checkpoint = o.checkpoint.map(|cp| (cp.seq, cp.tenant));
                (anchors.collect(), checkpoint)
            })
            .collect()
    };
    let of_acme = |seq| (vec![], Some((seq, Some("acme".to_owned()))));
    let want = [(vec![], Some((6, None))), of_acme(70), (vec![], None)];
    assert_eq!(read(&keys(&iss)), want);
    assert_eq!(read(&keys(&iss)), want);
    let pruned = |arguments: &Value| {
        let call = ToolCall::new("attenuo", PRUNE_TOOL, arguments.clone());
        let mut record = record(0).with_kind(RecordKind::Admin);
        record.arguments_digest = call.arguments_digest();
        record.tool = call.tool;
        record.server = "attenuo".into();
        record
    };
    let limits = PruneLimits {
        min_age: Duration::ZERO,
        sink: None,
        now,
    };
    a.prune_through_expecting(4, None, &Default::default(), &limits, &pruned)
        .unwrap();
    a.settle_checkpoints().unwrap();
    assert_eq!(read(&keys(&iss))[0], (vec![4], Some((8, None))));
    // Keys that signed none of its rows: the default chain has nothing to ship.
    let stranger = read(&keys(&issuer()));
    assert_eq!(stranger[0], (vec![], None));
    assert_eq!(stranger[1], want[1]);
    // The tenant's newest one that verifies lies 66 rows back.
    a.with_connection(|c| {
        c.execute_batch(
            "DROP TRIGGER tenant_checkpoints_no_update; \
             UPDATE tenant_checkpoints SET signature = 'x' WHERE seq > 4",
        )?;
        Ok(())
    })
    .unwrap();
    assert_eq!(read(&keys(&iss))[1], of_acme(4));
    a.chain_set_signer(&acme, None).unwrap();
    a.chain_apply_trust(&acme, CheckpointTrust::default())
        .unwrap();
    assert_eq!(read(&keys(&iss))[1], (vec![], None));
}

/// A log in a file with the default chain and the chains of `acme` and `beta`, each with
/// checkpoints at 2, 4 and 6 that no delivery is known of.
struct Noted {
    _dir: tempfile::TempDir,
    path: std::path::PathBuf,
    issuer: Issuer,
    own: [Issuer; 2],
    chains: [attenuo_core::TenantId; 3],
}

const PLAIN: attenuo_audit::ChainOptions = attenuo_audit::ChainOptions {
    slack: false,
    synced: false,
};

impl Noted {
    fn new() -> Self {
        use attenuo_core::TenantId;
        let dir = tempfile::tempdir().unwrap();
        let of = Self {
            path: dir.path().join("log.sqlite"),
            _dir: dir,
            issuer: issuer(),
            own: [issuer(), issuer()],
            chains: [
                TenantId::default_tenant(),
                TenantId::parse("acme").unwrap(),
                TenantId::parse("beta").unwrap(),
            ],
        };
        let log = of.open(None);
        for i in 0..3 {
            of.grow(&log, i);
        }
        of
    }

    /// The log, as a server whose sink has the id `sink` opens it.
    fn open(&self, sink: Option<&str>) -> SqliteAudit {
        use attenuo_audit::AuditChainsIn as _;
        let mut log = SqliteAudit::open(&self.path)
            .unwrap()
            .with_checkpointing(self.issuer.detached_signer(), 1_000);
        if let Some(sink) = sink {
            log = log.with_delivery_sink(sink);
        }
        log.chains_require_own_keys();
        for (chain, own) in self.chains[1..].iter().zip(&self.own) {
            log.chain_set_signer(chain, Some(own.detached_signer()))
                .unwrap();
        }
        log
    }

    /// Two more records on each chain, and a checkpoint.
    fn grow(&self, log: &SqliteAudit, i: usize) {
        use attenuo_audit::AuditChainsIn as _;
        let now = time::OffsetDateTime::now_utc();
        for n in [2 * i, 2 * i + 1] {
            log.append(record(n)).unwrap();
            for chain in &self.chains[1..] {
                log.chain_append(chain, record(n), PLAIN).unwrap();
            }
        }
        log.checkpoint_signed(now).unwrap();
        for chain in &self.chains[1..] {
            log.chain_checkpoint_signed(chain, now).unwrap();
        }
    }

    /// The hash that the checkpoint at `seq` signs, on the chain at `at`.
    fn hash(&self, log: &SqliteAudit, at: usize, seq: u64) -> String {
        use attenuo_audit::AuditChainsIn as _;
        let found = match at {
            0 => log.checkpoints_before(seq + 1, 1),
            _ => log.chain_checkpoints_before(&self.chains[at], seq + 1, 1),
        };
        let cp = found.unwrap().remove(0);
        assert_eq!(cp.seq, seq);
        cp.head_hash
    }

    fn deliver(&self, log: &SqliteAudit, at: usize, seq: u64) {
        use attenuo_audit::AuditChainsIn as _;
        let hash = self.hash(log, at, seq);
        let now = time::OffsetDateTime::now_utc();
        log.chain_note_delivered(&self.chains[at], seq, &hash, now)
            .unwrap();
    }

    /// Of each chain, the seq of the checkpoint owed and how far the sink is noted to be.
    fn owed(&self, log: &SqliteAudit) -> [(Option<u64>, Option<u64>); 3] {
        use attenuo_audit::AuditChainsIn as _;
        let read = log.chains_owed(&self.chains, &keys(&self.issuer)).unwrap();
        let of: Vec<_> = read
            .into_iter()
            .map(|o| {
                let o = o.unwrap();
                (o.checkpoint.map(|cp| cp.seq), o.delivered)
            })
            .collect();
        of.try_into().unwrap()
    }
}

fn sql(log: &SqliteAudit, text: &str) {
    log.with_connection(|c| Ok(c.execute_batch(text)?)).unwrap();
}

/// What the sink took is noted in the file: a log opened on it again owes nothing until a newer
/// checkpoint is signed. The note only moves forward, whatever order the deliveries end in, and
/// it is that of one chain and one sink.
#[test]
fn a_noted_delivery_outlives_the_process_and_only_moves_forward() {
    let of = Noted::new();
    let log = of.open(Some("one"));
    assert_eq!(of.owed(&log), [(Some(6), None); 3]);
    of.deliver(&log, 0, 4);
    assert_eq!(
        of.owed(&log),
        [(Some(6), Some(4)), (Some(6), None), (Some(6), None)]
    );
    of.deliver(&log, 0, 2);
    assert_eq!(of.owed(&log)[0], (Some(6), Some(4)));
    of.deliver(&log, 0, 6);
    of.deliver(&log, 1, 6);
    of.deliver(&log, 1, 4);
    of.deliver(&log, 2, 6);
    assert_eq!(of.owed(&log), [(None, Some(6)); 3]);
    drop(log);

    let log = of.open(Some("one"));
    assert_eq!(of.owed(&log), [(None, Some(6)); 3]);
    of.grow(&log, 3);
    assert_eq!(of.owed(&log), [(Some(8), Some(6)); 3]);
    drop(log);

    // Another sink took nothing yet, and what it takes moves no note of the first.
    let log = of.open(Some("two"));
    assert_eq!(of.owed(&log), [(Some(8), None); 3]);
    of.deliver(&log, 1, 8);
    assert_eq!(
        of.owed(&log),
        [(Some(8), None), (None, Some(8)), (Some(8), None)]
    );
    drop(log);
    assert_eq!(of.owed(&of.open(Some("one"))), [(Some(8), Some(6)); 3]);

    // With no sink nothing is noted, and nothing noted is read.
    let log = of.open(None);
    of.deliver(&log, 0, 8);
    assert_eq!(of.owed(&log), [(Some(8), None); 3]);
    drop(log);
    assert_eq!(of.owed(&of.open(Some("one")))[0], (Some(8), Some(6)));
}

/// A note that does not read, or does not name a checkpoint the chain holds, with its hash, that
/// verifies, counts for nothing: the newest checkpoint is owed, one line of the log says so, and
/// the next delivery takes its place, also one of a lower seq. The log itself verifies as before.
#[test]
fn a_note_that_fits_no_checkpoint_counts_for_nothing() {
    use attenuo_audit::AuditChainsIn as _;
    for at in 0..3 {
        let name = ["default", "acme", "beta"][at];
        for case in [
            "another hash",
            "the hash of another chain",
            "above the head",
            "between two checkpoints",
            "the hash of another checkpoint",
            "a hash that is no text",
            "a seq that is no number",
        ] {
            let of = Noted::new();
            let log = of.open(Some("one"));
            let change = match case {
                "another hash" => format!("head_hash = '{}'", "ab".repeat(32)),
                "the hash of another chain" => {
                    format!("head_hash = '{}'", of.hash(&log, (at + 1) % 3, 6))
                }
                "above the head" => "seq = 600".into(),
                "between two checkpoints" => "seq = 5".into(),
                "a hash that is no text" => {
                    format!("head_hash = CAST(x'{}' AS TEXT)", "ff".repeat(64))
                }
                "a seq that is no number" => "seq = 'six'".into(),
                _ => "seq = 4".into(),
            };
            of.deliver(&log, at, 6);
            assert_eq!(of.owed(&log)[at], (None, Some(6)));
            sql(
                &log,
                &format!(
                    "PRAGMA ignore_check_constraints = ON; \
                     UPDATE sink_notes SET {change} WHERE tenant = '{name}'; \
                     PRAGMA ignore_check_constraints = OFF;"
                ),
            );
            drop(log);
            let log = of.open(Some("one"));
            let (owed, said) = logs::logged(|| [of.owed(&log), of.owed(&log)]);
            assert_eq!(owed.map(|o| o[at]), [(Some(6), None); 2], "{name}: {case}");
            let line = format!("the note of what was delivered of the chain \"{name}\"");
            assert_eq!(said.matches(&line).count(), 1, "{case}: {said}");
            assert!(log.verify_chain_signed(&keys(&of.issuer)).unwrap().ok);
            for chain in &of.chains[1..] {
                assert!(log.chain_verify(chain).unwrap().ok);
            }
            of.deliver(&log, at, 2);
            assert_eq!(of.owed(&log)[at], (Some(6), Some(2)), "{name}: {case}");
        }

        // The note fits, and the checkpoint it names does not verify: the newest one that does is
        // owed, and a delivery of an earlier one takes the note's place.
        let of = Noted::new();
        let log = of.open(Some("one"));
        of.deliver(&log, at, 6);
        spoil(
            &log,
            at,
            "(SELECT signature FROM {t} WHERE seq = 4 AND {f})",
        );
        let (owed, said) = logs::logged(|| [of.owed(&log)[at], of.owed(&log)[at]]);
        assert_eq!(owed, [(Some(4), None); 2], "{name}");
        assert_eq!(said.matches("names the checkpoint at seq 6").count(), 1);
        of.deliver(&log, at, 4);
        assert_eq!(of.owed(&log)[at], (None, Some(4)), "{name}");
        // The new note moves forward only, as any other.
        of.deliver(&log, at, 2);
        assert_eq!(of.owed(&log)[at], (None, Some(4)), "{name}");
    }
}

/// A note that counts for nothing under one set of keys and counts again under the next, as after
/// a reload of the keys, moves forward only from then on.
#[test]
fn a_note_that_counts_again_does_not_move_back() {
    use attenuo_audit::AuditChainsIn as _;
    let of = Noted::new();
    let log = of.open(Some("one"));
    of.deliver(&log, 0, 4);
    let (read, said) = logs::logged(|| log.chains_owed(&of.chains[..1], &keys(&issuer())));
    let read = read.unwrap().remove(0).unwrap();
    assert_eq!(read.delivered, None);
    assert_eq!(said.matches("does not verify under the keys").count(), 1);
    assert_eq!(of.owed(&log)[0], (Some(6), Some(4)));
    of.deliver(&log, 0, 2);
    assert_eq!(of.owed(&log)[0], (Some(6), Some(4)));
}

/// A note that was written after another one was read and counted for nothing is not moved back
/// for it.
#[test]
fn only_the_note_that_counted_for_nothing_is_replaced() {
    let of = Noted::new();
    let log = of.open(Some("one"));
    of.deliver(&log, 0, 6);
    let good = format!("seq = 6, head_hash = '{}'", of.hash(&log, 0, 6));
    for wrong in [
        "seq = 5".into(),
        format!("head_hash = '{}'", "ab".repeat(32)),
    ] {
        sql(&log, &format!("UPDATE sink_notes SET {wrong}"));
        assert_eq!(of.owed(&log)[0], (Some(6), None), "{wrong}");
        sql(&log, &format!("UPDATE sink_notes SET {good}"));
        of.deliver(&log, 0, 2);
        assert_eq!(of.owed(&log)[0], (None, Some(6)), "{wrong}");
    }
}

/// Put `signature` (SQL, with `{t}` the table and `{f}` the filter of its rows) on the checkpoint
/// at 6 of the chain at `at`.
fn spoil(log: &SqliteAudit, at: usize, signature: &str) {
    let (t, f) = match at {
        0 => ("checkpoints", "1"),
        1 => ("tenant_checkpoints", "tenant = 'acme'"),
        _ => ("tenant_checkpoints", "tenant = 'beta'"),
    };
    let signature = signature.replace("{t}", t).replace("{f}", f);
    sql(
        log,
        &format!(
            "DROP TRIGGER IF EXISTS {t}_no_update; \
             UPDATE {t} SET signature = {signature} WHERE seq = 6 AND {f}"
        ),
    );
}

/// A note of an old checkpoint whose row does not read counts for nothing, and does not keep the
/// chain from what it is owed.
#[test]
fn a_note_of_a_checkpoint_that_does_not_read_holds_up_no_chain() {
    let of = Noted::new();
    let log = of.open(Some("one"));
    // The read of what is owed takes the newest checkpoints a page at a time: the one at 6 is not
    // on the first.
    for i in 3..73 {
        of.grow(&log, i);
    }
    for at in 0..3 {
        of.deliver(&log, at, 6);
        spoil(&log, at, "CAST(x'ff' AS TEXT)");
    }
    assert_eq!(of.owed(&log), [(Some(146), None); 3]);
}

/// A note of a checkpoint that a prune took is no fault: nothing is said, and the newest one is
/// owed.
#[test]
fn a_note_below_a_prune_is_passed_over_in_silence() {
    use attenuo_audit::{AuditRetention as _, PruneLimits, PRUNE_TOOL};
    let of = Noted::new();
    let log = of.open(Some("one"));
    of.deliver(&log, 0, 4);
    let limits = PruneLimits {
        min_age: Duration::ZERO,
        sink: None,
        now: time::OffsetDateTime::now_utc(),
    };
    let pruned = |arguments: &Value| {
        let call = attenuo_core::ToolCall::new("attenuo", PRUNE_TOOL, arguments.clone());
        let mut record = record(0).with_kind(attenuo_core::RecordKind::Admin);
        record.arguments_digest = call.arguments_digest();
        record.tool = call.tool;
        record.server = "attenuo".into();
        record
    };
    log.prune_through_expecting(6, None, &Default::default(), &limits, &pruned)
        .unwrap();
    while !log.prune_step(100).unwrap().done {}
    log.settle_checkpoints().unwrap();
    let (owed, said) = logs::logged(|| of.owed(&log)[0]);
    assert_eq!(owed, (Some(7), None));
    assert!(!said.contains("the note of what was delivered"), "{said}");

    // An anchor that does not read cannot tell of the prune. The chain is answered all the same.
    log.mark_anchor_shipped(6, time::OffsetDateTime::now_utc())
        .unwrap();
    sql(&log, "UPDATE audit_anchors SET at = CAST(x'ff' AS TEXT)");
    let (owed, said) = logs::logged(|| of.owed(&log)[0]);
    assert_eq!(owed, (Some(7), None));
    assert_eq!(said.matches("prune anchor does not read").count(), 1);
    of.deliver(&log, 0, 7);
    assert_eq!(of.owed(&log)[0], (None, Some(7)));
}
