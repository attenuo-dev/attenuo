//! A record with members this version does not know: told from a changed one, never a pass, and
//! never what someone without the signing key gets for a change.

mod common;
#[path = "common/newer.rs"]
mod newer;

use attenuo_audit::{
    parse_export, sealed_log::header_only_denial, verify_entries, verify_export,
    verify_export_file, verify_export_in, verify_export_with, Anchor, AuditChainsIn, AuditEntry,
    AuditError, AuditLog, AuditRetention, AuditSink, BadAnchor, BadCheckpoint, ChainMeta,
    ChainOptions, ChainRef, Checkpoint, CheckpointTrust, ExportReport, NewerRecords, PruneLimits,
    SqliteAudit, VerifyOptions,
};
use attenuo_core::{Decision, RecordKind, ToolCall};
use common::rows;
use newer::{issuer, keys, Log};
use proptest::prelude::*;
use serde_json::{json, Value};

/// What a later version may add: a member, and one inside an object.
fn add_members(record: &mut Value) {
    record["labels"] = json!({ "tainted_by": [1], "example": 3 });
    record["of_later"] = json!({ "a": [1, 2] });
}

/// The report of `log` read as an export file, by both readers, which must agree.
fn verify(log: &Log, issuer: &attenuo_token::Issuer) -> ExportReport {
    let options = VerifyOptions {
        allow_unsigned_tail: true,
        allow_empty: true,
    };
    let text = log.export();
    let whole = verify_export_with(&parse_export(&text).unwrap(), &keys(issuer), options).unwrap();
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), &text).unwrap();
    let streamed = verify_export_file(file.path(), &keys(issuer), options).unwrap();
    assert_eq!(streamed.report, whole);
    whole
}

fn newer(entries: u64, first: Option<u64>, unsigned: Option<u64>, names: &[&str]) -> NewerRecords {
    NewerRecords {
        entries,
        first_seq: first,
        unsigned_seq: unsigned,
        members: names.iter().map(|n| n.to_string()).collect(),
    }
}

/// A later version's record under a checkpoint is named as what it is, and the log is not ok.
#[test]
fn a_newer_record_under_a_checkpoint_is_named_and_is_no_pass() {
    let i = issuer();
    let log = Log::new(8, &[2, 4, 8], &i, |seq, r| {
        if seq == 3 || seq == 6 {
            add_members(r);
        }
    });
    let r = verify(&log, &i);
    assert!(!r.report.ok && r.only_newer() && r.report.only_newer());
    assert_eq!(r.report.first_bad_seq, None);
    assert_eq!((r.report.entries, r.report.last_signed_seq), (8, Some(8)));
    assert_eq!(
        r.report.newer_records,
        Some(newer(2, Some(3), None, &["of_later", "labels.example"]))
    );
    assert!(!r.report.chain().ok);
    // The same log without them is ok, and its report says nothing of newer records.
    let plain = verify(&Log::new(8, &[8], &i, |_, _| {}), &i);
    assert!(plain.report.ok && !plain.only_newer());
    let json = serde_json::to_value(&plain).unwrap();
    assert!(json.get("newer_records").is_none(), "{json}");
}

/// With no checkpoint after it, nobody vouches for the record: it is a break, also with the
/// unsigned tail allowed.
#[test]
fn a_newer_record_no_checkpoint_covers_is_a_break() {
    let i = issuer();
    let at = |seqs: &'static [u64]| {
        move |seq: u64, r: &mut Value| {
            if seqs.contains(&seq) {
                add_members(r);
            }
        }
    };
    let names = ["of_later", "labels.example"];
    let r = verify(&Log::new(8, &[2, 4], &i, at(&[3, 6, 7])), &i);
    assert_eq!(r.report.first_bad_seq, Some(6));
    assert!(!r.report.ok && !r.only_newer() && !r.report.only_newer());
    assert_eq!(
        r.report.newer_records,
        Some(newer(1, Some(3), Some(6), &names))
    );
    // A checkpoint of a key nobody trusts vouches for nothing.
    let other = issuer();
    let r = verify(&Log::new(8, &[4, 8], &other, at(&[3])), &i);
    assert_eq!(r.report.first_bad_seq, Some(3));
    assert!(!r.only_newer());
    // A checkpoint at the record itself covers it.
    assert!(verify(&Log::new(8, &[3, 8], &i, at(&[3])), &i).only_newer());
}

/// Anything else that is wrong wins: the log is then broken, or its checkpoints are bad.
#[test]
fn any_other_fault_wins() {
    let i = issuer();
    let log = Log::new(8, &[4, 8], &i, |seq, r| {
        if seq == 3 {
            add_members(r);
        }
    });
    assert!(verify(&log, &i).only_newer());
    // A break after it.
    let mut broken = log.clone();
    broken.entries[5]["record"]["tool"] = json!("delete_repo");
    let r = verify(&broken, &i);
    assert_eq!(r.report.first_bad_seq, Some(6));
    assert!(!r.only_newer());
    assert_eq!(r.report.newer_records.unwrap().entries, 1);
    // One before the walk came to a checkpoint: it says nothing of the record.
    let mut before = log.clone();
    before.entries[3]["record"]["tool"] = json!("delete_repo");
    let r = verify(&before, &i);
    assert_eq!(r.report.first_bad_seq, Some(4));
    assert!(!r.only_newer());
    assert_eq!(r.report.newer_records, None);
    // With no checkpoint to come after the break, the record is known to be uncovered, and it is
    // the first break. A checkpoint before it, or one that does not verify, changes nothing.
    let bad_signature = {
        let mut cp = log.checkpoints[1].clone();
        cp["signature"] = log.checkpoints[0]["signature"].clone();
        cp
    };
    let early = {
        let mut signed = before.clone();
        signed.sign(&[2], &i);
        signed.checkpoints.remove(0)
    };
    for left in [vec![], vec![early], vec![bad_signature]] {
        let mut uncovered = before.clone();
        uncovered.checkpoints = left;
        let r = verify(&uncovered, &i);
        assert_eq!(r.report.first_bad_seq, Some(3));
        assert_eq!(r.report.newer_records.unwrap().unsigned_seq, Some(3));
    }
    // A bad checkpoint beside a good one.
    let mut bad = log.clone();
    bad.checkpoints[0]["head_hash"] = json!("0".repeat(64));
    let r = verify(&bad, &i);
    assert_eq!(r.report.first_bad_seq, None);
    assert!(!r.only_newer() && !r.report.only_newer());
    // The one checkpoint after it names another hash.
    let mut other = log.clone();
    other.checkpoints = vec![Log::new(8, &[8], &i, |_, _| {}).checkpoints.remove(0)];
    let r = verify(&other, &i);
    assert_eq!(r.report.newer_records.unwrap().unsigned_seq, Some(3));
    assert_eq!(r.report.first_bad_seq, Some(3));
    // Entries after the last checkpoint, where the caller does not allow them.
    let mut tail = log.clone();
    tail.checkpoints.pop();
    let strict = verify_export(&parse_export(&tail.export()).unwrap(), &keys(&i)).unwrap();
    assert!(strict.report.only_newer() && !strict.only_newer());
}

/// The answer "only newer" needs every other member of the report to say that nothing is wrong.
#[test]
fn every_fault_of_a_report_is_looked_at() {
    let i = issuer();
    let good = verify(
        &Log::new(4, &[4], &i, |seq, r| {
            if seq == 3 {
                add_members(r)
            }
        }),
        &i,
    );
    assert!(good.only_newer() && good.report.only_newer());
    type Fault = fn(&mut ExportReport);
    let of_the_log: [Fault; 6] = [
        |r| r.report.first_bad_seq = Some(4),
        |r| {
            r.report.bad_checkpoints.push(BadCheckpoint {
                seq: 4,
                reason: "bad".into(),
            })
        },
        |r| {
            r.report.bad_anchors.push(BadAnchor {
                through_seq: 1,
                reason: "bad".into(),
            })
        },
        |r| r.report.newer_records.as_mut().unwrap().unsigned_seq = Some(4),
        |r| r.report.newer_records.as_mut().unwrap().entries = 0,
        |r| r.report.newer_records = None,
    ];
    for (n, fault) in of_the_log.iter().enumerate() {
        let mut r = good.clone();
        fault(&mut r);
        assert!(!r.report.only_newer() && !r.only_newer(), "{n}");
    }
    let of_the_file: [Fault; 4] = [
        |r| r.truncated = true,
        |r| r.outside_range = 1,
        |r| r.unsigned_tail_rejected = true,
        |r| r.empty_rejected = true,
    ];
    for (n, fault) in of_the_file.iter().enumerate() {
        let mut r = good.clone();
        fault(&mut r);
        assert!(!r.only_newer(), "{n}");
    }
}

/// A file that was cut at a checkpoint holds less than its header says.
#[test]
fn a_cut_file_is_not_only_newer() {
    let i = issuer();
    let log = Log::new(8, &[4, 8], &i, |seq, r| {
        if seq == 3 {
            add_members(r)
        }
    });
    let keep = |line: &&str| {
        let v: Value = serde_json::from_str(line).unwrap();
        v["type"] == "header" || v["seq"].as_u64().unwrap() <= 4
    };
    let cut: Vec<String> = log
        .export()
        .lines()
        .filter(keep)
        .map(str::to_owned)
        .collect();
    let r = verify_export(&parse_export(&cut.join("\n")).unwrap(), &keys(&i)).unwrap();
    assert!(r.truncated && r.report.only_newer() && !r.only_newer());
}

/// A log that was pruned: the walk starts at the anchor, and the record of the prune itself may
/// be a newer one.
#[test]
fn a_pruned_log_is_read_the_same_way() {
    let i = issuer();
    let anchor = |prune_seq: u64, log: &Log| {
        let (through, prune) = (log.hash_at(2), log.hash_at(prune_seq));
        let signer = i.detached_signer();
        let now = common::t0();
        Anchor::sign(&signer, 2, &through, prune_seq, &prune, None, None, now).unwrap()
    };
    for newer_at in [5, 6] {
        let mut log = Log::new(8, &[], &i, |seq, r| {
            if seq == newer_at {
                add_members(r);
            }
        });
        let digest = anchor(6, &log).prune_arguments_digest();
        let prune = &mut log.entries[5]["record"];
        for (member, value) in [
            ("kind", "admin"),
            ("tool", "admin.audit.prune"),
            ("server", "attenuo"),
            ("decision", "allow"),
            ("arguments_digest", digest.as_str()),
        ] {
            prune[member] = json!(value);
        }
        log.rehash(6);
        log.sign(&[2, 4, 8], &i);
        let read = |text: &str| verify_export(&parse_export(text).unwrap(), &keys(&i)).unwrap();
        let r = read(&log.export_after(Some(anchor(6, &log))));
        assert!(r.only_newer() && r.from_anchor, "{newer_at}: {r:?}");
        assert_eq!(r.report.newer_records.unwrap().first_seq, Some(newer_at));
        // An anchor that names another record.
        let r = read(&log.export_after(Some(anchor(7, &log))));
        assert!(!r.only_newer() && !r.report.bad_anchors.is_empty(), "{r:?}");
    }
}

/// A store that was pruned: the walk starts at its anchor.
#[test]
fn a_pruned_store_is_read_the_same_way() {
    let i = issuer();
    let plain = Log::new(8, &[4, 8], &i, |_, _| {});
    let s = store(&plain).with_checkpointing(i.detached_signer(), 100);
    let now = common::t0() + time::Duration::days(1);
    let limits = PruneLimits {
        min_age: time::Duration::ZERO,
        sink: None,
        now,
    };
    let by = |arguments: &Value| {
        let call = ToolCall::new("attenuo", "admin.audit.prune", arguments.clone());
        let mut r = common::record(0);
        r.at = now;
        r.kind = RecordKind::Admin;
        r.chain_id = None;
        r.decision = Decision::Allow;
        r.reason = "admin_action".into();
        r.server = "attenuo".into();
        r.arguments_digest = call.arguments_digest();
        r.tool = call.tool;
        r
    };
    s.prune_through(4, None, &limits, by).unwrap();
    while !s.prune_step(100).unwrap().done {}
    assert!(s.verify_chain_signed(&keys(&i)).unwrap().ok);
    // After the prune's own record a later version wrote one, and signed it.
    let newest = s.range(1, 100).unwrap();
    let head = newest.last().unwrap();
    let mut record = serde_json::to_value(common::record(1)).unwrap();
    add_members(&mut record);
    let seq = head.seq + 1;
    let text = attenuo_core::jcs::to_string(&record).unwrap();
    let hash = attenuo_audit::entry_hash_from_json(seq, &head.entry_hash, &text);
    let entry = json!({ "seq": seq, "prev_hash": head.entry_hash, "record": record,
        "entry_hash": hash });
    let cp = Checkpoint::sign(&i.detached_signer(), seq, &hash, now).unwrap();
    let later = Log {
        chain: ChainRef::default_chain(),
        entries: vec![entry],
        checkpoints: vec![serde_json::to_value(cp).unwrap()],
    };
    put(&s, None, &later);
    let r = s.verify_chain_signed(&keys(&i)).unwrap();
    assert!(!r.ok && r.only_newer(), "{r:?}");
    assert_eq!(r.pruned_through, Some(4));
    assert_eq!(r.newer_records.unwrap().first_seq, Some(seq));
}

/// The chain of a tenant that was brought in from a store whose encryption had begun: the rule on
/// clear records starts again at the tenant's `tenant.import` record, also at a newer one.
#[test]
fn a_newer_import_record_starts_the_tenants_own_records() {
    let (own, source) = (issuer(), issuer());
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/sealed-logs/imported-after-enable.jsonl"
    );
    let text = std::fs::read_to_string(file).unwrap();
    let acme = attenuo_core::TenantId::parse("acme").unwrap();
    let meta = ChainMeta::imported(0, 3).unwrap();
    let keys = CheckpointTrust::of_keys(&keys(&own))
        .with_source_keys(&keys(&source))
        .uncapped_keys()
        .with_imported_through(2);
    for newer_at in [0, 3, 4] {
        let mut log = Log {
            chain: ChainRef::with_meta(&acme, meta).unwrap(),
            entries: text
                .lines()
                .map(|l| serde_json::from_str::<Value>(l).unwrap())
                .filter(|v| v["type"] == "entry")
                .collect(),
            checkpoints: Vec::new(),
        };
        for e in &mut log.entries {
            e.as_object_mut().unwrap().remove("type");
            if e["seq"] == newer_at {
                add_members(&mut e["record"]);
            }
        }
        log.rehash(1);
        let signer = source.detached_signer();
        let last = Checkpoint::sign(&signer, 2, &log.hash_at(2), common::t0()).unwrap();
        log.sign(&[3, 4], &own);
        log.checkpoints
            .insert(0, serde_json::to_value(last).unwrap());
        let export = parse_export(&log.export()).unwrap();
        let r = verify_export_in(&log.chain, &export, &keys, VerifyOptions::default()).unwrap();
        assert_eq!(r.report.ok, newer_at == 0, "{r:?}");
        assert_eq!(r.only_newer(), newer_at != 0, "{r:?}");
    }
}

/// In a chain that is encrypted the few records that may be in the clear have a fixed form, so
/// one of them with a member more is a break, as any other clear record is.
#[test]
fn a_clear_record_after_encryption_began_is_no_newer_record() {
    let i = issuer();
    let file = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../testdata/sealed-logs/clear-after-data-key-record.jsonl"
    );
    let text = std::fs::read_to_string(file).unwrap();
    let line = text.lines().find(|l| l.contains("encryption.dek_created"));
    let key: Value = serde_json::from_str(line.unwrap()).unwrap();
    let denial = |r: &mut Value| {
        let form = header_only_denial(
            RecordKind::Decision,
            None,
            Vec::new(),
            serde_json::from_value(r["id"].clone()).unwrap(),
            common::t0(),
        );
        *r = serde_json::to_value(form).unwrap();
    };
    let log = |newer_at: u64| {
        Log::new(4, &[4], &i, |seq, r| {
            match seq {
                2 => *r = key["record"].clone(),
                3 | 4 => denial(r),
                _ => {}
            }
            if seq == newer_at {
                r["of_later"] = json!({ "subject": "user:one" });
            }
        })
    };
    assert!(verify(&log(0), &i).report.ok);
    // Before the key record, and the key record itself, which begins it.
    for at in [1, 2] {
        assert!(verify(&log(at), &i).only_newer(), "{at}");
    }
    for at in [3, 4] {
        let r = verify(&log(at), &i);
        assert_eq!(r.report.first_bad_seq, Some(at), "{at}");
        assert!(!r.only_newer() && r.report.newer_records.is_none(), "{at}");
    }
}

/// A member with the name that only an envelope has: a row with it is read as an envelope, so a
/// file with it is not read in another way.
#[test]
fn a_member_named_sealed_is_no_newer_record() {
    let i = issuer();
    let log = Log::new(3, &[3], &i, |seq, r| {
        if seq == 2 {
            r["of_later"] = json!({ "sealed": "x" });
        }
    });
    assert_eq!(verify(&log, &i).report.first_bad_seq, Some(2));
}

/// A record that this version knows all of, in a form no version writes, is a break although a
/// checkpoint covers it.
#[test]
fn a_known_member_in_another_form_is_no_newer_record() {
    let i = issuer();
    type Change = fn(&mut Value);
    let forms: [(&str, Change); 7] = [
        ("written out and false", |r| r["dpop_bound"] = json!(false)),
        ("written out and null", |r| {
            r["chain_digest_x"] = Value::Null
        }),
        ("null", |r| r["budget"] = Value::Null),
        ("an empty list", |r| {
            r["policy_ids"] = json!([]);
        }),
        ("another spelling of the time", |r| {
            let at = r["at"].as_str().unwrap().replace('T', "t");
            r["at"] = json!(at);
        }),
        ("and an unknown member beside it", |r| {
            r["dpop_bound"] = json!(false);
            add_members(r);
        }),
        ("another spelling beside an unknown member", |r| {
            let at = r["at"].as_str().unwrap().replace('T', "t");
            r["at"] = json!(at);
            add_members(r);
        }),
    ];
    for (what, change) in forms {
        let log = Log::new(4, &[4], &i, |seq, r| {
            if seq == 2 {
                change(r);
            }
        });
        let r = verify(&log, &i);
        // `chain_digest_x` is no member of a record, so it is the one unknown member here.
        let unknown = what == "written out and null";
        assert_eq!(r.only_newer(), unknown, "{what}");
        assert_eq!(
            r.report.first_bad_seq,
            (!unknown).then_some(2),
            "{what}: {:?}",
            r.report
        );
    }
}

/// Only the signed verify goes past such a record. For everything else it does not hold
/// together, and it is written again as it was read.
#[test]
fn a_newer_record_is_whole_for_nothing_else() {
    let i = issuer();
    let log = Log::new(3, &[3], &i, |seq, r| {
        if seq == 2 {
            add_members(r);
        }
    });
    let export = parse_export(&log.export()).unwrap();
    let e = &export.entries[1];
    assert!(!e.hash_matches());
    assert_eq!(serde_json::to_value(e).unwrap(), log.entries[1]);
    assert!(e.stored_json().contains("of_later"));
    let r = verify_entries(export.entries.iter().cloned().map(Ok)).unwrap();
    assert_eq!((r.ok, r.first_bad_seq), (false, Some(2)));
}

/// The names in a report are bounded, each one once.
#[test]
fn the_names_are_bounded() {
    let i = issuer();
    let log = Log::new(3, &[3], &i, |_, r| {
        for n in 0..20 {
            r[format!("z{n:02}{}", "\u{e9}".repeat(200))] = json!(n);
        }
    });
    let names = verify(&log, &i).report.newer_records.unwrap().members;
    assert_eq!(names.len(), 8);
    assert!(names.iter().all(|n| n.chars().count() == 64), "{names:?}");
}

/// A store of `log`, its rows put in as they are.
fn store(log: &Log) -> SqliteAudit {
    let s = SqliteAudit::open_in_memory().unwrap();
    put(&s, None, log);
    s
}

fn put(s: &SqliteAudit, tenant: Option<&str>, log: &Log) {
    s.with_connection(|c| {
        for e in &log.entries {
            let e: AuditEntry = serde_json::from_value(e.clone()).unwrap();
            rows::insert(c, tenant, &e)?;
        }
        for cp in &log.checkpoints {
            let text = |m: &str| cp[m].as_str().unwrap().to_string();
            let (table, column, value) = match tenant {
                None => ("checkpoints", "", String::new()),
                Some(t) => ("tenant_checkpoints", "tenant, ", format!("'{t}', ")),
            };
            c.execute(
                &format!(
                    "INSERT INTO {table} ({column}seq, head_hash, at, kid, signature) \
                     VALUES ({value}?1, ?2, ?3, ?4, ?5)"
                ),
                rusqlite::params![
                    cp["seq"].as_i64(),
                    text("head_hash"),
                    text("at"),
                    text("kid"),
                    text("signature")
                ],
            )?;
        }
        Ok(())
    })
    .unwrap();
}

/// SQLite: the signed verify names the record; every other reader refuses the row, and nothing
/// signs over it.
#[test]
fn a_sqlite_store_verifies_past_it_and_refuses_it_elsewhere() {
    let i = issuer();
    let log = Log::new(2100, &[2, 2050], &i, |seq, r| {
        if seq == 3 || seq == 2040 {
            add_members(r);
        }
    });
    let s = store(&log);
    let r = s.verify_chain_signed(&keys(&i)).unwrap();
    assert!(!r.ok && r.only_newer(), "{r:?}");
    assert_eq!(r.newer_records.unwrap().entries, 2);
    assert_eq!(s.verify_chain().unwrap().first_bad_seq, Some(3));
    // What an automatic prune goes by.
    let r = s.verify_retained_through(2050, &keys(&i)).unwrap();
    assert!(!r.ok && r.only_newer(), "{r:?}");
    assert!(matches!(
        s.range(3, 1),
        Err(AuditError::Corrupt { seq: 3, .. })
    ));
    // A column that says something else than the record.
    s.with_connection(|c| {
        c.execute("UPDATE audit SET decision = 'allow' WHERE seq = 3", [])?;
        Ok(())
    })
    .unwrap();
    let r = s.verify_chain_signed(&keys(&i)).unwrap();
    assert_eq!(r.first_bad_seq, Some(3));
    // At the head, where a checkpoint would sign it.
    let head = Log::new(3, &[2], &i, |seq, r| {
        if seq == 3 {
            add_members(r);
        }
    });
    let s = store(&head).with_checkpointing(i.detached_signer(), 100);
    assert!(s.checkpoint_signed(common::t0()).is_err());
    assert_eq!(s.checkpoints_between(0, u64::MAX).unwrap().len(), 1);
}

/// A row whose text is not the canonical JSON of what it holds: no store writes one, so it is a
/// break, also when it hashes as it stands and a checkpoint signs that.
#[test]
fn a_row_in_another_form_is_no_newer_record() {
    let i = issuer();
    let mut log = Log::new(3, &[], &i, |seq, r| {
        if seq == 3 {
            add_members(r)
        }
    });
    for spaced in [false, true] {
        let e: AuditEntry = serde_json::from_value(log.entries[2].clone()).unwrap();
        let text = match spaced {
            false => e.stored_json(),
            true => e.stored_json().replacen(':', ": ", 1),
        };
        let hash = attenuo_audit::entry_hash_from_json(3, &e.prev_hash, &text);
        let cp = Checkpoint::sign(&i.detached_signer(), 3, &hash, common::t0()).unwrap();
        log.checkpoints = vec![serde_json::to_value(cp).unwrap()];
        let s = store(&log);
        s.with_connection(|c| {
            c.execute(
                "UPDATE audit SET record_json = ?1, entry_hash = ?2 WHERE seq = 3",
                [&text, &hash],
            )?;
            Ok(())
        })
        .unwrap();
        let r = s.verify_chain_signed(&keys(&i)).unwrap();
        assert_eq!(r.only_newer(), !spaced, "{r:?}");
        assert_eq!(r.first_bad_seq, spaced.then_some(3));
    }
}

/// The chain of a tenant, read by a walk of its own.
#[test]
fn a_tenants_chain_on_sqlite_is_read_the_same_way() {
    let i = issuer();
    let acme = attenuo_core::TenantId::parse("acme").unwrap();
    let s = SqliteAudit::open_in_memory().unwrap();
    // The chain's own row in `chain_meta` is the store's; its entries are put in below, past the
    // triggers that keep a chain's rows.
    let plain = ChainOptions {
        slack: false,
        synced: false,
    };
    s.chain_append(&acme, common::record(0), plain).unwrap();
    s.with_connection(|c| {
        let names: Vec<String> = c
            .prepare("SELECT name FROM sqlite_schema WHERE type = 'trigger'")?
            .query_map([], |r| r.get(0))?
            .collect::<Result<_, _>>()?;
        for name in names {
            c.execute(&format!("DROP TRIGGER {name}"), [])?;
        }
        c.execute("DELETE FROM tenant_audit", [])?;
        Ok(())
    })
    .unwrap();
    let log = Log::of(&acme, 5, &[4], &i, |seq, r| {
        if seq == 3 {
            add_members(r);
        }
    });
    put(&s, Some("acme"), &log);
    let r = s.chain_verify_signed(&acme, &keys(&i)).unwrap();
    assert!(!r.ok && r.only_newer(), "{r:?}");
    assert_eq!(s.chain_verify(&acme).unwrap().first_bad_seq, Some(3));
}

/// One thing that someone who can write the file and holds no key does to it.
#[derive(Debug, Clone)]
enum Edit {
    /// Put a member into the record at this place.
    Add(usize, String, i64),
    /// Put one into an object of the record.
    AddInside(usize),
    /// Change what the record says.
    Subject(usize),
    Decision(usize),
    /// Hash the entry again, or everything from it on.
    RehashOne(usize),
    Rehash(usize),
    /// Take a checkpoint away, move it, or name the log's hash in it.
    DropCheckpoint(usize),
    MoveCheckpoint(usize, usize),
    Repoint(usize),
}

fn edit() -> impl Strategy<Value = Edit> {
    prop_oneof![
        (0usize..8, "[a-z]{1,6}", any::<i64>()).prop_map(|(i, n, v)| Edit::Add(i, n, v)),
        (0usize..8).prop_map(Edit::AddInside),
        (0usize..8).prop_map(Edit::Subject),
        (0usize..8).prop_map(Edit::Decision),
        (0usize..8).prop_map(Edit::RehashOne),
        (0usize..8).prop_map(Edit::Rehash),
        (0usize..4).prop_map(Edit::DropCheckpoint),
        (0usize..4, 0usize..8).prop_map(|(c, i)| Edit::MoveCheckpoint(c, i)),
        (0usize..4).prop_map(Edit::Repoint),
    ]
}

fn apply(log: &mut Log, edit: &Edit) {
    let n = log.checkpoints.len();
    match edit {
        Edit::Add(i, name, v) => log.entries[*i]["record"][format!("x_{name}")] = json!(v),
        Edit::AddInside(i) => log.entries[*i]["record"]["labels"] = json!({"y": 1}),
        Edit::Subject(i) => log.entries[*i]["record"]["originating_subject"] = json!("user:other"),
        Edit::Decision(i) => log.entries[*i]["record"]["decision"] = json!("allow"),
        Edit::RehashOne(i) => log.rehash_one(*i as u64 + 1),
        Edit::Rehash(i) => log.rehash(*i as u64 + 1),
        Edit::DropCheckpoint(c) if n > 0 => {
            log.checkpoints.remove(c % n);
        }
        Edit::MoveCheckpoint(c, i) if n > 0 => {
            log.checkpoints[c % n]["seq"] = json!(i + 1);
        }
        Edit::Repoint(c) if n > 0 => {
            let seq = log.checkpoints[c % n]["seq"].as_u64().unwrap();
            log.checkpoints[c % n]["head_hash"] = json!(log.hash_at(seq));
        }
        _ => {}
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 512, ..ProptestConfig::default() })]

    /// Without the key, no change of a log gives the answer "only newer", whatever is hashed
    /// again and whatever happens to the checkpoints: what a log of this version becomes is
    /// ok (nothing changed in what is signed), or it fails.
    #[test]
    fn no_edit_without_the_key_reads_as_newer(edits in prop::collection::vec(edit(), 1..7)) {
        let i = issuer();
        let mut log = Log::new(8, &[2, 4, 6, 8], &i, |_, _| {});
        for e in &edits {
            apply(&mut log, e);
        }
        let r = verify(&log, &i);
        prop_assert!(!r.only_newer() && !r.report.only_newer(), "{edits:?}: {r:?}");
    }

    /// The same for a log that has a newer record: the answer "only newer" stands only while
    /// every entry a checkpoint covers is as it was signed.
    #[test]
    fn a_newer_log_reads_as_newer_only_as_it_was_signed(
        edits in prop::collection::vec(edit(), 1..7)
    ) {
        let i = issuer();
        let original = Log::new(8, &[2, 4, 6, 8], &i, |seq, r| if seq == 3 { add_members(r) });
        let mut log = original.clone();
        for e in &edits {
            apply(&mut log, e);
        }
        let r = verify(&log, &i);
        if r.only_newer() {
            let signed = r.report.last_signed_seq.unwrap() as usize;
            prop_assert!(signed >= 4);
            prop_assert_eq!(&log.entries[..signed], &original.entries[..signed]);
        }
    }
}
