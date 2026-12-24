//! The archives of a chain whose records are sealed (ADR-0040 section 2), checked the same way
//! on every store: which format a range gets, that an archive made again is the same bytes, and
//! that a record copied from one is found.

use attenuo_audit::record_seal::ChainKeyRecords;
use attenuo_audit::{
    entry_hash_from_json, link_exports, parse_export, verify_export_in, AuditChainsIn, AuditError,
    AuditLog, AuditRetention, ChainRef, CheckpointKeys, Export, VerifyOptions, EXPORT_FORMAT,
    EXPORT_FORMAT_V3, EXPORT_FORMAT_V4,
};
use attenuo_core::TenantId;
use attenuo_token::Issuer;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::{json, Value};

use super::sealed::{acme, encrypted, globex, Sealed, PLAIN};
use super::{dt, record};

const AT: &str = "2026-12-11T00:00:00Z";

/// The keys that verify what `issuer` signed.
pub fn keys_of(issuer: &Issuer) -> CheckpointKeys {
    let keys = issuer.trusted_public_keys().into_iter().map(|(kid, pem)| {
        let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let der = STANDARD.decode(b64).unwrap();
        json!({"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
               "kid": kid, "x": URL_SAFE_NO_PAD.encode(&der[der.len() - 32..])})
    });
    CheckpointKeys::from_jwks(&json!({ "keys": keys.collect::<Vec<Value>>() })).unwrap()
}

/// The first line of a file.
fn header(file: &str) -> Value {
    serde_json::from_str(file.lines().next().unwrap()).unwrap()
}

/// `file`, which verifies as `t`'s, or the first bad seq of it.
fn read(t: &TenantId, file: &str, keys: &CheckpointKeys) -> Result<Export, Option<u64>> {
    let export = parse_export(file).unwrap();
    let chain = ChainRef::of(t);
    let r = verify_export_in(&chain, &export, keys, VerifyOptions::default()).unwrap();
    match r.report.ok {
        true => Ok(export),
        false => Err(r.report.first_bad_seq),
    }
}

impl<L: AuditLog + AuditRetention + AuditChainsIn + ChainKeyRecords + 'static> Sealed<L> {
    fn try_archive(&self, t: &TenantId, from: u64, to: u64) -> Result<String, AuditError> {
        let mut out = Vec::new();
        self.pruned_by(t, |log| log.write_export(from, to, AT.into(), &mut out))?;
        Ok(String::from_utf8(out).unwrap())
    }

    /// The archive of `from..=to` of `t`'s chain, which is the same bytes made twice.
    fn archive(&self, t: &TenantId, from: u64, to: u64) -> String {
        let file = self.try_archive(t, from, to).unwrap();
        assert_eq!(self.try_archive(t, from, to).unwrap(), file, "{t}");
        file
    }

    fn holds_sealed(&self, t: &TenantId, from: u64, to: u64) -> bool {
        if t.is_default() {
            self.log.holds_sealed(from, to).unwrap()
        } else {
            self.log.chain_holds_sealed(t, from, to).unwrap()
        }
    }
}

/// An archive has the format its rows ask for: version 4 when a sealed one is among them, and
/// that of the chain, 2 or 3, when none is, also on a chain that goes on sealed. A handle with no
/// key at all writes the same bytes. The chains of `s` held four clear entries, the last one
/// signed, before their keys.
pub fn an_archive_has_the_format_of_its_rows<L>(s: &Sealed<L>, clear: &Sealed<L>, issuer: &Issuer)
where
    L: AuditLog + AuditRetention + AuditChainsIn + ChainKeyRecords + 'static,
{
    let keys = keys_of(issuer);
    for t in encrypted() {
        let before = s.archive(&t, 1, 4);
        s.append_all(&t, 4..8);
        // Two records of the keys, then the sealed ones.
        let head = s.checkpoint(&t).unwrap().seq;
        assert_eq!(head, 10, "{t}");
        let looks = [
            (1, 4, false),
            (1, 6, false),
            (5, 6, false),
            (1, 7, true),
            (7, 7, true),
            (7, 10, true),
            (10, u64::MAX, true),
            (11, 20, false),
            (8, 7, false),
        ];
        for (from, to, sealed) in looks {
            assert_eq!(s.holds_sealed(&t, from, to), sealed, "{t} {from}..={to}");
        }

        assert_eq!(s.archive(&t, 1, 4), before, "{t}: as before the keys");
        let old = if t.is_default() {
            EXPORT_FORMAT
        } else {
            EXPORT_FORMAT_V3
        };
        let all = s.archive(&t, 1, head);
        assert_eq!(clear.archive(&t, 1, head), all, "{t}: with no keys");
        for (file, format) in [(&before, old), (&all, EXPORT_FORMAT_V4)] {
            let h = header(file);
            assert_eq!(h["format"], format, "{t}");
            assert_eq!(h.get("chain").is_some(), !t.is_default(), "{t}: {h}");
            read(&t, file, &keys).unwrap();
        }
    }
    s.append_all(&globex(), 0..3);
    s.checkpoint(&globex()).unwrap();
    assert!(!s.holds_sealed(&globex(), 1, 3));
    let file = s.archive(&globex(), 1, 3);
    assert_eq!(header(&file)["format"], EXPORT_FORMAT_V3);
}

/// The table of `t`'s chain and the `WHERE` of its rows.
fn rows_of(t: &TenantId) -> (&'static str, String) {
    if t.is_default() {
        ("audit", "seq > 0".into())
    } else {
        ("tenant_audit", format!("tenant = '{t}'"))
    }
}

/// A sealed record of an archive, written again at the end of the chain by someone who can write
/// rows: the live export verifies alone, and the archive with it does not. `sql` runs what they
/// wrote.
pub fn a_copy_of_an_archived_record_is_found<L>(s: &Sealed<L>, issuer: &Issuer, sql: impl Fn(&str))
where
    L: AuditLog + AuditRetention + AuditChainsIn + ChainKeyRecords + 'static,
{
    const COPIED: u64 = 4;
    let keys = keys_of(issuer);
    for t in encrypted() {
        s.append_all(&t, 0..4);
        let through = s.checkpoint(&t).unwrap().seq;
        s.append_all(&t, 4..6);
        let archive = s.archive(&t, 1, through);
        let (table, chain) = rows_of(&t);
        let kept = format!("kept_of_{t}");
        sql(&format!(
            "CREATE TABLE {kept} AS SELECT * FROM {table} WHERE {chain} AND seq = {COPIED}"
        ));
        s.prune(&t, through).unwrap();
        s.finish(&t);

        let live = |s: &Sealed<L>| {
            let to = s.checkpoint(&t).unwrap().seq;
            read(&t, &s.archive(&t, through + 1, to), &keys).unwrap()
        };
        let archived = read(&t, &archive, &keys).unwrap();
        assert!(link_exports(&[&archived, &live(s)]).is_empty(), "{t}");

        let entries = s.entries(&t);
        let head = entries.last().unwrap();
        let copied = archived.entries.iter().find(|e| e.seq == COPIED).unwrap();
        assert!(copied.is_sealed(), "{t}");
        let (seq, prev) = (head.seq + 1, &head.entry_hash);
        let hash = attenuo_audit::seal::entry_hash_sealed(seq, prev, copied.envelope().unwrap());
        assert_ne!(
            hash,
            entry_hash_from_json(seq, prev, &copied.stored_json()),
            "the hash of a sealed entry is its own"
        );
        sql(&format!(
            "UPDATE {kept} SET seq = {seq}, prev_hash = '{prev}', entry_hash = '{hash}'; \
             INSERT INTO {table} SELECT * FROM {kept}"
        ));
        s.append(&t, record(7), PLAIN).unwrap();

        s.verifies(&t);
        let live = live(s);
        assert!(live.entries.iter().any(|e| e.seq == seq), "{t}");
        let problems = link_exports(&[&archived, &live]);
        assert_eq!(problems.len(), 1, "{t}: {problems:?}");
        assert_eq!(
            problems[0].reason,
            format!(
                "the record id {} of a sealed entry is on two entries: seq {COPIED} of the \
                 earlier file and seq {seq} of the later one",
                copied.record.id
            ),
            "{t}"
        );
    }
}

/// With the store's reader version lowered by someone who can write it, no archive says of a
/// sealed entry that it is a clear one: none is written.
pub fn a_lowered_reader_version_writes_no_archive<L>(s: &Sealed<L>, lower: impl Fn())
where
    L: AuditLog + AuditRetention + AuditChainsIn + ChainKeyRecords + 'static,
{
    for t in [dt(), acme()] {
        s.append_all(&t, 0..3);
        s.checkpoint(&t).unwrap();
    }
    lower();
    for t in [dt(), acme()] {
        let e = s.try_archive(&t, 1, 5).unwrap_err();
        assert!(matches!(&e, AuditError::Export(_)), "{t}: {e}");
        assert!(e.to_string().contains("seq 3 is sealed"), "{t}: {e}");
    }
}
