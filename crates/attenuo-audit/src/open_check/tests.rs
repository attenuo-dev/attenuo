//! The checks of a key and of an entry, each broken alone, with a KEK that is a map.

use std::cell::{Cell, RefCell};

use attenuo_core::DecisionRecord;
use time::macros::datetime;
use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::*;
use crate::export::ExportHeader;
use crate::key_rows::KeyRowState;
use crate::seal::SealingDek;
use crate::sealed_log::{
    header_only_denial, key_record, INDEX_KEY_CREATED_TOOL, KEY_STATE_TOOLS, REWRAP_TOOL,
};

const LONG: Duration = Duration::from_secs(60);
const AT: OffsetDateTime = datetime!(2026-12-23 09:00 UTC);

fn acme() -> TenantId {
    TenantId::parse("acme").unwrap()
}

/// A KEK that gives the keys it was told, for exactly the tenant, id and purpose told.
#[derive(Default)]
struct Kek {
    keys: BTreeMap<(String, String, KeyRowPurpose), [u8; 32]>,
    /// What the calls for this id answer in place of the key.
    refuse: BTreeMap<String, KeyRefusal>,
    asked: RefCell<Vec<String>>,
    slow: Cell<Duration>,
}

impl KeyUnwrap for Kek {
    fn unwrap_key(&self, tenant: &TenantId, row: &KeyRow) -> Result<KeyMaterial, KeyRefusal> {
        self.asked.borrow_mut().push(row.id.clone());
        std::thread::sleep(self.slow.get());
        if let Some(e) = self.refuse.get(&row.id) {
            return Err(e.clone());
        }
        let name = (tenant.as_str().to_owned(), row.id.clone(), row.purpose);
        let key = self.keys.get(&name).ok_or(KeyRefusal::NotUnwrapped {
            cause: "unwrap_refused",
        })?;
        Ok(KeyMaterial::from_bytes(Zeroizing::new(*key)))
    }
}

/// The log of `acme`, sealed under two data keys and one index key, in two files: the first
/// has the records of `ix-1` and `dek-1` and two entries under them, the second the record of
/// `dek-2` and two entries under that.
struct Fx {
    kek: Kek,
    rows: Vec<KeyRow>,
    index: IndexKey,
    deks: [SealingDek; 2],
    files: Vec<Vec<AuditEntry>>,
    /// The last seq the checkpoints cover: `None` for all of them.
    signed_through: Option<u64>,
    /// The files start at the chain's first entry.
    from_genesis: bool,
}

fn row(id: &str, purpose: KeyRowPurpose, commitment: String) -> KeyRow {
    KeyRow {
        id: id.into(),
        purpose,
        kek_backend: "file".into(),
        kek_ref: "keys/kek".into(),
        kek_version: 1,
        wrapped: vec![7; 60],
        commitment,
        state: KeyRowState::Active,
        claimed_by: None,
        claimed_epoch: None,
        created_at: AT,
        retired_at: None,
    }
}

fn info(id: &str, commitment: &str) -> EncryptionInfo {
    EncryptionInfo {
        key_id: id.into(),
        commitment: commitment.into(),
        kek_backend: "file".into(),
        kek_ref: "keys/kek".into(),
        kek_version: 1,
        node: format!("node-a/{}", "0".repeat(32)),
        epoch: 1,
        made_at: AT,
    }
}

fn of(tenant: &str, record: DecisionRecord) -> DecisionRecord {
    DecisionRecord {
        tenant: Some(tenant.into()),
        ..record
    }
}

fn record_of(tenant: &str, tool: &str, id: &str, commitment: &str) -> DecisionRecord {
    let subject = "urn:attenuo:admin:key-ring";
    let record = key_record(tool, info(id, commitment), subject, Uuid::new_v4(), AT);
    of(tenant, record)
}

/// A call, to be sealed.
fn call() -> DecisionRecord {
    let kind = attenuo_core::RecordKind::Decision;
    let denial = header_only_denial(kind, None, Vec::new(), Uuid::new_v4(), AT);
    DecisionRecord {
        originating_subject: "user:alice".into(),
        server: "github".into(),
        tool: "delete_repo".into(),
        ..of("acme", denial)
    }
}

impl Fx {
    fn new() -> Self {
        let mut kek = Kek::default();
        let mut keep = |id: &str, purpose, material: &KeyMaterial| {
            let name = ("acme".to_owned(), id.to_owned(), purpose);
            kek.keys.insert(name, *material.expose());
        };
        let (index, material) = IndexKey::generate("acme", "ix-1").unwrap();
        keep("ix-1", KeyRowPurpose::Index, &material);
        let deks = ["dek-1", "dek-2"].map(|id| {
            let (dek, material) = SealingDek::generate("acme", id).unwrap();
            keep(id, KeyRowPurpose::Dek, &material);
            dek
        });
        let mut rows = vec![row(
            "ix-1",
            KeyRowPurpose::Index,
            index.commitment().to_string(),
        )];
        rows.extend(
            deks.iter()
                .map(|d| row(d.id(), KeyRowPurpose::Dek, d.commitment().to_string())),
        );
        let mut fx = Self {
            kek,
            rows,
            index,
            deks,
            files: vec![Vec::new(), Vec::new()],
            signed_through: None,
            from_genesis: false,
        };
        let commitments: Vec<_> = fx.rows.iter().map(|r| r.commitment.clone()).collect();
        fx.clear(0, INDEX_KEY_CREATED_TOOL, "ix-1", &commitments[0]);
        fx.clear(0, DEK_CREATED_TOOL, "dek-1", &commitments[1]);
        fx.seal(0, 0);
        fx.seal(0, 0);
        fx.clear(1, DEK_CREATED_TOOL, "dek-2", &commitments[2]);
        fx.seal(1, 1);
        fx.seal(1, 1);
        fx
    }

    fn last(&self) -> Option<AuditEntry> {
        self.files.iter().flatten().max_by_key(|e| e.seq).cloned()
    }

    fn push(&mut self, file: usize, record: DecisionRecord) {
        let last = self.last();
        let entry = AuditEntry::next_in(&ChainRef::of(&acme()), last.as_ref(), record);
        self.files[file].push(entry);
    }

    fn clear(&mut self, file: usize, tool: &str, id: &str, commitment: &str) {
        self.push(file, record_of("acme", tool, id, commitment));
    }

    fn push_envelope(&mut self, file: usize, envelope: RecordEnvelope) {
        let (chain, last) = (ChainRef::of(&acme()), self.last());
        let entry = AuditEntry::next_sealed_in(&chain, last.as_ref(), envelope).unwrap();
        self.files[file].push(entry);
    }

    fn seal(&mut self, file: usize, dek: usize) {
        let envelope = self.deks[dek].seal_record(&self.index, &call()).unwrap();
        self.push_envelope(file, envelope);
    }

    fn bundle(&self) -> KeyBundle {
        KeyBundle::new(acme(), AT, self.rows.clone()).unwrap()
    }

    fn exports(&self) -> Vec<Export> {
        let file = |entries: &Vec<AuditEntry>| Export {
            header: Some(ExportHeader::new_in(
                &ChainRef::of(&acme()),
                1,
                9,
                String::new(),
            )),
            entries: entries.clone(),
            checkpoints: Vec::new(),
        };
        self.files.iter().map(file).collect()
    }

    fn open_within(&self, budget: Duration) -> Result<OpenReport, WrongBundle> {
        self.open_with(&acme(), &self.bundle(), budget)
    }

    fn open_with(
        &self,
        tenant: &TenantId,
        bundle: &KeyBundle,
        budget: Duration,
    ) -> Result<OpenReport, WrongBundle> {
        let exports = self.exports();
        let verified = |export| {
            let last = export_last(export);
            VerifiedExport {
                export,
                signed_through: self
                    .signed_through
                    .map_or(last, |through| last.map(|last| last.min(through))),
                from_genesis: self.from_genesis && export.entries.iter().any(|e| e.seq == 1),
            }
        };
        let verified: Vec<_> = exports.iter().map(verified).collect();
        open_exports(tenant, &verified, bundle, &self.kek, budget)
    }

    fn open(&self) -> OpenReport {
        self.open_within(LONG).unwrap()
    }

    /// Two entries opened and the two of the second file not, for `class` and `key`; `asked`
    /// is every key the KEK was asked for.
    #[track_caller]
    fn second_file_fails(&self, class: NotOpened, key: &str, asked: &[&str]) {
        let r = self.open();
        assert!(!r.ok, "{r:?}");
        assert_eq!((r.sealed_entries, r.opened), (4, 2), "{r:?}");
        let want = NotOpenedEntries {
            class,
            entries: 2,
            first_seq: 6,
            first_key: key.into(),
            record_seq: None,
        };
        assert_eq!(r.not_opened, [want]);
        assert_eq!(*self.kek.asked.borrow(), asked);
        assert_eq!(r.keys_asked, asked.len() as u64);
    }
}

fn export_last(export: &Export) -> Option<u64> {
    export.entries.last().map(|e| e.seq)
}

const TWO: [&str; 2] = ["dek-1", "ix-1"];
const ALL: [&str; 3] = ["dek-1", "ix-1", "dek-2"];

#[test]
fn every_entry_opens_and_each_key_is_asked_for_once() {
    let fx = Fx::new();
    let r = fx.open();
    assert_eq!(
        r,
        OpenReport {
            ok: true,
            sealed_entries: 4,
            opened: 4,
            not_opened: Vec::new(),
            records_disagree: None,
            keys_asked: 3,
            from_genesis: false,
        }
    );
    assert_eq!(*fx.kek.asked.borrow(), ALL);
    // Nothing of what was opened is in what comes out.
    let text = format!("{r:?}{}", serde_json::to_string(&r).unwrap());
    assert!(!text.contains("alice") && !text.contains("delete_repo"));
}

#[test]
fn files_with_nothing_sealed_ask_for_no_key() {
    let mut fx = Fx::new();
    for file in &mut fx.files {
        file.retain(|e| !e.is_sealed());
    }
    let r = fx.open();
    assert!(r.ok && r.sealed_entries == 0 && r.keys_asked == 0, "{r:?}");
}

#[test]
fn a_key_that_is_not_in_the_bundle() {
    let mut fx = Fx::new();
    fx.rows.retain(|r| r.id != "dek-2");
    fx.second_file_fails(NotOpened::NotInBundle, "dek-2", &TWO);
}

/// In files that do not start at the chain's first entry, a signed record of a key counts
/// before or after what it sealed: a prune writes it again. In none of the files, the key is
/// not asked for whatever the bundle says of it.
#[test]
fn a_key_whose_record_is_in_no_file() {
    let mut fx = Fx::new();
    let record = fx.files[1].remove(0);
    fx.second_file_fails(NotOpened::NoKeyRecord, "dek-2", &TWO);
    fx.files.push(vec![record]);
    assert!(fx.open().ok);

    // The index key's record gone, nothing opens, and the answer names the index key.
    let mut fx = Fx::new();
    fx.files[0].remove(0);
    let r = fx.open();
    assert_eq!((r.ok, r.opened), (false, 0), "{r:?}");
    assert_eq!(r.not_opened[0].class, NotOpened::NoKeyRecord);
    assert_eq!(r.not_opened[0].first_key, "ix-1");
    assert_eq!(r.not_opened[0].first_seq, 3);
}

/// From the chain's first entry on, a key's record comes before what it sealed: one that comes
/// after only does not count for the entry, and the answer says where it is.
#[test]
fn from_genesis_a_record_after_the_entry_does_not_count_for_it() {
    let mut fx = Fx::new();
    fx.from_genesis = true;
    assert!(fx.open().ok);

    // Entries under `dek-2` before its first record, at seq 7, and one after it.
    let commitment = fx.rows[2].commitment.clone();
    fx.files[1].clear();
    fx.seal(1, 1);
    fx.seal(1, 1);
    fx.clear(1, DEK_CREATED_TOOL, "dek-2", &commitment);
    fx.seal(1, 1);
    fx.kek.asked.borrow_mut().clear();
    let r = fx.open();
    assert_eq!((r.ok, r.sealed_entries, r.opened), (false, 5, 3), "{r:?}");
    let want = NotOpenedEntries {
        class: NotOpened::NoKeyRecord,
        entries: 2,
        first_seq: 5,
        first_key: "dek-2".into(),
        record_seq: Some(7),
    };
    assert_eq!(r.not_opened, [want]);
    assert!(r.from_genesis);
    assert_eq!(*fx.kek.asked.borrow(), ALL);

    // The same entries in files that start later: what is before them is not known.
    fx.from_genesis = false;
    let r = fx.open();
    assert!(r.ok && !r.from_genesis, "{r:?}");

    // The record written again after the entries, with the first one before them: an archive
    // and the log after its prune.
    let mut fx = Fx::new();
    fx.from_genesis = true;
    fx.clear(1, DEK_CREATED_TOOL, "dek-2", &commitment);
    assert!(fx.open().records_disagree.is_some(), "another key's");
    let mut fx = Fx::new();
    fx.from_genesis = true;
    let commitment = fx.rows[2].commitment.clone();
    fx.clear(1, DEK_CREATED_TOOL, "dek-2", &commitment);
    assert!(fx.open().ok);
}

/// A key record above the last checkpoint counts for the entries after it, and for no other:
/// whoever has the file can append one.
#[test]
fn an_unsigned_record_counts_only_for_the_entries_after_it() {
    // The record of `dek-2` and its entries, all in the tail.
    let mut fx = Fx::new();
    fx.signed_through = Some(4);
    assert!(fx.open().ok);

    // The record taken out of the signed part and appended after it.
    let mut fx = Fx::new();
    let commitment = fx.rows[2].commitment.clone();
    fx.files[1].remove(0);
    fx.signed_through = Some(7);
    let last = fx.last().unwrap().seq;
    assert_eq!(last, 7);
    fx.clear(1, DEK_CREATED_TOOL, "dek-2", &commitment);
    let unsigned = |fx: &Fx, sealed, opened| {
        let r = fx.open();
        assert_eq!(
            (r.ok, r.sealed_entries, r.opened),
            (false, sealed, opened),
            "{r:?}"
        );
        let want = NotOpenedEntries {
            class: NotOpened::NoKeyRecord,
            entries: 2,
            first_seq: 6,
            first_key: "dek-2".into(),
            record_seq: Some(8),
        };
        assert_eq!(r.not_opened, [want]);
    };
    unsigned(&fx, 4, 2);
    assert_eq!(*fx.kek.asked.borrow(), TWO);
    // An entry of the tail after the record opens; the signed ones still do not.
    fx.seal(1, 1);
    unsigned(&fx, 5, 3);
    // Once a checkpoint covers the record it counts.
    fx.signed_through = None;
    assert!(fx.open().ok);

    // An unsigned entry before the unsigned record of its key: as unsigned as the record.
    let mut fx = Fx::new();
    fx.files[1].remove(0);
    fx.clear(1, DEK_CREATED_TOOL, "dek-2", &commitment);
    fx.rows[2].commitment = commitment.clone();
    fx.signed_through = Some(4);
    let r = fx.open();
    assert_eq!(r.not_opened[0].class, NotOpened::NoKeyRecord, "{r:?}");
    assert_eq!((r.opened, r.not_opened[0].record_seq), (2, Some(8)));
}

/// A record in the tail that says something else of a key takes nothing from the entries the
/// checkpoints cover: they open. Those after it do not, and the answer as a whole is not ok.
#[test]
fn an_unsigned_record_says_nothing_against_the_signed_entries() {
    let mut fx = Fx::new();
    fx.signed_through = Some(7);
    fx.clear(1, DEK_CREATED_TOOL, "dek-2", &"0".repeat(64));
    let disagree = RecordsDisagree {
        keys: 1,
        first_seq: 8,
        first_key: "dek-2".into(),
    };
    let r = fx.open();
    assert_eq!((r.ok, r.opened, &r.not_opened[..]), (false, 4, &[][..]));
    assert_eq!(r.records_disagree.as_ref(), Some(&disagree), "{r:?}");

    fx.seal(1, 1);
    let r = fx.open();
    assert_eq!((r.sealed_entries, r.opened), (5, 4), "{r:?}");
    assert_eq!(r.not_opened[0].class, NotOpened::DoesNotMatch);
    assert_eq!(r.not_opened[0].first_seq, 9);
    assert_eq!(r.records_disagree, Some(disagree));

    // Signed, the same record is one against all the entries of the key.
    fx.signed_through = None;
    let r = fx.open();
    assert_eq!((r.opened, r.not_opened[0].first_seq), (2, 6), "{r:?}");
}

/// The records of a key taken into use are compared over both tools and for every key, by the
/// signer's rule: a key no entry uses, and one recorded as a data key and as an index key.
#[test]
fn records_that_disagree_are_not_ok_whether_or_not_the_key_is_used() {
    let mut fx = Fx::new();
    fx.clear(1, DEK_CREATED_TOOL, "dek-8", &"1".repeat(64));
    fx.clear(1, DEK_CREATED_TOOL, "dek-9", &"1".repeat(64));
    assert!(fx.open().ok, "records of keys nothing was sealed under");
    fx.clear(1, DEK_CREATED_TOOL, "dek-9", &"2".repeat(64));
    fx.clear(1, DEK_CREATED_TOOL, "dek-8", &"2".repeat(64));
    let r = fx.open();
    assert_eq!((r.ok, r.opened), (false, 4), "{r:?}");
    assert!(r.not_opened.is_empty(), "{r:?}");
    let want = RecordsDisagree {
        keys: 2,
        first_seq: 10,
        first_key: "dek-9".into(),
    };
    assert_eq!(r.records_disagree, Some(want));

    let mut fx = Fx::new();
    fx.clear(0, INDEX_KEY_CREATED_TOOL, "dek-1", &"1".repeat(64));
    let r = fx.open();
    assert_eq!((r.ok, r.opened), (false, 2), "{r:?}");
    assert_eq!(r.not_opened[0].class, NotOpened::DoesNotMatch);
    assert_eq!(r.not_opened[0].first_key, "dek-1");
    assert_eq!(r.records_disagree.unwrap().first_key, "dek-1");
}

/// A record that is not one of this chain vouches for no key: of another tenant's chain, one
/// that does not match its hash, one with a member more, one of the other purpose, or one about
/// an outage.
#[test]
fn a_record_that_is_no_key_record_of_this_chain_vouches_for_nothing() {
    let commitment = |fx: &Fx| fx.rows[2].commitment.clone();
    let replace = |fx: &mut Fx, record: DecisionRecord| {
        let chain = ChainRef::of(&acme());
        fx.files[1][0] = AuditEntry::next_in(&chain, fx.files[0].last(), record);
    };
    let mut fx = Fx::new();
    let of_globex = record_of("globex", DEK_CREATED_TOOL, "dek-2", &commitment(&fx));
    replace(&mut fx, of_globex);
    fx.second_file_fails(NotOpened::NoKeyRecord, "dek-2", &TWO);

    let mut fx = Fx::new();
    let of_default = DecisionRecord {
        tenant: None,
        ..record_of("acme", DEK_CREATED_TOOL, "dek-2", &commitment(&fx))
    };
    replace(&mut fx, of_default);
    fx.second_file_fails(NotOpened::NoKeyRecord, "dek-2", &TWO);

    let mut fx = Fx::new();
    fx.files[1][0].entry_hash = "0".repeat(64);
    fx.second_file_fails(NotOpened::NoKeyRecord, "dek-2", &TWO);

    let mut fx = Fx::new();
    let more = DecisionRecord {
        session_id: Some("s".into()),
        ..record_of("acme", DEK_CREATED_TOOL, "dek-2", &commitment(&fx))
    };
    replace(&mut fx, more);
    fx.second_file_fails(NotOpened::NoKeyRecord, "dek-2", &TWO);

    let mut fx = Fx::new();
    let of_index = record_of("acme", INDEX_KEY_CREATED_TOOL, "dek-2", &commitment(&fx));
    replace(&mut fx, of_index);
    fx.second_file_fails(NotOpened::NoKeyRecord, "dek-2", &TWO);

    // The records about an outage, or that the keys were wrapped again, name a key with all that
    // its own record says. The index key's
    // own record is gone, so nothing opens, and no seq is told as that of its record.
    for tool in KEY_STATE_TOOLS.into_iter().chain([REWRAP_TOOL]) {
        let mut fx = Fx::new();
        let recorded = fx.rows[0].commitment.clone();
        let chain = ChainRef::of(&acme());
        fx.files[0][0] =
            AuditEntry::next_in(&chain, None, record_of("acme", tool, "ix-1", &recorded));
        let r = fx.open();
        assert_eq!((r.ok, r.opened), (false, 0), "{tool}: {r:?}");
        let want = NotOpenedEntries {
            class: NotOpened::NoKeyRecord,
            entries: 4,
            first_seq: 3,
            first_key: "ix-1".into(),
            record_seq: None,
        };
        assert_eq!(r.not_opened, [want], "{tool}");
        assert!(!fx.kek.asked.borrow().contains(&"ix-1".into()), "{tool}");
    }
}

/// What a record about an outage, or that the keys were wrapped again, says of a key is for the
/// signer to compare. Here it takes
/// nothing from the entries of the key, whose own record is in the files.
#[test]
fn a_record_that_vouches_for_no_key_is_not_held_against_it() {
    for tool in KEY_STATE_TOOLS.into_iter().chain([REWRAP_TOOL]) {
        let mut fx = Fx::new();
        for id in ["ix-1", "dek-2"] {
            fx.clear(1, tool, id, &"0".repeat(64));
        }
        fx.seal(1, 1);
        let r = fx.open();
        assert_eq!((r.ok, r.sealed_entries, r.opened), (true, 5, 5), "{r:?}");
        assert_eq!(r.records_disagree, None, "{tool}");
    }
}

/// A bundle made up whole: another key under the id, wrapped, with a commitment that fits it,
/// and an entry sealed under it in the place of the real one. Only the record in the files
/// says that it is not the key.
#[test]
fn a_bundle_whose_commitment_fits_its_own_key_only() {
    let mut fx = Fx::new();
    let (other, material) = SealingDek::generate("acme", "dek-2").unwrap();
    let name = ("acme".into(), "dek-2".into(), KeyRowPurpose::Dek);
    fx.kek.keys.insert(name, *material.expose());
    fx.rows[2].commitment = other.commitment().to_string();
    fx.deks[1] = other;
    fx.files[1].truncate(1);
    fx.seal(1, 1);
    fx.seal(1, 1);
    fx.second_file_fails(NotOpened::DoesNotMatch, "dek-2", &TWO);

    // With the real commitment beside the other key, the key itself says it.
    fx.rows[2].commitment = fx.commitment_in_files();
    fx.kek.asked.borrow_mut().clear();
    fx.second_file_fails(NotOpened::DoesNotMatch, "dek-2", &ALL);
}

impl Fx {
    fn commitment_in_files(&self) -> String {
        let info = self.files[1][0].record.encryption.as_ref().unwrap();
        info.commitment.clone()
    }
}

/// The index key is held to its record as the data key is.
#[test]
fn an_index_key_that_is_not_the_recorded_one() {
    let mut fx = Fx::new();
    let name = ("acme".into(), "ix-1".into(), KeyRowPurpose::Index);
    fx.kek.keys.insert(name, [9; 32]);
    let r = fx.open();
    assert_eq!(r.opened, 0);
    assert_eq!(r.not_opened.len(), 1);
    assert_eq!(r.not_opened[0].class, NotOpened::DoesNotMatch);
    assert_eq!(r.not_opened[0].first_key, "ix-1");
}

#[test]
fn a_row_of_the_other_purpose_and_records_that_disagree() {
    let mut fx = Fx::new();
    fx.rows[2].purpose = KeyRowPurpose::Index;
    fx.second_file_fails(NotOpened::DoesNotMatch, "dek-2", &TWO);

    // The same record again is no harm; one that differs in anything is.
    let mut fx = Fx::new();
    let commitment = fx.rows[2].commitment.clone();
    fx.clear(1, DEK_CREATED_TOOL, "dek-2", &commitment);
    assert!(fx.open().ok);
    fx.kek.asked.borrow_mut().clear();
    let mut other = record_of("acme", DEK_CREATED_TOOL, "dek-2", &commitment);
    let info = EncryptionInfo {
        epoch: 2,
        ..other.encryption.take().unwrap()
    };
    let subject = other.originating_subject.clone();
    let other = key_record(DEK_CREATED_TOOL, info, &subject, Uuid::new_v4(), AT);
    fx.push(1, of("acme", other));
    fx.second_file_fails(NotOpened::DoesNotMatch, "dek-2", &TWO);
}

#[test]
fn a_kek_that_refuses_is_not_one_that_is_away() {
    let other_kek = KeyRefusal::OtherKek {
        row_backend: "file".into(),
        row_reference: "y".into(),
        backend: "vault".into(),
        reference: "x".into(),
        cause: "other_backend",
    };
    for refusal in [
        KeyRefusal::NotUnwrapped {
            cause: "unwrap_refused",
        },
        other_kek,
    ] {
        let mut fx = Fx::new();
        fx.kek.refuse.insert("dek-2".into(), refusal);
        fx.second_file_fails(NotOpened::KekRefused, "dek-2", &ALL);
    }
    let mut fx = Fx::new();
    let away = KeyRefusal::Unavailable { cause: "timeout" };
    fx.kek.refuse.insert("dek-2".into(), away.clone());
    fx.second_file_fails(NotOpened::KeyServiceAway, "dek-2", &ALL);

    // Away for the first key: no other key is asked for. A key that is refused does not stop
    // the next one.
    let mut fx = Fx::new();
    fx.kek.refuse.insert("dek-1".into(), away);
    let r = fx.open();
    assert_eq!((r.opened, r.keys_asked), (0, 1), "{r:?}");
    assert_eq!(r.not_opened.len(), 1);
    assert_eq!(r.not_opened[0].class, NotOpened::KeyServiceAway);
    let mut fx = Fx::new();
    let refused = KeyRefusal::NotUnwrapped {
        cause: "unwrap_refused",
    };
    fx.kek.refuse.insert("dek-1".into(), refused);
    let r = fx.open();
    assert_eq!((r.opened, r.keys_asked), (2, 3), "{r:?}");
    assert_eq!(r.not_opened[0].first_seq, 3);
}

#[test]
fn the_calls_together_have_a_bound() {
    let fx = Fx::new();
    let r = fx.open_within(Duration::ZERO).unwrap();
    assert_eq!((r.opened, r.keys_asked), (0, 0));
    assert_eq!(r.not_opened[0].class, NotOpened::TimeUsedUp);
    // Used up by the first call: the key it gave is not enough, and no other is asked for.
    let fx = Fx::new();
    fx.kek.slow.set(Duration::from_millis(60));
    let r = fx.open_within(Duration::from_millis(50)).unwrap();
    assert_eq!((r.opened, r.keys_asked), (0, 1), "{r:?}");
    assert_eq!(r.not_opened[0].class, NotOpened::TimeUsedUp);
}

/// The keys are right and the entry is not: its ciphertext is another's, or the tags in its
/// header were not made with the index key it names.
#[test]
fn an_entry_that_does_not_hold_what_its_header_says() {
    let mut fx = Fx::new();
    let (forged, _) = IndexKey::generate("acme", "ix-1").unwrap();
    let envelope = fx.deks[1].seal_record(&forged, &call()).unwrap();
    fx.push_envelope(1, envelope);
    let r = fx.open();
    assert_eq!((r.ok, r.sealed_entries, r.opened), (false, 5, 4), "{r:?}");
    let want = NotOpenedEntries {
        class: NotOpened::DoesNotOpen,
        entries: 1,
        first_seq: 8,
        first_key: "dek-2".into(),
        record_seq: None,
    };
    assert_eq!(r.not_opened, [want]);

    let mut fx = Fx::new();
    let [a, b] = [(); 2].map(|()| fx.deks[1].seal_record(&fx.index, &call()).unwrap());
    let (mut mixed, b): (serde_json::Value, serde_json::Value) = (
        serde_json::from_str(&a.to_json()).unwrap(),
        serde_json::from_str(&b.to_json()).unwrap(),
    );
    for member in ["ct", "nonce"] {
        mixed[member] = b[member].clone();
    }
    let text = String::from_utf8(attenuo_core::jcs::to_vec(&mixed).unwrap()).unwrap();
    fx.push_envelope(1, RecordEnvelope::parse(&text).unwrap());
    let r = fx.open();
    assert_eq!((r.sealed_entries, r.opened), (5, 4), "{r:?}");
    assert_eq!(r.not_opened[0].class, NotOpened::DoesNotOpen);
}

/// One cause in two files, the later one given first: the lowest seq and its key are named, not
/// the first ones met.
#[test]
fn the_lowest_seq_of_a_class_is_named() {
    let mut fx = Fx::new();
    for id in ["dek-1", "dek-2"] {
        fx.kek.refuse.insert(
            id.into(),
            KeyRefusal::NotUnwrapped {
                cause: "unwrap_refused",
            },
        );
    }
    fx.files.reverse();
    let want = NotOpenedEntries {
        class: NotOpened::KekRefused,
        entries: 4,
        first_seq: 3,
        first_key: "dek-1".into(),
        record_seq: None,
    };
    assert_eq!(fx.open().not_opened, [want]);
}

/// Several causes at once stay apart, each with the lowest seq of its own, whatever the order
/// of the files.
#[test]
fn the_classes_are_counted_apart() {
    let mut fx = Fx::new();
    fx.kek.refuse.insert(
        "dek-1".into(),
        KeyRefusal::NotUnwrapped {
            cause: "unwrap_refused",
        },
    );
    fx.rows.retain(|r| r.id != "dek-2");
    for turned in [false, true] {
        if turned {
            fx.files.reverse();
        }
        let r = fx.open();
        assert_eq!((r.ok, r.opened), (false, 0));
        let found: Vec<_> = r
            .not_opened
            .iter()
            .map(|n| (n.class, n.entries, n.first_seq, n.first_key.as_str()))
            .collect();
        let want = [
            (NotOpened::NotInBundle, 2, 6, "dek-2"),
            (NotOpened::KekRefused, 2, 3, "dek-1"),
        ];
        assert_eq!(found, want);
    }
}

#[test]
fn a_bundle_of_another_log_is_an_error_before_any_key_is_asked_for() {
    let fx = Fx::new();
    let globex = TenantId::parse("globex").unwrap();
    let of_globex = KeyBundle::new(globex, AT, fx.rows.clone()).unwrap();
    let e = fx.open_with(&acme(), &of_globex, LONG).unwrap_err();
    assert!(matches!(e, WrongBundle::OtherTenant { .. }), "{e}");
    assert!(e.to_string().contains("`globex`"), "{e}");
    let mut rows = fx.rows.clone();
    rows[1].id = "dek-8".into();
    rows[2].id = "dek-9".into();
    let of_another_store = KeyBundle::new(acme(), AT, rows).unwrap();
    let e = fx.open_with(&acme(), &of_another_store, LONG).unwrap_err();
    assert_eq!(e, WrongBundle::NoKeyOfTheFiles { keys: 2 });
    assert!(fx.kek.asked.borrow().is_empty());
}
