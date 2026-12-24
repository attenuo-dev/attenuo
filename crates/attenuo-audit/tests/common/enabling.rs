//! The step that turns customer-held keys on, write by write, and the state each leaves
//! (ADR-0040 section 8), checked the same way on every store.

use std::collections::BTreeMap;

use attenuo_audit::value_seal::testing::TestSealer;
use attenuo_audit::{
    enable_encryption_record, AuditError, AuditSink, EncryptionState, KeyRow, KeyRowPurpose,
    KeyRowState, KeyRowsIn, SealingFault,
};
use attenuo_core::{Charge, LeaseId, LimitKind, TenantId};

use super::{dt, record, t0, TestStore};

pub const HMAC_KEYS: [&str; 3] = ["value_key", "span_key", "user_key"];

/// A store under test: its log, its key rows, and its tables as text.
pub struct Raw<'a> {
    pub log: &'a dyn AuditSink,
    pub rows: &'a dyn KeyRowsIn,
    pub state: &'a dyn Fn() -> Result<EncryptionState, AuditError>,
    pub sql: &'a dyn Fn(&str),
    pub budget_meta: &'a dyn Fn() -> BTreeMap<String, String>,
}

pub fn key_row(id: &str, purpose: KeyRowPurpose) -> KeyRow {
    KeyRow {
        id: id.into(),
        purpose,
        kek_backend: "file".into(),
        kek_ref: "kek".into(),
        kek_version: 1,
        wrapped: vec![1],
        commitment: "ab".repeat(32),
        state: KeyRowState::Active,
        claimed_by: None,
        claimed_epoch: None,
        created_at: t0(),
        retired_at: None,
    }
}

impl Raw<'_> {
    pub fn is(&self, want: EncryptionState) {
        assert_eq!((self.state)().unwrap(), want);
    }

    fn refused(&self, text: &str) {
        let e = (self.state)().unwrap_err().to_string();
        assert!(e.contains(text), "{e}");
        assert!(e.contains("changed outside attenuo"), "{e}");
    }

    pub fn gate(&self, version: u32) {
        (self.sql)(&format!(
            "UPDATE audit_meta SET value = '{version}' WHERE key = 'min_reader_version'"
        ));
    }

    /// The record and the gate, as one transaction of the step leaves them.
    pub fn record(&self) {
        let r = enable_encryption_record("ops", "file", "kek", record(9).id, t0());
        self.gate(3);
        self.log.append(r.unwrap()).unwrap();
    }

    pub fn keys(&self) {
        let put = |id, purpose| self.rows.insert_key_row(&dt(), &key_row(id, purpose));
        assert!(put("ix-1", KeyRowPurpose::Index).unwrap());
        assert!(put("dek-1", KeyRowPurpose::Dek).unwrap());
    }

    pub fn set(&self, name: &str, value: &str) {
        (self.sql)(&format!(
            "UPDATE budget_meta SET value = '{value}' WHERE key = '{name}'"
        ));
    }

    /// The three HMAC keys, sealed by `sealer`.
    pub fn seal(&self, sealer: &TestSealer) {
        for (name, text) in (self.budget_meta)() {
            self.set(&name, &sealer.hmac_key(&name, &text));
        }
    }
}

/// Each write of the step, in order, moves the state as it should.
pub fn the_state_follows_the_writes_of_the_step(s: &Raw<'_>) {
    s.is(EncryptionState::NotEnabled);
    s.log.append(record(0)).unwrap();
    s.is(EncryptionState::NotEnabled);
    s.record();
    s.is(EncryptionState::Unfinished);
    s.keys();
    s.is(EncryptionState::Unfinished);
    s.seal(&TestSealer::new("default"));
    s.is(EncryptionState::Enabled);
}

/// While the HMAC keys are clear a sealed entry is looked for after the step's record, and
/// nowhere before it: the log before it can be long, and the search is one statement. A row
/// before the record whose text would be taken for a sealed one shows that it is not read.
pub fn a_sealed_entry_is_looked_for_after_the_steps_record(s: &Raw<'_>) {
    let mark = |seq: u64| {
        (s.sql)(&format!(
            "UPDATE audit SET record_json = '{{\"sealed\":{{}}}}' WHERE seq = {seq}"
        ));
    };
    for i in 0..3 {
        s.log.append(record(i)).unwrap();
    }
    s.record();
    s.log.append(record(5)).unwrap();
    s.is(EncryptionState::Unfinished);
    for seq in 1..=3 {
        mark(seq);
        s.is(EncryptionState::Unfinished);
    }
    mark(5);
    s.refused("the keys of its run limits are in the clear");
}

/// Rows that no order of the writes leaves are refused.
pub fn rows_no_step_leaves_are_refused(s: &Raw<'_>) {
    let sealer = TestSealer::new("default");
    // A key row of any tenant, before the step.
    let acme = TenantId::parse("acme").unwrap();
    let row = key_row("dek-9", KeyRowPurpose::Dek);
    assert!(s.rows.insert_key_row(&acme, &row).unwrap());
    s.refused("min_reader_version is not 3");
    s.gate(3);
    s.refused("no record that encryption was turned on");
    // A record that only names the tool is not the step's.
    let mut other = enable_encryption_record("ops", "file", "kek", record(9).id, t0());
    other.as_mut().unwrap().reason = "policy_allow".into();
    s.log.append(other.unwrap()).unwrap();
    s.refused("no record that encryption was turned on");
    s.record();
    s.is(EncryptionState::Unfinished);
    // HMAC keys sealed under a data key without a row.
    let clear = (s.budget_meta)();
    s.seal(&sealer);
    s.refused("the data key its HMAC keys are sealed under is gone");
    // The same id with another tenant, or for another purpose, is not the default tenant's.
    let row = key_row("dek-1", KeyRowPurpose::Dek);
    assert!(s.rows.insert_key_row(&acme, &row).unwrap());
    s.refused("the data key its HMAC keys are sealed under is gone");
    assert!(s.rows.insert_key_row(&dt(), &row).unwrap());
    s.is(EncryptionState::Unfinished);
    let row = key_row("ix-1", KeyRowPurpose::Index);
    assert!(s.rows.insert_key_row(&acme, &row).unwrap());
    s.is(EncryptionState::Unfinished);
    assert!(s.rows.insert_key_row(&dt(), &row).unwrap());
    s.is(EncryptionState::Enabled);
    // One key put back in the clear, and one broken.
    for name in HMAC_KEYS {
        let sealed = (s.budget_meta)()[name].clone();
        s.set(name, &clear[name]);
        s.refused("some of the keys are sealed and some are not");
        s.set(name, &sealed[..sealed.len() - 1]);
        let e = (s.state)().unwrap_err().to_string();
        assert!(e.contains("budget_meta.value: a broken envelope"), "{e}");
        s.set(name, &sealed);
        s.is(EncryptionState::Enabled);
    }
}

/// Opens a handle on the store under test.
pub type Open<'a, S> = &'a dyn Fn() -> Result<S, AuditError>;

/// Once the HMAC keys are sealed a store given no sealing does not open, and says why. A handle
/// for the key rows does: it reads them, and refuses what needs an HMAC key.
pub fn sealed_keys_need_a_sealing<S>(s: &Raw<'_>, open: Open<'_, S>, for_key_rows: Open<'_, S>)
where
    S: TestStore + KeyRowsIn + std::fmt::Debug,
{
    let probe = Charge::probe(LeaseId::new("run"), 0, LimitKind::Calls, None, 1);
    // The texts of a clear key that is not one are what they were before keys could be sealed.
    for name in HMAC_KEYS {
        let text = (s.budget_meta)()[name].clone();
        s.set(name, "zz");
        for open in [open, for_key_rows] {
            let e = open().unwrap_err();
            assert!(matches!(e, AuditError::Storage(_)), "{e:?}");
            let e = e.to_string();
            assert!(
                e.contains(" is not hex: Invalid character 'z' at position 0"),
                "{e}"
            );
        }
        s.set(name, &text);
    }
    assert_eq!(
        for_key_rows()
            .unwrap()
            .budget_used(std::slice::from_ref(&probe))
            .unwrap(),
        [0]
    );
    s.record();
    s.keys();
    s.seal(&TestSealer::new("default"));
    let e = open().unwrap_err();
    assert!(is_refused(&e), "{e:?}");
    assert!(
        e.to_string()
            .contains("needs the `[encryption]` it was enabled with"),
        "{e}"
    );
    let rows = for_key_rows().unwrap();
    assert_eq!(rows.key_rows(&dt()).unwrap().len(), 2);
    let e = rows.budget_used(&[probe]).unwrap_err();
    assert!(is_refused(&e), "{e:?}");
    // The log needs none of the keys.
    assert!(s.log.verify_chain().unwrap().ok);
}

fn is_refused(e: &AuditError) -> bool {
    matches!(
        e,
        AuditError::Sealing {
            kind: SealingFault::Refused,
            ..
        }
    )
}

/// A gate raised by another command says nothing of encryption.
pub fn a_raised_gate_alone_is_not_the_step(s: &Raw<'_>) {
    s.gate(3);
    s.is(EncryptionState::NotEnabled);
}
