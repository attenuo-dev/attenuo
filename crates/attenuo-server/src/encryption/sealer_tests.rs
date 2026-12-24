//! Tests of the store's sealer over a key ring, with the fixtures of `ring_tests.rs`: a map
//! stands for the chain, which the recorder here writes to.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

use attenuo_audit::seal::{Cell, KeyPart, TagField, MAX_SEALS_PER_DEK};
use attenuo_audit::value_seal::{TenantSealer, ValueReader, ValueWriter};
use attenuo_audit::{AuditError, KeyRowPurpose, SealingFault};
use attenuo_core::TenantId;
use attenuo_kms::WrapErrorKind;

use super::ring::{KeyEvent, KeyRecord, KeyRing, RingConfig};
use super::ring_tests::{cell, past_cache, record, Chain, Fx, ACME, GLOBEX};
use super::sealer::{KeyRecorder, RingSealer};

type OnRecord = Box<dyn FnOnce(&[KeyRecord]) + Send>;

/// Writes the records to the test's chain; can fail, and runs a hook once before it writes.
struct Recorder {
    chain: Arc<Chain>,
    fail: AtomicBool,
    calls: Mutex<Vec<Vec<KeyRecord>>>,
    hook: Mutex<Option<OnRecord>>,
}

impl Recorder {
    fn calls(&self) -> Vec<Vec<KeyRecord>> {
        self.calls.lock().unwrap().clone()
    }

    fn once(&self, hook: impl FnOnce(&[KeyRecord]) + Send + 'static) {
        *self.hook.lock().unwrap() = Some(Box::new(hook));
    }
}

impl KeyRecorder for Recorder {
    fn record(&self, tenant: &TenantId, records: &[KeyRecord]) -> Result<(), AuditError> {
        assert!(records.iter().all(|r| r.tenant == *tenant));
        self.calls.lock().unwrap().push(records.to_vec());
        let hook = self.hook.lock().unwrap().take();
        if let Some(hook) = hook {
            hook(records);
        }
        if self.fail.load(Ordering::SeqCst) {
            return Err(AuditError::Storage("the test failed the append".into()));
        }
        self.chain.write(records);
        Ok(())
    }
}

fn sealer(fx: &Fx, t: &str) -> (Arc<KeyRing>, Arc<Recorder>, Arc<RingSealer>) {
    let ring = Arc::new(fx.ring(t));
    let recorder = Arc::new(Recorder {
        chain: fx.chain.clone(),
        fail: AtomicBool::new(false),
        calls: Mutex::default(),
        hook: Mutex::default(),
    });
    let sealer = Arc::new(RingSealer::new(ring.clone(), recorder.clone()));
    (ring, recorder, sealer)
}

fn events(records: &[KeyRecord]) -> Vec<KeyEvent> {
    records.iter().map(|r| r.event).collect()
}

fn kind(e: AuditError) -> SealingFault {
    match e {
        AuditError::Sealing { kind, .. } => kind,
        e => panic!("not a sealing fault: {e:?}"),
    }
}

/// Run `f` on a thread of its own; it must end.
fn must_end<T: Send + 'static>(what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (done, wait) = mpsc::channel();
    std::thread::spawn(move || done.send(f()));
    wait.recv_timeout(Duration::from_secs(20))
        .unwrap_or_else(|_| panic!("{what} did not end"))
}

#[test]
fn the_index_keys_record_is_written_before_the_data_keys_and_once() {
    let fx = Fx::new();
    let (_, recorder, sealer) = sealer(&fx, ACME);
    assert_eq!(sealer.tenant(), ACME);
    let ready = sealer.prepare().unwrap();
    let calls = recorder.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(
        events(&calls[0]),
        [KeyEvent::IndexKeyCreated, KeyEvent::DekCreated]
    );
    assert_eq!(events(&fx.chain.written.lock().unwrap()), events(&calls[0]));

    let text = ready.seal(&cell(ACME), b"value").unwrap();
    assert_eq!(*sealer.open(&cell(ACME), &text).unwrap(), b"value".to_vec());
    let tag = ready.tag(TagField::Subject, "alice").unwrap();
    assert_eq!(tag.ix, calls[0][0].key_id);
    assert_eq!(
        tag.tag,
        sealer
            .tag_under(&tag.ix, TagField::Subject, "alice")
            .unwrap()
    );
    assert_eq!(
        sealer
            .lookup_tags(TagField::Subject, "alice", false)
            .unwrap(),
        std::slice::from_ref(&tag.tag)
    );
    sealer.prepare().unwrap();
    assert_eq!(recorder.calls().len(), 1, "nothing is pending");

    // Key by key: the tag, or the error of that key as every other one is told.
    let [found] = <[_; 1]>::try_from(sealer.lookup_each(TagField::Subject, "alice").unwrap())
        .expect("one index key");
    assert_eq!((found.ix.as_str(), found.tag.unwrap()), (&*tag.ix, tag.tag));
    fx.rows.gone.lock().unwrap().insert(tag.ix.clone());
    let (_, _, other) = self::sealer(&fx, ACME);
    let found = other.lookup_each(TagField::Subject, "alice").unwrap();
    match &found[0].tag {
        Err(AuditError::Sealing {
            kind: SealingFault::Refused,
            detail,
        }) => assert!(detail.contains(&tag.ix), "{detail}"),
        other => panic!("{other:?}"),
    }
}

/// A record the chain did not take: no keys are given out, and the same records come again,
/// until they are written.
#[test]
fn a_recorder_that_fails_confirms_nothing() {
    let fx = Fx::new();
    let (_, recorder, sealer) = sealer(&fx, ACME);
    recorder.fail.store(true, Ordering::SeqCst);
    for _ in 0..2 {
        let Err(e) = sealer.prepare() else {
            panic!("keys were given out whose records are not written");
        };
        assert!(
            matches!(&e, AuditError::Storage(s) if s == "the test failed the append"),
            "{e:?}"
        );
    }
    assert!(sealer
        .lookup_tags(TagField::Subject, "alice", true)
        .unwrap()
        .is_empty());
    recorder.fail.store(false, Ordering::SeqCst);
    sealer.prepare().unwrap();
    let calls = recorder.calls();
    assert_eq!(calls.len(), 3);
    assert_eq!(calls[0].len(), 2);
    assert!(calls.iter().all(|c| *c == calls[0]), "the same records");
    assert_eq!(fx.rows.all(ACME).len(), 2, "no other key was made");
}

/// One operation writes the records while another finds the same ones pending: the second
/// waits, looks again and writes nothing.
#[test]
fn two_operations_at_once_record_each_key_once() {
    let fx = Fx::new();
    let (ring, recorder, sealer) = sealer(&fx, ACME);
    let (second, wait) = mpsc::channel();
    let other = sealer.clone();
    recorder.once(move |_| {
        // The records are pending: the other operation has its keys, and so has found them,
        // before this one is done.
        let (found, running) = mpsc::channel();
        *ring.hooks.before_use.lock().unwrap() = Some(Box::new(move || found.send(()).unwrap()));
        std::thread::spawn(move || second.send(other.prepare().map(drop)).unwrap());
        running.recv().unwrap();
    });
    sealer.prepare().unwrap();
    wait.recv_timeout(Duration::from_secs(20)).unwrap().unwrap();
    assert_eq!(recorder.calls().len(), 1);
    assert_eq!(fx.chain.count(KeyEvent::DekCreated), 1);
    assert_eq!(fx.chain.count(KeyEvent::IndexKeyCreated), 1);

    // Many at once, with nothing arranged.
    let (_, recorder, sealer) = self::sealer(&fx, GLOBEX);
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| sealer.prepare().map(drop).unwrap());
        }
    });
    assert_eq!(recorder.calls().concat().len(), 2);
    assert_eq!(fx.rows.of(GLOBEX, KeyRowPurpose::Dek).len(), 1);
}

/// The recorder appends to the audit log, whose writer seals with this same ring.
#[test]
fn a_recorder_may_use_the_ring() {
    let fx = Fx::new();
    let (ring, recorder, sealer) = sealer(&fx, ACME);
    let inner = ring.clone();
    recorder.once(move |records| {
        inner.seal_record(&record(ACME)).unwrap();
        inner.maintain().unwrap();
        inner.prepare_values().unwrap();
        inner
            .tag_under(&records[0].key_id, TagField::Subject, "alice")
            .unwrap();
        inner.confirm_recorded(&[]);
    });
    must_end("a recorder that uses the ring", move || {
        sealer.prepare().unwrap().seal(&cell(ACME), b"v").unwrap()
    });
    assert!(recorder.hook.lock().unwrap().is_none());

    // Also a forget while the records are written: the keys given out are not used.
    let (ring, recorder, sealer) = self::sealer(&fx, GLOBEX);
    recorder.once(move |_| ring.forget());
    let again = must_end("a forget in the recorder", move || {
        let ready = sealer.prepare().unwrap();
        let e = ready.seal(&cell(GLOBEX), b"value").unwrap_err();
        assert_eq!(kind(e), SealingFault::Unavailable);
        sealer.prepare().unwrap().seal(&cell(GLOBEX), b"value")
    });
    again.unwrap();
}

/// What a store is told when its ready keys may not be used any more: always to prepare again
/// (`Unavailable`). A withdrawal is for `prepare` to find, which asks the KEK.
#[test]
fn the_kind_of_a_failed_ready_use() {
    type Harm = fn(&Fx, &KeyRing);
    let cases: [(&str, Harm, Option<SealingFault>); 4] = [
        ("a forget", |_, ring| ring.forget(), None),
        (
            "the limit of encryptions",
            |_, ring| ring.set_active_seals_used_for_tests(MAX_SEALS_PER_DEK),
            None,
        ),
        (
            "an outage past the bound",
            |fx, ring| {
                fx.wrapper.fail_all(Some(WrapErrorKind::Unavailable));
                fx.clock.advance(Duration::from_secs(3_600));
                ring.seal_record(&record(ACME)).unwrap_err();
            },
            Some(SealingFault::Unavailable),
        ),
        (
            "a withdrawal",
            |fx, ring| {
                fx.wrapper
                    .fail_tenant(ACME, Some(WrapErrorKind::KeyDisabled));
                past_cache(fx);
                ring.seal_record(&record(ACME)).unwrap_err();
            },
            Some(SealingFault::Withdrawn),
        ),
    ];
    for (name, harm, prepared) in cases {
        let fx = Fx::new();
        let (ring, _, sealer) = sealer(&fx, ACME);
        let ready = sealer.prepare().unwrap();
        harm(&fx, &ring);
        let e = ready.seal(&cell(ACME), b"value").unwrap_err();
        assert!(e.to_string().contains("leases.subject"), "{name}: {e}");
        assert_eq!(kind(e), SealingFault::Unavailable, "{name}");
        match sealer.prepare() {
            Ok(again) => {
                assert_eq!(prepared, None, "{name}");
                again.seal(&cell(ACME), b"value").unwrap();
            }
            Err(e) => {
                assert_eq!(Some(kind(e)), prepared, "{name}");
            }
        }
    }
}

#[test]
fn a_value_that_does_not_open_is_refused_and_not_quoted() {
    let fx = Fx::new();
    let (_, _, sealer) = sealer(&fx, ACME);
    let text = sealer
        .prepare()
        .unwrap()
        .seal(&cell(ACME), b"zq-1")
        .unwrap();
    let elsewhere = Cell {
        row_key: &[KeyPart::Int(2)],
        ..cell(ACME)
    };
    for (cell, text) in [(&elsewhere, text.as_str()), (&cell(ACME), "zq-1")] {
        let e = sealer.open(cell, text).unwrap_err();
        let said = e.to_string();
        assert!(said.contains("leases.subject"), "{said}");
        assert!(!said.contains(text) && !said.contains("zq"), "{said}");
        assert_eq!(kind(e), SealingFault::Refused);
    }
}

/// The codecs of the stores over a real ring: rows of two index key epochs read back, and a
/// lookup finds both.
#[test]
fn rows_of_two_index_keys_are_read_and_found() {
    let fx = Fx::new();
    let (_, _, sealer) = sealer(&fx, ACME);
    let mut rows = Vec::new();
    for lease in ["lease-1", "lease-2"] {
        let ready = sealer.prepare().unwrap();
        let writer = ValueWriter::new(ACME, Some(&*ready));
        rows.push((
            lease,
            writer
                .lease_user(lease, Some("https://idp"), "alice")
                .unwrap(),
        ));
        fx.clock.advance(RingConfig::default().index_key_max_age);
    }
    assert_ne!(rows[0].1.subject, rows[1].1.subject, "two index keys");
    let reader = ValueReader::new(ACME, Some(&*sealer), true).unwrap();
    let tags = reader.lookup(TagField::Subject, "alice", false).unwrap();
    assert_eq!(tags.len(), 2);
    for (lease, cells) in &rows {
        assert!(tags.contains(&cells.subject), "{lease}");
        let user = reader.lease_user(lease, cells).unwrap();
        assert_eq!(user.subject, "alice");
        assert_eq!(user.issuer.as_deref(), Some("https://idp"));
    }
}
