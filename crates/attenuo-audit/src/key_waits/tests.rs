//! The waits of the chains for their keys, over a chain in memory.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};

use super::*;
use crate::chain_engine::memory::MemoryChain;
use crate::chain_engine::Owed;
use crate::opening::{refusal, OpenTx};
use crate::record_seal::testing::{unavailable, TestRecordSealer};
use crate::record_seal::tests::{append_sealed, in_memory};
use crate::sqlite::signer_tests::logged;

type Held = Arc<Mutex<MemoryChain>>;

struct Shared(Held);

impl Reads for Shared {
    fn read<R>(
        &mut self,
        f: impl FnOnce(&mut dyn OpenTx) -> Result<R, AuditError>,
    ) -> Result<R, AuditError> {
        f(&mut *self.0.lock().unwrap())
    }
}

/// The default chain, sealed, and what a pass has of it.
struct Rig {
    held: Held,
    sealer: Arc<TestRecordSealer>,
    slot: SealingSlot,
    signer: DetachedSigner,
    waits: KeyWaits,
    woken: Arc<AtomicUsize>,
}

struct Thread(Held, Arc<AtomicUsize>);

impl Job for Thread {
    fn open(&self, opening: &Opening, target: (u64, &str)) -> Result<(), NotOpened> {
        opening.run(target, &mut Shared(self.0.clone()), &|| false)
    }
    fn wake(&self) {
        self.1.fetch_add(1, Ordering::SeqCst);
    }
}

impl Rig {
    fn new() -> Self {
        let (sealer, slot) = in_memory();
        Self {
            held: Held::default(),
            sealer,
            slot,
            signer: crate::opening::tests::signer(),
            waits: KeyWaits::default(),
            woken: Arc::default(),
        }
    }

    /// Append one entry: the target at it.
    fn append(&self) -> Target {
        let ready = self.slot.ready(&ChainRef::default_chain()).unwrap();
        let (seq, head_hash) = append_sealed(&mut self.held.lock().unwrap(), &ready);
        Target {
            seq,
            head_hash,
            at: OffsetDateTime::UNIX_EPOCH,
            why: Owed::Head,
        }
    }

    /// What pass `pass` of `term` has of `owed`, and the seqs that are opened.
    fn pass(
        &self,
        term: u64,
        pass: u64,
        owed: &[&Target],
    ) -> (Result<Opened, NotOpened>, Vec<u64>) {
        let mut targets: Vec<Target> = owed.iter().map(|t| (*t).clone()).collect();
        let opener = Opener {
            sealing: &self.slot,
            signer: &self.signer,
            chain: &ChainRef::default_chain(),
            term: Some(term),
            pass,
            reads: &mut Shared(self.held.clone()),
            stop: &|| false,
            beside: Thread(self.held.clone(), self.woken.clone()),
        };
        let opened = self.waits.open(opener, &mut targets);
        (opened, targets.iter().map(|t| t.seq).collect())
    }

    /// Wait for the thread that runs.
    fn wait(&self) {
        wait_until(|| {
            let st = self.waits.0.state();
            st.beside.values().all(|b| b.end.is_some())
        });
    }
}

fn gives_way(got: &(Result<Opened, NotOpened>, Vec<u64>), before: Option<u64>, seqs: &[u64]) {
    let is = matches!(&got.0, Ok(Opened::GivesWay { answered }) if *answered == before);
    assert!(is, "{got:?}");
    assert_eq!(got.1, seqs);
}

fn wait_until(mut done: impl FnMut() -> bool) {
    let began = Instant::now();
    while !done() {
        assert!(began.elapsed() < Duration::from_secs(60));
        std::thread::sleep(Duration::from_millis(5));
    }
}

fn tenant(name: &str) -> TenantId {
    TenantId::parse(name).unwrap()
}

/// A chain whose key is not in memory gives way, and its thread wakes the signer. What the thread
/// opened is signed by a later pass, though the head moved on, and answers for the pass that
/// started it only.
#[test]
fn a_chain_that_grows_is_signed_as_far_as_its_thread_opened() {
    let rig = Rig::new();
    let (one, two) = (rig.append(), rig.append());
    gives_way(&rig.pass(1, 1, &[&one, &two]), None, &[]);
    rig.wait();
    let three = rig.append();
    gives_way(&rig.pass(1, 5, &[&three]), Some(1), &[1, 2]);
    rig.wait();
    let (opened, seqs) = rig.pass(1, 6, &[&three]);
    assert!(matches!(opened, Ok(Opened::All)), "{opened:?}");
    assert_eq!(seqs, [3]);
    assert_eq!(rig.sealer.opened(), 3, "each once");
    wait_until(|| rig.woken.load(Ordering::SeqCst) == 2);
    // With its keys in memory it does not give way.
    rig.sealer.keep_in_memory();
    let four = rig.append();
    let (opened, seqs) = rig.pass(1, 7, &[&four]);
    assert!(matches!(opened, Ok(Opened::All)), "{opened:?}");
    assert_eq!(seqs, [4]);
    assert!(!rig.waits.any() || rig.waits.0.state().beside.is_empty());
}

/// While its thread runs a chain gives way with nothing opened, and what is left is not started
/// twice.
#[test]
fn a_chain_has_one_thread() {
    let rig = Rig::new();
    let one = rig.append();
    rig.sealer.hang(true);
    for pass in 1..4 {
        gives_way(&rig.pass(1, pass, &[&one]), None, &[]);
    }
    rig.sealer.hang(false);
    rig.wait();
    assert!(matches!(rig.pass(1, 4, &[&one]).0, Ok(Opened::All)));
    assert_eq!(rig.sealer.opened(), 1);
}

/// What a thread found in a term that ended says nothing: not what it opened, and not why it
/// stopped.
#[test]
fn the_end_of_a_thread_of_another_term_is_dropped() {
    let rig = Rig::new();
    let one = rig.append();
    gives_way(&rig.pass(1, 1, &[&one]), None, &[]);
    rig.wait();
    let two = rig.append();
    gives_way(&rig.pass(2, 2, &[&two]), None, &[]);
    rig.wait();
    let three = rig.append();
    rig.sealer.fail_open(unavailable());
    gives_way(&rig.pass(2, 3, &[&three]), Some(2), &[2]);
    rig.wait();
    gives_way(&rig.pass(3, 4, &[&three]), None, &[]);
    rig.wait();
    // A node that no longer leads drops it at once, but for a thread that runs.
    rig.waits.term_ended();
    assert!(!rig.waits.any() && rig.waits.0.state().beside.is_empty());
}

/// What a thread opened is not signed when the chain has no sealer any more.
#[test]
fn a_chain_whose_sealer_went_away_is_not_signed() {
    let mut rig = Rig::new();
    let one = rig.append();
    gives_way(&rig.pass(1, 1, &[&one]), None, &[]);
    rig.wait();
    let rows = crate::MemoryLeaseStore::default();
    let log = std::sync::Weak::<crate::SqliteAudit>::new();
    rig.slot = SealingSlot::default();
    let nobody = crate::record_seal::testing::TestRecordSealing::new(&[], &rows, log);
    rig.slot.set(nobody).unwrap();
    let (opened, seqs) = rig.pass(1, 2, &[&one]);
    assert!(matches!(opened, Err(NotOpened::Failed(_))), "{opened:?}");
    assert!(seqs.is_empty(), "{seqs:?}");
}

/// Why a thread stopped is the answer of the next pass, once. What it opened before is signed.
#[test]
fn the_failure_of_a_thread_is_the_answer_of_one_pass() {
    let rig = Rig::new();
    let (one, two) = (rig.append(), rig.append());
    let sealer = rig.sealer.clone();
    rig.sealer
        .after_open(move || sealer.fail_open(unavailable()));
    gives_way(&rig.pass(1, 1, &[&one, &two]), None, &[]);
    rig.wait();
    let (opened, seqs) = rig.pass(1, 2, &[&one, &two]);
    assert!(
        matches!(opened, Err(NotOpened::Failed(AuditError::Sealing { .. }))),
        "{opened:?}"
    );
    assert_eq!(seqs, [1]);
    // It has no other thread at once.
    gives_way(&rig.pass(1, 3, &[&one, &two]), None, &[1]);
    assert!(rig.waits.0.state().beside.is_empty());
    std::thread::sleep(PAUSE);
    gives_way(&rig.pass(1, 4, &[&one, &two]), None, &[1]);
    assert!(!rig.waits.0.state().beside.is_empty());
    rig.wait();
    // The first is signed by then.
    assert!(matches!(rig.pass(1, 5, &[&two]).0, Ok(Opened::All)));
}

/// An entry that the keys in memory do not open is left to the thread, whose answer counts.
#[test]
fn an_entry_that_does_not_open_from_memory_is_asked_for() {
    let rig = Rig::new();
    let one = rig.append();
    rig.sealer.keep_in_memory();
    let refused = || AuditError::Sealing {
        kind: crate::error::SealingFault::Refused,
        detail: "a test".into(),
    };
    rig.sealer.fail_open(refused());
    gives_way(&rig.pass(1, 1, &[&one]), None, &[]);
    rig.wait();
    assert!(matches!(rig.pass(1, 2, &[&one]).0, Ok(Opened::All)));
    let two = rig.append();
    for _ in 0..3 {
        rig.sealer.fail_open(refused());
    }
    gives_way(&rig.pass(1, 3, &[&two]), None, &[]);
    rig.wait();
    let (opened, _) = rig.pass(1, 4, &[&two]);
    assert!(
        matches!(opened, Err(NotOpened::Refused { seq: 2, why }) if why == refusal::OPENS),
        "{opened:?}"
    );
}

/// A thread that does nothing but wait to be let go.
struct Waits(Receiver<()>);

impl Job for Waits {
    fn open(&self, _: &Opening, _: (u64, &str)) -> Result<(), NotOpened> {
        let _ = self.0.recv_timeout(Duration::from_secs(60));
        Ok(())
    }
    fn wake(&self) {}
}

/// Start a thread for `chain` in `rig`: what lets it go.
fn start(rig: &Rig, chain: &ChainRef) -> Sender<()> {
    let (go, goes) = channel();
    let one = rig.append();
    let opening = (rig.slot)
        .open_from_memory(
            &rig.signer,
            &ChainRef::default_chain(),
            link(&one),
            &mut Shared(rig.held.clone()),
            &|| false,
        )
        .unwrap()
        .expect("no key in memory");
    let targets = vec![one];
    (rig.waits).start(chain, None, 1, opening, targets, Waits(goes));
    go
}

/// The tenants' chains have [`THREADS`] threads and no more, and the default chain has its own.
#[test]
fn the_threads_are_bounded() {
    let rig = Rig::new();
    let of = |name: &str| ChainRef::of(&tenant(name));
    let names = ["t0", "t1", "t2", "t3", "t4"];
    assert_eq!(names.len(), THREADS + 1);
    let gos: Vec<_> = names.iter().map(|n| start(&rig, &of(n))).collect();
    let running = |names: &[&str]| names.iter().map(|n| tenant(n)).collect::<BTreeSet<_>>();
    assert_eq!(rig.waits.running(), running(&names[..THREADS]));
    let own = start(&rig, &ChainRef::default_chain());
    assert!(rig.waits.0.state().running(&ChainRef::default_chain()));
    gos[0].send(()).unwrap();
    wait_until(|| rig.waits.running().len() == THREADS - 1);
    let last = start(&rig, &of("t4"));
    assert_eq!(rig.waits.running(), running(&names[1..]));
    drop((gos, own, last));
    rig.wait();
}

/// The threads are given in the order in which the chains asked, and the next pass serves those
/// first that one is free for. A chain that no longer asks holds none.
#[test]
fn the_threads_are_given_in_turn() {
    let rig = Rig::new();
    let of = |name: &str| ChainRef::of(&tenant(name));
    let asks = |name: &str| start(&rig, &of(name));
    let names = |names: &[&str]| -> Vec<TenantId> { names.iter().map(|n| tenant(n)).collect() };
    let mut gos: Vec<_> = ["t0", "t1", "t2", "t3", "t4", "t5"].map(asks).into();
    let running = |name: &str| rig.waits.running().contains(&tenant(name));
    assert!(running("t3") && !running("t4") && !running("t5"));
    let owed: BTreeSet<_> = names(&["t0", "t4", "t5", "x"]).into_iter().collect();
    let serves = || rig.waits.with_first(&owed, names(&["t0", "x"]));
    assert_eq!(serves(), names(&["t0", "x"]), "none is free");
    for name in ["t0", "t1"] {
        gos.remove(0).send(()).unwrap();
        wait_until(|| !running(name));
    }
    gos.push(asks("t0"));
    assert!(!running("t0"), "the two places are for t4 and t5");
    assert_eq!(serves(), names(&["t4", "t5", "t0", "x"]));
    gos.push(asks("t5"));
    assert!(running("t5"), "there is one for t4 too");
    assert_eq!(serves(), names(&["t4", "t0", "x"]));
    gos.push(asks("t4"));
    assert!(running("t4") && !running("t0"));
    // Those that asked first have their answer: the next one is served.
    for name in ["u0", "u1", "u2", "u3"] {
        gos.push(asks(name));
    }
    for name in ["t0", "u0", "u1"] {
        rig.waits.answered(&of(name), Answer::NoKeys);
    }
    for name in ["u2", "u3"] {
        rig.waits.answered(&of(name), Answer::Failed);
    }
    let last = asks("t1");
    assert!(!running("t1"));
    gos.remove(0).send(()).unwrap();
    wait_until(|| !running("t2"));
    drop(last);
    let last = asks("t1");
    assert!(running("t1"));
    drop((gos, last));
    rig.wait();
}

/// A chain whose keys are there, but whose checkpoint fails for another reason, is not named for
/// its keys.
#[test]
fn a_chain_that_has_its_keys_waits_for_none() {
    let rig = Rig::new();
    let chain = ChainRef::default_chain();
    let one = rig.append();
    gives_way(&rig.pass(1, 1, &[&one]), None, &[]);
    rig.wait();
    assert!(rig.waits.any());
    assert!(matches!(rig.pass(1, 2, &[&one]).0, Ok(Opened::All)));
    assert!(!rig.waits.any());
    // It asks, and the pass fails before it has an answer.
    rig.waits.gives_way(&chain);
    rig.waits.answered(&chain, Answer::Failed);
    assert!(!rig.waits.any());
}

/// What a pass found owed is answered when it is signed, but for a later answer.
#[test]
fn a_part_that_is_signed_takes_no_later_answer_back() {
    let (mut answered, mut last) = (3, Some(Err("down")));
    answered_in_part(&mut answered, &mut last, 2);
    assert_eq!((answered, last), (3, Some(Err("down"))));
    answered_in_part(&mut answered, &mut last, 4);
    assert_eq!((answered, last), (4, Some(Ok(()))));
}

/// What was pruned since a thread opened it is not signed again.
#[test]
fn a_target_that_was_pruned_meanwhile_is_left_out() {
    let rig = Rig::new();
    let (one, two) = (rig.append(), rig.append());
    gives_way(&rig.pass(1, 1, &[&one, &two]), None, &[]);
    rig.wait();
    rig.held.lock().unwrap().entries.remove(&1);
    let three = rig.append();
    gives_way(&rig.pass(1, 2, &[&three]), Some(1), &[2]);
    rig.wait();
}

/// A chain that waits is named in the log once it has waited for some time, or once its keys
/// cannot be had, and once more when it goes on. The signer counts as failing in between.
#[test]
fn a_chain_that_waits_is_named_once() {
    let waits = KeyWaits::default();
    let (acme, globex) = (tenant("acme"), tenant("globex"));
    let named = |f: &dyn Fn()| {
        let ((), text) = logged(f);
        let names = |t: &str| text.matches(&format!("tenant=\"{t}\"")).count();
        (names("acme"), names("globex"), names("default"))
    };
    let chain = ChainRef::of(&acme);
    waits.gives_way(&chain);
    assert!(waits.any() && !waits.any_told());
    assert_eq!(
        named(&|| waits.tell_late(Duration::from_secs(60))),
        (0, 0, 0)
    );
    assert_eq!(named(&|| waits.tell_late(Duration::ZERO)), (1, 0, 0));
    assert!(waits.any_told());
    let again = || {
        waits.gives_way(&chain);
        waits.tell_late(Duration::ZERO);
        waits.answered(&chain, Answer::NoKeys);
    };
    assert_eq!(named(&again), (0, 0, 0), "once");
    assert!(waits.any_told());
    assert_eq!(named(&|| waits.answered(&chain, Answer::Signed)), (1, 0, 0));
    assert!(!waits.any() && !waits.any_told());
    assert_eq!(named(&|| waits.answered(&chain, Answer::Signed)), (0, 0, 0));
    // Another failure while its thread runs says nothing of its keys.
    let rig = Rig::new();
    let go = start(&rig, &chain);
    rig.waits.gives_way(&chain);
    rig.waits.tell_late(Duration::ZERO);
    let nothing = || {
        rig.waits.answered(&chain, Answer::Failed);
        rig.waits.answered(&chain, Answer::Signed);
        rig.waits.tell_late(Duration::ZERO);
    };
    assert_eq!(named(&nothing), (0, 0, 0));
    drop(go);
    rig.wait();
    assert_eq!(
        named(&|| rig.waits.answered(&chain, Answer::Failed)),
        (0, 0, 0)
    );
    assert!(rig.waits.any_told());
    assert_eq!(
        named(&|| rig.waits.answered(&chain, Answer::Signed)),
        (1, 0, 0)
    );
    // Its keys cannot be had: at once.
    assert_eq!(named(&|| waits.answered(&chain, Answer::NoKeys)), (1, 0, 0));
    assert_eq!(named(&|| waits.signed_in_part(&chain)), (1, 0, 0));
    assert!(waits.any() && !waits.any_told());
    // Of a chain that owes nothing any more, nothing is kept. The default chain has a pass of its
    // own.
    waits.answered(&ChainRef::of(&globex), Answer::NoKeys);
    waits.answered(&ChainRef::default_chain(), Answer::NoKeys);
    let owed = BTreeSet::from([acme]);
    assert_eq!(named(&|| waits.owed(&owed)), (0, 1, 0));
    let behind: Vec<ChainRef> = waits.0.state().behind.keys().cloned().collect();
    assert_eq!(behind, [ChainRef::default_chain(), chain]);
}

/// The last passes of a store that closes: one more for each thread that ends, a chain that
/// failed is not tried again, and a thread with no end is waited for until the deadline.
#[test]
fn a_store_that_closes_waits_for_the_threads() {
    let soon = || Instant::now() + Duration::from_secs(30);
    let rig = Rig::new();
    let one = rig.append();
    let passes = AtomicUsize::new(0);
    let mut last = None;
    // Its thread failed just now.
    let failed = (ChainRef::default_chain(), Instant::now());
    rig.waits.0.state().failed.extend([failed]);
    rig.waits.close(soon(), || {
        let n = passes.fetch_add(1, Ordering::SeqCst) as u64;
        last = Some(rig.pass(1, n, &[&one]));
    });
    assert!(matches!(last, Some((Ok(Opened::All), _))), "{last:?}");
    assert_eq!(passes.load(Ordering::SeqCst), 2);

    let two = rig.append();
    for _ in 0..100 {
        rig.sealer.fail_open(unavailable());
    }
    let (asked, passes) = (rig.sealer.opened(), AtomicUsize::new(0));
    rig.waits.close(soon(), || {
        // As a pass that is asked for once more.
        for n in 0..3 {
            last = Some(rig.pass(1, n, &[&two]));
        }
        passes.fetch_add(1, Ordering::SeqCst);
    });
    assert!(matches!(last, Some((Err(_), _))), "{last:?}");
    assert_eq!(rig.sealer.opened(), asked + 1, "tried once");
    assert!(passes.load(Ordering::SeqCst) <= 2);

    let go = start(&rig, &ChainRef::of(&tenant("acme")));
    let began = Instant::now();
    rig.waits.close(began + Duration::from_millis(200), || ());
    let took = began.elapsed();
    assert!(took >= Duration::from_millis(200), "{took:?}");
    assert!(took < Duration::from_secs(20), "{took:?}");
    drop(go);
    rig.wait();
}

/// The first who asks for a checkpoint of the head gives its time, and the last is answered too.
#[test]
fn a_request_for_the_head_is_the_first_ones_until_the_last_is_met() {
    let at = |s: i64| OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(s);
    let mut asked = None;
    for (s, want, is) in [
        (5, 3, (5, 3)),
        (6, 3, (5, 3)),
        (7, 4, (5, 4)),
        (2, 1, (2, 4)),
    ] {
        HeadAsked::add(&mut asked, HeadAsked { at: at(s), want });
        let HeadAsked { at: first, want } = asked.unwrap();
        assert_eq!((first, want), (at(is.0), is.1));
    }
}
