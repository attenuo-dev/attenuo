//! The full rollback check of many tenants, on a Postgres store (tenancy design section 4.15):
//! the sink is asked once for each chain, the statements grow by the page and not by the
//! tenant, and the outcome is that of each chain judged alone.
//!
//! The database comes from `ATTENUO_TEST_POSTGRES_URL`, as for `tests/cluster_postgres.rs`:
//! without it these tests print why and pass, unless `ATTENUO_REQUIRE_POSTGRES=1`.

use std::collections::BTreeMap;

use attenuo_audit::postgres::{
    lead_for_tests, statements_of_this_thread, DeliveryKind, PostgresLeaseStore,
};
use attenuo_audit::{
    AuditChainsIn, AuditLog, AuditSink, ChainOptions, Checkpoint, Fence, PasswordSource,
    PostgresConfig, ShippedCheckpoint,
};
use attenuo_token::{Issuer, IssuerConfig};

use super::*;

/// A schema of its own whose audit log this handle leads, with a sink that is a map.
struct Bed {
    config: PostgresConfig,
    admin: PostgresLeaseStore,
    audit: Arc<PostgresAudit>,
    platform: Issuer,
    keys: BTreeMap<String, Issuer>,
}

const PLAIN: ChainOptions = ChainOptions {
    slack: false,
    synced: false,
};

fn issuer() -> Issuer {
    Issuer::generate(IssuerConfig {
        issuer: "https://attenuo.example".into(),
        audience: "attenuo-test".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(5),
    })
}

fn t(name: &str) -> TenantId {
    match name {
        "platform" => TenantId::platform(),
        "default" => TenantId::default_tenant(),
        _ => TenantId::parse(name).unwrap(),
    }
}

impl Bed {
    fn new(test: &str) -> Option<Self> {
        let Ok(url) = std::env::var("ATTENUO_TEST_POSTGRES_URL") else {
            let required = std::env::var("ATTENUO_REQUIRE_POSTGRES").is_ok_and(|v| v == "1");
            assert!(!required, "ATTENUO_TEST_POSTGRES_URL is not set");
            eprintln!("{test}: skipped, ATTENUO_TEST_POSTGRES_URL is not set");
            return None;
        };
        let mut config = PostgresConfig::new(url);
        if std::env::var_os("PGPASSWORD").is_some() {
            config.password = PasswordSource::Env("PGPASSWORD".into());
        }
        config.schema = format!("pgrollback_{}", uuid::Uuid::new_v4().simple());
        PostgresLeaseStore::migrate(&config).expect("migrate a fresh schema");
        let admin = PostgresLeaseStore::open(&config, &Fence::new()).expect("open it");
        let fence = lead_for_tests(&config).expect("lead it");
        let platform = issuer();
        let audit = PostgresAudit::open(&config, &fence)
            .expect("open the log")
            .with_checkpointing(platform.detached_signer(), 4)
            .with_delivery_sink("sink-a");
        audit.chains_require_own_keys();
        Some(Self {
            config,
            admin,
            audit: Arc::new(audit),
            platform,
            keys: BTreeMap::new(),
        })
    }

    /// Give `name` a chain key of its own.
    fn key(&mut self, name: &str) {
        let key = issuer();
        self.audit
            .chain_set_signer(&t(name), Some(key.detached_signer()))
            .unwrap();
        self.keys.insert(name.to_owned(), key);
    }

    /// Append `n` records to the chain of `name` and sign a checkpoint of its head: that
    /// checkpoint, as the sink gets it.
    fn write(&self, name: &str, n: usize) -> ShippedCheckpoint {
        write(&self.audit, name, n)
    }

    /// Record that the sink has `cp`, a checkpoint of the chain of `name`.
    fn delivered(&self, name: &str, cp: &ShippedCheckpoint) {
        deliver(&self.audit, name, cp);
    }

    /// A checkpoint of the chain of `name` at `seq` that no database holds, signed by the key
    /// of `by`.
    fn lost(&self, name: &str, seq: u64, by: &str) -> ShippedCheckpoint {
        let cp = Checkpoint::sign_in(
            &self.keys[by].detached_signer(),
            &ChainRef::of(&t(name)),
            seq,
            &"ab".repeat(32),
            time::OffsetDateTime::now_utc(),
        )
        .unwrap();
        ShippedCheckpoint::new(&cp, None)
    }

    fn check(&self, sink: Sink, required: bool, registered: &[&str]) -> FullCheck {
        FullCheck::new(
            Arc::clone(&self.audit),
            Some(Box::new(sink)),
            required,
            SharedFacts::default(),
            registered.iter().map(|n| t(n)).collect(),
        )
    }
}

impl Drop for Bed {
    fn drop(&mut self) {
        let _ = self
            .admin
            .execute_batch(&format!("DROP SCHEMA {} CASCADE", self.config.schema));
    }
}

/// The checkpoint keys of `key` alone.
fn uncapped(key: &Issuer) -> CheckpointKeys {
    let own = Issuer::from_pem(key.config().clone(), &key.private_key_pem()).unwrap();
    crate::issuer_keys::IssuerKeys::new(own)
        .unwrap()
        .checkpoint_keys
}

/// The checkpoint keys of a node that signs with `key` and lists `previous` as well.
fn uncapped_both(key: &Issuer, previous: &Issuer) -> CheckpointKeys {
    let mut own = Issuer::from_pem(key.config().clone(), &key.private_key_pem()).unwrap();
    own.trust_previous_key(&previous.public_key_pem()).unwrap();
    crate::issuer_keys::IssuerKeys::new(own)
        .unwrap()
        .checkpoint_keys
}

fn record() -> attenuo_core::DecisionRecord {
    serde_json::from_value(json!({
        "id": uuid::Uuid::new_v4().to_string(),
        "at": "2026-12-09T10:00:00Z",
        "kind": "decision",
        "chain_id": "lease-root",
        "decision": "deny",
        "reason": "policy_deny",
        "originating_subject": "user:alice",
        "agents": ["agent:planner"],
        "chain_depth": 1,
        "chain_digest": "cd",
        "leases": ["lease-root"],
        "server": "github",
        "tool": "create_issue",
        "arguments_digest": "ad"
    }))
    .unwrap()
}

/// The record of a prune with `arguments`.
fn prune_record(arguments: &serde_json::Value) -> attenuo_core::DecisionRecord {
    let call = attenuo_core::ToolCall::new("attenuo", attenuo_audit::PRUNE_TOOL, arguments.clone());
    let mut r = record();
    r.kind = attenuo_core::RecordKind::Admin;
    r.chain_id = None;
    r.decision = attenuo_core::Decision::Allow;
    r.reason = "admin_action".into();
    r.server = "attenuo".into();
    r.tool = call.tool.clone();
    r.arguments_digest = call.arguments_digest();
    r
}

fn write(audit: &PostgresAudit, name: &str, n: usize) -> ShippedCheckpoint {
    let tenant = t(name);
    for _ in 0..n {
        if tenant.is_default() {
            audit.append(record()).unwrap();
        } else {
            audit.chain_append(&tenant, record(), PLAIN).unwrap();
        }
    }
    let now = time::OffsetDateTime::now_utc();
    if tenant.is_default() {
        audit.checkpoint_if_new(now).unwrap();
    } else {
        audit.chain_checkpoint_if_new(&tenant, now).unwrap();
    }
    newest(audit, name)
}

/// The newest checkpoint of the chain of `name`, as the sink gets it.
fn newest(audit: &PostgresAudit, name: &str) -> ShippedCheckpoint {
    let tenant = t(name);
    let cp = if tenant.is_default() {
        audit.last_checkpoint().unwrap()
    } else {
        audit
            .chain_checkpoints_between(&tenant, 1, u64::MAX)
            .unwrap()
            .pop()
    };
    ShippedCheckpoint::new(&cp.expect("a checkpoint"), None)
}

/// Record that the sink has `cp`, a checkpoint of the chain of `name`.
fn deliver(audit: &PostgresAudit, name: &str, cp: &ShippedCheckpoint) {
    audit
        .record_delivery_in(
            &ChainRef::of(&t(name)),
            DeliveryKind::Checkpoint,
            cp.checkpoint.seq,
            &cp.checkpoint.head_hash,
        )
        .unwrap();
}

/// [`deliver`] of a checkpoint the database does not hold, as after it lost it.
fn deliver_unchecked(
    audit: &PostgresAudit,
    config: &PostgresConfig,
    name: &str,
    cp: &ShippedCheckpoint,
) {
    let admin = PostgresLeaseStore::open(config, &Fence::new()).unwrap();
    let triggers = |on: &str| {
        admin
            .execute_batch(&format!(
                "ALTER TABLE checkpoint_deliveries {on} TRIGGER USER"
            ))
            .unwrap();
    };
    triggers("DISABLE");
    deliver(audit, name, cp);
    triggers("ENABLE");
}

/// Take the platform chain's key and its trust away: a node that holds no platform key.
fn without_platform_key(audit: &PostgresAudit) {
    let platform = TenantId::platform();
    let none = attenuo_audit::CheckpointTrust::default();
    audit.chain_set_signer(&platform, None).unwrap();
    audit.chain_apply_trust(&platform, none).unwrap();
}

/// A sink that answers from a map, and says how often each chain was asked for.
#[derive(Default)]
struct Sink {
    holds: BTreeMap<String, ShippedCheckpoint>,
    asked: Arc<Mutex<BTreeMap<String, Vec<u64>>>>,
    /// Called with each tenant asked for, before the answer is looked up.
    on_read: Option<OnRead>,
    /// The chain whose answer never comes.
    hangs: Option<String>,
    /// While set, every answer comes, also of the chains in `hangs` and `refuses`.
    healed: Arc<std::sync::atomic::AtomicBool>,
    /// The chain the sink answers with an error for.
    refuses: Option<String>,
    /// How many answers of a call for many chains are left out at its end.
    short: usize,
    /// How long a call for many chains takes.
    takes: Duration,
    /// The chains of each such call, and how long it was given.
    calls: Arc<Mutex<Vec<Call>>>,
}

/// The chains of a call for many, and how long it was given.
type Call = (Vec<String>, Duration);

type OnRead = Box<dyn Fn(&str) -> Option<ShippedCheckpoint> + Send + Sync>;

impl ReadReference for Sink {
    fn newest_in(
        &self,
        tenant: Option<&str>,
        hint: u64,
    ) -> Result<Option<ShippedCheckpoint>, String> {
        let name = tenant.unwrap_or("default").to_owned();
        self.asked
            .lock()
            .unwrap()
            .entry(name.clone())
            .or_default()
            .push(hint);
        let healed = self.healed.load(Ordering::Relaxed);
        let found = self.on_read.as_ref().and_then(|f| f(&name));
        if self.refuses.as_ref() == Some(&name) && !healed {
            return Err("the sink said no".into());
        }
        if let Some(cp) = found {
            return Ok(Some(cp));
        }
        Ok(self.holds.get(&name).cloned())
    }

    fn newest_of(&self, asks: &[Ask<'_>], until: Instant) -> Vec<Answer> {
        let names = asks.iter().filter_map(|a| a.tenant).map(str::to_owned);
        let left = until.saturating_duration_since(Instant::now());
        self.calls.lock().unwrap().push((names.collect(), left));
        std::thread::sleep(self.takes);
        let over = Instant::now() >= until;
        let healed = self.healed.load(Ordering::Relaxed);
        asks.iter()
            .take(asks.len() - self.short.min(asks.len()))
            .map(|a| {
                if over || (!healed && a.tenant == self.hangs.as_deref()) {
                    Answer::Late
                } else {
                    self.newest_in(a.tenant, a.hint).into()
                }
            })
            .collect()
    }

    fn kind(&self) -> &'static str {
        "map"
    }
}

fn unavailable(out: &Result<Option<u64>, RollbackVerdict>) -> &str {
    match out {
        Err(RollbackVerdict::Unavailable(why)) => why,
        other => panic!("{other:?}"),
    }
}

fn rollback(out: &Result<Option<u64>, RollbackVerdict>) -> &str {
    match out {
        Err(RollbackVerdict::Rollback(why)) => why,
        other => panic!("{other:?}"),
    }
}

/// 300 tenants, each with a chain, a delivery and a checkpoint in the sink: a run asks the sink
/// once for each chain, from the delivery the database records, and its statements are those
/// of a run with 20 tenants and one more page. A run that went to the database or the sink
/// again for a tenant would grow with them.
#[test]
fn a_run_reads_many_tenants_a_page_at_a_time() {
    let Some(mut bed) = Bed::new("a_run_reads_many_tenants_a_page_at_a_time") else {
        return;
    };
    let run = |bed: &Bed, sink: &BTreeMap<String, ShippedCheckpoint>| {
        let asked = Arc::default();
        let check = bed.check(
            Sink {
                holds: sink.clone(),
                asked: Arc::clone(&asked),
                ..Sink::default()
            },
            true,
            &[],
        );
        let before = statements_of_this_thread();
        assert_eq!(check.run(When::Takeover), Ok(None));
        let cost = statements_of_this_thread() - before;
        let asked = asked.lock().unwrap().clone();
        assert_eq!(asked.len(), sink.len() + 1, "each chain and the default's");
        for (name, hints) in &asked {
            let want = sink.get(name).map_or(0, |s| s.checkpoint.seq);
            assert_eq!(hints, &vec![want], "{name}");
        }
        cost
    };
    let mut sink = BTreeMap::new();
    let more = |bed: &mut Bed, sink: &mut BTreeMap<_, _>, names: std::ops::Range<usize>| {
        for i in names {
            let name = format!("t{i:03}");
            bed.key(&name);
            let cp = bed.write(&name, 1 + i % 3);
            bed.delivered(&name, &cp);
            sink.insert(name, cp);
        }
    };
    more(&mut bed, &mut sink, 0..1);
    let one = run(&bed, &sink);
    more(&mut bed, &mut sink, 1..20);
    let twenty = run(&bed, &sink);
    assert_eq!(twenty, one, "the statements of one page");
    more(&mut bed, &mut sink, 20..300);
    let many = run(&bed, &sink);
    assert!(many > twenty && many < 2 * twenty, "{twenty}, {many}");

    // Each tenant judged before its keys go in force, all in one call: the same.
    let asked = Arc::default();
    let check = bed.check(
        Sink {
            holds: sink.clone(),
            asked: Arc::clone(&asked),
            ..Sink::default()
        },
        true,
        &[],
    );
    let due: Vec<_> = bed.keys.iter().map(|(n, k)| (t(n), uncapped(k))).collect();
    let before = statements_of_this_thread();
    let out = check.judge_tenants(due);
    let cost = statements_of_this_thread() - before;
    assert_eq!(out, vec![Ok(()); 300]);
    assert!(cost < many, "{cost}, {many}");
    assert!(asked.lock().unwrap().values().all(|hints| hints.len() == 1));

    // What fails or is held on the second page is found as on the first, and the two pages
    // share the time the run has for the sink.
    sink.insert("t280".into(), sink["t001"].clone());
    let takes = Duration::from_millis(30);
    let run = |bed: &Bed, sink: &BTreeMap<_, _>, when: When| {
        let calls = Arc::default();
        let check = bed
            .check(
                Sink {
                    holds: sink.clone(),
                    takes,
                    calls: Arc::clone(&calls),
                    ..Sink::default()
                },
                true,
                &[],
            )
            .holding(true);
        let out = check.run(when);
        let held: Vec<String> = check
            .take_held()
            .into_keys()
            .map(|t| t.to_string())
            .collect();
        let calls: Vec<_> = calls
            .lock()
            .unwrap()
            .iter()
            .map(|(names, left): &Call| (names.len(), *left))
            .collect();
        (out, held, calls)
    };
    for (when, secs) in [(When::Start, 300), (When::Takeover, 30)] {
        let (out, held, calls) = run(&bed, &sink, when);
        assert_eq!((out, held), (Ok(None), vec!["t280".to_owned()]));
        let [(256, first), (44, second)] = calls[..] else {
            panic!("{calls:?}");
        };
        let all = Duration::from_secs(secs);
        assert!(first <= all && first > all / 2, "{first:?}");
        assert!(second + takes <= all && second > all / 2, "{second:?}");
    }
    sink.insert("t290".into(), bed.lost("t290", 9, "t290"));
    let (out, _, _) = run(&bed, &sink, When::Takeover);
    assert!(rollback(&out).contains("tenant `t290`"), "{out:?}");
}

/// Of many tenants, one is rolled back, one cannot be judged under its keys and one has no
/// key: the first by name that fails is the answer, whatever is behind it, and what the others
/// hold never counts for them.
#[test]
fn each_chain_of_a_page_is_judged_by_its_own_answer() {
    let Some(mut bed) = Bed::new("each_chain_of_a_page_is_judged_by_its_own_answer") else {
        return;
    };
    let names = ["ant", "bee", "cat", "dog", "eel"];
    let mut good = BTreeMap::new();
    for (i, name) in names.iter().enumerate() {
        bed.key(name);
        let cp = bed.write(name, i + 1);
        bed.delivered(name, &cp);
        good.insert((*name).to_owned(), cp);
    }
    let run = |bed: &Bed, change: &[(&str, ShippedCheckpoint)], holds: bool, required: bool| {
        let mut sink = good.clone();
        for (name, cp) in change {
            sink.insert((*name).to_owned(), cp.clone());
        }
        let check = bed
            .check(
                Sink {
                    holds: sink,
                    ..Sink::default()
                },
                required,
                &["fox"],
            )
            .holding(holds);
        let out = check.run(When::Takeover);
        (out, check.take_held(), check.facts.rollback_detected())
    };
    for required in [true, false] {
        let (out, held, found) = run(&bed, &[], false, required);
        assert_eq!((out, held.len(), found), (Ok(None), 0, None));

        // The sink is ahead of the database for cat and dog: cat comes first.
        let (cat, dog) = (bed.lost("cat", 9, "cat"), bed.lost("dog", 9, "dog"));
        let (out, _, found) = run(&bed, &[("dog", dog), ("cat", cat)], false, required);
        let why = rollback(&out);
        assert!(
            why.contains("tenant `cat`") && why.contains("seq 9"),
            "{why}"
        );
        assert_eq!(found.as_deref(), Some(why));

        // Bee's answer is dog's checkpoint: held where the run may hold, else the run fails.
        // It never makes dog's chain bee's reference.
        let swapped = [("bee", good["dog"].clone())];
        let (out, held, _) = run(&bed, &swapped, false, required);
        let why = unavailable(&out);
        assert!(
            why.contains("tenant `bee`") && why.contains("does not verify"),
            "{why}"
        );
        assert!(held.is_empty());
        let (out, held, _) = run(&bed, &swapped, true, required);
        assert_eq!(out, Ok(None));
        assert_eq!(
            held.keys().map(TenantId::as_str).collect::<Vec<_>>(),
            ["bee"]
        );

        // A rollback behind a held tenant is still found.
        let both = [swapped[0].clone(), ("eel", bed.lost("eel", 9, "eel"))];
        let (out, _, _) = run(&bed, &both, true, required);
        assert!(rollback(&out).contains("tenant `eel`"));
    }

    // The same, each with an outcome of its own.
    let mut sink = good.clone();
    sink.insert("bee".into(), good["dog"].clone());
    sink.insert("cat".into(), bed.lost("cat", 9, "cat"));
    sink.insert("fox".into(), bed.lost("ant", 9, "ant"));
    let check = bed.check(
        Sink {
            holds: sink,
            ..Sink::default()
        },
        false,
        &[],
    );
    let of = |name: &str, by: &str| (t(name), uncapped(&bed.keys[by]));
    let mut asked = vec![of("eel", "eel"), of("cat", "cat"), of("bee", "bee")];
    asked.push((t("dog"), CheckpointKeys::default()));
    asked.extend([of("ant", "ant"), of("fox", "ant")]);
    let out = check.judge_tenants(asked);
    assert_eq!(out[0], Ok(()));
    assert!(
        matches!(&out[1], Err(RollbackVerdict::Rollback(w)) if w.contains("`cat`")),
        "{out:?}"
    );
    for (i, name) in [(2, "`bee`"), (3, "`dog`"), (5, "`fox`")] {
        assert!(
            matches!(&out[i], Err(RollbackVerdict::Unavailable(w)) if w.contains(name)),
            "{out:?}"
        );
    }
    assert_eq!(out[4], Ok(()));
    assert!(check.facts.rollback_detected().unwrap().contains("`cat`"));
}

/// A tenant's chain is born on the leader after a node that starts listed the chains and before
/// it reads the sink: the sink then holds a checkpoint of a chain the list has not. The chains
/// are listed again, and the chain is judged by its rows. When they still do not name it, it is
/// lost.
#[test]
fn a_chain_born_during_the_check_is_no_rollback() {
    let Some(mut bed) = Bed::new("a_chain_born_during_the_check_is_no_rollback") else {
        return;
    };
    bed.key("acme");
    bed.key("beta");
    let audit = Arc::clone(&bed.audit);
    let sink = |on_read: OnRead| Sink {
        on_read: Some(on_read),
        ..Sink::default()
    };
    let lost = bed.lost("beta", 5, "beta");
    let born = {
        let audit = Arc::clone(&audit);
        move |name: &str| (name == "acme").then(|| write(&audit, "acme", 1))
    };
    for required in [true, false] {
        let check = bed.check(sink(Box::new(born.clone())), required, &["acme", "beta"]);
        assert_eq!(check.run(When::Start), Ok(None));
        assert_eq!(check.facts.rollback_detected(), None);
    }
    // Judged before its keys go in force: the same.
    bed.key("gamma");
    let born = move |name: &str| (name == "gamma").then(|| write(&audit, "gamma", 1));
    let check = bed.check(sink(Box::new(born)), true, &[]);
    let gamma = uncapped(&bed.keys["gamma"]);
    assert_eq!(check.judge_tenant(&t("gamma"), &gamma), Ok(()));
    // Listed again and still not there; and one that is there now, but behind the sink.
    let check = bed.check(
        sink(Box::new(move |name| (name == "beta").then(|| lost.clone()))),
        true,
        &["beta"],
    );
    let out = check.run(When::Start);
    assert!(rollback(&out).contains("no such chain"), "{out:?}");
    bed.key("delta");
    let (audit, ahead) = (Arc::clone(&bed.audit), bed.lost("delta", 7, "delta"));
    let check = bed.check(
        sink(Box::new(move |name| {
            (name == "delta").then(|| {
                write(&audit, "delta", 1);
                ahead.clone()
            })
        })),
        true,
        &["delta"],
    );
    let out = check.run(When::Start);
    assert!(
        rollback(&out).contains("below the checkpoint at seq 7"),
        "{out:?}"
    );
}

/// A chain the sink gives no answer for ends the same whether the sink said that it could not
/// or did not answer in time: the run fails where a reference is required or the database
/// records a delivery of the chain, and else goes by what the database holds. One late is
/// counted, whatever the outcome.
#[test]
fn a_chain_the_sink_gives_no_answer_for_ends_as_one_it_could_not_read() {
    let test = "a_chain_the_sink_gives_no_answer_for_ends_as_one_it_could_not_read";
    for required in [true, false] {
        for recorded in [false, true] {
            let Some(mut bed) = Bed::new(test) else {
                return;
            };
            for name in ["acme", "beta", "platform"] {
                bed.key(name);
            }
            let mut holds = BTreeMap::new();
            for name in ["acme", "default", "platform"] {
                let cp = bed.write(name, 2);
                if recorded {
                    bed.delivered(name, &cp);
                    holds.insert(name.to_owned(), cp);
                }
            }
            bed.audit.chain_append(&t("bare"), record(), PLAIN).unwrap();
            // Whether the run fails for a chain: a tenant's and the platform's in the database,
            // a registered tenant's that is not, one the node holds no key of, the default's.
            let fails = [
                ("acme", required || recorded),
                ("platform", required || recorded),
                ("beta", required),
                ("bare", false),
                ("default", required || recorded),
            ];
            for (name, fails) in fails {
                for late in [false, true] {
                    // The time of a run is for the tenants' and the platform's chains.
                    if late && name == "default" {
                        continue;
                    }
                    let what = format!("{name}, {required}, {recorded}, {late}");
                    let of = Some(name.to_owned());
                    let sink = Sink {
                        holds: holds.clone(),
                        hangs: of.clone().filter(|_| late),
                        refuses: of.filter(|_| !late),
                        ..Sink::default()
                    };
                    let check = bed
                        .check(sink, required, &["beta"])
                        .judging_platform(true)
                        .holding(true);
                    let out = check.run(When::Takeover);
                    if fails {
                        let why = unavailable(&out);
                        let said = if late { LATE } else { "the sink said no" };
                        assert!(why.contains(said), "{what}: {why}");
                        assert!(
                            name == "default" || why.contains(&format!("tenant `{name}`")),
                            "{what}: {why}"
                        );
                    } else {
                        assert!(out.is_ok(), "{what}: {out:?}");
                    }
                    // It is never held for it, and never a rollback.
                    assert!(check.take_held().is_empty(), "{what}");
                    assert_eq!(check.facts.rollback_detected(), None, "{what}");
                    let counted = check.facts.1.rollback_late.load(Ordering::Relaxed);
                    assert_eq!(counted, u64::from(late), "{what}");
                }
            }
        }
    }
}

/// A run that fails for a chain the sink was late for leaves nothing behind: no row of the
/// database is written, no tenant is held, also not one that a run judged to its end holds,
/// and no rollback is kept. The next run of the same check has the whole time again, and ends
/// as if the first had not been.
#[test]
fn a_run_that_failed_on_a_late_chain_leaves_nothing_to_the_next() {
    let test = "a_run_that_failed_on_a_late_chain_leaves_nothing_to_the_next";
    let Some(mut bed) = Bed::new(test) else {
        return;
    };
    let mut holds = BTreeMap::new();
    for name in ["acme", "beta"] {
        bed.key(name);
        let cp = bed.write(name, 2);
        bed.delivered(name, &cp);
        holds.insert(name.to_owned(), cp);
    }
    // What the sink holds of `acme` does not verify under its key: the tenant is held.
    let seq = holds["acme"].checkpoint.seq;
    holds.insert("acme".into(), bed.lost("acme", seq, "beta"));
    let schema = bed.config.schema.clone();
    let each_table = |then: &str| {
        bed.admin.execute_batch(&format!(
            "DO $$ DECLARE tab text; sum text; BEGIN \
             FOR tab IN SELECT tablename FROM pg_tables \
                 WHERE schemaname = '{schema}' AND tablename <> 'kept' LOOP \
                 EXECUTE format('SELECT coalesce(md5(string_agg(r::text, chr(10) \
                     ORDER BY r::text)), '''') FROM {schema}.%I r', tab) INTO sum; \
                 {then} \
             END LOOP; END $$"
        ))
    };
    bed.admin
        .execute_batch(&format!("CREATE TABLE {schema}.kept (t text, n text)"))
        .unwrap();
    each_table(&format!("INSERT INTO {schema}.kept VALUES (tab, sum);")).unwrap();
    let same = format!(
        "IF NOT EXISTS (SELECT 1 FROM {schema}.kept k WHERE k.t = tab AND k.n = sum) THEN \
         RAISE EXCEPTION 'a row of % changed', tab; END IF;"
    );

    for when in [When::Start, When::Takeover, When::Reconnect] {
        let (calls, healed) = (Arc::default(), Arc::default());
        let sink = Sink {
            holds: holds.clone(),
            hangs: Some("beta".into()),
            healed: Arc::clone(&healed),
            takes: Duration::from_millis(200),
            calls: Arc::clone(&calls),
            ..Sink::default()
        };
        let check = bed.check(sink, true, &[]).holding(true);
        let to_hold = Arc::new(Mutex::new(Vec::new()));
        let hold = Arc::clone(&to_hold);
        check.hold_at_reconnect(Box::new(move |held| {
            hold.lock().unwrap().extend(held.into_keys());
        }));

        let out = check.run(when);
        assert!(unavailable(&out).contains(LATE), "{when:?}: {out:?}");
        assert!(check.take_held().is_empty(), "{when:?}");
        assert!(to_hold.lock().unwrap().is_empty(), "{when:?}");
        assert_eq!(check.facts.rollback_detected(), None, "{when:?}");
        each_table(&same).unwrap();

        healed.store(true, Ordering::Relaxed);
        let out = check.run(when);
        let held: Vec<TenantId> = if when == When::Reconnect {
            assert!(unavailable(&out).contains("is being held"), "{out:?}");
            to_hold.lock().unwrap().clone()
        } else {
            assert_eq!(out, Ok(None), "{when:?}");
            check.take_held().into_keys().collect()
        };
        assert_eq!(held, [t("acme")], "{when:?}");
        each_table(&same).unwrap();
        let late = check.facts.1.rollback_late.load(Ordering::Relaxed);
        assert_eq!(late, 1, "{when:?}: only the first run had a late chain");

        // Each run was given the whole time: the second is not short of what the first used.
        let calls: Vec<Call> = calls.lock().unwrap().clone();
        let all = when.sink_time();
        assert_eq!(calls.len(), 2);
        for (_, given) in &calls {
            assert!(
                *given <= all && *given > all - Duration::from_millis(200),
                "{when:?}: {given:?} of {all:?}"
            );
        }
    }
    // The comparison of the tables sees a change.
    bed.write("beta", 1);
    assert!(each_table(&same).is_err());
}

/// A chain the sink does not answer for takes nothing from the others: they are judged by their
/// answers, and the first of a run by name that fails is the answer, late or rolled back.
#[test]
fn a_late_chain_leaves_the_others_their_answers() {
    let Some(mut bed) = Bed::new("a_late_chain_leaves_the_others_their_answers") else {
        return;
    };
    for name in ["acme", "beta", "cobra"] {
        bed.key(name);
        bed.write(name, 2);
    }
    let lost = |name: &str| (name.to_owned(), bed.lost(name, 9, name));
    let late = |lost: &[(String, ShippedCheckpoint)]| Sink {
        hangs: Some("beta".into()),
        holds: lost.iter().cloned().collect(),
        ..Sink::default()
    };
    let due = || ["acme", "beta", "cobra"].map(|n| (t(n), uncapped(&bed.keys[n])));
    for required in [true, false] {
        let run = |sink: Sink| bed.check(sink, required, &[]).run(When::Takeover);
        let out = run(late(&[lost("cobra")]));
        if required {
            assert!(unavailable(&out).contains("tenant `beta`"), "{out:?}");
        } else {
            assert!(rollback(&out).contains("tenant `cobra`"), "{out:?}");
        }
        let out = run(late(&[lost("acme")]));
        assert!(rollback(&out).contains("tenant `acme`"), "{out:?}");

        let judge = |sink: Sink| bed.check(sink, required, &[]).judge_tenants(due().to_vec());
        let unread = |out: &Result<(), RollbackVerdict>| match out {
            Err(RollbackVerdict::Unavailable(why)) => required && why.contains(LATE),
            other => !required && *other == Ok(()),
        };
        let out = judge(late(&[lost("cobra")]));
        assert_eq!(out[0], Ok(()));
        assert!(unread(&out[1]), "{out:?}");
        assert!(
            matches!(&out[2], Err(RollbackVerdict::Rollback(w)) if w.contains("`cobra`")),
            "{out:?}"
        );

        // A call that answers for fewer chains than it was asked for: the last has none.
        let out = judge(Sink {
            short: 1,
            holds: BTreeMap::from([lost("cobra")]),
            ..Sink::default()
        });
        assert_eq!(out[..2], [Ok(()), Ok(())]);
        assert!(unread(&out[2]), "{out:?}");
    }

    // A delivery of the late chain on record: it has no keys, required reference or not.
    let sent = newest(&bed.audit, "beta");
    bed.delivered("beta", &sent);
    let out = bed.check(late(&[]), false, &[]).judge_tenants(due().into());
    assert_eq!((&out[0], &out[2]), (&Ok(()), &Ok(())));
    assert!(
        matches!(&out[1], Err(RollbackVerdict::Unavailable(w)) if w.contains(LATE)),
        "{out:?}"
    );
}

/// The chains of a run share one time to wait for the sink, whichever page they are on; only
/// that wait uses it up. The chains the node holds no key of have a sixth of it, of their own:
/// a sink that is late for them alone fails nothing, and is not waited for in the others' time.
#[test]
fn the_chains_of_a_run_share_the_time_to_wait_for_the_sink() {
    let test = "the_chains_of_a_run_share_the_time_to_wait_for_the_sink";
    let Some(mut bed) = Bed::new(test) else {
        return;
    };
    for name in ["acme", "beta", "zed"] {
        bed.key(name);
        bed.write(name, 2);
    }
    let calls = Arc::default();
    let sink = |hangs: &str| Sink {
        hangs: Some(hangs.into()),
        takes: Duration::from_millis(300),
        calls: Arc::clone(&calls),
        ..Sink::default()
    };
    let check = bed.check(sink("none"), true, &[]);
    let mut time = Reads::new(bed.audit.rollback_reads(), Duration::from_secs(3));
    assert_eq!(time.logged, Duration::from_millis(500));
    let mut held = BTreeMap::new();
    let page = |name: &str| {
        [Due::new(
            t(name),
            attenuo_audit::CheckpointTrust::of_keys(&uncapped(&bed.keys[name])),
            0,
            true,
        )]
    };
    let mut judge = |time: &mut Reads, page: &[Due]| {
        check.judge_page(When::Takeover, 1, page, time, &mut held, &mut Vec::new())
    };
    assert_eq!(judge(&mut time, &page("acme")), Ok(()));
    let left = time.judged;
    assert!(left <= Duration::from_millis(2700), "{left:?}");
    assert_eq!(time.logged, Duration::from_millis(500));
    // The reads of the database between two pages take none of it.
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(time.judged, left);
    // Two calls for a chain with no key: the second finds the time of its kind over, and that
    // of the others as it was.
    let keyless = [Due::new(
        t("zed"),
        attenuo_audit::CheckpointTrust::default(),
        0,
        true,
    )];
    for _ in 0..2 {
        assert_eq!(judge(&mut time, &keyless), Ok(()));
    }
    assert_eq!((time.judged, time.logged), (left, Duration::ZERO));
    time.judged = Duration::from_millis(550);
    assert_eq!(judge(&mut time, &page("acme")), Ok(()));
    let out = judge(&mut time, &page("beta"));
    assert!(
        matches!(&out, Err(RollbackVerdict::Unavailable(w)) if w.contains(LATE)),
        "{out:?}"
    );
    assert!(held.is_empty());

    // In a run: the chains with keys are asked for first, and one with no key that is late is
    // passed.
    bed.audit.chain_append(&t("bare"), record(), PLAIN).unwrap();
    calls.lock().unwrap().clear();
    let check = bed.check(sink("bare"), true, &[]).holding(true);
    assert_eq!(check.run(When::Reconnect), Ok(None));
    let calls = calls.lock().unwrap().clone();
    let [(judged, first), (logged, second)] = &calls[..] else {
        panic!("{calls:?}");
    };
    assert_eq!(
        (judged.join(" "), logged.join(" ")),
        ("acme beta zed".into(), "bare".into())
    );
    assert!(*first > Duration::from_secs(20) && *first <= Duration::from_secs(30));
    assert!(*second > Duration::from_secs(3) && *second <= Duration::from_secs(5));
}

/// The leader writes and ships while a node that starts checks the chains. A delivery it
/// records after the sink answered is of a checkpoint the answer could not have: no reason to
/// refuse the node. One recorded before the sink was asked is, and one above the chain's head
/// is a rollback whenever it was recorded. The default chain is judged by the same rule.
#[test]
fn a_delivery_recorded_while_the_chains_are_read_is_no_fault() {
    let Some(mut bed) = Bed::new("a_delivery_recorded_while_the_chains_are_read_is_no_fault")
    else {
        return;
    };
    let mut first = BTreeMap::new();
    for name in ["acme", "default"] {
        if name == "acme" {
            bed.key(name);
        }
        let cp = bed.write(name, 2);
        bed.delivered(name, &cp);
        first.insert(name.to_owned(), cp);
    }
    for (name, required) in [
        ("acme", true),
        ("default", true),
        ("acme", false),
        ("default", false),
    ] {
        // The sink answers with what it had; the next checkpoint is delivered before the rows
        // are read.
        let old = first[name].clone();
        let (audit, answer, of) = (Arc::clone(&bed.audit), old.clone(), name);
        let on_read = move |asked: &str| {
            (asked == of).then(|| {
                let cp = write(&audit, of, 1);
                deliver(&audit, of, &cp);
                answer.clone()
            })
        };
        let mut holds = first.clone();
        let sink = Sink {
            holds: holds.clone(),
            on_read: Some(Box::new(on_read)),
            ..Sink::default()
        };
        let check = bed.check(sink, required, &[]);
        let out = check.run(When::Start);
        assert_eq!(out, Ok(Some(first["default"].checkpoint.seq)), "{name}");

        // Asked again, the sink must have it: that delivery is on record now.
        let sink = Sink {
            holds: holds.clone(),
            ..Sink::default()
        };
        let out = bed.check(sink, required, &[]).run(When::Start);
        assert!(
            unavailable(&out).contains("the reference is behind"),
            "{name}: {out:?}"
        );
        holds.insert(name.into(), newest(&bed.audit, name));
        first = holds;
    }

    // The first delivery of a chain, recorded after the sink said that it holds none of it.
    bed.key("cobra");
    let cp = bed.write("cobra", 1);
    for required in [true, false] {
        let audit = Arc::clone(&bed.audit);
        let told = Arc::new(Mutex::new(required.then(|| cp.clone())));
        let on_read = move |asked: &str| {
            if asked == "cobra" {
                if let Some(cp) = told.lock().unwrap().take() {
                    deliver(&audit, "cobra", &cp);
                }
            }
            None
        };
        let sink = Sink {
            holds: first.clone(),
            on_read: Some(Box::new(on_read)),
            ..Sink::default()
        };
        let out = bed.check(sink, required, &[]).run(When::Start);
        if required {
            assert!(out.is_ok(), "{out:?}");
        } else {
            // On record from the run before.
            assert!(unavailable(&out).contains("holds no checkpoint"), "{out:?}");
        }
    }
    first.insert("cobra".into(), cp);

    // A chain born after the chains were listed and before they are read, with two deliveries
    // by then: the sink must know the second.
    bed.key("delta");
    let (audit, old) = (Arc::clone(&bed.audit), Arc::new(Mutex::new(None)));
    let sink = Sink {
        holds: first.clone(),
        on_read: Some(Box::new({
            let old = Arc::clone(&old);
            move |asked: &str| (asked == "delta").then(|| old.lock().unwrap().clone().unwrap())
        })),
        ..Sink::default()
    };
    let check = bed.check(sink, true, &["delta"]).judging_platform(true);
    let born = move || {
        for i in 0..2 {
            let cp = write(&audit, "delta", 1);
            deliver(&audit, "delta", &cp);
            if i == 0 {
                *old.lock().unwrap() = Some(cp);
            }
        }
    };
    assert!(check.after_platform_read.set(Box::new(born)).is_ok());
    let out = check.run(When::Start);
    let why = unavailable(&out);
    assert!(
        why.contains("tenant `delta`") && why.contains("the reference is behind"),
        "{why}"
    );
    first.insert("delta".into(), newest(&bed.audit, "delta"));

    // Deliveries of a checkpoint above the head, recorded as the sink answers.
    let audit = Arc::clone(&bed.audit);
    let (config, lost) = (bed.config.clone(), bed.lost("acme", 99, "acme"));
    let on_read = move |asked: &str| {
        if asked == "acme" {
            deliver_unchecked(&audit, &config, "acme", &lost);
        }
        None
    };
    let sink = Sink {
        holds: first.clone(),
        on_read: Some(Box::new(on_read)),
        ..Sink::default()
    };
    let out = bed.check(sink, true, &[]).run(When::Start);
    assert!(rollback(&out).contains("seq 99"), "{out:?}");
}

/// A tenant's keys are reloaded after a node that starts took them and before it reads the
/// sink, which then holds a checkpoint signed with the new key: the chain is judged under the
/// keys it has now, and the tenant is not held. A checkpoint those do not verify either still
/// holds it.
#[test]
fn a_chain_whose_keys_change_during_the_check_is_judged_under_the_new_ones() {
    let test = "a_chain_whose_keys_change_during_the_check_is_judged_under_the_new_ones";
    let Some(mut bed) = Bed::new(test) else {
        return;
    };
    for name in ["acme", "beta"] {
        bed.key(name);
        bed.write(name, 2);
    }
    let foreign = bed.lost("acme", 2, "beta");
    for planted in [false, true] {
        let (audit, foreign) = (Arc::clone(&bed.audit), foreign.clone());
        let on_read = move |asked: &str| {
            (asked == "acme").then(|| {
                // The first question is asked under the old keys, the second under the new.
                let new = issuer();
                if audit.chain_trust(&t("acme")).kids().next().is_some() && !planted {
                    let of_now = newest(&audit, "acme");
                    if of_now.checkpoint.seq > 2 {
                        return of_now;
                    }
                }
                audit
                    .chain_set_signer(&t("acme"), Some(new.detached_signer()))
                    .unwrap();
                let cp = write(&audit, "acme", 1);
                if planted {
                    foreign.clone()
                } else {
                    cp
                }
            })
        };
        let sink = Sink {
            on_read: Some(Box::new(on_read)),
            ..Sink::default()
        };
        let asked = Arc::clone(&sink.asked);
        let check = bed.check(sink, true, &[]).holding(true);
        assert_eq!(check.run(When::Start), Ok(None));
        let held = check.take_held();
        assert_eq!(held.contains_key(&t("acme")), planted, "{held:?}");
        assert_eq!(asked.lock().unwrap()["acme"].len(), 2, "read again once");
        // The judgement stands for the keys of the second read, which are the chain's now.
        let now = check.trust_for(&t("acme")).uncapped_keys();
        assert_eq!(check.judged_since_the_last_run(&t("acme"), &now), !planted);
    }
}

/// The sink's first answer does not verify, the keys changed since, and the chain is read
/// again: with no answer the second time, late or refused, the first one stands and the tenant
/// is held. It is not passed by what the database holds, also where no reference is required.
#[test]
fn a_second_read_with_no_answer_does_not_pass_the_tenant() {
    let test = "a_second_read_with_no_answer_does_not_pass_the_tenant";
    let Some(mut bed) = Bed::new(test) else {
        return;
    };
    for name in ["acme", "beta"] {
        bed.key(name);
        bed.write(name, 2);
    }
    let foreign = bed.lost("acme", 2, "beta");
    for (late, required) in [(true, true), (true, false), (false, true), (false, false)] {
        let (audit, foreign) = (Arc::clone(&bed.audit), foreign.clone());
        let answers = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let first = Arc::clone(&answers);
        let on_read = move |asked: &str| {
            (asked == "acme").then(|| {
                first.store(false, Ordering::Relaxed);
                audit
                    .chain_set_signer(&t("acme"), Some(issuer().detached_signer()))
                    .unwrap();
                foreign.clone()
            })
        };
        let acme = Some("acme".to_owned());
        let sink = Sink {
            on_read: Some(Box::new(on_read)),
            healed: answers,
            hangs: acme.clone().filter(|_| late),
            refuses: acme.filter(|_| !late),
            ..Sink::default()
        };
        let calls = Arc::clone(&sink.calls);
        let check = bed.check(sink, required, &[]).holding(true);
        let what = format!("late {late}, required {required}");
        assert_eq!(check.run(When::Takeover), Ok(None), "{what}");
        let held: Vec<_> = check.take_held().into_keys().collect();
        assert_eq!(held, [t("acme")], "{what}");
        assert_eq!(calls.lock().unwrap().len(), 2, "{what}: read again once");
    }

    // What the second read of the database finds still counts: a delivery above the head is a
    // rollback. And a tenant whose keys were taken away meanwhile has none to be held with.
    for removed in [false, true] {
        let (audit, config, foreign) =
            (Arc::clone(&bed.audit), bed.config.clone(), foreign.clone());
        let above = bed.lost("acme", 9, "beta");
        let answers = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let first = Arc::clone(&answers);
        let on_read = move |asked: &str| {
            (asked == "acme").then(|| {
                if first.swap(false, Ordering::Relaxed) {
                    if removed {
                        crate::state::close_chain_on(&*audit, "acme");
                    } else {
                        let new = issuer().detached_signer();
                        audit.chain_set_signer(&t("acme"), Some(new)).unwrap();
                    }
                } else if !removed {
                    deliver_unchecked(&audit, &config, "acme", &above);
                }
                foreign.clone()
            })
        };
        let sink = Sink {
            on_read: Some(Box::new(on_read)),
            healed: answers,
            refuses: Some("acme".into()),
            ..Sink::default()
        };
        let check = bed.check(sink, false, &[]).holding(true);
        let out = check.run(When::Takeover);
        let unjudged = check.facts.1.rollback_unjudged.load(Ordering::Relaxed);
        if removed {
            assert_eq!(out, Ok(None));
            assert_eq!(unjudged, 1, "the first answer had a checkpoint");
        } else {
            assert!(rollback(&out).contains("tenant `acme`"), "{out:?}");
            bed.admin
                .execute_batch(&format!(
                    "ALTER TABLE {0}.checkpoint_deliveries DISABLE TRIGGER USER; \
                     DELETE FROM {0}.checkpoint_deliveries; \
                     ALTER TABLE {0}.checkpoint_deliveries ENABLE TRIGGER USER",
                    bed.config.schema
                ))
                .unwrap();
        }
        assert!(check.take_held().is_empty(), "removed {removed}");
    }
}

/// A sink that showed a checkpoint its chain's keys do not verify, and then gives no answer:
/// the chain is not passed by what the database holds, in a run or before keys go in force,
/// also where no reference is required. The next answer that passes ends that, and silence
/// after it counts as before.
#[test]
fn silence_does_not_lift_a_hold() {
    let Some(mut bed) = Bed::new("silence_does_not_lift_a_hold") else {
        return;
    };
    let mut holds = BTreeMap::new();
    for name in ["acme", "beta"] {
        bed.key(name);
        holds.insert(name.to_owned(), bed.write(name, 2));
    }
    bed.key("platform");
    let foreign = bed.lost("acme", 2, "beta");
    // The sink then holds the chain's own checkpoint, or nothing.
    for (when, mended, late) in [
        (When::Start, true, true),
        (When::Takeover, true, false),
        (When::Reconnect, false, false),
    ] {
        let what = format!("{when:?}, mended {mended}, late {late}");
        let planted = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let healed = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let mut holds = holds.clone();
        if !mended {
            holds.remove("acme");
        }
        let (now, foreign) = (Arc::clone(&planted), foreign.clone());
        let acme = Some("acme".to_owned());
        let sink = Sink {
            holds,
            on_read: Some(Box::new(move |asked: &str| {
                (asked == "acme" && now.load(Ordering::Relaxed)).then(|| foreign.clone())
            })),
            healed: Arc::clone(&healed),
            hangs: acme.clone().filter(|_| late),
            refuses: acme.filter(|_| !late),
            ..Sink::default()
        };
        let check = bed.check(sink, false, &[]).holding(true);
        let judge = |name: &str| check.judge_tenant(&t(name), &uncapped(&bed.keys[name]));
        let run = || {
            assert_eq!(check.run(When::Takeover), Ok(None), "{what}");
            check.take_held().into_keys().collect::<Vec<_>>()
        };
        let to_hold = Arc::new(Mutex::new(Vec::new()));
        let hold = Arc::clone(&to_hold);
        check.hold_at_reconnect(Box::new(move |held| {
            hold.lock().unwrap().extend(held.into_keys());
        }));
        // Silent from the start: checked by the database alone.
        healed.store(false, Ordering::Relaxed);
        assert!(run().is_empty(), "{what}");
        assert_eq!(judge("acme"), Ok(()), "{what}");

        healed.store(true, Ordering::Relaxed);
        // Held by a run of each kind; what comes next is judged by a silent sink.
        match when {
            When::Reconnect => {
                assert!(
                    unavailable(&check.run(when)).contains("does not verify"),
                    "{what}"
                );
                assert_eq!(*to_hold.lock().unwrap(), [t("acme")], "{what}");
            }
            _ => {
                assert_eq!(check.run(when), Ok(None), "{what}");
                assert!(check.take_held().contains_key(&t("acme")), "{what}");
            }
        }
        healed.store(false, Ordering::Relaxed);
        for _ in 0..2 {
            let out = judge("acme").map(|()| None);
            assert!(
                unavailable(&out).contains("does not verify"),
                "{what}: {out:?}"
            );
            assert_eq!(judge("beta"), Ok(()), "{what}");
            assert_eq!(run(), [t("acme")], "{what}");
        }

        planted.store(false, Ordering::Relaxed);
        healed.store(true, Ordering::Relaxed);
        assert_eq!(judge("acme"), Ok(()), "{what}");
        healed.store(false, Ordering::Relaxed);
        assert_eq!(judge("acme"), Ok(()), "{what}");
        assert!(run().is_empty(), "{what}");
    }
}

/// The same for the platform chain, which is never held: the run fails.
#[test]
fn silence_does_not_pass_a_platform_chain_that_did_not_verify() {
    let Some(mut bed) = Bed::new("silence_does_not_pass_a_platform_chain_that_did_not_verify")
    else {
        return;
    };
    let platform = TenantId::platform();
    let name = platform.as_str();
    bed.key(name);
    bed.key("beta");
    bed.write(name, 2);
    let healed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sink = Sink {
        holds: BTreeMap::from([(name.to_owned(), bed.lost(name, 2, "beta"))]),
        healed: Arc::clone(&healed),
        refuses: Some(name.to_owned()),
        ..Sink::default()
    };
    let check = bed.check(sink, false, &[]).judging_platform(true);
    assert_eq!(check.run(When::Takeover), Ok(None));
    healed.store(true, Ordering::Relaxed);
    assert!(unavailable(&check.run(When::Takeover)).contains("does not verify"));
    healed.store(false, Ordering::Relaxed);
    assert!(unavailable(&check.run(When::Takeover)).contains("does not verify"));
}

/// The second read of a tenant whose keys changed during the check, by what it answers. Nothing
/// or an older checkpoint does not take back the first answer: the tenant is held, required
/// reference or not. One at or above the first is judged, also when it shows a rollback. A read
/// of the database that fails then fails the run.
#[test]
fn a_second_answer_stands_only_at_or_above_the_first() {
    let test = "a_second_answer_stands_only_at_or_above_the_first";
    let Some(mut bed) = Bed::new(test) else {
        return;
    };
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Second {
        Nothing,
        Older,
        Same,
        Newer,
        AboveTheHead,
        DamagedRow,
        NoDatabase,
    }
    let away = |from: &str, to: &str| {
        format!(
            "ALTER TABLE {0}.checkpoint_deliveries{from} RENAME TO checkpoint_deliveries{to}",
            bed.config.schema
        )
    };
    // The chain's newest row, whose hash then does not fit it.
    let schema = bed.config.schema.clone();
    let damage = move |from: &str, to: &str| {
        format!(
            "ALTER TABLE {schema}.tenant_audit DISABLE TRIGGER USER; \
             UPDATE {schema}.tenant_audit SET decision = '{to}' \
                 WHERE tenant = 'acme' AND decision = '{from}' \
                 AND seq = (SELECT max(seq) FROM {schema}.tenant_audit WHERE tenant = 'acme'); \
             ALTER TABLE {schema}.tenant_audit ENABLE TRIGGER USER"
        )
    };
    let (hide, show) = (away("", "_away"), away("_away", ""));
    for name in ["acme", "beta"] {
        bed.key(name);
        bed.write(name, 2);
    }
    for second in [
        Second::Nothing,
        Second::Older,
        Second::Same,
        Second::Newer,
        Second::AboveTheHead,
        Second::DamagedRow,
        Second::NoDatabase,
    ] {
        for required in [true, false] {
            let head = newest(&bed.audit, "acme").checkpoint.seq;
            // The next checkpoint of the chain is at `head + 1`.
            let first = match second {
                Second::Older => head + 2,
                Second::Newer => head,
                _ => head + 1,
            };
            let foreign = bed.lost("acme", first, "beta");
            let damage_now = damage.clone();
            let (audit, config, hide) = (Arc::clone(&bed.audit), bed.config.clone(), hide.clone());
            let asked = std::sync::atomic::AtomicUsize::new(0);
            let own = Mutex::new(None);
            let on_read = move |name: &str| {
                if name != "acme" {
                    return None;
                }
                if asked.fetch_add(1, Ordering::Relaxed) == 0 {
                    let new = issuer();
                    audit
                        .chain_set_signer(&t("acme"), Some(new.detached_signer()))
                        .unwrap();
                    let cp = write(&audit, "acme", 1);
                    *own.lock().unwrap() = match second {
                        Second::Nothing | Second::NoDatabase => None,
                        Second::Older | Second::Same | Second::Newer | Second::DamagedRow => {
                            Some(cp)
                        }
                        Second::AboveTheHead => {
                            let cp = Checkpoint::sign_in(
                                &new.detached_signer(),
                                &ChainRef::of(&t("acme")),
                                99,
                                &"ab".repeat(32),
                                time::OffsetDateTime::now_utc(),
                            );
                            Some(ShippedCheckpoint::new(&cp.unwrap(), None))
                        }
                    };
                    return Some(foreign.clone());
                }
                // The database, once the sink has answered the second time.
                let sql = match second {
                    Second::NoDatabase => Some(hide.clone()),
                    Second::DamagedRow => Some(damage_now("deny", "allow")),
                    _ => None,
                };
                if let Some(sql) = sql {
                    PostgresLeaseStore::open(&config, &Fence::new())
                        .unwrap()
                        .execute_batch(&sql)
                        .unwrap();
                }
                own.lock().unwrap().clone()
            };
            let sink = Sink {
                on_read: Some(Box::new(on_read)),
                ..Sink::default()
            };
            let check = bed.check(sink, required, &[]).holding(true);
            let what = format!("{second:?}, required {required}");
            let out = check.run(When::Takeover);
            match second {
                Second::NoDatabase => bed.admin.execute_batch(&show).unwrap(),
                Second::DamagedRow => {
                    bed.admin.execute_batch(&damage("allow", "deny")).unwrap();
                }
                _ => {}
            }
            let held: Vec<_> = check.take_held().into_keys().collect();
            match second {
                Second::Nothing | Second::Older => {
                    assert_eq!(out, Ok(None), "{what}");
                    assert_eq!(held, [t("acme")], "{what}");
                }
                Second::Same | Second::Newer => {
                    assert_eq!(out, Ok(None), "{what}");
                    assert!(held.is_empty(), "{what}");
                }
                Second::AboveTheHead => {
                    assert!(rollback(&out).contains("tenant `acme`"), "{what}: {out:?}");
                }
                Second::DamagedRow | Second::NoDatabase => {
                    assert!(
                        unavailable(&out).contains("could not be read"),
                        "{what}: {out:?}"
                    );
                }
            }
        }
    }
}

/// At a reconnect the run fails either way, so a tenant whose keys changed during the check is
/// not held for a second read that does not give its newest checkpoint again. The check stays
/// owed, and a run in which the sink answers judges the chain under its new keys. Of the runs
/// in which it still gives no answer, that one counted, [`SILENT_RUNS`] fail without a hold.
/// The next one holds the tenant, where no reference is required. An answer in between starts
/// the count again.
#[test]
fn a_reconnect_does_not_hold_a_tenant_for_a_second_read_with_no_answer() {
    let test = "a_reconnect_does_not_hold_a_tenant_for_a_second_read_with_no_answer";
    let Some(mut bed) = Bed::new(test) else {
        return;
    };
    for name in ["acme", "beta"] {
        bed.key(name);
        bed.write(name, 2);
    }
    for (late, nothing) in [(true, false), (false, false), (false, true)] {
        for required in [true, false] {
            let what = format!("late {late}, nothing {nothing}, required {required}");
            let healed = Arc::new(std::sync::atomic::AtomicBool::new(true));
            // A checkpoint that does not verify, answered once; the keys change as it is.
            let foreign = Arc::new(Mutex::new(None));
            let own = Arc::new(Mutex::new(None));
            let (audit, answers) = (Arc::clone(&bed.audit), Arc::clone(&healed));
            let (first, now) = (Arc::clone(&foreign), Arc::clone(&own));
            let on_read = move |asked: &str| {
                if asked != "acme" {
                    return None;
                }
                let planted = first.lock().unwrap().take();
                if planted.is_some() {
                    audit
                        .chain_set_signer(&t("acme"), Some(issuer().detached_signer()))
                        .unwrap();
                    *now.lock().unwrap() = Some(write(&audit, "acme", 1));
                    answers.store(false, Ordering::Relaxed);
                    return planted;
                }
                let silent = nothing && !answers.load(Ordering::Relaxed);
                now.lock().unwrap().clone().filter(|_| !silent)
            };
            let acme = Some("acme".to_owned());
            let sink = Sink {
                on_read: Some(Box::new(on_read)),
                healed: Arc::clone(&healed),
                hangs: acme.clone().filter(|_| late),
                refuses: acme.filter(|_| !late && !nothing),
                ..Sink::default()
            };
            let check = bed.check(sink, required, &[]).holding(true);
            let to_hold = Arc::new(Mutex::new(BTreeMap::new()));
            let hold = Arc::clone(&to_hold);
            check.hold_at_reconnect(Box::new(move |held| hold.lock().unwrap().extend(held)));
            for held in [false, true] {
                let head = newest(&bed.audit, "acme").checkpoint.seq;
                *foreign.lock().unwrap() = Some(bed.lost("acme", head, "beta"));
                healed.store(true, Ordering::Relaxed);
                // The first ask of a sink that then refuses still answers.
                let out = check.run(When::Reconnect);
                let why = unavailable(&out);
                assert!(
                    why.contains("tenant `acme`: its keys changed"),
                    "{what}: {why}"
                );
                let silent_runs = if nothing { 0 } else { SILENT_RUNS - 1 };
                for _ in 0..silent_runs {
                    let out = check.run(When::Reconnect);
                    assert!(
                        unavailable(&out).contains("tenant `acme`"),
                        "{what}: {out:?}"
                    );
                }
                assert!(to_hold.lock().unwrap().is_empty(), "{what}");
                if held && !nothing {
                    let before = check.facts.1.rollback_unjudged.load(Ordering::Relaxed);
                    let out = check.run(When::Reconnect);
                    assert!(
                        unavailable(&out).contains("tenant `acme`"),
                        "{what}: {out:?}"
                    );
                    let counted = check.facts.1.rollback_unjudged.load(Ordering::Relaxed) - before;
                    assert_eq!(counted, u64::from(!required), "{what}");
                    let why = to_hold.lock().unwrap().get(&t("acme")).cloned();
                    assert_eq!(why.is_some(), !required, "{what}");
                    assert!(why.is_none_or(|w: String| w.contains("gives no answer for it now")));
                    continue;
                }
                healed.store(true, Ordering::Relaxed);
                assert_eq!(check.run(When::Reconnect), Ok(None), "{what}");
                assert!(to_hold.lock().unwrap().is_empty(), "{what}");
            }
        }
    }
}

/// A silent sink never holds the platform chain or the default chain, however many runs of a
/// reconnect it lasts. The run fails for the platform chain once its newest checkpoint did not
/// verify. The default chain is judged as before: the run fails where a reference is
/// required, and else goes by what the database holds.
#[test]
fn a_silent_sink_never_holds_the_platform_chain_or_the_default_chain() {
    let test = "a_silent_sink_never_holds_the_platform_chain_or_the_default_chain";
    let Some(mut bed) = Bed::new(test) else {
        return;
    };
    let platform = TenantId::platform();
    let name = platform.as_str();
    bed.key(name);
    bed.key("beta");
    bed.write(name, 2);
    let healed = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let watch = |check: &FullCheck| {
        check.hold_at_reconnect(Box::new(|held| panic!("held {held:?}")));
    };
    let sink = Sink {
        holds: BTreeMap::from([(name.to_owned(), bed.lost(name, 2, "beta"))]),
        healed: Arc::clone(&healed),
        refuses: Some(name.to_owned()),
        ..Sink::default()
    };
    let check = bed
        .check(sink, false, &[])
        .holding(true)
        .judging_platform(true);
    watch(&check);
    for run in 0..SILENT_RUNS + 3 {
        let out = check.run(When::Reconnect);
        assert!(
            unavailable(&out).contains("does not verify"),
            "{run}: {out:?}"
        );
        // Other keys do not start a wait either.
        bed.audit
            .chain_set_signer(&platform, Some(issuer().detached_signer()))
            .unwrap();
        healed.store(false, Ordering::Relaxed);
    }
    for required in [true, false] {
        let sink = Sink {
            refuses: Some("default".into()),
            healed: Arc::clone(&healed),
            ..Sink::default()
        };
        let check = bed.check(sink, required, &[]).holding(true);
        watch(&check);
        for _ in 0..SILENT_RUNS + 3 {
            let out = check.run(When::Reconnect);
            assert_eq!(out.is_err(), required, "{out:?}");
        }
    }
}

/// A reconnect's run that failed before it could hold the tenant whose checkpoint did not
/// verify: with a silent sink the next run holds it, under the same keys, and the run after
/// that finds the chain with no keys and passes. The node is not kept from renewing.
#[test]
fn a_reconnect_holds_a_tenant_for_what_the_sink_showed_before() {
    let Some(mut bed) = Bed::new("a_reconnect_holds_a_tenant_for_what_the_sink_showed_before")
    else {
        return;
    };
    for name in ["acme", "beta"] {
        bed.key(name);
        bed.write(name, 2);
    }
    let healed = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let sink = Sink {
        holds: BTreeMap::from([("acme".to_owned(), bed.lost("acme", 2, "beta"))]),
        healed: Arc::clone(&healed),
        refuses: Some("acme".into()),
        ..Sink::default()
    };
    let check = bed.check(sink, false, &["acme", "beta"]).holding(true);
    let to_hold = Arc::new(Mutex::new(Vec::new()));
    let (hold, audit) = (Arc::clone(&to_hold), Arc::clone(&bed.audit));
    check.hold_at_reconnect(Box::new(move |held| {
        for t in held.keys() {
            crate::state::close_chain_on(&*audit, t.as_str());
        }
        hold.lock().unwrap().extend(held.into_keys());
    }));
    let away = |from: &str, to: &str| {
        let sql = format!(
            "ALTER TABLE {0}.tenant_audit_anchors{from} RENAME TO tenant_audit_anchors{to}",
            bed.config.schema
        );
        bed.admin.execute_batch(&sql).unwrap();
    };
    away("", "_away");
    let out = check.run(When::Reconnect);
    away("_away", "");
    assert!(unavailable(&out).contains("could not be read"), "{out:?}");
    assert!(to_hold.lock().unwrap().is_empty());

    healed.store(false, Ordering::Relaxed);
    let out = check.run(When::Reconnect);
    assert!(unavailable(&out).contains("does not verify"), "{out:?}");
    assert_eq!(*to_hold.lock().unwrap(), [t("acme")]);
    assert_eq!(check.run(When::Reconnect), Ok(None));
}

/// The second read of a tenant whose keys changed gives a checkpoint that does not verify
/// under the new keys either. At or above the first one it is what the sink holds of the
/// chain, and a reconnect holds the tenant for it. Below it, it says nothing of the first, so
/// the run fails and holds nothing.
#[test]
fn a_second_checkpoint_that_does_not_verify_counts_only_at_or_above_the_first() {
    let test = "a_second_checkpoint_that_does_not_verify_counts_only_at_or_above_the_first";
    let Some(mut bed) = Bed::new(test) else {
        return;
    };
    for name in ["acme", "beta"] {
        bed.key(name);
        bed.write(name, 4);
    }
    for (second, holds) in [(2, false), (3, true), (4, true)] {
        // The last one first.
        let answers = Mutex::new(vec![
            bed.lost("acme", second, "beta"),
            bed.lost("acme", 3, "beta"),
        ]);
        let audit = Arc::clone(&bed.audit);
        let sink = Sink {
            on_read: Some(Box::new(move |asked: &str| {
                if asked != "acme" {
                    return None;
                }
                audit
                    .chain_set_signer(&t("acme"), Some(issuer().detached_signer()))
                    .unwrap();
                answers.lock().unwrap().pop()
            })),
            ..Sink::default()
        };
        let check = bed.check(sink, false, &[]).holding(true);
        let to_hold = Arc::new(Mutex::new(Vec::new()));
        let hold = Arc::clone(&to_hold);
        check.hold_at_reconnect(Box::new(move |held| {
            hold.lock().unwrap().extend(held.into_keys());
        }));
        let out = check.run(When::Reconnect);
        let why = unavailable(&out);
        if holds {
            assert!(why.contains("does not verify"), "{second}: {why}");
            assert_eq!(*to_hold.lock().unwrap(), [t("acme")], "{second}");
        } else {
            assert!(why.contains("its keys changed"), "{second}: {why}");
            assert!(to_hold.lock().unwrap().is_empty(), "{second}");
        }
    }
}

/// A chain that the database does not hold, though it records a delivery of its checkpoint: the
/// database lost it, whatever the sink says, with a key of the chain or none. A chain born with
/// a delivery after the chains were listed is there, and is judged.
#[test]
fn a_delivery_of_a_chain_that_is_not_there_is_a_rollback() {
    let test = "a_delivery_of_a_chain_that_is_not_there_is_a_rollback";
    let Some(mut bed) = Bed::new(test) else {
        return;
    };
    bed.key("cobra");
    let sent = bed.lost("cobra", 3, "cobra");
    deliver_unchecked(&bed.audit, &bed.config, "cobra", &sent);
    for required in [true, false] {
        for (silent, key) in [(false, true), (true, true), (false, false)] {
            if !key {
                crate::state::close_chain_on(&*bed.audit, "cobra");
            }
            let sink = Sink {
                refuses: silent.then(|| "cobra".into()),
                ..Sink::default()
            };
            let check = bed.check(sink, required, &["cobra"]).holding(true);
            let out = check.run(When::Takeover);
            let why = rollback(&out);
            assert!(
                why.contains("tenant `cobra`") && why.contains("records a delivery"),
                "{why}"
            );
            if key {
                let out = check.judge_tenant(&t("cobra"), &uncapped(&bed.keys["cobra"]));
                assert!(rollback(&out.map(|()| None)).contains("records a delivery"));
            }
            bed.key("cobra");
        }
        let sent = bed.lost("cobra", 4, "cobra");
        deliver_unchecked(&bed.audit, &bed.config, "cobra", &sent);
    }

    bed.key("delta");
    let sink = Sink {
        refuses: Some("delta".into()),
        ..Sink::default()
    };
    let check = bed.check(sink, true, &["delta"]).judging_platform(true);
    let audit = Arc::clone(&bed.audit);
    let born = move || {
        let cp = write(&audit, "delta", 1);
        deliver(&audit, "delta", &cp);
    };
    bed.admin
        .execute_batch(
            "ALTER TABLE checkpoint_deliveries DISABLE TRIGGER USER; \
             DELETE FROM checkpoint_deliveries; \
             ALTER TABLE checkpoint_deliveries ENABLE TRIGGER USER",
        )
        .unwrap();
    assert!(check.after_platform_read.set(Box::new(born)).is_ok());
    let out = check.run(When::Start);
    let why = unavailable(&out);
    assert!(
        why.contains("tenant `delta`") && why.contains("could not be read"),
        "{why}"
    );
}

/// The platform chain that the database does not hold, on a node with its key, beside a sink
/// that gives no answer for it: as a registered tenant's, the run fails where a reference is
/// required and else goes on.
#[test]
fn a_platform_chain_not_in_the_database_ends_by_the_same_rule() {
    let test = "a_platform_chain_not_in_the_database_ends_by_the_same_rule";
    let Some(mut bed) = Bed::new(test) else {
        return;
    };
    bed.key("platform");
    for (late, required) in [(true, true), (true, false), (false, true), (false, false)] {
        let platform = Some("platform".to_owned());
        let sink = Sink {
            hangs: platform.clone().filter(|_| late),
            refuses: platform.filter(|_| !late),
            ..Sink::default()
        };
        let check = bed.check(sink, required, &[]).judging_platform(true);
        let out = check.run(When::Start);
        if required {
            assert!(unavailable(&out).contains("tenant `platform`"), "{out:?}");
        } else {
            assert_eq!(out, Ok(None), "late {late}");
        }
    }
}

/// The sink's newest checkpoint of the platform chain does not verify under the keys the node
/// holds, and the platform key is read again. Only a checkpoint that verifies under the keys
/// read then, and that the database holds, passes, also where no reference is required: no
/// answer, or a sink that holds nothing or only an older checkpoint now, is no pass. A rollback
/// the second read finds is one. Nothing is put in force, and the sink is not asked again
/// without other keys.
#[test]
fn the_platform_chain_is_judged_again_under_the_keys_read_again() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Then {
        Late,
        Refused,
        Nothing,
        Older,
        Held,
        Above,
        DeliveredAbove,
        SameKeys,
        Unreadable,
        KeysOfAnother,
    }
    let test = "the_platform_chain_is_judged_again_under_the_keys_read_again";
    for required in [true, false] {
        // A database for each: a delivery recorded above the head stays.
        for then in [
            Then::Late,
            Then::Refused,
            Then::Nothing,
            Then::Older,
            Then::Held,
            Then::Above,
            Then::DeliveredAbove,
            Then::SameKeys,
            Then::Unreadable,
            Then::KeysOfAnother,
        ] {
            let what = format!("{then:?}, required {required}");
            let Some(mut bed) = Bed::new(test) else {
                return;
            };
            // The chain is signed by `platform`, then this handle is given an older key: the
            // node that waited while another rotated it. `new` is the key of the files.
            bed.key("platform");
            let older = bed.write("platform", 2);
            let held_by_db = bed.write("platform", 2);
            bed.key("other");
            let above = bed.lost("platform", 9, "platform");
            let new = uncapped(&bed.keys["platform"]);
            let another = uncapped(&bed.keys["other"]);
            let old = issuer();
            let platform = TenantId::platform();
            bed.audit
                .chain_set_signer(&platform, Some(old.detached_signer()))
                .unwrap();
            bed.audit
                .chain_apply_trust(
                    &platform,
                    attenuo_audit::CheckpointTrust::of_keys(&uncapped(&old)),
                )
                .unwrap();

            let first = Arc::new(std::sync::atomic::AtomicBool::new(true));
            let healed = Arc::clone(&first);
            let (audit, config) = (Arc::clone(&bed.audit), bed.config.clone());
            let (now, high) = (held_by_db.clone(), above.clone());
            let on_read = move |asked: &str| {
                if asked != "platform" {
                    return None;
                }
                if first.swap(false, Ordering::Relaxed) {
                    return Some(now.clone());
                }
                match then {
                    Then::Nothing => None,
                    Then::Older => Some(older.clone()),
                    Then::Above => Some(high.clone()),
                    Then::DeliveredAbove => {
                        deliver_unchecked(&audit, &config, "platform", &high);
                        Some(now.clone())
                    }
                    _ => Some(now.clone()),
                }
            };
            let name = Some("platform".to_owned());
            let sink = Sink {
                on_read: Some(Box::new(on_read)),
                healed,
                hangs: name.clone().filter(|_| then == Then::Late),
                refuses: name.filter(|_| then == Then::Refused),
                ..Sink::default()
            };
            let calls = Arc::clone(&sink.calls);
            let check = bed.check(sink, required, &[]).judging_platform(true);
            let read = uncapped(&old);
            check.read_platform_key_again_with(Box::new(move |when| {
                assert_eq!(when, When::Takeover);
                match then {
                    Then::SameKeys => Ok(read.clone()),
                    Then::Unreadable => Err("the file is gone".to_owned()),
                    Then::KeysOfAnother => Ok(another.clone()),
                    _ => Ok(new.clone()),
                }
            }));
            let out = check.run(When::Takeover);
            match then {
                Then::Held => assert_eq!(out, Ok(None), "{what}"),
                Then::Above | Then::DeliveredAbove => {
                    assert!(rollback(&out).contains("`platform`"), "{what}: {out:?}");
                }
                Then::SameKeys => assert!(unavailable(&out).contains("is the same"), "{out:?}"),
                Then::Unreadable => {
                    assert!(unavailable(&out).contains("the file is gone"), "{out:?}");
                }
                Then::Older | Then::KeysOfAnother => {
                    let why = unavailable(&out);
                    assert!(why.contains("was read again"), "{what}: {why}");
                }
                Then::Late | Then::Refused | Then::Nothing => {
                    unavailable(&out);
                }
            }
            let times = match then {
                Then::SameKeys | Then::Unreadable => 1,
                _ => 2,
            };
            assert_eq!(calls.lock().unwrap().len(), times, "{what}");
            let trust = bed.audit.chain_trust(&platform);
            assert_eq!(trust.kids().collect::<Vec<_>>(), [old.key_id()], "{what}");
        }
    }
}

/// A checkpoint of the chain of `name` at `seq` that no database holds, signed by `by`.
fn signed_at(name: &str, seq: u64, by: &Issuer) -> ShippedCheckpoint {
    let hash = "ab".repeat(32);
    let now = time::OffsetDateTime::now_utc();
    let (signer, chain) = (by.detached_signer(), ChainRef::of(&t(name)));
    let cp = Checkpoint::sign_in(&signer, &chain, seq, &hash, now).unwrap();
    ShippedCheckpoint::new(&cp, None)
}

/// A key that a keys reload dropped, trusted up to its ceiling: a checkpoint in the sink that it
/// signed at or below that ceiling is still the reference, so a leader whose lease's connection
/// is opened again before the new key signed goes on. One above the ceiling is not. One the
/// database does not hold is no proof of a loss, since whoever holds the dropped key can make
/// it: the check could not be made. What the database shows by itself stays a rollback.
#[test]
fn a_dropped_issuer_key_vouches_up_to_its_ceiling() {
    let Some(bed) = Bed::new("a_dropped_issuer_key_vouches_up_to_its_ceiling") else {
        return;
    };
    let head = bed.write("default", 4);
    bed.delivered("default", &head);
    let new = issuer();
    AuditLog::set_checkpoint_signer(&*bed.audit, new.detached_signer()).unwrap();
    let plan = AuditLog::plan_checkpoint_trust(&*bed.audit, &uncapped(&new)).unwrap();
    AuditLog::apply_checkpoint_trust(&*bed.audit, plan);
    let trust = AuditLog::checkpoint_trust(&*bed.audit);
    assert_eq!(trust.kids().count(), 2);
    assert_eq!(trust.uncapped_keys().kids().count(), 1);

    let run = |cp: &ShippedCheckpoint, required| {
        let sink = Sink {
            holds: BTreeMap::from([("default".to_owned(), cp.clone())]),
            ..Sink::default()
        };
        bed.check(sink, required, &[]).run(When::Reconnect)
    };
    for required in [true, false] {
        assert_eq!(run(&head, required), Ok(Some(4)));
        let above = signed_at("default", 5, &bed.platform);
        assert!(unavailable(&run(&above, required)).contains("does not verify"));
        let another_row = signed_at("default", 4, &bed.platform);
        let out = run(&another_row, required);
        assert!(unavailable(&out).contains("dropped"), "{out:?}");
        // The new key's word is proof.
        rollback(&run(&signed_at("default", 9, &new), required));
    }
    deliver_unchecked(
        &bed.audit,
        &bed.config,
        "default",
        &signed_at("default", 9, &new),
    );
    rollback(&run(&head, false));
}

/// A node that still holds the `[issuer]` key of its start, on a database whose default chain
/// and delivery rows are signed with a newer one: they are judged under the keys read again,
/// the delivery rows of the other chains too, and none is put in force. Without keys that
/// verify what the sink showed, the outcome is that of the keys the node holds, and where no
/// reference is required no better than what the keys read again vouch for.
#[test]
fn the_default_chain_is_judged_again_under_the_issuer_keys_read_again() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Then {
        Held,
        ManyDeliveries,
        Above,
        TenantDeliveredAbove,
        NewestDeliveryOnly,
        Older,
        OlderNoneDelivered,
        OlderAndLost,
        NothingNoneDelivered,
        SilentNoneDelivered,
        SameKeys,
        Unreadable,
        KeysOfAnother,
        NotSet,
    }
    let test = "the_default_chain_is_judged_again_under_the_issuer_keys_read_again";
    for required in [true, false] {
        for then in [
            Then::Held,
            Then::ManyDeliveries,
            Then::Above,
            Then::TenantDeliveredAbove,
            Then::NewestDeliveryOnly,
            Then::Older,
            Then::OlderNoneDelivered,
            Then::OlderAndLost,
            Then::NothingNoneDelivered,
            Then::SilentNoneDelivered,
            Then::SameKeys,
            Then::Unreadable,
            Then::KeysOfAnother,
            Then::NotSet,
        ] {
            let what = format!("{then:?}, required {required}");
            let Some(mut bed) = Bed::new(test) else {
                return;
            };
            bed.key("acme");
            let old = issuer();
            // In one case the key the other node holds signed the older checkpoint.
            if then == Then::NewestDeliveryOnly {
                AuditLog::set_checkpoint_signer(&*bed.audit, old.detached_signer()).unwrap();
            }
            let older = bed.write("default", 2);
            AuditLog::set_checkpoint_signer(&*bed.audit, bed.platform.detached_signer()).unwrap();
            let head = bed.write("default", 2);
            let tenants = bed.write("acme", 2);
            let lost = signed_at("default", 90, &bed.platform);
            let further = signed_at("default", 95, &bed.platform);
            let none_delivered = matches!(
                then,
                Then::OlderNoneDelivered
                    | Then::OlderAndLost
                    | Then::NothingNoneDelivered
                    | Then::SilentNoneDelivered
            );
            if !none_delivered {
                bed.delivered("default", &head);
            }
            match then {
                // More rows of the newer key than a read looks at.
                Then::ManyDeliveries => bed
                    .admin
                    .execute_batch(
                        "ALTER TABLE checkpoint_deliveries DISABLE TRIGGER USER; \
                         INSERT INTO checkpoint_deliveries (kind, seq, digest, sink, epoch, \
                             node_id, kid, signature, delivered_at) \
                         SELECT 'checkpoint', 0, repeat('a', 64), 'sink-a', 1, 'a', 'k', \
                             'b-' || s, now() FROM generate_series(1, 256) s; \
                         ALTER TABLE checkpoint_deliveries ENABLE TRIGGER USER;",
                    )
                    .unwrap(),
                Then::TenantDeliveredAbove => {
                    let lost = signed_at("acme", 90, &bed.keys["acme"]);
                    deliver_unchecked(&bed.audit, &bed.config, "acme", &lost);
                }
                _ => {}
            }

            // The other node: its start read the older key.
            let node = PostgresAudit::open(&bed.config, &Fence::new())
                .unwrap()
                .with_checkpointing(old.detached_signer(), 4)
                .with_delivery_sink("sink-a");
            node.chains_require_own_keys();
            let acme = attenuo_audit::CheckpointTrust::of_keys(&uncapped(&bed.keys["acme"]));
            node.chain_apply_trust(&t("acme"), acme).unwrap();
            let node = Arc::new(node);
            let first = std::sync::atomic::AtomicBool::new(true);
            let answers = Arc::new(std::sync::atomic::AtomicBool::new(true));
            let healed = Arc::clone(&answers);
            let on_read = move |asked: &str| match asked {
                "default" if first.swap(false, Ordering::Relaxed) => Some(match then {
                    Then::Above => lost.clone(),
                    Then::OlderAndLost => further.clone(),
                    Then::NewestDeliveryOnly => older.clone(),
                    _ => head.clone(),
                }),
                "default" if then == Then::NothingNoneDelivered => None,
                "default" if then == Then::SilentNoneDelivered => {
                    healed.store(false, Ordering::Relaxed);
                    None
                }
                "default" => Some(match then {
                    Then::OlderAndLost => lost.clone(),
                    Then::Above => lost.clone(),
                    Then::NewestDeliveryOnly | Then::Older | Then::OlderNoneDelivered => {
                        older.clone()
                    }
                    _ => head.clone(),
                }),
                _ => Some(tenants.clone()),
            };
            let sink = Sink {
                on_read: Some(Box::new(on_read)),
                healed: answers,
                refuses: Some("default".into()),
                ..Sink::default()
            };
            let asked = Arc::clone(&sink.asked);
            let check = FullCheck::new(
                Arc::clone(&node),
                Some(Box::new(sink)),
                required,
                SharedFacts::default(),
                vec![],
            );
            let (new, held) = (uncapped(&bed.platform), uncapped(&old));
            let another = uncapped(&issuer());
            if then != Then::NotSet {
                check.read_issuer_keys_again_with(Box::new(move |when| {
                    assert_eq!(when, When::Reconnect);
                    match then {
                        Then::SameKeys => Ok(held.clone()),
                        Then::Unreadable => Err("the file is gone".to_owned()),
                        Then::KeysOfAnother => Ok(another.clone()),
                        _ => Ok(new.clone()),
                    }
                }));
            }
            let out = check.run(When::Reconnect);
            match then {
                Then::Held | Then::ManyDeliveries => {
                    assert_eq!(out, Ok(Some(4)), "{what}");
                }
                Then::Above | Then::OlderAndLost => {
                    rollback(&out);
                }
                Then::TenantDeliveredAbove => {
                    assert!(rollback(&out).contains("`acme`"), "{what}: {out:?}");
                }
                // The keys read again vouch for a delivery the sink's answer is behind. In the
                // first, the checkpoint in the sink verifies under the key the node holds.
                Then::NewestDeliveryOnly | Then::Older => {
                    let why = unavailable(&out);
                    assert!(why.contains("as they are kept now"), "{what}: {why}");
                }
                _ if !required => assert_eq!(out, Ok(None), "{what}"),
                Then::SameKeys => assert!(
                    unavailable(&out).contains("are the ones it holds"),
                    "{out:?}"
                ),
                Then::Unreadable => {
                    assert!(unavailable(&out).contains("the file is gone"), "{out:?}");
                }
                Then::KeysOfAnother
                | Then::OlderNoneDelivered
                | Then::NothingNoneDelivered
                | Then::SilentNoneDelivered => {
                    let why = unavailable(&out);
                    assert!(why.contains("as they are kept now"), "{what}: {why}");
                }
                Then::NotSet => {
                    unavailable(&out);
                }
            }
            let times = match then {
                Then::SameKeys | Then::Unreadable | Then::NotSet => 1,
                _ => 2,
            };
            assert_eq!(asked.lock().unwrap()["default"].len(), times, "{what}");
            let trust = attenuo_audit::AuditLog::checkpoint_trust(&*node);
            assert_eq!(trust.kids().collect::<Vec<_>>(), [old.key_id()], "{what}");
        }
    }
}

/// What the keys the node holds show of the default chain, and of the tenants' chains, is not
/// lost to the keys read again. The node holds an older key and the key in force. The config
/// lists only the older key, which signed an older delivery, or a key that signed nothing. For
/// the tenants' chains it lists the key in force only, or the key in force and a third one that
/// the node does not hold. A row that no key signed has the keys read.
#[test]
fn the_issuer_keys_read_again_take_away_nothing_that_the_keys_held_show() {
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Then {
        Whole,
        NothingInTheSink,
        DeliveredAbove,
        DeliveredAboveAndUnverified,
        Lost,
        TenantDeliveredByAKeyLeftOut,
        TenantDeliveredByAThirdKey,
    }
    let test = "the_issuer_keys_read_again_take_away_nothing_that_the_keys_held_show";
    for required in [true, false] {
        for then in [
            Then::Whole,
            Then::NothingInTheSink,
            Then::DeliveredAbove,
            Then::DeliveredAboveAndUnverified,
            Then::Lost,
            Then::TenantDeliveredByAKeyLeftOut,
            Then::TenantDeliveredByAThirdKey,
        ] {
            let what = format!("{then:?}, required {required}");
            let Some(mut bed) = Bed::new(test) else {
                return;
            };
            bed.key("acme");
            let (older, third) = (issuer(), issuer());
            let sign_with = |key: &Issuer| {
                AuditLog::set_checkpoint_signer(&*bed.audit, key.detached_signer()).unwrap();
            };
            sign_with(&older);
            let first = bed.write("default", 2);
            assert_eq!(first.checkpoint.kid, older.key_id());
            bed.delivered("default", &first);
            sign_with(&bed.platform);
            let head = bed.write("default", 2);
            assert_eq!(head.checkpoint.kid, bed.platform.key_id());
            bed.delivered("default", &head);
            let acme = bed.write("acme", 2);
            if matches!(
                then,
                Then::DeliveredAbove | Then::DeliveredAboveAndUnverified
            ) {
                let lost = signed_at("default", 9, &bed.platform);
                deliver_unchecked(&bed.audit, &bed.config, "default", &lost);
            }
            let by = match then {
                Then::TenantDeliveredByAKeyLeftOut => Some(&older),
                Then::TenantDeliveredByAThirdKey => Some(&third),
                _ => None,
            };
            if let Some(by) = by {
                sign_with(by);
                let lost = signed_at("acme", 90, &bed.keys["acme"]);
                deliver_unchecked(&bed.audit, &bed.config, "acme", &lost);
                sign_with(&bed.platform);
            }
            let held = match then {
                Then::TenantDeliveredByAThirdKey => uncapped(&bed.platform),
                _ => uncapped_both(&bed.platform, &older),
            };
            let held = attenuo_audit::CheckpointTrust::of_keys(&held);
            AuditLog::apply_checkpoint_trust(&*bed.audit, held);
            bed.admin
                .execute_batch(
                    "ALTER TABLE checkpoint_deliveries DISABLE TRIGGER USER; \
                     INSERT INTO checkpoint_deliveries (kind, seq, digest, sink, epoch, \
                         node_id, kid, signature, delivered_at) \
                     VALUES ('checkpoint', 10, repeat('a', 64), 'sink-a', 1, 'a', 'k', 'b', now()); \
                     ALTER TABLE checkpoint_deliveries ENABLE TRIGGER USER;",
                )
                .unwrap();
            let mut holds = BTreeMap::from([("acme".to_owned(), acme)]);
            match then {
                Then::NothingInTheSink | Then::DeliveredAbove => {}
                // By a key that neither the node nor the config has.
                Then::DeliveredAboveAndUnverified => {
                    let unknown = signed_at("default", 4, &third);
                    holds.insert("default".to_owned(), unknown);
                }
                Then::Lost => {
                    let lost = signed_at("default", 9, &bed.platform);
                    holds.insert("default".to_owned(), lost);
                }
                _ => {
                    holds.insert("default".to_owned(), head);
                }
            }
            let sink = Sink {
                holds,
                // With no answer, only the database is left.
                refuses: (then == Then::DeliveredAbove).then(|| "default".to_owned()),
                ..Sink::default()
            };
            let asked = Arc::clone(&sink.asked);
            let check = bed.check(sink, required, &[]);
            let listed = match then {
                Then::TenantDeliveredByAKeyLeftOut => uncapped(&bed.platform),
                Then::TenantDeliveredByAThirdKey => uncapped_both(&bed.platform, &third),
                Then::NothingInTheSink => uncapped(&third),
                _ => uncapped(&older),
            };
            check.read_issuer_keys_again_with(Box::new(move |_| Ok(listed.clone())));
            let out = check.run(When::Reconnect);
            match then {
                Then::Whole => assert_eq!(out, Ok(Some(4)), "{what}"),
                Then::NothingInTheSink => {
                    unavailable(&out);
                }
                Then::DeliveredAbove | Then::DeliveredAboveAndUnverified | Then::Lost => {
                    assert!(!rollback(&out).contains("`acme`"), "{what}: {out:?}");
                }
                Then::TenantDeliveredByAKeyLeftOut | Then::TenantDeliveredByAThirdKey => {
                    assert!(rollback(&out).contains("`acme`"), "{what}: {out:?}");
                }
            }
            let times = match then {
                Then::DeliveredAbove | Then::DeliveredAboveAndUnverified | Then::Lost => 1,
                _ => 2,
            };
            assert_eq!(asked.lock().unwrap()["default"].len(), times, "{what}");
        }
    }
}

/// A key that a reload dropped and a later one took back: a node that still has it under its
/// ceiling reads the keys again, and judges what the key signed above the ceiling under them.
/// At a start, which reads no keys again, the ceilings the database has are used: a checkpoint
/// of a dropped key at or below its own is the reference.
#[test]
fn the_ceiling_of_an_issuer_key_is_read_again_too() {
    let Some(bed) = Bed::new("the_ceiling_of_an_issuer_key_is_read_again_too") else {
        return;
    };
    let head = bed.write("default", 4);
    bed.delivered("default", &head);
    let new = issuer();
    let node = |key: &Issuer| {
        Arc::new(
            PostgresAudit::open(&bed.config, &Fence::new())
                .unwrap()
                .with_checkpointing(key.detached_signer(), 4)
                .with_delivery_sink("sink-a"),
        )
    };
    let check = |audit: &Arc<PostgresAudit>, cp: &ShippedCheckpoint| {
        let sink = Sink {
            holds: BTreeMap::from([("default".to_owned(), cp.clone())]),
            ..Sink::default()
        };
        let facts = SharedFacts::default();
        FullCheck::new(Arc::clone(audit), Some(Box::new(sink)), true, facts, vec![])
    };

    // The leader drops the key. Its ceiling is stored, signed by the new one.
    AuditLog::set_checkpoint_signer(&*bed.audit, new.detached_signer()).unwrap();
    let plan = AuditLog::plan_checkpoint_trust(&*bed.audit, &uncapped(&new)).unwrap();
    let started = node(&new);
    let out = check(&started, &head).run(When::Start);
    assert!(unavailable(&out).contains("does not verify"), "{out:?}");
    // The node that writes from here on.
    bed.admin
        .execute_batch("UPDATE cluster_lease SET lease_until = '-infinity'")
        .unwrap();
    let fence = lead_for_tests(&bed.config).unwrap();
    let cluster = attenuo_audit::ClusterStore::open(&bed.config, &fence, "a").unwrap();
    for (kid, key, ceiling) in plan.ceilings() {
        cluster
            .record_key_ceiling(kid, key, ceiling, &new.detached_signer())
            .unwrap();
    }
    AuditLog::apply_checkpoint_trust(&*bed.audit, plan);
    assert_eq!(check(&started, &head).run(When::Start), Ok(Some(4)));

    // The key is taken back on another node, and signs above the ceiling this one has of it.
    let taken_back = bed.platform.detached_signer();
    let other = PostgresAudit::open(&bed.config, &fence)
        .unwrap()
        .with_checkpointing(taken_back, 4)
        .with_delivery_sink("sink-a");
    let above = write(&other, "default", 4);
    assert_eq!(above.checkpoint.kid, bed.platform.key_id());
    let held = AuditLog::checkpoint_trust(&*bed.audit);
    assert_eq!(held.ceilings().count(), 1);
    let check = check(&bed.audit, &above);
    let keys = uncapped_both(&bed.platform, &new);
    check.read_issuer_keys_again_with(Box::new(move |_| Ok(keys.clone())));
    let seq = above.checkpoint.seq;
    assert_eq!(check.run(When::Reconnect), Ok(Some(seq)));
}

/// The platform chain is judged in its place by name among the tenants' chains, a page of the
/// tenants before it first, and what the database holds of it is checked even where the sink's
/// answer does not verify, as for a tenant judged before its keys go in force.
#[test]
fn the_platform_chain_is_judged_in_its_place_by_name() {
    let Some(mut bed) = Bed::new("the_platform_chain_is_judged_in_its_place_by_name") else {
        return;
    };
    for name in ["acme", "platform", "zeta"] {
        bed.key(name);
        bed.write(name, 2);
    }
    let run = |bed: &Bed, holds: &[(&str, ShippedCheckpoint)]| {
        let sink = Sink {
            holds: holds
                .iter()
                .map(|(n, cp)| ((*n).to_owned(), cp.clone()))
                .collect(),
            ..Sink::default()
        };
        bed.check(sink, false, &[])
            .judging_platform(true)
            .holding(true)
            .run(When::Takeover)
    };
    assert_eq!(run(&bed, &[]), Ok(None));
    let lost = |name: &'static str| (name, bed.lost(name, 9, name));
    let out = run(&bed, &[lost("acme"), lost("platform"), lost("zeta")]);
    assert!(rollback(&out).contains("tenant `acme`"), "{out:?}");
    let out = run(&bed, &[lost("platform"), lost("zeta")]);
    assert!(rollback(&out).contains("tenant `platform`"), "{out:?}");
    // It is never held: a checkpoint its key does not verify fails the run.
    let planted = |name: &'static str| (name, bed.lost(name, 2, "acme"));
    let out = run(&bed, &[planted("platform")]);
    assert!(unavailable(&out).contains("does not verify"), "{out:?}");

    // A delivery above the head, beside an answer that does not verify.
    for name in ["platform", "zeta"] {
        let above = bed.lost(name, 9, name);
        deliver_unchecked(&bed.audit, &bed.config, name, &above);
    }
    let out = run(&bed, &[planted("platform"), planted("zeta")]);
    assert!(rollback(&out).contains("tenant `platform`"), "{out:?}");
    let sink = Sink {
        holds: BTreeMap::from([("zeta".to_owned(), planted("zeta").1)]),
        ..Sink::default()
    };
    let check = bed.check(sink, false, &[]);
    let out = check.judge_tenant(&t("zeta"), &uncapped(&bed.keys["zeta"]));
    assert!(
        matches!(&out, Err(RollbackVerdict::Rollback(w)) if w.contains("seq 9")),
        "{out:?}"
    );

    // The same of a chain the node holds no key of: it is not judged by the sink, but still
    // held to what the database records.
    let Some(mut bed) = Bed::new("the_platform_chain_is_judged_in_its_place_by_name") else {
        return;
    };
    bed.key("acme");
    bed.audit.chain_append(&t("bare"), record(), PLAIN).unwrap();
    let run = |bed: &Bed| bed.check(Sink::default(), false, &[]).run(When::Takeover);
    assert_eq!(run(&bed), Ok(None));
    let above = bed.lost("bare", 9, "acme");
    deliver_unchecked(&bed.audit, &bed.config, "bare", &above);
    let out = run(&bed);
    assert!(rollback(&out).contains("tenant `bare`"), "{out:?}");
}

/// A read for a whole page that fails says nothing of any chain of it: the run is unavailable,
/// with a reference required or not, and so is each tenant asked for.
#[test]
fn a_page_that_cannot_be_read_passes_no_chain() {
    let Some(mut bed) = Bed::new("a_page_that_cannot_be_read_passes_no_chain") else {
        return;
    };
    for name in ["acme", "beta"] {
        bed.key(name);
        bed.write(name, 2);
    }
    for table in ["checkpoint_deliveries", "tenant_audit_anchors"] {
        let rename = |from: &str, to: &str| {
            bed.admin
                .execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))
                .unwrap();
        };
        let check = bed.check(Sink::default(), false, &[]).holding(true);
        let due = ["acme", "beta"].map(|n| (t(n), uncapped(&bed.keys[n])));
        assert_eq!(check.run(When::Takeover), Ok(None));
        rename(table, "away");
        let run = check.run(When::Takeover);
        let each = check.judge_tenants(due.to_vec());
        rename("away", table);
        assert!(unavailable(&run).contains("could not be read"), "{run:?}");
        assert!(check.take_held().is_empty());
        for out in each {
            assert!(
                matches!(out, Err(RollbackVerdict::Unavailable(_))),
                "{out:?}"
            );
        }
    }

    // More deliveries that do not verify than a read passes over, of a tenant's chain that the
    // database holds no record of: what is on record cannot be told, so the chain is not passed
    // as never born.
    let check = bed.check(Sink::default(), false, &["cobra"]);
    assert_eq!(check.run(When::Takeover), Ok(None));
    bed.key("cobra");
    let sent = bed.lost("cobra", 3, "cobra");
    deliver_unchecked(&bed.audit, &bed.config, "cobra", &sent);
    bed.admin
        .execute_batch(
            "ALTER TABLE checkpoint_deliveries DISABLE TRIGGER USER; \
             INSERT INTO checkpoint_deliveries (kind, seq, digest, sink, epoch, node_id, kid, \
                 signature, delivered_at, chain) \
             SELECT kind, 3 + g, digest, sink, epoch, node_id, kid, signature, delivered_at, \
                 chain FROM checkpoint_deliveries, generate_series(1, 256) g \
             WHERE chain = 'cobra'; \
             ALTER TABLE checkpoint_deliveries ENABLE TRIGGER USER",
        )
        .unwrap();
    let out = check.run(When::Takeover);
    let why = unavailable(&out);
    assert!(
        why.contains("tenant `cobra`") && why.contains("deliveries could not be read"),
        "{why}"
    );
}

/// What `f` answers, and the lines it logs.
fn logged<T>(f: impl FnOnce() -> T) -> (T, String) {
    let lines = crate::tenancy::routes::routes_tests::proxy_tests::Logged::default();
    let out = tracing::subscriber::with_default(lines.subscriber(), f);
    (out, lines.lines("").join("\n"))
}

/// Where no reference is required, a default chain whose newest checkpoint in the sink does not
/// verify is checked by the database alone, and the log says so; where one is, the run fails.
#[test]
fn a_default_chain_that_does_not_verify_in_the_sink_is_logged() {
    let test = "a_default_chain_that_does_not_verify_in_the_sink_is_logged";
    let Some(mut bed) = Bed::new(test) else {
        return;
    };
    bed.key("beta");
    bed.write("default", 2);
    let foreign = bed.lost("default", 2, "beta");
    let run = |holds: Option<ShippedCheckpoint>, required: bool| {
        let sink = Sink {
            holds: holds
                .map(|cp| ("default".to_owned(), cp))
                .into_iter()
                .collect(),
            ..Sink::default()
        };
        let (out, said) = logged(|| bed.check(sink, required, &[]).run(When::Start));
        let line = "checked by what the database holds alone";
        (out, said.matches(line).count() == 1)
    };
    assert_eq!(run(Some(foreign.clone()), false), (Ok(None), true));
    assert_eq!(run(None, false), (Ok(None), false));
    let (out, _) = run(Some(foreign), true);
    assert!(unavailable(&out).contains("does not verify"), "{out:?}");
}

/// The same for the platform chain, on a node with its key and on one with none.
#[test]
fn a_delivery_of_a_platform_chain_that_is_not_there_is_a_rollback() {
    let test = "a_delivery_of_a_platform_chain_that_is_not_there_is_a_rollback";
    let Some(mut bed) = Bed::new(test) else {
        return;
    };
    let platform = TenantId::platform();
    bed.key(platform.as_str());
    let sent = bed.lost(platform.as_str(), 3, platform.as_str());
    deliver_unchecked(&bed.audit, &bed.config, platform.as_str(), &sent);
    for key in [true, false] {
        if !key {
            without_platform_key(&bed.audit);
        }
        for required in [true, false] {
            let check = bed.check(Sink::default(), required, &[]);
            assert_eq!(check.trust_for(&platform).uncapped_keys().is_empty(), !key);
            let out = check.judging_platform(true).run(When::Takeover);
            assert!(
                rollback(&out).contains("records a delivery"),
                "key {key}: {out:?}"
            );
        }
    }
}

/// The same on a node with no platform key, when another node starts the chain and records a
/// delivery of it during the check: no rollback, but the run fails, for want of a key.
#[test]
fn a_platform_chain_born_during_the_check_is_no_rollback() {
    let Some(mut bed) = Bed::new("a_platform_chain_born_during_the_check_is_no_rollback") else {
        return;
    };
    let platform = TenantId::platform();
    bed.key(platform.as_str());
    let signer = bed.keys[platform.as_str()].detached_signer();
    without_platform_key(&bed.audit);
    let check = bed.check(Sink::default(), true, &[]).judging_platform(true);
    let audit = Arc::clone(&bed.audit);
    let hook = check.after_platform_read.set(Box::new(move || {
        let platform = TenantId::platform();
        audit
            .chain_set_signer(&platform, Some(signer.clone()))
            .unwrap();
        let sent = write(&audit, platform.as_str(), 1);
        deliver(&audit, platform.as_str(), &sent);
        without_platform_key(&audit);
    }));
    assert!(hook.is_ok());
    let out = check.run(When::Takeover);
    assert!(
        unavailable(&out).contains("was started during the check"),
        "{out:?}"
    );
    assert_eq!(check.facts.rollback_detected(), None);
}

/// A checkpoint the sink showed of a chain with no key says nothing of the chain: once the
/// tenant has its key, a silent sink passes it by the database alone, as any other.
#[test]
fn what_the_sink_showed_of_a_chain_with_no_key_does_not_count() {
    let Some(mut bed) = Bed::new("what_the_sink_showed_of_a_chain_with_no_key_does_not_count")
    else {
        return;
    };
    bed.key("acme");
    let sent = bed.write("acme", 2);
    crate::state::close_chain_on(&*bed.audit, "acme");
    let healed = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let sink = Sink {
        holds: BTreeMap::from([("acme".to_owned(), sent)]),
        healed: Arc::clone(&healed),
        refuses: Some("acme".into()),
        ..Sink::default()
    };
    let check = bed.check(sink, false, &["acme"]).holding(true);
    assert!(check.trust_for(&t("acme")).uncapped_keys().is_empty());
    assert_eq!(check.run(When::Takeover), Ok(None));
    healed.store(false, Ordering::Relaxed);
    let keys = uncapped(&bed.keys["acme"]);
    assert_eq!(check.judge_tenant(&t("acme"), &keys), Ok(()));
}

/// A database that could not be read beside a sink that showed a checkpoint that does not
/// verify: what the sink showed is kept, and silence after it passes nothing.
#[test]
fn what_the_sink_showed_is_kept_when_the_database_is_not_read() {
    let test = "what_the_sink_showed_is_kept_when_the_database_is_not_read";
    let Some(mut bed) = Bed::new(test) else {
        return;
    };
    for name in ["acme", "beta"] {
        bed.key(name);
        bed.write(name, 2);
    }
    let away = |from: &str, to: &str| {
        format!(
            "ALTER TABLE {0}.tenant_audit_anchors{from} RENAME TO tenant_audit_anchors{to}",
            bed.config.schema
        )
    };
    let healed = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let sink = Sink {
        holds: BTreeMap::from([("acme".to_owned(), bed.lost("acme", 2, "beta"))]),
        healed: Arc::clone(&healed),
        refuses: Some("acme".into()),
        ..Sink::default()
    };
    let check = bed.check(sink, false, &[]).holding(true);
    bed.admin.execute_batch(&away("", "_away")).unwrap();
    let out = check.run(When::Takeover);
    bed.admin.execute_batch(&away("_away", "")).unwrap();
    assert!(unavailable(&out).contains("could not be read"), "{out:?}");
    healed.store(false, Ordering::Relaxed);
    assert_eq!(check.run(When::Takeover), Ok(None));
    assert!(check.take_held().contains_key(&t("acme")));
}

/// An answer of the sink starts the count of silent runs again, also in a run that could not
/// read the chain in the database beside it.
#[test]
fn an_answer_beside_an_unread_chain_starts_the_count_of_silent_runs_again() {
    let test = "an_answer_beside_an_unread_chain_starts_the_count_of_silent_runs_again";
    let Some(mut bed) = Bed::new(test) else {
        return;
    };
    bed.key("acme");
    let own = bed.write("acme", 2);
    let away = |from: &str, to: &str| {
        format!(
            "ALTER TABLE {0}.tenant_audit_anchors{from} RENAME TO tenant_audit_anchors{to}",
            bed.config.schema
        )
    };
    let healed = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sink = Sink {
        holds: BTreeMap::from([("acme".to_owned(), own)]),
        healed: Arc::clone(&healed),
        refuses: Some("acme".into()),
        ..Sink::default()
    };
    let check = bed.check(sink, false, &[]).holding(true);
    let to_hold = Arc::new(Mutex::new(BTreeMap::new()));
    let hold = Arc::clone(&to_hold);
    check.hold_at_reconnect(Box::new(move |held| hold.lock().unwrap().extend(held)));
    check.await_answer(&t("acme"), &uncapped(&issuer()), "it did not verify".into());
    let silent = |runs: u32| {
        for run in 0..runs {
            let out = check.run(When::Reconnect);
            assert!(
                unavailable(&out).contains("tenant `acme`"),
                "{run}: {out:?}"
            );
        }
    };
    silent(SILENT_RUNS);
    healed.store(true, Ordering::Relaxed);
    bed.admin.execute_batch(&away("", "_away")).unwrap();
    let out = check.run(When::Reconnect);
    bed.admin.execute_batch(&away("_away", "")).unwrap();
    assert!(unavailable(&out).contains("could not be read"), "{out:?}");
    healed.store(false, Ordering::Relaxed);
    silent(SILENT_RUNS);
    assert!(to_hold.lock().unwrap().is_empty());
    silent(1);
    assert!(to_hold.lock().unwrap().contains_key(&t("acme")));
}

/// The keys of a tenant were judged since the last run only when its chain passed under those
/// very keys, in that run or after it began, and nothing asked for an answer of the sink since.
#[test]
fn a_judgement_stands_for_its_own_keys_and_until_the_next_run() {
    let Some(mut bed) = Bed::new("a_judgement_stands_for_its_own_keys_and_until_the_next_run")
    else {
        return;
    };
    bed.key("acme");
    let own = bed.write("acme", 2);
    let sink = Sink {
        holds: BTreeMap::from([("acme".to_owned(), own)]),
        ..Sink::default()
    };
    let check = bed.check(sink, false, &[]).holding(true);
    let acme = t("acme");
    let (keys, other) = (uncapped(&bed.keys["acme"]), uncapped(&issuer()));
    let stands = |keys: &CheckpointKeys| check.judged_since_the_last_run(&acme, keys);

    assert!(!stands(&keys), "nothing was judged");
    assert_eq!(check.run(When::Takeover), Ok(None));
    assert!(stands(&keys) && !stands(&other));
    assert_eq!(check.run(When::Reconnect), Ok(None));
    assert!(stands(&keys), "the next run judged it too");

    // A run that found no key on the chain passes it, and judges nothing.
    bed.audit.chain_set_signer(&acme, None).unwrap();
    bed.audit
        .chain_apply_trust(&acme, attenuo_audit::CheckpointTrust::default())
        .unwrap();
    assert_eq!(check.run(When::Reconnect), Ok(None));
    assert!(!stands(&keys));
    assert_eq!(check.judge_tenant(&acme, &keys), Ok(()));
    assert!(stands(&keys) && !stands(&other));

    check.await_answer(&acme, &keys, "a hold until its chain is judged".into());
    assert!(!stands(&keys));
    assert_eq!(check.judge_tenant(&acme, &keys), Ok(()));
    assert!(stands(&keys));
}

/// A chain that loses its key while a run waits for the sink, as when its tenant is turned off,
/// is judged under the keys the run took: its own checkpoint row is still the one the sink
/// holds, and the run finds no rollback. Before it gets keys, a chain that has none is judged
/// under those it is about to get.
#[test]
fn a_chain_closed_while_the_sink_is_asked_is_no_rollback() {
    let Some(mut bed) = Bed::new("a_chain_closed_while_the_sink_is_asked_is_no_rollback") else {
        return;
    };
    bed.key("acme");
    let own = bed.write("acme", 2);
    let audit = Arc::clone(&bed.audit);
    let sink = Sink {
        holds: BTreeMap::from([("acme".to_owned(), own)]),
        on_read: Some(Box::new(move |asked: &str| {
            if asked == "acme" {
                close(&audit, "acme");
            }
            None
        })),
        ..Sink::default()
    };
    let check = bed.check(sink, true, &[]).holding(true);
    let keys = uncapped(&bed.keys["acme"]);
    for when in [When::Reconnect, When::Takeover] {
        bed.audit
            .chain_set_signer(&t("acme"), Some(bed.keys["acme"].detached_signer()))
            .unwrap();
        assert_eq!(check.run(when), Ok(None), "{when:?}");
        assert!(check.trust_for(&t("acme")).uncapped_keys().is_empty());
        assert!(check.judged_since_the_last_run(&t("acme"), &keys));
        assert!(check.take_held().is_empty());
    }
    assert_eq!(check.judge_tenant(&t("acme"), &keys), Ok(()));
}

/// A chain that was pruned through the checkpoint the sink holds and then lost its key, as when
/// its tenant is turned off, is no rollback: a start does not judge it while it has no key, and
/// before it gets keys again the prune anchor counts under the keys it is about to get. A chain
/// whose anchor a newer key signed is a rollback under the older key alone: no key among those
/// it is about to get vouches for the rows that are gone.
#[test]
fn a_chain_pruned_and_then_closed_is_judged_under_the_keys_it_is_about_to_get() {
    let test = "a_chain_pruned_and_then_closed_is_judged_under_the_keys_it_is_about_to_get";
    let Some(mut bed) = Bed::new(test) else {
        return;
    };
    let mut holds = BTreeMap::new();
    // The key that signed the checkpoint the sink holds of each chain.
    let mut first = BTreeMap::new();
    for (name, rekeyed) in [("acme", false), ("beta", true)] {
        bed.key(name);
        let own = bed.write(name, 2);
        let through = own.checkpoint.seq;
        holds.insert(name.to_owned(), own);
        first.insert(name, bed.keys.remove(name).unwrap());
        if rekeyed {
            bed.key(name);
        }
        // Past the checkpoint the sink holds, so that the chain has a head after the prune.
        bed.write(name, 2);
        prune(&bed.audit, name, through);
        close(&bed.audit, name);
    }
    let check = || {
        let sink = Sink {
            holds: holds.clone(),
            ..Sink::default()
        };
        bed.check(sink, true, &[]).holding(true)
    };
    let started = check();
    assert_eq!(started.run(When::Start), Ok(None));
    assert!(started.take_held().is_empty());
    let acme = uncapped(&first["acme"]);
    assert_eq!(started.judge_tenant(&t("acme"), &acme), Ok(()));
    assert_eq!(check().judge_tenant(&t("acme"), &acme), Ok(()));
    // The anchor of `beta` is by its second key.
    let out = check().judge_tenant(&t("beta"), &uncapped(&first["beta"]));
    let why = rollback(&out.map(|()| None)).to_owned();
    assert!(why.contains("tenant `beta`"), "{why}");
    let both = uncapped_both(&bed.keys["beta"], &first["beta"]);
    assert_eq!(check().judge_tenant(&t("beta"), &both), Ok(()));
}

/// A hold that waits for an answer of the sink is not ended by an answer that the sink was
/// asked for before the hold: the operator had the tenant held while the check ran.
#[test]
fn an_answer_asked_for_before_a_hold_does_not_end_it() {
    let Some(mut bed) = Bed::new("an_answer_asked_for_before_a_hold_does_not_end_it") else {
        return;
    };
    bed.key("acme");
    let own = bed.write("acme", 2);
    let healed = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let during = Arc::new(Mutex::new(None::<Arc<FullCheck>>));
    let (hold, keys) = (Arc::clone(&during), uncapped(&bed.keys["acme"]));
    let of_hold = keys.clone();
    let sink = Sink {
        holds: BTreeMap::from([("acme".to_owned(), own)]),
        on_read: Some(Box::new(move |asked: &str| {
            let check = (asked == "acme").then(|| hold.lock().unwrap().take());
            if let Some(Some(check)) = check {
                check.await_answer(&t("acme"), &of_hold, "an operator had it held".into());
            }
            None
        })),
        healed: Arc::clone(&healed),
        refuses: Some("acme".into()),
        ..Sink::default()
    };
    let check = Arc::new(bed.check(sink, false, &[]).holding(true));
    for run in [false, true] {
        healed.store(true, Ordering::Relaxed);
        *during.lock().unwrap() = Some(Arc::clone(&check));
        if run {
            assert_eq!(check.run(When::Takeover), Ok(None));
        } else {
            assert_eq!(check.judge_tenant(&t("acme"), &keys), Ok(()));
        }
        assert!(during.lock().unwrap().is_none(), "run {run}");
        // Nor does it stand for the keys.
        assert!(!check.judged_since_the_last_run(&t("acme"), &keys));
        healed.store(false, Ordering::Relaxed);
        assert!(check.judge_tenant(&t("acme"), &keys).is_err(), "run {run}");
    }
    // An answer asked for since ends it.
    healed.store(true, Ordering::Relaxed);
    assert_eq!(check.judge_tenant(&t("acme"), &keys), Ok(()));
    healed.store(false, Ordering::Relaxed);
    assert_eq!(check.judge_tenant(&t("acme"), &keys), Ok(()));
}

/// A chain whose keys change and that is pruned through the sink's checkpoint while a run waits
/// for the sink is no rollback: the anchor counts under the keys the chain has now. A chain the
/// database lost stays one whatever its keys are by then: when the sink has a later checkpoint
/// of the new history by now, when it is silent, and when the chain has no key any more. The
/// sink is asked once.
#[test]
fn a_rollback_found_while_the_keys_change_is_looked_at_once_more_in_the_rows_only() {
    let test = "a_rollback_found_while_the_keys_change_is_looked_at_once_more_in_the_rows_only";
    let Some(mut bed) = Bed::new(test) else {
        return;
    };
    #[derive(Debug, Clone, Copy, PartialEq)]
    enum Meanwhile {
        Pruned,
        WrittenOn,
        Silent,
        Closed,
    }
    for (name, then) in [
        ("acme", Meanwhile::Pruned),
        ("beta", Meanwhile::WrittenOn),
        ("gamma", Meanwhile::Silent),
        ("delta", Meanwhile::Closed),
    ] {
        bed.key(name);
        let own = bed.write(name, 4);
        let shown = if then == Meanwhile::Pruned {
            own
        } else {
            bed.lost(name, 5, name)
        };
        let (audit, next) = (Arc::clone(&bed.audit), issuer());
        let through = shown.checkpoint.seq;
        let first = Mutex::new(Some(shown));
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&asked);
        let sink = Sink {
            on_read: Some(Box::new(move |read: &str| {
                if read != name {
                    return None;
                }
                count.fetch_add(1, Ordering::Relaxed);
                let Some(shown) = first.lock().unwrap().take() else {
                    return (then == Meanwhile::WrittenOn).then(|| newest(&audit, name));
                };
                let tenant = t(name);
                audit
                    .chain_set_signer(&tenant, Some(next.detached_signer()))
                    .unwrap();
                // Past the checkpoint the sink shows.
                write(&audit, name, 2);
                match then {
                    Meanwhile::Pruned => prune(&audit, name, through),
                    Meanwhile::Closed => close(&audit, name),
                    Meanwhile::WrittenOn | Meanwhile::Silent => {}
                }
                Some(shown)
            })),
            ..Sink::default()
        };
        let check = bed.check(sink, false, &[]).holding(true);
        let out = check.run(When::Reconnect);
        assert_eq!(asked.load(Ordering::Relaxed), 1, "{then:?}");
        if then == Meanwhile::Pruned {
            assert_eq!(out, Ok(None), "{then:?}");
        } else {
            let why = rollback(&out);
            assert!(why.contains(&format!("tenant `{name}`")), "{then:?}: {why}");
        }
        // The next case judges its own chain only.
        close(&bed.audit, name);
    }
}

/// A rollback stands when the rows cannot be read once more under the chain's new keys, and
/// when the chain has the keys it was judged under.
#[test]
fn a_rollback_stands_when_the_rows_cannot_be_read_again() {
    let Some(mut bed) = Bed::new("a_rollback_stands_when_the_rows_cannot_be_read_again") else {
        return;
    };
    bed.key("acme");
    let own = bed.write("acme", 4);
    let through = own.checkpoint.seq;
    let sink = Sink {
        holds: BTreeMap::from([("acme".to_owned(), own)]),
        ..Sink::default()
    };
    let check = bed.check(sink, false, &[]).holding(true);
    let due = check.due(t("acme"), true);
    let mut time = Reads::new(bed.audit.rollback_reads(), SINK_TIME);
    let mut seen = check.read(std::slice::from_ref(&due), &mut time).unwrap();
    let seen = &mut seen[0];
    assert!(!check.passes_under_new_keys(&due, seen, &time.rows));
    bed.key("acme");
    bed.write("acme", 2);
    prune(&bed.audit, "acme", through);
    let away = |from: &str, to: &str| {
        format!(
            "ALTER TABLE {0}.checkpoint_deliveries{from} RENAME TO checkpoint_deliveries{to}",
            bed.config.schema
        )
    };
    bed.admin.execute_batch(&away("", "_away")).unwrap();
    let passes = check.passes_under_new_keys(&due, seen, &time.rows);
    bed.admin.execute_batch(&away("_away", "")).unwrap();
    assert!(!passes);
    // No key changes these.
    let first = seen.view.clone();
    for of in ["a delivery above the head", "a head below", "another row"] {
        let mut view = first.clone().unwrap().unwrap();
        match of {
            "a delivery above the head" => view.delivered_seq = Some(99),
            "a head below" => view.head_seq = through - 1,
            _ => view.entry_at_reference = Some("ab".repeat(32)),
        }
        seen.view = Some(Ok(view));
        assert!(!check.passes_under_new_keys(&due, seen, &time.rows), "{of}");
    }
    seen.view = first.clone();
    assert!(check.passes_under_new_keys(&due, seen, &time.rows));
    // With no key any more, no anchor counts for the rows that are gone.
    close(&bed.audit, "acme");
    seen.view = first;
    assert!(!check.passes_under_new_keys(&due, seen, &time.rows));
}

/// The chain of `name` with no key, as after its tenant is turned off.
fn close(audit: &PostgresAudit, name: &str) {
    audit.chain_set_signer(&t(name), None).unwrap();
    audit
        .chain_apply_trust(&t(name), attenuo_audit::CheckpointTrust::default())
        .unwrap();
}

/// Prune the chain of `name` through `through`, all of its rows removed.
fn prune(audit: &PostgresAudit, name: &str, through: u64) {
    let own;
    let retention: &dyn attenuo_audit::AuditRetention = if t(name).is_default() {
        audit
    } else {
        own = audit.chain_retention(&t(name)).unwrap();
        own.as_ref()
    };
    retention
        .prune_through_expecting(
            through,
            None,
            &attenuo_audit::PruneExpect::default(),
            &attenuo_audit::PruneLimits {
                min_age: time::Duration::ZERO,
                sink: None,
                now: time::OffsetDateTime::now_utc(),
            },
            &prune_record,
        )
        .unwrap();
    while !retention.prune_step(100).unwrap().done {}
}

/// A database whose deliveries are recorded under the id of a webhook's whole URL, opened with
/// the id of the URL without its user name and password: that is a sink with no delivery yet,
/// until the first one. The newest checkpoint is owed once more, and an anchor whose delivery
/// only a row records. A prune waits for both. The check still holds the database to what the
/// sink answers, and holds the sink to no delivery.
#[test]
fn deliveries_recorded_under_the_whole_url_are_made_once_more() {
    let test = "deliveries_recorded_under_the_whole_url_are_made_once_more";
    let Some(mut bed) = Bed::new(test) else {
        return;
    };
    let id_of = |url: &str| {
        let mut sink = crate::config::SinkSection::new(crate::config::SinkKind::Webhook);
        sink.url = Some(url.into());
        crate::sink::reference::sink_id(&sink)
    };
    let url = "https://ops:one@r.example/cp";
    let whole = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(format!(
        "webhook\n{url}"
    )));
    bed.admin
        .execute_batch("UPDATE cluster_lease SET lease_until = '-infinity'")
        .unwrap();
    let fence = lead_for_tests(&bed.config).unwrap();
    let node = |bed: &Bed, sink: String| {
        let log = PostgresAudit::open(&bed.config, &fence).unwrap();
        let signer = bed.platform.detached_signer();
        Arc::new(log.with_checkpointing(signer, 4).with_delivery_sink(sink))
    };
    let run = |bed: &Bed, holds: Option<&ShippedCheckpoint>| {
        let holds = holds.map(|cp| ("default".to_owned(), cp.clone()));
        let sink = Sink {
            holds: holds.into_iter().collect(),
            ..Sink::default()
        };
        bed.check(sink, true, &[]).run(When::Start)
    };
    let default = TenantId::default_tenant();
    let owed = |bed: &Bed| {
        let keys = uncapped(&bed.platform);
        let read = bed.audit.chains_owed(std::slice::from_ref(&default), &keys);
        let o = read.unwrap().remove(0).unwrap();
        let anchors: Vec<u64> = o.anchors.iter().map(|a| a.anchor.through_seq).collect();
        (anchors, o.checkpoint.map(|cp| cp.seq))
    };
    let limits = attenuo_audit::PruneLimits {
        min_age: time::Duration::ZERO,
        sink: Some(attenuo_audit::SinkProgress {
            degraded: false,
            delivered_through: None,
        }),
        now: time::OffsetDateTime::now_utc(),
    };
    let waits = |bed: &Bed, through| {
        let bound = attenuo_audit::PlanBound::Through(through);
        let plan = attenuo_audit::AuditRetention::prune_plan(&*bed.audit, bound, &limits);
        let guards = plan.unwrap().guards;
        (guards.sink_delivered_through, guards.anchor_undelivered)
    };
    let anchor_delivered = |bed: &Bed, hash: &str| {
        let chain = ChainRef::default_chain();
        let row = bed
            .audit
            .record_delivery_in(&chain, DeliveryKind::Anchor, 4, hash);
        row.unwrap();
    };

    // Under the id of the whole URL: all is delivered, and the anchor is not marked as shipped.
    bed.audit = node(&bed, whole);
    let first = bed.write("default", 4);
    prune(&bed.audit, "default", 4);
    let newest = bed.write("default", 4);
    let seq = newest.checkpoint.seq;
    bed.delivered("default", &newest);
    anchor_delivered(&bed, &first.checkpoint.head_hash);
    assert_eq!(owed(&bed), (vec![], None));
    assert_eq!(waits(&bed, seq), (Some(seq), false));
    let behind = run(&bed, None);
    assert!(unavailable(&behind).contains("holds no checkpoint"));
    let behind = run(&bed, Some(&first));
    assert!(unavailable(&behind).contains("the reference is behind"));
    assert_eq!(run(&bed, Some(&newest)), Ok(Some(seq)));

    // The new one, before its first delivery.
    bed.audit = node(&bed, id_of(url));
    assert_eq!(owed(&bed), (vec![4], Some(seq)));
    assert_eq!(waits(&bed, seq), (None, true));
    assert_eq!(run(&bed, None), Ok(None));
    assert_eq!(run(&bed, Some(&first)), Ok(Some(4)));
    assert_eq!(run(&bed, Some(&newest)), Ok(Some(seq)));
    let own = bed.platform.detached_signer();
    let now = time::OffsetDateTime::now_utc();
    let chain = ChainRef::default_chain();
    let lost = Checkpoint::sign_in(&own, &chain, seq + 9, &"ab".repeat(32), now).unwrap();
    let out = run(&bed, Some(&ShippedCheckpoint::new(&lost, None)));
    assert!(rollback(&out).contains("lost commits"), "{out:?}");

    // After it, and with another password.
    bed.delivered("default", &newest);
    anchor_delivered(&bed, &first.checkpoint.head_hash);
    for sink in [url, "https://ops:two@r.example/cp"] {
        bed.audit = node(&bed, id_of(sink));
        assert_eq!(owed(&bed), (vec![], None));
        assert_eq!(waits(&bed, seq), (Some(seq), false));
        assert!(unavailable(&run(&bed, None)).contains("holds no checkpoint"));
        let behind = run(&bed, Some(&first));
        assert!(unavailable(&behind).contains("the reference is behind"));
        assert_eq!(run(&bed, Some(&newest)), Ok(Some(seq)));
    }
}

/// How a run of the check comes to read the deliveries a dropped key signed.
#[derive(Debug, Clone, Copy, PartialEq)]
enum After {
    /// A node that starts with the new keys file.
    Start,
    /// A node that still holds the dropped key when it takes over, and reads the keys again.
    Takeover,
    /// The leader that dropped the key.
    Reconnect,
}

/// A database whose key for the deliveries was dropped by a reload: the chains of `acme`, which
/// the nodes have the key of, of `gone`, which they have none of (a tenant that was disabled),
/// and of the platform, each with a head at seq 2.
struct Dropped {
    bed: Bed,
    new: Issuer,
    heads: BTreeMap<String, ShippedCheckpoint>,
}

impl Dropped {
    const CHAINS: [&str; 3] = ["acme", "gone", "platform"];

    fn new(test: &str) -> Option<Self> {
        let mut bed = Bed::new(test)?;
        let mut heads = BTreeMap::new();
        for name in Self::CHAINS {
            bed.key(name);
            heads.insert(name.to_owned(), bed.write(name, 2));
        }
        heads.insert("default".to_owned(), bed.write("default", 2));
        let new = issuer();
        Some(Self { bed, new, heads })
    }

    /// `n` deliveries of a checkpoint of the chain of `name` at `seq`, each with a good
    /// signature of `by`, recorded now, past the guards.
    fn deliveries(&self, name: &str, seq: u64, n: u64, by: &Issuer) {
        let chain = ChainRef::of(&t(name));
        let tenant = chain
            .tenant()
            .map_or("NULL".to_owned(), |t| format!("'{t}'"));
        let signer = by.detached_signer();
        let rows: Vec<String> = (0..n)
            .map(|i| {
                let digest = format!("{i:064x}");
                let kind = DeliveryKind::Checkpoint;
                let row = attenuo_audit::postgres::Delivery::signed_in(
                    &chain, kind, seq, &digest, "sink-a", &signer,
                )
                .unwrap();
                format!(
                    "('checkpoint', {seq}, '{digest}', 'sink-a', 1, 'a', '{}', '{}', \
                     clock_timestamp(), {tenant})",
                    row.kid, row.signature
                )
            })
            .collect();
        self.bed
            .admin
            .execute_batch(&format!(
                "ALTER TABLE checkpoint_deliveries DISABLE TRIGGER USER; \
                 INSERT INTO checkpoint_deliveries (kind, seq, digest, sink, epoch, node_id, \
                     kid, signature, delivered_at, chain) VALUES {}; \
                 ALTER TABLE checkpoint_deliveries ENABLE TRIGGER USER",
                rows.join(", ")
            ))
            .unwrap();
    }

    /// The reload that drops the key: its ceiling is stored when `stored`. The new key signs
    /// the default chain's next checkpoint, which is delivered.
    fn reload(&mut self, stored: bool) {
        let audit = &self.bed.audit;
        let plan = AuditLog::plan_checkpoint_trust(&**audit, &uncapped(&self.new)).unwrap();
        let signer = self.new.detached_signer();
        self.bed
            .admin
            .execute_batch("UPDATE cluster_lease SET lease_until = '-infinity'")
            .unwrap();
        let fence = lead_for_tests(&self.bed.config).unwrap();
        let cluster = attenuo_audit::ClusterStore::open(&self.bed.config, &fence, "a").unwrap();
        for (kid, key, ceiling) in plan.ceilings().filter(|_| stored) {
            cluster
                .record_key_ceiling(kid, key, ceiling, &signer)
                .unwrap();
        }
        // The leader of the new term, as the one that dropped the key.
        let leader = self.node(&self.bed.platform, &fence);
        AuditLog::set_checkpoint_signer(&*leader, signer).unwrap();
        AuditLog::apply_checkpoint_trust(&*leader, plan);
        self.bed.audit = leader;
        let head = self.bed.write("default", 2);
        assert_eq!(head.checkpoint.kid, self.new.key_id());
        self.bed.delivered("default", &head);
        self.heads.insert("default".to_owned(), head);
    }

    /// A node whose keys file lists `key` alone, with the keys of `acme` and the platform.
    fn node(&self, key: &Issuer, fence: &Fence) -> Arc<PostgresAudit> {
        let node = PostgresAudit::open(&self.bed.config, fence)
            .unwrap()
            .with_checkpointing(key.detached_signer(), 4)
            .with_delivery_sink("sink-a");
        node.chains_require_own_keys();
        for name in ["acme", "platform"] {
            let signer = self.bed.keys[name].detached_signer();
            node.chain_set_signer(&t(name), Some(signer)).unwrap();
        }
        Arc::new(node)
    }

    /// A run of the check, and the seqs the sink was asked from for each chain.
    fn run(&self, after: After) -> (Result<Option<u64>, RollbackVerdict>, BTreeMap<String, u64>) {
        let (node, when) = match after {
            After::Start => (self.node(&self.new, &Fence::new()), When::Start),
            After::Takeover => (self.node(&self.bed.platform, &Fence::new()), When::Takeover),
            After::Reconnect => (Arc::clone(&self.bed.audit), When::Reconnect),
        };
        let sink = Sink {
            holds: self.heads.clone(),
            ..Sink::default()
        };
        let asked = Arc::clone(&sink.asked);
        let facts = SharedFacts::default();
        let check = FullCheck::new(node, Some(Box::new(sink)), true, facts, vec![t("acme")])
            .judging_platform(true)
            .holding(true);
        if after != After::Start {
            let keys = uncapped(&self.new);
            check.read_issuer_keys_again_with(Box::new(move |_| Ok(keys.clone())));
        }
        let out = check.run(when);
        let asked = asked.lock().unwrap();
        let from = asked
            .iter()
            .map(|(name, hints)| (name.clone(), *hints.last().unwrap()))
            .collect();
        (out, from)
    }
}

/// Chains with nothing but deliveries that a dropped key signed, as an idle or a disabled
/// tenant's are: a node starts, takes over and reconnects, however many they are. With the
/// key's ceiling stored the sink is asked from the newest of them; with none stored, no
/// delivery is known and the sink is asked for all it has.
#[test]
fn a_start_passes_an_idle_tenant_whose_deliveries_a_dropped_key_signed() {
    let test = "a_start_passes_an_idle_tenant_whose_deliveries_a_dropped_key_signed";
    for stored in [true, false] {
        for n in [255, 256, 1_000] {
            let Some(mut db) = Dropped::new(test) else {
                return;
            };
            for name in Dropped::CHAINS {
                db.deliveries(name, 2, n, &db.bed.platform);
            }
            db.reload(stored);
            for after in [After::Start, After::Takeover, After::Reconnect] {
                let what = format!("{after:?}, {n} rows, ceiling stored: {stored}");
                let (out, from) = db.run(after);
                assert_eq!(out, Ok(Some(4)), "{what}");
                for name in Dropped::CHAINS {
                    let seq = if stored { 2 } else { 0 };
                    assert_eq!(from[name], seq, "{what}: {name}");
                }
            }
        }
    }
}

/// A delivery above the head of its chain shows a rollback also when the key that signed it was
/// dropped since, on every kind of chain and wherever the check runs. One recorded after the
/// drop shows nothing.
#[test]
fn a_delivery_above_the_head_by_a_dropped_key_is_still_a_rollback() {
    let test = "a_delivery_above_the_head_by_a_dropped_key_is_still_a_rollback";
    for name in Dropped::CHAINS {
        for before in [true, false] {
            let Some(mut db) = Dropped::new(test) else {
                return;
            };
            db.deliveries(name, 2, 1, &db.bed.platform);
            if before {
                db.deliveries(name, 9, 1, &db.bed.platform);
            }
            db.reload(true);
            if !before {
                db.deliveries(name, 9, 1, &db.bed.platform);
            }
            for after in [After::Start, After::Takeover, After::Reconnect] {
                let (out, _) = db.run(after);
                if before {
                    let why = rollback(&out);
                    assert!(
                        why.contains(&format!("tenant `{name}`")),
                        "{after:?}: {why}"
                    );
                } else {
                    assert_eq!(out, Ok(Some(4)), "{after:?}: {name}");
                }
            }
            // So does the judgement of a tenant that is about to get its keys, on a node that
            // started after the drop.
            if name == "acme" {
                let sink = Sink {
                    holds: db.heads.clone(),
                    ..Sink::default()
                };
                let node = db.node(&db.new, &Fence::new());
                let facts = SharedFacts::default();
                let check = FullCheck::new(node, Some(Box::new(sink)), true, facts, vec![]);
                let out = check.judge_tenant(&t(name), &uncapped(&db.bed.keys[name]));
                let found = matches!(out, Err(RollbackVerdict::Rollback(_)));
                assert_eq!(found, before, "{out:?}");
            }
        }
    }
}

/// A node that starts after the drop, when the new key has delivered nothing yet: the default
/// chain's deliveries by the dropped key count at once, and none is taken for unknown.
#[test]
fn a_start_knows_the_default_deliveries_of_a_dropped_key() {
    let test = "a_start_knows_the_default_deliveries_of_a_dropped_key";
    let Some(mut db) = Dropped::new(test) else {
        return;
    };
    db.reload(true);
    db.bed
        .admin
        .execute_batch(
            "ALTER TABLE checkpoint_deliveries DISABLE TRIGGER USER; \
             DELETE FROM checkpoint_deliveries; \
             ALTER TABLE checkpoint_deliveries ENABLE TRIGGER USER",
        )
        .unwrap();
    db.deliveries("default", 2, 1, &db.bed.platform);
    let node = db.node(&db.new, &Fence::new());
    let unknown = node.deliveries_unknown();
    let sink = Sink {
        holds: db.heads.clone(),
        ..Sink::default()
    };
    let asked = Arc::clone(&sink.asked);
    let facts = SharedFacts::default();
    let check = FullCheck::new(node, Some(Box::new(sink)), true, facts, vec![t("acme")])
        .judging_platform(true)
        .holding(true);
    assert_eq!(check.run(When::Start), Ok(Some(4)));
    assert_eq!(asked.lock().unwrap()["default"], [2]);
    assert_eq!(unknown.load(Ordering::Relaxed), 0);
}

/// A node that still holds a dropped key when it takes over reads the other chains under the keys
/// as they are kept now, whatever ceilings of older keys the dropped one signed: those are no keys
/// of the node, so it does not matter that the keys read now leave them out. A delivery by the
/// new key above the head of a chain is then found.
#[test]
fn an_old_ceiling_by_the_dropped_key_keeps_no_chain_under_the_older_keys() {
    let test = "an_old_ceiling_by_the_dropped_key_keeps_no_chain_under_the_older_keys";
    for old_ceiling in [false, true] {
        let Some(mut db) = Dropped::new(test) else {
            return;
        };
        if old_ceiling {
            let (oldest, signer) = (issuer(), db.bed.platform.detached_signer());
            let key = oldest.detached_signer().public_key();
            db.bed
                .admin
                .execute_batch("UPDATE cluster_lease SET lease_until = '-infinity'")
                .unwrap();
            let fence = lead_for_tests(&db.bed.config).unwrap();
            attenuo_audit::ClusterStore::open(&db.bed.config, &fence, "a")
                .unwrap()
                .record_key_ceiling(&oldest.key_id(), &key, 1, &signer)
                .unwrap();
        }
        // The dropped key signed the newest checkpoint the sink has, and the new key recorded
        // its delivery.
        let shipped = db.heads["default"].clone();
        db.reload(true);
        db.heads.insert("default".to_owned(), shipped);
        db.bed
            .admin
            .execute_batch(
                "ALTER TABLE checkpoint_deliveries DISABLE TRIGGER USER; \
                 DELETE FROM checkpoint_deliveries; \
                 ALTER TABLE checkpoint_deliveries ENABLE TRIGGER USER",
            )
            .unwrap();
        db.deliveries("default", 2, 1, &db.new);
        assert_eq!(db.run(After::Takeover).0, Ok(Some(2)), "{old_ceiling}");
        db.deliveries("acme", 9, 1, &db.new);
        let (out, _) = db.run(After::Takeover);
        assert!(
            rollback(&out).contains("tenant `acme`"),
            "{old_ceiling}: {out:?}"
        );
    }
}

/// The chains with no key while the sink holds a checkpoint of them, each told by what its tenant
/// is: those that are disabled, removed or retired in one line and one series, any other as an
/// error of its own in the other series. No chain is left out of both.
#[test]
fn chains_with_no_key_are_told_by_what_their_tenant_is() {
    let test = "chains_with_no_key_are_told_by_what_their_tenant_is";
    let Some(mut bed) = Bed::new(test) else {
        return;
    };
    let names = [
        "behind", "disabled", "enabled", "gone", "refused", "retired", "taken", "unknown",
    ];
    let mut holds = BTreeMap::new();
    for name in names {
        bed.key(name);
        let cp = bed.write(name, 2);
        bed.delivered(name, &cp);
        holds.insert(name.to_owned(), cp);
        crate::state::close_chain_on(&*bed.audit, name);
    }
    // The sink holds a checkpoint of `behind` that the database does not reach, and one of
    // `absent`, which was never used and of which the database holds nothing now.
    holds.insert("behind".to_owned(), bed.lost("behind", 3, "behind"));
    bed.key("absent");
    holds.insert("absent".to_owned(), of_empty(&bed, "absent"));
    crate::state::close_chain_on(&*bed.audit, "absent");
    // Those this node knows as not meant to be served (`crate::tenancy::at_rest`).
    let at_rest = ["absent", "behind", "disabled", "gone", "retired", "taken"];
    // The tenants an error names, those the one line names, and the two series.
    let told = |f: &dyn Fn(&FullCheck), knows: bool| {
        let sink = Sink {
            holds: holds.clone(),
            ..Sink::default()
        };
        let check = bed.check(sink, true, &["absent"]).holding(true);
        if knows {
            check.resting_by(Arc::new(move |t| at_rest.contains(&t.as_str())));
        }
        let ((), text) = logged(|| f(&check));
        let error = |n: &&str| {
            let line = format!("tenant={n} ");
            text.lines()
                .any(|l| l.contains(" ERROR ") && l.contains(&line))
        };
        let every = ["absent"].into_iter().chain(names);
        let errors: Vec<&str> = every.filter(error).collect();
        let mut at_rest = text
            .lines()
            .filter(|l| l.contains("did not judge the chains"));
        let line = at_rest.next().map(|l| {
            assert!(l.contains(" INFO "), "{l}");
            l.split("tenants=").nth(1).unwrap().to_owned()
        });
        assert_eq!(at_rest.next(), None, "{text}");
        let counters = &check.facts.1;
        let unjudged = counters.rollback_unjudged.load(Ordering::Relaxed);
        let unserved = counters.rollback_unserved.load(Ordering::Relaxed);
        (
            errors.join(" "),
            line.unwrap_or_default(),
            unjudged,
            unserved,
        )
    };
    let want = (
        "absent behind enabled refused unknown".to_owned(),
        "disabled, gone, retired, taken".to_owned(),
        5,
        4,
    );
    for when in [When::Start, When::Reconnect] {
        let run = |check: &FullCheck| assert_eq!(check.run(when), Ok(None));
        assert_eq!(told(&run, true), want, "{when:?}");
    }
    // A takeover's run leaves them to be told after its reload, once.
    let run = |check: &FullCheck| {
        check.keep_keyless();
        assert_eq!(check.run(When::Takeover), Ok(None));
    };
    assert_eq!(told(&run, true), (String::new(), String::new(), 0, 0));
    // One whose takeover ended before the run did tells them itself.
    let late = |check: &FullCheck| {
        check.keep_keyless();
        check.tell_keyless();
        assert_eq!(check.run(When::Takeover), Ok(None));
    };
    assert_eq!(told(&late, true), want);
    let twice = |check: &FullCheck| {
        check.keep_keyless();
        assert_eq!(check.run(When::Takeover), Ok(None));
        check.tell_keyless();
        check.tell_keyless();
    };
    assert_eq!(told(&twice, true), want);
    // A run at a reconnect beside the takeover tells its own, and leaves those of the takeover.
    let beside = |check: &FullCheck| {
        check.keep_keyless();
        assert_eq!(check.run(When::Takeover), Ok(None));
        assert_eq!(check.run(When::Reconnect), Ok(None));
        let counted = || check.facts.1.rollback_unjudged.load(Ordering::Relaxed);
        assert_eq!(counted(), 5);
        check.resting_by(Arc::new(|_| false));
        check.tell_keyless();
        assert_eq!(counted(), 5 + 9);
    };
    told(&beside, true);
    // A chain that got keys since is told all the same until it was judged under them.
    let keyed = |judged: bool| {
        let bed = &bed;
        move |check: &FullCheck| {
            let key = &bed.keys["enabled"];
            if !judged {
                // Judged before the run that passed it with no key.
                assert_eq!(check.judge_tenant(&t("enabled"), &uncapped(key)), Ok(()));
            }
            check.keep_keyless();
            assert_eq!(check.run(When::Takeover), Ok(None));
            if judged {
                assert_eq!(check.judge_tenant(&t("enabled"), &uncapped(key)), Ok(()));
            }
            let signer = Some(key.detached_signer());
            bed.audit.chain_set_signer(&t("enabled"), signer).unwrap();
            check.tell_keyless();
            crate::state::close_chain_on(&*bed.audit, "enabled");
        }
    };
    assert_eq!(told(&keyed(false), true), want);
    let but_one = (
        "absent behind refused unknown".to_owned(),
        want.1.clone(),
        4,
        4,
    );
    assert_eq!(told(&keyed(true), true), but_one);
    // One judged by then whose keys were taken away again is told.
    let taken = |check: &FullCheck| {
        check.keep_keyless();
        assert_eq!(check.run(When::Takeover), Ok(None));
        let keys = uncapped(&bed.keys["enabled"]);
        assert_eq!(check.judge_tenant(&t("enabled"), &keys), Ok(()));
        check.tell_keyless();
    };
    assert_eq!(told(&taken, true), want);

    // With nothing to tell them apart by, each is an error.
    let run = |check: &FullCheck| assert_eq!(check.run(When::Start), Ok(None));
    let every = format!("absent {}", names.join(" "));
    assert_eq!(told(&run, false), (every, String::new(), 9, 0));

    // A run that fails tells those it passed before, and its answer is kept before that.
    bed.key("zeta");
    let mut holds = holds.clone();
    bed.write("zeta", 1);
    holds.insert("zeta".to_owned(), bed.lost("zeta", 5, "zeta"));
    let sink = Sink {
        holds,
        ..Sink::default()
    };
    let check = Arc::new(bed.check(sink, true, &[]).holding(true));
    let weak = Arc::downgrade(&check);
    check.resting_by(Arc::new(move |_| {
        let facts = &weak.upgrade().unwrap().facts;
        assert!(
            facts.lock().rollback.is_some(),
            "the rollback is kept first"
        );
        true
    }));
    let unserved = || check.facts.1.rollback_unserved.load(Ordering::Relaxed);
    let out = check.run(When::Reconnect);
    assert!(matches!(out, Err(RollbackVerdict::Rollback(_))), "{out:?}");
    assert_eq!(unserved(), 7);
    check.keep_keyless();
    let out = check.run(When::Takeover);
    assert!(matches!(out, Err(RollbackVerdict::Rollback(_))), "{out:?}");
    assert_eq!(unserved(), 7);
    check.tell_keyless();
    assert_eq!(unserved(), 14);
}

/// A chain that loses its keys while a run asks the sink again, whose second answer is an older
/// checkpoint: it is told by the higher one, which the database does not reach.
#[test]
fn an_older_second_answer_does_not_hide_the_first() {
    let Some(mut bed) = Bed::new("an_older_second_answer_does_not_hide_the_first") else {
        return;
    };
    bed.key("acme");
    bed.key("beta");
    let own = bed.write("acme", 2);
    let first = Mutex::new(Some(bed.lost("acme", 5, "beta")));
    let audit = Arc::clone(&bed.audit);
    let sink = Sink {
        holds: BTreeMap::from([("acme".to_owned(), own)]),
        on_read: Some(Box::new(move |asked: &str| {
            let first = (asked == "acme").then(|| first.lock().unwrap().take());
            let first = first.flatten()?;
            close(&audit, "acme");
            Some(first)
        })),
        ..Sink::default()
    };
    let check = bed.check(sink, true, &[]).holding(true);
    check.resting_by(Arc::new(|_| true));
    let (out, said) = logged(|| check.run(When::Reconnect));
    assert_eq!(out, Ok(None));
    let line = "seq=5 in_database=false";
    assert_eq!(said.matches(line).count(), 1, "{said}");
    let counted = |c: &std::sync::atomic::AtomicU64| c.load(Ordering::Relaxed);
    let counters = &check.facts.1;
    assert_eq!(counted(&counters.rollback_unjudged), 1);
    assert_eq!(counted(&counters.rollback_unserved), 0);
}

/// The check of a start tells its chains before the node has its counters: they are given with
/// the check, so each chain counts as often as the log tells it, at the start and after it.
#[test]
fn what_a_start_tells_is_counted_when_the_node_gets_the_check() {
    let test = "what_a_start_tells_is_counted_when_the_node_gets_the_check";
    let Some(mut bed) = Bed::new(test) else {
        return;
    };
    let mut holds = BTreeMap::new();
    for name in ["enabled", "resting", "slow"] {
        bed.key(name);
        holds.insert(name.to_owned(), bed.write(name, 2));
        close(&bed.audit, name);
    }
    let sink = Sink {
        holds,
        ..Sink::default()
    };
    let check = bed.check(sink, true, &[]).holding(true);
    check.resting_by(Arc::new(|t| t.as_str() != "enabled"));
    let (out, said) = logged(|| check.run(When::Start));
    assert_eq!(out, Ok(None), "{said}");
    check.count_late(3, true);
    let counters = Arc::new(ClusterCounters::default());
    let check = check.with_facts(SharedFacts::counted(Arc::clone(&counters)));
    let counted = || {
        let of = |c: &std::sync::atomic::AtomicU64| c.load(Ordering::Relaxed);
        (
            of(&counters.rollback_unjudged),
            of(&counters.rollback_unserved),
            of(&counters.rollback_late),
            of(&counters.full_checks[0]),
        )
    };
    assert_eq!(counted(), (1, 2, 3, 1));
    assert_eq!(check.run(When::Reconnect), Ok(None));
    assert_eq!(counted(), (2, 4, 3, 2));
}

/// Change the rows of the database behind its triggers.
fn damage(bed: &Bed, change: &str) {
    let sql = format!(
        "SET session_replication_role = replica; {change}; \
         SET session_replication_role = origin"
    );
    bed.admin.execute_batch(&sql).unwrap();
}

/// The checkpoint of the chain of `name` from before its first record.
fn of_empty(bed: &Bed, name: &str) -> ShippedCheckpoint {
    let chain = ChainRef::of(&t(name));
    let (signer, now) = (
        bed.keys[name].detached_signer(),
        time::OffsetDateTime::now_utc(),
    );
    let cp = Checkpoint::sign_in(&signer, &chain, 0, &chain.genesis_hash(), now).unwrap();
    ShippedCheckpoint::new(&cp, None)
}

/// A chain with no key here that another node starts while the check runs: listed again, it is
/// there, and holds the record its checkpoint in the sink is of.
#[test]
fn a_chain_with_no_key_that_is_born_during_the_check_is_quiet() {
    let test = "a_chain_with_no_key_that_is_born_during_the_check_is_quiet";
    let Some(mut bed) = Bed::new(test) else {
        return;
    };
    bed.key("acme");
    let audit = Arc::clone(&bed.audit);
    crate::state::close_chain_on(&*bed.audit, "acme");
    let key = Mutex::new(Some(bed.keys["acme"].detached_signer()));
    let sink = Sink {
        on_read: Some(Box::new(move |name: &str| {
            let key = (name == "acme").then(|| key.lock().unwrap().take())?;
            audit.chain_set_signer(&t("acme"), Some(key?)).unwrap();
            let born = write(&audit, "acme", 1);
            close(&audit, "acme");
            Some(born)
        })),
        ..Sink::default()
    };
    let check = bed.check(sink, true, &["acme"]).holding(true);
    let (said, unjudged, unserved) = told_of_no_key(&check);
    assert_eq!((unjudged, unserved), (0, 1), "{said}");
}

/// What a run tells of chains with no key: its text, and the two series.
fn told_of_no_key(check: &FullCheck) -> (String, u64, u64) {
    check.resting_by(Arc::new(|_| true));
    let (out, said) = logged(|| check.run(When::Reconnect));
    assert_eq!(out, Ok(None), "{said}");
    let counters = &check.facts.1;
    (
        said,
        counters.rollback_unjudged.load(Ordering::Relaxed),
        counters.rollback_unserved.load(Ordering::Relaxed),
    )
}

/// A chain of a disabled tenant is quiet only while the database holds the record that the
/// sink's newest checkpoint of it is of: at the head or below it, or named by the anchor of a
/// prune that ended there. No key is needed to see another record at that seq.
#[test]
fn a_chain_with_no_key_is_quiet_only_with_the_record_the_sink_attests() {
    let test = "a_chain_with_no_key_is_quiet_only_with_the_record_the_sink_attests";
    let Some(mut bed) = Bed::new(test) else {
        return;
    };
    let mut holds = BTreeMap::new();
    let names = [
        "another", "begun", "changed", "garbled", "grown", "pruned", "same", "short",
    ];
    for name in names {
        bed.key(name);
        let own = bed.write(name, 2);
        let through = own.checkpoint.seq;
        if ["another", "grown", "pruned"].contains(&name) {
            bed.write(name, 2);
        }
        if name == "pruned" {
            prune(&bed.audit, name, through);
        }
        let shown = match name {
            // As after records were lost and others written in their place.
            "another" => bed.lost(name, through, name),
            "begun" => of_empty(&bed, name),
            _ => own,
        };
        holds.insert(name.to_owned(), shown);
        crate::state::close_chain_on(&*bed.audit, name);
    }
    // Another record under the hash of the old one, a row that does not decode, and a head below
    // a row that is still there.
    for (name, record) in [
        (
            "changed",
            "replace(record_json, 'policy_deny', 'policy_deni')",
        ),
        ("garbled", "'x'"),
    ] {
        damage(
            &bed,
            &format!(
                "UPDATE tenant_audit SET reason = replace(reason, 'policy_deny', 'policy_deni'), \
             record_json = {record} WHERE tenant = '{name}' AND seq = 2"
            ),
        );
    }
    damage(
        &bed,
        "UPDATE tenant_audit_heads SET seq = 1 WHERE tenant = 'short'",
    );
    let sink = Sink {
        holds,
        ..Sink::default()
    };
    let check = bed.check(sink, true, &[]).holding(true);
    let (said, unjudged, unserved) = told_of_no_key(&check);
    for name in names {
        let error = said
            .lines()
            .any(|l| l.contains(" ERROR ") && l.contains(&format!("tenant={name} ")));
        let quiet = ["begun", "grown", "pruned", "same"].contains(&name);
        assert_eq!(error, !quiet, "{name}: {said}");
    }
    assert_eq!(said.matches("seq=2 in_database=false").count(), 4, "{said}");
    assert!(
        said.contains("tenants=begun, grown, pruned, same"),
        "{said}"
    );
    assert_eq!((unjudged, unserved), (4, 4));
}

/// A sink that gives no checkpoint to go by, for a chain that this node has no key of, is an
/// error and never quiet: the answer could not be read, or it is older than what the database
/// says was delivered. A late answer has a line and a series of its own, and a chain that was
/// never shipped has nothing to tell.
#[test]
fn a_chain_with_no_key_is_not_quiet_without_a_checkpoint_to_go_by() {
    let test = "a_chain_with_no_key_is_not_quiet_without_a_checkpoint_to_go_by";
    let Some(mut bed) = Bed::new(test) else {
        return;
    };
    let mut holds = BTreeMap::new();
    for name in ["fine", "gone", "late", "new", "older", "refused"] {
        bed.key(name);
        let first = bed.write(name, 1);
        let last = bed.write(name, 1);
        match name {
            "new" => {}
            "gone" => bed.delivered(name, &last),
            "older" => {
                bed.delivered(name, &last);
                holds.insert(name.to_owned(), first);
            }
            _ => {
                bed.delivered(name, &last);
                holds.insert(name.to_owned(), last);
            }
        }
        crate::state::close_chain_on(&*bed.audit, name);
    }
    let sink = Sink {
        holds: holds.clone(),
        hangs: Some("late".into()),
        refuses: Some("refused".into()),
        ..Sink::default()
    };
    let check = bed.check(sink, true, &[]).holding(true);
    let (said, unjudged, unserved) = told_of_no_key(&check);
    let errors: Vec<&str> = said.lines().filter(|l| l.contains(" ERROR ")).collect();
    assert_eq!(errors.len(), 1, "{said}");
    assert!(errors[0].contains("chains=3 tenants=gone, older, refused"));
    let why = "the sink holds no checkpoint, but the database records a delivery through seq 2";
    assert!(errors[0].contains(why), "{said}");
    assert!(said.contains("chains=1 tenants=fine"), "{said}");
    assert_eq!((unjudged, unserved), (3, 1));
    let late = check.facts.1.rollback_late.load(Ordering::Relaxed);
    assert_eq!(late, 1);

    // The reason that is shown is that of the first of them.
    for (chain, why) in [
        (
            "older",
            "the sink holds none newer than seq 1, but the database records a delivery through \
             seq 2",
        ),
        ("refused", "the sink said no"),
    ] {
        let chain = t(chain);
        let sink = Sink {
            holds: holds.clone(),
            refuses: Some("refused".into()),
            ..Sink::default()
        };
        let check = bed.check(sink, true, &[]).holding(true);
        let mut reads = Reads::new(bed.audit.rollback_reads(), SINK_TIME);
        let due = [check.due(chain, true)];
        let seen = check.read(&due, &mut reads).unwrap();
        assert_eq!(
            judge_one(&due[0], &seen[0], true),
            Ok(Judged::NoKey(Some(InSink::Unread(why.into()))))
        );
    }
}

/// Deliveries of a chain with no key that could not be read are told, whatever the sink shows,
/// and a sink that was not asked or answered late leaves nothing to tell here.
#[test]
fn a_chain_with_no_key_is_told_when_its_deliveries_cannot_be_read() {
    let of = |newest: Newest| {
        InSink::of(&Seen {
            newest,
            delivered: Err("no".into()),
            view: None,
            record: true,
        })
    };
    let shown = Newest::Unverified {
        seq: 2,
        head_hash: "ab".repeat(32),
        why: "no key".into(),
    };
    let unread = InSink::Unread("the deliveries could not be read: no".into());
    assert_eq!(of(shown), Some(unread.clone()));
    assert_eq!(of(Newest::Nothing), Some(unread));
    assert_eq!(of(Newest::NoSink), None);
    assert_eq!(of(Newest::Late), None);
}

/// A chain that loses its keys while a run asks the sink again, and gets nothing or an older
/// checkpoint then: it is told by the first answer, which is quiet when the database holds that
/// record. A second answer that cannot be read is told as that.
#[test]
fn the_first_answer_is_compared_when_the_second_says_less() {
    let Some(mut bed) = Bed::new("the_first_answer_is_compared_when_the_second_says_less") else {
        return;
    };
    for (name, held, second) in [
        ("acme", true, "older"),
        ("beta", true, "nothing"),
        ("gamma", false, "older"),
        ("delta", false, "nothing"),
        ("zeta", true, "refused"),
        // The record is there, and the head is below it.
        ("short", false, "nothing"),
    ] {
        bed.key(name);
        bed.key("other");
        let older = bed.write(name, 1);
        let own = bed.write(name, 1);
        // Signed by a key that the chain does not have, so that the run asks again.
        let first = Checkpoint::sign_in(
            &bed.keys["other"].detached_signer(),
            &ChainRef::of(&t(name)),
            2,
            &if held || name == "short" {
                own.checkpoint.head_hash
            } else {
                "ab".repeat(32)
            },
            time::OffsetDateTime::now_utc(),
        );
        let first = Mutex::new(Some(ShippedCheckpoint::new(&first.unwrap(), None)));
        if name == "short" {
            damage(
                &bed,
                "UPDATE tenant_audit_heads SET seq = 1 WHERE tenant = 'short'",
            );
        }
        let audit = Arc::clone(&bed.audit);
        // Until the second answer.
        let healed = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let sink = Sink {
            holds: BTreeMap::from_iter((second == "older").then(|| (name.to_owned(), older))),
            refuses: (second == "refused").then(|| name.to_owned()),
            healed: Arc::clone(&healed),
            on_read: Some(Box::new(move |asked: &str| {
                let first = (asked == name).then(|| first.lock().unwrap().take());
                let first = first.flatten()?;
                close(&audit, name);
                healed.store(false, Ordering::Relaxed);
                Some(first)
            })),
            ..Sink::default()
        };
        let check = bed.check(sink, true, &[]).holding(true);
        let (said, unjudged, unserved) = told_of_no_key(&check);
        let quiet = held && second != "refused";
        let want = if quiet { (0, 1) } else { (1, 0) };
        assert_eq!((unjudged, unserved), want, "{name}: {said}");
        let line = format!("tenant={name} seq=2 in_database=false");
        assert_eq!(said.contains(&line), !held, "{name}: {said}");
        let unread = format!("tenants={name} reason=the sink said no");
        assert_eq!(said.contains(&unread), second == "refused", "{said}");
    }
}
