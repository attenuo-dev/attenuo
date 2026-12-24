//! The whole server while the keys of its audit log and of its stored values cannot be used
//! (ADR-0040 section 4): every call is denied, every refusal and every lease revocation is in
//! the chain with its header only, nothing else is written, and all of it works again once the
//! keys do.

use std::cell::RefCell;
use std::rc::Rc;
use std::sync::atomic::{AtomicUsize, Ordering};

use attenuo_audit::record_seal::testing::{TestRecordSealer, TestRecordSealing};
use attenuo_audit::record_seal::ChainKeyRecords;
use attenuo_audit::value_seal::testing::{unavailable, Call, TestSealing};
use attenuo_audit::{AuditEntry, SealingFault, SqliteAudit};
use attenuo_core::{Decision, DecisionRecord, LeaseId, RecordKind, ToolCall};

use super::*;
use crate::config::AgentConfig;

const SECRET: &str = "coder-pass";
const KEY: &str = "encryption_key_unavailable";

/// `record` is a denial for keys that cannot be used.
fn is_denial(record: &DecisionRecord) {
    assert_eq!((&record.decision, &*record.reason), (&Decision::Deny, KEY));
}

/// The error of keys that fail as `fault`, as the key service's own.
fn kms_fault(fault: SealingFault) -> WrapErrorKind {
    match fault {
        SealingFault::Withdrawn => WrapErrorKind::KeyDisabled,
        _ => WrapErrorKind::Unavailable,
    }
}

/// What else a test sets in the server's config.
type Change = Box<dyn FnOnce(&mut Config)>;

struct Sealed {
    s: Server,
    d: Deployment,
    /// The keys of the records. Those of the values are the deployment's.
    sealer: Arc<TestRecordSealer>,
}

impl Sealed {
    async fn start() -> Self {
        Self::on(Deployment::default()).await
    }

    async fn on(d: Deployment) -> Self {
        Self::with(d, None, Box::new(|_| {})).await
    }

    async fn with(d: Deployment, notify: Option<&str>, change: Change) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = Server::database(&dir);
        drop(SqliteAudit::open(&path).unwrap());
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch("UPDATE audit_meta SET value = '3' WHERE key = 'min_reader_version'")
            .unwrap();
        attenuo_audit::read_as_sealed_build_for_tests(&path);
        let seen = Rc::new(RefCell::new(Weak::new()));
        let of = seen.clone();
        crate::state::AUDIT_FOR_TESTS.set(Some(Box::new(move |audit| {
            *of.borrow_mut() = Arc::downgrade(audit);
        })));
        let s = Server::start_with(&d, dir, notify, |cfg| {
            let sha256 = attenuo_core::digest::sha256_bytes(SECRET.as_bytes());
            cfg.agents = vec![AgentConfig::with_secret_sha256("coder", sha256)];
            change(cfg);
        })
        .await;
        let audit: Arc<SqliteAudit> = seen.borrow().upgrade().expect("the server's audit log");
        let log: Arc<dyn ChainKeyRecords> = audit.clone();
        let rows = SqliteLeaseStore::open(&path).unwrap();
        let tenant = TenantId::default_tenant();
        let tenants = std::slice::from_ref(&tenant);
        let sealing = TestRecordSealing::new(tenants, &rows, Arc::downgrade(&log));
        let sealer = sealing.sealer(&tenant).clone();
        audit.set_record_sealing(sealing).unwrap();
        Self { s, d, sealer }
    }

    fn lose_the_keys(&self, fault: SealingFault) {
        self.d.lose_the_keys(kms_fault(fault));
        self.sealer.go_down(Some(fault));
    }

    fn find_the_keys(&self) {
        self.d.find_the_keys();
        self.sealer.go_down(None);
    }

    /// The entries after the first `from`.
    fn entries(&self, from: usize) -> Vec<AuditEntry> {
        let all = self.s.state.unscoped_audit().range(1, 1000).unwrap();
        all.into_iter().skip(from).collect()
    }

    fn count(&self) -> usize {
        self.entries(0).len()
    }

    /// The one entry written since `before`, which holds its header only: a denial for a key.
    fn denied(&self, before: usize, leases: &[&str]) -> AuditEntry {
        let [e] = &self.entries(before)[..] else {
            panic!("not one entry: {:?}", self.entries(before));
        };
        assert!(e.is_header_only(), "{e:?}");
        is_denial(&e.record);
        let held: Vec<&str> = e.record.leases.iter().map(|l| l.0.as_str()).collect();
        assert_eq!(held, leases);
        assert_eq!(e.record.originating_subject, "");
        e.clone()
    }

    async fn exchange(&self, token: &str) -> (StatusCode, Value) {
        let body = json!({
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": token,
            "subject_token_type": "urn:ietf:params:oauth:token-type:jwt",
            "actor": "coder",
            "authorization_details": [{
                "type": "attenuo_capabilities",
                "capabilities": [{"server": "github", "tool": "read_web"}],
            }],
            "client_id": "coder",
            "client_secret": SECRET,
        });
        let request = self.s.client.post(self.s.http.url("/token")).json(&body);
        let resp = request.send().await.unwrap();
        (resp.status(), resp.json().await.unwrap_or(Value::Null))
    }

    /// The record of the sealed entry `e`.
    fn opened(&self, e: &AuditEntry) -> DecisionRecord {
        let keys = self.sealer.keys();
        let envelope = e.envelope().expect("a sealed entry");
        keys.dek.open_record(&keys.index, envelope).unwrap()
    }

    fn verifies(&self) {
        let report = self.s.state.unscoped_audit().verify_chain().unwrap();
        assert!(report.ok, "{report:?}");
    }
}

const FAULTS: [SealingFault; 2] = [SealingFault::Unavailable, SealingFault::Withdrawn];

fn read_web() -> Value {
    json!({"name": "read_web", "arguments": {"repo": "x"}})
}

/// Every call that gets as far as the policy is denied for the key, one it allows and one that
/// needs an approval alike, and one refused before that keeps its own reason. Nothing reaches the
/// upstream or asks for an approval, and each denial is one entry with its header only.
#[tokio::test]
async fn calls_are_denied_and_recorded_while_the_keys_are_out() {
    for fault in FAULTS {
        let t = Sealed::start().await;
        let (token, lease) = t.s.root("alice").await;
        let v = t.s.call(&token, read_web()).await;
        assert!(v.get("result").is_some(), "{v}");
        let forwarded = || t.s.upstream.recorded_calls().len();
        let sent = forwarded();

        t.lose_the_keys(fault);
        for (params, reason) in [
            (read_web(), KEY),
            (
                json!({"name": "delete_repo", "arguments": {"repo": "alice/site"}}),
                KEY,
            ),
            (
                json!({"name": "no_such_tool", "arguments": {}}),
                "tool_not_listed",
            ),
        ] {
            let before = t.count();
            let v = t.s.call(&token, params.clone()).await;
            let data = &v["error"]["data"];
            assert_eq!(data["reason"], reason, "{fault:?} {params}: {v}");
            assert_eq!(data.get("approval_id"), None, "{v}");
            let e = t.denied(before, &[&lease]);
            assert_eq!(e.record.kind, RecordKind::Decision);
            assert_eq!(data["decision_id"], e.record.id.to_string(), "{v}");
        }
        assert_eq!(forwarded(), sent, "a denied call was forwarded");
        assert_eq!(
            t.s.stored("SELECT CAST(count(*) AS TEXT) FROM approvals"),
            "0"
        );
        let metrics = t.s.state.metrics.render();
        let counted = format!("decisions_total{{decision=\"deny\",reason=\"{KEY}\"}} 2");
        assert!(metrics.contains(&counted), "{metrics}");

        t.find_the_keys();
        let before = t.count();
        let v = t.s.call(&token, read_web()).await;
        assert!(v.get("result").is_some(), "{v}");
        assert!(t.entries(before).iter().all(AuditEntry::is_sealed));
        t.verifies();
        t.s.stop().await;
    }
}

/// A call whose keys come back between its decision, which could not be recorded, and the record
/// of its denial is still denied; that record is whole and sealed.
#[tokio::test]
async fn a_call_denied_for_a_key_that_came_back_is_recorded_whole() {
    let t = Sealed::start().await;
    let (token, _) = t.s.root("alice").await;
    t.s.call(&token, read_web()).await;
    // The append of the decision: once for its unit, and no more.
    t.sealer
        .fail_prepare(attenuo_audit::record_seal::testing::unavailable());
    let before = t.count();
    let v = t.s.call(&token, read_web()).await;
    assert_eq!(v["error"]["data"]["reason"], KEY, "{v}");
    let [e] = &t.entries(before)[..] else {
        panic!("{:?}", t.entries(before));
    };
    assert!(e.is_sealed(), "{e:?}");
    is_denial(&e.record);
    let id = e.record.id.to_string();
    assert_eq!(v["error"]["data"]["decision_id"], id);
    t.verifies();
    t.s.stop().await;
}

/// Token requests answer 503, withdrawn keys or not, and store no lease and no new expiry. An
/// exchange and a renewal, which name a run, leave a denial in the chain.
#[tokio::test]
async fn token_requests_are_refused_and_recorded_while_the_keys_are_out() {
    for fault in FAULTS {
        let t = Sealed::start().await;
        let (token, lease) = t.s.root("alice").await;
        let leases = || {
            t.s.stored("SELECT CAST(count(*) AS TEXT) || max(expires_at) FROM leases")
        };
        let had = leases();
        t.s.clock.advance(Duration::from_secs(5));
        t.lose_the_keys(fault);

        let before = t.count();
        let refused = |(status, v): (StatusCode, Value)| {
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{fault:?}: {v}");
            assert_eq!(v["code"], KEY, "{v}");
            v
        };
        refused(t.s.mint("bob").await);
        assert_eq!(t.count(), before, "a root token has no run to deny");
        for answer in [t.exchange(&token).await, t.s.renew(&token).await] {
            refused(answer);
        }
        let denied = t.entries(before);
        assert_eq!(denied.len(), 2, "{denied:?}");
        for e in &denied {
            assert!(e.is_header_only(), "{e:?}");
            is_denial(&e.record);
            assert_eq!(e.record.leases[0].0, lease);
        }
        assert_eq!(leases(), had, "{fault:?}");

        t.find_the_keys();
        let (status, v) = t.s.renew(&token).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        t.verifies();
        t.s.stop().await;
    }
}

/// A revocation by lease and by chain takes effect and is recorded with the operator and the
/// leases, with no key.
#[tokio::test]
async fn revocations_are_recorded_while_the_keys_are_out() {
    for fault in FAULTS {
        let t = Sealed::start().await;
        let (_, one) = t.s.root("alice").await;
        let (_, other) = t.s.root("bob").await;
        t.lose_the_keys(fault);
        let by_lease = format!("/admin/leases/{one}/revoke");
        let by_chain = json!({"chain_id": other, "reason": "left"});
        for (lease, path, body) in [
            (&one, by_lease.as_str(), json!({"reason": "left"})),
            (&other, "/admin/leases/revoke", by_chain),
        ] {
            let before = t.count();
            let (status, v) = t.s.admin(path, Some(body)).await;
            assert_eq!(status, StatusCode::OK, "{fault:?}: {v}");
            let [e] = &t.entries(before)[..] else {
                panic!("{:?}", t.entries(before));
            };
            assert!(e.is_header_only(), "{e:?}");
            assert_eq!(e.record.kind, RecordKind::LeaseRevoke);
            assert_eq!(e.record.originating_subject, "urn:attenuo:admin");
            assert_eq!(e.record.leases, [LeaseId::new(lease)]);
            assert_eq!(v["audit_id"], e.record.id.to_string(), "{v}");
            let (_, v) = t.s.admin(&format!("/admin/leases/{lease}"), None).await;
            assert_eq!(v["active"], false, "{v}");
        }
        t.verifies();
        t.s.stop().await;
    }
}

/// A server whose stored values are sealed with `values`, and that tells `url` of revocations.
async fn with_values(values: &Arc<TestSealing>, url: &str) -> Sealed {
    let of = values.clone();
    crate::state::SHARE_FOR_TESTS.set(Some(Box::new(move |store, _| {
        Arc::new(store.with_value_sealing(of))
    })));
    let d = Deployment {
        values: Values::Clear,
        ..Deployment::default()
    };
    Sealed::with(d, Some(url), Box::new(|_| {})).await
}

/// The first `n` notices of revocations that `got` holds, once it does.
async fn notices(got: &Mutex<Vec<Value>>, n: usize) -> Vec<Value> {
    for _ in 0..400 {
        let have: Vec<Value> = {
            let got = got.lock().unwrap();
            let of = |v: &&Value| v["type"] == "lease.revoked";
            got.iter().filter(of).cloned().collect()
        };
        if have.len() >= n {
            return have;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("no {n} notices: {:?}", got.lock().unwrap());
}

fn revoked_total(t: &Sealed) -> u64 {
    let metrics = t.s.state.metrics.render();
    let line = metrics
        .lines()
        .find_map(|l| l.strip_prefix("attenuo_leases_revoked_total "));
    line.map_or(0, |n| n.parse().unwrap())
}

/// A revocation by user that loses its keys after it revoked leases has a record of them, whose
/// reason says that it did not finish, or its header only when the keys of the records are out
/// too. Its answer is the error, and the leases are counted and in a notice all the same.
#[tokio::test]
async fn an_unfinished_revocation_by_user_is_recorded() {
    let values = Arc::new(TestSealing::default());
    let (got, hook) = receiver().await;
    let t = with_values(&values, &hook.url("/hook")).await;
    for (n, header_only) in [(1, false), (2, true)] {
        values.on_call(|_, _| Ok(()));
        let (_, lease) = t.s.root("alice").await;
        let body = json!({"user": "alice", "reason": "left"});
        let before = t.count();
        // The lookup before the first pass is answered, and the one after it is not.
        let lookups = AtomicUsize::new(0);
        values.on_call(move |_, call| match call {
            Call::Lookup { fresh: true } if lookups.fetch_add(1, Ordering::SeqCst) > 0 => {
                Err(unavailable("the key service went away"))
            }
            _ => Ok(()),
        });
        if header_only {
            t.sealer.go_down(Some(SealingFault::Unavailable));
        }
        let (status, v) = t.s.admin("/admin/leases/revoke", Some(body)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{v}");
        assert_eq!(v["detail"], crate::error::REVOKED_IN_PART_DETAIL, "{v}");
        let [e] = &t.entries(before)[..] else {
            panic!("{:?}", t.entries(before));
        };
        assert_eq!(e.record.kind, RecordKind::LeaseRevoke);
        assert_eq!(e.record.leases, [LeaseId::new(&lease)]);
        assert_eq!(e.is_header_only(), header_only);
        if header_only {
            // The header of any revocation: nothing says that this one did not finish.
            assert_eq!(e.record.reason, "admin_action");
        } else {
            assert_eq!(e.record.reason, "admin_action_unfinished");
            let arguments = json!({
                "selector": {"user": "alice"},
                "reason": "left",
                "revoked": 1,
                "listed": 1,
                "truncated": false,
                "finished": false,
            });
            let call = ToolCall::new("attenuo", "admin.lease.revoke", arguments);
            let opened = t.opened(e);
            assert_eq!(opened.arguments_digest, call.arguments_digest());
        }
        let notice = notices(&got, n).await.pop().unwrap();
        assert_eq!(notice["lease_ids"], json!([lease]), "{notice}");
        assert_eq!(notice["revoked"], 1, "{notice}");
        let id = e.record.id.to_string();
        assert_eq!(notice["audit_record_id"], id, "{notice}");
        assert_eq!(revoked_total(&t), n as u64);
    }
    t.sealer.go_down(None);
    t.verifies();
    t.s.stop().await;
}

/// What a failed revocation revoked with a record, as each try on Postgres does, gets no second
/// one, and is counted and in the notice with the rest.
#[tokio::test]
async fn leases_with_a_record_are_in_the_notice_of_an_unfinished_revocation() {
    let values = Arc::new(TestSealing::default());
    let (got, hook) = receiver().await;
    let t = with_values(&values, &hook.url("/hook")).await;
    let (_, one) = t.s.root("alice").await;
    let (_, two) = t.s.root("alice").await;
    let error = |recorded: &[&String], unrecorded: &[&String]| {
        let of = |ids: &[&String]| ids.iter().map(|l| LeaseId::new(*l)).collect();
        unavailable("the key service went away").after_a_revocation(of(recorded), of(unrecorded))
    };
    for (n, e, own_record, revoked) in [
        (1, error(&[&one, &two], &[]), None, 2),
        (2, error(&[&one], &[&two]), Some(&two), 4),
    ] {
        let before = t.count();
        let state = t.s.state.clone();
        tokio::task::spawn_blocking(move || {
            let tenant = state.tenants().default_tenant();
            crate::routes::admin::record_in_part(
                &state,
                tenant,
                &crate::operators::AdminIdentity::legacy(),
                &e,
                &|out| (out.revoked.clone(), json!({}), out.revoked.len() as u64),
                &json!({"user": "alice"}),
                "left",
                state.now(),
            );
        })
        .await
        .unwrap();
        let entries = t.entries(before);
        let named: Vec<_> = entries.iter().map(|e| e.record.leases.clone()).collect();
        let want: Vec<_> = own_record
            .iter()
            .map(|l| vec![LeaseId::new(l.as_str())])
            .collect();
        assert_eq!(named, want);
        let notice = notices(&got, n).await.pop().unwrap();
        let mut ids: Vec<&str> = notice["lease_ids"]
            .as_array()
            .unwrap()
            .iter()
            .map(|l| l.as_str().unwrap())
            .collect();
        ids.sort_unstable();
        let mut both = [one.as_str(), two.as_str()];
        both.sort_unstable();
        assert_eq!(ids, both, "{notice}");
        assert_eq!(notice["revoked"], 2, "{notice}");
        let id = entries.first().map(|e| e.record.id.to_string());
        assert_eq!(notice["audit_record_id"], json!(id), "{notice}");
        assert_eq!(revoked_total(&t), revoked);
    }
    t.s.stop().await;
}

/// The keys of the audit log go after an approval is decided and before the decision is recorded:
/// the answer is that of the key, not an internal error, and no call can use the grant. The two
/// are written apart here, so the approval is gone.
#[tokio::test]
async fn a_decision_whose_record_has_no_key_says_so() {
    for (fault, status, code) in [
        (
            SealingFault::Unavailable,
            StatusCode::SERVICE_UNAVAILABLE,
            KEY,
        ),
        (
            SealingFault::Withdrawn,
            StatusCode::GONE,
            "encryption_key_withdrawn",
        ),
    ] {
        let t = Sealed::start().await;
        let (token, _) = t.s.root("alice").await;
        let id = t.s.gated(&token, "alice/site").await;
        let before = t.count();
        let sealer = t.sealer.clone();
        crate::routes::approvals::on_decided(&id, move || sealer.go_down(Some(fault)));
        let path = format!("/admin/approvals/{id}");
        let grant = json!({"decision": "grant"});
        let (got, v) = t.s.admin(&path, Some(grant.clone())).await;
        assert_eq!((got, &v["code"]), (status, &json!(code)), "{v}");
        assert_eq!(t.count(), before, "no record of the decision");
        t.find_the_keys();
        let (got, v) = t.s.admin(&path, Some(grant)).await;
        assert_ne!(got, StatusCode::OK, "{v}");
        let again = t.s.gated(&token, "alice/site").await;
        assert_ne!(again, id, "the agent asks again");
        t.verifies();
        t.s.stop().await;
    }
}

/// A policy with a rule that forbids a call, and limits on the others.
const FORBIDS: &str = r#"
@id("allow")
permit(principal, action, resource);

@id("no-deletes")
forbid(principal, action == Action::"github/delete_repo", resource);
"#;

/// The argument `n` of every call of [`Sealed::evaluate_as`].
const AMOUNT: u64 = 987_654;

impl Sealed {
    /// A run whose `read_web` may be called `max` times: its token and its lease.
    async fn limited(&self, max: u64) -> (String, String) {
        self.with_limits(json!({"calls": max})).await
    }

    /// As that, with the limits `limits` on `read_web`.
    async fn with_limits(&self, limits: Value) -> (String, String) {
        let body = json!({
            "subject": "alice",
            "issuer": "https://idp.example",
            "agent": "planner",
            "capabilities": [
                {"server": "github", "tool": "read_web", "limits": limits},
                "github:delete_repo",
            ],
        });
        let (status, v) = self.s.admin("/admin/root-token", Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        let text = |k: &str| v[k].as_str().unwrap().to_owned();
        (text("access_token"), text("lease"))
    }

    /// The AuthZEN answer about `tool`, with `token`, asked by the PEP `gateway` when `pep`.
    async fn evaluate_as(&self, token: &str, tool: &str, pep: bool) -> Value {
        let mut body = json!({
            "subject": {"type": "agent", "id": ""},
            "action": {"name": tool},
            "resource": {"type": "tool", "id": format!("github/{tool}")},
            "context": {"input": {"repo": "x", "n": AMOUNT}},
        });
        if pep {
            body["pep_id"] = json!("gateway");
            body["pep_secret"] = json!(SECRET);
        }
        let url = self.s.http.url("/access/v1/evaluation");
        let req = self.s.client.post(url).bearer_auth(token).json(&body);
        let resp = req.send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        resp.json().await.unwrap()
    }
}

/// What is logged while `f` runs. The test's runtime has one thread, and the server runs there too.
async fn logged<F: std::future::Future>(f: F) -> (F::Output, String) {
    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Lines {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let lines = Lines::default();
    let writer = lines.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .finish();
    // One that lives as long as the process keeps tracing's cached interest in these events when
    // another test drops its own.
    static KEEP: OnceLock<tracing::Dispatch> = OnceLock::new();
    KEEP.get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry()));
    let guard = tracing::subscriber::set_default(subscriber);
    let out = f.await;
    drop(guard);
    let text = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
    (out, text)
}

/// A call the policy forbids, one past its limit and one of a revoked run are all denied for the
/// key while it is out, and the answer says nothing else: not the rule, not what is left of the
/// limit, not why the key failed. With the keys there it says all of that.
#[tokio::test]
async fn a_call_denied_for_another_cause_says_only_that_the_keys_are_out() {
    // The two who are given diagnostics: a PEP, and with `diagnostics = "always"` everyone.
    for (fault, pep) in FAULTS.into_iter().zip([false, true]) {
        let change = move |cfg: &mut Config| {
            std::fs::write(cfg.policy.policies_path.as_ref().unwrap(), FORBIDS).unwrap();
            if pep {
                let sha256 = attenuo_core::digest::sha256_bytes(SECRET.as_bytes());
                cfg.peps = vec![crate::config::PepConfig::with_secret_sha256(
                    "gateway", sha256,
                )];
            } else {
                cfg.authzen.diagnostics = crate::config::AuthzenDiagnostics::Always;
            }
            cfg.logging.redact_subjects = pep;
        };
        let t = Sealed::with(Deployment::default(), None, Box::new(change)).await;
        let (token, lease) = t.limited(1).await;
        let (summed, summed_lease) = t.with_limits(json!({"sum": {"arg": "n", "max": 9}})).await;
        let (gone, gone_lease) = t.limited(1).await;
        let v = t.evaluate_as(&token, "read_web", pep).await;
        assert_eq!(v["decision"], true, "{v}");
        let revoke = format!("/admin/leases/{gone_lease}/revoke");
        let (status, _) = t.s.admin(&revoke, Some(json!({}))).await;
        assert_eq!(status, StatusCode::OK);
        let cases = [
            (&token, &lease, "delete_repo", "policy_deny"),
            (&token, &lease, "read_web", "budget_exhausted"),
            (&summed, &summed_lease, "read_web", "budget_exhausted"),
            (&gone, &gone_lease, "read_web", "lease_revoked"),
        ];
        for (token, of, tool, reason) in cases {
            let v = t.evaluate_as(token, tool, pep).await;
            assert_eq!(v["context"]["reason"], reason, "{v}");
            if reason == "budget_exhausted" {
                if of == &lease {
                    assert_eq!(v["context"]["budget"]["calls_remaining"], 0, "{v}");
                }
                assert_ne!(v["context"]["diagnostics"], json!([]), "{v}");
            }
        }

        t.lose_the_keys(fault);
        for (token, lease, tool, reason) in cases {
            let before = t.count();
            let (v, log) = logged(t.evaluate_as(token, tool, pep)).await;
            let e = t.denied(before, &[lease]);
            // The operator's log has what the answer and the record leave out.
            let id = e.record.id.to_string();
            let line = log
                .lines()
                .find(|l| l.contains(&id) && l.contains("while the keys of its records"));
            let line = line.unwrap_or_else(|| panic!("no line of {id}: {log}"));
            for part in [&format!("decided=\"{reason}\""), tool, "planner", "github"] {
                assert!(line.contains(part), "{part}: {line}");
            }
            assert_eq!(line.contains("alice"), !pep, "{line}");
            // It is in the clear, so it has the limit and not what the call asked for.
            assert_eq!(line.contains("limit=Some("), reason == "budget_exhausted");
            assert!(!line.contains(&AMOUNT.to_string()), "{line}");
            if reason == "policy_deny" {
                assert!(line.contains("no-deletes"), "{line}");
            }
            let only = json!({
                "decision": false,
                "context": {
                    "reason": KEY,
                    "policy_ids": [],
                    "diagnostics": [crate::authz::KEY_UNAVAILABLE_DIAGNOSTIC],
                    "decision_id": e.record.id.to_string(),
                },
            });
            assert_eq!(v, only, "{fault:?} {reason}");
        }
        // One the policy allows, whose record fails: why it failed is not told either.
        let (other, _) = {
            t.find_the_keys();
            let run = t.limited(1).await;
            t.lose_the_keys(fault);
            run
        };
        let (v, log) = logged(t.evaluate_as(&other, "read_web", pep)).await;
        assert_eq!(v["context"]["reason"], KEY, "{v}");
        let answered = format!("reason=\"{KEY}\" decided=\"policy_allow\"");
        assert!(log.contains(&answered), "{log}");
        let told = json!([crate::authz::KEY_UNAVAILABLE_DIAGNOSTIC]);
        assert_eq!(v["context"]["diagnostics"], told, "{v}");
        assert_eq!(v["context"].get("budget"), None, "{v}");
        // It took nothing from the limit.
        t.find_the_keys();
        let v = t.evaluate_as(&other, "read_web", pep).await;
        assert_eq!(v["decision"], true, "{v}");
        let v = t.evaluate_as(&other, "read_web", pep).await;
        assert_eq!(v["context"]["reason"], "budget_exhausted", "{v}");
        t.s.stop().await;
    }
}

/// An approval a call took is given back when the call cannot be recorded: the same call may use
/// it once the keys are back.
#[tokio::test]
async fn an_approval_taken_while_the_keys_are_out_is_given_back() {
    let t = Sealed::start().await;
    let (token, _) = t.s.root("alice").await;
    let id = t.s.gated(&token, "alice/site").await;
    t.s.grant(&id).await;
    // The keys of the records only: the approval can still be read, and is taken.
    t.sealer.go_down(Some(SealingFault::Unavailable));
    let v = t.s.delete(&token, "alice/site").await;
    assert_eq!(v["error"]["data"]["reason"], KEY, "{v}");
    let state = "SELECT state FROM approvals";
    assert_eq!(t.s.stored(state), "granted");
    t.sealer.go_down(None);
    let v = t.s.delete(&token, "alice/site").await;
    assert!(v.get("result").is_some(), "{v}");
    assert_eq!(t.s.stored(state), "consumed");
    t.verifies();
    t.s.stop().await;
}

impl Sealed {
    /// The page `GET /admin/audit?{query}`, and how often a key was asked for to open an entry
    /// for it.
    async fn page(&self, query: &str) -> (Value, usize) {
        let before = self.sealer.opened();
        let (status, v) = self.s.admin(&format!("/admin/audit?{query}"), None).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        (v, self.sealer.opened() - before)
    }
}

/// `GET /admin/audit` shows a sealed entry with the record it holds. While the keys are out it
/// answers all the same: the sealed entries have their clear header and say why, the clear ones
/// are as before, a denial written during the outage among them, and an unreachable key service
/// is asked once for the page.
#[tokio::test]
async fn the_audit_list_shows_sealed_entries_opened_or_says_why_not() {
    for (fault, content) in [
        (SealingFault::Unavailable, "key_unavailable"),
        (SealingFault::Withdrawn, "key_withdrawn"),
    ] {
        let t = Sealed::start().await;
        let (token, lease) = t.s.root("alice").await;
        for _ in 0..2 {
            let v = t.s.call(&token, read_web()).await;
            assert!(v.get("result").is_some(), "{v}");
        }
        let sealed = |all: &[AuditEntry]| all.iter().filter(|e| e.is_sealed()).count();
        let entries = t.entries(0);
        let (page, asked) = t.page("limit=1000").await;
        let shown = page["entries"].as_array().unwrap();
        assert_eq!((shown.len(), asked), (entries.len(), sealed(&entries)));
        assert!(asked >= 3 && asked < entries.len(), "{asked}");
        for (v, e) in shown.iter().zip(&entries) {
            if e.is_sealed() {
                assert_eq!(v["content"], "opened", "{v}");
                assert_eq!(v["record"], json!(t.opened(e)));
                let of = v["record"]["originating_subject"].as_str().unwrap();
                assert!(["alice", "urn:attenuo:admin"].contains(&of), "{v}");
            } else {
                assert_eq!(*v, json!(e));
            }
        }
        // The entry read to see that more follow is not opened.
        let last = entries.len();
        let (two, asked) = t.page(&format!("order=desc&limit=2&to={last}")).await;
        assert_eq!(asked, 2);
        assert!(two["next_cursor"].is_string(), "{two}");
        assert_eq!(two["entries"], json!([shown[last - 1], shown[last - 2]]));

        t.lose_the_keys(fault);
        t.s.call(&token, read_web()).await;
        let denial = t.denied(last, &[&lease]);
        let (out, asked) = t.page("limit=1000").await;
        assert_eq!(asked, 1, "{fault:?}: all are sealed under the same keys");
        let without = out["entries"].as_array().unwrap();
        assert_eq!(without.len(), last + 1);
        assert_eq!(without[last], json!(denial));
        for ((v, e), before) in without.iter().zip(&entries).zip(shown) {
            if e.is_sealed() {
                assert_eq!(v["content"], content, "{v}");
                assert!(v["record"]["sealed"].is_string(), "{v}");
                assert!(v["record"].get("originating_subject").is_none(), "{v}");
                let subject = v["record"]["subject"].as_str().unwrap();
                assert!(subject.starts_with("t1:"), "{v}");
                assert_eq!(v["entry_hash"], before["entry_hash"]);
            } else {
                assert_eq!(v, before);
            }
        }
        let text = out.to_string();
        for content in ["alice", "read_web", "planner"] {
            assert!(!text.contains(content), "{content}: {text}");
        }
        // A page of clear entries only asks for no key.
        let (_, asked) = t.page("to=2").await;
        assert_eq!(asked, 0);

        t.find_the_keys();
        let (again, _) = t.page(&format!("limit=1000&to={last}")).await;
        assert_eq!(again["entries"], page["entries"]);
        t.s.stop().await;
    }
}

/// No lock of the store is held while an entry of the page is opened: the store is read and
/// written then.
#[tokio::test]
async fn the_store_is_free_while_an_entry_of_a_page_is_opened() {
    let t = Sealed::start().await;
    let (token, _) = t.s.root("alice").await;
    t.s.call(&token, read_web()).await;
    let (log, before) = (t.s.state.unscoped_audit().clone(), t.count());
    let (tell, told) = std::sync::mpsc::channel();
    t.sealer.after_open(move || {
        // From another thread, which a held lock or connection would keep out.
        let writer = std::thread::spawn(move || {
            let mut r = log.range(1, 1000).unwrap().pop().unwrap().record;
            r.id = uuid::Uuid::new_v4();
            log.append(r).unwrap();
            tell.send(()).unwrap();
        });
        told.recv_timeout(Duration::from_secs(20))
            .expect("the store is free");
        writer.join().unwrap();
    });
    let (page, _) = t.page("limit=1000").await;
    assert_eq!(page["entries"].as_array().unwrap().len(), before);
    assert_eq!(t.count(), before + 1);
    t.s.stop().await;
}

/// With no sealed entry the whole answer is what it was: the entries as the log has them, and no
/// member more.
#[tokio::test]
async fn the_audit_list_of_a_clear_log_is_as_before() {
    let s = Server::start(&Deployment::default(), tempfile::tempdir().unwrap(), None).await;
    let (token, _) = s.root("alice").await;
    s.call(&token, read_web()).await;
    let entries = s.state.unscoped_audit().range(1, 1000).unwrap();
    assert!(entries.len() >= 2 && entries.iter().all(|e| !e.is_sealed()));
    let url = s.http.url("/admin/audit?limit=1000");
    let request = s.client.get(url).bearer_auth(&s.admin);
    let body = request.send().await.unwrap().text().await.unwrap();
    let want = json!({
        "entries": entries,
        "next_cursor": null,
        "head": entries.len(),
        "first": 1,
    });
    assert_eq!(body, want.to_string());
    s.stop().await;
}
