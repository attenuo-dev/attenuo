//! The chain of a tenant that a tenants reload takes out gets a last checkpoint
//! ([`crate::tenancy::last_checkpoints`]), and a retire shows how far the chain is signed: one that
//! nothing signed is retired only when the operator accepts that.

use std::sync::{mpsc, Mutex};

use attenuo_audit::{ChainSigned, TENANT_RETIRED_UNSIGNED};

use super::*;
use crate::routes::REASON_ADMIN_ACTION;

fn chain_signed(s: &Server, tenant: &str) -> ChainSigned {
    s.state
        .unscoped_audit()
        .tenant_chain_signed(&tenant_id(tenant))
        .unwrap()
}

/// Run `hook` with the name of each tenant that a reload of `s` is about to ask a last checkpoint
/// for.
fn before_last_checkpoints(s: &Server, hook: impl Fn(&str) + Send + Sync + 'static) {
    let tenancy = s.state.tenancy().unwrap();
    *tenancy.before_last_checkpoints.lock().unwrap() = Some(Arc::new(hook));
}

/// The reasons of the `allow` records of a retire of `acme`: in its chain, in the platform's.
fn reasons(s: &Server) -> [Vec<String>; 2] {
    [tenant_id("acme"), TenantId::platform()].map(|chain| {
        let rows = s
            .state
            .unscoped_audit()
            .chain_range(&chain, 1, 10_000)
            .unwrap();
        rows.into_iter()
            .filter(|e| e.record.tool == TOOL_TENANT_RETIRED)
            .filter(|e| e.record.decision == Decision::Allow)
            .map(|e| e.record.reason)
            .collect()
    })
}

/// A tenant whose chain is far from its first checkpoint is disabled, or its directory goes: the
/// reload has the chain signed up to its head, once no request reaches the tenant. The tenant is retired with no more said, the answer
/// shows how far its chain is signed, and the same party gets the name back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_taken_out_has_its_chain_signed_to_the_end() {
    for removed in [false, true] {
        let mut f = Fixture::new();
        f.config.audit.checkpoint_every = 1000;
        f.tenant("acme", true);
        f.tenant("beta", true);
        let s = f.start();
        s.activity("acme", 3);
        s.activity("beta", 3);
        assert_eq!(chain_signed(&s, "acme").signed_through, None);
        if removed {
            f.remove("acme");
        } else {
            f.tenant("acme", false);
        }
        let state = Arc::downgrade(&s.state);
        let (told, asked) = mpsc::channel();
        before_last_checkpoints(&s, move |name| {
            let (state, tenant) = (state.upgrade().unwrap(), tenant_id(name));
            let routable = state.tenants().routable(&tenant).is_some();
            let has_key = state.unscoped_audit().chain_signer_kid(&tenant).is_some();
            told.send((name.to_owned(), routable, has_key)).unwrap();
        });
        let body = s.reload().await;
        assert_eq!(body["warnings"], json!([]), "{body}");
        let asked: Vec<_> = asked.try_iter().collect();
        assert_eq!(asked, [("acme".to_owned(), false, true)]);
        assert_eq!(s.chain_kid("acme"), None);
        let ends = chain_signed(&s, "acme");
        assert_eq!((ends.head_seq, ends.signed_through), (3, Some(3)));
        assert_eq!(
            chain_signed(&s, "beta").signed_through,
            None,
            "a tenant still served waits for the timer"
        );

        let (status, body) = s.retire("acme").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            (&body["head_seq"], &body["signed_through"]),
            (&json!(4), &json!(3))
        );
        let plain = vec![REASON_ADMIN_ACTION.to_owned()];
        assert_eq!(reasons(&s), [plain.clone(), plain]);

        f.tenant("acme", true);
        s.reload().await;
        let confirm = confirm_in(&s.last_error("acme").unwrap());
        drop(s);
        f.reuse(&[("acme", &confirm)]);
        let s = f.start();
        s.reload().await;
        assert!(s.serves("acme"), "{:?}", s.last_error("acme"));
    }
}

/// A tenant that was never used is disabled: its empty chain is signed, so it is retired with no
/// more said, and its name can be served again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_name_of_a_tenant_never_used_can_be_served_again() {
    let mut f = Fixture::new();
    f.tenant("acme", true);
    let s = f.start();
    f.tenant("acme", false);
    let body = s.reload().await;
    assert_eq!(body["warnings"], json!([]), "{body}");
    let ends = chain_signed(&s, "acme");
    assert_eq!((ends.head_seq, ends.signed_through), (0, Some(0)));
    let (status, body) = s.retire("acme").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        (&body["head_seq"], &body["signed_through"]),
        (&json!(1), &json!(0))
    );
    f.tenant("acme", true);
    s.reload().await;
    let confirm = confirm_in(&s.last_error("acme").unwrap());
    drop(s);
    f.reuse(&[("acme", &confirm)]);
    let s = f.start();
    s.reload().await;
    assert!(s.serves("acme"), "{:?}", s.last_error("acme"));
}

/// The heads of the chains cannot be read for their last checkpoints: the reload goes on, and names
/// every tenant that it takes out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chains_whose_heads_cannot_be_read_are_all_named() {
    let mut f = Fixture::new();
    f.config.audit.checkpoint_every = 1000;
    for name in ["acme", "beta"] {
        f.tenant(name, true);
    }
    let s = f.start();
    for name in ["acme", "beta"] {
        s.activity(name, 1);
        f.tenant(name, false);
    }
    let path = f.config.audit.sqlite_path.clone();
    let rename = move |from: &str, to: &str| {
        let store = rusqlite::Connection::open(&path).unwrap();
        let sql = format!("ALTER TABLE {from} RENAME TO {to}");
        store.execute_batch(&sql).unwrap();
    };
    let away = rename.clone();
    before_last_checkpoints(&s, move |name| {
        if name == "acme" {
            away("tenant_checkpoints", "away");
        }
    });
    let body = s.reload().await;
    rename("away", "tenant_checkpoints");
    let warnings = body["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 1, "{body}");
    let warning = warnings[0].as_str().unwrap();
    assert!(warning.ends_with(": acme, beta"), "{warning}");
    for name in ["acme", "beta"] {
        assert!(!s.serves(name) && s.chain_kid(name).is_none(), "{name}");
        assert_eq!(chain_signed(&s, name).signed_through, None, "{name}");
    }
}

/// A key that answers nothing until the test ends, whatever deadline it is given.
struct Silent {
    public: [u8; 32],
    ends: Mutex<mpsc::Receiver<()>>,
}

impl attenuo_token::ExternalSigner for Silent {
    fn backend(&self) -> &'static str {
        "silent"
    }

    fn public_key(&self) -> Result<attenuo_token::VerifyingKey, attenuo_token::TokenError> {
        attenuo_token::VerifyingKey::from_ed25519(self.public)
    }

    fn sign(&self, _message: &[u8]) -> Result<Vec<u8>, attenuo_token::SignerError> {
        let _ = self.ends.lock().unwrap().recv();
        Err(attenuo_token::SignerError::new(
            "silent",
            attenuo_token::SignerErrorKind::Timeout,
            "the test ended",
        ))
    }
}

/// Twenty tenants are taken out at once and the key service never answers: the reload waits for one
/// budget, not for one each, takes them all out, and names the first of them with the count of the
/// others.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_service_that_never_answers_holds_a_reload_for_one_budget() {
    let mut f = Fixture::new();
    f.config.audit.checkpoint_every = 1000;
    let names: Vec<String> = (0..20).map(|i| format!("n{i:02}")).collect();
    for name in &names {
        f.tenant(name, true);
    }
    let s = f.start();
    let audit = s.state.unscoped_audit();
    let mut ends = Vec::new();
    for name in &names {
        s.activity(name, 1);
        let config = crate::state::issuer_config(&f.config).unwrap();
        let key = attenuo_token::Issuer::generate(config.clone());
        let (end, wait) = mpsc::channel();
        let silent = Silent {
            public: key.detached_signer().public_key().try_into().unwrap(),
            ends: Mutex::new(wait),
        };
        let own = attenuo_token::Issuer::with_external_signer(config, Arc::new(silent)).unwrap();
        audit
            .chain_set_signer(&tenant_id(name), Some(own.detached_signer()))
            .unwrap();
        ends.push(end);
    }
    for name in &names {
        f.tenant(name, false);
    }
    let began = Instant::now();
    let body = s.reload().await;
    let took = began.elapsed();
    assert!(took >= attenuo_audit::SIGNING_BUDGET, "{took:?}");
    assert!(took < attenuo_audit::SIGNING_BUDGET * 2, "{took:?}");
    drop(ends);
    let warnings = body["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 1, "{body}");
    let warning = warnings[0].as_str().unwrap();
    assert!(
        warning.contains("no checkpoint of the last records"),
        "{warning}"
    );
    assert!(warning.contains("n00, n01, "), "{warning}");
    assert!(
        warning.ends_with(" more") && !warning.contains("n19"),
        "{warning}"
    );
    for name in &names {
        assert!(!s.serves(name) && s.chain_kid(name).is_none(), "{name}");
    }
    let (status, body) = s.retire("n00").await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["code"], "tenant_chain_unsigned");
}

/// A tenant with no keys in force is taken out: the reload names it and signs nothing for it, also
/// when its key file is good again by then.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_held_with_no_keys_is_named_and_not_signed() {
    let mut f = Fixture::new();
    f.config.audit.checkpoint_every = 1000;
    f.tenant("acme", true);
    let s = f.start();
    s.activity("acme", 3);
    drop(s);
    let good = std::fs::read(f.key_file("acme")).unwrap();
    std::fs::write(f.key_file("acme"), "no key").unwrap();
    let s = f.start();
    assert_eq!(s.chain_kid("acme"), None);
    std::fs::write(f.key_file("acme"), good).unwrap();
    f.tenant("acme", false);
    let body = s.reload().await;
    let warnings = body["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 1, "{body}");
    let warning = warnings[0].as_str().unwrap();
    assert!(warning.contains("no keys in force"), "{warning}");
    assert!(warning.ends_with(": acme"), "{warning}");
    let ends = chain_signed(&s, "acme");
    assert_eq!((ends.head_seq, ends.signed_through), (3, None));
    // A reload that takes out nobody says nothing more.
    assert_eq!(s.reload().await["warnings"], json!([]));
}

/// Everything of `s`'s store that a retire of `acme` could change.
fn all_of(s: &Server) -> Value {
    let audit = s.state.unscoped_audit();
    let acme = tenant_id("acme");
    let chain = |t: &TenantId| {
        let rows = audit.chain_range(t, 1, 10_000).unwrap();
        rows.into_iter().map(|e| e.entry_hash).collect::<Vec<_>>()
    };
    let names = audit.tenant_names().unwrap().into_iter();
    let names: Vec<_> = names
        .map(|r| {
            (
                r.tenant.to_string(),
                r.state.as_str(),
                r.changed_at.to_string(),
                r.record_id,
            )
        })
        .collect();
    let cursors = audit.chain_export_cursors(&acme).unwrap().export_cursors();
    let cursors: Vec<_> = cursors
        .unwrap()
        .into_iter()
        .map(|c| (c.name, c.active))
        .collect();
    json!({
        "acme": chain(&acme),
        "platform": chain(&TenantId::platform()),
        "names": names,
        "cursors": cursors,
    })
}

/// A chain that nothing signed: its retire is refused and changes nothing, in the store or in
/// memory, until the operator accepts it in the one way there is. Then both records say so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_chain_nothing_signed_is_retired_only_on_the_operators_word() {
    for records in [0, 2] {
        let f = Fixture::new();
        f.tenant("acme", false);
        let s = f.start();
        s.activity("acme", records);
        s.state
            .unscoped_audit()
            .chain_export_cursors(&tenant_id("acme"))
            .unwrap()
            .export_register(
                &[ExportSinkSpec {
                    name: "siem".into(),
                    max_lag_records: None,
                    start: ExportStart::Beginning,
                }],
                s.state.now(),
            )
            .unwrap();
        let before = all_of(&s);
        let unchanged = || {
            assert_eq!(all_of(&s), before);
            assert!(still_loaded(&s));
        };
        let (status, body) = s.retire("acme").await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body["code"], "tenant_chain_unsigned");
        unchanged();
        for not_yes in ["false", "null", "\"true\"", "1", "{}", "[true]"] {
            let body = format!(r#"{{"reason": "ended", "accept_unsigned": {not_yes}}}"#);
            let path = "/admin/tenants/acme/retire";
            let (status, body) = s.send("POST", path, &platform(), &body).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{not_yes}: {body}");
            unchanged();
        }
        let (status, body) = s.retire_unsigned("acme").await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["head_seq"], json!(records + 1));
        assert_eq!(body["signed_through"], Value::Null);
        let said = vec![TENANT_RETIRED_UNSIGNED.to_owned()];
        assert_eq!(reasons(&s), [said.clone(), said]);
        assert_eq!(s.row("acme"), Some(NameState::Retired));
    }
}

/// The operator accepts what is not so: the chain is signed, and the records say nothing else.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn accepting_an_unsigned_chain_says_nothing_of_a_signed_one() {
    let f = Fixture::new();
    f.tenant("acme", true);
    let s = f.start();
    s.activity("acme", 2);
    f.tenant("acme", false);
    s.reload().await;
    let (status, body) = s.retire_unsigned("acme").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["signed_through"], json!(2));
    let plain = vec![REASON_ADMIN_ACTION.to_owned()];
    assert_eq!(reasons(&s), [plain.clone(), plain]);
}

/// What signs the chain cannot be read: nothing is retired, and the answer says that it is not
/// known.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retire_that_cannot_read_what_signs_the_chain_writes_nothing() {
    let f = Fixture::new();
    f.tenant("acme", true);
    let s = f.start();
    s.activity("acme", 2);
    f.tenant("acme", false);
    s.reload().await;
    let before = all_of(&s);
    let store = rusqlite::Connection::open(&f.config.audit.sqlite_path).unwrap();
    let move_table = |from: &str, to: &str| {
        store
            .execute_batch(&format!("ALTER TABLE {from} RENAME TO {to}"))
            .unwrap();
    };
    move_table("tenant_audit_anchors", "away");
    let (status, body) = s.retire_unsigned("acme").await;
    move_table("away", "tenant_audit_anchors");
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body["code"], "tenant_names_unavailable", "{body}");
    assert_eq!(all_of(&s), before);
    assert_eq!(s.retire("acme").await.0, StatusCode::OK);
}
