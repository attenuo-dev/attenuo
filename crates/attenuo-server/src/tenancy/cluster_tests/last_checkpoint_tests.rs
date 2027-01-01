//! The last checkpoint of the chain of a tenant that a tenants reload takes out, on a leader
//! ([`crate::tenancy::last_checkpoints`]), and the retire of a chain that nothing signed. The same
//! for SQLite is in `names_tests/last_checkpoint_tests.rs`.

use super::*;

/// How many checkpoints the store holds of `tenant`'s chain that cover its head.
fn head_signed(db: &Db, tenant: &str) -> i64 {
    db.count(&format!(
        "SELECT count(*) FROM tenant_checkpoints c JOIN tenant_audit_heads h USING (tenant) \
         WHERE tenant = '{tenant}' AND c.seq = h.seq"
    ))
}

/// The records of retires of `acme` in `chain` with `reason`.
fn retires(db: &Db, chain: &str, reason: &str) -> i64 {
    db.count(&format!(
        "SELECT count(*) FROM tenant_audit WHERE tenant = '{chain}' AND tool = '{}' \
         AND record_json::jsonb->>'reason' = '{reason}'",
        attenuo_audit::TOOL_TENANT_RETIRED
    ))
}

/// The leader of a new store whose chains are far from their first checkpoint, with the tenants
/// `acme` and `beta`.
async fn leader(db: &Db, url: &str) -> Node {
    leader_with(db, url, "").await
}

/// [`leader`], with the files of `acme` as `acme` has them.
async fn leader_with(db: &Db, url: &str, acme: &str) -> Node {
    db.set_in_config("audit", "checkpoint_every", 1000);
    for (tenant, files) in [("acme", acme), ("beta", "")] {
        db.write_tenant(tenant, files);
        db.write_key(tenant, &new_key());
    }
    let a = db.start_with("a", url, false).await.expect("a starts");
    assert_eq!(a.tick().await, Role::Leader { epoch: 1 });
    assert!(a.eventually_serving().await.is_some());
    a
}

/// A tenant is disabled before its chain has a checkpoint: the reload has it signed up to its head,
/// and the tenant is retired with no more said.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tenant_taken_out_has_its_chain_signed_to_the_end() {
    let Some(db) = Db::new("a_tenant_taken_out_has_its_chain_signed_to_the_end").await else {
        return;
    };
    let a = leader(&db, "").await;
    activity_on(&a, "acme", 3).await;
    activity_on(&a, "beta", 3).await;
    assert_eq!(head_signed(&db, "acme"), 0);
    db.write_tenant("acme", "enabled = false\n");
    let body = reload_tenants_on(&a).await.unwrap();
    assert_eq!(body["warnings"], json!([]), "{body}");
    assert_eq!(chain_signer(&a, "acme"), None);
    assert_eq!(head_signed(&db, "acme"), 1);
    assert_eq!(head_signed(&db, "beta"), 0, "it waits for the timer");
    let body = retire_on(&a, "acme").await.unwrap();
    assert_eq!(body["signed_through"], json!(3), "{body}");
    assert_eq!(body["head_seq"], json!(4), "{body}");
    for chain in ["acme", "platform"] {
        assert_eq!(retires(&db, chain, "admin_action"), 1, "{chain}");
    }
}

/// Run `hook` with the name of each tenant that a reload of `node` is about to ask a last
/// checkpoint for.
fn before_last_checkpoints(node: &Node, hook: impl Fn(&str) + Send + Sync + 'static) {
    let tenancy = node.state().tenancy().unwrap();
    *tenancy.before_last_checkpoints.lock().unwrap() = Some(Arc::new(hook));
}

/// A standby holds the keys of `acme`, which the leader's files then disabled. When it takes over
/// it takes `acme` out as well, and asks for no last checkpoint of its chain: it did not judge those
/// keys in its term. Its next reload, in its term, does ask.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_asks_for_no_last_checkpoint() {
    let Some(db) = Db::new("a_takeover_asks_for_no_last_checkpoint").await else {
        return;
    };
    let a = leader(&db, "").await;
    let b = db.start_with("b", "", false).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Standby);
    let (told, asked) = std::sync::mpsc::channel();
    before_last_checkpoints(&b, move |name| told.send(name.to_owned()).unwrap());
    db.write_tenant("acme", "enabled = false\n");
    reload_tenants_on(&a).await.unwrap();
    activity_on(&a, "acme", 2).await;
    drop(a);
    assert!(b.state().tenants().tenant_keys("acme").is_some());

    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert!(b.eventually_serving().await.is_some());
    assert!(b.state().tenants().tenant_keys("acme").is_none());
    assert_eq!(asked.try_iter().count(), 0);
    assert_eq!(head_signed(&db, "acme"), 0);

    db.write_tenant("beta", "enabled = false\n");
    reload_tenants_on(&b).await.unwrap();
    assert_eq!(asked.try_iter().collect::<Vec<_>>(), ["beta"]);
    assert_eq!(head_signed(&db, "beta"), 1);
}

/// The empty chain of a tenant that was never used is signed at seq 0, and the sink takes that
/// checkpoint. It is no sign of a lost database, although no row is at seq 0: the tenant is served
/// again when it is enabled, and a standby that still holds its keys takes over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shipped_checkpoint_of_an_empty_chain_is_no_rollback() {
    let Some(db) = Db::new("a_shipped_checkpoint_of_an_empty_chain_is_no_rollback").await else {
        return;
    };
    let (reference, _sink, url) = Reference::start().await;
    let a = leader(&db, &url).await;
    let b = db.start_with("b", &url, false).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Standby);
    db.write_tenant("acme", "enabled = false\n");
    let body = reload_tenants_on(&a).await.unwrap();
    assert_eq!(body["warnings"], json!([]), "{body}");
    reference.took("acme", 0).await;

    db.write_tenant("acme", "");
    let body = reload_tenants_on(&a).await.unwrap();
    assert_eq!(body["complete"], json!(true), "{body}");
    assert!(a.state().leadership.serving().is_some());
    assert!(chain_signer(&a, "acme").is_some());
    let c = db.start_with("c", &url, false).await;
    drop(c.expect("a node starts with the tenant enabled"));

    db.write_tenant("acme", "enabled = false\n");
    reload_tenants_on(&a).await.unwrap();
    drop(a);
    assert!(b.state().tenants().tenant_keys("acme").is_some());
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert!(b.eventually_serving().await.is_some());
}

/// The term ends right before the reload asks for the last checkpoints: this node signs nothing any
/// more, and the reload ends all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_term_that_ends_before_the_last_checkpoints_signs_nothing() {
    let test = "a_term_that_ends_before_the_last_checkpoints_signs_nothing";
    let Some(db) = Db::new(test).await else {
        return;
    };
    let a = leader(&db, "").await;
    let b = db.start_with("b", "", false).await.expect("b starts");
    activity_on(&a, "acme", 3).await;
    db.write_tenant("acme", "enabled = false\n");
    let (reached_tx, reached) = tokio::sync::oneshot::channel::<()>();
    let (go, go_rx) = std::sync::mpsc::channel::<()>();
    let (reached_tx, go_rx) = (
        std::sync::Mutex::new(Some(reached_tx)),
        std::sync::Mutex::new(go_rx),
    );
    before_last_checkpoints(&a, move |_| {
        if let Some(tx) = reached_tx.lock().unwrap().take() {
            let _ = tx.send(());
            let _ = go_rx.lock().unwrap().recv();
        }
    });
    let ends = async {
        let asks = tokio::time::timeout(Duration::from_secs(60), reached).await;
        asks.expect("the reload asks for last checkpoints").unwrap();
        a.state().leadership.pause_ticks(true);
        db.run_out();
        assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
        let _ = a.tick().await;
        assert_eq!(a.state().leadership.serving(), None);
        go.send(()).unwrap();
    };
    let (body, ()) = tokio::join!(reload_tenants_on(&a), ends);
    // Its record and its first swap were made in the term.
    let body = body.unwrap();
    let warning = body["warnings"][0].as_str().unwrap();
    assert!(warning.contains("no checkpoint of the last"), "{warning}");
    assert!(warning.ends_with(": acme"), "{warning}");
    let any = "SELECT count(*) FROM tenant_checkpoints WHERE tenant = 'acme'";
    assert_eq!(db.count(any), 0);
}

/// The sink holds a checkpoint of `acme`'s chain that its keys do not verify, so its keys are not
/// in force: when it is disabled the reload names it, and nothing signs its chain.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_chain_not_judged_is_named_and_not_signed() {
    let Some(db) = Db::new("a_chain_not_judged_is_named_and_not_signed").await else {
        return;
    };
    let (reference, _sink, url) = Reference::start().await;
    reference.plant("acme", &new_key(), 13);
    let a = leader(&db, &url).await;
    let entry = a.state().tenants().tenant_keys("acme").unwrap();
    assert_eq!(entry.keys().unwrap_err().code(), "tenant_chain_unjudged");
    activity_on(&a, "acme", 3).await;
    db.write_tenant("acme", "enabled = false\n");
    let body = reload_tenants_on(&a).await.unwrap();
    let warnings = body["warnings"].as_array().unwrap();
    assert_eq!(warnings.len(), 1, "{body}");
    let warning = warnings[0].as_str().unwrap();
    assert!(warning.contains("no keys in force"), "{warning}");
    assert!(warning.ends_with(": acme"), "{warning}");
    let any = "SELECT count(*) FROM tenant_checkpoints WHERE tenant = 'acme'";
    assert_eq!(db.count(any), 0);
}

/// A chain that nothing signed: its retire is refused and changes nothing in the store or in
/// memory, until the operator accepts it. Then the records of both chains say so.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_chain_nothing_signed_is_retired_only_on_the_operators_word() {
    let test = "a_chain_nothing_signed_is_retired_only_on_the_operators_word";
    let Some(db) = Db::new(test).await else {
        return;
    };
    let a = leader_with(&db, "", "enabled = false\n").await;
    activity_on(&a, "acme", 2).await;
    let in_force = in_force_on(&db).await;
    let e = retire_on(&a, "acme").await.expect_err("nothing signed it");
    assert_eq!(e.stable_code(), "tenant_chain_unsigned");
    let of_retire = format!(
        "SELECT count(*) FROM tenant_audit WHERE tool = '{}'",
        attenuo_audit::TOOL_TENANT_RETIRED
    );
    assert_eq!(db.count(&of_retire), 0);
    let served = "SELECT count(*) FROM tenant_names WHERE tenant = 'acme' AND state = 'served' \
                  AND record_id IS NULL";
    assert_eq!(db.count(served), 1);
    assert_eq!(in_force_on(&db).await, in_force);
    assert_eq!(last_error_on(&a, "acme"), None);
    assert!(a.state().tenants().others().entries["acme"].spec.is_some());

    let body = retire_unsigned_on(&a, "acme").await.unwrap();
    assert_eq!(body["signed_through"], Value::Null, "{body}");
    assert_eq!(body["head_seq"], json!(3), "{body}");
    for chain in ["acme", "platform"] {
        let reason = attenuo_audit::TENANT_RETIRED_UNSIGNED;
        assert_eq!(retires(&db, chain, reason), 1, "{chain}");
        assert_eq!(retires(&db, chain, "admin_action"), 0, "{chain}");
    }
    let why = last_error_on(&a, "acme").expect("retired");
    assert!(why.contains("tenant_name_retired"), "{why}");
}

/// The chains with no key that `node` counted: those that should be served or that nobody knows,
/// and those of tenants at rest.
fn keyless_counted(node: &Node) -> (u64, u64) {
    let text = node.state().metrics.render();
    let of = |series: &str| {
        let line = format!("attenuo_cluster_rollback_{series}_total ");
        let value = text.lines().find_map(|l| l.strip_prefix(&line));
        value.unwrap().parse().unwrap()
    };
    (of("unjudged"), of("unserved"))
}

/// A takeover tells the chains with no key by the files it has just read, not by those the node
/// started with. Since that start `gamma` was added, and gets its keys; `acme`, whose key could
/// not be read, was disabled; `beta` was enabled, and its key cannot be read. A takeover that
/// ends before it has read the tenants tells them by what the node knew.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_takeover_tells_keyless_chains_by_the_files_it_reads() {
    let test = "a_takeover_tells_keyless_chains_by_the_files_it_reads";
    let Some(db) = Db::new(test).await else {
        return;
    };
    let (reference, _sink, url) = Reference::start().await;
    let policy = db.dir.path().join("policies.cedar");
    let rules = "permit(principal, action, resource);";
    std::fs::write(&policy, rules).unwrap();
    let config = db.dir.path().join("attenuo.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    let path = policy.display().to_string();
    let text = format!("{text}\n[policy]\npolicies_path = {path:?}\n");
    std::fs::write(&config, text).unwrap();
    db.write_tenant("beta", "");
    db.write_key("beta", &new_key());
    let a = leader(&db, &url).await;
    db.write_tenant("beta", "enabled = false\n");
    reload_tenants_on(&a).await.unwrap();
    reference.took("beta", 0).await;
    db.spoil_key("acme");
    let b = db.start_with("b", &url, false).await.expect("b starts");
    assert_eq!(b.tick().await, Role::Standby);
    assert_eq!(chain_signer(&b, "acme"), None);
    db.write_tenant("acme", "enabled = false\n");
    reload_tenants_on(&a).await.unwrap();
    reference.took("acme", 0).await;
    db.write_tenant("gamma", "");
    db.write_key("gamma", &new_key());
    reload_tenants_on(&a).await.unwrap();
    db.write_tenant("gamma", "enabled = false\n");
    reload_tenants_on(&a).await.unwrap();
    reference.took("gamma", 0).await;
    db.write_tenant("gamma", "");
    reload_tenants_on(&a).await.unwrap();
    db.write_tenant("beta", "");
    db.spoil_key("beta");
    reload_tenants_on(&a).await.unwrap();
    drop(a);
    let at_start = (0, 1);
    assert_eq!(keyless_counted(&b), at_start, "beta, by the start's check");

    // The policies are reloaded before the tenants.
    std::fs::write(&policy, "permit(").unwrap();
    db.run_out();
    assert_eq!(b.tick().await, Role::Leader { epoch: 2 });
    assert_eq!(b.ready().await, None);
    b.refused_to_lead_for("policies");
    let before = (2, 1);
    let first = (at_start.0 + before.0, at_start.1 + before.1);
    assert_eq!(keyless_counted(&b), first, "acme and gamma, then beta");

    // Every attempt that failed told them, the last one by the files.
    std::fs::write(&policy, rules).unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while b.ready().await.is_none() {
        assert!(
            Instant::now() < deadline,
            "{:?}",
            b.state().leadership.takeover_failures()
        );
        b.tick().await;
    }
    let reloads = &b.state().leadership.counters().takeover_reloads[1];
    let failed = reloads.load(std::sync::atomic::Ordering::SeqCst);
    assert!(chain_signer(&b, "gamma").is_some());
    let tried = (before.0 * failed, before.1 * failed);
    let after = (at_start.0 + tried.0 + 1, at_start.1 + tried.1 + 1);
    assert_eq!(keyless_counted(&b), after, "beta, then acme");
}

/// The chains of a disabled, a removed and a retired tenant are the ones at rest: counted by a
/// check of the leader as soon as the reload or the retire is done, and one line of the log at the
/// start of another node.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_disabled_a_removed_and_a_retired_tenant_are_at_rest() {
    let test = "a_disabled_a_removed_and_a_retired_tenant_are_at_rest";
    let Some(db) = Db::new(test).await else {
        return;
    };
    let (reference, _sink, url) = Reference::start().await;
    let a = leader(&db, &url).await;
    for name in ["beta", "gamma"] {
        db.write_tenant(name, "");
        db.write_key(name, &new_key());
    }
    reload_tenants_on(&a).await.unwrap();
    for name in ["acme", "beta", "gamma"] {
        db.write_tenant(name, "enabled = false\n");
    }
    reload_tenants_on(&a).await.unwrap();
    for name in ["acme", "beta", "gamma"] {
        reference.took(name, 0).await;
    }
    std::fs::remove_dir_all(db.tenants().join("beta")).unwrap();
    reload_tenants_on(&a).await.unwrap();
    retire_on(&a, "gamma").await.unwrap();
    let check = Arc::clone(a.state().leadership.full_check().unwrap());
    let before = keyless_counted(&a);
    let ran = tokio::task::spawn_blocking(move || check.run(crate::rollback::When::Reconnect));
    ran.await.unwrap().unwrap();
    assert_eq!(keyless_counted(&a), (before.0, before.1 + 3));

    // A reload keeps the state of a retired name also when nothing else is left of it.
    std::fs::rename(db.tenants().join("gamma"), db.dir.path().join("gamma")).unwrap();
    reload_tenants_on(&a).await.unwrap();
    let names = Arc::clone(&a.state().tenants().others().names);
    let retired = attenuo_audit::NameState::Retired;
    assert_eq!(names.get("gamma"), Some(&retired));
    std::fs::rename(db.dir.path().join("gamma"), db.tenants().join("gamma")).unwrap();

    let cfg = db.config_of("b", &url, false);
    let text = tokio::task::spawn_blocking(move || {
        let logged = crate::tenancy::routes::routes_tests::proxy_tests::Logged::default();
        let state =
            tracing::subscriber::with_default(logged.subscriber(), || AppState::from_config(&cfg));
        drop(state.unwrap());
        logged.lines("rollback check")
    })
    .await
    .unwrap();
    let of = |what: &str| text.iter().filter(|l| l.contains(what)).count();
    let line = "tenants=acme, beta, gamma";
    assert_eq!(of("did not judge the chains"), 1, "{text:?}");
    assert_eq!(of(line), 1, "{text:?}");
    assert_eq!(of("could not judge a tenant's chain"), 0, "{text:?}");
}
