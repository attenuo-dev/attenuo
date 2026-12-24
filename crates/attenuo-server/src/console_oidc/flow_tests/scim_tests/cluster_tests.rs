//! The console's sign-in with `[admin_ui.scim]` on a node of a cluster on Postgres, through its
//! listeners. The database is that of `crate::join_settings::cluster_tests`.

use super::*;
use crate::join_settings::cluster_tests::Db;

/// Every step a browser takes, on a node that leads: a sign-in, a request with the session, a
/// step-up, the end of every session, and a refused sign-in of an account that is switched
/// off. Each is a write or a fenced read of the leader, for the term its request came in, and
/// each leaves its record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_console_sign_in_works_on_the_leader_of_a_cluster() {
    let Some(db) = Db::new("a_console_sign_in_works_on_the_leader_of_a_cluster").await else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let clock = ManualClock::new();
    let secret = format!("s{}", hex::encode(super::super::super::random32()));
    let idp = Idp::start(clock.clone(), &secret).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut cfg = config(dir.path(), addr, &idp.issuer, &secret);
    let key = attenuo_token::Issuer::generate(attenuo_token::IssuerConfig {
        issuer: "https://attenuo.example".into(),
        audience: "attenuo-test".into(),
        max_depth: 4,
        default_ttl: time::Duration::minutes(5),
    });
    let pem = dir.path().join("k1.pem");
    std::fs::write(&pem, key.private_key_pem()).unwrap();
    cfg.issuer.private_key_pem_path = Some(pem);
    cfg.admin_ui.scim = Some(section(UnknownAccountsRule::Refuse));
    // A takeover reads the file again.
    let path = dir.path().join("attenuo.toml");
    std::fs::write(&path, toml::to_string(&cfg).unwrap()).unwrap();
    cfg.source_path = Some(path);
    idp_names(&idp, json!(ALICE));
    let node = db.start_with("a", cfg.clone(), clock.clone()).await;
    assert!(node.eventually_serving().await.is_some());
    let h = listen(node.state().clone(), idp, clock, cfg, dir, listener).await;

    let account = node.as_leader(async { create(&h, ALICE, true) }).await;
    let s = h.sign_in().await;
    assert_eq!(h.whoami(&s).await.0, StatusCode::OK);
    db.assert("(SELECT external_id FROM console_sessions) = 'ext-alice'");
    h.clock.advance(Duration::from_secs(301));
    let r = step_up(&h, &s).await;
    assert_eq!(r.0, StatusCode::SEE_OTHER, "{}", r.2);
    let (st, v) = revoke(&h, r#"{"all": true}"#).await;
    assert_eq!((st, &v["revoked"]), (StatusCode::OK, &json!(1)), "{v}");
    assert!(v["audit_id"].is_string(), "{v}");
    assert_eq!(h.whoami(&s).await.0, StatusCode::UNAUTHORIZED);

    node.as_leader(async { set_active(&h, &account.id, &[false]) })
        .await;
    assert_eq!(as_str(&h.sign_in_refused().await), INACTIVE);
    for (tool, decision, n) in [
        (LOGIN, "allow", 1),
        (LOGIN, "deny", 1),
        (STEP_UP, "allow", 1),
        ("admin.console.sessions.revoke", "allow", 1),
    ] {
        db.assert(&format!(
            "(SELECT count(*) FROM audit WHERE tool = '{tool}' AND decision = '{decision}') = {n}"
        ));
    }
}
