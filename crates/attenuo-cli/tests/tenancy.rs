//! Tenancy turned on for a store in use, from end to end, with processes: the `attenuo` binary,
//! and a server started from a config file, on a SQLite file and on a Postgres schema.
//!
//! The server is the `attenuo-server` binary named by `ATTENUO_TEST_SERVER_BIN`, as CI runs it.
//! Without that variable it is a process of this test binary that does what the server's `main`
//! does (`server_process`): a package's tests are given the binaries of that package only.
//!
//! The Postgres side needs `ATTENUO_TEST_POSTGRES_URL` (and `PGPASSWORD`) and, since it makes
//! login roles, `ATTENUO_TEST_POSTGRES_THROWAWAY=1`; without them it says why and passes. With
//! `ATTENUO_REQUIRE_POSTGRES=1` a missing URL fails the test; a cluster that is not marked as
//! made for the tests is still passed over, as in the other tests that make roles. The server
//! must be built with its `postgres` feature.
#![cfg(unix)]

#[path = "../../attenuo-audit/tests/common/mod.rs"]
mod audit_common;
mod common;
#[path = "tenancy/enabled_file.rs"]
mod enabled_file;
#[path = "tenancy/p256_keys.rs"]
mod p256_keys;
#[path = "tenancy/server.rs"]
mod server;
#[path = "tenancy/site.rs"]
mod site;

use reqwest::StatusCode;
use serde_json::Value;

use server::Server;
use site::{Site, Store, ADMIN};

/// The process a test starts as its server, when `ATTENUO_TEST_SERVER_BIN` names no binary. Run
/// as a test it does nothing.
#[test]
fn server_process() {
    server::process();
}

/// A server in use on `site` without tenancy: a run of the default tenant with a call that was
/// allowed and one that waits for an approval. Its token and the approval's id.
async fn used(site: &Site) -> (String, String) {
    let server = site.start().await;
    let token = server.token(site, "", "alice", "default").await;
    let allowed = server.call(&token, "", "read_file").await;
    assert!(allowed["result"].is_object(), "{allowed}");
    let waits = server.call(&token, "", "delete_repo").await;
    let approval = waits["error"]["data"]["approval_id"].as_str();
    let approval = approval.unwrap_or_else(|| panic!("{waits}")).to_owned();
    // Nothing of tenancy is there.
    let (status, _) = server.get("/admin/tenants", ADMIN).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (_, ready) = server.get("/readyz", "").await;
    assert_eq!(ready["checks"]["platform_chain"], Value::Null, "{ready}");
    server.stop().await;
    (token, approval)
}

/// The number of entries of the log at `base`, read with `token`.
async fn head(server: &Server, base: &str, token: &str) -> u64 {
    let (status, v) = server.get(&format!("{base}/verify"), token).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["ok"], true, "{v}");
    v["entries"].as_u64().unwrap_or_else(|| panic!("{v}"))
}

/// Every step of an operator on one store, in order. Each step runs on what the one before it
/// left, so this is one test for each store.
async fn from_no_tenancy_to_an_import(store: Store) {
    let mut site = Site::new(store).await;
    let (old_token, old_approval) = used(&site).await;

    // A server with tenancy on does not start before the store is marked.
    site.tenancy(true);
    let said = site.refused_start().await;
    assert!(said.contains("tenancy_store_not_enabled"), "{said}");

    let mut enable = vec!["store", "enable-tenancy", "--operator", "ops"];
    let dry = site.offline(&[&enable[..], &["--dry-run"]].concat(), 0);
    assert_eq!(dry["dry_run"], true, "{dry}");
    enable.push("--acknowledge-no-way-back");
    let marked = site.offline(&enable, 0);
    assert_eq!(marked["ok"], true, "{marked}");

    // The first start with tenancy on finishes the step. The default tenant goes on: its token,
    // its approval, its log.
    let server = site.first_start_with_tenancy().await;
    server.platform_chain_is_ok().await;
    let call = server.call(&old_token, "", "read_file").await;
    assert!(call["result"].is_object(), "{call}");
    let path = format!("/admin/approvals/{old_approval}");
    let grant = serde_json::json!({"decision": "grant"});
    let (status, v) = server.post(&path, &site.default_admin, &grant).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let call = server.call(&old_token, "", "delete_repo").await;
    assert!(call["result"].is_object(), "{call}");

    // Two reloads of the tenants, each of which adds one.
    for name in ["acme", "beta"] {
        site.write_tenant(name);
        server.reload_tenants(name).await;
    }
    let (acme, beta) = (site.admin("acme"), site.admin("beta"));

    // Each tenant's agent gets a token and calls a tool through the proxy.
    let calls = site.upstream.recorded_calls().len();
    let token = server.token(&site, "/t/acme", "ann", "acme").await;
    let call = server.call(&token, "/t/acme", "read_file").await;
    assert!(call["result"].is_object(), "{call}");
    let of_beta = server.token(&site, "/t/beta", "bob", "beta").await;
    let call = server.call(&of_beta, "/t/beta", "read_file").await;
    assert!(call["result"].is_object(), "{call}");
    assert_eq!(site.upstream.recorded_calls().len(), calls + 2);

    // No agent gets in at another tenant, in either direction, nor at or from the default one.
    for (token, base) in [
        (&of_beta, "/t/acme"),
        (&token, "/t/beta"),
        (&token, ""),
        (&old_token, "/t/acme"),
    ] {
        let (status, v) = server.try_call(token, base, "read_file").await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{base}: {v}");
    }
    let (status, v) = server.try_token(&site, "/t/beta", "ann", "acme").await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{v}");
    assert_eq!(site.upstream.recorded_calls().len(), calls + 2);

    // The tenant's admin reads its log, which holds its own call and nobody else's.
    let (status, log) = server.get("/t/acme/admin/audit", &acme).await;
    assert_eq!(status, StatusCode::OK, "{log}");
    assert!(log.to_string().contains("\"ann\""), "{log}");
    assert!(!log.to_string().contains("\"bob\""), "{log}");
    assert!(!log.to_string().contains("\"alice\""), "{log}");
    // Another tenant's admin does not get in, nor the default tenant's, nor the platform's
    // operator, who has to ask for access first. None learns whether there is such a tenant.
    for other in [&beta, &site.default_admin, &ADMIN.to_owned()] {
        let (status, v) = server.get("/t/acme/admin/audit", other).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{v}");
        assert_eq!(v["code"], "tenant_unknown", "{v}");
        let same = server.get("/t/nobody/admin/audit", other).await;
        assert_eq!(same, (status, v));
    }
    // The platform's routes take the platform's credential and no tenant's.
    for path in ["/admin/tenants", "/admin/platform/audit"] {
        let (status, v) = server.get(path, ADMIN).await;
        assert_eq!(status, StatusCode::OK, "{path}: {v}");
        for (other, want) in [
            (&acme, StatusCode::UNAUTHORIZED),
            (&site.default_admin, StatusCode::NOT_FOUND),
        ] {
            let (status, v) = server.get(path, other).await;
            assert_eq!(status, want, "{path}: {v}");
        }
    }

    // A restart keeps the tenants, their tokens and every log.
    let logs = [
        ("/admin/audit", site.default_admin.clone()),
        ("/t/acme/admin/audit", acme.clone()),
        ("/t/beta/admin/audit", beta.clone()),
        ("/admin/platform/audit", ADMIN.to_owned()),
    ];
    let mut before = Vec::new();
    for (base, token) in &logs {
        before.push(head(&server, base, token).await);
    }
    server.stop().await;
    let server = site.start().await;
    server.platform_chain_is_ok().await;
    for ((base, admin), n) in logs.iter().zip(&before) {
        let now = head(&server, base, admin).await;
        assert!(now >= *n, "{base}: {now} after {n}");
    }
    let call = server.call(&token, "/t/acme", "read_file").await;
    assert!(call["result"].is_object(), "{call}");

    // `audit verify` of each chain passes.
    let every = [
        (vec!["--tenant", "acme"], acme.clone()),
        (vec!["--tenant", "beta"], beta.clone()),
        (vec!["--platform"], ADMIN.to_owned()),
        (vec![], site.default_admin.clone()),
    ];
    for (chain, admin) in &every {
        server.verify(chain, admin, 0);
    }
    server.stop().await;

    // One record of a chain changed in the store fails that chain and no other.
    for (chain, broken) in [("acme", 0), ("platform", 2)] {
        let seq = site.change_a_record(chain);
        let server = site.start().await;
        for (i, (args, admin)) in every.iter().enumerate() {
            server.verify(args, admin, if i == broken { 2 } else { 0 });
        }
        server.stop().await;
        site.put_the_record_back(chain, seq);
    }

    import(&mut site).await;

    // Without tenancy the store is refused, and names what it needs.
    site.tenancy(false);
    let said = site.refused_start().await;
    assert!(said.contains("tenancy_required_by_store"), "{said}");
    site.tenancy(true);
    let server = site.start().await;
    server.verify(&["--tenant", "gamma"], &site.admin("gamma"), 0);
    server.stop().await;
}

/// `attenuo tenant import` of another server's file as `gamma`, and the server after it.
async fn import(site: &mut Site) {
    let source = site::Source::used(site).await;
    let args = [
        "tenant",
        "import",
        "--from",
        source.db.to_str().unwrap(),
        "--as",
        "gamma",
        "--jwks",
        source.jwks.to_str().unwrap(),
        "--config",
        site.config_path().to_str().unwrap(),
        "--operator",
        "ops",
    ]
    .map(str::to_owned);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let dry = site.offline(&[&args[..], &["--dry-run"]].concat(), 0);
    assert_eq!(dry["state"], "not_imported", "{dry}");
    let done = site.offline(&args, 0);
    assert_eq!(done["state"], "imported", "{done}");
    let through = done["source_chain"]["head_seq"].as_u64().unwrap();
    let again = site.offline(&args, 0);
    assert_eq!(again["state"], "already_imported", "{again}");

    // Without the lines that name the import, the tenant is held and the others are served.
    let server = site.start().await;
    site.write_tenant("gamma");
    let held = server.reload_tenants_answer().await;
    assert_eq!(held["complete"], false, "{held}");
    assert!(
        held["held"].to_string().contains("tenant_import_unpinned"),
        "{held}"
    );
    let gamma = site.admin("gamma");
    let (status, _) = server.get("/t/gamma/admin/audit", &gamma).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = server.get("/t/acme/admin/audit", &site.admin("acme")).await;
    assert_eq!(status, StatusCode::OK);
    server.stop().await;

    site.pin(&done["config_lines"]);
    let server = site.start().await;
    server.reload_tenants("gamma").await;
    let token = server.token(site, "/t/gamma", "gus", "gamma").await;
    let call = server.call(&token, "/t/gamma", "read_file").await;
    assert!(call["result"].is_object(), "{call}");
    // The source's history is there, and its tokens and its admin are not taken.
    let (status, log) = server.get("/t/gamma/admin/audit", &gamma).await;
    assert_eq!(status, StatusCode::OK, "{log}");
    assert!(log.to_string().contains("\"sam\""), "{log}");
    let (status, v) = server
        .try_call(&source.token, "/t/gamma", "read_file")
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{v}");
    let (status, v) = server.get("/t/gamma/admin/audit", &source.admin).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{v}");

    // It verifies as one chain, at the server and in an exported file.
    server.verify(&["--tenant", "gamma"], &gamma, 0);
    server
        .verify_exported(site, "gamma", &source.jwks, through)
        .await;
    server.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tenancy_from_a_store_in_use_to_an_import_on_sqlite() {
    from_no_tenancy_to_an_import(Store::Sqlite).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tenancy_from_a_store_in_use_to_an_import_on_postgres() {
    let test = "tenancy_from_a_store_in_use_to_an_import_on_postgres";
    let Some(schema) = site::postgres::Schema::new(test) else {
        return;
    };
    from_no_tenancy_to_an_import(Store::Postgres(Box::new(schema))).await;
}
