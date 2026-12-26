//! The offline commands on the SQLite file of a deployment with tenancy on: each does its work,
//! and a server goes on with the result, every chain of which verifies.

use attenuo_audit::{AuditSink as _, SqliteAudit};

use crate::audit_common::record;
use crate::site::{Site, Store, ADMIN};

/// A deployment with tenancy on and the tenant `acme`, used and stopped, on a SQLite file.
pub async fn enabled() -> Site {
    enabled_on(Store::Sqlite).await
}

/// The same on `store`.
pub async fn enabled_on(store: Store) -> Site {
    let mut site = Site::new(store).await;
    site.start().await.stop().await;
    site.offline(
        &[
            "store",
            "enable-tenancy",
            "--operator",
            "ops",
            "--acknowledge-no-way-back",
        ],
        0,
    );
    site.tenancy(true);
    let server = site.first_start_with_tenancy().await;
    site.write_tenant("acme");
    server.reload_tenants("acme").await;
    for (base, tenant) in [("", "default"), ("/t/acme", "acme")] {
        let token = server.token(&site, base, "ann", tenant).await;
        let call = server.call(&token, base, "read_file").await;
        assert!(call["result"].is_object(), "{call}");
    }
    server.stop().await;
    site
}

/// Start a server on the store of `site`: it serves both tenants, and every chain verifies.
pub async fn goes_on(site: &Site) {
    let server = site.start().await;
    server.platform_chain_is_ok().await;
    for (base, tenant) in [("", "default"), ("/t/acme", "acme")] {
        let token = server.token(site, base, "ann", tenant).await;
        let call = server.call(&token, base, "read_file").await;
        assert!(call["result"].is_object(), "{call}");
    }
    server.verify(&[], &site.default_admin, 0);
    server.verify(&["--tenant", "acme"], &site.admin("acme"), 0);
    server.verify(&["--platform"], ADMIN, 0);
    server.stop().await;
}

/// `audit single-writer`: a latch on an enabled file is shown and acknowledged, and the next
/// server writes the acknowledgement and goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn single_writer_acknowledges_a_latch_on_an_enabled_file() {
    let site = enabled().await;
    let clean = site.offline(&["audit", "single-writer"], 0);
    assert_eq!(clean["latched"], false, "{clean}");

    // Another process writes while the server runs, and the server finds it at its next record.
    let server = site.start().await;
    let token = server.token(&site, "", "ann", "default").await;
    let foreign = SqliteAudit::open(site.at("audit.sqlite"))
        .unwrap()
        .append(record(1))
        .unwrap();
    let (status, v) = server.try_call(&token, "", "read_file").await;
    assert!(v["result"].is_null(), "{status} {v}");
    server.stop().await;

    let shown = site.offline(&["audit", "single-writer"], 2);
    assert_eq!(shown["latched"], true, "{shown}");
    assert_eq!(shown["marker"]["found_seq"], foreign.seq, "{shown}");
    let head = shown["head_seq"].to_string();
    let args = ["audit", "single-writer", "--acknowledge-head-seq", &head];
    site.offline(&args, 0);
    goes_on(&site).await;
    let clean = site.offline(&["audit", "single-writer"], 0);
    assert_eq!(clean["latched"], false, "{clean}");
}

/// `audit backup`: the copy of an enabled file is one a server goes on with, with the same
/// keys, and it is as marked as the file it came from.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_backup_of_an_enabled_file_is_served() {
    let mut site = enabled().await;
    let (db, copy) = (site.at("audit.sqlite"), site.at("copy.sqlite"));
    site.offline(&["audit", "backup", "--out", copy.to_str().unwrap()], 0);
    std::fs::rename(&db, site.at("before.sqlite")).unwrap();
    std::fs::rename(&copy, &db).unwrap();
    for side in ["audit.sqlite-wal", "audit.sqlite-shm"] {
        let _ = std::fs::remove_file(site.at(side));
    }
    goes_on(&site).await;
    site.tenancy(false);
    let said = site.refused_start().await;
    assert!(said.contains("tenancy_required_by_store"), "{said}");
}

/// `audit compact`: an enabled file keeps every chain and the marker.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn compact_keeps_an_enabled_file_whole() {
    let mut site = enabled().await;
    site.offline(&["audit", "compact", "--dry-run"], 0);
    site.offline(&["audit", "compact"], 0);
    goes_on(&site).await;
    site.tenancy(false);
    let said = site.refused_start().await;
    assert!(said.contains("tenancy_required_by_store"), "{said}");
}

/// `store import --jwks-dir`: an enabled file with an imported tenant moves to a Postgres
/// schema with every chain, each held to its own keys, and a server goes on there. Without the
/// keys of one chain nothing is copied.
#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn store_import_moves_an_enabled_file_to_postgres() {
    let test = "store_import_moves_an_enabled_file_to_postgres";
    let Some(schema) = crate::site::postgres::Schema::new(test) else {
        return;
    };
    let mut site = enabled().await;
    crate::import(&mut site).await;

    let dir = site.at("chain-keys");
    std::fs::create_dir(&dir).unwrap();
    let server = site.start().await;
    for (path, token, name) in [
        ("/.well-known/jwks.json", "", "../default.jwks.json"),
        ("/t/acme/.well-known/jwks.json", "", "acme.json"),
        ("/t/gamma/.well-known/jwks.json", "", "gamma.json"),
        ("/admin/platform/audit/keys", ADMIN, "platform.json"),
    ] {
        let (status, v) = server.get(path, token).await;
        assert_eq!(status, reqwest::StatusCode::OK, "{path}: {v}");
        std::fs::write(dir.join(name), v.to_string()).unwrap();
    }
    server.stop().await;

    site.move_to(schema);
    let (db, jwks) = (site.at("audit.sqlite"), site.at("default.jwks.json"));
    let mut args = vec!["store", "import", "--from", db.to_str().unwrap()];
    args.extend(["--jwks", jwks.to_str().unwrap()]);
    let v = site.offline(&args, 2);
    assert_eq!(v["refused"]["code"], "keys_missing", "{v}");
    args.extend(["--jwks-dir", dir.to_str().unwrap()]);
    // The keys that signed the imported part of `gamma` are not there yet.
    let v = site.offline(&args, 2);
    assert_eq!(v["refused"]["code"], "keys_missing", "{v}");
    std::fs::copy(site.at("source.jwks.json"), dir.join("gamma.source.json")).unwrap();
    let v = site.offline(&args, 0);
    assert_eq!(v["ok"], true, "{v}");
    assert_eq!(v["chains"].as_array().unwrap().len(), 3, "{v}");

    goes_on(&site).await;
    let server = site.start().await;
    server.verify(&["--tenant", "gamma"], &site.admin("gamma"), 0);
    server.stop().await;
}
