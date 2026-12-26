//! A server that started with tenancy on takes a P-256 key (ADR-0047) in no list of retired keys:
//! not at a start, not at a reload, and not among the files of a tenant or of the platform chain.

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use reqwest::StatusCode;
use serde_json::{json, Value};

use crate::enabled_file::{enabled_on, goes_on};
use crate::server::Server;
use crate::site::{Site, Store, ADMIN};

const ONLY_ED25519: &str = "with tenancy on, only Ed25519 keys can be listed as retired keys";
const NOT_FOR_THE_LOG: &str = "signs tokens and never the audit log";

/// Copy `key` into `previous/` of the key directory `dir`, as a retired key.
fn retire_into(dir: &Path, key: &Path) -> PathBuf {
    let previous = dir.join("previous");
    std::fs::create_dir_all(&previous).unwrap();
    std::fs::set_permissions(&previous, std::fs::Permissions::from_mode(0o700)).unwrap();
    let file = previous.join("p256.pem");
    std::fs::copy(key, &file).unwrap();
    file
}

/// The one key of the JWKS at `base` is an Ed25519 key: its `kid`.
async fn one_key(server: &Server, base: &str) -> String {
    let (status, v) = server
        .get(&format!("{base}/.well-known/jwks.json"), "")
        .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    let keys = v["keys"].as_array().unwrap();
    assert_eq!(keys.len(), 1, "{v}");
    assert_eq!(keys[0]["crv"], "Ed25519", "{v}");
    keys[0]["kid"].as_str().unwrap().to_owned()
}

/// The reload at `path` is refused for a P-256 key, and says `why`.
async fn refused_reload(server: &Server, path: &str, admin: &str, why: &str) {
    let (status, v) = server.post(path, admin, &json!({})).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{path}: {v}");
    assert!(v.to_string().contains(why), "{path}: {v}");
}

async fn takes_no_p256_key(store: Store) {
    let on_a_file = matches!(store, Store::Sqlite);
    let mut site: Site = enabled_on(store).await;
    let key = site.at("p256.pub");
    let p256 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    std::fs::write(&key, p256.public_key_pem()).unwrap();
    let lists = [
        ("previous_key_paths", ONLY_ED25519),
        ("previous_audit_key_paths", NOT_FOR_THE_LOG),
    ];
    let line = |list: &str| format!("{list} = [{key:?}]\n");

    // The server does not start with the key in a list of the config, nor among the retired keys
    // of the platform chain (on Postgres a takeover reads those, not the start).
    for (list, why) in lists {
        site.issuer_lines = line(list);
        let said = site.refused_start().await;
        assert!(said.contains(why) && said.contains("p256.pub"), "{said}");
    }
    site.issuer_lines.clear();
    if on_a_file {
        let file = retire_into(&site.at("keys").join("platform"), &key);
        let said = site.refused_start().await;
        assert!(said.contains(ONLY_ED25519), "{said}");
        std::fs::remove_file(file).unwrap();
    }

    let server = site.start().await;
    let before = [
        one_key(&server, "").await,
        one_key(&server, "/t/acme").await,
    ];
    // No reload of a running one takes it.
    for (list, why) in lists {
        site.issuer_lines = line(list);
        site.write_config();
        refused_reload(&server, "/admin/keys/reload", &site.default_admin, why).await;
    }
    site.issuer_lines.clear();
    site.write_config();
    let of_acme = retire_into(&site.at("keys").join("acme"), &key);
    let acme = site.admin("acme");
    refused_reload(&server, "/t/acme/admin/keys/reload", &acme, ONLY_ED25519).await;
    let of_platform = retire_into(&site.at("keys").join("platform"), &key);
    let path = "/admin/platform/keys/reload";
    refused_reload(&server, path, ADMIN, ONLY_ED25519).await;
    std::fs::remove_file(of_platform).unwrap();
    let after = [
        one_key(&server, "").await,
        one_key(&server, "/t/acme").await,
    ];
    assert_eq!(after, before);
    server.stop().await;

    // At a start the tenant alone has no keys: nothing of it is served, and the others go on.
    let server = site.start().await;
    server.platform_chain_is_ok().await;
    let (status, v) = server.get("/t/acme/.well-known/jwks.json", "").await;
    assert_ne!(status, StatusCode::OK, "{v}");
    assert_eq!(one_key(&server, "").await, before[0]);
    let (_, tenants) = server.get("/admin/tenants", ADMIN).await;
    assert_ne!(tenants["tenants"], Value::Null, "{tenants}");
    server.stop().await;
    std::fs::remove_file(of_acme).unwrap();
    goes_on(&site).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_with_tenancy_on_takes_no_p256_key_on_sqlite() {
    takes_no_p256_key(Store::Sqlite).await;
}

#[cfg(feature = "postgres")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_with_tenancy_on_takes_no_p256_key_on_postgres() {
    let test = "a_server_with_tenancy_on_takes_no_p256_key_on_postgres";
    let Some(schema) = crate::site::postgres::Schema::new(test) else {
        return;
    };
    takes_no_p256_key(Store::Postgres(Box::new(schema))).await;
}
