//! A stand-in for HashiCorp Vault's Transit engine for the library's own tests: every key name
//! asked for exists, with one Ed25519 version made on first use, over plain HTTP on loopback.
//! `[issuer.vault]` and `[tenancy.vault]` reach many keys of one Vault; the fake Vault of the
//! integration tests (`tests/fake_vault`) serves one key and plays Vault's failures.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};

use crate::config::{TenancyVaultSection, TenantVaultKey, VaultKeyVersion, VaultSignerSection};

/// The Vault key of the platform's issuer (`[issuer.vault] key`).
const ISSUER_KEY: &str = "issuer";
/// `[tenancy.vault] key_prefix`.
const PREFIX: &str = "tenant-";

struct Shared {
    token: String,
    keys: Mutex<BTreeMap<String, Ed25519KeyPair>>,
    signs: AtomicUsize,
}

impl Shared {
    fn with_key<T>(&self, name: &str, f: impl FnOnce(&Ed25519KeyPair) -> T) -> T {
        let mut keys = self.keys.lock().unwrap();
        f(keys.entry(name.to_owned()).or_insert_with(|| {
            let doc =
                Ed25519KeyPair::generate_pkcs8(&aws_lc_rs::rand::SystemRandom::new()).unwrap();
            Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap()
        }))
    }

    fn admits(&self, headers: &HeaderMap) -> bool {
        headers
            .get("x-vault-token")
            .is_some_and(|t| t.as_bytes() == self.token.as_bytes())
    }
}

/// A running stand-in; dropping it stops it. It has a thread and a runtime of its own, so a
/// start or a reload that blocks the test's thread is answered.
pub(crate) struct TestVault {
    address: String,
    token_file: tempfile::NamedTempFile,
    shared: Arc<Shared>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl TestVault {
    pub(crate) fn start() -> Self {
        let shared = Arc::new(Shared {
            token: uuid::Uuid::new_v4().simple().to_string(),
            keys: Mutex::default(),
            signs: AtomicUsize::new(0),
        });
        let token_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(token_file.path(), &shared.token).unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = format!("http://{}", listener.local_addr().unwrap());
        let app = axum::Router::new()
            .route("/v1/transit/keys/{key}", axum::routing::get(read_key))
            .route("/v1/transit/sign/{key}", axum::routing::post(sign))
            .with_state(Arc::clone(&shared));
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let thread = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async move {
                    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                    tokio::select! {
                        served = async { axum::serve(listener, app).await } => served.unwrap(),
                        _ = stopped => {}
                    }
                });
        });
        Self {
            address,
            token_file,
            shared,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    /// How many signatures were asked for so far.
    pub(crate) fn signs(&self) -> usize {
        self.shared.signs.load(Ordering::SeqCst)
    }

    fn kid(&self, key: &str) -> String {
        self.shared.with_key(key, |k| {
            attenuo_token::Issuer::public_key_id(k.public_key().as_ref().try_into().unwrap())
        })
    }

    /// `[issuer.vault]` for this Vault.
    pub(crate) fn issuer(&self) -> VaultSignerSection {
        let mut section = VaultSignerSection::new(&self.address, ISSUER_KEY);
        section.expected_kids = vec![self.kid(ISSUER_KEY)];
        section.token_path = Some(self.token_file.path().to_owned());
        section
    }

    /// `[tenancy.vault]` with the platform chain's key and those of `tenants` pinned.
    pub(crate) fn tenancy(&self, tenants: &[&str]) -> TenancyVaultSection {
        let pin = |name: &str| TenantVaultKey {
            key_version: VaultKeyVersion::Number(1),
            expected_kids: vec![self.kid(&format!("{PREFIX}{name}"))],
        };
        TenancyVaultSection {
            key_prefix: PREFIX.into(),
            tenants: tenants.iter().map(|t| ((*t).to_owned(), pin(t))).collect(),
            platform: Some(pin(attenuo_core::tenant::PLATFORM)),
        }
    }
}

impl Drop for TestVault {
    fn drop(&mut self) {
        drop(self.stop.take());
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn refused(status: StatusCode, why: &str) -> (StatusCode, Json<Value>) {
    (status, Json(json!({ "errors": [why] })))
}

async fn read_key(
    State(vault): State<Arc<Shared>>,
    Path(key): Path<String>,
    headers: HeaderMap,
) -> (StatusCode, Json<Value>) {
    if !vault.admits(&headers) {
        return refused(StatusCode::FORBIDDEN, "permission denied");
    }
    let public = vault.with_key(&key, |k| STANDARD.encode(k.public_key().as_ref()));
    let body = json!({"data": {
        "name": key,
        "type": "ed25519",
        "derived": false,
        "exportable": false,
        "supports_signing": true,
        "latest_version": 1,
        "min_available_version": 0,
        "keys": {"1": {
            "name": "ed25519",
            "creation_time": "2026-11-29T12:00:00Z",
            "public_key": public,
        }},
    }});
    (StatusCode::OK, Json(body))
}

async fn sign(
    State(vault): State<Arc<Shared>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> (StatusCode, Json<Value>) {
    vault.signs.fetch_add(1, Ordering::SeqCst);
    if !vault.admits(&headers) {
        return refused(StatusCode::FORBIDDEN, "permission denied");
    }
    let Some(input) = body["input"].as_str().and_then(|s| STANDARD.decode(s).ok()) else {
        return refused(StatusCode::BAD_REQUEST, "missing input");
    };
    let signature = vault.with_key(&key, |k| STANDARD.encode(k.sign(&input).as_ref()));
    let body = json!({"data": {
        "signature": format!("vault:v1:{signature}"),
        "key_version": 1,
    }});
    (StatusCode::OK, Json(body))
}
