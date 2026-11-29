//! A fake of HashiCorp Vault's Transit engine, over real HTTP (or HTTPS), for the
//! `[issuer.vault]` tests (`vault_signer.rs`, ADR-0035).
//!
//! It serves the two calls the signer makes, as the ADR records them:
//!
//! - `GET /v1/<mount>/keys/<key>`: `{"data": {"type": "ed25519", "derived": false,
//!   "latest_version": n, "keys": {"1": {"public_key": <base64 of the 32 raw bytes>}, ...}}}`;
//! - `POST /v1/<mount>/sign/<key>` with `{"input": <base64>, "key_version": n}`:
//!   `{"data": {"signature": "vault:v<n>:<base64 of the 64 bytes>", "key_version": n}}`.
//!
//! Both need `X-Vault-Token` to be the fake's token, else `403 {"errors": ["permission
//! denied"]}`. The keys are made at start with `ring`, and the token is random: nothing
//! secret is written in the source. [`Mode`] makes it fail in the ways the tests need. It runs
//! on a thread and runtime of its own, so a test that blocks its own runtime (a server built
//! inside an async test) cannot stall it.

#![allow(dead_code)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// How the fake answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// As Vault does.
    Normal,
    /// Close every connection without an answer, as a Vault that went away.
    Down,
    /// Answer every request with this status and a Vault error body.
    Status(u16),
    /// The next `n` sign requests get this status, then [`Mode::Normal`] again.
    FailSigns(usize, u16),
    /// Wait this long before answering.
    Slow(Duration),
    /// Sign with a key that is none of the key's versions.
    OtherKey,
    /// Flip one bit of the signature.
    Flipped,
    /// Prefix the signature with another version than the one asked for.
    OtherVersion,
}

struct State {
    token: String,
    mount: String,
    key: String,
    key_type: String,
    versions: Vec<Ed25519KeyPair>,
    stranger: Ed25519KeyPair,
    mode: Mode,
}

/// A running fake Vault. Dropping it stops it.
pub struct FakeVault {
    pub addr: std::net::SocketAddr,
    tls: bool,
    state: Arc<Mutex<State>>,
    /// Sign requests received (answered or not).
    pub signs: Arc<AtomicUsize>,
    /// Key reads received.
    pub reads: Arc<AtomicUsize>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for FakeVault {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn new_pair() -> Ed25519KeyPair {
    let rng = ring::rand::SystemRandom::new();
    let doc = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap()
}

/// A random Vault-like token, made at run time.
pub fn random_token() -> String {
    format!("hvs.{}", uuid::Uuid::new_v4().simple())
}

impl FakeVault {
    /// A fake over plain HTTP on loopback with one key version.
    pub fn start(mount: &str, key: &str) -> Self {
        Self::start_with(mount, key, None)
    }

    /// A fake over HTTPS whose certificate for `127.0.0.1` `ca` issued.
    pub fn start_tls(mount: &str, key: &str, ca: &super::common::tls::Ca) -> Self {
        let (cert, der) = ca.leaf(&["127.0.0.1"]);
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert, ca.cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(der.into()),
            )
            .unwrap();
        Self::start_with(
            mount,
            key,
            Some(tokio_rustls::TlsAcceptor::from(Arc::new(config))),
        )
    }

    fn start_with(mount: &str, key: &str, tls: Option<tokio_rustls::TlsAcceptor>) -> Self {
        let state = Arc::new(Mutex::new(State {
            token: random_token(),
            mount: mount.to_owned(),
            key: key.to_owned(),
            key_type: "ed25519".into(),
            versions: vec![new_pair()],
            stranger: new_pair(),
            mode: Mode::Normal,
        }));
        let signs = Arc::new(AtomicUsize::new(0));
        let reads = Arc::new(AtomicUsize::new(0));
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let addr = std_listener.local_addr().unwrap();
        let (stop, mut stopped) = tokio::sync::oneshot::channel::<()>();
        let (st, s, r) = (state.clone(), signs.clone(), reads.clone());
        let has_tls = tls.is_some();
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(std_listener).unwrap();
                loop {
                    let tcp = tokio::select! {
                        _ = &mut stopped => return,
                        accepted = listener.accept() => match accepted {
                            Ok((tcp, _)) => tcp,
                            Err(_) => return,
                        },
                    };
                    let (st, s, r, tls) = (st.clone(), s.clone(), r.clone(), tls.clone());
                    tokio::spawn(async move {
                        match tls {
                            Some(acceptor) => {
                                if let Ok(stream) = acceptor.accept(tcp).await {
                                    serve(stream, st, s, r).await;
                                }
                            }
                            None => serve(tcp, st, s, r).await,
                        }
                    });
                }
            });
        });
        Self {
            addr,
            tls: has_tls,
            state,
            signs,
            reads,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    /// The address to put in `[issuer.vault] address`.
    pub fn address(&self) -> String {
        let scheme = if self.tls { "https" } else { "http" };
        format!("{scheme}://{}", self.addr)
    }

    /// The token the fake accepts.
    pub fn token(&self) -> String {
        self.state.lock().unwrap().token.clone()
    }

    /// Accept another token from now on (the old one is refused, as after a revocation).
    pub fn rotate_token(&self) -> String {
        let t = random_token();
        self.state.lock().unwrap().token = t.clone();
        t
    }

    pub fn set_mode(&self, mode: Mode) {
        self.state.lock().unwrap().mode = mode;
    }

    pub fn set_key_type(&self, ty: &str) {
        self.state.lock().unwrap().key_type = ty.to_owned();
    }

    /// Add a version, as `vault write -f transit/keys/<key>/rotate` does. Returns its number.
    pub fn rotate_key(&self) -> u64 {
        let mut st = self.state.lock().unwrap();
        st.versions.push(new_pair());
        st.versions.len() as u64
    }

    /// The raw public key of `version` (from 1).
    pub fn public_key(&self, version: u64) -> [u8; 32] {
        let st = self.state.lock().unwrap();
        st.versions[usize::try_from(version - 1).unwrap()]
            .public_key()
            .as_ref()
            .try_into()
            .unwrap()
    }
}

/// One request on `io`: read it, answer it, close.
async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
    mut io: S,
    state: Arc<Mutex<State>>,
    signs: Arc<AtomicUsize>,
    reads: Arc<AtomicUsize>,
) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        if buf.len() > 64 * 1024 {
            return;
        }
        match io.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let request_line = lines.next().unwrap_or_default().to_owned();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default().to_owned();
    let path = parts.next().unwrap_or_default().to_owned();
    let mut token = None;
    let mut length = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "x-vault-token" => token = Some(v.trim().to_owned()),
                "content-length" => length = v.trim().parse().unwrap_or(0),
                _ => {}
            }
        }
    }
    while buf.len() < head_end + length {
        match io.read(&mut chunk).await {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let body = &buf[head_end..head_end + length];
    let is_sign = path.contains("/sign/");
    if is_sign {
        signs.fetch_add(1, Ordering::SeqCst);
    } else {
        reads.fetch_add(1, Ordering::SeqCst);
    }
    let mode = state.lock().unwrap().mode;
    let (status, doc) = match mode {
        Mode::Down => return,
        Mode::Slow(d) => {
            tokio::time::sleep(d).await;
            answer(&state, &method, &path, token.as_deref(), body, Mode::Normal)
        }
        Mode::FailSigns(n, status) if is_sign => {
            let mut st = state.lock().unwrap();
            st.mode = if n > 1 {
                Mode::FailSigns(n - 1, status)
            } else {
                Mode::Normal
            };
            (status, json!({"errors": ["fake failure"]}))
        }
        Mode::FailSigns(..) => answer(&state, &method, &path, token.as_deref(), body, Mode::Normal),
        other => answer(&state, &method, &path, token.as_deref(), body, other),
    };
    let text = doc.to_string();
    let reason = match status {
        200 => "OK",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Error",
    };
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{text}",
        text.len()
    );
    let _ = io.write_all(resp.as_bytes()).await;
    let _ = io.shutdown().await;
}

fn answer(
    state: &Mutex<State>,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: &[u8],
    mode: Mode,
) -> (u16, Value) {
    if let Mode::Status(s) = mode {
        return (s, json!({"errors": ["fake status"]}));
    }
    let st = state.lock().unwrap();
    if token != Some(st.token.as_str()) {
        return (403, json!({"errors": ["permission denied"]}));
    }
    let keys_path = format!("/v1/{}/keys/{}", st.mount, st.key);
    let sign_path = format!("/v1/{}/sign/{}", st.mount, st.key);
    let latest = st.versions.len() as u64;
    if method == "GET" && path == keys_path {
        let keys: serde_json::Map<String, Value> = st
            .versions
            .iter()
            .enumerate()
            .map(|(i, k)| {
                (
                    (i + 1).to_string(),
                    json!({
                        "name": "ed25519",
                        "creation_time": "2026-11-29T12:00:00Z",
                        "public_key": STANDARD.encode(k.public_key().as_ref()),
                    }),
                )
            })
            .collect();
        return (
            200,
            json!({"data": {
                "name": st.key,
                "type": st.key_type,
                "derived": false,
                "exportable": false,
                "supports_signing": true,
                "latest_version": latest,
                "min_available_version": 0,
                "keys": keys,
            }}),
        );
    }
    if method == "POST" && path == sign_path {
        let Ok(req) = serde_json::from_slice::<Value>(body) else {
            return (400, json!({"errors": ["bad json"]}));
        };
        let Some(input) = req["input"].as_str().and_then(|s| STANDARD.decode(s).ok()) else {
            return (400, json!({"errors": ["missing input"]}));
        };
        let version = req["key_version"].as_u64().unwrap_or(latest);
        if version == 0 || version > latest {
            return (400, json!({"errors": ["invalid key version"]}));
        }
        let key = &st.versions[usize::try_from(version - 1).unwrap()];
        let mut sig = match mode {
            Mode::OtherKey => st.stranger.sign(&input).as_ref().to_vec(),
            _ => key.sign(&input).as_ref().to_vec(),
        };
        if mode == Mode::Flipped {
            sig[5] ^= 0x20;
        }
        let shown = if mode == Mode::OtherVersion {
            version + 1
        } else {
            version
        };
        return (
            200,
            json!({"data": {
                "signature": format!("vault:v{shown}:{}", STANDARD.encode(sig)),
                "key_version": shown,
            }}),
        );
    }
    (404, json!({"errors": []}))
}
