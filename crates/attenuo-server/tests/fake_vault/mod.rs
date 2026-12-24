//! A fake of HashiCorp Vault's Transit engine, over real HTTP (or HTTPS), for the
//! `[issuer.vault]` tests (`vault_signer.rs`, ADR-0035) and those of the key wrapper of
//! `attenuo-kms` (ADR-0040), whose routes are in [`wrap`].
//!
//! It serves the two calls the signer makes, as the ADR records them:
//!
//! - `GET /v1/<mount>/keys/<key>`: `{"data": {"type": "ed25519", "derived": false,
//!   "latest_version": n, "keys": {"1": {"public_key": <base64 of the 32 raw bytes>}, ...}}}`;
//! - `POST /v1/<mount>/sign/<key>` with `{"input": <base64>, "key_version": n}`:
//!   `{"data": {"signature": "vault:v<n>:<base64 of the 64 bytes>", "key_version": n}}`.
//!
//! Both need `X-Vault-Token` to be the fake's token, else `403` with the words Vault has for a
//! token it does not know ([`wrap::WrapState::dead_token`]), and `X-Vault-Request: true`, else
//! `412`, as a Vault Agent listener with `require_request_header` answers. The keys are made at start with `ring`, and the token is random: nothing
//! secret is written in the source. [`Mode`] makes it fail in the ways the tests need. It runs
//! on a thread and runtime of its own, so a test that blocks its own runtime (a server built
//! inside an async test) cannot stall it.

#![allow(dead_code)]

pub mod wrap;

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
    /// Every sign request for a message of this kind gets this status; the others are signed.
    FailOnly(Asks, u16),
    /// Wait this long before answering.
    Slow(Duration),
    /// Wait this long before answering a sign request, then sign as Vault does; other
    /// requests are answered at once.
    SlowSigns(Duration),
    /// Sign with a key that is none of the key's versions.
    OtherKey,
    /// Flip one bit of the signature.
    Flipped,
    /// Prefix the signature with another version than the one asked for.
    OtherVersion,
    /// Answer `307` to the same path under `/followed` on this fake, which answers it as
    /// Vault does, so a client that follows redirects gets a signature.
    Redirect,
    /// Answer `307` to another node, as a standby does.
    Standby,
    /// Answer a valid signature padded past 256 KiB.
    Huge,
}

/// What a sign request is for, read from the message as the server frames it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asks {
    /// A checkpoint or anchor of the audit log.
    Audit,
    /// The certificate of a delegated token key.
    Certificates,
    /// Anything else: a token, a block of one, or what a start signs.
    Tokens,
}

impl Asks {
    /// The audit log signs the length of a context string in four bytes, the string, and the
    /// payload. The issuer's own contexts start with `attenuo-ou-`, `attenuo-signer-` and
    /// `attenuo-delegation-`, and a token is base64url text.
    fn of(body: &[u8]) -> Self {
        let input = serde_json::from_slice::<Value>(body)
            .ok()
            .and_then(|v| STANDARD.decode(v["input"].as_str()?).ok())
            .unwrap_or_default();
        let context = input.get(4..).unwrap_or_default();
        let own = ["attenuo-ou-", "attenuo-signer-"];
        if context.starts_with(b"attenuo-delegation-") {
            Self::Certificates
        } else if context.starts_with(b"attenuo-")
            && !own.iter().any(|c| context.starts_with(c.as_bytes()))
        {
            Self::Audit
        } else {
            Self::Tokens
        }
    }
}

struct State {
    token: String,
    mount: String,
    key: String,
    key_type: String,
    versions: Vec<Ed25519KeyPair>,
    stranger: Ed25519KeyPair,
    mode: Mode,
    /// Versions below this are left out of the key listing (and cannot sign), as after a trim
    /// or a raised `min_decryption_version`.
    min_listed: u64,
    /// Version 1 is shown as the identity point and signs every message with `R` = identity,
    /// `s` = 0.
    identity: bool,
    /// Requests without `X-Vault-Request: true`.
    missing_request_header: usize,
    /// Requests that followed a [`Mode::Redirect`].
    followed: usize,
    /// The `aes256-gcm96` keys, for the key wrapper.
    wrap: wrap::WrapState,
}

/// A running fake Vault. Dropping it stops it.
pub struct FakeVault {
    pub addr: std::net::SocketAddr,
    tls: Option<Arc<Mutex<tokio_rustls::TlsAcceptor>>>,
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
        Self::start_with(mount, key, Some(acceptor(ca)))
    }

    /// From now on, serve a certificate `ca` issued (an HTTPS fake only).
    pub fn set_tls_ca(&self, ca: &super::common::tls::Ca) {
        *self.tls.as_ref().expect("an HTTPS fake").lock().unwrap() = acceptor(ca);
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
            min_listed: 1,
            identity: false,
            missing_request_header: 0,
            followed: 0,
            wrap: wrap::WrapState::default(),
        }));
        let signs = Arc::new(AtomicUsize::new(0));
        let reads = Arc::new(AtomicUsize::new(0));
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let addr = std_listener.local_addr().unwrap();
        let (stop, mut stopped) = tokio::sync::oneshot::channel::<()>();
        let (st, s, r) = (state.clone(), signs.clone(), reads.clone());
        let tls = tls.map(|a| Arc::new(Mutex::new(a)));
        let shared_tls = tls.clone();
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
                    let (st, s, r) = (st.clone(), s.clone(), r.clone());
                    let tls = tls.as_ref().map(|a| a.lock().unwrap().clone());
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
            tls: shared_tls,
            state,
            signs,
            reads,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    /// The address to put in `[issuer.vault] address`.
    pub fn address(&self) -> String {
        let scheme = if self.tls.is_some() { "https" } else { "http" };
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

    /// Leave the versions below `min` out of the listing, as `trim` or a raised
    /// `min_decryption_version` does.
    pub fn hide_below(&self, min: u64) {
        self.state.lock().unwrap().min_listed = min;
    }

    /// Show version 1 as the identity point, and sign with `R` = identity, `s` = 0.
    pub fn serve_identity_key(&self) {
        self.state.lock().unwrap().identity = true;
    }

    /// Requests that followed a redirect.
    pub fn followed(&self) -> usize {
        self.state.lock().unwrap().followed
    }

    /// Requests that came without `X-Vault-Request: true`.
    pub fn missing_request_header(&self) -> usize {
        self.state.lock().unwrap().missing_request_header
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

fn acceptor(ca: &super::common::tls::Ca) -> tokio_rustls::TlsAcceptor {
    let (cert, der) = ca.leaf(&["127.0.0.1"]);
    let provider = Arc::new(ring_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![cert, ca.cert.der().clone()],
            rustls::pki_types::PrivateKeyDer::Pkcs8(der.into()),
        )
        .unwrap();
    tokio_rustls::TlsAcceptor::from(Arc::new(config))
}

fn identity_point() -> [u8; 32] {
    let mut raw = [0; 32];
    raw[0] = 1;
    raw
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
    let mut path = parts.next().unwrap_or_default().to_owned();
    let followed = path.starts_with("/followed/");
    if followed {
        path = path["/followed".len()..].to_owned();
        state.lock().unwrap().followed += 1;
    }
    let mut token = None;
    let mut length = 0usize;
    let mut request_header = false;
    let mut host = String::new();
    let mut namespace = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            match k.trim().to_ascii_lowercase().as_str() {
                "x-vault-token" => token = Some(v.trim().to_owned()),
                "content-length" => length = v.trim().parse().unwrap_or(0),
                "x-vault-request" => request_header = v.trim() == "true",
                "x-vault-namespace" => namespace = Some(v.trim().to_owned()),
                "host" => host = v.trim().to_owned(),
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
    let mode = if followed {
        Mode::Normal
    } else {
        state.lock().unwrap().mode
    };
    if !request_header {
        state.lock().unwrap().missing_request_header += 1;
        let text = r#"{"errors":["missing 'X-Vault-Request' header"]}"#;
        let resp = format!(
            "HTTP/1.1 412 Precondition Failed\r\nContent-Type: application/json\r\n\
             Content-Length: {}\r\nConnection: close\r\n\r\n{text}",
            text.len()
        );
        let _ = io.write_all(resp.as_bytes()).await;
        let _ = io.shutdown().await;
        return;
    }
    let redirect = match mode {
        Mode::Redirect => Some(format!("http://{host}/followed{path}")),
        Mode::Standby => Some(format!("https://vault-active.test:8200{path}")),
        _ => None,
    };
    if let Some(location) = redirect {
        let resp = format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\n\
             Connection: close\r\n\r\n"
        );
        let _ = io.write_all(resp.as_bytes()).await;
        let _ = io.shutdown().await;
        return;
    }
    let fault = {
        let mut st = state.lock().unwrap();
        let (mount, key) = (st.mount.clone(), st.key.clone());
        st.wrap.arrived(&mount, &key, &path, namespace)
    };
    let faulty = match fault {
        None => None,
        Some(wrap::Fault::Drop) => return,
        Some(wrap::Fault::Slow(d)) => {
            tokio::time::sleep(d).await;
            None
        }
        Some(wrap::Fault::Held(gate)) => {
            gate.acquire().await.expect("never closed").forget();
            None
        }
        Some(wrap::Fault::DeadToken) => {
            let (status, doc) = state.lock().unwrap().wrap.dead_token();
            Some((status, doc.to_string()))
        }
        Some(wrap::Fault::Errors(status, texts)) => {
            Some((status, json!({ "errors": texts }).to_string()))
        }
        Some(wrap::Fault::Raw(status, text)) => Some((status, text)),
        Some(wrap::Fault::Echo(status)) => {
            let sent = String::from_utf8_lossy(body);
            let token = token.clone().unwrap_or_default();
            // One text each, as the client cuts a long one.
            let mut texts = vec![token];
            texts.extend(sent.split('"').filter(|s| s.len() > 16).map(str::to_owned));
            Some((status, json!({ "errors": texts }).to_string()))
        }
    };
    if let Some((status, text)) = faulty {
        let resp = format!(
            "HTTP/1.1 {status} Fault\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{text}",
            text.len()
        );
        let _ = io.write_all(resp.as_bytes()).await;
        let _ = io.shutdown().await;
        return;
    }
    let (status, doc) = match mode {
        Mode::Down => return,
        Mode::Slow(d) => {
            tokio::time::sleep(d).await;
            answer(&state, &method, &path, token.as_deref(), body, Mode::Normal)
        }
        Mode::SlowSigns(d) => {
            if is_sign {
                tokio::time::sleep(d).await;
            }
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
        Mode::FailOnly(asks, status) if is_sign && Asks::of(body) == asks => {
            (status, json!({"errors": ["fake failure"]}))
        }
        Mode::FailOnly(..) | Mode::FailSigns(..) => {
            answer(&state, &method, &path, token.as_deref(), body, Mode::Normal)
        }
        other => answer(&state, &method, &path, token.as_deref(), body, other),
    };
    let mut doc = doc;
    if mode == Mode::Huge && status == 200 {
        doc["padding"] = json!("x".repeat(300 * 1024));
    }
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
    let mut st = state.lock().unwrap();
    let st = &mut *st;
    if token != Some(st.token.as_str()) {
        return st.wrap.dead_token();
    }
    let keys_path = format!("/v1/{}/keys/{}", st.mount, st.key);
    let sign_path = format!("/v1/{}/sign/{}", st.mount, st.key);
    let latest = st.versions.len() as u64;
    if method == "GET" && path == keys_path {
        let keys: serde_json::Map<String, Value> = st
            .versions
            .iter()
            .enumerate()
            .filter(|(i, _)| *i as u64 + 1 >= st.min_listed)
            .map(|(i, k)| {
                let public = if i == 0 && st.identity {
                    identity_point().to_vec()
                } else {
                    k.public_key().as_ref().to_vec()
                };
                (
                    (i + 1).to_string(),
                    json!({
                        "name": "ed25519",
                        "creation_time": "2026-11-29T12:00:00Z",
                        "public_key": STANDARD.encode(public),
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
        if version == 0 || version > latest || version < st.min_listed {
            return (400, json!({"errors": ["invalid key version"]}));
        }
        let key = &st.versions[usize::try_from(version - 1).unwrap()];
        let mut sig = match mode {
            Mode::OtherKey => st.stranger.sign(&input).as_ref().to_vec(),
            _ if version == 1 && st.identity => {
                let mut sig = vec![0; 64];
                sig[0] = 1;
                sig
            }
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
    st.wrap
        .answer(&st.mount, method, path, &st.token, body)
        .unwrap_or_else(|| (404, json!({"errors": []})))
}

/// The *ring* crypto provider, as the server builds its TLS with. rustls deprecates the
/// constructor (no post-quantum key exchange); attenuo builds rustls with `ring` only.
#[allow(deprecated)]
fn ring_provider() -> rustls::crypto::CryptoProvider {
    rustls::crypto::ring::default_provider()
}
