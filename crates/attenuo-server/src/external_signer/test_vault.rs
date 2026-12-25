//! A small Vault Transit for the crate's own tests: as many `ed25519` keys as are asked for,
//! made at run time, over plain HTTP on loopback. The integration tests' fake
//! (`tests/fake_vault`) holds one key and more ways to fail; the server with tenancy on is
//! reached from inside the crate only.

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};

#[derive(Default)]
struct Held {
    keys: BTreeMap<String, Ed25519KeyPair>,
    /// The key of each signature asked for, in order.
    signed: Vec<String>,
}

/// A running Vault. Dropping it stops it.
pub(crate) struct TestVault {
    addr: SocketAddr,
    token: String,
    held: Arc<Mutex<Held>>,
    refuse: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
}

impl TestVault {
    pub(crate) fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let vault = Self {
            addr: listener.local_addr().unwrap(),
            token: format!("hvs.{}", uuid::Uuid::new_v4().simple()),
            held: Arc::default(),
            refuse: Arc::default(),
            stop: Arc::default(),
        };
        let (held, refuse, stop, token) = (
            Arc::clone(&vault.held),
            Arc::clone(&vault.refuse),
            Arc::clone(&vault.stop),
            vault.token.clone(),
        );
        std::thread::spawn(move || {
            for io in listener.incoming() {
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                let (held, refuse, token) = (Arc::clone(&held), Arc::clone(&refuse), token.clone());
                std::thread::spawn(move || {
                    let refused = refuse.load(Ordering::SeqCst);
                    let _ = io.and_then(|io| serve(io, &held, &token, refused));
                });
            }
        });
        vault
    }

    pub(crate) fn address(&self) -> String {
        format!("http://{}", self.addr)
    }

    pub(crate) fn token(&self) -> &str {
        &self.token
    }

    /// The `kid` of the key `name`, made when it is not there.
    pub(crate) fn kid(&self, name: &str) -> String {
        let mut held = self.held.lock().unwrap();
        let key = held.keys.entry(name.to_owned()).or_insert_with(|| {
            let rng = aws_lc_rs::rand::SystemRandom::new();
            let doc = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
            Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap()
        });
        attenuo_token::Issuer::public_key_id(key.public_key().as_ref().try_into().unwrap())
    }

    /// Take the key `name` away.
    pub(crate) fn remove(&self, name: &str) {
        self.held.lock().unwrap().keys.remove(name);
    }

    /// Answer every request with `503` from now on, or as usual again.
    pub(crate) fn refuse(&self, refuse: bool) {
        self.refuse.store(refuse, Ordering::SeqCst);
    }

    /// How many signatures were asked for.
    pub(crate) fn signatures(&self) -> usize {
        self.held.lock().unwrap().signed.len()
    }

    /// How many signatures of the key `name` were asked for.
    pub(crate) fn signatures_of(&self, name: &str) -> usize {
        let held = self.held.lock().unwrap();
        held.signed.iter().filter(|k| *k == name).count()
    }
}

impl Drop for TestVault {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // The accept that waits ends with this connection.
        drop(TcpStream::connect(self.addr));
    }
}

/// One request, answered and closed.
fn serve(mut io: TcpStream, held: &Mutex<Held>, token: &str, refused: bool) -> std::io::Result<()> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let (head, length) = loop {
        let n = io.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..end]).into_owned();
            let length = head
                .lines()
                .filter_map(|l| l.split_once(':'))
                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, v)| v.trim().parse().ok())
                .unwrap_or(0usize);
            buf.drain(..end + 4);
            break (head, length);
        }
    };
    while buf.len() < length {
        let n = io.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let path = head.split_whitespace().nth(1).unwrap_or_default();
    let known = head.lines().any(|l| {
        l.split_once(':')
            .is_some_and(|(k, v)| k.eq_ignore_ascii_case("x-vault-token") && v.trim() == token)
    });
    let (status, body) = if refused {
        (503, json!({"errors": ["Vault is sealed"]}))
    } else if !known {
        (403, json!({"errors": ["permission denied"]}))
    } else {
        answer(path, &buf, held)
    };
    let body = body.to_string();
    write!(
        io,
        "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
         Connection: close\r\n\r\n{body}",
        body.len()
    )
}

fn answer(path: &str, body: &[u8], held: &Mutex<Held>) -> (u16, Value) {
    let mut held = held.lock().unwrap();
    let missing = || (404, json!({"errors": []}));
    if let Some(name) = path.strip_prefix("/v1/transit/keys/") {
        let Some(key) = held.keys.get(name) else {
            return missing();
        };
        let public = STANDARD.encode(key.public_key().as_ref());
        return (
            200,
            json!({"data": {"type": "ed25519", "derived": false, "latest_version": 1,
                            "keys": {"1": {"public_key": public}}}}),
        );
    }
    let Some(name) = path.strip_prefix("/v1/transit/sign/") else {
        return missing();
    };
    held.signed.push(name.to_owned());
    let input = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| STANDARD.decode(v["input"].as_str()?).ok());
    let (Some(key), Some(input)) = (held.keys.get(name), input) else {
        return missing();
    };
    let signature = STANDARD.encode(key.sign(&input).as_ref());
    (
        200,
        json!({"data": {"signature": format!("vault:v1:{signature}"), "key_version": 1}}),
    )
}
