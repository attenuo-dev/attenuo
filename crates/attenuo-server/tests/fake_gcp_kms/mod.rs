//! A fake of Google Cloud KMS and of the metadata server that hands out access tokens, over
//! real HTTP on loopback and on one address, for the `[issuer.gcp_kms]` tests
//! (`gcp_kms_signer.rs`, ADR-0041).
//!
//! It serves the calls the signer makes, in the forms Google's REST reference gives:
//!
//! - `GET /computeMetadata/v1/instance/service-accounts/default/token`, with
//!   `Metadata-Flavor: Google`: `{"access_token", "expires_in", "token_type"}`;
//! - `GET /v1/<version>/publicKey`: `{"pem", "algorithm", "pemCrc32c", "name",
//!   "protectionLevel"}`;
//! - `POST /v1/<version>:asymmetricSign` with `{"data", "dataCrc32c"}`: `{"signature",
//!   "signatureCrc32c", "verifiedDataCrc32c", "name", "protectionLevel"}`.
//!
//! The two of KMS need the access token the metadata server gives now, else `401`. A version
//! that is not enabled gives neither its key nor a signature. As in the JSON of a protocol
//! buffer, 64-bit numbers are strings and a `false` is left out. The keys and the tokens are made
//! when a test runs: nothing secret is written in the source. [`Mode`] makes it fail in the ways
//! the tests need. It runs on a thread and runtime of its own, so a test that blocks its own
//! runtime cannot stall it.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use attenuo_token::testing::HedgedSigner;
use attenuo_token::ExternalSigner as _;
use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;

/// How the fake answers the calls of KMS. The metadata server is not touched by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// As Google does.
    Normal,
    /// Close every connection without an answer.
    Down,
    /// Answer every request with this HTTP status and this status word.
    Refuse(u16, &'static str),
    /// The next `n` sign requests are refused so, then [`Mode::Normal`] again.
    RefuseSigns(usize, u16, &'static str),
    /// Every sign request for a message of this kind is refused so; the others are signed.
    RefuseOnly(Asks, u16, &'static str),
    /// Messages of more bytes than this are refused so.
    RefuseLonger(usize, u16, &'static str),
    /// Wait this long before answering.
    Slow(Duration),
    /// Sign with a key that is none of the versions'.
    OtherKey,
    /// Flip one bit of the signature, with a checksum that fits.
    Flipped,
    /// Sign with the right key, and answer as another version of it.
    OtherName,
    /// The next `n` answers to a sign request do not say that the message's checksum was right.
    NotVerified(usize),
    /// The next `n` signatures come with another checksum.
    SignatureDamaged(usize),
    /// Leave the signature's checksum out.
    NoChecksum,
    /// A signature of 63 bytes.
    Short,
    /// Answer `307` to the same path under `/followed`, which is answered as Google does.
    Redirect,
    /// A right answer padded past what a client should read.
    Huge,
}

/// What a sign request is for, read from the message as the server frames it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asks {
    /// A checkpoint or anchor of the audit log.
    Audit,
    /// Anything else: a token, a block of one, or what a start signs.
    Tokens,
}

impl Asks {
    /// The audit log signs the length of a context string in four bytes, the string, and the
    /// payload. The issuer's own contexts start with `attenuo-ou-` and `attenuo-signer-`, and
    /// a token is base64url text.
    fn of(message: &[u8]) -> Self {
        let context = message.get(4..).unwrap_or_default();
        let own = [&b"attenuo-ou-"[..], b"attenuo-signer-"];
        if context.starts_with(b"attenuo-") && !own.iter().any(|c| context.starts_with(c)) {
            Self::Audit
        } else {
            Self::Tokens
        }
    }
}

/// The state of a key version.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Life {
    Enabled,
    Disabled,
    Destroyed,
}

enum Key {
    Pair(Ed25519KeyPair),
    /// Signs one message twice with different bytes.
    Hedged(HedgedSigner),
}

impl Key {
    fn new() -> Self {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let doc = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        Self::Pair(Ed25519KeyPair::from_pkcs8(doc.as_ref()).unwrap())
    }

    fn public(&self) -> [u8; 32] {
        match self {
            Self::Pair(pair) => pair.public_key().as_ref().try_into().unwrap(),
            Self::Hedged(signer) => signer.public_key(),
        }
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::Pair(pair) => pair.sign(message).as_ref().to_vec(),
            Self::Hedged(signer) => signer.sign(message).unwrap(),
        }
    }
}

struct Version {
    key: Key,
    life: Life,
    /// Members of the answer to `publicKey` that a test replaced (`null` takes one out).
    /// `pemCrc32c` is that of the PEM it answers with, unless it is replaced too.
    shown: BTreeMap<&'static str, Value>,
}

impl Version {
    fn new(key: Key) -> Self {
        Self {
            key,
            life: Life::Enabled,
            shown: BTreeMap::new(),
        }
    }
}

/// The metadata server's side.
struct Metadata {
    /// The token KMS takes, and the one that is handed out.
    accepted: String,
    given: String,
    /// When the token that is handed out expires.
    expires: Instant,
    down: bool,
    asked: usize,
}

struct State {
    key: String,
    /// Version `n` is at `n - 1`.
    versions: Vec<Version>,
    stranger: Key,
    mode: Mode,
    metadata: Metadata,
    signs: usize,
    reads: usize,
    followed: usize,
    /// The bodies of the sign requests, as JSON.
    bodies: Vec<Value>,
}

/// A running fake. Dropping it stops it.
pub struct FakeGcp {
    pub addr: std::net::SocketAddr,
    state: Arc<Mutex<State>>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for FakeGcp {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// A random value, made at run time.
pub fn random_token() -> String {
    format!("at-{}", uuid::Uuid::new_v4().simple())
}

const HOUR: Duration = Duration::from_secs(3600);

impl FakeGcp {
    /// A fake with a key that has one version, and a token that lives for an hour.
    pub fn start() -> Self {
        Self::start_with(HOUR)
    }

    /// The first token lives for `lifetime`.
    pub fn start_with(lifetime: Duration) -> Self {
        let token = random_token();
        let project = format!("fake-{}", &uuid::Uuid::new_v4().simple().to_string()[..12]);
        let state = Arc::new(Mutex::new(State {
            key: format!("projects/{project}/locations/global/keyRings/Ring_1/cryptoKeys/issuer"),
            versions: vec![Version::new(Key::new())],
            stranger: Key::new(),
            mode: Mode::Normal,
            metadata: Metadata {
                accepted: token.clone(),
                given: token,
                expires: Instant::now() + lifetime,
                down: false,
                asked: 0,
            },
            signs: 0,
            reads: 0,
            followed: 0,
            bodies: Vec::new(),
        }));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, mut stopped) = tokio::sync::oneshot::channel::<()>();
        let served = Arc::clone(&state);
        let thread = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = tokio::net::TcpListener::from_std(listener).unwrap();
                loop {
                    tokio::select! {
                        _ = &mut stopped => return,
                        accepted = listener.accept() => {
                            let Ok((tcp, _)) = accepted else { return };
                            tokio::spawn(serve(tcp, Arc::clone(&served)));
                        }
                    }
                }
            });
        });
        let fake = Self {
            addr,
            state,
            stop: Some(stop),
            thread: Some(thread),
        };
        attenuo_server::cloud::gcp::testing::use_metadata_server(
            &fake.endpoint(),
            &fake.endpoint(),
        );
        fake
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// The value of `[issuer.gcp_kms] endpoint`.
    pub fn endpoint(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// The value of `[issuer.gcp_kms] key`.
    pub fn key(&self) -> String {
        self.state().key.clone()
    }

    pub fn set_mode(&self, mode: Mode) {
        self.state().mode = mode;
    }

    /// Add a version, and return its number.
    pub fn add_version(&self) -> u64 {
        let mut st = self.state();
        st.versions.push(Version::new(Key::new()));
        st.versions.len() as u64
    }

    pub fn set_life(&self, version: u64, life: Life) {
        self.state().versions[at(version)].life = life;
    }

    /// Put a key that signs one message twice with different bytes in place of `version`'s.
    pub fn hedge(&self, version: u64) {
        self.state().versions[at(version)].key = Key::Hedged(HedgedSigner::new());
    }

    /// Answer `publicKey` of `version` with `value` for `member`; `null` takes it out.
    pub fn show(&self, version: u64, member: &'static str, value: Value) {
        self.state().versions[at(version)]
            .shown
            .insert(member, value);
    }

    /// Answer `publicKey` of `version` as Google does again.
    pub fn show_all(&self, version: u64) {
        self.state().versions[at(version)].shown.clear();
    }

    /// The raw public key of `version` (from 1).
    pub fn public_key(&self, version: u64) -> [u8; 32] {
        self.state().versions[at(version)].key.public()
    }

    /// The access token that is handed out now.
    pub fn token(&self) -> String {
        self.state().metadata.given.clone()
    }

    /// KMS takes no token any more but a new one. The metadata server hands that out from now
    /// on, or with `kept` the refused one still.
    pub fn revoke_token(&self, kept: bool) -> String {
        let mut st = self.state();
        let new = random_token();
        st.metadata.accepted = new.clone();
        if !kept {
            st.metadata.given = new.clone();
            st.metadata.expires = Instant::now() + HOUR;
        }
        new
    }

    /// The metadata server answers with `503`, or gives a new token of an hour again.
    pub fn metadata_down(&self, down: bool) {
        self.state().metadata.down = down;
        if !down {
            self.revoke_token(false);
        }
    }

    /// Requests for an access token, sign requests, reads of a public key, requests that
    /// followed a redirect.
    pub fn tokens_asked(&self) -> usize {
        self.state().metadata.asked
    }
    pub fn signs(&self) -> usize {
        self.state().signs
    }
    pub fn reads(&self) -> usize {
        self.state().reads
    }
    pub fn followed(&self) -> usize {
        self.state().followed
    }

    /// The messages of the sign requests, as they were sent.
    pub fn messages(&self) -> Vec<Vec<u8>> {
        let st = self.state();
        let data = st.bodies.iter().map(|b| b["data"].as_str().unwrap());
        data.map(|d| STANDARD.decode(d).unwrap()).collect()
    }
}

fn at(version: u64) -> usize {
    usize::try_from(version - 1).unwrap()
}

/// The PEM of an Ed25519 public key, as Google and `openssl` write it.
pub fn pem_of(raw: [u8; 32]) -> String {
    let der = [&hex::decode("302a300506032b6570032100").unwrap()[..], &raw].concat();
    pem_of_der(&der)
}

pub fn pem_of_der(der: &[u8]) -> String {
    let text = STANDARD.encode(der);
    let lines: Vec<&str> = text
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        lines.join("\n")
    )
}

/// CRC32C one bit at a time, written apart from the server's.
pub fn crc32c(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for b in bytes {
        crc ^= u32::from(*b);
        for _ in 0..8 {
            let low = crc & 1;
            crc >>= 1;
            if low == 1 {
                crc ^= 0x82F6_3B78;
            }
        }
    }
    !crc
}

/// One of Google's errors. Its message has the marker that no message of the server may show.
fn refused(code: u16, word: &str) -> (u16, Value) {
    let message = format!("{MARKER}: the caller may not see this");
    (
        code,
        json!({"error": {"code": code, "message": message, "status": word}}),
    )
}

/// Text that the fake's errors and its redirects hold.
pub const MARKER: &str = "text-of-the-answer";

/// One request on `tcp`: read it, answer it, close.
async fn serve(mut tcp: TcpStream, state: Arc<Mutex<State>>) {
    let Some((method, path, headers, body)) = read_request(&mut tcp).await else {
        return;
    };
    let header = |name: &str| headers.get(name).map(String::as_str);
    if path.starts_with("/computeMetadata/") {
        let (status, doc) = metadata(&mut state.lock().unwrap().metadata, &path, header);
        let _ = answer(&mut tcp, status, "Metadata-Flavor: Google\r\n", &doc).await;
        return;
    }
    let (path, followed) = match path.strip_prefix("/followed") {
        Some(rest) => (rest.to_owned(), true),
        None => (path, false),
    };
    let sign = path.ends_with(":asymmetricSign");
    let mode = {
        let mut st = state.lock().unwrap();
        *if sign { &mut st.signs } else { &mut st.reads } += 1;
        if followed {
            st.followed += 1;
            Mode::Normal
        } else {
            st.mode
        }
    };
    match mode {
        Mode::Down => return,
        Mode::Slow(d) => tokio::time::sleep(d).await,
        Mode::Redirect => {
            let to = format!(
                "Location: http://{}/followed{path}?{MARKER}\r\n",
                header("host").unwrap_or_default()
            );
            let _ = answer(&mut tcp, 307, &to, &json!({})).await;
            return;
        }
        _ => {}
    }
    let authorization = header("authorization").unwrap_or_default().to_owned();
    let (status, mut doc) = {
        let mut st = state.lock().unwrap();
        if authorization == format!("Bearer {}", st.metadata.accepted) {
            kms(&mut st, mode, &method, &path, &body)
        } else {
            refused(401, "UNAUTHENTICATED")
        }
    };
    if mode == Mode::Huge {
        doc["padding"] = json!("x".repeat(300 * 1024));
    }
    let _ = answer(&mut tcp, status, "", &doc).await;
}

type Headers = BTreeMap<String, String>;

async fn read_request(tcp: &mut TcpStream) -> Option<(String, String, Headers, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        match tcp.read(&mut chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split_whitespace();
    let (method, path) = (first.next()?.to_owned(), first.next()?.to_owned());
    let headers: Headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned()))
        .collect();
    let length: usize = headers
        .get("content-length")
        .map_or(0, |l| l.parse().unwrap());
    while buf.len() < head_end + length {
        match tcp.read(&mut chunk).await {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    Some((method, path, headers, buf[head_end..].to_vec()))
}

async fn answer(
    tcp: &mut TcpStream,
    status: u16,
    headers: &str,
    doc: &Value,
) -> std::io::Result<()> {
    let body = doc.to_string();
    let head = format!(
        "HTTP/1.1 {status} Answer\r\n{headers}Content-Type: application/json\r\n\
         Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    tcp.write_all(head.as_bytes()).await?;
    tcp.write_all(body.as_bytes()).await?;
    tcp.shutdown().await
}

fn metadata<'a>(
    m: &mut Metadata,
    path: &str,
    header: impl Fn(&str) -> Option<&'a str>,
) -> (u16, Value) {
    m.asked += 1;
    assert_eq!(
        path,
        "/computeMetadata/v1/instance/service-accounts/default/token"
    );
    if header("metadata-flavor") != Some("Google") {
        return (403, json!("Missing Metadata-Flavor:Google header."));
    }
    if m.down {
        return (503, json!(MARKER));
    }
    let left = m.expires.saturating_duration_since(Instant::now());
    (
        200,
        json!({"access_token": m.given, "expires_in": left.as_secs(), "token_type": "Bearer"}),
    )
}

/// The answer of KMS to a caller it knows.
fn kms(st: &mut State, mode: Mode, method: &str, path: &str, body: &[u8]) -> (u16, Value) {
    if let Mode::Refuse(code, word) = mode {
        return refused(code, word);
    }
    let versions = format!("/v1/{}/cryptoKeyVersions/", st.key);
    let Some((number, call)) = path
        .strip_prefix(&versions)
        .and_then(|rest| rest.split_once(['/', ':']))
    else {
        return refused(403, "PERMISSION_DENIED");
    };
    let Some(version) = number
        .parse()
        .ok()
        .filter(|n: &u64| (1..=st.versions.len() as u64).contains(n))
    else {
        return refused(404, "NOT_FOUND");
    };
    if st.versions[at(version)].life != Life::Enabled {
        return refused(400, "FAILED_PRECONDITION");
    }
    let name = format!("{}/cryptoKeyVersions/{version}", st.key);
    match (method, call) {
        ("GET", "publicKey") => (200, public_key(&st.versions[at(version)], &name)),
        ("POST", "asymmetricSign") => sign(st, mode, version, &name, body),
        _ => refused(404, "NOT_FOUND"),
    }
}

fn public_key(v: &Version, name: &str) -> Value {
    let pem = v
        .shown
        .get("pem")
        .cloned()
        .unwrap_or_else(|| json!(pem_of(v.key.public())));
    let crc = crc32c(pem.as_str().unwrap_or_default().as_bytes()).to_string();
    let mut doc = json!({
        "pem": pem,
        "algorithm": "EC_SIGN_ED25519",
        "pemCrc32c": crc,
        "name": name,
        "protectionLevel": "SOFTWARE",
    });
    for (member, value) in &v.shown {
        if value.is_null() {
            doc.as_object_mut().unwrap().remove(*member);
        } else {
            doc[*member] = value.clone();
        }
    }
    doc
}

fn sign(st: &mut State, mode: Mode, version: u64, name: &str, body: &[u8]) -> (u16, Value) {
    let Ok(request) = serde_json::from_slice::<Value>(body) else {
        return refused(400, "INVALID_ARGUMENT");
    };
    st.bodies.push(request.clone());
    let Some(message) = request["data"]
        .as_str()
        .and_then(|d| STANDARD.decode(d).ok())
    else {
        return refused(400, "INVALID_ARGUMENT");
    };
    match mode {
        Mode::RefuseSigns(n, code, word) if n > 0 => {
            st.mode = match n {
                1 => Mode::Normal,
                _ => Mode::RefuseSigns(n - 1, code, word),
            };
            return refused(code, word);
        }
        Mode::RefuseOnly(asks, code, word) if asks == Asks::of(&message) => {
            return refused(code, word);
        }
        Mode::RefuseLonger(limit, code, word) if message.len() > limit => {
            return refused(code, word);
        }
        _ => {}
    }
    // A checksum that was sent and is wrong is an error; without one nothing was verified.
    let verified = match request.get("dataCrc32c") {
        None => false,
        Some(crc) if *crc == json!(crc32c(&message).to_string()) => true,
        Some(_) => return refused(400, "INVALID_ARGUMENT"),
    };
    let key = if mode == Mode::OtherKey {
        &st.stranger
    } else {
        &st.versions[at(version)].key
    };
    let mut signature = key.sign(&message);
    if mode == Mode::Flipped {
        signature[10] ^= 1;
    }
    if mode == Mode::Short {
        signature.truncate(63);
    }
    let mut doc = json!({
        "signature": STANDARD.encode(&signature),
        "signatureCrc32c": crc32c(&signature).to_string(),
        "name": name,
        "protectionLevel": "SOFTWARE",
    });
    if verified {
        doc["verifiedDataCrc32c"] = json!(true);
    }
    match mode {
        Mode::OtherName => doc["name"] = json!(format!("{}/cryptoKeyVersions/999", st.key)),
        Mode::NotVerified(n) if n > 0 => {
            st.mode = Mode::NotVerified(n - 1);
            doc.as_object_mut().unwrap().remove("verifiedDataCrc32c");
        }
        Mode::SignatureDamaged(n) if n > 0 => {
            st.mode = Mode::SignatureDamaged(n - 1);
            // The signature itself is right, so only the checksum can tell.
            doc["signatureCrc32c"] = json!((crc32c(&signature) ^ 1).to_string());
        }
        Mode::NoChecksum => {
            doc.as_object_mut().unwrap().remove("signatureCrc32c");
        }
        _ => {}
    }
    (200, doc)
}
