//! The `vault` backend against a fake Vault over real HTTP: what is bound and stored, every
//! failure's class, the decision after a `403`, the start check, and what never reaches an
//! error or a log. Tokens and keys are made at run time.

#![cfg(unix)]

/// What the fake Vault needs of a certificate authority, under the name it has in the
/// server's tests.
mod common {
    pub mod tls {
        pub struct Ca {
            pub cert: rcgen::Certificate,
            params: rcgen::CertificateParams,
            key: rcgen::KeyPair,
        }

        impl Ca {
            pub fn new(name: &str) -> Self {
                let key = rcgen::KeyPair::generate().unwrap();
                let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
                params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
                params
                    .distinguished_name
                    .push(rcgen::DnType::CommonName, name);
                let cert = params.self_signed(&key).unwrap();
                Self { cert, params, key }
            }

            /// A server certificate for `hosts` and its key in PKCS #8.
            pub fn leaf(
                &self,
                hosts: &[&str],
            ) -> (rustls::pki_types::CertificateDer<'static>, Vec<u8>) {
                let key = rcgen::KeyPair::generate().unwrap();
                let hosts: Vec<String> = hosts.iter().map(|h| (*h).to_owned()).collect();
                let cert = rcgen::CertificateParams::new(hosts)
                    .unwrap()
                    .signed_by(&key, &rcgen::Issuer::from_params(&self.params, &self.key))
                    .unwrap();
                (cert.der().clone(), key.serialize_der())
            }
        }
    }
}
#[path = "../../attenuo-server/tests/fake_vault/mod.rs"]
mod fake_vault;

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use attenuo_kms::testing::ManualClock;
use attenuo_kms::vault::{
    VaultCheckError, VaultClient, VaultClientConfig, VaultConfigError, VaultConnection,
    VaultSettings, VaultWrapper,
};
use attenuo_kms::{
    CacheConfig, ErrorClass, KeyCache, KeyHandle, KeyPurpose, KeyWrapper, WrapContext, WrapError,
    WrapErrorKind as Kind, Wrapped, KEY_LEN, RETRY_PAUSE,
};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use fake_vault::wrap::{Fault, Ignores, Op};
use fake_vault::{random_token, FakeVault, Mode};
use serde_json::json;
use zeroize::Zeroizing;

const AT: &str = "[encryption.vault]";
const CACHE: Duration = Duration::from_secs(300);
const BOUND: Duration = Duration::from_secs(900);
const SEC: Duration = Duration::from_secs(1);

fn random_key() -> [u8; KEY_LEN] {
    let mut b = [0u8; KEY_LEN];
    SystemRandom::new().fill(&mut b).unwrap();
    b
}

fn soon() -> Instant {
    Instant::now() + Duration::from_secs(20)
}

fn ctx(tenant: &str, id: &str) -> WrapContext {
    WrapContext::new(tenant, id, KeyPurpose::Dek).unwrap()
}

/// Everything the process logs, at every level, the HTTP client's own lines included.
fn log() -> &'static Mutex<Vec<u8>> {
    static LOG: OnceLock<Mutex<Vec<u8>>> = OnceLock::new();
    struct Lines;
    impl Write for Lines {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            LOG.get().unwrap().lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut first = false;
    let log = LOG.get_or_init(|| {
        first = true;
        Mutex::new(Vec::new())
    });
    if first {
        tracing_subscriber::fmt()
            .with_max_level(tracing_subscriber::filter::LevelFilter::TRACE)
            .with_writer(|| Lines)
            .init();
    }
    log
}

struct Fx {
    vault: FakeVault,
    _dir: tempfile::TempDir,
    token_path: PathBuf,
    connection: Arc<VaultConnection>,
    kek: VaultWrapper,
}

fn write_token(path: &Path, token: &str, mode: u32) {
    let next = path.with_extension("next");
    let _ = std::fs::remove_file(&next);
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&next)
        .unwrap();
    writeln!(f, "{token}").unwrap();
    std::fs::set_permissions(&next, std::fs::Permissions::from_mode(mode)).unwrap();
    std::fs::rename(&next, path).unwrap();
}

fn settings<'a>(address: &'a str, token_path: &'a Path) -> VaultSettings<'a> {
    VaultSettings {
        section: AT,
        address,
        mount: "transit",
        namespace: None,
        token_path,
        roots: None,
        timeout: Duration::from_secs(5),
    }
}

impl Fx {
    /// A fake Vault with the key `kek`, and its wrapper.
    fn new() -> Self {
        Self::with(VaultConnection::open)
    }

    /// [`Fx::new`], and what is read when Vault refuses the token is what the test sends, one
    /// text for each read. Also the count of the reads begun.
    fn told_what_it_reads() -> (Self, Sender<String>, Arc<AtomicUsize>) {
        let (tell, told) = channel::<String>();
        let (told, reads) = (Mutex::new(told), Arc::new(AtomicUsize::new(0)));
        let begun = reads.clone();
        let read_again = Box::new(move || {
            begun.fetch_add(1, Ordering::SeqCst);
            let told = told.lock().unwrap().recv();
            told.map(Zeroizing::new)
                .map_err(|_| "the test ended".into())
        });
        let fx = Self::with(|s| VaultConnection::open_reading_with(s, read_again));
        (fx, tell, reads)
    }

    fn with(
        open: impl FnOnce(VaultSettings<'_>) -> Result<Arc<VaultConnection>, VaultConfigError>,
    ) -> Self {
        let vault = FakeVault::start("transit", "issuer");
        vault.make_wrap_key("kek");
        let dir = tempfile::tempdir().unwrap();
        let token_path = dir.path().join("token");
        write_token(&token_path, &vault.token(), 0o600);
        let connection = open(settings(&vault.address(), &token_path)).unwrap();
        let kek = VaultWrapper::new(&connection, AT, "kek").unwrap();
        Self {
            vault,
            _dir: dir,
            token_path,
            connection,
            kek,
        }
    }

    /// The wrapper of another key of the same mount, on the same connection.
    fn key(&self, name: &str) -> VaultWrapper {
        self.vault.make_wrap_key(name);
        VaultWrapper::new(&self.connection, AT, name).unwrap()
    }

    /// A key wrapped for `ctx`.
    fn wrapped(&self, ctx: &WrapContext) -> ([u8; KEY_LEN], Wrapped) {
        let key = random_key();
        (key, self.kek.wrap(&key, ctx, soon()).unwrap())
    }

    /// The token dies in Vault; its file still holds it.
    fn expire_token(&self) {
        self.vault.rotate_token();
    }
}

#[test]
fn a_key_is_wrapped_by_vault_and_bound_to_its_context() {
    let fx = Fx::new();
    let mine = ctx("acme", "dek-1");
    let (key, wrapped) = fx.wrapped(&mine);
    assert_eq!(fx.kek.backend(), "vault");
    assert_eq!(fx.kek.key_ref(), "transit/kek");
    assert_eq!(wrapped.kek_version(), 1);
    let text = std::str::from_utf8(wrapped.as_bytes()).unwrap();
    assert!(text.starts_with("vault:v1:"), "{text}");
    let back = fx.kek.unwrap(&wrapped, &mine, soon()).unwrap();
    assert_eq!(*back, key);

    let index = WrapContext::new("acme", "dek-1", KeyPurpose::Index).unwrap();
    for other in [ctx("beta", "dek-1"), ctx("acme", "dek-2"), index] {
        let e = fx.kek.unwrap(&wrapped, &other, soon()).unwrap_err();
        assert_eq!(e.kind(), Kind::UnwrapRefused, "{other:?}: {e}");
    }
    // Another key of the same Vault.
    let e = fx.key("kek-2").unwrap(&wrapped, &mine, soon()).unwrap_err();
    assert_eq!(e.kind(), Kind::UnwrapRefused, "{e}");
}

/// The bytes Vault binds are the ADR's form, written out here, with the KEK's version in it.
#[test]
fn vault_is_sent_the_associated_data_of_the_adr() {
    let fx = Fx::new();
    let dek = ctx("acme", "dek-1");
    let (_, first) = fx.wrapped(&dek);
    fx.kek.unwrap(&first, &dek, soon()).unwrap();
    fx.vault.rotate_wrap_key("kek");
    let index = WrapContext::new("beta", "ix_2", KeyPurpose::Index).unwrap();
    fx.kek.rewrap(&first, &dek, soon()).unwrap();
    fx.kek.wrap(&random_key(), &index, soon()).unwrap();
    let v1 = br#"["attenuo-dek-wrap-v1","vault",1,"acme","dek-1","dek"]"#.to_vec();
    let v2 = br#"["attenuo-dek-wrap-v1","vault",2,"acme","dek-1","dek"]"#.to_vec();
    let ix = br#"["attenuo-dek-wrap-v1","vault",2,"beta","ix_2","index"]"#.to_vec();
    assert_eq!(fx.vault.associated_data(Op::Encrypt), [v1.clone(), v2, ix]);
    assert_eq!(fx.vault.associated_data(Op::Decrypt), [v1.clone(), v1]);
}

/// What is not a key this backend wrapped under the version the row names is refused with no
/// call, so a changed row puts nothing of its own into a request.
#[test]
fn a_changed_row_is_refused_without_a_call() {
    let fx = Fx::new();
    let mine = ctx("acme", "dek-1");
    let (_, wrapped) = fx.wrapped(&mine);
    let text = String::from_utf8(wrapped.as_bytes().to_vec()).unwrap();
    let calls = fx.vault.calls(Op::Decrypt);
    for (version, bytes) in [
        (2, text.clone().into_bytes()),
        (1, text.replace("v1", "v2").into_bytes()),
        (1, format!("{text}\",\"x\":\"").into_bytes()),
        (1, text.as_bytes()[..text.len() - 4].to_vec()),
        (1, b"vault:v1:".to_vec()),
        (1, vec![0xff; 60]),
        (1, Vec::new()),
    ] {
        let e = fx
            .kek
            .unwrap(&Wrapped::new(version, bytes), &mine, soon())
            .unwrap_err();
        assert_eq!(e.kind(), Kind::UnwrapRefused, "{e}");
    }
    assert_eq!(fx.vault.calls(Op::Decrypt), calls);
}

#[test]
fn rotation_and_rewrap() {
    let fx = Fx::new();
    let mine = ctx("acme", "dek-1");
    let (key, first) = fx.wrapped(&mine);
    assert_eq!(fx.vault.rotate_wrap_key("kek"), 2);
    // The old version still unwraps; a new key is wrapped under the latest.
    assert_eq!(*fx.kek.unwrap(&first, &mine, soon()).unwrap(), key);
    assert_eq!(fx.wrapped(&mine).1.kek_version(), 2);
    let second = fx.kek.rewrap(&first, &mine, soon()).unwrap();
    assert_eq!(second.kek_version(), 2);
    assert!(second.as_bytes().starts_with(b"vault:v2:"));
    assert_eq!(*fx.kek.unwrap(&second, &mine, soon()).unwrap(), key);
    assert_eq!(
        fx.vault.calls(Op::Rewrap),
        0,
        "Vault's rewrap knows no associated data"
    );
    // A rewrap keeps the binding, and refuses another context's.
    let e = fx
        .kek
        .rewrap(&second, &ctx("beta", "dek-1"), soon())
        .unwrap_err();
    assert_eq!(e.kind(), Kind::UnwrapRefused);
    // The old version is disabled.
    fx.vault.disable_wrap_versions_below("kek", 2);
    let e = fx.kek.unwrap(&first, &mine, soon()).unwrap_err();
    assert_eq!(e.kind(), Kind::KeyDisabled, "{e}");
    assert_eq!(*fx.kek.unwrap(&second, &mine, soon()).unwrap(), key);
}

fn vault_says(status: u16, text: &str) -> Fault {
    Fault::Errors(status, vec![text.to_owned()])
}

/// `errors` lists that are not Vault's: something in them is not a string.
fn lists_of_others(words: &str) -> Vec<serde_json::Value> {
    vec![
        json!([{"status": "404"}]),
        json!([5]),
        json!([{}]),
        json!([null]),
        json!([words, {"status": "404"}]),
        json!([5, words]),
    ]
}

fn plaintext(text: &str) -> Fault {
    Fault::Raw(200, json!({"data": {"plaintext": text}}).to_string())
}

/// Every way a `decrypt` fails, with its kind.
#[test]
fn every_failure_has_its_class() {
    let fx = Fx::new();
    let mine = ctx("acme", "dek-1");
    let (key, wrapped) = fx.wrapped(&mine);
    let b64 = STANDARD.encode(key);
    let mut cases = vec![
        (Fault::Drop, Kind::Unavailable),
        // Vault's words for a key that is gone, a version that is off, a wrapped key that
        // does not open.
        (
            vault_says(400, "encryption key not found"),
            Kind::KeyNotFound,
        ),
        (vault_says(400, "no such key version"), Kind::KeyNotFound),
        (
            vault_says(
                400,
                "ciphertext or signature version is disallowed by policy (too old)",
            ),
            Kind::KeyDisabled,
        ),
        (
            vault_says(400, "cipher: message authentication failed"),
            Kind::UnwrapRefused,
        ),
        (
            vault_says(400, "invalid ciphertext: could not decode base64"),
            Kind::UnwrapRefused,
        ),
        // A node that has not seen a rotation yet, or a Vault restored from before it.
        (
            vault_says(400, "invalid ciphertext: version is too new"),
            Kind::BadResponse,
        ),
        // Any other `400`.
        (
            vault_says(400, "missing 'context' for key derivation"),
            Kind::BadResponse,
        ),
        (Fault::Errors(400, vec![]), Kind::BadResponse),
        (
            Fault::Raw(400, "encryption key not found".into()),
            Kind::BadResponse,
        ),
        // No such mount, or not Vault.
        (
            vault_says(404, "no handler for route \"transit/decrypt/kek\""),
            Kind::BadResponse,
        ),
        (Fault::Errors(404, vec![]), Kind::BadResponse),
        (vault_says(405, "unsupported operation"), Kind::BadResponse),
        // A refusal in no words of Vault's: the token is fine, but nobody said that about
        // the key.
        (
            Fault::Raw(403, "<html>blocked</html>".into()),
            Kind::BadResponse,
        ),
        (vault_says(401, "who are you"), Kind::BadResponse),
        // Vault refuses with a `403`, never with a `401`.
        (vault_says(401, "permission denied"), Kind::BadResponse),
        // Not an answer.
        (Fault::Raw(200, String::new()), Kind::BadResponse),
        (Fault::Raw(200, "{}".into()), Kind::BadResponse),
        (Fault::Raw(200, "[1]".into()), Kind::BadResponse),
        (
            Fault::Raw(200, json!({"data": {"plaintext": 7}}).to_string()),
            Kind::BadResponse,
        ),
        (Fault::Raw(200, "x".repeat(300 * 1024)), Kind::BadResponse),
        (Fault::Raw(204, String::new()), Kind::BadResponse),
        // Not a key of 32 bytes in base64.
        (plaintext(""), Kind::BadResponse),
        (plaintext(&STANDARD.encode(&key[..31])), Kind::BadResponse),
        (
            plaintext(&STANDARD.encode([&key[..], &[1]].concat())),
            Kind::BadResponse,
        ),
        (
            plaintext(&STANDARD.encode([key, key].concat())),
            Kind::BadResponse,
        ),
        (plaintext(b64.trim_end_matches('=')), Kind::BadResponse),
        (plaintext(&format!("*{}", &b64[1..])), Kind::BadResponse),
        (plaintext(&format!("{b64}\n")), Kind::BadResponse),
    ];
    // Words of Vault's in a list that is not Vault's.
    for (status, words) in [
        (400, "encryption key not found"),
        (403, "permission denied"),
        (404, "encryption key not found"),
    ] {
        for errors in lists_of_others(words) {
            let body = json!({ "errors": errors }).to_string();
            cases.push((Fault::Raw(status, body), Kind::BadResponse));
        }
    }
    // Too many requests, a server that fails, sealed, a standby, not up to date.
    for status in [412, 429, 472, 473, 500, 501, 502, 503, 504] {
        cases.push((vault_says(status, "Vault is sealed"), Kind::Unavailable));
    }
    for (fault, kind) in cases {
        fx.vault.set_fault(Op::Decrypt, Some(fault.clone()));
        let e = fx.kek.unwrap(&wrapped, &mine, soon()).unwrap_err();
        let shown = format!("{fault:?}").chars().take(120).collect::<String>();
        assert_eq!(e.kind(), kind, "{shown}: {e}");
        assert!(e.detail().contains("transit/kek"), "{e}");
    }
    fx.vault.set_fault(Op::Decrypt, None);
    assert_eq!(*fx.kek.unwrap(&wrapped, &mine, soon()).unwrap(), key);
    // The whole server: a standby that redirects, one that is gone.
    for (mode, kind) in [
        (Mode::Standby, Kind::Unavailable),
        (Mode::Redirect, Kind::Unavailable),
        (Mode::Down, Kind::Unavailable),
        (Mode::Status(503), Kind::Unavailable),
    ] {
        fx.vault.set_mode(mode);
        let e = fx.kek.unwrap(&wrapped, &mine, soon()).unwrap_err();
        assert_eq!(e.kind(), kind, "{mode:?}: {e}");
    }
    assert_eq!(fx.vault.followed(), 0, "a redirect is not followed");
}

#[test]
fn what_vault_answers_to_a_wrap_is_checked() {
    let fx = Fx::new();
    let mine = ctx("acme", "dek-1");
    let blob = |n: usize| STANDARD.encode(vec![7u8; n]);
    for text in [
        // Another version than the one asked for and bound.
        format!("vault:v2:{}", blob(60)),
        format!("vault:v1:{}", blob(59)),
        format!("vault:v1:{}", blob(61)),
        format!("vault:v1:{}", &blob(60)[1..]),
        format!("bault:v1:{}", blob(60)),
        blob(60),
        String::new(),
    ] {
        let body = json!({"data": {"ciphertext": text, "key_version": 1}}).to_string();
        fx.vault.set_fault(Op::Encrypt, Some(Fault::Raw(200, body)));
        let e = fx.kek.wrap(&random_key(), &mine, soon()).unwrap_err();
        assert_eq!(e.kind(), Kind::BadResponse, "{text}: {e}");
    }
    fx.vault.set_fault(Op::Encrypt, None);
    // The key read before it.
    for errors in lists_of_others("no such key") {
        let body = json!({ "errors": errors }).to_string();
        fx.vault.set_fault(Op::ReadKey, Some(Fault::Raw(404, body)));
        let e = fx.kek.wrap(&random_key(), &mine, soon()).unwrap_err();
        assert_eq!(e.kind(), Kind::BadResponse, "{errors}: {e}");
    }
    for (fault, kind) in [
        (Fault::Errors(404, vec![]), Kind::KeyNotFound),
        (
            vault_says(404, "no handler for route \"transit/keys/kek\""),
            Kind::BadResponse,
        ),
        (
            Fault::Raw(404, "<html>not here</html>".into()),
            Kind::BadResponse,
        ),
        (
            Fault::Raw(200, r#"{"data":{"type":"aes256-gcm96"}}"#.into()),
            Kind::BadResponse,
        ),
        (vault_says(503, "Vault is sealed"), Kind::Unavailable),
    ] {
        fx.vault.set_fault(Op::ReadKey, Some(fault));
        let e = fx.kek.wrap(&random_key(), &mine, soon()).unwrap_err();
        assert_eq!(e.kind(), kind, "{e}");
    }
}

/// `encrypt` makes a key that is not there when the token's policy lets it. A wrap never does.
#[test]
fn a_wrap_makes_no_key_in_vault() {
    let fx = Fx::new();
    fx.vault.let_encrypt_create();
    fx.vault.delete_wrap_key("kek");
    let e = fx
        .kek
        .wrap(&random_key(), &ctx("acme", "dek-1"), soon())
        .unwrap_err();
    assert_eq!(e.kind(), Kind::KeyNotFound, "{e}");
    assert!(!fx.vault.has_wrap_key("kek"));
    assert_eq!(fx.vault.calls(Op::Encrypt), 0);
}

#[test]
fn a_deleted_key_and_one_made_again_are_the_keys_failures() {
    let fx = Fx::new();
    let mine = ctx("acme", "dek-1");
    let (_, wrapped) = fx.wrapped(&mine);
    fx.vault.delete_wrap_key("kek");
    let e = fx.kek.unwrap(&wrapped, &mine, soon()).unwrap_err();
    assert_eq!(e.kind(), Kind::KeyNotFound, "{e}");
    fx.vault.make_wrap_key("kek");
    let e = fx.kek.unwrap(&wrapped, &mine, soon()).unwrap_err();
    assert_eq!(e.kind(), Kind::UnwrapRefused, "{e}");
}

/// The ways `lookup-self` does not answer after a `403`.
fn unanswered_lookups() -> Vec<Fault> {
    let mut out = vec![
        Fault::Drop,
        Fault::Slow(Duration::from_secs(3600)),
        vault_says(400, "bad request"),
        vault_says(404, "no handler for route"),
        vault_says(429, "request path rate limited"),
        vault_says(500, "internal error"),
        vault_says(503, "Vault is sealed"),
        Fault::Raw(200, "<html>".into()),
        Fault::Raw(200, "{}".into()),
        Fault::Raw(200, r#"{"data":{}}"#.into()),
        Fault::Raw(200, r#"{"data":{"id":""}}"#.into()),
        Fault::Raw(200, r#"{"data":{"id":7}}"#.into()),
        Fault::Raw(200, "x".repeat(300 * 1024)),
    ];
    out.push(Fault::Raw(307, String::new()));
    out
}

/// Run `call`, whose `lookup-self` goes wrong as `lookup` says, with a deadline that ends one
/// which is too slow. When the time was over before Vault was asked for it, as it can be on a
/// busy machine, `call` runs again with twice the time.
fn with_a_lookup<T>(vault: &FakeVault, lookup: &Fault, call: impl Fn(Instant) -> T) -> T {
    let mut time = match lookup {
        Fault::Slow(_) => Duration::from_millis(200),
        _ => Duration::from_secs(20),
    };
    loop {
        let before = vault.calls(Op::LookupSelf);
        let result = call(Instant::now() + time);
        if vault.calls(Op::LookupSelf) > before {
            return result;
        }
        assert!(
            time < SEC * 60,
            "{lookup:?}: Vault was not asked about the token"
        );
        time *= 2;
    }
}

/// After a `403`: a refused token is the credential's failure, an accepted one the key's, and
/// when nobody says which, it is neither.
#[test]
fn a_refusal_is_the_tokens_or_the_keys_only_when_vault_says_so() {
    let fx = Fx::new();
    let mine = ctx("acme", "dek-1");
    let (key, wrapped) = fx.wrapped(&mine);

    fx.vault.deny_wrap_key("kek", true);
    let e = fx.kek.unwrap(&wrapped, &mine, soon()).unwrap_err();
    assert_eq!(e.kind(), Kind::KeyDenied, "{e}");
    let e = fx.kek.wrap(&key, &mine, soon()).unwrap_err();
    assert_eq!(e.kind(), Kind::KeyDenied, "{e}");

    for fault in unanswered_lookups() {
        fx.vault.set_fault(Op::LookupSelf, Some(fault.clone()));
        let unwrap = |by| fx.kek.unwrap(&wrapped, &mine, by).unwrap_err();
        let e = with_a_lookup(&fx.vault, &fault, unwrap);
        let shown = format!("{fault:?}").chars().take(120).collect::<String>();
        assert_eq!(e.class(), ErrorClass::Service, "{shown}: {e}");
    }
    // A node that cannot serve the lookup yet is not a Vault that answered it wrongly.
    for status in [412, 472, 473] {
        let fault = vault_says(status, "not yet");
        fx.vault.set_fault(Op::LookupSelf, Some(fault.clone()));
        let unwrap = |by| fx.kek.unwrap(&wrapped, &mine, by).unwrap_err();
        let e = with_a_lookup(&fx.vault, &fault, unwrap);
        assert_eq!(e.kind(), Kind::Unavailable, "{status}: {e}");
    }
    fx.vault.set_fault(Op::LookupSelf, None);

    // The refusal was over by the time the token was looked up: it is not held against the
    // key.
    fx.vault.set_faults(
        Op::Decrypt,
        vec![Some(vault_says(403, "permission denied")), None],
    );
    fx.vault.deny_wrap_key("kek", false);
    assert_eq!(*fx.kek.unwrap(&wrapped, &mine, soon()).unwrap(), key);

    fx.expire_token();
    let e = fx.kek.unwrap(&wrapped, &mine, soon()).unwrap_err();
    assert_eq!(e.kind(), Kind::CredentialRefused, "{e}");
    let e = fx.kek.wrap(&key, &mine, soon()).unwrap_err();
    assert_eq!(e.kind(), Kind::CredentialRefused, "{e}");
}

/// A dead token that one node of Vault still knows: `lookup-self` answers, and the key's own
/// request is refused in the words for a token. That is the credential's failure, whichever of
/// the two refusals says so and in the words of either age of Vault.
#[test]
fn a_token_that_one_node_calls_invalid_withdraws_nothing() {
    let policy = || vault_says(403, "1 error occurred:\n\t* permission denied\n\n");
    let bad = || vault_says(403, "bad token");
    for (first, second) in [
        (Fault::DeadToken, Fault::DeadToken),
        (Fault::DeadToken, policy()),
        (policy(), Fault::DeadToken),
        (bad(), policy()),
        (policy(), bad()),
    ] {
        let c = Cached::new();
        let held = c.get(0).unwrap();
        let shown = format!("{first:?}, {second:?}");
        let vault = &c.fx.vault;
        vault.set_faults(Op::Decrypt, vec![Some(first.clone()), Some(second.clone())]);
        let (kek, ctx, _, wrapped) = &c.keys[0];
        let e = kek.unwrap(wrapped, ctx, soon()).unwrap_err();
        assert_eq!(e.kind(), Kind::CredentialRefused, "{shown}: {e}");
        assert_eq!(vault.calls(Op::LookupSelf), 1);
        // The tenant keeps its keys, within the bound.
        vault.set_faults(Op::Decrypt, vec![Some(first), Some(second)]);
        c.clock.advance(CACHE);
        c.get(0).unwrap();
        assert!(c.cache.is_current(&held), "{shown}");
        assert_eq!(c.cache.failing("acme"), Some(Kind::CredentialRefused));
        // Asked again by then, the other node knows the token too.
        vault.set_faults(Op::Decrypt, vec![Some(Fault::DeadToken), None]);
        c.clock.advance(RETRY_PAUSE);
        c.get(0).unwrap();
        assert_eq!(c.cache.failing("acme"), None);
    }
    // Two refusals by policy are the key's.
    let c = Cached::new();
    c.get(0).unwrap();
    let faults = vec![Some(policy()), Some(policy())];
    c.fx.vault.set_faults(Op::Decrypt, faults);
    c.clock.advance(CACHE);
    assert_eq!(c.get(0).unwrap_err().kind(), Kind::KeyDenied);
}

/// A token whose policy does not cover `lookup-self` cannot tell the two apart, and is taken
/// for a refused token: that withdraws nothing. The start check refuses such a token.
#[test]
fn a_token_that_cannot_be_looked_up_withdraws_nothing() {
    let fx = Fx::new();
    let mine = ctx("acme", "dek-1");
    let (_, wrapped) = fx.wrapped(&mine);
    fx.vault.deny_lookup_self();
    fx.vault.deny_wrap_key("kek", true);
    let e = fx.kek.unwrap(&wrapped, &mine, soon()).unwrap_err();
    assert_eq!(e.class(), ErrorClass::Credential, "{e}");
}

#[test]
fn a_refused_token_is_read_again_from_its_file() {
    let fx = Fx::new();
    let mine = ctx("acme", "dek-1");
    let (key, wrapped) = fx.wrapped(&mine);
    let next = fx.vault.rotate_token();
    write_token(&fx.token_path, &next, 0o600);
    assert_eq!(*fx.kek.unwrap(&wrapped, &mine, soon()).unwrap(), key);
    assert_eq!(fx.vault.calls(Op::LookupSelf), 0);

    // The new file is not one to read: the token in use stays, and is refused.
    let next = fx.vault.rotate_token();
    write_token(&fx.token_path, &next, 0o644);
    let e = fx.kek.unwrap(&wrapped, &mine, soon()).unwrap_err();
    assert_eq!(e.kind(), Kind::CredentialRefused, "{e}");
    write_token(&fx.token_path, &next, 0o600);
    // A key the new token may not use is told from the old token's refusal.
    fx.vault.deny_wrap_key("kek", true);
    let e = fx.kek.unwrap(&wrapped, &mine, soon()).unwrap_err();
    assert_eq!(e.kind(), Kind::KeyDenied, "{e}");
}

/// Two calls refused with the old token at a rotation: the file is read once, and both are made
/// again with the new token.
#[test]
fn two_calls_refused_at_a_rotation_both_succeed() {
    let (fx, tell, reads) = Fx::told_what_it_reads();
    let mine = ctx("acme", "dek-1");
    let (key, wrapped) = fx.wrapped(&mine);
    // Both are refused at once, and there is one token to read.
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let held = Some(Fault::Held(gate.clone()));
    let before = fx.vault.calls(Op::Decrypt);
    fx.vault
        .set_faults(Op::Decrypt, vec![held.clone(), held, None]);
    tell.send(fx.vault.rotate_token()).unwrap();
    std::thread::scope(|s| {
        let calls = [0, 1].map(|_| s.spawn(|| fx.kek.unwrap(&wrapped, &mine, soon())));
        wait_until(|| fx.vault.calls(Op::Decrypt) == before + 2);
        gate.add_permits(2);
        for call in calls {
            assert_eq!(*call.join().unwrap().unwrap(), key);
        }
    });
    assert_eq!(reads.load(Ordering::SeqCst), 1);
    assert_eq!(fx.vault.calls(Op::LookupSelf), 0);
}

fn wait_until(done: impl Fn() -> bool) {
    let give_up = Instant::now() + Duration::from_secs(15);
    while !done() {
        assert!(Instant::now() < give_up, "it did not come to that");
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// A token file on a filesystem that hangs: one read is begun however many calls are refused,
/// each of them still learns within its deadline that it is the key that Vault refuses, calls
/// for other keys go on, and once the file answers it is read as before.
#[test]
fn a_token_file_that_hangs_hides_no_refusal_of_the_key() {
    let (fx, tell, reads) = Fx::told_what_it_reads();
    let mine = ctx("acme", "dek-1");
    let (_, wrapped) = fx.wrapped(&mine);
    let other = fx.key("kek-2");
    let others = other.wrap(&random_key(), &mine, soon()).unwrap();
    fx.vault.deny_wrap_key("kek", true);
    std::thread::scope(|s| {
        let calls: Vec<_> = (0..24)
            .map(|_| s.spawn(|| fx.kek.unwrap(&wrapped, &mine, soon())))
            .collect();
        wait_until(|| reads.load(Ordering::SeqCst) == 1);
        other.unwrap(&others, &mine, soon()).unwrap();
        for call in calls {
            let e = call.join().unwrap().unwrap_err();
            assert_eq!(e.kind(), Kind::KeyDenied, "{e}");
        }
    });
    assert_eq!(reads.load(Ordering::SeqCst), 1, "one read for 24 refusals");
    // The read ends: its token is used, and the next refusal reads again.
    let new = fx.vault.rotate_token();
    tell.send(new.clone()).unwrap();
    tell.send(new).unwrap();
    wait_until(|| other.unwrap(&others, &mine, soon()).is_ok());
    let e = fx.kek.unwrap(&wrapped, &mine, soon()).unwrap_err();
    assert_eq!(e.kind(), Kind::KeyDenied, "{e}");
    assert_eq!(reads.load(Ordering::SeqCst), 2);
}

#[test]
fn a_call_ends_at_its_deadline() {
    let fx = Fx::new();
    let mine = ctx("acme", "dek-1");
    let (key, wrapped) = fx.wrapped(&mine);
    let calls = fx.vault.calls(Op::Decrypt);
    let e = fx.kek.unwrap(&wrapped, &mine, Instant::now()).unwrap_err();
    assert_eq!(e.kind(), Kind::Timeout);
    assert_eq!(fx.vault.calls(Op::Decrypt), calls, "no call without time");

    fx.vault.set_mode(Mode::Slow(Duration::from_secs(120)));
    let start = Instant::now();
    for e in [
        fx.kek
            .unwrap(&wrapped, &mine, start + Duration::from_millis(150))
            .unwrap_err(),
        fx.kek
            .wrap(&key, &mine, start + Duration::from_millis(300))
            .unwrap_err(),
        fx.kek
            .rewrap(&wrapped, &mine, start + Duration::from_millis(450))
            .unwrap_err(),
    ] {
        assert_eq!(e.kind(), Kind::Timeout, "{e}");
    }
    assert!(start.elapsed() < Duration::from_secs(60));
}

#[test]
fn one_failed_request_is_made_again_and_no_more() {
    let fx = Fx::new();
    let mine = ctx("acme", "dek-1");
    let (key, wrapped) = fx.wrapped(&mine);
    let after = |faults: Vec<Option<Fault>>| {
        fx.vault.set_faults(Op::Decrypt, faults);
        let before = fx.vault.calls(Op::Decrypt);
        let result = fx.kek.unwrap(&wrapped, &mine, soon());
        (result, fx.vault.calls(Op::Decrypt) - before)
    };
    for once in [Fault::Drop, vault_says(502, "bad gateway")] {
        let (result, calls) = after(vec![Some(once), None]);
        assert_eq!((*result.unwrap(), calls), (key, 2));
    }
    let (result, calls) = after(vec![Some(vault_says(503, "Vault is sealed"))]);
    assert!(result.is_err());
    assert_eq!(calls, 2);
    // Fewer requests is what a `429` asks for.
    let (result, calls) = after(vec![Some(vault_says(429, "rate limited")), None]);
    assert!(result.is_err());
    assert_eq!(calls, 1);
}

#[test]
fn the_start_check() {
    let fx = Fx::new();
    let state = fx.kek.check(soon()).unwrap();
    assert_eq!(state.latest_version, 1);
    assert!(!state.deletion_allowed);
    fx.vault.allow_wrap_key_deletion("kek");
    assert!(fx.kek.check(soon()).unwrap().deletion_allowed);

    let refused = |key: &VaultWrapper, want: &str| match key.check(soon()) {
        Err(VaultCheckError::Unsuitable { key_ref, why }) => {
            assert_eq!(key_ref, key.key_ref());
            assert!(why.contains(want), "{want}: {why}");
        }
        other => panic!("{want}: {other:?}"),
    };
    let k = fx.key("wrong-type");
    fx.vault
        .set_wrap_key_type("wrong-type", "chacha20-poly1305");
    refused(&k, "aes256-gcm96");
    let k = fx.key("derived");
    fx.vault.set_wrap_key_derived("derived");
    refused(&k, "derived");
    let k = fx.key("exportable");
    fx.vault.set_wrap_key_exportable("exportable");
    refused(&k, "exportable");
    // A key that became so later wraps nothing more.
    let e = k
        .wrap(&random_key(), &ctx("acme", "dek-1"), soon())
        .unwrap_err();
    assert_eq!(e.kind(), Kind::KeyDenied, "{e}");
    let k = fx.key("backup");
    fx.vault.set_wrap_key_plaintext_backup("backup");
    refused(&k, "plaintext backup");

    let failed = |fx: &Fx, kind: Kind| match fx.kek.check(soon()) {
        Err(VaultCheckError::Failed(e)) => assert_eq!(e.kind(), kind, "{e}"),
        other => panic!("{kind}: {other:?}"),
    };
    fx.vault.set_mode(Mode::Down);
    failed(&fx, Kind::Unavailable);
    fx.vault.set_mode(Mode::Normal);
    fx.vault.set_fault(Op::LookupSelf, Some(Fault::Drop));
    failed(&fx, Kind::Unavailable);
    fx.vault.set_fault(Op::LookupSelf, None);
    fx.vault.deny_wrap_key("kek", true);
    failed(&fx, Kind::KeyDenied);
    fx.vault.deny_wrap_key("kek", false);
    fx.vault.delete_wrap_key("kek");
    failed(&fx, Kind::KeyNotFound);
    fx.vault.make_wrap_key("kek");
    fx.kek.check(soon()).unwrap();
    // A Vault that does not know associated data would drop the binding: one that says so, as
    // Vault 1.12 does, and one that would not.
    fx.vault.ignore_associated_data(Ignores::WithWarning);
    refused(&fx.kek, "answered that it ignored `associated_data`");
    fx.vault.ignore_associated_data(Ignores::Silently);
    refused(&fx.kek, "another context");

    let fx = Fx::new();
    fx.vault.deny_lookup_self();
    refused(&fx.kek, "lookup-self");
    let fx = Fx::new();
    fx.expire_token();
    failed(&fx, Kind::CredentialRefused);
}

/// The warning of a Vault that does not know `associated_data`.
const IGNORED: &str = "Endpoint ignored these unrecognized parameters: [associated_data]";

/// An older Vault that takes the place of the one the start check saw, and says that it did not
/// look at the associated data: the unbound key is not given back to be stored.
#[test]
fn a_key_vault_did_not_bind_is_refused() {
    let fx = Fx::new();
    let mine = ctx("acme", "dek-1");
    fx.kek.check(soon()).unwrap();
    let (_, wrapped) = fx.wrapped(&mine);
    // The ciphertext is a good one, so nothing but the warning speaks against it.
    let encrypts = |warning: &str| {
        let text = format!("vault:v1:{}", STANDARD.encode([7u8; 60]));
        let body = json!({"data": {"ciphertext": text}, "warnings": [warning]});
        fx.vault
            .set_fault(Op::Encrypt, Some(Fault::Raw(200, body.to_string())));
    };
    encrypts(IGNORED);
    for result in [
        fx.kek.wrap(&random_key(), &mine, soon()),
        // The key comes back as it should; the new text is what is not bound.
        fx.kek.rewrap(&wrapped, &mine, soon()),
    ] {
        let e = result.unwrap_err();
        assert_eq!(e.kind(), Kind::BadResponse, "{e}");
        assert!(e.detail().contains("the wrapped key is not bound"), "{e}");
    }
    // Another warning is no reason to refuse.
    encrypts("something else");
    fx.kek.wrap(&random_key(), &mine, soon()).unwrap();
    fx.kek.rewrap(&wrapped, &mine, soon()).unwrap();
}

/// The same for a key that comes back: a Vault that did not look at the associated data did not
/// check whose key it is.
#[test]
fn a_key_vault_did_not_check_is_refused() {
    let fx = Fx::new();
    let mine = ctx("acme", "dek-1");
    let (key, wrapped) = fx.wrapped(&mine);
    let decrypts = |warning: &str| {
        let body = json!({
            "data": {"plaintext": STANDARD.encode(key)},
            "warnings": [warning],
        });
        fx.vault
            .set_fault(Op::Decrypt, Some(Fault::Raw(200, body.to_string())));
    };
    decrypts(IGNORED);
    for e in [
        fx.kek.unwrap(&wrapped, &mine, soon()).unwrap_err(),
        fx.kek.rewrap(&wrapped, &mine, soon()).unwrap_err(),
    ] {
        assert_eq!(e.kind(), Kind::BadResponse, "{e}");
        assert!(e.detail().contains("the key is not used"), "{e}");
    }
    decrypts("something else");
    assert_eq!(*fx.kek.unwrap(&wrapped, &mine, soon()).unwrap(), key);
}

#[test]
fn a_connection_that_would_leak_the_token_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("token");
    let token = random_token();
    write_token(&path, &token, 0o600);
    let open = |s: VaultSettings<'_>| VaultConnection::open(s).map(|_| ());
    let err = |r: Result<(), VaultConfigError>| {
        let e = r.unwrap_err().to_string();
        assert!(e.starts_with(AT), "{e}");
        assert!(!e.contains(&token), "{e}");
        e
    };
    for address in ["http://vault.example:8200", "http://localhost:8200"] {
        let e = err(open(settings(address, &path)));
        assert!(
            e.contains("cleartext") && e.contains("every key it wraps"),
            "{e}"
        );
    }
    open(settings("https://vault.example:8200", &path)).unwrap();
    open(settings("http://127.0.0.1:8200", &path)).unwrap();

    write_token(&path, &token, 0o644);
    assert!(err(open(settings("https://vault.example", &path))).contains("0644"));
    write_token(&path, "two words", 0o600);
    assert!(err(open(settings("https://vault.example", &path))).contains("printable"));
    std::fs::remove_file(&path).unwrap();
    assert!(err(open(settings("https://vault.example", &path))).contains("does not exist"));

    // Only a token file that is not there yet may be there later: nothing else is told so.
    let unread = |address: &str| {
        open(settings(address, &path))
            .unwrap_err()
            .is_token_unread()
    };
    assert!(unread("https://vault.example"));
    write_token(&path, &token, 0o644);
    assert!(!unread("https://vault.example"));
    write_token(&path, "two words", 0o600);
    assert!(!unread("https://vault.example"));
    write_token(&path, &token, 0o600);
    assert!(!unread("http://vault.example"));

    write_token(&path, &token, 0o600);
    let connection = VaultConnection::open(settings("https://vault.example", &path)).unwrap();
    for key in ["", "..", "a/b", "a%2fb"] {
        assert!(VaultWrapper::new(&connection, AT, key).is_err(), "{key}");
    }
}

#[test]
fn https_with_a_private_ca_and_a_namespace() {
    let ca = common::tls::Ca::new("the ca");
    let vault = FakeVault::start_tls("team/transit", "issuer", &ca);
    vault.make_wrap_key("kek");
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("token");
    write_token(&path, &vault.token(), 0o600);
    let address = vault.address();
    let with = |roots: Option<&common::tls::Ca>| {
        let mut s = settings(&address, &path);
        s.mount = "team/transit";
        s.namespace = Some("acme");
        s.roots =
            roots.map(|ca| vec![reqwest::Certificate::from_pem(ca.cert.pem().as_bytes()).unwrap()]);
        let connection = VaultConnection::open(s).unwrap();
        VaultWrapper::new(&connection, AT, "kek").unwrap()
    };
    let kek = with(Some(&ca));
    kek.check(soon()).unwrap();
    assert_eq!(kek.key_ref(), "acme:team/transit/kek");
    assert_eq!(vault.namespace().as_deref(), Some("acme"));
    for other in [None, Some(common::tls::Ca::new("another ca"))] {
        match with(other.as_ref()).check(soon()) {
            Err(VaultCheckError::Failed(e)) => assert_eq!(e.kind(), Kind::Unavailable, "{e}"),
            other => panic!("{other:?}"),
        }
    }
}

/// An answer that repeats the token is not quoted by the requests the external signer makes
/// either; Vault's own words are.
#[test]
fn no_error_of_the_client_repeats_the_token() {
    let vault = FakeVault::start("transit", "issuer");
    let client = VaultClient::new(VaultClientConfig {
        section: AT,
        carries: "every test",
        address: &vault.address(),
        mount: "transit",
        namespace: None,
        timeout: soon() - Instant::now(),
        roots: None,
        token: Zeroizing::new(vault.token()),
        read_again: None,
    })
    .unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let errors = || {
        runtime.block_on(async {
            let body = Zeroizing::new(b"{}".to_vec());
            [
                client.get("keys/kek").await.unwrap_err(),
                client.post("encrypt/kek", body).await.unwrap_err(),
            ]
        })
    };
    for op in [Op::ReadKey, Op::Encrypt] {
        vault.set_fault(op, Some(Fault::Echo(403)));
    }
    for e in errors() {
        assert!(!format!("{e} {e:?}").contains(&vault.token()[..16]), "{e}");
        assert_eq!(e.status(), Some(403));
    }
    for op in [Op::ReadKey, Op::Encrypt] {
        vault.set_fault(op, Some(vault_says(403, "permission denied")));
    }
    for e in errors() {
        assert_eq!(e.detail(), "HTTP 403: permission denied");
    }
}

/// No token, key or wrapped key reaches an error, a `Debug` output or a log line at any level,
/// also when Vault's error text repeats the request.
#[test]
fn nothing_secret_is_printed() {
    log();
    let fx = Fx::new();
    let mine = ctx("acme", "dek-1");
    let (key, wrapped) = fx.wrapped(&mine);
    let stored = String::from_utf8(wrapped.as_bytes().to_vec()).unwrap();
    let mut said = format!("{:?} {:?} {wrapped:?}", fx.kek, fx.connection);
    let mut note = |e: WrapError| said.push_str(&format!("{e} {e:?}\n"));
    for status in [400, 403, 404, 429, 500] {
        for op in [Op::Decrypt, Op::Encrypt, Op::ReadKey] {
            fx.vault.set_fault(op, Some(Fault::Echo(status)));
        }
        note(fx.kek.unwrap(&wrapped, &mine, soon()).unwrap_err());
        note(fx.kek.wrap(&key, &mine, soon()).unwrap_err());
        fx.vault.set_fault(Op::ReadKey, None);
        note(fx.kek.wrap(&key, &mine, soon()).unwrap_err());
        fx.vault
            .set_fault(Op::LookupSelf, Some(Fault::Echo(status)));
        note(fx.kek.unwrap(&wrapped, &mine, soon()).unwrap_err());
        fx.vault.set_fault(Op::LookupSelf, None);
    }
    for op in [Op::Decrypt, Op::Encrypt] {
        fx.vault.set_fault(op, None);
    }
    let old = fx.vault.token();
    let new = fx.vault.rotate_token();
    note(fx.kek.unwrap(&wrapped, &mine, soon()).unwrap_err());
    write_token(&fx.token_path, &new, 0o600);
    fx.kek.unwrap(&wrapped, &mine, soon()).unwrap();
    let newer = fx.vault.rotate_token();
    write_token(&fx.token_path, &newer, 0o666);
    note(fx.kek.unwrap(&wrapped, &mine, soon()).unwrap_err());
    // What the file holds is not a token: two of them on a line.
    write_token(&fx.token_path, &format!("{newer} {newer}"), 0o600);
    note(fx.kek.unwrap(&wrapped, &mine, soon()).unwrap_err());

    let log = String::from_utf8_lossy(&log().lock().unwrap()).into_owned();
    assert!(log.contains("read a new Vault token from its file"));
    assert!(log.contains("cannot be read again"));
    assert!(log.contains("does not hold a token"));
    let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
    for secret in [
        old,
        new,
        newer,
        STANDARD.encode(key),
        hex,
        stored["vault:v1:".len()..].to_owned(),
    ] {
        for part in [&secret[..16], &secret[secret.len() - 16..]] {
            assert!(!said.contains(part), "an error or Debug output:\n{said}");
            let line = log.lines().find(|l| l.contains(part));
            assert_eq!(line, None);
        }
    }
}

/// The cache over the `vault` backend, for two tenants with a key each and one token.
struct Cached {
    fx: Fx,
    clock: Arc<ManualClock>,
    cache: KeyCache,
    keys: Vec<(VaultWrapper, WrapContext, [u8; KEY_LEN], Wrapped)>,
}

impl Cached {
    fn new() -> Self {
        let fx = Fx::new();
        let clock = Arc::new(ManualClock::default());
        let keys = ["acme", "beta"]
            .map(|tenant| {
                let kek = fx.key(&format!("kek-{tenant}"));
                let (ctx, key) = (ctx(tenant, "dek-1"), random_key());
                let wrapped = kek.wrap(&key, &ctx, soon()).unwrap();
                (kek, ctx, key, wrapped)
            })
            .into();
        Self {
            fx,
            cache: KeyCache::new(CacheConfig::default(), clock.clone()),
            clock,
            keys,
        }
    }

    fn get_by(&self, tenant: usize, by: Instant) -> Result<KeyHandle, WrapError> {
        let (kek, ctx, key, wrapped) = &self.keys[tenant];
        let got = self.cache.unwrap(kek, wrapped, ctx, by)?;
        assert_eq!(got.expose(), key);
        Ok(got)
    }

    fn get(&self, tenant: usize) -> Result<KeyHandle, WrapError> {
        self.get_by(tenant, soon())
    }
}

#[test]
fn an_expired_shared_token_keeps_every_tenants_keys_within_the_bound() {
    for old_words in [false, true] {
        let c = Cached::new();
        if old_words {
            c.fx.vault.use_old_words();
        }
        expired_shared_token(&c);
    }
}

fn expired_shared_token(c: &Cached) {
    let held = [c.get(0).unwrap(), c.get(1).unwrap()];
    c.fx.expire_token();
    c.clock.advance(CACHE);
    for t in [0, 1] {
        c.get(t).unwrap();
        assert!(c.cache.is_current(&held[t]));
    }
    assert_eq!(c.cache.failing("acme"), Some(Kind::CredentialRefused));
    c.clock.advance(BOUND - CACHE - SEC);
    for t in [0, 1] {
        c.get(t).unwrap();
    }
    c.clock.advance(SEC);
    for t in [0, 1] {
        assert_eq!(c.get(t).unwrap_err().class(), ErrorClass::Credential);
        assert!(!c.cache.is_current(&held[t]));
    }
    // A new token in the file ends it.
    write_token(&c.fx.token_path, &c.fx.vault.rotate_token(), 0o600);
    c.clock.advance(RETRY_PAUSE);
    for t in [0, 1] {
        c.get(t).unwrap();
    }
}

#[test]
fn a_policy_removed_for_one_tenants_key_withdraws_that_tenant_only() {
    let c = Cached::new();
    let held = [c.get(0).unwrap(), c.get(1).unwrap()];
    c.fx.vault.deny_wrap_key("kek-acme", true);
    c.clock.advance(CACHE);
    let e = c.get(0).unwrap_err();
    assert_eq!(e.kind(), Kind::KeyDenied, "{e}");
    assert!(!c.cache.is_current(&held[0]));
    c.get(1).unwrap();
    assert!(c.cache.is_current(&held[1]));
    assert_eq!(c.cache.failing("beta"), None);
    // Restored: it resumes at the next use.
    c.fx.vault.deny_wrap_key("kek-acme", false);
    c.get(0).unwrap();
    assert_eq!(c.cache.failing("acme"), None);
}

#[test]
fn a_lookup_that_does_not_answer_withdraws_nothing() {
    for fault in unanswered_lookups() {
        let c = Cached::new();
        let held = c.get(0).unwrap();
        c.fx.vault.deny_wrap_key("kek-acme", true);
        c.fx.vault.set_fault(Op::LookupSelf, Some(fault.clone()));
        c.clock.advance(CACHE);
        with_a_lookup(&c.fx.vault, &fault, |by| {
            c.get_by(0, by).unwrap();
            c.clock.advance(RETRY_PAUSE);
        });
        assert!(c.cache.is_current(&held));
        let failing = c.cache.failing("acme").unwrap();
        assert_eq!(failing.class(), ErrorClass::Service);
    }
}

/// 24 tasks on a runtime with two workers find one key due: one request, and those that wait
/// keep no worker from the other tasks. All 24 are under way before Vault answers, which needs
/// workers for the tasks that come after the first two.
#[test]
fn many_tasks_make_one_request() {
    let c = Arc::new(Cached::new());
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let decrypts = c.fx.vault.calls(Op::Decrypt);
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    c.fx.vault
        .set_fault(Op::Decrypt, Some(Fault::Held(gate.clone())));
    let tasks: Vec<_> = (0..24)
        .map(|_| {
            let c = c.clone();
            runtime.spawn(async move { c.get(0).map(|_| ()) })
        })
        .collect();
    // Within the tasks' own deadline.
    let give_up = Instant::now() + Duration::from_secs(15);
    while c.cache.under_way("acme") < 24 && Instant::now() < give_up {
        std::thread::sleep(Duration::from_millis(1));
    }
    let under_way = c.cache.under_way("acme");
    gate.add_permits(1);
    runtime.block_on(async {
        for t in tasks {
            t.await.unwrap().unwrap();
        }
    });
    assert_eq!(under_way, 24, "tasks that wait hold the workers");
    assert_eq!(c.fx.vault.calls(Op::Decrypt), decrypts + 1);
}
