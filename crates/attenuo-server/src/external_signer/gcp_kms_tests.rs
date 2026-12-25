//! The checks of the section and of single answers. The signer against a fake Google is in
//! `tests/gcp_kms_signer.rs`.

use std::io::{Read as _, Write as _};

use reqwest::header::HeaderMap;
use serde_json::{json, Value};

use super::*;
use crate::config::{GcpCredentials, TokenSigning};

const NAME: &str = "projects/p-1/locations/global/keyRings/r/cryptoKeys/k/cryptoKeyVersions/3";
const RFC8032_PUBLIC: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
/// Text of an answer that no message may show.
const MARKER: &str = "text-of-the-answer";

fn section() -> GcpKmsSignerSection {
    GcpKmsSignerSection {
        key: "projects/p-1/locations/global/keyRings/r/cryptoKeys/k".into(),
        key_version: 3,
        verify_versions: vec![1, 2],
        expected_kids: vec!["M2Zyxue6fHdQCIasOrhMHQ".into()],
        token_signing: TokenSigning::Direct,
        delegated_key_lifetime_seconds: None,
        jwks_publish_ahead_seconds: None,
        max_signatures_per_second: 100,
        credentials: GcpCredentials::Metadata,
        protection_level: None,
        endpoint: "https://cloudkms.googleapis.com".into(),
        timeout_ms: 1000,
        max_attempts: 2,
    }
}

fn answer(status: u16, body: impl Into<Vec<u8>>) -> Answer {
    Answer {
        status,
        headers: HeaderMap::new(),
        body: zeroize::Zeroizing::new(body.into()),
    }
}

/// One of Google's errors.
fn google_error(status: u16, word: &str) -> Answer {
    let error = json!({"code": status, "message": MARKER, "status": word});
    answer(status, json!({ "error": error }).to_string())
}

#[test]
fn a_key_is_named_as_google_names_it() {
    check(&section()).unwrap();
    let at = |project: &str, location: &str, ring: &str, key: &str| {
        format!("projects/{project}/locations/{location}/keyRings/{ring}/cryptoKeys/{key}")
    };
    let long = "a".repeat(63);
    for good in [
        at("p-1", "global", "r", "k"),
        at("p-1", "europe-west3", "Ring_1", "Key-2"),
        at("123456789012", "global", &long, &long),
        at("example.com:old-name", "global", "r", "k"),
    ] {
        check_key(&good).unwrap();
    }
    let good = at("p-1", "global", "r", "k");
    for bad in [
        String::new(),
        "k".into(),
        format!("/{good}"),
        format!("{good}/"),
        format!("{good}/cryptoKeyVersions/1"),
        good.replace("keyRings", "keyrings"),
        at("..", "global", "r", "k"),
        at("", "global", "r", "k"),
        at("p-1", "", "r", "k"),
        at("p-1", "global", "", "k"),
        at("P-1", "global", "r", "k"),
        at("p-1", "global", "..", "k"),
        at("p-1", "global", "r", "k?x=1"),
        at("p-1", "global", "r", "k:asymmetricSign"),
        at("p-1", "global", "r", "k%2f"),
        at("p-1", "global", "r", "kä"),
        at("p-1", "global", "r", &"a".repeat(64)),
    ] {
        assert!(check_key(&bad).is_err(), "{bad:?}");
    }
}

#[test]
fn the_endpoint_is_googles_or_on_this_host() {
    for good in [
        "https://cloudkms.googleapis.com",
        "https://cloudkms.googleapis.com/",
        "https://cloudkms.europe-west3.rep.googleapis.com",
        "http://127.0.0.1:8080",
        "https://127.0.0.1:8443",
        "http://[::1]:8080",
    ] {
        endpoint(good).unwrap_or_else(|e| panic!("{good}: {e}"));
    }
    for bad in [
        "",
        "cloudkms.googleapis.com",
        "http://cloudkms.googleapis.com",
        "https://googleapis.com",
        "https://cloudkms.googleapis.com.example",
        "https://cloudkmsgoogleapis.com",
        "https://kms.example",
        "https://user@cloudkms.googleapis.com",
        "https://cloudkms.googleapis.com/v1",
        "https://cloudkms.googleapis.com?x=1",
        "https://localhost:8443",
        "http://localhost:8080",
        "http://169.254.169.254",
        "https://169.254.169.254",
        "http://192.0.2.1",
    ] {
        assert!(endpoint(bad).is_err(), "{bad:?}");
    }
}

/// Whoever connects with the section checks who signs the tokens too, with the words of every
/// section.
#[test]
fn the_check_of_the_section_refuses_delegated_signing() {
    super::check(&section()).unwrap();
    let mut c = section();
    c.token_signing = TokenSigning::Delegated;
    let e = super::check(&c).unwrap_err().to_string();
    let said = "[issuer.gcp_kms] token_signing = \"delegated\" is not accepted yet";
    assert!(e.starts_with(said), "{e}");
    let mut c = section();
    c.jwks_publish_ahead_seconds = Some(300);
    let e = super::check(&c).unwrap_err().to_string();
    assert!(e.contains("jwks_publish_ahead_seconds"), "{e}");
}

/// `[issuer.gcp_kms]` is refused with tenancy on, and nothing else is.
#[test]
fn not_with_tenancy() {
    let mut issuer = IssuerSection::default();
    check_tenancy(&issuer, true).unwrap();
    issuer.gcp_kms = Some(section());
    check_tenancy(&issuer, false).unwrap();
    let err = check_tenancy(&issuer, true).unwrap_err().to_string();
    assert!(err.contains(SECTION) && err.contains("[tenancy]"), "{err}");
}

/// Every refusal of Google's has a kind, which says whether it is asked again, and shows no text
/// of the answer but a status word Google has.
#[test]
fn every_refusal_has_its_kind_and_quotes_nothing() {
    use SignerErrorKind as K;
    for (status, word, kind) in [
        (400, "INVALID_ARGUMENT", K::BadResponse),
        (400, "FAILED_PRECONDITION", K::Denied),
        (401, "UNAUTHENTICATED", K::Denied),
        (403, "PERMISSION_DENIED", K::Denied),
        (403, "RESOURCE_EXHAUSTED", K::Throttled),
        (404, "NOT_FOUND", K::BadResponse),
        (408, "", K::Timeout),
        (409, "ABORTED", K::BadResponse),
        (429, "RESOURCE_EXHAUSTED", K::Throttled),
        (429, "", K::Throttled),
        (500, "INTERNAL", K::Unavailable),
        (503, "UNAVAILABLE", K::Unavailable),
        (504, "DEADLINE_EXCEEDED", K::Unavailable),
        (204, "", K::BadResponse),
    ] {
        let e = refusal(&google_error(status, word), 3, SIGNING_HINT);
        assert_eq!(e.kind, kind, "{status} {word}");
        assert!(e.detail.contains(&format!("HTTP {status}")), "{e}");
        assert!(e.detail.contains(word), "{e}");
        assert!(!e.detail.contains(MARKER), "{e}");
    }
    // A word Google does not have is not shown, and a body that is no error does no harm.
    for body in [
        json!({"error": {"status": MARKER}}).to_string(),
        json!({"error": MARKER}).to_string(),
        json!([MARKER]).to_string(),
        MARKER.to_owned(),
        String::new(),
    ] {
        let e = refusal(&answer(500, body), 3, SIGNING_HINT);
        assert!(!e.detail.contains(MARKER), "{e}");
    }
}

/// What an answer to `asymmetricSign` must have.
#[test]
fn a_signature_is_taken_from_a_right_answer_only() {
    let sig = [7u8; 64];
    let right = json!({
        "signature": STANDARD.encode(sig),
        "signatureCrc32c": crc32c(&sig).to_string(),
        "verifiedDataCrc32c": true,
        "name": NAME,
        "protectionLevel": "SOFTWARE",
    });
    let read = |doc: &Value| signature(doc.to_string().as_bytes(), NAME);
    assert_eq!(read(&right).unwrap(), sig);
    use SignerErrorKind as K;
    let longer = [7u8; 65];
    for (changes, kind) in [
        (
            vec![("name", json!(NAME.replace("/3", "/33")))],
            K::BadResponse,
        ),
        (vec![("name", Value::Null)], K::BadResponse),
        (vec![("verifiedDataCrc32c", json!(false))], K::Unavailable),
        (vec![("signatureCrc32c", json!("0"))], K::Unavailable),
        (
            vec![("signatureCrc32c", json!("not a number"))],
            K::Unavailable,
        ),
        (vec![("signatureCrc32c", Value::Null)], K::BadResponse),
        (vec![("signature", json!("not base64!"))], K::BadResponse),
        (vec![("signature", Value::Null)], K::BadResponse),
        (
            vec![
                ("signature", json!(STANDARD.encode(longer))),
                ("signatureCrc32c", json!(crc32c(&longer).to_string())),
            ],
            K::BadSignature,
        ),
    ] {
        let mut doc = right.clone();
        for (member, value) in &changes {
            doc[*member] = value.clone();
        }
        assert_eq!(read(&doc).unwrap_err().kind, kind, "{changes:?}");
    }
    let mut unverified = right;
    unverified
        .as_object_mut()
        .unwrap()
        .remove("verifiedDataCrc32c");
    assert_eq!(read(&unverified).unwrap_err().kind, K::Unavailable);
    assert_eq!(signature(b"[]", NAME).unwrap_err().kind, K::BadResponse);
}

/// A PEM block of an Ed25519 key, and nothing around it or in its place.
#[test]
fn a_public_key_is_the_spki_of_an_ed25519_key() {
    let raw = [9u8; 32];
    let der = [&SPKI_ED25519[..], &raw].concat();
    let pem = |der: &[u8]| {
        let b64 = STANDARD.encode(der);
        format!("-----BEGIN PUBLIC KEY-----\n{b64}\n-----END PUBLIC KEY-----\n")
    };
    assert_eq!(raw_public_key(&pem(&der)), Some(raw));
    assert_eq!(raw_public_key(&pem(&der).replace('\n', "\r\n")), Some(raw));
    let two = pem(&der).repeat(2);
    for bad in [
        &two,
        &format!("x{}", pem(&der)),
        &pem(&der[..43]),
        &pem(&[&der[..], &[0]].concat()),
        &pem(&raw),
        &pem(&der).replace("PUBLIC", "PRIVATE"),
        "",
    ] {
        assert_eq!(raw_public_key(bad), None, "{bad}");
    }
}

/// No `Debug` of the section shows more than the fields someone chose.
#[test]
fn debug_shows_the_section() {
    let shown = format!("{:?}", section());
    for field in [
        "key_version: 3",
        "Direct",
        "Metadata",
        "cloudkms.googleapis.com",
    ] {
        assert!(shown.contains(field), "{shown}");
    }
}

/// A server on loopback that hands out `token` as the metadata server does, and leaves every
/// other request without an answer.
fn silent_google(token: &'static str, seconds: u32) -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    std::thread::spawn(move || {
        let mut open = Vec::new();
        for stream in listener.incoming() {
            // A stray connection to the port must not end the server.
            let Ok(mut stream) = stream else { continue };
            let mut head = [0; 4096];
            let Ok(n) = stream.read(&mut head) else {
                continue;
            };
            if head[..n].starts_with(b"GET /computeMetadata/") {
                let body = json!({
                    "access_token": token, "expires_in": seconds, "token_type": "Bearer",
                });
                let body = body.to_string();
                let _ = write!(
                    stream,
                    "HTTP/1.1 200 OK\r\nMetadata-Flavor: Google\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{body}",
                    body.len()
                );
            } else {
                open.push(stream);
            }
        }
    });
    origin
}

/// The public key of RFC 8032's first test vector.
fn strong_key() -> [u8; 32] {
    let bytes: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&RFC8032_PUBLIC[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    bytes.try_into().unwrap()
}

fn kms(origin: &str) -> GcpKms {
    let settings = TokenSettings {
        section: SECTION,
        timeout: TOKEN_TIMEOUT,
    };
    GcpKms {
        client: Client::new(endpoint(origin).unwrap(), Duration::from_secs(20), None).unwrap(),
        tokens: TokenProvider::connect_at_for_tests(&settings, origin).unwrap(),
        key: section().key,
        protection_level: None,
        refused: Mutex::new(None),
        longest: AtomicUsize::new(0),
    }
}

/// An attempt ends by itself before the core stops waiting, whatever the client's own timeout
/// is, so the message says what was waited for. On a machine that is behind, both ends can have
/// come when the runtime looks: then the attempt is looked at first, so that this never depends
/// on how fast the machine is.
#[test]
fn an_attempt_ends_before_the_time_it_was_given() {
    let kms = kms(&silent_google("a-token", 3600));
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    // Asked for before, so that the time below is the request's alone.
    runtime.block_on(kms.tokens.credentials()).unwrap();
    let by = Instant::now() + Duration::from_millis(400);
    let failed = runtime
        .block_on(async {
            tokio::select! {
                biased;
                answer = kms.ask(Method::GET, "/v1/x", None, by) => answer,
                () = tokio::time::sleep_until((by - MARGIN / 2).into()) => {
                    panic!("it did not end before its time")
                }
            }
        })
        .map(|answer| answer.status)
        .unwrap_err();
    assert_eq!(failed.kind, SignerErrorKind::Timeout);
    assert!(failed.to_string().contains("no answer in time"), "{failed}");
}

/// `Debug` of the signer names the key and nothing it signs in with.
#[test]
fn debug_of_the_signer_holds_no_access_token() {
    let token = "the-access-token";
    let link = Link::start(kms(&silent_google(token, 3600)), 1000, 2, None).unwrap();
    let mut c = section();
    c.verify_versions.clear();
    let version = KeyVersion {
        version: c.key_version,
        public_key: strong_key(),
    };
    c.expected_kids = vec![pins::kid(&version)];
    let keys = pinned_versions(
        &c,
        &Versions {
            versions: vec![version],
            latest: None,
        },
    )
    .unwrap();
    let shown = format!("{:?}", GcpSigner::new(link, keys, c.key.clone(), None));
    assert!(shown.contains("cryptoKeys/k"), "{shown}");
    assert!(!shown.contains(token), "{shown}");
}

/// A refusal that does not name the size is one for the size only when the message is longer
/// than those signed, and never before the first signature: then nothing sets it apart.
#[test]
fn only_a_message_longer_than_those_signed_is_too_long() {
    let kms = kms(&silent_google("a-token", 3600));
    let invalid = google_error(400, "INVALID_ARGUMENT");
    assert!(!kms.too_large(&invalid, 5_000));
    assert!(kms.too_large(&answer(413, ""), 1));
    kms.longest.store(100, Ordering::Relaxed);
    assert!(!kms.too_large(&invalid, 100));
    assert!(kms.too_large(&invalid, 101));
    assert!(!kms.too_large(&google_error(400, "FAILED_PRECONDITION"), 101));
}

/// While a keys reload runs there are two providers of access tokens; `/readyz` shows the state
/// of the one that does worse, whichever came first.
#[test]
fn the_worse_of_two_access_tokens_is_shown() {
    use crate::cloud::refresh::CredentialStatus;
    // In the last 5 minutes of a token its state is `expiring`.
    let (long, short) = (
        kms(&silent_google("a-token", 3600)),
        kms(&silent_google("a-token", 200)),
    );
    for pair in [[&long, &short], [&short, &long]] {
        let metrics = Metrics::default();
        for kms in pair {
            metrics.watch_signer_credentials(&kms.tokens);
        }
        assert_eq!(
            metrics.signer_credentials(),
            Some(CredentialStatus::Expiring)
        );
    }
}

/// A start that does not get the public keys keeps the kind of the failure under its one line of
/// text: a Google that does not answer in time may answer later, a section that is refused is
/// not another one later.
#[test]
fn a_key_that_is_not_read_says_whether_it_may_be_later() {
    let mut c = section();
    c.endpoint = silent_google("a-token", 3600);
    crate::cloud::gcp::testing::use_metadata_server(&c.endpoint, &c.endpoint);
    c.timeout_ms = 100;
    c.max_attempts = 1;
    let limiter = Limiter::of(None);
    let late = connect(&c, "default", &limiter, None).expect_err("no answer");
    let text = format!("{late:#}");
    assert!(
        text.starts_with("[issuer.gcp_kms] reading the public keys of projects/p-1/"),
        "{text}"
    );
    assert_eq!(late.chain().count(), 1, "{late:?}");
    assert!(crate::external_signer::may_pass(&late), "{text}");
    c.timeout_ms = 0;
    let refused = connect(&c, "default", &limiter, None).expect_err("refused");
    assert!(!crate::external_signer::may_pass(&refused), "{refused:#}");
}
