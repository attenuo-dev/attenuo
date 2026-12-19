//! Sender-constrained tokens: DPoP proofs (RFC 9449) and key confirmation (`cnf.jkt`).
//!
//! A delegation token may carry `cnf: {"jkt": "<thumbprint>"}`, the RFC 7638 JWK SHA-256
//! thumbprint of a key its holder controls. Whoever presents such a token must also send a
//! DPoP proof: a small JWT signed by that key, naming the HTTP method (`htm`) and URL (`htu`)
//! of the request, when it was made (`iat`), a unique id (`jti`) and the hash of the token
//! (`ath`). A token copied out of a log or a compromised process is then useless without the
//! private key.
//!
//! This module holds the parts that need no server state:
//!
//! - [`verify_proof`]: check a proof's header (`typ` = `dpop+jwt`, an `alg` from
//!   [`DPOP_ALGS`], a public `jwk` that matches `alg`), signature, `htm`, `htu` (compared with
//!   [`normalize_htu`]: scheme, host, port and path, without query or fragment), `iat` within
//!   a window (up to [`ProofCheck::max_age`] in the past and [`ProofCheck::future_skew`] in
//!   the future), and `ath` when the request presents a bound token. Replay of `jti` is the
//!   caller's business (it needs a cache shared by requests); [`VerifiedProof::replay_key`]
//!   gives the key to use.
//! - [`jwk_thumbprint`] and [`access_token_hash`]: the two hashes the scheme is built on.
//! - [`DpopKey`]: a private key that makes proofs, for clients (the CLI) and tests. It
//!   generates Ed25519 keys and loads Ed25519 or P-256 private JWKs.
//!
//! A proof may carry a server-provided `nonce` (RFC 9449 §8). [`verify_proof`] returns it in
//! [`VerifiedProof::nonce`] without judging it: whether a nonce is needed, and which ones are
//! good, is server state. [`DpopKey::proof_with_nonce`] makes a proof that carries one.
//!
//! Two signature algorithms are accepted: `EdDSA` (Ed25519, what the issuer itself signs
//! with, and what `attenuo key gen --dpop` makes) and `ES256` (P-256, what browsers'
//! WebCrypto supports everywhere).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{
    EcdsaKeyPair, Ed25519KeyPair, KeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_FIXED,
    ECDSA_P256_SHA256_FIXED_SIGNING, ED25519,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use thiserror::Error;
use time::{Duration, OffsetDateTime};

/// `typ` header of a DPoP proof (RFC 9449 §4.2).
pub const DPOP_PROOF_TYPE: &str = "dpop+jwt";

/// Signature algorithms accepted in DPoP proofs, as advertised in `WWW-Authenticate: DPoP
/// algs="..."`.
pub const DPOP_ALGS: &[&str] = &["EdDSA", "ES256"];

/// Largest proof accepted, in bytes. A proof is a header with one public key and five short
/// claims; anything near this size is not one.
pub const MAX_PROOF_BYTES: usize = 4096;

/// Longest `jti` accepted, in bytes.
pub const MAX_JTI_BYTES: usize = 256;

/// Response header carrying a server-provided nonce (RFC 9449 §8.1).
pub const DPOP_NONCE_HEADER: &str = "dpop-nonce";

/// `error` of a refusal that asks the client to retry with the nonce in [`DPOP_NONCE_HEADER`]
/// (RFC 9449 §8, §9).
pub const USE_DPOP_NONCE: &str = "use_dpop_nonce";

/// Claim of an exchange sign-off (`subject_token_dpop`) naming the thumbprint of the key the
/// new token is bound to (SR-40).
pub const SIGN_OFF_CHILD_JKT: &str = "child_jkt";

/// Claim of an exchange sign-off (`subject_token_dpop`) naming the agent the new token is for
/// (SR-40).
pub const SIGN_OFF_CHILD_ACTOR: &str = "child_actor";

/// Member of `cnf` naming the SHA-256 thumbprint of a DPoP key (RFC 9449 §6.1).
pub const CNF_JKT: &str = "jkt";

/// Member of `cnf` naming the SHA-256 thumbprint of a TLS client certificate (RFC 8705 §3.1).
pub const CNF_X5T_S256: &str = "x5t#S256";

/// The `cnf` (confirmation) claim of a sender-constrained token (RFC 7800).
///
/// A token is bound in exactly one way: to a DPoP key (`{"jkt": ...}`, RFC 9449 §6.1) or to a
/// TLS client certificate (`{"x5t#S256": ...}`, RFC 8705 §3.1). Reading a `cnf` that has both
/// members, neither, or any other member fails, so a token whose binding this crate does not
/// understand is never taken as one it does. A `cnf` is written with its one member only, so a
/// key-bound token is the same bytes as before certificate binding existed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Confirmation {
    /// RFC 7638 SHA-256 thumbprint of the holder's public key, base64url without padding.
    Jkt(String),
    /// SHA-256 of the DER bytes of the holder's TLS client certificate, base64url without
    /// padding (RFC 8705 §3.1).
    X5tS256(String),
}

impl Confirmation {
    /// Bind to the key with this thumbprint.
    pub fn jkt(jkt: impl Into<String>) -> Self {
        Confirmation::Jkt(jkt.into())
    }

    /// Bind to the TLS client certificate with this thumbprint.
    pub fn x5t_s256(thumbprint: impl Into<String>) -> Self {
        Confirmation::X5tS256(thumbprint.into())
    }

    /// The key thumbprint (`jkt`) of a token bound to a DPoP key; `None` for any other binding.
    pub fn key_thumbprint(&self) -> Option<&str> {
        match self {
            Confirmation::Jkt(jkt) => Some(jkt),
            Confirmation::X5tS256(_) => None,
        }
    }

    /// The certificate thumbprint (`x5t#S256`) of a token bound to a TLS client certificate;
    /// `None` for any other binding.
    pub fn cert_thumbprint(&self) -> Option<&str> {
        match self {
            Confirmation::X5tS256(t) => Some(t),
            Confirmation::Jkt(_) => None,
        }
    }

    /// The thumbprint, whichever kind it is.
    pub fn value(&self) -> &str {
        match self {
            Confirmation::Jkt(v) | Confirmation::X5tS256(v) => v,
        }
    }

    /// The name of the one member: [`CNF_JKT`] or [`CNF_X5T_S256`].
    pub fn member(&self) -> &'static str {
        match self {
            Confirmation::Jkt(_) => CNF_JKT,
            Confirmation::X5tS256(_) => CNF_X5T_S256,
        }
    }

    /// The same binding: the same kind (`jkt` or `x5t#S256`) and the same thumbprint, the
    /// thumbprints compared in constant time.
    pub fn same_as(&self, other: &Confirmation) -> bool {
        let same_kind = matches!(
            (self, other),
            (Confirmation::Jkt(_), Confirmation::Jkt(_))
                | (Confirmation::X5tS256(_), Confirmation::X5tS256(_))
        );
        constant_time_eq(self.value().as_bytes(), other.value().as_bytes()) && same_kind
    }

    /// Is the thumbprint a well-formed SHA-256 (43 base64url characters, no padding)?
    pub fn is_well_formed(&self) -> bool {
        URL_SAFE_NO_PAD
            .decode(self.value())
            .is_ok_and(|raw| raw.len() == 32)
    }
}

/// Byte equality whose time does not depend on where the inputs differ (only on their
/// lengths, which for thumbprints are public).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl Serialize for Confirmation {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(Some(1))?;
        map.serialize_entry(self.member(), self.value())?;
        map.end()
    }
}

impl<'de> Deserialize<'de> for Confirmation {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_map(ConfirmationVisitor)
    }
}

/// Reads a `cnf` object: exactly one of [`CNF_JKT`] and [`CNF_X5T_S256`], each a string,
/// once, and no other member. Only a JSON object is accepted (not an array, as a derived
/// `Deserialize` would).
struct ConfirmationVisitor;

impl<'de> serde::de::Visitor<'de> for ConfirmationVisitor {
    type Value = Confirmation;

    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a cnf object with one member, `jkt` or `x5t#S256`")
    }

    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Confirmation, A::Error> {
        use serde::de::Error as _;
        let mut found: Option<Confirmation> = None;
        while let Some(name) = map.next_key::<String>()? {
            let make: fn(String) -> Confirmation = match name.as_str() {
                CNF_JKT => Confirmation::Jkt,
                CNF_X5T_S256 => Confirmation::X5tS256,
                _ => {
                    return Err(A::Error::custom(format!(
                        "cnf member `{name}` is not supported; use `jkt` or `x5t#S256`"
                    )))
                }
            };
            let value: String = map.next_value()?;
            if found.is_some() {
                return Err(A::Error::custom(
                    "cnf must hold one binding: `jkt` or `x5t#S256`, once",
                ));
            }
            found = Some(make(value));
        }
        found.ok_or_else(|| A::Error::custom("cnf must hold one binding: `jkt` or `x5t#S256`"))
    }
}

/// Why a DPoP proof was refused. The `Display` text is safe to return to the client: it
/// describes the client's own proof, not anything about the server's keys.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum DpopError {
    /// Not a compact JWS, or a part is not base64url JSON of the expected shape.
    #[error("malformed DPoP proof: {0}")]
    Malformed(String),
    /// `typ` is not `dpop+jwt`.
    #[error("DPoP proof typ must be `dpop+jwt`")]
    WrongType,
    /// `alg` is not one of [`DPOP_ALGS`], or does not match the `jwk`.
    #[error("DPoP proof alg `{0}` is not supported (use EdDSA or ES256)")]
    UnsupportedAlg(String),
    /// The header `jwk` is missing, not a supported public key, or carries private members.
    #[error("DPoP proof jwk is invalid: {0}")]
    BadKey(String),
    /// The signature does not verify under the header `jwk`.
    #[error("DPoP proof signature does not verify")]
    BadSignature,
    /// `htm` is not the request method.
    #[error("DPoP proof htm does not match the request method")]
    MethodMismatch,
    /// `htu` is not the request URL (scheme, host, port and path).
    #[error("DPoP proof htu does not match the request URL")]
    UrlMismatch,
    /// `iat` is outside the accepted window around the server's clock.
    #[error("DPoP proof iat is outside the accepted window")]
    Stale,
    /// `iat` is from before the server's restart fence: the previous server process on the
    /// same database could have accepted this proof, so this one does not. Not raised by
    /// [`verify_proof`]; the server checks it, since it needs server state.
    #[error("DPoP proof iat is from before this server started; make a new proof")]
    BeforeRestart,
    /// The request presents a bound token and the proof has no `ath`, or a wrong one.
    #[error("DPoP proof ath does not match the presented token")]
    AthMismatch,
    /// The proof was signed by another key than the one the token is bound to.
    #[error("DPoP proof key does not match the token's cnf.jkt")]
    KeyMismatch,
    /// This proof was already used.
    #[error("DPoP proof jti was already used")]
    Replayed,
    /// An exchange sign-off (`subject_token_dpop`) does not name the new token's key and agent
    /// (SR-40).
    #[error(
        "subject_token_dpop must name the new token's key (`child_jkt`) and agent (`child_actor`)"
    )]
    SignOffMismatch,
}

/// What a request must look like for a proof to be accepted ([`verify_proof`]).
#[derive(Debug, Clone, Copy)]
pub struct ProofCheck<'a> {
    /// The request method, compared exactly with `htm` (`POST`, `GET`, ...).
    pub method: &'a str,
    /// The request URL as the server sees it; compared with `htu` after [`normalize_htu`].
    pub url: &'a str,
    /// The token presented with the request, when it is sender-constrained: `ath` must be its
    /// [`access_token_hash`]. `None` when no bound token is presented (an exchange that binds a
    /// new token); `ath` is then not checked.
    pub access_token: Option<&'a str>,
    /// The server's clock.
    pub now: OffsetDateTime,
    /// How far `iat` may be before `now`.
    pub max_age: Duration,
    /// How far `iat` may be after `now` (a client clock that runs ahead). A proof is accepted
    /// when `iat - future_skew <= now <= iat + max_age`, both ends included.
    pub future_skew: Duration,
}

/// A proof that verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedProof {
    /// Thumbprint of the key that signed the proof.
    pub jkt: String,
    /// The proof's `jti`.
    pub jti: String,
    /// The proof's `iat`, seconds since the Unix epoch.
    pub iat: i64,
    /// The proof's `ath`, if it has one.
    pub ath: Option<String>,
    /// [`SIGN_OFF_CHILD_JKT`], if the proof has it as a string: in an exchange sign-off, the
    /// key the parent's holder agrees to bind the new token to.
    pub child_jkt: Option<String>,
    /// [`SIGN_OFF_CHILD_ACTOR`], if the proof has it as a string: in an exchange sign-off, the
    /// agent the parent's holder agrees to delegate to.
    pub child_actor: Option<String>,
    /// The proof's `nonce`, if it has one as a string (RFC 9449 §8). Not checked here.
    pub nonce: Option<String>,
}

impl VerifiedProof {
    /// Does `ath` hash `token`?
    pub fn covers(&self, token: &str) -> bool {
        self.ath.as_deref() == Some(access_token_hash(token).as_str())
    }

    /// The key to record in a replay cache: a proof is unique by its key and `jti`.
    pub fn replay_key(&self) -> String {
        format!("dpop\n{}\n{}", self.jkt, self.jti)
    }

    /// The last instant (unix seconds) the proof could still be accepted: `iat + max_age`.
    pub fn replay_until(&self, max_age: Duration) -> i64 {
        self.iat
            .saturating_add(max_age.whole_seconds())
            .saturating_add(1)
    }
}

/// `ath`: base64url (no padding) of the SHA-256 of the token's ASCII bytes (RFC 9449 §4.2).
pub fn access_token_hash(token: &str) -> String {
    URL_SAFE_NO_PAD.encode(ring::digest::digest(
        &ring::digest::SHA256,
        token.as_bytes(),
    ))
}

/// Normalize an `htu` (or the request URL it is compared with): lowercase scheme and host,
/// no default port, no query or fragment, `/` for an empty path. `None` when `url` is not an
/// absolute `http` or `https` URL, or has user information.
pub fn normalize_htu(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let rest = rest.split(['?', '#']).next().unwrap_or_default();
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let mut authority = authority.to_ascii_lowercase();
    let default_port = if scheme == "http" { ":80" } else { ":443" };
    if let Some(stripped) = authority.strip_suffix(default_port) {
        authority = stripped.to_owned();
    }
    Some(format!("{scheme}://{authority}{path}"))
}

/// A public key from a JWK, with its thumbprint.
enum PublicJwk {
    Ed25519 { x: Vec<u8> },
    P256 { point: Vec<u8> },
}

fn b64_field(
    jwk: &Map<String, Value>,
    name: &str,
    len: usize,
) -> Result<(String, Vec<u8>), DpopError> {
    let s = jwk
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| DpopError::BadKey(format!("`{name}` is missing")))?;
    let raw = URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| DpopError::BadKey(format!("`{name}` is not base64url")))?;
    if raw.len() != len {
        return Err(DpopError::BadKey(format!("`{name}` must be {len} bytes")));
    }
    Ok((s.to_owned(), raw))
}

/// Parse a public JWK and compute its RFC 7638 thumbprint.
fn parse_public_jwk(jwk: &Value) -> Result<(PublicJwk, String), DpopError> {
    let obj = jwk
        .as_object()
        .ok_or_else(|| DpopError::BadKey("not a JSON object".into()))?;
    for private in ["d", "p", "q", "dp", "dq", "qi", "k"] {
        if obj.contains_key(private) {
            return Err(DpopError::BadKey(format!(
                "carries the private member `{private}`"
            )));
        }
    }
    let field = |k: &str| obj.get(k).and_then(Value::as_str);
    match (field("kty"), field("crv")) {
        (Some("OKP"), Some("Ed25519")) => {
            let (x, raw) = b64_field(obj, "x", 32)?;
            // Under a small-order key a constant signature verifies for every message, so
            // the token would be bound to a key anyone can make proofs for.
            if raw
                .as_slice()
                .try_into()
                .is_ok_and(crate::is_weak_ed25519_key)
            {
                return Err(DpopError::BadKey("a weak Ed25519 key".into()));
            }
            let canonical = format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{x}"}}"#);
            Ok((PublicJwk::Ed25519 { x: raw }, thumbprint_of(&canonical)))
        }
        (Some("EC"), Some("P-256")) => {
            let (x, xr) = b64_field(obj, "x", 32)?;
            let (y, yr) = b64_field(obj, "y", 32)?;
            let canonical = format!(r#"{{"crv":"P-256","kty":"EC","x":"{x}","y":"{y}"}}"#);
            let mut point = Vec::with_capacity(65);
            point.push(0x04);
            point.extend_from_slice(&xr);
            point.extend_from_slice(&yr);
            Ok((PublicJwk::P256 { point }, thumbprint_of(&canonical)))
        }
        (kty, crv) => Err(DpopError::BadKey(format!(
            "unsupported key type {kty:?} / curve {crv:?} (use OKP/Ed25519 or EC/P-256)"
        ))),
    }
}

fn thumbprint_of(canonical: &str) -> String {
    URL_SAFE_NO_PAD.encode(ring::digest::digest(
        &ring::digest::SHA256,
        canonical.as_bytes(),
    ))
}

/// RFC 7638 JWK SHA-256 thumbprint of a public (or private: private members are ignored)
/// Ed25519 or P-256 JWK.
///
/// # Errors
///
/// [`DpopError::BadKey`] when `jwk` is not a JSON object, carries a private member other than
/// `d` (`p`, `q`, `dp`, `dq`, `qi`, `k`), is not `OKP`/`Ed25519` or `EC`/`P-256`, or
/// has an `x` (or `y`) that is missing, not base64url, or not 32 bytes.
pub fn jwk_thumbprint(jwk: &Value) -> Result<String, DpopError> {
    let mut public = jwk.clone();
    if let Some(obj) = public.as_object_mut() {
        obj.remove("d");
    }
    parse_public_jwk(&public).map(|(_, t)| t)
}

fn decode_part(part: &str, what: &str) -> Result<Map<String, Value>, DpopError> {
    let raw = URL_SAFE_NO_PAD
        .decode(part)
        .map_err(|_| DpopError::Malformed(format!("{what} is not base64url")))?;
    match serde_json::from_slice::<Value>(&raw) {
        Ok(Value::Object(m)) => Ok(m),
        _ => Err(DpopError::Malformed(format!("{what} is not a JSON object"))),
    }
}

/// Verify a DPoP proof against the request it came with. See the module docs for what is
/// checked; `jti` replay is left to the caller ([`VerifiedProof::replay_key`]).
///
/// # Errors
///
/// The first failed check: [`DpopError::Malformed`] (too large, not a compact JWS, a part that
/// is not base64url JSON, `crit` present, `alg`, `jti`, `htm`, `htu` or `iat` missing or
/// mistyped, or a `jti` longer than the limit), [`DpopError::WrongType`],
/// [`DpopError::BadKey`] for the header `jwk`, [`DpopError::UnsupportedAlg`] for an `alg`
/// that is not `EdDSA` or `ES256` or does not match the key, [`DpopError::BadSignature`],
/// [`DpopError::MethodMismatch`], [`DpopError::UrlMismatch`], [`DpopError::Stale`] when
/// `iat` is more than `max_age` before `now` or more than `future_skew` after it, and [`DpopError::AthMismatch`] when
/// `check.access_token` is set and `ath` is missing or wrong.
pub fn verify_proof(proof: &str, check: &ProofCheck<'_>) -> Result<VerifiedProof, DpopError> {
    if proof.len() > MAX_PROOF_BYTES {
        return Err(DpopError::Malformed("proof is too large".into()));
    }
    let mut parts = proof.split('.');
    let (Some(h), Some(p), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(DpopError::Malformed("not a compact JWS".into()));
    };
    let header = decode_part(h, "header")?;
    if header.get("typ").and_then(Value::as_str) != Some(DPOP_PROOF_TYPE) {
        return Err(DpopError::WrongType);
    }
    crate::jose::check_crit(&header).map_err(|why| DpopError::Malformed(why.into()))?;
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .ok_or_else(|| DpopError::Malformed("`alg` is missing".into()))?;
    let jwk = header
        .get("jwk")
        .ok_or_else(|| DpopError::BadKey("`jwk` is missing".into()))?;
    let (key, jkt) = parse_public_jwk(jwk)?;
    let signature = URL_SAFE_NO_PAD
        .decode(s)
        .map_err(|_| DpopError::Malformed("signature is not base64url".into()))?;
    let signing_input = &proof.as_bytes()[..h.len() + 1 + p.len()];
    let verified = match (alg, &key) {
        ("EdDSA", PublicJwk::Ed25519 { x }) => {
            UnparsedPublicKey::new(&ED25519, x).verify(signing_input, &signature)
        }
        ("ES256", PublicJwk::P256 { point }) => {
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, point)
                .verify(signing_input, &signature)
        }
        _ => return Err(DpopError::UnsupportedAlg(alg.to_owned())),
    };
    verified.map_err(|_| DpopError::BadSignature)?;

    let claims = decode_part(p, "payload")?;
    let str_claim = |k: &str| {
        claims
            .get(k)
            .and_then(Value::as_str)
            .ok_or_else(|| DpopError::Malformed(format!("`{k}` is missing or not a string")))
    };
    let jti = str_claim("jti")?;
    if jti.is_empty() || jti.len() > MAX_JTI_BYTES {
        return Err(DpopError::Malformed(format!(
            "`jti` must be 1 to {MAX_JTI_BYTES} bytes"
        )));
    }
    if str_claim("htm")? != check.method {
        return Err(DpopError::MethodMismatch);
    }
    let htu = normalize_htu(str_claim("htu")?).ok_or(DpopError::UrlMismatch)?;
    if Some(htu) != normalize_htu(check.url) {
        return Err(DpopError::UrlMismatch);
    }
    let iat = claims
        .get("iat")
        .and_then(Value::as_i64)
        .ok_or_else(|| DpopError::Malformed("`iat` is missing or not an integer".into()))?;
    // Accepted iff `iat - future_skew <= now <= iat + max_age`. `iat` is the caller's:
    // `now - iat` can overflow in `i64`, which panics in a debug build and, wrapped in a
    // release build, made a proof with `iat = now - 2^63` look fresh. The difference of two
    // `i64`s is exact in `i128`.
    let now = check.now.unix_timestamp();
    let age = i128::from(now) - i128::from(iat);
    let max_age = i128::from(check.max_age.whole_seconds().max(0));
    let future_skew = i128::from(check.future_skew.whole_seconds().max(0));
    if age > max_age || -age > future_skew {
        return Err(DpopError::Stale);
    }
    let opt_str = |k: &str| claims.get(k).and_then(Value::as_str).map(str::to_owned);
    let proof = VerifiedProof {
        jkt,
        jti: jti.to_owned(),
        iat,
        ath: opt_str("ath"),
        child_jkt: opt_str(SIGN_OFF_CHILD_JKT),
        child_actor: opt_str(SIGN_OFF_CHILD_ACTOR),
        nonce: opt_str("nonce"),
    };
    if let Some(token) = check.access_token {
        if !proof.covers(token) {
            return Err(DpopError::AthMismatch);
        }
    }
    Ok(proof)
}

enum Secret {
    Ed25519 {
        seed: [u8; 32],
        pair: Ed25519KeyPair,
    },
    P256 {
        d: Vec<u8>,
        pair: EcdsaKeyPair,
    },
}

/// A DPoP private key that signs proofs: Ed25519 (`EdDSA`) or P-256 (`ES256`).
///
/// Stored as a private JWK (`{"kty":"OKP","crv":"Ed25519","x":...,"d":...}` or the EC
/// equivalent), which is also what the Python and TypeScript SDKs accept.
pub struct DpopKey {
    secret: Secret,
    public_jwk: Value,
    jkt: String,
}

impl std::fmt::Debug for DpopKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DpopKey")
            .field("alg", &self.alg())
            .field("jkt", &self.jkt)
            .finish_non_exhaustive()
    }
}

impl DpopKey {
    /// A fresh random Ed25519 key.
    ///
    /// # Errors
    ///
    /// [`DpopError::BadKey`] if the system random number generator is unavailable.
    pub fn generate() -> Result<Self, DpopError> {
        let mut seed = [0u8; 32];
        SystemRandom::new()
            .fill(&mut seed)
            .map_err(|_| DpopError::BadKey("system RNG unavailable".into()))?;
        Self::ed25519(seed)
    }

    fn ed25519(seed: [u8; 32]) -> Result<Self, DpopError> {
        let pair = Ed25519KeyPair::from_seed_unchecked(&seed)
            .map_err(|e| DpopError::BadKey(format!("invalid Ed25519 seed: {e}")))?;
        let x = URL_SAFE_NO_PAD.encode(pair.public_key().as_ref());
        let public_jwk = json!({"kty": "OKP", "crv": "Ed25519", "x": x});
        let jkt = jwk_thumbprint(&public_jwk)?;
        Ok(Self {
            secret: Secret::Ed25519 { seed, pair },
            public_jwk,
            jkt,
        })
    }

    /// Load a private JWK: `OKP`/`Ed25519` or `EC`/`P-256`, with `d`.
    ///
    /// # Errors
    ///
    /// [`DpopError::BadKey`] when `jwk` is not an object, is of another key type or curve, has a
    /// `d`, `x` or `y` that is missing, not base64url or not 32 bytes, has an Ed25519 `x` that
    /// does not match `d`, or holds a P-256 pair that `ring` rejects.
    pub fn from_jwk(jwk: &Value) -> Result<Self, DpopError> {
        let obj = jwk
            .as_object()
            .ok_or_else(|| DpopError::BadKey("not a JSON object".into()))?;
        let field = |k: &str| obj.get(k).and_then(Value::as_str);
        match (field("kty"), field("crv")) {
            (Some("OKP"), Some("Ed25519")) => {
                let (_, d) = b64_field(obj, "d", 32)?;
                let mut seed = [0u8; 32];
                seed.copy_from_slice(&d);
                let key = Self::ed25519(seed)?;
                if field("x").is_some_and(|x| Some(x) != key.public_jwk["x"].as_str()) {
                    return Err(DpopError::BadKey("`x` does not match `d`".into()));
                }
                Ok(key)
            }
            (Some("EC"), Some("P-256")) => {
                let (_, d) = b64_field(obj, "d", 32)?;
                let (x, xr) = b64_field(obj, "x", 32)?;
                let (y, yr) = b64_field(obj, "y", 32)?;
                let mut point = vec![0x04];
                point.extend_from_slice(&xr);
                point.extend_from_slice(&yr);
                let pair = EcdsaKeyPair::from_private_key_and_public_key(
                    &ECDSA_P256_SHA256_FIXED_SIGNING,
                    &d,
                    &point,
                    &SystemRandom::new(),
                )
                .map_err(|e| DpopError::BadKey(format!("invalid P-256 key: {e}")))?;
                let public_jwk = json!({"kty": "EC", "crv": "P-256", "x": x, "y": y});
                let jkt = jwk_thumbprint(&public_jwk)?;
                Ok(Self {
                    secret: Secret::P256 { d, pair },
                    public_jwk,
                    jkt,
                })
            }
            (kty, crv) => Err(DpopError::BadKey(format!(
                "unsupported key type {kty:?} / curve {crv:?} (use OKP/Ed25519 or EC/P-256)"
            ))),
        }
    }

    /// The JWS `alg` this key signs with.
    pub fn alg(&self) -> &'static str {
        match self.secret {
            Secret::Ed25519 { .. } => "EdDSA",
            Secret::P256 { .. } => "ES256",
        }
    }

    /// The public JWK, as put in every proof's header.
    pub fn public_jwk(&self) -> &Value {
        &self.public_jwk
    }

    /// The private JWK, for storage. Secret.
    pub fn private_jwk(&self) -> Value {
        let mut jwk = self.public_jwk.clone();
        let d = match &self.secret {
            Secret::Ed25519 { seed, .. } => URL_SAFE_NO_PAD.encode(seed),
            Secret::P256 { d, .. } => URL_SAFE_NO_PAD.encode(d),
        };
        jwk["d"] = d.into();
        jwk
    }

    /// RFC 7638 thumbprint of the public key: the `cnf.jkt` of tokens bound to it.
    pub fn thumbprint(&self) -> &str {
        &self.jkt
    }

    /// A proof for one request: `htm` = `method`, `htu` = `url` without query or fragment,
    /// `iat` = `now`, a random `jti`, and `ath` when `access_token` (a bound token sent with
    /// the request) is given.
    pub fn proof(
        &self,
        method: &str,
        url: &str,
        access_token: Option<&str>,
        now: OffsetDateTime,
    ) -> String {
        self.proof_with_nonce(method, url, access_token, None, now)
    }

    /// [`DpopKey::proof`] that also carries `nonce`, when given: the value of the server's
    /// latest `DPoP-Nonce` response header (RFC 9449 §8).
    pub fn proof_with_nonce(
        &self,
        method: &str,
        url: &str,
        access_token: Option<&str>,
        nonce: Option<&str>,
        now: OffsetDateTime,
    ) -> String {
        let htu = url.split(['?', '#']).next().unwrap_or(url);
        let mut claims = json!({
            "jti": uuid::Uuid::new_v4().to_string(),
            "htm": method,
            "htu": htu,
            "iat": now.unix_timestamp(),
        });
        if let Some(token) = access_token {
            claims["ath"] = access_token_hash(token).into();
        }
        if let Some(nonce) = nonce {
            claims["nonce"] = nonce.into();
        }
        self.sign_claims(&claims)
    }

    /// The parent holder's consent to an exchange that binds the new token to another key
    /// (`subject_token_dpop`, SR-40): a proof by this key (the subject token's) for `POST` and
    /// the `/token` URL `url`, with `ath` of `subject_token`, that also names the new token's
    /// key ([`SIGN_OFF_CHILD_JKT`] = `child_jkt`) and agent ([`SIGN_OFF_CHILD_ACTOR`] =
    /// `actor`). The server accepts it only for that key and that actor, so the parent can make
    /// it and hand it to the sub-agent without handing over its private key.
    pub fn sign_off(
        &self,
        url: &str,
        subject_token: &str,
        child_jkt: &str,
        actor: &str,
        now: OffsetDateTime,
    ) -> String {
        let htu = url.split(['?', '#']).next().unwrap_or(url);
        self.sign_claims(&json!({
            "jti": uuid::Uuid::new_v4().to_string(),
            "htm": "POST",
            "htu": htu,
            "iat": now.unix_timestamp(),
            "ath": access_token_hash(subject_token),
            SIGN_OFF_CHILD_JKT: child_jkt,
            SIGN_OFF_CHILD_ACTOR: actor,
        }))
    }

    /// Sign arbitrary proof claims with a correct DPoP header. Mostly for tests that need a
    /// proof with a wrong claim.
    pub fn sign_claims(&self, claims: &Value) -> String {
        let header = json!({"typ": DPOP_PROOF_TYPE, "alg": self.alg(), "jwk": self.public_jwk});
        self.sign_jws(&header, claims)
    }

    /// Sign `claims` as a compact JWS with exactly this protected `header`. The caller sets
    /// `alg` to [`DpopKey::alg`]; this key signs whatever the header says. Used for the
    /// proofs above and for `private_key_jwt` client assertions
    /// ([`crate::client_assertion`]), whose header carries a `kid` instead of the key.
    pub fn sign_jws(&self, header: &Value, claims: &Value) -> String {
        // Serializing a `Value` cannot fail.
        let enc = |v: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap_or_default());
        let input = format!("{}.{}", enc(header), enc(claims));
        let sig = match &self.secret {
            Secret::Ed25519 { pair, .. } => pair.sign(input.as_bytes()).as_ref().to_vec(),
            Secret::P256 { pair, .. } => pair
                .sign(&SystemRandom::new(), input.as_bytes())
                .map(|s| s.as_ref().to_vec())
                .unwrap_or_default(),
        };
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    const URL: &str = "https://attenuo.example/mcp/github";

    fn check<'a>(token: Option<&'a str>, now: OffsetDateTime) -> ProofCheck<'a> {
        ProofCheck {
            method: "POST",
            url: URL,
            access_token: token,
            now,
            max_age: Duration::seconds(300),
            future_skew: Duration::seconds(10),
        }
    }

    fn now() -> OffsetDateTime {
        datetime!(2026-10-23 12:00 UTC)
    }

    #[test]
    fn thumbprint_matches_rfc7638_shape_and_ignores_private_parts() {
        let k = DpopKey::generate().unwrap();
        assert_eq!(k.thumbprint().len(), 43);
        assert_eq!(jwk_thumbprint(&k.private_jwk()).unwrap(), k.thumbprint());
        assert!(Confirmation::jkt(k.thumbprint()).is_well_formed());
        assert!(!Confirmation::jkt("short").is_well_formed());
        // RFC 8037 appendix A.3: the Ed25519 example key's thumbprint.
        let rfc =
            json!({"kty":"OKP","crv":"Ed25519","x":"11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"});
        assert_eq!(
            jwk_thumbprint(&rfc).unwrap(),
            "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
        );
    }

    /// `cnf` holds one binding. A key binding is written exactly as before certificate binding
    /// existed; a `cnf` with both members, neither, or another member does not parse.
    #[test]
    fn cnf_holds_exactly_one_binding() {
        let t = "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0";
        let jkt = Confirmation::jkt(t);
        assert_eq!(
            serde_json::to_string(&jkt).unwrap(),
            format!(r#"{{"jkt":"{t}"}}"#)
        );
        let x5t = Confirmation::x5t_s256(t);
        assert_eq!(
            serde_json::to_string(&x5t).unwrap(),
            format!(r#"{{"x5t#S256":"{t}"}}"#)
        );
        for c in [&jkt, &x5t] {
            let back: Confirmation =
                serde_json::from_str(&serde_json::to_string(c).unwrap()).unwrap();
            assert_eq!(&back, c);
            assert!(c.is_well_formed());
        }
        assert_eq!(jkt.key_thumbprint(), Some(t));
        assert_eq!(jkt.cert_thumbprint(), None);
        assert_eq!(x5t.cert_thumbprint(), Some(t));
        assert_eq!(x5t.key_thumbprint(), None);
        assert!(!Confirmation::x5t_s256("short").is_well_formed());
        for bad in [
            json!({"jkt": t, "x5t#S256": t}),
            json!({}),
            json!({"jkt": null}),
            json!({"x5t#S256": null}),
            json!({"jkt": t, "jwk": {}}),
            json!({"x5t#S256": t, "kid": "k"}),
            json!({"x5t": t}),
            json!({"X5T#S256": t}),
            json!({"x5t#S256": 7}),
            json!([t]),
            json!(t),
        ] {
            assert!(
                serde_json::from_value::<Confirmation>(bad.clone()).is_err(),
                "{bad}"
            );
        }
        // A repeated member is refused too.
        let twice = format!(r#"{{"x5t#S256":"{t}","x5t#S256":"{t}"}}"#);
        assert!(serde_json::from_str::<Confirmation>(&twice).is_err());
    }

    #[test]
    fn private_jwk_round_trips() {
        let k = DpopKey::generate().unwrap();
        let back = DpopKey::from_jwk(&k.private_jwk()).unwrap();
        assert_eq!(back.thumbprint(), k.thumbprint());
        let mut wrong = k.private_jwk();
        wrong["x"] = DpopKey::generate().unwrap().public_jwk()["x"].clone();
        assert!(DpopKey::from_jwk(&wrong).is_err());
        assert!(DpopKey::from_jwk(k.public_jwk()).is_err());
    }

    #[test]
    fn good_proofs_verify_for_both_algorithms() {
        // RFC 7515 appendix A.3 P-256 key.
        let p256 = DpopKey::from_jwk(&json!({
            "kty": "EC", "crv": "P-256",
            "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
            "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
            "d": "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"
        }))
        .unwrap();
        assert_eq!(p256.alg(), "ES256");
        for key in [DpopKey::generate().unwrap(), p256] {
            let proof = key.proof("POST", &format!("{URL}?x=1"), Some("tok"), now());
            let v = verify_proof(&proof, &check(Some("tok"), now())).unwrap();
            assert_eq!(v.jkt, key.thumbprint());
            assert!(v.replay_key().contains(&v.jti));
            assert_eq!(
                v.replay_until(Duration::seconds(300)),
                now().unix_timestamp() + 301
            );
        }
    }

    #[test]
    fn nonce_is_carried_and_returned_unchecked() {
        let k = DpopKey::generate().unwrap();
        let with = k.proof_with_nonce("POST", URL, Some("tok"), Some("n-1"), now());
        let v = verify_proof(&with, &check(Some("tok"), now())).unwrap();
        assert_eq!(v.nonce.as_deref(), Some("n-1"));
        let without = k.proof("POST", URL, Some("tok"), now());
        let v = verify_proof(&without, &check(Some("tok"), now())).unwrap();
        assert_eq!(v.nonce, None);
    }

    #[test]
    fn wrong_htm_htu_ath_iat_are_refused() {
        let k = DpopKey::generate().unwrap();
        let t = now();
        let ok = |p: &str| verify_proof(p, &check(Some("tok"), t));
        assert_eq!(
            ok(&k.proof("GET", URL, Some("tok"), t)),
            Err(DpopError::MethodMismatch)
        );
        assert_eq!(
            ok(&k.proof("POST", "https://attenuo.example/mcp/other", Some("tok"), t)),
            Err(DpopError::UrlMismatch)
        );
        assert_eq!(
            ok(&k.proof("POST", "http://attenuo.example/mcp/github", Some("tok"), t)),
            Err(DpopError::UrlMismatch)
        );
        assert_eq!(
            ok(&k.proof("POST", URL, Some("other"), t)),
            Err(DpopError::AthMismatch)
        );
        assert_eq!(
            ok(&k.proof("POST", URL, None, t)),
            Err(DpopError::AthMismatch)
        );
        assert_eq!(
            ok(&k.proof("POST", URL, Some("tok"), t - Duration::seconds(301))),
            Err(DpopError::Stale)
        );
        assert_eq!(
            ok(&k.proof("POST", URL, Some("tok"), t + Duration::seconds(11))),
            Err(DpopError::Stale)
        );
        // `iat` at the i64 edges is stale, not an overflow (found by the `dpop_proof` fuzz
        // target: `now - iat` overflowed, and in release builds `iat = now - 2^63` wrapped to a
        // "fresh" proof).
        for iat in [
            i64::MIN,
            i64::MAX,
            t.unix_timestamp().wrapping_sub(i64::MIN),
            t.unix_timestamp().wrapping_add(i64::MIN),
        ] {
            let claims = json!({
                "jti": "j", "htm": "POST", "htu": URL, "iat": iat,
                "ath": access_token_hash("tok"),
            });
            assert_eq!(
                ok(&k.sign_claims(&claims)),
                Err(DpopError::Stale),
                "iat {iat}"
            );
        }
        // Without a bound token, `ath` is not required.
        verify_proof(&k.proof("POST", URL, None, t), &check(None, t)).unwrap();
        // Case and default ports are normalized; the query is ignored.
        verify_proof(
            &k.proof("POST", "HTTPS://Attenuo.example:443/mcp/github#f", None, t),
            &check(None, t),
        )
        .unwrap();
    }

    /// The window is asymmetric: `iat` up to `max_age` (300) in the past and up to
    /// `future_skew` (10) in the future, both ends included.
    #[test]
    fn iat_window_edges_past_and_future() {
        let k = DpopKey::generate().unwrap();
        let t = now();
        let at = |offset: i64| {
            verify_proof(
                &k.proof("POST", URL, None, t + Duration::seconds(offset)),
                &check(None, t),
            )
        };
        assert!(at(-300).is_ok());
        assert_eq!(at(-301), Err(DpopError::Stale));
        assert!(at(0).is_ok());
        assert!(at(10).is_ok());
        assert_eq!(at(11), Err(DpopError::Stale));
        // No future allowance at all: only `iat <= now`.
        let strict = ProofCheck {
            future_skew: Duration::ZERO,
            ..check(None, t)
        };
        assert!(verify_proof(&k.proof("POST", URL, None, t), &strict).is_ok());
        assert_eq!(
            verify_proof(
                &k.proof("POST", URL, None, t + Duration::seconds(1)),
                &strict
            ),
            Err(DpopError::Stale)
        );
    }

    #[test]
    fn tampered_or_mis_typed_proofs_are_refused() {
        let k = DpopKey::generate().unwrap();
        let other = DpopKey::generate().unwrap();
        let t = now();
        let proof = k.proof("POST", URL, None, t);
        let (input, _) = proof.rsplit_once('.').unwrap();
        // Signed by another key than the header's jwk.
        let sig = other.proof("POST", URL, None, t);
        let forged = format!("{input}.{}", sig.rsplit_once('.').unwrap().1);
        assert_eq!(
            verify_proof(&forged, &check(None, t)),
            Err(DpopError::BadSignature)
        );
        assert!(matches!(
            verify_proof("a.b", &check(None, t)),
            Err(DpopError::Malformed(_))
        ));
        // Wrong typ, private key in the header, alg not matching the key.
        let enc = |v: &Value| URL_SAFE_NO_PAD.encode(serde_json::to_vec(v).unwrap());
        let claims =
            enc(&json!({"jti": "1", "htm": "POST", "htu": URL, "iat": t.unix_timestamp()}));
        for (header, want) in [
            (
                json!({"typ": "JWT", "alg": "EdDSA", "jwk": k.public_jwk()}),
                DpopError::WrongType,
            ),
            (
                json!({"typ": DPOP_PROOF_TYPE, "alg": "EdDSA", "jwk": k.private_jwk()}),
                DpopError::BadKey("carries the private member `d`".into()),
            ),
            (
                json!({"typ": DPOP_PROOF_TYPE, "alg": "ES256", "jwk": k.public_jwk()}),
                DpopError::UnsupportedAlg("ES256".into()),
            ),
            (
                json!({"typ": DPOP_PROOF_TYPE, "alg": "none", "jwk": k.public_jwk()}),
                DpopError::UnsupportedAlg("none".into()),
            ),
        ] {
            let p = format!("{}.{claims}.AAAA", enc(&header));
            assert_eq!(verify_proof(&p, &check(None, t)), Err(want));
        }
        // Missing or oversized jti.
        let no_jti = k.sign_claims(&json!({"htm": "POST", "htu": URL, "iat": t.unix_timestamp()}));
        assert!(matches!(
            verify_proof(&no_jti, &check(None, t)),
            Err(DpopError::Malformed(_))
        ));
        let long = k.sign_claims(
            &json!({"jti": "x".repeat(300), "htm": "POST", "htu": URL, "iat": t.unix_timestamp()}),
        );
        assert!(matches!(
            verify_proof(&long, &check(None, t)),
            Err(DpopError::Malformed(_))
        ));
    }

    /// RFC 7515 section 4.1.11: a signed proof with `crit` is refused, whatever `crit` holds,
    /// and the same proof without it verifies.
    #[test]
    fn a_proof_with_crit_is_refused() {
        let k = DpopKey::generate().unwrap();
        let t = now();
        let claims = json!({"jti": "c1", "htm": "POST", "htu": URL, "iat": t.unix_timestamp()});
        let header = json!({"typ": DPOP_PROOF_TYPE, "alg": k.alg(), "jwk": k.public_jwk()});
        assert!(verify_proof(&k.sign_jws(&header, &claims), &check(None, t)).is_ok());
        for crit in [json!(["htm"]), json!([]), json!("htm")] {
            let mut h = header.clone();
            h["crit"] = crit.clone();
            match verify_proof(&k.sign_jws(&h, &claims), &check(None, t)) {
                Err(DpopError::Malformed(m)) => assert!(m.contains("crit"), "{m}"),
                other => panic!("{crit}: {other:?}"),
            }
        }
    }

    /// SR-40: a sign-off carries the new token's key and actor, and they come back verified.
    #[test]
    fn sign_off_names_the_child_key_and_actor() {
        let (parent, child) = (DpopKey::generate().unwrap(), DpopKey::generate().unwrap());
        let t = now();
        let p = parent.sign_off(URL, "tok", child.thumbprint(), "coder", t);
        let v = verify_proof(&p, &check(Some("tok"), t)).unwrap();
        assert_eq!(v.jkt, parent.thumbprint());
        assert_eq!(v.child_jkt.as_deref(), Some(child.thumbprint()));
        assert_eq!(v.child_actor.as_deref(), Some("coder"));
        // An ordinary proof names neither.
        let v = verify_proof(&parent.proof("POST", URL, None, t), &check(None, t)).unwrap();
        assert_eq!((v.child_jkt, v.child_actor), (None, None));
    }

    #[test]
    fn htu_normalization() {
        assert_eq!(
            normalize_htu("HTTP://Host:80").as_deref(),
            Some("http://host/")
        );
        assert_eq!(
            normalize_htu("https://h:8443/a/b?q#f").as_deref(),
            Some("https://h:8443/a/b")
        );
        assert_eq!(normalize_htu("ftp://h/"), None);
        assert_eq!(normalize_htu("https://u@h/"), None);
        assert_eq!(normalize_htu("/relative"), None);
    }
}
