//! Client certificates registered in a client's JWK Set: the `x5c` member of a key (RFC 7517
//! §4.7), for RFC 8705 §2.2.2 `self_signed_tls_client_auth`.
//!
//! Read only for an `[[agents]]` or `[[peps]]` entry with `tls_client_cert_from_jwks = true`
//! ([`crate::clientauth`]); for any other entry a key's `x5c` is ignored, as it always was. The
//! rules, all of them fail closed:
//!
//! - `x5c` is a JSON array of 1 to [`MAX_X5C_CERTS`] strings, each the standard base64 (RFC
//!   4648 §4, with padding; not base64url, no whitespace) of one DER certificate of at most
//!   [`MAX_X5C_CERT_BYTES`] bytes that rustls-webpki parses as an X.509 v3 certificate.
//! - The first certificate's public key is the JWK's key (RFC 7517 §4.7): the same RSA
//!   modulus and exponent, the same P-256 point (uncompressed), or the same Ed25519 key. The
//!   certificate's `SubjectPublicKeyInfo` is compared with the JWK's members, so a key the
//!   server accepts for `private_key_jwt` is the only kind a certificate can be registered
//!   with.
//! - An `x5t#S256` member, when present, is the base64url SHA-256 of the first certificate.
//!   `x5t` (SHA-1) and `x5u` are not read: nothing is fetched for a key.
//!
//! Only the first certificate is used: it is the one the client must present, byte for byte.
//! The others are parsed and then ignored. They cannot help: the per-request check
//! ([`crate::client_cert::ClientCertificate::check_usable`]) accepts only a certificate that
//! verifies with its own key, as for a pinned one, so a certificate a CA issued is refused
//! whatever `x5c` holds after it.
//!
//! The texts of a refusal are fixed and name the certificate by its index, never its content.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve, Jwk};
use rustls::pki_types::CertificateDer;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::client_cert::ClientCertificate;
use crate::client_pki::{expect, SEQUENCE};

/// Most certificates one `x5c` may hold.
pub(crate) const MAX_X5C_CERTS: usize = 4;
/// Most DER bytes of one certificate of an `x5c`. A TLS client certificate is a few hundred
/// bytes to a few KiB; this also bounds what one key costs to parse.
pub(crate) const MAX_X5C_CERT_BYTES: usize = 16 * 1024;

/// The certificate a key of a client's JWK Set registers: the first of its `x5c`.
#[derive(Clone)]
pub(crate) struct X5c {
    der: CertificateDer<'static>,
    sha256: [u8; 32],
}

impl std::fmt::Debug for X5c {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("X5c")
            .field(&URL_SAFE_NO_PAD.encode(self.sha256))
            .finish()
    }
}

impl X5c {
    /// The SHA-256 of the certificate's DER bytes.
    pub(crate) fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }

    /// Whether `cert` is this certificate: the same DER bytes.
    pub(crate) fn is(&self, cert: &ClientCertificate) -> bool {
        self.der.as_ref() == cert.der().as_ref()
    }
}

/// The certificate the `x5c` of the JWK `obj` (parsed as `jwk`) registers, by the rules of
/// the module docs; `Ok(None)` when the key has no `x5c`. The error is a fixed text.
pub(crate) fn parse(obj: &Map<String, Value>, jwk: &Jwk) -> Result<Option<X5c>, String> {
    let Some(raw) = obj.get("x5c") else {
        return Ok(None);
    };
    let Some(list) = raw.as_array() else {
        return Err("x5c must be an array of base64 DER certificates".into());
    };
    if list.is_empty() || list.len() > MAX_X5C_CERTS {
        return Err(format!(
            "x5c must hold 1 to {MAX_X5C_CERTS} certificates, not {}",
            list.len()
        ));
    }
    let mut first: Option<CertificateDer<'static>> = None;
    for (i, item) in list.iter().enumerate() {
        let der = certificate(item).map_err(|e| format!("x5c certificate {i} {e}"))?;
        if first.is_none() {
            first = Some(der);
        }
    }
    let Some(der) = first else {
        return Err("x5c holds no certificate".into());
    };
    let spki = webpki::EndEntityCert::try_from(&der)
        .map(|c| c.subject_public_key_info())
        .map_err(|_| "x5c certificate 0 is not an X.509 certificate".to_string())?;
    if !spki_is_jwk(spki.as_ref(), jwk) {
        return Err(
            "the public key of x5c certificate 0 is not this JWK's key (RFC 7517 §4.7)".into(),
        );
    }
    let sha256: [u8; 32] = Sha256::digest(der.as_ref()).into();
    match obj.get("x5t#S256") {
        None => {}
        Some(Value::String(t)) if *t == URL_SAFE_NO_PAD.encode(sha256) => {}
        Some(_) => {
            return Err(
                "x5t#S256 is not the base64url SHA-256 of x5c certificate 0 (RFC 7517 §4.9)".into(),
            )
        }
    }
    Ok(Some(X5c { der, sha256 }))
}

/// One member of an `x5c`: standard base64 of a DER certificate of at most
/// [`MAX_X5C_CERT_BYTES`] bytes that rustls-webpki parses.
pub(crate) fn certificate(item: &Value) -> Result<CertificateDer<'static>, &'static str> {
    let Some(text) = item.as_str() else {
        return Err("is not a string");
    };
    // Base64 is 4 characters per 3 bytes: anything longer cannot be within the bound.
    if text.is_empty() || text.len() > MAX_X5C_CERT_BYTES.div_ceil(3) * 4 {
        return Err("is empty or too large");
    }
    // `STANDARD` refuses base64url characters, whitespace, missing or extra padding, and
    // trailing bits that are not zero.
    let der = STANDARD
        .decode(text)
        .map_err(|_| "is not standard base64 (RFC 4648 §4, with padding; not base64url)")?;
    if der.len() > MAX_X5C_CERT_BYTES {
        return Err("is too large");
    }
    let der = CertificateDer::from(der);
    webpki::EndEntityCert::try_from(&der).map_err(|_| "is not an X.509 certificate")?;
    Ok(der)
}

/// `rsaEncryption` (1.2.840.113549.1.1.1).
const RSA_ENCRYPTION: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
/// `id-ecPublicKey` (1.2.840.10045.2.1).
const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
/// The DER `OBJECT IDENTIFIER` `prime256v1` (1.2.840.10045.3.1.7), as the parameters of an EC
/// key.
const PRIME256V1: &[u8] = &[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
/// `id-Ed25519` (1.3.101.112).
const ED25519: &[u8] = &[0x2b, 0x65, 0x70];

/// Whether the DER `SubjectPublicKeyInfo` `spki` (RFC 5280 §4.1.2.7) holds the key of `jwk`:
/// RSA (RFC 8017 `RSAPublicKey`, parameters `NULL` or absent), EC P-256 (an uncompressed
/// point, RFC 5480) or Ed25519 (RFC 8410). Any other key, any other encoding, and anything
/// left over refuse.
pub(crate) fn spki_is_jwk(spki: &[u8], jwk: &Jwk) -> bool {
    let check = || -> Option<bool> {
        let (spki, after) = expect(spki, SEQUENCE)?;
        let (algorithm, rest) = expect(spki, SEQUENCE)?;
        let (bits, rest) = expect(rest, 0x03)?;
        if !after.is_empty() || !rest.is_empty() {
            return None;
        }
        let (&unused, key) = bits.split_first()?;
        if unused != 0 {
            return None;
        }
        let (oid, params) = expect(algorithm, 0x06)?;
        let b64 = |s: &str| URL_SAFE_NO_PAD.decode(s).ok();
        Some(match &jwk.algorithm {
            AlgorithmParameters::RSA(rsa) => {
                if oid != RSA_ENCRYPTION || !(params.is_empty() || params == [0x05, 0x00]) {
                    return Some(false);
                }
                let (seq, after) = expect(key, SEQUENCE)?;
                let (n, rest) = expect(seq, 0x02)?;
                let (e, rest) = expect(rest, 0x02)?;
                if !after.is_empty() || !rest.is_empty() {
                    return None;
                }
                let (jn, je) = (b64(&rsa.n)?, b64(&rsa.e)?);
                unsigned(n) == unsigned(&jn) && unsigned(e) == unsigned(&je)
            }
            AlgorithmParameters::EllipticCurve(ec) if ec.curve == EllipticCurve::P256 => {
                if oid != EC_PUBLIC_KEY || params != PRIME256V1 {
                    return Some(false);
                }
                let (x, y) = (b64(&ec.x)?, b64(&ec.y)?);
                x.len() == 32
                    && y.len() == 32
                    && key.len() == 65
                    && key[0] == 0x04
                    && key[1..33] == x[..]
                    && key[33..] == y[..]
            }
            AlgorithmParameters::OctetKeyPair(okp) if okp.curve == EllipticCurve::Ed25519 => {
                oid == ED25519 && params.is_empty() && key.len() == 32 && b64(&okp.x)? == key
            }
            _ => false,
        })
    };
    check().unwrap_or(false)
}

/// A big-endian unsigned integer without its leading zero bytes.
fn unsigned(b: &[u8]) -> &[u8] {
    let start = b.iter().position(|&x| x != 0).unwrap_or(b.len());
    &b[start..]
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// A self-signed client certificate of a new key made with `alg`, and the key's JWK.
    fn made(alg: &'static rcgen::SignatureAlgorithm) -> (CertificateDer<'static>, Value) {
        let key = rcgen::KeyPair::generate_for(alg).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["client".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        (cert.der().clone(), jwk_of(&key))
    }

    /// The public JWK of `key`.
    fn jwk_of(key: &rcgen::KeyPair) -> Value {
        let raw = key.public_key_raw();
        if key.algorithm() == &rcgen::PKCS_ECDSA_P256_SHA256 {
            json!({"kty": "EC", "crv": "P-256", "x": URL_SAFE_NO_PAD.encode(&raw[1..33]),
                   "y": URL_SAFE_NO_PAD.encode(&raw[33..])})
        } else if key.algorithm() == &rcgen::PKCS_ED25519 {
            json!({"kty": "OKP", "crv": "Ed25519", "x": URL_SAFE_NO_PAD.encode(raw)})
        } else {
            panic!("no JWK for this algorithm in the tests")
        }
    }

    fn with_x5c(jwk: &Value, x5c: Value) -> Map<String, Value> {
        let mut obj = jwk.as_object().unwrap().clone();
        obj.insert("x5c".into(), x5c);
        obj
    }

    /// [`parse`], with the JWK parsed without its `x5c` and `x5t#S256` (jsonwebtoken refuses
    /// members of the wrong type before [`parse`] would run).
    fn run(obj: &Map<String, Value>) -> Result<Option<X5c>, String> {
        let mut bare = obj.clone();
        bare.remove("x5c");
        bare.remove("x5t#S256");
        let jwk: Jwk = serde_json::from_value(Value::Object(bare)).unwrap();
        parse(obj, &jwk)
    }

    #[test]
    fn the_first_certificate_of_a_matching_key_is_registered() {
        for alg in [&rcgen::PKCS_ECDSA_P256_SHA256, &rcgen::PKCS_ED25519] {
            let (der, jwk) = made(alg);
            let obj = with_x5c(&jwk, json!([STANDARD.encode(&der)]));
            let x = run(&obj).unwrap().unwrap();
            assert_eq!(x.sha256(), &<[u8; 32]>::from(Sha256::digest(&der)));
            assert!(x.is(&ClientCertificate::new(der.clone())));
            // A second, unrelated certificate after it is parsed and ignored.
            let (other, _) = made(alg);
            let obj = with_x5c(
                &jwk,
                json!([STANDARD.encode(&der), STANDARD.encode(&other)]),
            );
            let x = run(&obj).unwrap().unwrap();
            assert!(x.is(&ClientCertificate::new(der.clone())));
            assert!(!x.is(&ClientCertificate::new(other)));
            // A matching x5t#S256 is fine.
            let mut obj = with_x5c(&jwk, json!([STANDARD.encode(&der)]));
            obj.insert(
                "x5t#S256".into(),
                URL_SAFE_NO_PAD.encode(Sha256::digest(&der)).into(),
            );
            assert!(run(&obj).unwrap().is_some());
        }
        // No x5c: nothing registered.
        let (_, jwk) = made(&rcgen::PKCS_ED25519);
        assert!(run(jwk.as_object().unwrap()).unwrap().is_none());
    }

    #[test]
    fn an_rsa_key_is_compared_by_modulus_and_exponent() {
        // A fixed 2048-bit RSA key and certificate: rcgen cannot make RSA keys with ring.
        let der = STANDARD.decode(RSA_CERT).unwrap();
        let cert = CertificateDer::from(der.clone());
        let spki = webpki::EndEntityCert::try_from(&cert)
            .unwrap()
            .subject_public_key_info();
        let (n, e) = rsa_members(spki.as_ref());
        let jwk =
            json!({"kty": "RSA", "n": URL_SAFE_NO_PAD.encode(n), "e": URL_SAFE_NO_PAD.encode(e)});
        assert!(run(&with_x5c(&jwk, json!([RSA_CERT]))).unwrap().is_some());
        // Another modulus, another exponent.
        let mut other_n = n.to_vec();
        *other_n.last_mut().unwrap() ^= 2;
        let bad = json!({"kty": "RSA", "n": URL_SAFE_NO_PAD.encode(&other_n), "e": URL_SAFE_NO_PAD.encode(e)});
        assert!(run(&with_x5c(&bad, json!([RSA_CERT]))).is_err());
        let bad = json!({"kty": "RSA", "n": URL_SAFE_NO_PAD.encode(n), "e": "AQAD"});
        assert!(run(&with_x5c(&bad, json!([RSA_CERT]))).is_err());
        // A leading zero byte in the JWK's modulus is the same number.
        let mut padded = vec![0u8];
        padded.extend_from_slice(n);
        let jwk = json!({"kty": "RSA", "n": URL_SAFE_NO_PAD.encode(&padded), "e": URL_SAFE_NO_PAD.encode(e)});
        assert!(run(&with_x5c(&jwk, json!([RSA_CERT]))).unwrap().is_some());
    }

    /// The P-256 key set the recipe in the identity providers guide makes with `openssl`
    /// registers its certificate, and the certificate is usable as a client certificate.
    #[test]
    fn the_guide_recipe_makes_a_set_that_registers_its_certificate() {
        let jwk = json!({"kty": "EC", "crv": "P-256",
            "x": "0fb4LqbpO1MhelZfbL_94_NJCO9tyO5QDBidgWK-FT0",
            "y": "z_Ri5OV--XF6Y8JHMJ6INKWe9UPqqVINEZ1sTpWoABM",
            "kid": "planner-cert-1", "use": "sig", "alg": "ES256"});
        let x = run(&with_x5c(&jwk, json!([P256_CERT]))).unwrap().unwrap();
        let cert =
            ClientCertificate::new(CertificateDer::from(STANDARD.decode(P256_CERT).unwrap()));
        assert!(x.is(&cert));
        let at = time::macros::datetime!(2027-01-01 0:00 UTC);
        assert!(cert.check_usable(at).is_ok());
    }

    /// A P-256 self-signed client certificate made by the guide's `openssl req -x509` line
    /// (with `-days 3650`), base64.
    const P256_CERT: &str = concat!(
        "MIIBijCCATGgAwIBAgIUequ70Pxcz3FA6tTWgU/cJv9+KJkwCgYIKoZIzj0EAwIwEjEQMA4GA1UEAwwH",
        "cGxhbm5lcjAeFw0yNjExMjkwOTE3NDFaFw0zNjExMjYwOTE3NDFaMBIxEDAOBgNVBAMMB3BsYW5uZXIw",
        "WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAATR9vgupuk7UyF6Vl9sv/3j80kI723I7lAMGJ2BYr4VPc/0",
        "YuTlfvlxemPCRzCeiDSlnvVD6qlSDRGdbE6VqAATo2UwYzAdBgNVHQ4EFgQUWzwoIc5YAovKk5ED+JCr",
        "UBNyRr8wHwYDVR0jBBgwFoAUWzwoIc5YAovKk5ED+JCrUBNyRr8wDAYDVR0TAQH/BAIwADATBgNVHSUE",
        "DDAKBggrBgEFBQcDAjAKBggqhkjOPQQDAgNHADBEAiBhk8Gn4w5qrFBoSVyOA1aVggK74jCoA+8kypIB",
        "bopaOQIgXz0k2+LdnP5ZAED+0mJ12DLSFIoqRNf8OZ107wl3WL0=",
    );

    /// The modulus and exponent of an RSA `SubjectPublicKeyInfo`.
    fn rsa_members(spki: &[u8]) -> (&[u8], &[u8]) {
        let (spki, _) = expect(spki, SEQUENCE).unwrap();
        let (_, rest) = expect(spki, SEQUENCE).unwrap();
        let (bits, _) = expect(rest, 0x03).unwrap();
        let (seq, _) = expect(&bits[1..], SEQUENCE).unwrap();
        let (n, rest) = expect(seq, 0x02).unwrap();
        let (e, _) = expect(rest, 0x02).unwrap();
        (unsigned(n), e)
    }

    #[test]
    fn every_refusal_is_a_fixed_text() {
        // The base64url form below must differ from the standard one, or it is the same text and
        // is accepted: that happens when the DER (random serial and key) is a multiple of 3
        // bytes long and none of its 6-bit groups is 62 or 63 (about 1 certificate in 2,000).
        // So a certificate is made again until its two forms differ.
        let (der, jwk) = std::iter::repeat_with(|| made(&rcgen::PKCS_ECDSA_P256_SHA256))
            .find(|(der, _)| STANDARD.encode(der) != URL_SAFE_NO_PAD.encode(der))
            .unwrap();
        let good = STANDARD.encode(&der);
        let refused = |x5c: Value| {
            let e = run(&with_x5c(&jwk, x5c)).unwrap_err();
            assert!(!e.contains(&good[..20]), "{e}");
            e
        };
        assert!(refused(json!(good.clone())).contains("must be an array"));
        assert!(refused(json!(null)).contains("must be an array"));
        assert!(refused(json!([])).contains("1 to 4"));
        assert!(refused(json!([good, good, good, good, good])).contains("1 to 4"));
        assert!(refused(json!([5])).contains("not a string"));
        assert!(refused(json!([""])).contains("empty"));
        // base64url, no padding, whitespace, junk.
        let url = URL_SAFE_NO_PAD.encode(&der);
        assert!(refused(json!([url])).contains("standard base64"));
        assert!(refused(json!(["YWI"])).contains("standard base64"));
        let spaced = format!("{} {}", &good[..8], &good[8..]);
        assert!(refused(json!([spaced])).contains("standard base64"));
        assert!(refused(json!([STANDARD.encode(b"not a certificate")]))
            .contains("not an X.509 certificate"));
        // A bad certificate after a good one refuses too.
        assert!(refused(json!([good, "%%%"])).contains("certificate 1"));
        // Too large.
        let big = STANDARD.encode(vec![0u8; MAX_X5C_CERT_BYTES + 1]);
        assert!(refused(json!([big])).contains("too large"));
        // Another key's certificate.
        let (other, _) = made(&rcgen::PKCS_ECDSA_P256_SHA256);
        assert!(refused(json!([STANDARD.encode(&other)])).contains("not this JWK's key"));
        // An Ed25519 certificate for a P-256 JWK.
        let (ed, _) = made(&rcgen::PKCS_ED25519);
        assert!(refused(json!([STANDARD.encode(&ed)])).contains("not this JWK's key"));
        // A wrong x5t#S256, or one that is not a string.
        for t in [
            json!("AAAA"),
            json!(1),
            json!(URL_SAFE_NO_PAD.encode(Sha256::digest(&other))),
        ] {
            let mut obj = with_x5c(&jwk, json!([good]));
            obj.insert("x5t#S256".into(), t);
            assert!(run(&obj).unwrap_err().contains("x5t#S256"));
        }
    }

    /// Every truncation of a good `SubjectPublicKeyInfo`, and one with a byte added, is
    /// refused without a panic.
    #[test]
    fn a_damaged_spki_never_matches() {
        let (der, jwk) = made(&rcgen::PKCS_ECDSA_P256_SHA256);
        let jwk: Jwk = serde_json::from_value(jwk).unwrap();
        let spki = webpki::EndEntityCert::try_from(&der)
            .unwrap()
            .subject_public_key_info();
        let spki = spki.as_ref();
        assert!(spki_is_jwk(spki, &jwk));
        for n in 0..spki.len() {
            assert!(!spki_is_jwk(&spki[..n], &jwk), "truncated at {n}");
        }
        let mut longer = spki.to_vec();
        longer.push(0);
        assert!(!spki_is_jwk(&longer, &jwk));
        for i in 0..spki.len() {
            let mut flipped = spki.to_vec();
            flipped[i] ^= 0x01;
            // Never a panic; a flip in the key itself never matches.
            let m = spki_is_jwk(&flipped, &jwk);
            if i >= spki.len() - 64 {
                assert!(!m, "flipped key byte {i}");
            }
        }
    }

    /// A 2048-bit RSA self-signed certificate (`openssl req -x509 -newkey rsa:2048`), base64.
    const RSA_CERT: &str = concat!(
        "MIIDGTCCAgGgAwIBAgIUe04sgTQIbWV9dfOykcs1/jg/8mgwDQYJKoZIhvcNAQELBQAwEzERMA8GA1UE",
        "AwwIeDVjLXRlc3QwHhcNMjYxMTI5MDg1MTU1WhcNMzYxMTI2MDg1MTU1WjATMREwDwYDVQQDDAh4NWMt",
        "dGVzdDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAKYFjpXVcFYIRYmDyCqUzBqbznTV0Cd6",
        "2rEIkSUY0FldvbQV/V/jFo7lG8AioBYq7nURelRD8iXap63HypXEGplMj6V/bqvwm0861z+YkL1t+j8L",
        "CTIqeBZezaTgEuQTfCNxbQsTjAyKqE40nyyAqVo//ci1Bz746Df8xnHwpeTqnbq3h2NfhxrGDG8CcYVj",
        "jLGAGRmEj8026LuszjzzcZKq6xKt58KNVEBukXPuz7eyCuvNdo5k+rwK6/rafh+i527HTZHUjmwpcOVj",
        "1ljx8VV+DUkABdAswrA4sHtXH/fUrq0mZ7GBu06VNuFZFiJQRCQFR17aLhtG9Fjdt57cnF8CAwEAAaNl",
        "MGMwHQYDVR0OBBYEFByaQBIAu8Eocwy70B8jPXMv87yKMB8GA1UdIwQYMBaAFByaQBIAu8Eocwy70B8j",
        "PXMv87yKMAwGA1UdEwEB/wQCMAAwEwYDVR0lBAwwCgYIKwYBBQUHAwIwDQYJKoZIhvcNAQELBQADggEB",
        "AKBl3tXU3UjLRtknHJEe3NnDupQSxkefnpWWu8Fuwp1c3BQQM+UQa0utz/bzpokNFJVp9hLy5DiLjyvW",
        "UcxDS93C6c48xuAe959bjMuMBUpiP47GXjg7nZHjCKeJOTfhRd3R9fgzlnBOXrNfAAD07YufXDfJhh7D",
        "qzwtBn9EvESf4BTvojxBZCcQp530amyPFP/D3jLUow/NMs3gKAUJWVeqMCCW2FtJvIckW6NU2/QlmFC7",
        "jk92imgAyRIhNVXDuZ52kKo8CgwnxODehHhWkObXymssRlZ4NUftuNrOfYF3fOcfsBg15+ns1gox16k/",
        "ZqBgAoqja7XMjlVh3AI9t94=",
    );
}
