//! The tokens in `testdata/es256-tokens/`, good and bad, that this crate and both SDKs read
//! (ADR-0047). This module writes the file and checks it with [`Verifier`]; the SDK tests check
//! the same cases.
//!
//! The keys are made when the file is written and are thrown away, so the file is another one
//! each time. Only public keys are in it.

use attenuo_core::{AgentId, Capability, CapabilitySet, OriginatingUser};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::{json, Map, Value};
use time::{macros::datetime, Duration, OffsetDateTime};

use crate::claims::ou_sig_message;
use crate::keys::SigningKey;
use crate::testing::{other_s, Es256Key, P256_ORDER};
use crate::{
    ApprovalGrant, Claims, Issuer, IssuerConfig, TokenError, Verifier, VerifyingKey,
    APPROVAL_TOKEN_TYPE, TOKEN_TYPE,
};

const ISSUER: &str = "https://attenuo.test";
const AUDIENCE: &str = "attenuo";
const NOW: OffsetDateTime = datetime!(2026-12-24 12:00 UTC);

/// Why a verifier refuses a token. The SDK tests know the same four words.
const KEY: &str = "key";
const ALG: &str = "alg";
const SIGNATURE: &str = "signature";
const FORM: &str = "form";

fn b64(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// A key that signs tokens.
enum Signer {
    Ed(SigningKey),
    Ec(Es256Key),
}

impl Signer {
    fn ed() -> Self {
        Self::Ed(SigningKey::generate().unwrap())
    }

    fn ec() -> Self {
        Self::Ec(Es256Key::generate())
    }

    fn public(&self) -> VerifyingKey {
        match self {
            Self::Ed(key) => VerifyingKey::ed25519(key.public_key()),
            Self::Ec(key) => key.public(),
        }
    }

    fn kid(&self) -> String {
        self.public().kid()
    }

    fn alg(&self) -> &'static str {
        self.public().algorithm().name()
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::Ed(key) => key.sign_raw(message),
            Self::Ec(key) => key.sign(message),
        }
    }

    fn jwk(&self) -> Value {
        match self {
            Self::Ed(key) => json!({"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig",
                "kid": self.kid(), "x": b64(key.public_key().raw())}),
            Self::Ec(key) => json!({"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig",
                "kid": self.kid(), "x": b64(&key.point()[1..33]), "y": b64(&key.point()[33..])}),
        }
    }

    /// `jwk` with `edits`; a null takes the member out.
    fn jwk_with(&self, edits: Value) -> Value {
        let mut jwk = self.jwk();
        merge(jwk.as_object_mut().unwrap(), edits);
        jwk
    }
}

fn merge(into: &mut Map<String, Value>, edits: Value) {
    let Value::Object(edits) = edits else {
        panic!("edits are an object")
    };
    for (name, value) in edits {
        if value.is_null() {
            into.remove(&name);
        } else {
            into.insert(name, value);
        }
    }
}

/// A token of `claims` signed by `signer`, its header changed by `edits`.
fn sign(signer: &Signer, typ: &str, claims: &Value, edits: Value) -> String {
    sign_with(signer, typ, claims, edits, |s| b64(s))
}

/// As [`sign`], with the text of the signature made from its bytes by `spell`.
fn sign_with(
    signer: &Signer,
    typ: &str,
    claims: &Value,
    edits: Value,
    spell: impl FnOnce(&[u8]) -> String,
) -> String {
    let mut header = Map::new();
    merge(
        &mut header,
        json!({"alg": signer.alg(), "kid": signer.kid()}),
    );
    // One of the two constants: `typ` is a parameter of this module only.
    header.insert("typ".to_owned(), json!(typ));
    merge(&mut header, edits);
    let message = format!(
        "{}.{}",
        b64(Value::Object(header).to_string()),
        b64(claims.to_string())
    );
    let signature = spell(&signer.sign(message.as_bytes()));
    format!("{message}.{signature}")
}

fn issuer() -> Issuer {
    Issuer::generate(IssuerConfig {
        issuer: ISSUER.into(),
        audience: AUDIENCE.into(),
        max_depth: 4,
        default_ttl: Duration::minutes(5),
    })
}

/// The claims of a delegation token with `hops` hops whose `ou_sig` is by `ou`.
fn delegation(hops: usize, ou: &Signer) -> Value {
    let issuer = issuer();
    let caps = || CapabilitySet::from_iter([Capability::new("github", "read_file")]);
    let user = OriginatingUser {
        subject: "user:alice".into(),
        issuer: "https://idp.test".into(),
        authenticated_at: NOW,
        attributes: Default::default(),
    };
    let mut issued = issuer
        .issue_root(user, AgentId::new("agent:0"), caps(), None, NOW)
        .unwrap();
    for hop in 1..hops {
        issued = issuer
            .exchange(
                &issued.token,
                AgentId::new(format!("agent:{hop}")),
                caps(),
                None,
                NOW,
            )
            .unwrap();
    }
    let mut claims: Claims = payload(&issued.token);
    let root = &claims.chain.hops[0];
    let message = ou_sig_message(&claims.iss, &claims.chain.originating_user, root);
    claims.ou_sig = b64(ou.sign(&message));
    claims.ou_kid = ou.kid();
    serde_json::to_value(&claims).unwrap()
}

fn approval() -> Value {
    let token = issuer()
        .issue_approval(&ApprovalGrant {
            approval_id: "a1",
            approver: "user:alice",
            by: "user",
            chain_id: "L0",
            lease: "L1",
            call_hash: "ch1",
            granted_at: NOW,
            expires_at: NOW + Duration::minutes(2),
            jkt: None,
            x5t_s256: None,
        })
        .unwrap();
    payload(&token)
}

fn payload<T: serde::de::DeserializeOwned>(token: &str) -> T {
    let part = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}

/// `signature` as DER, the form of a certificate and of some key services.
fn der(signature: &[u8]) -> Vec<u8> {
    let integer = |value: &[u8]| {
        let start = value.iter().position(|b| *b != 0).unwrap_or(31);
        let mut body = value[start..].to_vec();
        if body[0] & 0x80 != 0 {
            body.insert(0, 0);
        }
        [vec![0x02, u8::try_from(body.len()).unwrap()], body].concat()
    };
    let body = [integer(&signature[..32]), integer(&signature[32..])].concat();
    [vec![0x30, u8::try_from(body.len()).unwrap()], body].concat()
}

/// The same bytes in base64url with a bit set in the last character that stands for nothing.
fn unused_bit(bytes: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    assert_ne!(bytes.len() % 3, 0, "every bit is used");
    let mut text = b64(bytes);
    let last = text.pop().unwrap();
    let value = ALPHABET
        .iter()
        .position(|c| char::from(*c) == last)
        .unwrap();
    text.push(char::from(ALPHABET[value + 1]));
    text
}

/// All cases, under the JWK Sets they name.
#[derive(Default)]
struct Vectors {
    jwks: Map<String, Value>,
    cases: Vec<Value>,
}

impl Vectors {
    fn jwks(&mut self, name: &str, keys: Vec<Value>) {
        let old = self.jwks.insert(name.into(), json!({ "keys": keys }));
        assert!(old.is_none(), "{name} is there twice");
    }

    /// `token` is accepted under the JWKS `jwks` (`refused` is `None`), or refused for that
    /// reason.
    fn case(&mut self, name: impl Into<String>, jwks: &str, token: &str, refused: Option<&str>) {
        let name = name.into();
        assert!(self.jwks.contains_key(jwks), "{name}: no JWKS {jwks}");
        assert!(self.cases.iter().all(|c| c["name"] != name), "{name} twice");
        // The parts of a token apart, so that the file holds nothing that looks like one.
        let parts: Vec<&str> = token.split('.').collect();
        let is_approval = name.contains("approval token");
        let kind = if is_approval {
            "approval"
        } else {
            "delegation"
        };
        self.cases.push(json!({
            "name": name, "kind": kind, "jwks": jwks, "token": parts, "refused": refused,
        }));
    }
}

#[allow(clippy::too_many_lines)]
fn vectors() -> Vectors {
    let (ed, ec) = (Signer::ed(), Signer::ec());
    let (other_ed, other_ec) = (Signer::ed(), Signer::ec());
    // A key that signs an audit log and is in no JWKS for tokens.
    let audit = Signer::ed();
    let mut v = Vectors::default();

    v.jwks("ed25519, p256", vec![ed.jwk(), ec.jwk()]);
    v.jwks("p256, ed25519", vec![ec.jwk(), ed.jwk()]);
    v.jwks("ed25519", vec![ed.jwk()]);
    v.jwks("p256", vec![ec.jwk()]);
    v.jwks("no keys", vec![]);
    v.jwks(
        "two of each, the signing ones last",
        vec![other_ed.jwk(), other_ec.jwk(), ed.jwk(), ec.jwk()],
    );
    v.jwks(
        "only required members",
        [&ed, &ec]
            .map(|k| k.jwk_with(json!({"alg": null, "use": null})))
            .into(),
    );
    v.jwks(
        "keys without a kid",
        vec![
            ed.jwk_with(json!({"kid": null})),
            ec.jwk_with(json!({"kid": null})),
            other_ed.jwk(),
        ],
    );
    v.jwks(
        "keys of other kinds first",
        vec![
            json!({"kty": "RSA", "alg": "RS256", "use": "sig", "kid": ec.kid(),
                "n": b64([0xc5; 256]), "e": "AQAB"}),
            json!({"kty": "oct", "kid": ed.kid(), "k": b64([7; 32])}),
            ec.jwk_with(json!({"crv": "secp256k1", "alg": "ES256K"})),
            ec.jwk_with(json!({"crv": "P-384", "alg": "ES384"})),
            ed.jwk_with(json!({"crv": "X25519", "alg": null})),
            json!({"kty": "AKP", "alg": "ML-DSA-65", "kid": ed.kid(), "pub": b64([1; 64])}),
            json!({}),
            json!("a text"),
            json!(null),
            ed.jwk(),
            ec.jwk(),
        ],
    );
    v.jwks(
        "names the issuer chose",
        vec![
            ed.jwk(),
            ed.jwk_with(json!({"kid": "main"})),
            ec.jwk_with(json!({"kid": "next"})),
        ],
    );
    let kid = ec.kid();
    v.jwks(
        "one kid for two keys",
        vec![ec.jwk(), ed.jwk_with(json!({ "kid": kid }))],
    );

    for (typ, claims) in [
        (TOKEN_TYPE, delegation(1, &ed)),
        (APPROVAL_TOKEN_TYPE, approval()),
    ] {
        let what = if typ == TOKEN_TYPE {
            "token"
        } else {
            "approval token"
        };
        for (key, other) in [(&ed, &ec), (&ec, &ed)] {
            let alg = key.alg();
            let name = |rest: &str| format!("{alg} {what}: {rest}");
            // With `ou_sig` by the same key, so that Rust needs no other key for it.
            let claims = if typ == TOKEN_TYPE {
                delegation(1, key)
            } else {
                claims.clone()
            };
            let good = sign(key, typ, &claims, json!({}));
            let no_kid = sign(key, typ, &claims, json!({"kid": null}));
            for jwks in [
                "ed25519, p256",
                "p256, ed25519",
                "two of each, the signing ones last",
                "only required members",
                "keys of other kinds first",
            ] {
                v.case(
                    name(&format!("with a kid, JWKS: {jwks}")),
                    jwks,
                    &good,
                    None,
                );
                v.case(
                    name(&format!("without a kid, JWKS: {jwks}")),
                    jwks,
                    &no_kid,
                    None,
                );
            }
            let only_other = if alg == "EdDSA" { "p256" } else { "ed25519" };
            v.case(
                name("its key is not in the JWKS"),
                only_other,
                &good,
                Some(KEY),
            );
            v.case(
                name("no key of its algorithm in the JWKS, and no kid"),
                only_other,
                &no_kid,
                Some(KEY),
            );
            v.case(name("a JWKS with no keys"), "no keys", &good, Some(KEY));
            // `ou_sig` always names its key, so that one has a kid here.
            let by_other = if typ == TOKEN_TYPE {
                delegation(1, &other_ed)
            } else {
                claims.clone()
            };
            v.case(
                name("no kid, JWKS: keys without a kid"),
                "keys without a kid",
                &sign(key, typ, &by_other, json!({"kid": null})),
                None,
            );
            v.case(
                name("with a kid, JWKS: keys without a kid"),
                "keys without a kid",
                &good,
                Some(KEY),
            );
            // A key goes by the name listed with it, which need not be a digest of it. `ou_sig` is
            // by the key that is also listed under its digest.
            let chosen = if alg == "EdDSA" { "main" } else { "next" };
            let by_ed = if typ == TOKEN_TYPE {
                delegation(1, &ed)
            } else {
                claims.clone()
            };
            v.case(
                name("a kid the issuer chose"),
                "names the issuer chose",
                &sign(key, typ, &by_ed, json!({"kid": chosen})),
                None,
            );
            // The first key of a kid is the one it names, and the only one tried.
            v.case(
                name("one kid for two keys"),
                "one kid for two keys",
                &sign(key, typ, &claims, json!({"kid": ec.kid()})),
                (alg == "EdDSA").then_some(ALG),
            );

            let mixed = "ed25519, p256";
            let header = |edits: Value| sign(key, typ, &claims, edits);
            for (rest, token, why) in [
                (
                    "the header names the other algorithm",
                    header(json!({"alg": other.alg()})),
                    ALG,
                ),
                (
                    "the header names the other algorithm and there is no kid",
                    header(json!({"alg": other.alg(), "kid": null})),
                    SIGNATURE,
                ),
                (
                    "the kid of the key of the other algorithm",
                    header(json!({"kid": other.kid()})),
                    ALG,
                ),
                (
                    "the algorithm and the kid of the other key",
                    header(json!({"alg": other.alg(), "kid": other.kid()})),
                    SIGNATURE,
                ),
                ("a kid no key has", header(json!({"kid": "nobody"})), KEY),
                ("an empty kid", header(json!({"kid": ""})), KEY),
                ("alg ES384", header(json!({"alg": "ES384"})), ALG),
                ("alg ES256K", header(json!({"alg": "ES256K"})), ALG),
                ("alg Ed25519", header(json!({"alg": "Ed25519"})), ALG),
                ("alg RS256", header(json!({"alg": "RS256"})), ALG),
                ("alg none", header(json!({"alg": "none"})), ALG),
                (
                    "alg none without a kid",
                    header(json!({"alg": "none", "kid": null})),
                    ALG,
                ),
                (
                    "alg none and no signature",
                    sign_with(key, typ, &claims, json!({"alg": "none"}), |_| String::new()),
                    ALG,
                ),
                (
                    "alg in lower case",
                    header(json!({"alg": alg.to_lowercase()})),
                    ALG,
                ),
                (
                    "alg with a space after it",
                    header(json!({"alg": format!("{alg} ")})),
                    ALG,
                ),
                (
                    "no signature",
                    sign_with(key, typ, &claims, json!({}), |_| String::new()),
                    SIGNATURE,
                ),
                (
                    "a signature of 63 bytes",
                    sign_with(key, typ, &claims, json!({}), |s| b64(&s[..63])),
                    SIGNATURE,
                ),
                (
                    "a signature of 65 bytes",
                    sign_with(key, typ, &claims, json!({}), |s| b64([s, &[0]].concat())),
                    SIGNATURE,
                ),
                (
                    "a signature of 65 bytes, a zero first",
                    sign_with(key, typ, &claims, json!({}), |s| b64([&[0], s].concat())),
                    SIGNATURE,
                ),
                (
                    "a signature with padding",
                    sign_with(key, typ, &claims, json!({}), |s| b64(s) + "=="),
                    FORM,
                ),
                (
                    "a signature with a stray character",
                    sign_with(key, typ, &claims, json!({}), |s| {
                        let text = b64(s);
                        format!("{}!{}", &text[..40], &text[40..])
                    }),
                    FORM,
                ),
                (
                    "a signature with a line break",
                    sign_with(key, typ, &claims, json!({}), |s| {
                        let text = b64(s);
                        format!("{}\n{}", &text[..40], &text[40..])
                    }),
                    FORM,
                ),
                (
                    "a signature with an unused bit set",
                    sign_with(key, typ, &claims, json!({}), unused_bit),
                    FORM,
                ),
                (
                    "a signature by an audit key under the kid of a token key",
                    sign(&audit, typ, &claims, json!({"alg": alg, "kid": key.kid()})),
                    SIGNATURE,
                ),
                (
                    "a payload that was not signed",
                    {
                        let mut edited = claims.clone();
                        edited["sub"] = json!("user:mallory");
                        let parts: Vec<&str> = good.split('.').collect();
                        format!("{}.{}.{}", parts[0], b64(edited.to_string()), parts[2])
                    },
                    SIGNATURE,
                ),
            ] {
                v.case(name(rest), mixed, &token, Some(why));
            }

            // The key comes from the JWKS, never from the token.
            let foreign = if alg == "EdDSA" { &other_ed } else { &other_ec };
            let keys_in_header = json!({
                "jwk": foreign.jwk(), "jku": "https://keys.test/jwks.json",
                "x5u": "https://keys.test/chain.pem", "x5c": ["AAAA"],
            });
            let mut with = |rest: &str, signer: &Signer, kid: Value, why: Option<&str>| {
                let mut edits = keys_in_header.clone();
                if kid != json!("own") {
                    edits["kid"] = kid;
                }
                let token = sign(signer, typ, &claims, edits);
                v.case(name(rest), mixed, &token, why);
            };
            with(
                "a key in the header, signed by a trusted one",
                key,
                json!("own"),
                None,
            );
            with(
                "signed by the key in its header",
                foreign,
                json!("own"),
                Some(KEY),
            );
            with(
                "signed by the key in its header, under a trusted kid",
                foreign,
                json!(key.kid()),
                Some(SIGNATURE),
            );
            with(
                "signed by the key in its header, without a kid",
                foreign,
                Value::Null,
                Some(SIGNATURE),
            );

            // The other two parts have one spelling as well. Each is signed as it is spelled.
            let part = |n: usize| {
                let text = good.split('.').nth(n).unwrap();
                let mut json = URL_SAFE_NO_PAD.decode(text).unwrap();
                // Spaces after it, so that the text has two `=` to leave out and unused bits.
                while json.len() % 3 != 1 {
                    json.push(b' ');
                }
                json
            };
            let (head, payload) = (part(0), part(1));
            let signed = |head: String, payload: String| {
                let message = format!("{head}.{payload}");
                format!("{message}.{}", b64(key.sign(message.as_bytes())))
            };
            for (rest, token, why) in [
                ("a fourth part", format!("{good}.AAAA"), Some(FORM)),
                ("an empty fourth part", format!("{good}."), Some(FORM)),
                (
                    "spaces after the header and the payload",
                    signed(b64(&head), b64(&payload)),
                    None,
                ),
                (
                    "a header with padding",
                    signed(b64(&head) + "==", b64(&payload)),
                    Some(FORM),
                ),
                (
                    "a header with an unused bit set",
                    signed(unused_bit(&head), b64(&payload)),
                    Some(FORM),
                ),
                (
                    "a payload with padding",
                    signed(b64(&head), b64(&payload) + "=="),
                    Some(FORM),
                ),
                (
                    "a payload with an unused bit set",
                    signed(b64(&head), unused_bit(&payload)),
                    Some(FORM),
                ),
            ] {
                v.case(name(rest), mixed, &token, why);
            }
        }

        let name = |rest: &str| format!("{what}: {rest}");
        v.case(
            name("signed by an audit key"),
            "ed25519, p256",
            &sign(&audit, typ, &claims, json!({})),
            Some(KEY),
        );
        v.case(
            name("signed by an audit key, without a kid"),
            "ed25519, p256",
            &sign(&audit, typ, &claims, json!({"kid": null})),
            Some(SIGNATURE),
        );

        // A public key is no secret: whoever has it can make these.
        let Signer::Ec(point) = &ec else {
            unreachable!()
        };
        for (rest, kid, secret) in [
            (
                "the 32 bytes of an Ed25519 key",
                ed.kid(),
                URL_SAFE_NO_PAD
                    .decode(ed.jwk()["x"].as_str().unwrap())
                    .unwrap(),
            ),
            (
                "the PEM of an Ed25519 key",
                ed.kid(),
                ed.public().to_public_pem().into_bytes(),
            ),
            ("the point of a P-256 key", ec.kid(), point.point().to_vec()),
            (
                "the PEM of a P-256 key",
                ec.kid(),
                ec.public().to_public_pem().into_bytes(),
            ),
        ] {
            let unsigned = sign_with(
                &ec,
                typ,
                &claims,
                json!({"alg": "HS256", "kid": kid}),
                |_| String::new(),
            );
            let message = unsigned.trim_end_matches('.');
            let secret = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, &secret);
            let tag = aws_lc_rs::hmac::sign(&secret, message.as_bytes());
            v.case(
                name(&format!("HS256 with {rest} as the secret")),
                "ed25519, p256",
                &format!("{message}.{}", b64(tag)),
                Some(ALG),
            );
        }

        // What only an ECDSA signature can be.
        let es256 = |spell: &dyn Fn(&[u8]) -> Vec<u8>| {
            sign_with(&ec, typ, &claims, json!({}), |s| b64(spell(s)))
        };
        let zero = [0; 32];
        for (rest, token) in [
            ("the higher S", es256(&other_s)),
            ("a DER signature", es256(&der)),
            ("R is zero", es256(&|s| [&zero, &s[32..]].concat())),
            ("S is zero", es256(&|s| [&s[..32], &zero].concat())),
            ("R and S are zero", es256(&|_| vec![0; 64])),
            (
                "R is the order",
                es256(&|s| [&P256_ORDER, &s[32..]].concat()),
            ),
            (
                "S is the order",
                es256(&|s| [&s[..32], &P256_ORDER].concat()),
            ),
            // 65 bytes and 63: numbers of any length would read the right R and S from them.
            (
                "a zero between R and S",
                es256(&|s| [&s[..32], &[0], &s[32..]].concat()),
            ),
            (
                "S without its leading zero",
                loop {
                    let mut short = false;
                    let token = sign_with(&ec, typ, &claims, json!({}), |s| {
                        short = s[32] == 0;
                        b64([&s[..32], &s[33..]].concat())
                    });
                    if short {
                        break token;
                    }
                },
            ),
            (
                "S and R in the wrong order",
                es256(&|s| {
                    // Below half the order, so that the higher-S rule is not what refuses it.
                    let mut swapped = [&s[32..], &s[..32]].concat();
                    if swapped[32] >= 0x7f {
                        swapped = other_s(&swapped);
                    }
                    swapped
                }),
            ),
        ] {
            v.case(
                name(&format!("ES256, {rest}")),
                "ed25519, p256",
                &token,
                Some(SIGNATURE),
            );
        }
    }

    // `ou_sig` is by the key that signed the root token, the token by the one in use now.
    for (outside, inside) in [(&ec, &ed), (&ed, &ec), (&ec, &ec)] {
        let token = sign(outside, TOKEN_TYPE, &delegation(2, inside), json!({}));
        v.case(
            format!("{} token, ou_sig {}", outside.alg(), inside.alg()),
            "ed25519, p256",
            &token,
            None,
        );
    }

    unusable_keys(&mut v, &ed, &ec);
    v
}

/// A point of P-256 whose `member` is so small that the prime can be added to it in 32 bytes.
/// The one with the small `y` is a key of the Wycheproof file; the other has the `x` zero.
fn small_coordinate(member: &str) -> Value {
    if member == "x" {
        const Y: [u8; 32] = [
            0x66, 0x48, 0x5c, 0x78, 0x0e, 0x2f, 0x83, 0xd7, 0x24, 0x33, 0xbd, 0x5d, 0x84, 0xa0,
            0x6b, 0xb6, 0x54, 0x1c, 0x2a, 0xf3, 0x1d, 0xae, 0x87, 0x17, 0x28, 0xbf, 0x85, 0x6a,
            0x17, 0x4f, 0x93, 0xf4,
        ];
        return json!({"kty": "EC", "crv": "P-256", "x": b64([0; 32]), "y": b64(Y)});
    }
    let file = path().with_file_name("wycheproof/ecdsa_secp256r1_sha256_p1363_test.json");
    let file: Value = serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
    let small = "y-coordinate of the public key is small";
    let groups = file["testGroups"].as_array().unwrap();
    let group = groups
        .iter()
        .find(|group| group["tests"][0]["comment"] == small)
        .unwrap();
    let jwk = &group["publicKeyJwk"];
    json!({"kty": "EC", "crv": "P-256", "x": jwk["x"], "y": jwk["y"]})
}

/// The 32 bytes of `coordinate` plus the prime of P-256: another spelling of the same number
/// for a library that takes the remainder.
fn plus_prime(coordinate: &Value) -> [u8; 32] {
    const PRIME: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff,
    ];
    let raw = URL_SAFE_NO_PAD
        .decode(coordinate.as_str().unwrap())
        .unwrap();
    let mut out = [0; 32];
    let mut carry = 0;
    for i in (0..32).rev() {
        let word = u16::from(raw[i]) + u16::from(PRIME[i]) + carry;
        out[i] = word.to_le_bytes()[0];
        carry = word >> 8;
    }
    assert_eq!(carry, 0, "the sum fits in 32 bytes");
    out
}

/// Keys that a reader of a JWKS must not use: each stands before a key it can use.
fn unusable_keys(v: &mut Vectors, ed: &Signer, ec: &Signer) {
    let coordinate = |key: &Signer, name: &str| {
        URL_SAFE_NO_PAD
            .decode(key.jwk()[name].as_str().unwrap())
            .unwrap()
    };
    let (ed_x, x, y) = (
        coordinate(ed, "x"),
        coordinate(ec, "x"),
        coordinate(ec, "y"),
    );
    let mut off_curve = y.clone();
    off_curve[31] ^= 1;
    let longer = |c: &[u8]| b64([&[0], c].concat());
    let wrong = [
        (ec, "alg EdDSA", json!({"alg": "EdDSA"})),
        (ec, "alg ES384", json!({"alg": "ES384"})),
        (ec, "alg is a number", json!({"alg": 256})),
        (ec, "for encryption", json!({"use": "enc"})),
        (ec, "a point off the curve", json!({"y": b64(off_curve)})),
        (
            ec,
            "the point at infinity",
            json!({"x": b64([0; 32]), "y": b64([0; 32])}),
        ),
        (ec, "x of 31 bytes", json!({"x": b64(&x[1..])})),
        (ec, "x of 33 bytes", json!({"x": longer(&x)})),
        (ec, "y of 31 bytes", json!({"y": b64(&y[1..])})),
        (ec, "y of 33 bytes", json!({"y": longer(&y)})),
        (ec, "x not below the prime", json!({"x": b64([0xff; 32])})),
        (
            ec,
            "x of 33 bytes and y of 31",
            json!({"x": b64([&x[..], &y[..1]].concat()), "y": b64(&y[1..])}),
        ),
        (ec, "no x", json!({"x": null})),
        (ec, "no y", json!({"y": null})),
        (ec, "y is a number", json!({"y": 1})),
        (ec, "x with padding", json!({"x": b64(&x) + "="})),
        (ec, "x with an unused bit set", json!({"x": unused_bit(&x)})),
        (ec, "y in plain base64", json!({"y": STANDARD.encode(&y)})),
        (ec, "crv P-384", json!({"crv": "P-384"})),
        (ec, "kty OKP", json!({"kty": "OKP"})),
        (ec, "no crv", json!({"crv": null})),
        (ed, "alg ES256", json!({"alg": "ES256"})),
        (ed, "alg Ed25519", json!({"alg": "Ed25519"})),
        (ed, "for encryption", json!({"use": "enc"})),
        (ed, "x of 31 bytes", json!({"x": b64(&ed_x[1..])})),
        (ed, "x of 33 bytes", json!({"x": longer(&ed_x)})),
        (ed, "no x", json!({"x": null})),
        (ed, "x with padding", json!({"x": b64(&ed_x) + "="})),
        (
            ed,
            "x with an unused bit set",
            json!({"x": unused_bit(&ed_x)}),
        ),
        (ed, "crv X25519", json!({"crv": "X25519"})),
        (ed, "kty EC", json!({"kty": "EC"})),
        (
            ed,
            "a key of small order",
            json!({"x": b64({
                let mut identity = [0; 32];
                identity[0] = 1;
                identity
            })}),
        ),
    ];
    let mut wrong: Vec<(&Signer, &str, Value)> = wrong
        .into_iter()
        .map(|(key, why, edits)| (key, why, key.jwk_with(edits)))
        .collect();
    for (key, member, why) in [
        (ec, "alg", "alg is null"),
        (ec, "use", "use is null"),
        (ed, "alg", "alg is null"),
        (ed, "use", "use is null"),
    ] {
        let mut jwk = key.jwk();
        jwk[member] = Value::Null;
        wrong.push((key, why, jwk));
    }
    for (member, why) in [
        ("x", "x of a point with the prime added"),
        ("y", "y of a point with the prime added"),
    ] {
        let mut jwk = small_coordinate(member);
        assert!(
            matches!(VerifyingKey::from_jwk(&jwk), Ok(Some(_))),
            "{why}: the point itself is a key"
        );
        jwk[member] = json!(b64(plus_prime(&jwk[member])));
        jwk["kid"] = json!(ec.kid());
        wrong.push((ec, why, jwk));
    }
    for (key, why, bad) in wrong {
        let kind = if key.alg() == "ES256" {
            "P-256"
        } else {
            "Ed25519"
        };
        let token = sign(key, TOKEN_TYPE, &delegation(1, key), json!({}));
        let jwks = format!("{kind} key: {why}");
        v.jwks(&jwks, vec![bad.clone()]);
        v.case(&jwks, &jwks, &token, Some(KEY));
        let before = format!("{jwks}, and then a good one with the same kid");
        v.jwks(&before, vec![bad, key.jwk()]);
        v.case(&before, &before, &token, None);
    }
}

fn path() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/es256-tokens/tokens.json")
}

fn file() -> Value {
    serde_json::from_str(&std::fs::read_to_string(path()).unwrap()).unwrap()
}

/// Writes `testdata/es256-tokens/tokens.json`. Run it with `cargo test -p attenuo-token --lib
/// write_token_vectors -- --ignored` after a change of the cases, then commit the file.
#[test]
#[ignore = "writes the shared test file; run by hand"]
fn write_token_vectors() {
    let v = vectors();
    let file = json!({
        "about": "Tokens signed with Ed25519 and P-256, good and bad, for the Rust verifier and \
                  both SDKs. Written by the test write_token_vectors of attenuo-token. A token is \
                  its parts joined by dots. refused: null for a good token, else what is wrong \
                  with it (key, alg, signature or form).",
        "now": NOW.unix_timestamp(),
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "jwks": v.jwks,
        "cases": v.cases,
    });
    std::fs::create_dir_all(path().parent().unwrap()).unwrap();
    std::fs::write(path(), serde_json::to_string_pretty(&file).unwrap() + "\n").unwrap();
}

/// Whether `jwks` lists a key of the algorithm that a token's `header` names.
fn has_a_key(jwks: &Value, header: &str) -> bool {
    let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header).unwrap()).unwrap();
    let keys = jwks["keys"].as_array().unwrap().iter();
    keys.filter_map(|jwk| VerifyingKey::from_jwk(jwk).ok()?)
        .any(|key| key.algorithm().name() == header["alg"])
}

/// What the verifier says of a case, in the words of the file.
fn verdict(file: &Value, case: &Value) -> Option<&'static str> {
    let jwks = &file["jwks"][case["jwks"].as_str().unwrap()];
    let verifier = Verifier::from_jwks(ISSUER, AUDIENCE, 4, jwks).unwrap();
    let parts: Vec<&str> = case["token"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p.as_str().unwrap())
        .collect();
    let token = parts.join(".");
    let result = if case["kind"] == "approval" {
        verifier.verify_approval(&token, NOW).map(drop)
    } else {
        verifier.verify(&token, NOW).map(drop)
    };
    match result {
        Ok(()) => None,
        Err(TokenError::UnknownKeyId(_)) => Some(KEY),
        // Without a `kid` there is no key to name in the error.
        Err(TokenError::InvalidSignature) if !has_a_key(jwks, parts[0]) => Some(KEY),
        Err(TokenError::InvalidSignature) => Some(SIGNATURE),
        Err(TokenError::Malformed(why)) if why.contains("`alg` is not the algorithm") => Some(ALG),
        Err(TokenError::Malformed(why))
            if why.contains("base64url")
                || why.contains("three parts")
                || why.starts_with("Base64 error") =>
        {
            Some(FORM)
        }
        Err(e) => panic!("{}: {e:?}", case["name"]),
    }
}

/// Each token of the shared file is accepted, or refused for the reason the file gives.
#[test]
fn the_shared_tokens_get_their_verdicts() {
    let file = file();
    assert_eq!(file["now"], NOW.unix_timestamp());
    let mut wrong = Vec::new();
    for case in file["cases"].as_array().unwrap() {
        let got = verdict(&file, case);
        if got != case["refused"].as_str() {
            wrong.push(format!(
                "{}: {got:?}, not {}",
                case["name"], case["refused"]
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The file has the cases of this module, and a fresh set of keys gets the same verdicts, so
/// none of them hangs on the keys of the file.
#[test]
fn the_shared_file_has_the_cases_written_here() {
    let v = vectors();
    let fresh = json!({"jwks": v.jwks, "cases": v.cases});
    let list = |file: &Value| -> Vec<(Value, Value, Value)> {
        let cases = file["cases"].as_array().unwrap().iter();
        cases
            .map(|c| (c["name"].clone(), c["jwks"].clone(), c["refused"].clone()))
            .collect()
    };
    assert_eq!(list(&file()), list(&fresh));
    for case in fresh["cases"].as_array().unwrap() {
        assert_eq!(
            verdict(&fresh, case),
            case["refused"].as_str(),
            "{}",
            case["name"]
        );
    }
}

/// `ou_sig` has the rules of the outer signature: the key that `ou_kid` names, by the algorithm
/// of that key, in the one form it has.
#[test]
fn ou_sig_is_held_to_its_key_and_its_one_form() {
    let (ed, ec) = (Signer::ed(), Signer::ec());
    let jwks = json!({"keys": [ed.jwk(), ec.jwk()]});
    let verifier = Verifier::from_jwks(ISSUER, AUDIENCE, 4, &jwks).unwrap();
    for (outside, inside, other) in [(&ed, &ec, &ed), (&ec, &ed, &ec), (&ec, &ec, &ed)] {
        let good = delegation(1, inside);
        let raw = URL_SAFE_NO_PAD
            .decode(good["ou_sig"].as_str().unwrap())
            .unwrap();
        let mut bad = vec![
            ("the other key's kid", json!({"ou_kid": other.kid()})),
            ("an unknown kid", json!({"ou_kid": "nobody"})),
            ("an empty kid", json!({"ou_kid": ""})),
            ("padding", json!({"ou_sig": b64(&raw) + "=="})),
            ("an unused bit", json!({"ou_sig": unused_bit(&raw)})),
            ("63 bytes", json!({"ou_sig": b64(&raw[..63])})),
            (
                "65 bytes",
                json!({"ou_sig": b64([&raw[..], &[0]].concat())}),
            ),
            ("nothing", json!({"ou_sig": ""})),
        ];
        if inside.alg() == "ES256" {
            bad.push(("the higher S", json!({"ou_sig": b64(other_s(&raw))})));
            bad.push(("DER", json!({"ou_sig": b64(der(&raw))})));
        }
        let check =
            |claims: &Value| verifier.verify(&sign(outside, TOKEN_TYPE, claims, json!({})), NOW);
        check(&good).unwrap();
        for (name, edits) in bad {
            let mut claims = good.clone();
            merge(claims.as_object_mut().unwrap(), edits);
            let got = check(&claims);
            assert!(
                matches!(got, Err(TokenError::InvalidSignature)),
                "{} in {}, {name}: {got:?}",
                inside.alg(),
                outside.alg()
            );
        }
    }
}

/// Members of the header that a verifier reads, spelled in ways the shared file leaves out.
#[test]
fn a_header_needs_one_alg_and_no_crit() {
    let ec = Signer::ec();
    let jwks = json!({"keys": [ec.jwk()]});
    let verifier = Verifier::from_jwks(ISSUER, AUDIENCE, 4, &jwks).unwrap();
    let claims = b64(delegation(1, &ec).to_string());
    let check = |header: &str| {
        let message = format!("{}.{claims}", b64(header));
        let signature = b64(ec.sign(message.as_bytes()));
        verifier.verify(&format!("{message}.{signature}"), NOW)
    };
    let typ = format!("\"typ\":\"{TOKEN_TYPE}\"");
    check(&format!("{{\"alg\":\"ES256\",{typ}}}")).unwrap();
    // A null `kid` is none.
    check(&format!("{{\"alg\":\"ES256\",{typ},\"kid\":null}}")).unwrap();
    for header in [
        format!("{{{typ}}}"),
        format!("{{\"alg\":null,{typ}}}"),
        format!("{{\"alg\":[\"ES256\"],{typ}}}"),
        format!("{{\"alg\":\"ES256\",\"alg\":\"ES256\",{typ}}}"),
        format!("{{\"alg\":\"ES256\",{typ},\"kid\":7}}"),
        format!("{{\"alg\":\"ES256\",{typ},\"crit\":[\"exp\"]}}"),
        "[]".to_owned(),
        String::new(),
    ] {
        let got = check(&header);
        assert!(
            matches!(got, Err(TokenError::Malformed(_))),
            "{header}: {got:?}"
        );
    }
    for token in ["", ".", "..", "a.b", "a.b.c.d"] {
        assert!(matches!(
            verifier.verify(token, NOW),
            Err(TokenError::Malformed(_))
        ));
    }
    assert!(matches!(
        Verifier::from_jwks(ISSUER, AUDIENCE, 4, &json!({"keys": {}})),
        Err(TokenError::Key(_))
    ));
}
