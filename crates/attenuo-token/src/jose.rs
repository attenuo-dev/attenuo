//! Checks on the protected header of a JWS that every verifier in attenuo makes, whoever
//! signed the JWS: the server's own tokens, DPoP proofs, client assertions, actor tokens, ID
//! tokens, ID-JAGs and Workload Authorization Grants.
//!
//! Also the list of the header `typ` values this project signs ([`SIGNED_TYPES`]), so that a
//! verifier that expects one kind of JWT can refuse the others, and the comparison of the `typ`
//! of an outside JWT with a named one ([`typ_is`]).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{Map, Value};

/// The header parameter that lists extensions a verifier must understand (RFC 7515 section
/// 4.1.11).
pub const CRIT: &str = "crit";

/// Every header `typ` of a JWT that attenuo, its CLI or its SDKs sign: a delegation token, an
/// approval token, a DPoP proof, a client assertion and a statement of who the user is.
///
/// A verifier of a JWT that another issuer signs refuses each of these that it does not expect
/// (RFC 8725 section 3.11). A new kind of signed JWT belongs here. In debug builds the issuer
/// signs no `typ` that is missing, and a test looks for missing ones in this crate's sources.
pub const SIGNED_TYPES: &[&str] = &[
    crate::claims::TOKEN_TYPE,
    crate::approval::APPROVAL_TOKEN_TYPE,
    crate::dpop::DPOP_PROOF_TYPE,
    crate::client_assertion::CLIENT_ASSERTION_TYP,
    crate::user_statement::USER_STATEMENT_TYPE,
];

/// Does the JWT header `typ` value `typ` name the media type `expected` (given without its
/// `application/` prefix)? RFC 7515 section 4.1.9: media types compare case-insensitively, and
/// a value with no `/` is read as if `application/` were prepended, so `attenuo+jwt` and
/// `application/attenuo+jwt` are the same type.
pub fn typ_is(typ: &str, expected: &str) -> bool {
    const PREFIX: &str = "application/";
    let bare = match typ.get(..PREFIX.len()) {
        Some(p) if p.eq_ignore_ascii_case(PREFIX) => &typ[PREFIX.len()..],
        _ => typ,
    };
    bare.eq_ignore_ascii_case(expected)
}

/// Refuse a JWS header that carries `crit`.
///
/// RFC 7515 section 4.1.11: a recipient that does not understand an extension `crit` names
/// must refuse the JWS, and `crit` must not be an empty list. attenuo understands no
/// extension, so any `crit` is refused: a list of names, an empty list, and a value that is
/// not a list (`null` included). A header without `crit` passes.
///
/// # Errors
///
/// A fixed text that says why, to put in the caller's "malformed" refusal. Nothing from the
/// header is echoed.
pub fn check_crit(header: &Map<String, Value>) -> Result<(), &'static str> {
    match header.get(CRIT) {
        None => Ok(()),
        Some(Value::Array(names)) if !names.is_empty() && names.iter().all(Value::is_string) => {
            Err("the header's `crit` names an extension this server does not understand")
        }
        Some(_) => Err("the header's `crit` is not a non-empty list of names"),
    }
}

/// A compact JWS, taken apart and not checked.
pub(crate) struct CompactJws<'a> {
    /// The bytes that are signed: the header and the payload as they were sent.
    pub(crate) signing_input: &'a [u8],
    /// The members of the header that a verifier reads.
    pub(crate) header: JwsHeader,
    /// The payload, base64url as it was sent.
    pub(crate) payload: &'a str,
    /// The signature, decoded.
    pub(crate) signature: Vec<u8>,
}

/// The members a verifier reads from the header of a token. Every other one is ignored, but
/// for `crit`: a key in the header, or a link to one (`jwk`, `jku`, `x5c`, `x5u`), is not even
/// parsed.
#[derive(serde::Deserialize)]
pub(crate) struct JwsHeader {
    pub(crate) alg: String,
    pub(crate) typ: Option<String>,
    pub(crate) kid: Option<String>,
}

impl<'a> CompactJws<'a> {
    /// Take `token` apart: three parts, each in base64url without padding, and a header without
    /// `crit` ([`check_crit`]).
    ///
    /// # Errors
    ///
    /// A fixed text, as [`check_crit`].
    pub(crate) fn parse(token: &'a str) -> Result<Self, &'static str> {
        let mut parts = token.split('.');
        let (Some(head), Some(payload), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err("a token has three parts separated by dots");
        };
        let bytes = URL_SAFE_NO_PAD
            .decode(head)
            .map_err(|_| "the header is not base64url without padding")?;
        if values(&bytes) > MAX_HEADER_VALUES {
            return Err("the header has too many JSON values");
        }
        let members = object(&bytes).ok_or("the header is not a JSON object")?;
        check_crit(&members)?;
        let header = serde_json::from_slice(&bytes).map_err(|_| {
            "the header has no `alg`, or an `alg`, `typ` or `kid` that is not one text"
        })?;
        let signature = URL_SAFE_NO_PAD
            .decode(signature)
            .map_err(|_| "the signature is not base64url without padding")?;
        Ok(Self {
            signing_input: &token.as_bytes()[..head.len() + 1 + payload.len()],
            header,
            payload,
            signature,
        })
    }
}

/// The most JSON values, member names included, in the header of a JWT. Headers have a few, and
/// `x5c` adds one for each certificate.
pub const MAX_HEADER_VALUES: usize = 200;

/// The most JSON values, member names included, in the claims of a JWT that are read before its
/// signature is checked, which says who made it: room for a user with 1,000 and some groups.
pub const MAX_UNVERIFIED_CLAIMS: usize = 2_000;

/// Why [`unverified`] gives nothing of a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unreadable {
    /// What is wrong, a fixed text.
    pub what: &'static str,
    /// What the decoder or the parser said.
    detail: Option<String>,
}

impl std::fmt::Display for Unreadable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.what)?;
        match &self.detail {
            Some(detail) => write!(f, ": {detail}"),
            None => Ok(()),
        }
    }
}

impl std::error::Error for Unreadable {}

/// The members of a JSON object of a token.
type Members = Map<String, Value>;

/// The header and the claims of the compact JWS `token`, decoded and not checked: for a verifier
/// that needs them to choose the key. Each is counted before it is parsed, so what is held of a
/// token that anyone can have made stays small, however long the token is.
///
/// # Errors
///
/// [`Unreadable`]: not three parts, a part that is not the base64url of a JSON object, or one
/// with more values than [`MAX_HEADER_VALUES`] or [`MAX_UNVERIFIED_CLAIMS`].
pub fn unverified(token: &str) -> Result<(Members, Members), Unreadable> {
    let mut parts = token.split('.');
    let (Some(header), Some(claims), Some(_), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(Unreadable {
            what: "expected three dot-separated parts",
            detail: None,
        });
    };
    let part = |text: &str, most: usize, what: &'static str, many: &'static str| {
        let bad = |e: String| Unreadable {
            what,
            detail: Some(e),
        };
        let json = URL_SAFE_NO_PAD
            .decode(text)
            .map_err(|e| bad(e.to_string()))?;
        if values(&json) > most {
            return Err(Unreadable {
                what: many,
                detail: None,
            });
        }
        serde_json::from_slice(&json).map_err(|e| bad(e.to_string()))
    };
    Ok((
        part(
            header,
            MAX_HEADER_VALUES,
            "header is not base64url JSON",
            "header has too many JSON values",
        )?,
        part(
            claims,
            MAX_UNVERIFIED_CLAIMS,
            "payload is not base64url JSON",
            "payload has too many JSON values",
        )?,
    ))
}

/// How many values the JSON text `json` has, member names included, never fewer than a parser
/// makes of it: each but the first comes after a `[`, `{`, `,` or `:` outside a text.
fn values(json: &[u8]) -> usize {
    let (mut count, mut in_text, mut escaped) = (1, false, false);
    for b in json {
        match b {
            _ if escaped => escaped = false,
            b'\\' if in_text => escaped = true,
            b'"' => in_text = !in_text,
            b'[' | b'{' | b',' | b':' if !in_text => count += 1,
            _ => {}
        }
    }
    count
}

fn object(json: &[u8]) -> Option<Map<String, Value>> {
    match serde_json::from_slice(json).ok()? {
        Value::Object(members) => Some(members),
        _ => None,
    }
}

/// The protected header of the compact JWS `token`, decoded and not checked: `None` when the
/// text before the first `.` is not base64url JSON of an object.
#[cfg(test)]
pub(crate) fn header_of(token: &str) -> Option<Map<String, Value>> {
    let (head, _) = token.split_once('.')?;
    object(&URL_SAFE_NO_PAD.decode(head).ok()?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn header(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
    }

    /// A header or claims with more values than allowed is refused before the parse, and one at
    /// the limit is read, as is a text with many marks in it.
    #[test]
    fn the_parts_of_a_token_are_counted_before_they_are_parsed() {
        let part = |json: &str| URL_SAFE_NO_PAD.encode(json);
        let token = |header: &str, claims: &str| format!("{}.{}.eA", part(header), part(claims));
        // An object, a name, a list and `n` numbers, counted as one more.
        let of = |n: usize| format!("{{\"a\":[{}]}}", vec!["0"; n].join(","));
        let what = |t: &str| unverified(t).map(|_| ()).map_err(|e| e.what);
        assert_eq!(what(&token(&of(197), &of(1_997))), Ok(()));
        assert_eq!(
            what(&token(&of(198), "{}")),
            Err("header has too many JSON values")
        );
        assert_eq!(
            what(&token("{}", &of(1_998))),
            Err("payload has too many JSON values")
        );
        let text = format!("{{\"a\":\"\\\"{}\"}}", ",[{:".repeat(5_000));
        assert_eq!(what(&token("{}", &text)), Ok(()));
        for (bad, why) in [
            ("e30.e30", "expected three dot-separated parts"),
            ("e30.e30.e30.e30", "expected three dot-separated parts"),
            ("[.e30.e30", "header is not base64url JSON"),
            ("e30.W10.e30", "payload is not base64url JSON"),
        ] {
            assert_eq!(what(bad), Err(why), "{bad}");
        }

        // The header of a token that this server signed is held to the same.
        let header = |n: usize| {
            let members = of(n).split_off(1);
            CompactJws::parse(&token(&format!("{{\"alg\":\"EdDSA\",{members}"), "{}")).map(|_| ())
        };
        assert_eq!(header(195), Ok(()));
        assert_eq!(header(196), Err("the header has too many JSON values"));
    }

    #[test]
    fn typ_media_type_comparison_rfc7515() {
        for t in [
            "attenuo+jwt",
            "ATTENUO+JWT",
            "application/attenuo+jwt",
            "Application/Attenuo+Jwt",
        ] {
            assert!(typ_is(t, crate::TOKEN_TYPE), "{t}");
        }
        for t in [
            "",
            "JWT",
            "at+jwt",
            "attenuo-approval+jwt",
            "application/",
            "text/attenuo+jwt",
            "application/application/attenuo+jwt",
            "attenuo+jwt ",
            "applicatio\u{20ac}x",
        ] {
            assert!(!typ_is(t, crate::TOKEN_TYPE), "{t}");
        }
    }

    /// The code of this crate's source files, each without its comment lines and its trailing
    /// `mod tests`, and with every run of white space as one space.
    fn sources() -> Vec<(String, String)> {
        let mut dirs = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
        let mut out = Vec::new();
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    let text = std::fs::read_to_string(&path)
                        .unwrap()
                        .replace("\r\n", "\n");
                    let code = text.split("#[cfg(test)]\nmod ").next().unwrap();
                    let words: Vec<&str> = code
                        .lines()
                        .filter(|l| !l.trim_start().starts_with("//"))
                        .flat_map(str::split_whitespace)
                        .collect();
                    out.push((path.display().to_string(), words.join(" ")));
                }
            }
        }
        out
    }

    /// Reads the crate's sources, so that a `typ` added later is noticed: a string constant
    /// that is a `+jwt` media type, and whatever a header's `typ` is set to, must be in
    /// [`SIGNED_TYPES`].
    #[test]
    fn every_typ_this_crate_signs_is_listed() {
        let sources = sources();
        // Every `const NAME: &str = "value";`.
        let mut consts = std::collections::BTreeMap::new();
        for (file, code) in &sources {
            for item in code.split("const ").skip(1) {
                let Some((name, rest)) = item.split_once(": &str = \"") else {
                    continue;
                };
                if name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    let value = rest.split('"').next().unwrap();
                    consts.insert(name, value);
                    assert!(
                        !value.to_ascii_lowercase().ends_with("+jwt")
                            || SIGNED_TYPES.contains(&value),
                        "{file}: {name} is not in SIGNED_TYPES"
                    );
                }
            }
        }
        // Every `typ` put in a header: a constant, by its name, or a literal.
        let mut set = std::collections::BTreeSet::new();
        for (file, code) in &sources {
            for start in ["typ = Some(", "typ: Some(", "\"typ\": ", "\"typ\".into(), "] {
                for rest in code.split(start).skip(1) {
                    let value = match rest.strip_prefix('"') {
                        Some(literal) => literal.split('"').next().unwrap(),
                        None => {
                            let path = rest
                                .split(|c: char| {
                                    !(c.is_ascii_alphanumeric() || c == '_' || c == ':')
                                })
                                .next()
                                .unwrap();
                            let name = path.rsplit("::").next().unwrap();
                            consts.get(name).copied().unwrap_or_else(|| {
                                panic!("{file}: a header `typ` is set to `{name}`, not a constant")
                            })
                        }
                    };
                    assert!(
                        SIGNED_TYPES.contains(&value),
                        "{file}: `{value}` is signed and is not in SIGNED_TYPES"
                    );
                    set.insert(value);
                }
            }
        }
        // The search found the place that signs each listed type, so it is not blind.
        assert_eq!(set, SIGNED_TYPES.iter().copied().collect());
    }

    #[test]
    fn a_header_without_crit_passes() {
        assert_eq!(
            check_crit(&header(json!({"alg": "EdDSA", "typ": "JWT"}))),
            Ok(())
        );
        assert_eq!(check_crit(&Map::new()), Ok(()));
    }

    #[test]
    fn every_crit_is_refused() {
        let understood = "the header's `crit` names an extension this server does not understand";
        let malformed = "the header's `crit` is not a non-empty list of names";
        for (crit, why) in [
            (json!(["exp"]), understood),
            (json!(["b64", "exp"]), understood),
            (json!([]), malformed),
            (json!("exp"), malformed),
            (json!(null), malformed),
            (json!([1]), malformed),
            (json!({"exp": true}), malformed),
        ] {
            let h = header(json!({"alg": "EdDSA", "crit": crit}));
            assert_eq!(check_crit(&h), Err(why), "{crit}");
        }
    }

    fn issuer() -> crate::Issuer {
        crate::Issuer::generate(crate::IssuerConfig {
            issuer: "https://attenuo.test".into(),
            audience: "attenuo".into(),
            max_depth: 4,
            default_ttl: time::Duration::minutes(5),
        })
    }

    fn t0() -> time::OffsetDateTime {
        time::macros::datetime!(2026-12-19 12:00 UTC)
    }

    /// The server's own delegation token, signed by a trusted key: refused with `crit`, also
    /// when the extension is empty or not a list, and accepted once it is gone.
    #[test]
    fn a_delegation_token_with_crit_is_refused() {
        use attenuo_core::{AgentId, Capability, CapabilitySet, OriginatingUser};
        let i = issuer();
        let user = OriginatingUser {
            subject: "user:alice".into(),
            issuer: "https://idp.test".into(),
            authenticated_at: t0(),
            attributes: Default::default(),
        };
        let root = i
            .issue_root(
                user,
                AgentId::new("agent:planner"),
                CapabilitySet::from_iter([Capability::new("github", "read_file")]),
                None,
                t0(),
            )
            .unwrap();
        let v = i.verifier();
        let same = i.resign_with_header(&root.token, |_| {});
        assert!(v.verify(&same, t0()).is_ok());
        for crit in [json!(["exp"]), json!([]), json!("exp")] {
            let token = i.resign_with_header(&root.token, |h| {
                h.insert(CRIT.into(), crit.clone());
            });
            match v.verify(&token, t0()) {
                Err(crate::TokenError::Malformed(m)) => assert!(m.contains("crit"), "{m}"),
                other => panic!("{crit}: {other:?}"),
            }
            // The exchange reads its subject token through the same verifier.
            assert!(matches!(
                i.exchange(
                    &token,
                    AgentId::new("agent:coder"),
                    CapabilitySet::from_iter([Capability::new("github", "read_file")]),
                    None,
                    t0(),
                ),
                Err(crate::TokenError::Malformed(_))
            ));
        }
    }

    /// Each verifier of attenuo's own tokens refuses the other types, `JWT` and a header with no
    /// `typ`, and takes its own only as it is written: the tokens are good in every way but the
    /// header's `typ`.
    #[test]
    fn each_verifier_refuses_every_other_signed_type() {
        use attenuo_core::{AgentId, Capability, CapabilitySet, OriginatingUser};
        let i = issuer();
        let v = i.verifier();
        let user = OriginatingUser {
            subject: "user:alice".into(),
            issuer: "https://idp.test".into(),
            authenticated_at: t0(),
            attributes: Default::default(),
        };
        let caps = CapabilitySet::from_iter([Capability::new("github", "read_file")]);
        let delegation = i
            .issue_root(user, AgentId::new("agent:planner"), caps, None, t0())
            .unwrap()
            .token;
        let grant = crate::ApprovalGrant {
            approval_id: "a1",
            approver: "user:alice",
            by: "user",
            chain_id: "L0",
            lease: "L1",
            call_hash: "ch1",
            granted_at: t0(),
            expires_at: t0() + time::Duration::seconds(120),
            jkt: None,
            x5t_s256: None,
        };
        let approval = i.issue_approval(&grant).unwrap();
        let proof_key = crate::DpopKey::generate().unwrap();
        let upper: Vec<String> = SIGNED_TYPES.iter().map(|t| t.to_uppercase()).collect();
        let types = SIGNED_TYPES.iter().copied().map(Some);
        let others = upper.iter().map(|t| Some(t.as_str()));
        for typ in types.chain(others).chain([Some("JWT"), None]) {
            let set = |h: &mut Map<String, Value>| {
                h.remove("typ");
                if let Some(typ) = typ {
                    h.insert("typ".into(), json!(typ));
                }
            };
            let retyped = |token: &str| i.resign_with_header(token, set);
            let got = v.verify(&retyped(&delegation), t0()).map(|_| ());
            if typ == Some(crate::TOKEN_TYPE) {
                assert!(got.is_ok(), "{typ:?}: {got:?}");
            } else {
                assert!(matches!(got, Err(crate::TokenError::WrongType)), "{typ:?}");
            }
            let got = v.verify_approval(&retyped(&approval), t0()).map(|_| ());
            if typ == Some(crate::APPROVAL_TOKEN_TYPE) {
                assert!(got.is_ok(), "{typ:?}: {got:?}");
            } else {
                assert!(matches!(got, Err(crate::TokenError::WrongType)), "{typ:?}");
            }
            let mut header = Map::new();
            header.insert("alg".into(), json!(proof_key.alg()));
            header.insert("jwk".into(), json!(proof_key.public_jwk()));
            set(&mut header);
            let proof = proof_key.sign_jws(
                &Value::Object(header),
                &json!({"jti": "1", "htm": "POST", "htu": "https://attenuo.test/token",
                        "iat": t0().unix_timestamp()}),
            );
            let check = crate::dpop::ProofCheck {
                method: "POST",
                url: "https://attenuo.test/token",
                access_token: None,
                now: t0(),
                max_age: time::Duration::seconds(60),
                future_skew: time::Duration::ZERO,
            };
            let got = crate::dpop::verify_proof(&proof, &check).map(|_| ());
            if typ == Some(crate::dpop::DPOP_PROOF_TYPE) {
                assert_eq!(got, Ok(()), "{typ:?}");
            } else {
                assert_eq!(got, Err(crate::DpopError::WrongType), "{typ:?}");
            }
        }
    }

    /// An approval token is read by the same verifier, so `crit` is refused there too.
    #[test]
    fn an_approval_token_with_crit_is_refused() {
        let i = issuer();
        let grant = crate::ApprovalGrant {
            approval_id: "a1",
            approver: "user:alice",
            by: "user",
            chain_id: "L0",
            lease: "L1",
            call_hash: "ch1",
            granted_at: t0(),
            expires_at: t0() + time::Duration::seconds(120),
            jkt: None,
            x5t_s256: None,
        };
        let token = i.issue_approval(&grant).unwrap();
        let v = i.verifier();
        assert!(v
            .verify_approval(&i.resign_with_header(&token, |_| {}), t0())
            .is_ok());
        let with = i.resign_with_header(&token, |h| {
            h.insert(CRIT.into(), json!(["exp"]));
        });
        assert!(matches!(
            v.verify_approval(&with, t0()),
            Err(crate::TokenError::Malformed(_))
        ));
    }

    #[test]
    fn the_header_is_read_from_the_first_part() {
        let part = |v: &Value| URL_SAFE_NO_PAD.encode(v.to_string());
        let rest = format!("{}.{}", part(&json!({})), URL_SAFE_NO_PAD.encode("sig"));
        let head = part(&json!({"alg": "EdDSA", "crit": ["exp"]}));
        let h = header_of(&format!("{head}.{rest}")).unwrap();
        assert_eq!(h["crit"], json!(["exp"]));
        assert!(header_of("no-dot").is_none());
        assert!(header_of(&format!("!!.{rest}")).is_none());
        assert!(header_of(&format!("{}.{rest}", part(&json!([1])))).is_none());
    }
}
