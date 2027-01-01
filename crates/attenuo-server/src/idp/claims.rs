//! Mapping verified IdP claims onto attenuo's model.
//!
//! - [`originating_user`]: the `OriginatingUser` block for hop 0, the same for both
//!   credential types.
//! - [`map_id_jag`]: the ID-JAG-specific claims. The ID-JAG draft
//!   (draft-ietf-oauth-identity-assertion-authz-grant, checked against -06 of 31 October 2026)
//!   is still changing; everything that depends on its claim names is in that one function.

use std::collections::BTreeMap;

use attenuo_core::OriginatingUser;
use serde_json::{Map, Value};
use time::OffsetDateTime;

use super::{numeric_date, optional_numeric_date, IntakeError, NotANumericDate, VerifiedAssertion};

/// Name of the derived attribute that says whether the user authenticated with more than one
/// factor.
pub(crate) const MFA_ATTRIBUTE: &str = "mfa";

/// `amr` values (RFC 8176) that count as multi-factor: `mfa` itself, a one-time password, and a
/// proof of possession of a hardware or software key. Anything else (`pwd`, `face`, `sms`, ...)
/// on its own does not set `mfa`.
pub(crate) const MFA_AMR_VALUES: &[&str] = &["mfa", "otp", "hwk", "swk"];

/// Build the originating user from a verified credential.
///
/// - `subject` = `sub`, `issuer` = `iss`;
/// - `authenticated_at` = `auth_time` if present, else `iat`. An `auth_time` that is present and
///   is not a time this server can represent is refused, never replaced by `iat`;
/// - `attributes` = every claim named in the IdP's `attribute_claims` that is present and not
///   null, copied verbatim, plus `mfa: bool` from `amr` ([`MFA_AMR_VALUES`]). The derived `mfa`
///   overrides a claim of the same name.
pub(crate) fn originating_user(v: &VerifiedAssertion) -> Result<OriginatingUser, IntakeError> {
    let auth_time = optional_numeric_date(&v.claims, "auth_time")
        .map_err(|NotANumericDate| IntakeError::MissingClaim("auth_time"))?;
    let (name, at) = match auth_time {
        Some(at) => ("auth_time", at),
        None => (
            "iat",
            numeric_date(&v.claims, "iat").ok_or(IntakeError::MissingClaim("iat"))?,
        ),
    };
    let authenticated_at =
        OffsetDateTime::from_unix_timestamp(at).map_err(|_| IntakeError::MissingClaim(name))?;
    let mut attributes: BTreeMap<String, Value> = v
        .attribute_claims
        .iter()
        .filter_map(|name| {
            v.claims
                .get(name)
                .filter(|val| !val.is_null())
                .map(|val| (name.clone(), val.clone()))
        })
        .collect();
    attributes.insert(MFA_ATTRIBUTE.into(), Value::Bool(mfa_from_amr(&v.claims)));
    Ok(OriginatingUser {
        subject: v.subject.clone(),
        issuer: v.issuer.clone(),
        authenticated_at,
        attributes,
    })
}

/// `true` when `amr` contains one of [`MFA_AMR_VALUES`].
pub(crate) fn mfa_from_amr(claims: &Map<String, Value>) -> bool {
    claims
        .get("amr")
        .and_then(Value::as_array)
        .is_some_and(|amr| {
            amr.iter()
                .filter_map(Value::as_str)
                .any(|m| MFA_AMR_VALUES.contains(&m))
        })
}

/// The ID-JAG claims attenuo uses beyond the common ones.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IdJagClaims {
    /// `client_id`: the client the IdP issued the assertion to. It must be the agent that
    /// presents it, and becomes the root hop's agent.
    pub client_id: String,
    /// `cnf`: what the ID-JAG is bound to, when it is sender-constrained (draft -04 §9.8.1,
    /// -06 §4.4.1 and §9.11).
    pub cnf: IdJagCnf,
}

/// The binding of an ID-JAG, read strictly from its `cnf` claim ([`id_jag_cnf`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum IdJagCnf {
    /// No `cnf` (or `null`): a bearer ID-JAG.
    None,
    /// `cnf.jkt`: bound to a DPoP key (RFC 9449). The request must carry a DPoP proof by that
    /// key.
    Jkt(String),
    /// `cnf.x5t#S256`: bound to a TLS client certificate (RFC 8705 §3.1, draft -06 §9.11.2),
    /// as the SHA-256 of its DER. The agent must authenticate with that certificate.
    X5tS256([u8; 32]),
}

/// The `cnf` members this server can check.
const CNF_JKT: &str = "jkt";
const CNF_X5T_S256: &str = "x5t#S256";

/// Read an ID-JAG's `cnf` claim. Fail closed: a `cnf` this server cannot check is refused,
/// never treated as absent.
///
/// - absent or `null`: [`IdJagCnf::None`];
/// - an object with exactly one member, `jkt` (a non-empty string): [`IdJagCnf::Jkt`];
/// - an object with exactly one member, `x5t#S256`: [`IdJagCnf::X5tS256`]. The value must be
///   43 base64url characters without padding that decode to 32 bytes, in the one canonical
///   spelling.
///
/// # Errors
///
/// `credential_cnf_unsupported` ([`IntakeError::CnfUnsupported`]) for a `cnf` with both
/// members, with any other member, or with an `x5t#S256` that is not a base64url SHA-256;
/// `credential_pop_required` ([`IntakeError::PopRequired`]), as before, for a `cnf` that is
/// not an object, an empty object, and a `jkt` that is not a non-empty string.
pub(crate) fn id_jag_cnf(claims: &Map<String, Value>) -> Result<IdJagCnf, IntakeError> {
    let cnf = match claims.get("cnf") {
        None | Some(Value::Null) => return Ok(IdJagCnf::None),
        Some(Value::Object(cnf)) => cnf,
        Some(_) => {
            return Err(IntakeError::PopRequired(
                "the ID-JAG's cnf is not an object".into(),
            ))
        }
    };
    // Every member must be one this server checks, and only one of them may be there: a
    // second binding, or a member it does not know, could be a constraint it would drop.
    if cnf.keys().any(|k| k != CNF_JKT && k != CNF_X5T_S256) {
        return Err(IntakeError::CnfUnsupported(
            "the ID-JAG's cnf has a member other than jkt and x5t#S256",
        ));
    }
    match (cnf.get(CNF_JKT), cnf.get(CNF_X5T_S256)) {
        (Some(_), Some(_)) => Err(IntakeError::CnfUnsupported(
            "the ID-JAG's cnf has both jkt and x5t#S256; one binding only",
        )),
        (Some(jkt), None) => match jkt.as_str() {
            Some(jkt) if !jkt.is_empty() => Ok(IdJagCnf::Jkt(jkt.to_owned())),
            _ => Err(IntakeError::PopRequired(
                "the ID-JAG's cnf.jkt is not a non-empty string".into(),
            )),
        },
        (None, Some(x5t)) => x5t
            .as_str()
            .and_then(decode_x5t_s256)
            .map(IdJagCnf::X5tS256)
            .ok_or(IntakeError::CnfUnsupported(
                "the ID-JAG's cnf.x5t#S256 is not a base64url SHA-256 (43 characters, no padding)",
            )),
        (None, None) => Err(IntakeError::PopRequired("the ID-JAG's cnf is empty".into())),
    }
}

/// An `x5t#S256` value as 32 bytes: exactly 43 base64url characters, no padding, in the one
/// canonical spelling (the unused low bits of the last character are zero).
fn decode_x5t_s256(value: &str) -> Option<[u8; 32]> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine as _;
    if value.len() != 43 {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(value).ok()?;
    let bytes: [u8; 32] = bytes.try_into().ok()?;
    // The decoder refuses set trailing bits; check the round trip all the same, so that two
    // spellings of one thumbprint can never both be accepted.
    (URL_SAFE_NO_PAD.encode(bytes) == value).then_some(bytes)
}

/// Read the ID-JAG-specific claims (draft -06 §3.1): `client_id` and `jti` are required,
/// and a `cnf` claim must hold exactly one binding this server can check ([`id_jag_cnf`]).
///
/// `iss`, `sub`, `aud`, `exp` and `iat`, also required, are checked by
/// [`IdpRegistry::verify`](super::IdpRegistry::verify) for both credential kinds, and
/// `tenant` there too, against `[[idps]] tenant`. The draft's `resource`, `scope` and
/// `authorization_details` claims are read only under `[idps.id_jag_ceiling]`, and then only
/// to narrow the root grant ([`super::ceiling`]); otherwise the capabilities of the root token
/// come from `[[root_grants]]` and the request alone. If a later draft renames or adds
/// required claims, this is the function to change.
pub(crate) fn map_id_jag(claims: &Map<String, Value>) -> Result<IdJagClaims, IntakeError> {
    let client_id = match claims.get("client_id").and_then(Value::as_str) {
        Some(c) if !c.is_empty() => c.to_owned(),
        _ => return Err(IntakeError::MissingClaim("client_id")),
    };
    // REQUIRED in every revision since -00. Without it the replay cache would fall back to a
    // hash of the credential, which still works, but an IdP that omits it is not producing
    // an ID-JAG.
    match claims.get("jti").and_then(Value::as_str) {
        Some(j) if !j.is_empty() => {}
        _ => return Err(IntakeError::MissingClaim("jti")),
    }
    let cnf = id_jag_cnf(claims)?;
    Ok(IdJagClaims { client_id, cnf })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::idp::CredentialKind;
    use serde_json::json;

    fn assertion(claims: Value) -> VerifiedAssertion {
        VerifiedAssertion {
            kind: CredentialKind::IdToken,
            issuer: "https://idp".into(),
            subject: "alice".into(),
            claims: claims.as_object().unwrap().clone(),
            attribute_claims: vec!["email".into(), "groups".into(), "amr".into()],
            expires_at: 0,
            clock_skew_seconds: 0,
            key: crate::replay::KeyDigest::of(&jsonwebtoken::DecodingKey::from_ed_der(&[1; 32])),
        }
    }

    #[test]
    fn user_block_from_claims() {
        let u = originating_user(&assertion(json!({
            "iat": 2000, "auth_time": 1000, "email": "a@x", "groups": ["dev"],
            "amr": ["pwd", "otp"], "phone": "secret", "mfa": false,
        })))
        .unwrap();
        assert_eq!(u.subject, "alice");
        assert_eq!(u.authenticated_at.unix_timestamp(), 1000);
        assert_eq!(u.attributes["email"], json!("a@x"));
        assert_eq!(u.attributes["groups"], json!(["dev"]));
        assert_eq!(u.attributes[MFA_ATTRIBUTE], json!(true));
        assert!(!u.attributes.contains_key("phone"));
    }

    /// `iat` stands in for an `auth_time` that is absent, never for one that is no time.
    #[test]
    fn an_auth_time_that_is_not_a_number_is_refused() {
        let user = |auth_time: Option<Value>| {
            let mut c = json!({"iat": 2000});
            if let Some(v) = auth_time {
                c["auth_time"] = v;
            }
            originating_user(&assertion(c)).map(|u| u.authenticated_at.unix_timestamp())
        };
        let mut bad = crate::idp::not_numeric_dates();
        // Fits an i64, but is no year this server can represent.
        bad.push(json!(i64::MAX));
        for v in bad {
            assert_eq!(
                user(Some(v.clone())),
                Err(IntakeError::MissingClaim("auth_time")),
                "{v}"
            );
        }
        assert_eq!(user(None), Ok(2000));
        assert_eq!(user(Some(json!(1000))), Ok(1000));
        assert_eq!(user(Some(json!(1000.9))), Ok(1000));
    }

    #[test]
    fn mfa_needs_a_second_factor_value() {
        let m = |amr: Value| mfa_from_amr(json!({ "amr": amr }).as_object().unwrap());
        assert!(!m(json!(["pwd"])));
        assert!(!m(json!("mfa")));
        assert!(m(json!(["hwk"])));
        assert!(m(json!(["pwd", "swk"])));
        let u = originating_user(&assertion(json!({"iat": 5}))).unwrap();
        assert_eq!(u.authenticated_at.unix_timestamp(), 5);
        assert_eq!(u.attributes[MFA_ATTRIBUTE], json!(false));
    }

    #[test]
    fn id_jag_requires_client_id() {
        let c = |v: Value| map_id_jag(v.as_object().unwrap());
        assert_eq!(
            c(json!({"client_id": "planner", "jti": "j1"})).unwrap(),
            IdJagClaims {
                client_id: "planner".into(),
                cnf: IdJagCnf::None
            }
        );
        assert_eq!(
            c(json!({"jti": "j1"})).unwrap_err(),
            IntakeError::MissingClaim("client_id")
        );
        // jti is REQUIRED (draft -06 §3.1).
        assert_eq!(
            c(json!({"client_id": "planner"})).unwrap_err(),
            IntakeError::MissingClaim("jti")
        );
        assert_eq!(
            c(json!({"client_id": "planner", "jti": ""})).unwrap_err(),
            IntakeError::MissingClaim("jti")
        );
    }

    #[test]
    fn id_jag_cnf_holds_one_binding_this_server_checks() {
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use base64::Engine as _;
        let c = |v: Value| map_id_jag(v.as_object().unwrap());
        let base = json!({"client_id": "planner", "jti": "j1"});
        let with = |cnf: Value| {
            let mut v = base.clone();
            v["cnf"] = cnf;
            c(v)
        };
        let code = |cnf: Value| with(cnf).unwrap_err().description();
        assert_eq!(
            with(json!({"jkt": "abc"})).unwrap().cnf,
            IdJagCnf::Jkt("abc".into())
        );
        assert_eq!(with(Value::Null).unwrap().cnf, IdJagCnf::None);
        assert_eq!(c(base.clone()).unwrap().cnf, IdJagCnf::None);

        // A certificate thumbprint: 43 base64url characters for 32 bytes.
        let digest = [7u8; 32];
        let x5t = URL_SAFE_NO_PAD.encode(digest);
        assert_eq!(
            with(json!({ "x5t#S256": x5t })).unwrap().cnf,
            IdJagCnf::X5tS256(digest)
        );
        // Both bindings, or a member this server does not know: refused, never one of them
        // picked or the rest ignored.
        assert_eq!(
            code(json!({"jkt": "abc", "x5t#S256": x5t})),
            "credential_cnf_unsupported"
        );
        assert_eq!(
            code(json!({"jkt": "abc", "kid": "k1"})),
            "credential_cnf_unsupported"
        );
        assert_eq!(
            code(json!({"x5t#S256": x5t, "x5t": "abc"})),
            "credential_cnf_unsupported"
        );
        assert_eq!(code(json!({"jwk": {}})), "credential_cnf_unsupported");
        // An `x5t#S256` of the wrong length or encoding.
        let padded = format!("{x5t}=");
        let std_alphabet = base64::engine::general_purpose::STANDARD_NO_PAD.encode([0xfbu8; 32]);
        let mut last_bit = x5t.clone();
        // The last character of a 32-byte value carries 4 bits and two unused ones: `D` sets
        // the unused bits, so it is never the canonical spelling.
        last_bit.replace_range(42.., "D");
        for bad in [
            json!(""),
            json!("abc"),
            json!(URL_SAFE_NO_PAD.encode([7u8; 31])),
            json!(URL_SAFE_NO_PAD.encode([7u8; 33])),
            json!(URL_SAFE_NO_PAD.encode([7u8; 48])),
            json!(padded),
            json!(std_alphabet),
            json!(last_bit),
            json!(hex::encode(digest)),
            json!(format!(" {}", &x5t[1..])),
            json!(42),
            json!(null),
            json!([x5t]),
        ] {
            assert_eq!(
                code(json!({ "x5t#S256": bad })),
                "credential_cnf_unsupported",
                "{bad}"
            );
        }
        // The refusals of before keep their code.
        for bad in [
            json!("abc"),
            json!({}),
            json!({"jkt": ""}),
            json!({"jkt": 1}),
        ] {
            assert_eq!(code(bad.clone()), "credential_pop_required", "{bad}");
        }
    }
}
