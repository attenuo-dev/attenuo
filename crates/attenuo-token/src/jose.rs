//! Checks on the protected header of a JWS that every verifier in attenuo makes, whoever
//! signed the JWS: the server's own tokens, DPoP proofs, client assertions, actor tokens, ID
//! tokens, ID-JAGs and Workload Authorization Grants.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::{Map, Value};

/// The header parameter that lists extensions a verifier must understand (RFC 7515 section
/// 4.1.11).
pub const CRIT: &str = "crit";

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

/// The protected header of the compact JWS `token`, decoded and not checked: `None` when the
/// text before the first `.` is not base64url JSON of an object.
pub(crate) fn header_of(token: &str) -> Option<Map<String, Value>> {
    let (head, _) = token.split_once('.')?;
    let bytes = URL_SAFE_NO_PAD.decode(head).ok()?;
    match serde_json::from_slice(&bytes).ok()? {
        Value::Object(m) => Some(m),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn header(v: Value) -> Map<String, Value> {
        v.as_object().unwrap().clone()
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
