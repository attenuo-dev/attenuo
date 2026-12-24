//! Decoding delegation tokens locally, and verifying them (and approval tokens) against a
//! JWKS.

use anyhow::{bail, Context, Result};
use attenuo_core::chain::DEFAULT_MAX_DEPTH;
use attenuo_token::{ApprovalClaims, Claims, VerifiedToken, Verifier, VerifyingKey};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde_json::Value;
use time::OffsetDateTime;

/// Header and claims of a token, decoded without checking the signature.
#[derive(Debug)]
pub(crate) struct Decoded {
    pub header: Value,
    pub claims: Claims,
    pub claims_json: Value,
}

/// Decode a compact JWS. **Nothing is verified**: the output is whatever the sender wrote.
pub(crate) fn decode_unverified(token: &str) -> Result<Decoded> {
    let mut parts = token.trim().split('.');
    let (Some(h), Some(p), Some(_sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        bail!("not a JWT: expected three dot-separated parts");
    };
    let header: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(h)
            .context("JWT header is not base64url")?,
    )
    .context("JWT header is not JSON")?;
    let payload = URL_SAFE_NO_PAD
        .decode(p)
        .context("JWT payload is not base64url")?;
    let claims_json: Value = serde_json::from_slice(&payload).context("JWT payload is not JSON")?;
    let claims: Claims = serde_json::from_value(claims_json.clone())
        .context("payload is not an attenuo delegation token (missing `chain`, `act`, ...)")?;
    Ok(Decoded {
        header,
        claims,
        claims_json,
    })
}

/// A verifier for `issuer` and `audience` that trusts every usable key of `jwks`: during a
/// change of the key, the originating-user signature may be by a retired one that the JWKS
/// still lists. Fails when the key a token's `header` names is not among them, or, without a
/// `kid`, when none is, and says why.
fn jwks_verifier(
    jwks: &Value,
    header: &Value,
    issuer: &str,
    audience: &str,
    max_depth: usize,
) -> Result<Verifier> {
    let verifier = Verifier::from_jwks(issuer, audience, max_depth, jwks)?;
    let kid = header["kid"].as_str();
    let mut usable = false;
    let mut problem = None;
    for jwk in jwks["keys"].as_array().into_iter().flatten() {
        if kid.is_some() && jwk["kid"].as_str() != kid {
            continue;
        }
        match VerifyingKey::from_jwk(jwk) {
            Ok(Some(_)) => usable = true,
            Ok(None) => {}
            Err(e) => problem = problem.or(Some(e)),
        }
    }
    if usable {
        return Ok(verifier);
    }
    let named = kid.map_or(String::new(), |k| format!(" with kid `{k}`"));
    let missing = format!("JWKS has no Ed25519 or P-256 key{named} to use");
    match problem {
        Some(e) => Err(anyhow::Error::new(e).context(missing)),
        None => bail!(missing),
    }
}

/// Verify `token` with the keys of `jwks`. `issuer` and `audience` default to the token's own claims,
/// so by default this proves "signed by this server's key, unexpired, chain valid", not "issued
/// for a particular audience"; pass them to pin those.
pub(crate) fn verify_with_jwks(
    token: &str,
    decoded: &Decoded,
    jwks: &Value,
    issuer: Option<&str>,
    audience: Option<&str>,
    now: OffsetDateTime,
) -> Result<VerifiedToken> {
    let hops = decoded.claims.chain.hops.len();
    let verifier = jwks_verifier(
        jwks,
        &decoded.header,
        issuer.unwrap_or(&decoded.claims.iss),
        audience.unwrap_or(&decoded.claims.aud),
        hops.max(DEFAULT_MAX_DEPTH),
    )?;
    Ok(verifier.verify_ignoring_resources(token, now)?)
}

/// The binding an approval token is checked against; `None` members are not checked.
#[derive(Debug, Default)]
pub(crate) struct ApprovalBinding<'a> {
    pub chain_id: Option<&'a str>,
    pub lease: Option<&'a str>,
    pub call_hash: Option<&'a str>,
    /// `Some(None)`: the hop proved no binding, so the token must carry no `cnf`.
    pub jkt: Option<Option<&'a str>>,
    /// The same for a certificate binding (`cnf.x5t#S256`, ADR-0027).
    pub x5t_s256: Option<Option<&'a str>>,
}

/// Header and claims of an approval token, decoded without checking anything.
pub(crate) fn decode_approval_unverified(token: &str) -> Result<(Value, Value)> {
    let mut parts = token.trim().split('.');
    let (Some(h), Some(p), Some(_sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        bail!("not a JWT: expected three dot-separated parts");
    };
    let decode = |part: &str, what: &str| -> Result<Value> {
        serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(part)
                .with_context(|| format!("JWT {what} is not base64url"))?,
        )
        .with_context(|| format!("JWT {what} is not JSON"))
    };
    Ok((decode(h, "header")?, decode(p, "payload")?))
}

/// Verify an approval token with the JWKS keys: signature, `typ`, `iss`, `aud` (both default to
/// the token's own), `exp`, then each binding member that is given.
pub(crate) fn verify_approval_with_jwks(
    token: &str,
    jwks: &Value,
    issuer: Option<&str>,
    audience: Option<&str>,
    binding: &ApprovalBinding<'_>,
    now: OffsetDateTime,
) -> Result<ApprovalClaims> {
    let (header, claims) = decode_approval_unverified(token)?;
    let own = |k: &str| claims[k].as_str().unwrap_or_default().to_string();
    let verifier = jwks_verifier(
        jwks,
        &header,
        issuer.map_or_else(|| own("iss"), str::to_owned).as_str(),
        audience.map_or_else(|| own("aud"), str::to_owned).as_str(),
        DEFAULT_MAX_DEPTH,
    )?;
    let c = verifier.verify_approval(token.trim(), now)?;
    let differs = |want: Option<&str>, got: &str, claim: &str| -> Result<()> {
        match want {
            Some(w) if w != got => bail!("`{claim}` is `{got}`, expected `{w}`"),
            _ => Ok(()),
        }
    };
    differs(binding.chain_id, &c.chain_id, "chain_id")?;
    differs(binding.lease, &c.lease, "lease")?;
    differs(binding.call_hash, &c.ch, "ch")?;
    let check = |want: Option<Option<&str>>, member: &str| -> Result<()> {
        let Some(want) = want else { return Ok(()) };
        let got = c.cnf.as_ref();
        let ok = match (want, got) {
            (None, None) => true,
            (Some(w), Some(g)) => g.member() == member && g.value() == w,
            _ => false,
        };
        if !ok {
            let shown = got.map_or_else(
                || "absent".to_string(),
                |g| format!("`{}` {}", g.member(), g.value()),
            );
            bail!(
                "`cnf` is {shown}, expected {}",
                want.map_or_else(|| "absent".to_string(), |w| format!("`{member}` {w}"))
            );
        }
        Ok(())
    };
    check(binding.jkt, "jkt")?;
    check(binding.x5t_s256, "x5t#S256")?;
    Ok(c)
}

#[cfg(test)]
mod tests {
    use super::*;
    use attenuo_core::{AgentId, Capability, CapabilitySet, OriginatingUser};
    use attenuo_token::{Issuer, IssuerConfig};
    use base64::engine::general_purpose::STANDARD;
    use serde_json::json;
    use time::Duration;

    fn issuer() -> Issuer {
        Issuer::generate(IssuerConfig {
            issuer: "http://ob".into(),
            audience: "attenuo".into(),
            max_depth: 4,
            default_ttl: Duration::minutes(5),
        })
    }

    fn jwks_for(issuer: &Issuer) -> Value {
        let pem = issuer.public_key_pem();
        let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let der = STANDARD.decode(b64).unwrap();
        json!({"keys": [{"kty": "OKP", "crv": "Ed25519", "kid": issuer.key_id(),
                         "x": URL_SAFE_NO_PAD.encode(&der[12..])}]})
    }

    fn mint(issuer: &Issuer) -> String {
        let now = OffsetDateTime::now_utc();
        let user = OriginatingUser {
            subject: "alice".into(),
            issuer: "https://idp.example".into(),
            authenticated_at: now,
            attributes: Default::default(),
        };
        issuer
            .issue_root(
                user,
                AgentId::new("planner"),
                CapabilitySet::from_iter([Capability::new("github", "*")]),
                None,
                now,
            )
            .unwrap()
            .token
    }

    /// `token`, signed again by the key of `issuer` with the header `typ` of a user statement.
    fn as_statement(issuer: &Issuer, token: &str) -> String {
        let pem = issuer.private_key_pem();
        let der: String = pem.lines().filter(|l| !l.starts_with("---")).collect();
        let mut jwk = jwks_for(issuer)["keys"][0].take();
        // PKCS#8 of an Ed25519 key: 16 bytes, then the 32 of the seed.
        jwk["d"] = json!(URL_SAFE_NO_PAD.encode(&STANDARD.decode(der).unwrap()[16..48]));
        let (mut header, claims) = decode_approval_unverified(token).unwrap();
        header["typ"] = json!(attenuo_token::USER_STATEMENT_TYPE);
        attenuo_token::DpopKey::from_jwk(&jwk)
            .unwrap()
            .sign_jws(&header, &claims)
    }

    /// The statement attenuo signs for a token broker (ADR-0046) is no token for the CLI, also
    /// with the `aud` of one, and neither is a token under the statement's `typ`.
    #[test]
    fn a_user_statement_is_not_taken_for_a_token_or_an_approval() {
        let issuer = issuer();
        let jwks = jwks_for(&issuer);
        let now = OffsetDateTime::now_utc();
        let verify = |token: &str| {
            let decoded = decode_unverified(token)?;
            verify_with_jwks(token, &decoded, &jwks, None, None, now).map(drop)
        };
        let approve = |token: &str| {
            let binding = ApprovalBinding::default();
            verify_approval_with_jwks(token, &jwks, None, None, &binding, now).map(drop)
        };
        let wrong_type = |error: anyhow::Error| {
            matches!(
                error.downcast_ref::<attenuo_token::TokenError>(),
                Some(attenuo_token::TokenError::WrongType)
            )
        };

        let token = mint(&issuer);
        let statement = issuer
            .issue_user_statement(
                &attenuo_token::UserStatement {
                    provider: "https://idp.test",
                    user_key: "alice",
                    user_key_claim: attenuo_token::UserKeyClaim::Sub,
                    agents: &[AgentId::new("planner")],
                    audience: "attenuo",
                },
                now,
            )
            .unwrap();
        assert!(verify(&statement).is_err());
        assert!(approve(&statement).is_err());

        verify(&token).unwrap();
        assert!(wrong_type(
            verify(&as_statement(&issuer, &token)).unwrap_err()
        ));
        let approval = issuer
            .issue_approval(&attenuo_token::ApprovalGrant {
                approval_id: "a",
                approver: "op",
                by: "operator",
                chain_id: "c",
                lease: "l",
                call_hash: "h",
                granted_at: now,
                expires_at: now + Duration::minutes(2),
                jkt: None,
                x5t_s256: None,
            })
            .unwrap();
        approve(&approval).unwrap();
        assert!(wrong_type(
            approve(&as_statement(&issuer, &approval)).unwrap_err()
        ));
    }

    /// `approval verify --jkt` / `--x5t-s256` (ADR-0027): each checks its own `cnf` member,
    /// and `none` requires no `cnf` at all.
    #[test]
    fn approval_binding_checks_the_cnf_member() {
        let issuer = issuer();
        let jwks = jwks_for(&issuer);
        let now = OffsetDateTime::now_utc();
        let x5t = "BimEMugGayniIjvMI6qVBLVq5Qj6vzQ1UIhpucMZDiI";
        let mint = |jkt: Option<&str>, x5t_s256: Option<&str>| {
            issuer
                .issue_approval(&attenuo_token::ApprovalGrant {
                    approval_id: "a",
                    approver: "op",
                    by: "operator",
                    chain_id: "c",
                    lease: "l",
                    call_hash: "h",
                    granted_at: now,
                    expires_at: now + Duration::minutes(1),
                    jkt,
                    x5t_s256,
                })
                .unwrap()
        };
        let check = |token: &str, jkt: Option<Option<&str>>, x5t_s256: Option<Option<&str>>| {
            let binding = ApprovalBinding {
                jkt,
                x5t_s256,
                ..Default::default()
            };
            verify_approval_with_jwks(token, &jwks, None, None, &binding, now)
        };
        let cert = mint(None, Some(x5t));
        check(&cert, None, Some(Some(x5t))).unwrap();
        assert!(
            check(&cert, None, None).is_ok(),
            "nothing asked, nothing checked"
        );
        for (jkt, x5t_s256) in [
            (Some(Some(x5t)), None),
            (None, Some(Some("other"))),
            (None, Some(None)),
            (Some(None), None),
        ] {
            let err = check(&cert, jkt, x5t_s256).unwrap_err().to_string();
            assert!(err.contains("`cnf` is `x5t#S256`"), "{err}");
        }
        let key = mint(Some(x5t), None);
        assert!(check(&key, Some(Some(x5t)), None).is_ok());
        assert!(check(&key, None, Some(Some(x5t))).is_err());
        let unbound = mint(None, None);
        assert!(check(&unbound, None, Some(None)).is_ok());
        assert!(check(&unbound, Some(None), None).is_ok());
        assert!(check(&unbound, None, Some(Some(x5t))).is_err());
    }

    #[test]
    fn decode_and_verify_round_trip() {
        let issuer = issuer();
        let token = mint(&issuer);
        let d = decode_unverified(&token).unwrap();
        assert_eq!(d.claims.sub, "alice");
        assert_eq!(d.header["typ"], "attenuo+jwt");
        let now = OffsetDateTime::now_utc();
        let v = verify_with_jwks(&token, &d, &jwks_for(&issuer), None, None, now).unwrap();
        assert_eq!(v.chain.depth(), 1);
        // Pinning a different audience fails.
        assert!(
            verify_with_jwks(&token, &d, &jwks_for(&issuer), None, Some("other"), now).is_err()
        );
    }

    /// `token verify` refuses an approval token and `approval verify` a delegation token,
    /// signed by a key in the JWKS.
    #[test]
    fn each_command_refuses_the_other_token() {
        let issuer = issuer();
        let jwks = jwks_for(&issuer);
        let now = OffsetDateTime::now_utc();
        let approval = issuer
            .issue_approval(&attenuo_token::ApprovalGrant {
                approval_id: "a",
                approver: "alice",
                by: "user",
                chain_id: "c",
                lease: "l",
                call_hash: "h",
                granted_at: now,
                expires_at: now + Duration::minutes(1),
                jkt: None,
                x5t_s256: None,
            })
            .unwrap();
        let verify_approval = |token: &str| {
            verify_approval_with_jwks(token, &jwks, None, None, &ApprovalBinding::default(), now)
        };
        assert!(verify_approval(&approval).is_ok());
        assert!(decode_unverified(&approval).is_err());
        assert!(verify_approval(&mint(&issuer)).is_err());
    }

    #[test]
    fn verify_rejects_other_key_and_tampering() {
        let issuer = issuer();
        let token = mint(&issuer);
        let d = decode_unverified(&token).unwrap();
        let now = OffsetDateTime::now_utc();
        let other = jwks_for(&self::issuer());
        assert!(verify_with_jwks(&token, &d, &other, None, None, now).is_err());
        // Flip a payload byte: decoding may still work, verification must not.
        let mut parts: Vec<String> = token.split('.').map(String::from).collect();
        let mut payload = URL_SAFE_NO_PAD.decode(&parts[1]).unwrap();
        let s = String::from_utf8(payload.clone())
            .unwrap()
            .replace("alice", "mallo");
        payload = s.into_bytes();
        parts[1] = URL_SAFE_NO_PAD.encode(payload);
        let forged = parts.join(".");
        let fd = decode_unverified(&forged).unwrap();
        assert_eq!(fd.claims.sub, "mallo");
        assert!(verify_with_jwks(&forged, &fd, &jwks_for(&issuer), None, None, now).is_err());
    }

    #[test]
    fn decode_rejects_garbage() {
        assert!(decode_unverified("nope").is_err());
        assert!(decode_unverified("a.b.c").is_err());
        assert!(decode_unverified("a.b.c.d").is_err());
        let not_ob = format!(
            "{}.{}.sig",
            URL_SAFE_NO_PAD.encode(b"{}"),
            URL_SAFE_NO_PAD.encode(b"{\"sub\":\"x\"}")
        );
        assert!(decode_unverified(&not_ob).is_err());
    }

    /// The commands take a JWKS as the verifier does; what is theirs is the error.
    #[test]
    fn an_error_names_the_key_that_is_missing_and_why() {
        let i = issuer();
        let jwks = jwks_for(&i);
        let check = |jwks: &Value, header: Value| {
            jwks_verifier(jwks, &header, "http://ob", "attenuo", 4)
                .map(drop)
                .map_err(|e| format!("{e:#}"))
        };
        check(&jwks, json!({"kid": i.key_id()})).unwrap();
        check(&jwks, json!({})).unwrap();
        let mut wrong_use = jwks.clone();
        wrong_use["keys"][0]["use"] = json!("enc");
        for (jwks, header, says) in [
            (
                &jwks,
                json!({"kid": "zzz"}),
                "no Ed25519 or P-256 key with kid `zzz` to use",
            ),
            (
                &json!({"keys": []}),
                json!({}),
                "no Ed25519 or P-256 key to use",
            ),
            (&json!({}), json!({}), "the JWKS has no `keys` array"),
            (
                &wrong_use,
                json!({"kid": i.key_id()}),
                "the JWK's `use` is not `sig`",
            ),
        ] {
            let error = check(jwks, header).unwrap_err();
            assert!(error.contains(says), "{error}");
        }
    }

    /// Both commands' checks over the tokens of `testdata/es256-tokens`, which the verifier and
    /// the SDKs are held to as well.
    #[test]
    fn the_shared_tokens_get_their_verdicts() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/es256-tokens/tokens.json");
        let file: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let now = OffsetDateTime::from_unix_timestamp(file["now"].as_i64().unwrap()).unwrap();
        let mut accepted = 0;
        for case in file["cases"].as_array().unwrap() {
            let jwks = &file["jwks"][case["jwks"].as_str().unwrap()];
            let parts = case["token"].as_array().unwrap().iter();
            let token = parts
                .map(|p| p.as_str().unwrap())
                .collect::<Vec<_>>()
                .join(".");
            let result = if case["kind"] == "approval" {
                let binding = ApprovalBinding::default();
                verify_approval_with_jwks(&token, jwks, None, None, &binding, now).map(drop)
            } else {
                decode_unverified(&token)
                    .and_then(|d| verify_with_jwks(&token, &d, jwks, None, None, now))
                    .map(drop)
            };
            assert_eq!(
                result.is_ok(),
                case["refused"].is_null(),
                "{}: {result:?}",
                case["name"]
            );
            accepted += usize::from(result.is_ok());
        }
        assert!(accepted > 50, "{accepted}");
    }
}
