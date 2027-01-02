//! The statement of who the user is, for a token broker (ADR-0046 section 3).
//!
//! For an upstream that is called with the user's own token, attenuo signs a short JWT that
//! names the user and shows it to a token endpoint the company runs. The endpoint checks it
//! with the keys attenuo publishes and answers with a token for the upstream. It is signed
//! with the key that signs the issuer's tokens: the issuer key, or the delegated key in use
//! ([`crate::delegation`]). Either is in the JWKS for tokens, so the endpoint needs no
//! certificate to check it. The header has `typ` (`attenuo-user+jwt`), `alg` and `kid` and
//! nothing else, whichever key signs, and the payload has these claims and no others:
//!
//! | Claim | Value |
//! |---|---|
//! | `iss` | the issuer's `iss` |
//! | `sub` | the user key: the user's `sub` at the identity provider, or their `oid` there |
//! | `aud` | the broker, one string |
//! | `iat`, `exp` | when it was signed, and [`USER_STATEMENT_TTL_SECONDS`] later, or the `verify_until` of the delegated key that signs if that is earlier |
//! | `jti` | 128 random bits, new for each statement |
//! | `sub_id` | `{format: "iss_sub", iss, sub}` (RFC 9493): the provider the user belongs to, and the user's `sub` there. Left out when the user key is not that `sub` |
//! | `act` | the agents of the run, nested as in a delegation token (RFC 8693 section 4.1) |
//!
//! The user and the agents are values here ([`UserStatement`]), and this module cannot tell
//! where they come from. They must be those of a verified chain. The server takes them from
//! the key under which it keeps the broker's answer, and the proxy makes that key from the
//! chain in one place. What can be checked here is: a user key that breaks the rules of a
//! `sub` ([`check_subject`]) is not signed, nor is a statement without a provider, an agent or
//! an audience.
//!
//! It is not a token of attenuo. [`Verifier::verify`](crate::Verifier::verify) and
//! [`Verifier::verify_approval`](crate::Verifier::verify_approval) refuse its `typ`. A broker
//! may not look at `typ`, so the `aud` must also be one that no other token of this issuer
//! has. That is the caller's check, because this module does not know the server's URLs.

use attenuo_core::{AgentId, ChainError, DelegationChain, OriginatingUser};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use jsonwebtoken::{Algorithm, Header};
use serde::{Deserialize, Serialize};
use time::{Duration, OffsetDateTime};

use crate::claims::ActClaim;
use crate::error::TokenError;
use crate::issuer::Issuer;
use crate::subject::check_subject;

/// Header `typ` of a user statement.
pub const USER_STATEMENT_TYPE: &str = "attenuo-user+jwt";

/// How long a user statement lives at most, in seconds. It is used for one request.
pub const USER_STATEMENT_TTL_SECONDS: i64 = 60;

/// The claim of the identity provider that tells one user from another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UserKeyClaim {
    /// The `sub` of the credential that started the run (`originating_user.subject`).
    #[default]
    Sub,
    /// The attribute `oid`. At Microsoft Entra ID `sub` differs for each application, and
    /// `oid` does not.
    Oid,
}

impl UserKeyClaim {
    /// The name of the claim, as the configuration writes it.
    pub fn as_str(self) -> &'static str {
        match self {
            UserKeyClaim::Sub => "sub",
            UserKeyClaim::Oid => "oid",
        }
    }

    /// The user key of `chain`, as it is there. `None` when the chain does not have it: no
    /// attribute `oid`, or one that is not a string. The value is not checked here.
    pub fn read(self, chain: &DelegationChain) -> Option<&str> {
        self.of_user(&chain.originating_user)
    }

    /// The user key of `user`, as [`read`](Self::read) gives it for the user of a chain.
    pub fn of_user(self, user: &OriginatingUser) -> Option<&str> {
        match self {
            UserKeyClaim::Sub => Some(&user.subject),
            UserKeyClaim::Oid => user.attributes.get("oid")?.as_str(),
        }
    }
}

/// What [`Issuer::issue_user_statement`] signs. `Debug` does not show the user.
#[derive(Clone, Copy)]
pub struct UserStatement<'a> {
    /// The issuer of the identity provider the user belongs to.
    pub provider: &'a str,
    /// What the provider calls the user: the value of `user_key_claim`.
    pub user_key: &'a str,
    /// Which claim of the provider the user key is.
    pub user_key_claim: UserKeyClaim,
    /// The agents that act for the user, the first one the user started first.
    pub agents: &'a [AgentId],
    /// The broker the statement is for (`aud`).
    pub audience: &'a str,
}

impl std::fmt::Debug for UserStatement<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UserStatement")
            .field("provider", &self.provider)
            .field("user_key", &"[not shown]")
            .field("user_key_claim", &self.user_key_claim)
            .field("agents", &self.agents)
            .field("audience", &self.audience)
            .finish()
    }
}

/// The claims on the wire (see the module docs).
#[derive(Serialize)]
struct StatementClaims<'a> {
    iss: &'a str,
    sub: &'a str,
    aud: &'a str,
    iat: i64,
    exp: i64,
    jti: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    sub_id: Option<SubjectId<'a>>,
    act: ActClaim,
}

/// A subject identifier of the format `iss_sub` (RFC 9493 section 3.2.3).
#[derive(Serialize)]
struct SubjectId<'a> {
    format: &'static str,
    iss: &'a str,
    sub: &'a str,
}

/// 128 random bits, base64url without padding.
fn random_id() -> Result<String, TokenError> {
    let mut bytes = [0u8; 16];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| TokenError::Key("the system random number generator failed".into()))?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

impl Issuer {
    /// Sign a user statement as of `now` (see the module docs), with the key that signs a
    /// token at `now`, and its `kid`. Each call gives a new one: a retry must not send the old
    /// one again.
    ///
    /// # Errors
    ///
    /// [`TokenError::Malformed`] when the user key breaks a rule of a `sub`
    /// ([`check_subject`]), or the provider or the audience is empty;
    /// [`TokenError::Chain`] when there is no agent; [`TokenError::Key`] when there is no
    /// random number to be had; [`TokenError::Signer`] when an external signer holds the key
    /// and gives no usable signature, and when the issuer signs with delegated keys
    /// ([`Issuer::with_delegated_tokens`]) and has none that may sign at `now`: the issuer key
    /// does not take its place. No message holds the user key.
    pub fn issue_user_statement(
        &self,
        statement: &UserStatement<'_>,
        now: OffsetDateTime,
    ) -> Result<String, TokenError> {
        let &UserStatement {
            provider,
            user_key: sub,
            user_key_claim,
            agents,
            audience,
        } = statement;
        let refused = |why: String| TokenError::Malformed(format!("a user statement: {why}"));
        check_subject(sub).map_err(|rule| refused(format!("the user key is refused: {rule}")))?;
        if provider.is_empty() {
            return Err(refused("the identity provider is empty".into()));
        }
        if audience.is_empty() {
            return Err(refused("the audience is empty".into()));
        }
        let act = ActClaim::from_agents(agents).ok_or(TokenError::Chain(ChainError::NoHops))?;
        let sub_id = match user_key_claim {
            UserKeyClaim::Sub => Some(SubjectId {
                format: "iss_sub",
                iss: provider,
                sub,
            }),
            // `iss_sub` means the provider's own `sub`, and this is another claim.
            UserKeyClaim::Oid => None,
        };
        let key = self.token_key(Some(now))?;
        let expires_at = key.expiry(now + Duration::seconds(USER_STATEMENT_TTL_SECONDS));
        let claims = StatementClaims {
            iss: &self.config().issuer,
            sub,
            aud: audience,
            iat: now.unix_timestamp(),
            exp: expires_at.unix_timestamp(),
            jti: random_id()?,
            sub_id,
            act,
        };
        let mut header = Header::new(Algorithm::EdDSA);
        header.typ = Some(USER_STATEMENT_TYPE.to_owned());
        header.kid = Some(key.kid());
        key.sign_jws(&header, &claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signer::tests::{LocalSigner, Mode};
    use crate::{
        ApprovalGrant, DelegatedKey, IssuerConfig, SignatureClass, SignerErrorKind, Verifier,
        APPROVAL_TOKEN_TYPE,
    };
    use attenuo_core::{AgentId, Capability, CapabilitySet, OriginatingUser};
    use serde_json::{json, Map, Value};
    use std::sync::Arc;
    use time::{macros::datetime, Duration};

    const BROKER: &str = "https://sso.test/realms/corp";
    const IDP: &str = "https://idp.test";

    fn t0() -> OffsetDateTime {
        datetime!(2026-12-22 12:00:00.7 UTC)
    }

    fn config() -> IssuerConfig {
        IssuerConfig {
            issuer: "https://attenuo.test".into(),
            audience: "attenuo".into(),
            max_depth: 4,
            default_ttl: Duration::minutes(5),
        }
    }

    /// The token of a run of alice through `agents`, first one first.
    fn run(i: &Issuer, agents: &[&str]) -> crate::IssuedToken {
        let user = OriginatingUser {
            subject: SUB.into(),
            issuer: IDP.into(),
            authenticated_at: t0(),
            attributes: Default::default(),
        };
        let caps = CapabilitySet::from_iter([Capability::new("jira", "read_*")]);
        let mut token = i
            .issue_root(user, AgentId::new(agents[0]), caps.clone(), None, t0())
            .unwrap();
        for agent in &agents[1..] {
            token = i
                .exchange(&token.token, AgentId::new(*agent), caps.clone(), None, t0())
                .unwrap();
        }
        token
    }

    /// Alice's `sub` and `oid` at [`IDP`].
    const SUB: &str = "alice";
    const OID: &str = "0b1c-alice";

    fn agents(names: &[&str]) -> Vec<AgentId> {
        names.iter().map(|name| AgentId::new(*name)).collect()
    }

    /// The statement that names alice by `claim`.
    fn statement(claim: UserKeyClaim, agents: &[AgentId]) -> UserStatement<'_> {
        UserStatement {
            provider: IDP,
            user_key: match claim {
                UserKeyClaim::Sub => SUB,
                UserKeyClaim::Oid => OID,
            },
            user_key_claim: claim,
            agents,
            audience: BROKER,
        }
    }

    /// The header and claims of `token`, its signature checked.
    fn open(verifier: &Verifier, token: &str) -> (Map<String, Value>, Map<String, Value>) {
        let claims = verifier.decode_signed(token, t0()).unwrap().claims;
        (crate::jose::header_of(token).unwrap(), claims)
    }

    /// The claims without `jti`, which is random, and `jti`.
    fn split_jti(mut claims: Map<String, Value>) -> (Value, String) {
        let jti = claims.remove("jti").unwrap().as_str().unwrap().to_owned();
        (Value::Object(claims), jti)
    }

    #[test]
    fn a_statement_has_exactly_the_members_of_the_adr() {
        let i = Issuer::generate(config());
        let agents = agents(&["agent:planner", "agent:triage"]);
        let token = i
            .issue_user_statement(&statement(UserKeyClaim::Sub, &agents), t0())
            .unwrap();
        let (header, claims) = open(&i.verifier(), &token);
        assert_eq!(
            Value::Object(header),
            json!({"typ": "attenuo-user+jwt", "alg": "EdDSA", "kid": i.key_id()})
        );
        let (claims, jti) = split_jti(claims);
        let iat = t0().unix_timestamp();
        assert_eq!(
            claims,
            json!({
                "iss": "https://attenuo.test",
                "sub": "alice",
                "aud": BROKER,
                "iat": iat,
                "exp": iat + 60,
                "sub_id": {"format": "iss_sub", "iss": IDP, "sub": "alice"},
                "act": {"sub": "agent:triage", "act": {"sub": "agent:planner"}},
            })
        );
        assert_eq!(URL_SAFE_NO_PAD.decode(jti).unwrap().len(), 16);
    }

    #[test]
    fn a_statement_by_oid_has_no_sub_id_and_never_the_sub() {
        let i = Issuer::generate(config());
        let agents = agents(&["agent:planner"]);
        let token = i
            .issue_user_statement(&statement(UserKeyClaim::Oid, &agents), t0())
            .unwrap();
        let (claims, _) = split_jti(open(&i.verifier(), &token).1);
        let iat = t0().unix_timestamp();
        assert_eq!(
            claims,
            json!({
                "iss": "https://attenuo.test",
                "sub": "0b1c-alice",
                "aud": BROKER,
                "iat": iat,
                "exp": iat + 60,
                "act": {"sub": "agent:planner"},
            })
        );
    }

    /// Every value goes into the statement as it is: letter case, letters outside ASCII and a
    /// `/` at the end stay.
    #[test]
    fn the_values_are_signed_byte_for_byte() {
        let i = Issuer::generate(IssuerConfig {
            issuer: "https://Attenuo.test/".into(),
            ..config()
        });
        let agents = agents(&["Agent:Pl\u{e4}nner "]);
        let of = |claim| UserStatement {
            provider: "https://IDP.test/",
            user_key: "\u{c4}lice.B+1 \u{130}\u{fb01}",
            user_key_claim: claim,
            agents: &agents,
            audience: "https://SSO.test/Realms/Corp/",
        };
        for claim in [UserKeyClaim::Sub, UserKeyClaim::Oid] {
            let statement = of(claim);
            let token = i.issue_user_statement(&statement, t0()).unwrap();
            let claims = open(&i.verifier(), &token).1;
            assert_eq!(claims["iss"], "https://Attenuo.test/");
            assert_eq!(claims["sub"], statement.user_key);
            assert_eq!(claims["aud"], statement.audience);
            assert_eq!(claims["act"], json!({"sub": agents[0].0}));
            let sub_id = (claim == UserKeyClaim::Sub).then(|| {
                json!({"format": "iss_sub", "iss": statement.provider,
                       "sub": statement.user_key})
            });
            assert_eq!(claims.get("sub_id"), sub_id.as_ref());
        }
    }

    /// The names of agents have no longest length here, and none is cut: two that differ only at
    /// the end of a long name stay two.
    #[test]
    fn a_long_name_of_an_agent_is_stated_whole() {
        let i = Issuer::generate(config());
        let long = |end: &str| format!("agent:{}{end}", "a".repeat(2_000));
        let (one, two) = (long("1"), long("2"));
        let agents = agents(&[&one, &two]);
        let token = i
            .issue_user_statement(&statement(UserKeyClaim::Sub, &agents), t0())
            .unwrap();
        let act = open(&i.verifier(), &token).1.remove("act").unwrap();
        assert_eq!(act, json!({"sub": two, "act": {"sub": one}}));
    }

    /// `act` is nested as in the token of the same run, at every depth. The configuration sets
    /// no upper limit for `max_depth`. What ends the runs here is the reader of the JSON, which
    /// takes no token nested deeper than this.
    #[test]
    fn act_is_nested_as_in_the_token_of_the_run_at_every_depth() {
        let i = Issuer::generate(IssuerConfig {
            max_depth: 1_000,
            ..config()
        });
        let caps = CapabilitySet::from_iter([Capability::new("jira", "read_*")]);
        let mut issued = run(&i, &["agent:1"]);
        let mut compared = Vec::new();
        while let Ok(verified) = i.verifier().verify(&issued.token, t0()) {
            let chain = verified.claims.chain;
            let agents: Vec<AgentId> = chain.hops.iter().map(|h| h.agent.clone()).collect();
            let token = i
                .issue_user_statement(&statement(UserKeyClaim::Sub, &agents), t0())
                .unwrap();
            let act = open(&i.verifier(), &token).1.remove("act").unwrap();
            let own = open(&i.verifier(), &issued.token).1.remove("act").unwrap();
            assert_eq!(act, own, "depth {}", agents.len());
            let from_chain = ActClaim::from_chain(&chain).unwrap();
            assert_eq!(act, serde_json::to_value(&from_chain).unwrap());
            assert_eq!(from_chain.depth(), agents.len());
            compared.push(agents.len());
            let next = AgentId::new(format!("agent:{}", agents.len() + 1));
            issued = i
                .exchange(&issued.token, next, caps.clone(), None, t0())
                .unwrap();
        }
        // 1, 2, 3, 8 (the default `max_depth`) and on, with none left out.
        assert!(compared.len() > 100, "{}", compared.len());
        assert!(compared.iter().copied().eq(1..=compared.len()));

        let three = agents(&["agent:a", "agent:b", "agent:c"]);
        assert_eq!(
            serde_json::to_value(ActClaim::from_agents(&three)).unwrap(),
            json!({"sub": "agent:c", "act": {"sub": "agent:b", "act": {"sub": "agent:a"}}})
        );
    }

    /// 128 random bits: 16 bytes, and none of them is the same in every statement.
    #[test]
    fn each_statement_has_a_jti_of_its_own() {
        let i = Issuer::generate(config());
        let agents = agents(&["agent:a"]);
        let ids: Vec<Vec<u8>> = (0..300)
            .map(|_| {
                let token = i
                    .issue_user_statement(&statement(UserKeyClaim::Sub, &agents), t0())
                    .unwrap();
                let jti = split_jti(open(&i.verifier(), &token).1).1;
                URL_SAFE_NO_PAD.decode(jti).unwrap()
            })
            .collect();
        let distinct = |values: &mut dyn Iterator<Item = &[u8]>| {
            values.collect::<std::collections::BTreeSet<_>>().len()
        };
        assert!(ids.iter().all(|id| id.len() == 16));
        assert_eq!(distinct(&mut ids.iter().map(|id| &id[..])), 300);
        for at in 0..16 {
            // 300 random bytes have about 177 different values. All but one of a counter's
            // bytes have one or two.
            let values = distinct(&mut ids.iter().map(|id| &id[at..=at]));
            assert!(values > 100, "byte {at}: {values}");
        }
    }

    /// Without a user key that a `sub` could be, a provider, an agent or an audience, nothing
    /// is signed. The error does not name the user.
    #[test]
    fn a_statement_with_a_part_missing_is_not_signed() {
        let local = LocalSigner::new();
        let i = Issuer::with_external_signer(config(), Arc::clone(&local) as _).unwrap();
        let agents = agents(&["agent:a"]);
        let calls = || local.calls.load(std::sync::atomic::Ordering::SeqCst);
        let before = calls();
        let long = "alice".repeat(52);
        for claim in [UserKeyClaim::Sub, UserKeyClaim::Oid] {
            let good = statement(claim, &agents);
            for user_key in [
                "",
                " alice",
                "alice ",
                "alice\u{3000}",
                "ali\nce",
                "ali\0ce",
                "alice\u{202e}",
                "ali\u{200b}ce",
                long.as_str(),
            ] {
                let bad = UserStatement { user_key, ..good };
                let error = i.issue_user_statement(&bad, t0()).unwrap_err();
                assert!(matches!(error, TokenError::Malformed(_)), "{error:?}");
                assert!(!format!("{error} {error:?}").contains("ali"), "{error:?}");
            }
            for (bad, what) in [
                (
                    UserStatement {
                        provider: "",
                        ..good
                    },
                    "identity provider",
                ),
                (
                    UserStatement {
                        audience: "",
                        ..good
                    },
                    "audience",
                ),
            ] {
                match i.issue_user_statement(&bad, t0()) {
                    Err(TokenError::Malformed(why)) => assert!(why.contains(what), "{why}"),
                    other => panic!("{other:?}"),
                }
            }
            let nobody = UserStatement {
                agents: &[],
                ..good
            };
            assert!(matches!(
                i.issue_user_statement(&nobody, t0()),
                Err(TokenError::Chain(ChainError::NoHops))
            ));
        }
        assert_eq!(calls(), before, "the signer was asked");
        assert!(!format!("{:?}", statement(UserKeyClaim::Sub, &agents)).contains(SUB));
    }

    /// The statement is no token here, also when its `aud` is the one a token would have.
    #[test]
    fn no_verifier_here_takes_a_statement() {
        let i = Issuer::generate(config());
        let agents = agents(&["agent:a"]);
        let token = i
            .issue_user_statement(
                &UserStatement {
                    audience: "attenuo",
                    ..statement(UserKeyClaim::Sub, &agents)
                },
                t0(),
            )
            .unwrap();
        let v = i.verifier();
        assert!(v.verify(&token, t0()).is_err());
        assert!(v.verify_for(&token, BROKER, t0()).is_err());
        assert!(v.verify_ignoring_resources(&token, t0()).is_err());
        assert!(v.verify_approval(&token, t0()).is_err());
    }

    /// The `typ` alone is enough: a token that is good in every other way is refused under
    /// the statement's.
    #[test]
    fn the_typ_of_a_statement_alone_refuses_a_good_token() {
        let i = Issuer::generate(config());
        let v = i.verifier();
        let as_statement = |token: &str| {
            i.resign_with_header(token, |h| {
                h.insert("typ".into(), json!(USER_STATEMENT_TYPE));
            })
        };
        let delegation = run(&i, &["agent:a", "agent:b"]).token;
        v.verify(&delegation, t0()).unwrap();
        for error in [
            v.verify(&as_statement(&delegation), t0()).unwrap_err(),
            v.verify_for(&as_statement(&delegation), BROKER, t0())
                .unwrap_err(),
        ] {
            assert!(matches!(error, TokenError::WrongType), "{error:?}");
        }
        let approval = approval(&i);
        v.verify_approval(&approval, t0()).unwrap();
        let error = v
            .verify_approval(&as_statement(&approval), t0())
            .unwrap_err();
        assert!(matches!(error, TokenError::WrongType), "{error:?}");
    }

    fn approval(i: &Issuer) -> String {
        i.issue_approval(&ApprovalGrant {
            approval_id: "a1",
            approver: "alice",
            by: "user",
            chain_id: "L0",
            lease: "L1",
            call_hash: "ch1",
            granted_at: t0(),
            expires_at: t0() + Duration::seconds(120),
            jkt: None,
            x5t_s256: None,
        })
        .unwrap()
    }

    /// A broker that looks at `typ`: does it take `token` as a statement?
    fn broker_takes(v: &Verifier, token: &str) -> bool {
        open(v, token).0["typ"] == "attenuo-user+jwt"
    }

    /// A broker that looks at `typ` tells a statement from the other two tokens of the same
    /// key, whatever their other claims are.
    #[test]
    fn a_broker_that_checks_typ_takes_a_statement_and_no_other_token() {
        let i = Issuer::generate(config());
        let v = i.verifier();
        let issued = run(&i, &["agent:a"]);
        let good = i
            .issue_user_statement(&statement(UserKeyClaim::Sub, &agents(&["agent:a"])), t0())
            .unwrap();
        assert!(broker_takes(&v, &good));
        assert!(!broker_takes(&v, &issued.token));
        assert!(!broker_takes(&v, &approval(&i)));
        for typ in [crate::TOKEN_TYPE, APPROVAL_TOKEN_TYPE] {
            let renamed = i.resign_with_header(&good, |h| {
                h.insert("typ".into(), json!(typ));
            });
            assert!(!broker_takes(&v, &renamed), "{typ}");
        }
    }

    /// An external signer signs a statement the way it signs a token, in the class of one, and
    /// what it does wrong reaches the caller as its own kind of error.
    #[test]
    fn an_external_signer_signs_a_statement_or_nothing_is_returned() {
        let local = LocalSigner::new();
        let i = Issuer::with_external_signer(config(), Arc::clone(&local) as _).unwrap();
        let agents = agents(&["agent:a"]);
        let sign = || i.issue_user_statement(&statement(UserKeyClaim::Sub, &agents), t0());

        local.take_classes();
        let (header, claims) = open(&i.verifier(), &sign().unwrap());
        assert_eq!(local.take_classes(), [SignatureClass::Token]);
        assert_eq!(header["typ"], USER_STATEMENT_TYPE);
        assert_eq!(header["kid"], i.key_id());
        assert_eq!(claims["sub"], SUB);

        let bad = [Mode::OtherKey, Mode::Flipped, Mode::Short]
            .map(|mode| (mode, SignerErrorKind::BadSignature));
        let failed = SignerErrorKind::ALL.map(|kind| (Mode::Fail(kind), kind));
        for (mode, want) in bad.into_iter().chain(failed) {
            local.set(mode);
            match sign() {
                Err(TokenError::Signer(e)) => assert_eq!(e.kind, want, "{mode:?}"),
                other => panic!("{mode:?}: {other:?}"),
            }
        }
    }

    /// The certificate's times: from [`t0`] for an hour, and ten minutes more to verify.
    const NOT_BEFORE: OffsetDateTime = datetime!(2026-12-22 12:00:00 UTC);
    const NOT_AFTER: OffsetDateTime = datetime!(2026-12-22 13:00:00 UTC);

    /// An issuer whose tokens a delegated key signs, which is trusted until `verify_until`.
    fn delegated(verify_until: OffsetDateTime) -> (Issuer, Arc<LocalSigner>, Arc<DelegatedKey>) {
        let authority = LocalSigner::new();
        let mut i = Issuer::with_external_signer(config(), Arc::clone(&authority) as _)
            .unwrap()
            .with_delegated_tokens();
        let key = Arc::new(DelegatedKey::generate().unwrap());
        let certificate = i
            .certify(
                &key,
                "default",
                "node-a",
                NOT_BEFORE,
                NOT_AFTER,
                verify_until,
            )
            .unwrap();
        i.use_delegated_key(Arc::clone(&key), &certificate, "default", t0())
            .unwrap();
        authority.take_classes();
        (i, authority, key)
    }

    /// The claims of `token` for a broker that has the JWKS and nothing else of attenuo: it
    /// takes the key that the header names, and checks the signature, `iss`, `aud` and that
    /// `exp` is there. Read with `jsonwebtoken`, not with this crate's verifier.
    fn broker_reads(jwks: &[(String, String)], token: &str) -> Map<String, Value> {
        let kid = jsonwebtoken::decode_header(token).unwrap().kid.unwrap();
        let (_, pem) = jwks.iter().find(|(k, _)| *k == kid).expect("a listed key");
        let mut rules = jsonwebtoken::Validation::new(Algorithm::EdDSA);
        rules.set_audience(&[BROKER]);
        rules.set_issuer(&["https://attenuo.test"]);
        rules.set_required_spec_claims(&["iss", "sub", "aud", "exp"]);
        // The test's clock is not the machine's.
        rules.validate_exp = false;
        let key = jsonwebtoken::DecodingKey::from_ed_pem(pem.as_bytes()).unwrap();
        jsonwebtoken::decode(token, &key, &rules).unwrap().claims
    }

    /// Whichever key signs, a broker checks the statement with the JWKS alone, and the header
    /// has the same members. With a delegated key the external signer is not asked, and its key
    /// is not in that JWKS.
    #[test]
    fn a_broker_with_the_jwks_alone_checks_a_statement_of_either_key() {
        let agents = agents(&["agent:planner", "agent:triage"]);
        let (by_delegated, authority, key) = delegated(NOT_AFTER + Duration::minutes(10));
        let by_file = Issuer::generate(config());
        assert_ne!(key.kid(), by_delegated.key_id());
        for (i, kid) in [(&by_file, by_file.key_id()), (&by_delegated, key.kid())] {
            for claim in [UserKeyClaim::Sub, UserKeyClaim::Oid] {
                let token = i
                    .issue_user_statement(&statement(claim, &agents), t0())
                    .unwrap();
                assert_eq!(
                    Value::Object(crate::jose::header_of(&token).unwrap()),
                    json!({"typ": "attenuo-user+jwt", "alg": "EdDSA", "kid": kid})
                );
                let jwks = i.token_public_keys(t0());
                assert_eq!(jwks.len(), 1);
                let (claims, jti) = split_jti(broker_reads(&jwks, &token));
                let (sub, sub_id) = match claim {
                    UserKeyClaim::Sub => (
                        SUB,
                        Some(json!({"format": "iss_sub", "iss": IDP, "sub": SUB})),
                    ),
                    UserKeyClaim::Oid => (OID, None),
                };
                let iat = t0().unix_timestamp();
                let mut want = json!({
                    "iss": "https://attenuo.test",
                    "sub": sub,
                    "aud": BROKER,
                    "iat": iat,
                    "exp": iat + 60,
                    "act": {"sub": "agent:triage", "act": {"sub": "agent:planner"}},
                });
                if let Some(sub_id) = sub_id {
                    want["sub_id"] = sub_id;
                }
                assert_eq!(claims, want);
                assert_eq!(URL_SAFE_NO_PAD.decode(jti).unwrap().len(), 16);
            }
        }
        assert_eq!(
            authority.take_classes(),
            [],
            "the external signer was asked"
        );
    }

    /// No statement is good for longer than the delegated key that signed it.
    #[test]
    fn the_exp_of_a_statement_is_never_after_the_end_of_its_key() {
        let agents = agents(&["agent:a"]);
        let (i, ..) = delegated(NOT_AFTER);
        let end = NOT_AFTER.unix_timestamp();
        let nanosecond = Duration::nanoseconds(1);
        for (now, iat, exp) in [
            (NOT_AFTER - Duration::seconds(61), end - 61, end - 1),
            (NOT_AFTER - Duration::seconds(60), end - 60, end),
            (NOT_AFTER - Duration::seconds(59), end - 59, end),
            (NOT_AFTER - nanosecond, end - 1, end),
        ] {
            let token = i
                .issue_user_statement(&statement(UserKeyClaim::Sub, &agents), now)
                .unwrap();
            let claims = broker_reads(&i.token_public_keys(now), &token);
            assert_eq!((&claims["iat"], &claims["exp"]), (&json!(iat), &json!(exp)));
        }
        // A key that is trusted for longer than it signs leaves the 60 seconds as they are.
        let (i, ..) = delegated(NOT_AFTER + Duration::seconds(60));
        let token = i
            .issue_user_statement(
                &statement(UserKeyClaim::Sub, &agents),
                NOT_AFTER - nanosecond,
            )
            .unwrap();
        let claims = broker_reads(&i.token_public_keys(NOT_AFTER), &token);
        assert_eq!(claims["exp"], end - 1 + 60);
    }

    /// Outside the times of the delegated key, and without one, nothing is signed. The key of
    /// the external signer does not stand in for it.
    #[test]
    fn no_statement_is_signed_outside_the_times_of_the_delegated_key() {
        let agents = agents(&["agent:a"]);
        let (mut i, authority, key) = delegated(NOT_AFTER + Duration::minutes(10));
        let refused = |i: &Issuer, now: OffsetDateTime| match i
            .issue_user_statement(&statement(UserKeyClaim::Sub, &agents), now)
        {
            Err(TokenError::Signer(e)) => {
                assert_eq!(
                    (e.backend, e.kind),
                    ("delegated", SignerErrorKind::Unavailable)
                );
            }
            other => panic!("{now}: {other:?}"),
        };
        refused(&i, NOT_BEFORE - Duration::nanoseconds(1));
        refused(&i, NOT_AFTER);
        i.withdraw_delegated_key(&key.kid()).unwrap();
        refused(&i, t0());
        assert_eq!(
            authority.take_classes(),
            [],
            "the external signer was asked"
        );
    }
}
