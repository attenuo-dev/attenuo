//! JWT claim set of a delegation token.

use attenuo_core::{AgentId, CapabilitySet, DelegationChain, Hop, LeaseId, OriginatingUser};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::dpop::Confirmation;

/// Value of the JWT header `typ` and of the `typ` claim. Verifiers reject anything else, so a
/// delegation token can never be confused with an ordinary access token for the same audience.
pub const TOKEN_TYPE: &str = "attenuo+jwt";

/// RFC 8693 §3 token type identifier for the tokens this crate issues and accepts.
pub const JWT_TOKEN_TYPE_URN: &str = "urn:ietf:params:oauth:token-type:jwt";

/// The only `ou_sig` construction verifiers accept (the `ou_sig_v` claim). Version 1, a bare
/// signature over the user block, is refused (SR-14). Version 2 had the framing of version 3
/// but encoded the user block and root hop with `serde_json`, whose nested objects keep their
/// insertion order (`preserve_order`) and whose numbers keep their spelling, so a verifier
/// built differently computed other bytes; it is refused too (SR-20).
pub const OU_SIG_VERSION: u32 = 3;

/// Domain-separation context of an `ou_sig` v3 signature (see [`ou_sig_payload`]).
pub const OU_SIG_CONTEXT: &str = "attenuo-ou-v3";

/// The `act` (actor) claim, nested as in RFC 8693 §4.1.
///
/// The outermost `ActClaim` is the agent currently acting (the last hop of the chain); each
/// nested `act` is the party that delegated to it, down to the root agent that received the
/// grant directly from the user, whose `act` is `None`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActClaim {
    /// Agent identifier of this actor.
    pub sub: String,
    /// The actor that delegated to this one, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub act: Option<Box<ActClaim>>,
}

impl ActClaim {
    /// Build the nested actor claim from a chain (last hop outermost, root hop innermost).
    ///
    /// Returns `None` for a chain with no hops.
    pub fn from_chain(chain: &DelegationChain) -> Option<ActClaim> {
        Self::from_agents(chain.hops.iter().map(|hop| &hop.agent))
    }

    /// Build the nested actor claim from the agents of a run, the root hop's first
    /// ([`from_chain`](Self::from_chain)).
    ///
    /// Returns `None` for no agents.
    pub fn from_agents<'a>(agents: impl IntoIterator<Item = &'a AgentId>) -> Option<ActClaim> {
        agents.into_iter().fold(None, |inner, agent| {
            Some(ActClaim {
                sub: agent.0.clone(),
                act: inner.map(Box::new),
            })
        })
    }

    /// Depth of the nesting: number of actors represented.
    pub fn depth(&self) -> usize {
        1 + self.act.as_deref().map(ActClaim::depth).unwrap_or(0)
    }
}

/// The claims of a delegation token.
///
/// The authoritative content is `chain`; `sub` and `act` are derived from it so that generic
/// RFC 8693 consumers can read who is acting for whom without understanding `chain`. Verifiers
/// check that they agree.
///
/// On the wire `aud` is the audience alone, a string, for a token bound to no resource (every
/// token minted before resource indicators, and every token minted without one). A token bound
/// to resources (RFC 8707, ADR-0032) has an array instead: the audience first, then each
/// resource, as RFC 9068 §3 puts a requested resource in `aud`. A verifier built before
/// resource indicators reads `aud` as a string only, so it refuses such a token instead of
/// accepting it without the binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(into = "ClaimsWire", try_from = "ClaimsWire")]
pub struct Claims {
    /// Issuer identifier of the attenuo token service.
    pub iss: String,
    /// Intended audience (the proxy or resource that will evaluate the chain): the first
    /// member of `aud`.
    pub aud: String,
    /// The RFC 8707 resources the token is bound to (ADR-0032): the members of `aud` after the
    /// audience, sorted, with no duplicate and none equal to the audience. Empty: bound to no
    /// resource, and `aud` is a string. A verifier that enforces the binding accepts the token
    /// only at a resource listed here ([`Claims::is_bound_to`]).
    pub resources: Vec<String>,
    /// Subject of the originating user (`chain.originating_user.subject`).
    pub sub: String,
    /// Current actor with nested parents; innermost is the root agent.
    pub act: ActClaim,
    /// Unique token id.
    pub jti: String,
    /// Issued-at, seconds since the Unix epoch.
    pub iat: i64,
    /// Expiry, seconds since the Unix epoch. Always equal to the last hop's `expires_at`.
    pub exp: i64,
    /// The delegation chain this token carries.
    pub chain: DelegationChain,
    /// Always [`TOKEN_TYPE`].
    pub typ: String,
    /// Detached issuer signature binding the originating user to this chain's issuer and root
    /// hop, base64url (construction version `ou_sig_v`, see [`ou_sig_payload`]).
    ///
    /// It is produced once, at root issuance, and copied unchanged through every exchange. A
    /// verifier recomputes the signed bytes from `iss`, `chain.originating_user` and
    /// `chain.hops[0]` and checks the signature under the key named by `ou_kid`, so an
    /// exchanged token whose user block or root hop was edited fails even if its outer JWT
    /// signature is valid under another trusted key (rotation, multi-issuer), and a signature
    /// lifted from one chain does not verify in a chain with another root hop or issuer.
    pub ou_sig: String,
    /// Version of the `ou_sig` construction. Verifiers accept only [`OU_SIG_VERSION`]; a token
    /// without this claim (version 1) is refused with [`crate::TokenError::UnsupportedOuSig`].
    #[serde(default)]
    pub ou_sig_v: u32,
    /// `kid` of the key that made `ou_sig`. It can differ from the JWT header `kid` when the
    /// root was minted before a key rotation and the token after it.
    #[serde(default)]
    pub ou_kid: String,
    /// RFC 8693 §4.4 `may_act`: the agents allowed to act on this token in the next exchange.
    ///
    /// When present, [`crate::Issuer::exchange`] refuses an `actor` that is not listed
    /// ([`crate::TokenError::ActorNotPermitted`]). Absent means any actor may exchange it, subject
    /// to the server's actor authentication. It is not inherited: a child carries only the
    /// `may_act` its own exchange asked for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub may_act: Option<MayAct>,
    /// RFC 9449 §6.1 / RFC 7800 confirmation: the thumbprint of the key the holder must prove
    /// possession of with a DPoP proof on every use ([`crate::dpop`]). Absent for a bearer
    /// token. A child of a bound token is always bound ([`crate::TokenError::BindingRequired`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cnf: Option<Confirmation>,
}

impl Claims {
    /// Is the token bound to resources ([`Claims::resources`] is not empty)?
    pub fn is_resource_bound(&self) -> bool {
        !self.resources.is_empty()
    }

    /// Does the token's binding allow `resource`: it is bound to no resource, or `resource` is
    /// one of its resources (compared byte for byte).
    pub fn is_bound_to(&self, resource: &str) -> bool {
        self.resources.is_empty() || self.resources.iter().any(|r| r == resource)
    }
}

/// The `aud` claim as it is sent: a string, or an array of strings (RFC 7519 §4.1.3).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
enum AudWire {
    One(String),
    Many(Vec<String>),
}

/// [`Claims`] as it is sent; see there for `aud`.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct ClaimsWire {
    iss: String,
    aud: AudWire,
    sub: String,
    act: ActClaim,
    jti: String,
    iat: i64,
    exp: i64,
    chain: DelegationChain,
    typ: String,
    ou_sig: String,
    #[serde(default)]
    ou_sig_v: u32,
    #[serde(default)]
    ou_kid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    may_act: Option<MayAct>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    cnf: Option<Confirmation>,
}

impl From<Claims> for ClaimsWire {
    fn from(c: Claims) -> Self {
        let aud = if c.resources.is_empty() {
            AudWire::One(c.aud)
        } else {
            AudWire::Many(std::iter::once(c.aud).chain(c.resources).collect())
        };
        Self {
            iss: c.iss,
            aud,
            sub: c.sub,
            act: c.act,
            jti: c.jti,
            iat: c.iat,
            exp: c.exp,
            chain: c.chain,
            typ: c.typ,
            ou_sig: c.ou_sig,
            ou_sig_v: c.ou_sig_v,
            ou_kid: c.ou_kid,
            may_act: c.may_act,
            cnf: c.cnf,
        }
    }
}

impl TryFrom<ClaimsWire> for Claims {
    type Error = String;

    fn try_from(w: ClaimsWire) -> Result<Self, Self::Error> {
        let (aud, resources) = match w.aud {
            AudWire::One(aud) => (aud, Vec::new()),
            AudWire::Many(list) => {
                let mut list = list.into_iter();
                let aud = list
                    .next()
                    .ok_or_else(|| "`aud` is an empty array".to_owned())?;
                let resources = check_resources(&aud, list.collect())?;
                // No issuer writes `[audience]`: a token with no resource has a string `aud`.
                if resources.is_empty() {
                    return Err(
                        "`aud` is an array of one member; a token bound to no resource \
                         has the audience as a string"
                            .to_owned(),
                    );
                }
                (aud, resources)
            }
        };
        Ok(Self {
            iss: w.iss,
            aud,
            resources,
            sub: w.sub,
            act: w.act,
            jti: w.jti,
            iat: w.iat,
            exp: w.exp,
            chain: w.chain,
            typ: w.typ,
            ou_sig: w.ou_sig,
            ou_sig_v: w.ou_sig_v,
            ou_kid: w.ou_kid,
            may_act: w.may_act,
            cnf: w.cnf,
        })
    }
}

/// Most resources one token may be bound to.
pub const MAX_RESOURCES: usize = 64;

/// Longest resource, in bytes.
pub const MAX_RESOURCE_BYTES: usize = 2048;

/// Check the resources a token is bound to, as they follow the audience `aud` in `aud`: each
/// one is not empty, at most [`MAX_RESOURCE_BYTES`] long, not the audience, and listed once,
/// in sorted order; at most [`MAX_RESOURCES`] of them. Sorted so that a token has one form
/// for one set of resources.
fn check_resources(aud: &str, resources: Vec<String>) -> Result<Vec<String>, String> {
    if resources.len() > MAX_RESOURCES {
        return Err(format!("`aud` names more than {MAX_RESOURCES} resources"));
    }
    for r in &resources {
        if r.is_empty() || r.len() > MAX_RESOURCE_BYTES {
            return Err(format!(
                "a resource in `aud` is empty or longer than {MAX_RESOURCE_BYTES} bytes"
            ));
        }
        if r == aud {
            return Err("a resource in `aud` is the audience".to_owned());
        }
    }
    if resources.windows(2).any(|w| w[0] >= w[1]) {
        return Err("the resources in `aud` are not sorted, or one is listed twice".to_owned());
    }
    Ok(resources)
}

/// The resources of a new token as [`Claims::resources`] holds them: sorted, each once.
///
/// # Errors
///
/// The text of the rule a resource breaks: empty, too long, the audience `aud`, or more than
/// [`MAX_RESOURCES`] of them.
pub fn normalize_resources(aud: &str, resources: &[String]) -> Result<Vec<String>, String> {
    let mut out = resources.to_vec();
    out.sort();
    out.dedup();
    check_resources(aud, out)
}

/// The RFC 8693 §4.4 `may_act` claim, restricted to agent ids.
///
/// Serialized as `{"sub": ["agent:a", "agent:b"]}`. A single `{"sub": "agent:a"}` (the RFC's
/// own example shape), a bare list, or a bare string are accepted on input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MayAct {
    /// Agent ids that may act. An empty list means nobody may exchange the token.
    pub sub: Vec<String>,
}

impl MayAct {
    /// Build from agent ids, dropping duplicates while keeping order.
    pub fn new<I, S>(agents: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut sub: Vec<String> = Vec::new();
        for a in agents {
            let a = a.into();
            if !sub.contains(&a) {
                sub.push(a);
            }
        }
        Self { sub }
    }

    /// Is `agent` allowed to act?
    pub fn permits(&self, agent: &str) -> bool {
        self.sub.iter().any(|s| s == agent)
    }

    /// Is every agent of `self` also in `ceiling`?
    pub fn is_within(&self, ceiling: &MayAct) -> bool {
        self.sub.iter().all(|s| ceiling.permits(s))
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

impl From<OneOrMany> for Vec<String> {
    fn from(v: OneOrMany) -> Self {
        match v {
            OneOrMany::One(s) => vec![s],
            OneOrMany::Many(v) => v,
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum MayActWire {
    Object { sub: OneOrMany },
    Bare(OneOrMany),
}

impl<'de> Deserialize<'de> for MayAct {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let agents: Vec<String> = match MayActWire::deserialize(d)? {
            MayActWire::Object { sub } => sub.into(),
            MayActWire::Bare(v) => v.into(),
        };
        if agents.iter().any(String::is_empty) {
            return Err(serde::de::Error::custom(
                "may_act: agent ids must not be empty",
            ));
        }
        Ok(MayAct::new(agents))
    }
}

/// Canonical byte encoding of the originating-user block that `ou_sig` signs: its RFC 8785
/// canonical JSON ([`attenuo_core::jcs`]), so the bytes depend only on the values (nested
/// attribute objects in any member order, `2` or `2.0`), never on how they were decoded.
pub fn canonical_user_bytes(user: &OriginatingUser) -> Vec<u8> {
    attenuo_core::jcs::to_vec(user).expect("OriginatingUser has a canonical JSON form")
}

/// The hop-0 fields `ou_sig` covers. `expires_at` is left out on purpose: it is already
/// bounded by the outer token's `exp` and every hop's expiry check, and the user signs for who
/// acts first, with what, from when, under which lease.
#[derive(Serialize)]
struct RootHopView<'a> {
    agent: &'a AgentId,
    capabilities: &'a CapabilitySet,
    #[serde(with = "time::serde::rfc3339")]
    issued_at: OffsetDateTime,
    lease: &'a LeaseId,
}

fn push_field(out: &mut Vec<u8>, field: &[u8]) {
    let len = u32::try_from(field.len()).expect("ou_sig field shorter than 4 GiB");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(field);
}

/// The payload `ou_sig` v3 signs, before domain separation.
///
/// It is three length-prefixed fields (`u32` big-endian length, then the bytes): `iss`, the
/// RFC 8785 canonical JSON of the originating user ([`canonical_user_bytes`]) and the RFC 8785
/// canonical JSON of hop 0 restricted to `agent`, `capabilities`, `issued_at` and `lease`.
/// The length prefixes keep the three fields apart; canonical JSON makes each field's bytes a
/// function of its value alone (SR-20). The issuer signs
/// `len(OU_SIG_CONTEXT) || OU_SIG_CONTEXT || payload` (the framing of
/// [`crate::detached`]) with Ed25519, so the signature is bound to the issuer and to this
/// chain's root hop, and cannot be confused with a token signature or another detached
/// signature.
pub fn ou_sig_payload(iss: &str, user: &OriginatingUser, root: &Hop) -> Vec<u8> {
    let user = canonical_user_bytes(user);
    let hop = attenuo_core::jcs::to_vec(&RootHopView {
        agent: &root.agent,
        capabilities: &root.capabilities,
        issued_at: root.issued_at,
        lease: &root.lease,
    })
    .expect("hop has a canonical JSON form");
    let mut out = Vec::with_capacity(12 + iss.len() + user.len() + hop.len());
    push_field(&mut out, iss.as_bytes());
    push_field(&mut out, &user);
    push_field(&mut out, &hop);
    out
}

/// The exact bytes an `ou_sig` v3 signature is made over: [`ou_sig_payload`] framed under
/// [`OU_SIG_CONTEXT`].
///
/// # Panics
///
/// If `user` or `root` holds a time RFC 3339 cannot write (a year outside 0..=9999). A chain
/// decoded from JSON never does; [`crate::Issuer::issue_root`] refuses such a chain first.
pub fn ou_sig_message(iss: &str, user: &OriginatingUser, root: &Hop) -> Vec<u8> {
    crate::detached::frame(OU_SIG_CONTEXT, &ou_sig_payload(iss, user, root))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn may_act_accepts_the_rfc_shapes_and_serializes_as_a_list() {
        for v in [
            json!({"sub": "coder"}),
            json!({"sub": ["coder"]}),
            json!(["coder", "coder"]),
            json!("coder"),
        ] {
            let m: MayAct = serde_json::from_value(v.clone()).unwrap();
            assert_eq!(m, MayAct::new(["coder"]), "{v}");
        }
        let m = MayAct::new(["a", "b"]);
        assert_eq!(
            serde_json::to_value(&m).unwrap(),
            json!({"sub": ["a", "b"]})
        );
        assert!(m.permits("a") && !m.permits("c"));
        assert!(MayAct::new(["a"]).is_within(&m) && !m.is_within(&MayAct::new(["a"])));
        assert!(serde_json::from_value::<MayAct>(json!({"sub": [""]})).is_err());
        assert!(serde_json::from_value::<MayAct>(json!({"sub": 3})).is_err());
    }

    #[test]
    fn ou_sig_payload_is_length_prefixed_and_covers_each_part() {
        use attenuo_core::Capability;
        use time::macros::datetime;
        let user = OriginatingUser {
            subject: "u".into(),
            issuer: "https://idp".into(),
            authenticated_at: datetime!(2026-10-23 10:00 UTC),
            attributes: Default::default(),
        };
        let hop = Hop {
            agent: AgentId::new("a"),
            capabilities: CapabilitySet::from_iter([Capability::new("s", "t")]),
            issued_at: datetime!(2026-10-23 10:01 UTC),
            expires_at: datetime!(2026-10-23 10:11 UTC),
            lease: LeaseId::new("l"),
        };
        let base = ou_sig_payload("iss", &user, &hop);
        assert_eq!(&base[..7], b"\0\0\0\x03iss");
        let msg = ou_sig_message("iss", &user, &hop);
        let ctx = b"attenuo-ou-v3";
        let mut expect = u32::try_from(ctx.len()).unwrap().to_be_bytes().to_vec();
        expect.extend_from_slice(ctx);
        assert!(msg.starts_with(&expect));
        assert!(msg.ends_with(&base));
        // Every covered field changes the payload; `expires_at` does not.
        let mut later = hop.clone();
        later.expires_at = datetime!(2026-10-23 10:12 UTC);
        assert_eq!(ou_sig_payload("iss", &user, &later), base);
        assert_ne!(ou_sig_payload("isS", &user, &hop), base);
        let edits: [fn(&mut Hop); 4] = [
            |h| h.agent = AgentId::new("b"),
            |h| h.capabilities = CapabilitySet::from_iter([Capability::new("s", "*")]),
            |h| h.issued_at = datetime!(2026-10-23 10:02 UTC),
            |h| h.lease = LeaseId::new("m"),
        ];
        for edit in edits {
            let mut h = hop.clone();
            edit(&mut h);
            assert_ne!(ou_sig_payload("iss", &user, &h), base);
        }
        let mut u = user.clone();
        u.subject = "v".into();
        assert_ne!(ou_sig_payload("iss", &u, &hop), base);
    }
}
