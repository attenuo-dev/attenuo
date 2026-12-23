//! A second issuer, next to the server under test: it signs real approval tokens and delegation
//! tokens, and any other claims, with one key.

use attenuo_core::{AgentId, Capability, CapabilitySet, OriginatingUser};
use attenuo_token::{ApprovalGrant, Issuer, IssuerConfig};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{json, Value};
use time::{Duration, OffsetDateTime};

/// The key of the second issuer. Each token names the `iss` and `aud` the test asks for.
pub struct SecondIssuer {
    pem: String,
}

fn config(iss: &str, aud: &str) -> IssuerConfig {
    IssuerConfig {
        issuer: iss.into(),
        audience: aud.into(),
        max_depth: 4,
        default_ttl: Duration::seconds(60),
    }
}

impl SecondIssuer {
    pub fn new() -> Self {
        Self {
            pem: Issuer::generate(config("", "")).private_key_pem(),
        }
    }

    fn issuer(&self, iss: &str, aud: &str) -> Issuer {
        Issuer::from_pem(config(iss, aud), &self.pem).unwrap()
    }

    pub fn kid(&self) -> String {
        self.issuer("", "").key_id()
    }

    /// The public key, for a JWKS.
    pub fn jwk(&self) -> Value {
        let pem = self.issuer("", "").public_key_pem();
        let der: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let der = STANDARD.decode(der).unwrap();
        json!({"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": self.kid(),
               "x": URL_SAFE_NO_PAD.encode(&der[der.len() - 32..])})
    }

    /// A real approval token: `sub` is the approver.
    pub fn approval(&self, iss: &str, aud: &str, sub: &str) -> String {
        let now = OffsetDateTime::now_utc();
        self.issuer(iss, aud)
            .issue_approval(&ApprovalGrant {
                approval_id: &uuid::Uuid::new_v4().to_string(),
                approver: sub,
                by: "user",
                chain_id: "lease-0",
                lease: "lease-1",
                call_hash: &"ab".repeat(32),
                granted_at: now,
                expires_at: now + Duration::seconds(60),
                jkt: None,
                x5t_s256: None,
            })
            .unwrap()
    }

    /// A real delegation token: `sub` is the originating user.
    pub fn delegation(&self, iss: &str, aud: &str, sub: &str) -> String {
        let now = OffsetDateTime::now_utc();
        let user = OriginatingUser {
            subject: sub.into(),
            issuer: "https://idp.second.test".into(),
            authenticated_at: now,
            attributes: Default::default(),
        };
        let caps = CapabilitySet::from_iter([Capability::new("github", "read_file")]);
        self.issuer(iss, aud)
            .issue_root(user, AgentId::new("agent"), caps, None, now)
            .unwrap()
            .token
    }

    /// `claims` signed by this key under the header `typ`, or under none.
    pub fn sign(&self, typ: Option<&str>, claims: &Value) -> String {
        let mut header = Header::new(Algorithm::EdDSA);
        header.typ = typ.map(str::to_owned);
        header.kid = Some(self.kid());
        let key = EncodingKey::from_ed_pem(self.pem.as_bytes()).unwrap();
        jsonwebtoken::encode(&header, claims, &key).unwrap()
    }

    /// `token` with another header `typ`, or none, and nothing else changed.
    pub fn retyped(&self, token: &str, typ: Option<&str>) -> String {
        self.sign(typ, &claims(token))
    }
}

/// The claims of `token`, unverified.
pub fn claims(token: &str) -> Value {
    let payload = token.split('.').nth(1).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).unwrap()).unwrap()
}

/// `typ` in each spelling RFC 7515 section 4.1.9 gives one media type.
pub fn spellings(typ: &str) -> [String; 3] {
    [
        typ.to_owned(),
        typ.to_ascii_uppercase(),
        format!("application/{typ}"),
    ]
}
