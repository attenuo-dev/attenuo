//! The login cookie: a sign-in in progress, sealed, in the browser that started it (ADR-0050).
//! The server keeps nothing for it.
//!
//! The value is `v1.` and base64url of 32 random bytes and a sealed part of a fixed length: when
//! the sign-in started, the store's counters then ([`SignInCounters`]) and, for a step-up, the
//! SHA-256 of the session's id. `state`, `nonce` and the PKCE verifier are not in it. The server
//! makes each of them from its key and the random bytes, under a label of its own, so neither the
//! cookie nor what the provider sees gives the verifier.
//!
//! **One rule keeps the seal sound.** The AES-256-GCM key and its nonce are made from the
//! server's key and the random bytes, so they are used once as long as the bytes are.
//! [`SignInCookies::start`] is the only code that seals, under bytes it has just made itself.
//! Bytes that came in a request are only opened ([`SignInCookies::open`]), and no cookie is
//! sealed again to change or renew it.
//!
//! The version, the issuer, the client id and the `redirect_uri` are bound in as associated data:
//! a cookie of another provider or client does not open, and a change of these settings ends the
//! sign-ins in progress.

use attenuo_audit::SignInCounters;
use attenuo_token::Issuer;
use aws_lc_rs::{aead, hmac};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use zeroize::Zeroizing;

use crate::oidc_client::{b64, random32};

/// Begins every value: the version of the form.
const VERSION: &str = "v1.";
/// The random bytes of a cookie.
const RANDOM: usize = 32;
/// What is sealed: three numbers of 8 bytes, big-endian, and the 32 bytes of the session.
const PLAIN: usize = 3 * 8 + 32;
/// The tag of AES-256-GCM.
const TAG: usize = 16;
/// The bytes after [`VERSION`], before base64url.
const SEALED: usize = RANDOM + PLAIN + TAG;

/// The secret that console sign-in keeps with the browser under: only a server with the same
/// issuer key has it.
pub struct SignInKey(hmac::Key);

impl std::fmt::Debug for SignInKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignInKey").finish_non_exhaustive()
    }
}

/// The label of [`SignInKey`] among the secrets made from the issuer key.
const KEY_LABEL: &str = "attenuo console sign-in v1";

impl SignInKey {
    /// The key of a server whose issuer is `issuer`. For a key in a file it comes from the key's
    /// seed, so the form of the file makes no difference; for one in a key service, from
    /// `key_secret`, what [`Issuer::secret_material`] gave at start.
    pub fn of(issuer: &Issuer, key_secret: &[u8]) -> Self {
        let secret = issuer.file_key_secret(KEY_LABEL).unwrap_or_else(|| {
            let tag = hmac::sign(
                &hmac::Key::new(hmac::HMAC_SHA256, key_secret),
                KEY_LABEL.as_bytes(),
            );
            let mut secret = Zeroizing::new([0u8; 32]);
            secret.copy_from_slice(tag.as_ref());
            secret
        });
        Self(hmac::Key::new(hmac::HMAC_SHA256, &secret[..]))
    }

    /// The value for `label` of the sign-in with these random bytes.
    fn value(&self, label: &'static [u8], random: &[u8; RANDOM]) -> Zeroizing<[u8; 32]> {
        let mut mac = hmac::Context::with_key(&self.0);
        mac.update(label);
        mac.update(random);
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(mac.sign().as_ref());
        out
    }
}

// Each ends in a NUL and none begins another, and the random bytes have one length: no two of
// these values are ever made from the same input.
const SEAL_KEY: &[u8] = b"login cookie key\0";
const SEAL_NONCE: &[u8] = b"login cookie nonce\0";
const STATE: &[u8] = b"state\0";
const OIDC_NONCE: &[u8] = b"nonce\0";
const VERIFIER: &[u8] = b"code_verifier\0";

/// What a sign-in's cookie says about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SignInStart {
    /// Unix seconds.
    pub(crate) started_at: i64,
    /// The store's counters when it started.
    pub(crate) counters: SignInCounters,
    /// The session (the SHA-256 of its id) a step-up is for; `None` for a sign-in.
    pub(crate) step_up: Option<[u8; 32]>,
}

/// The values of a sign-in that go to the provider: `state` and `nonce` as they are, the PKCE
/// verifier as its hash until the code is redeemed. 43 characters each.
pub(crate) struct SignInValues {
    pub(crate) state: String,
    pub(crate) nonce: String,
    pub(crate) verifier: Zeroizing<String>,
}

/// Makes and opens the login cookies of one provider and client.
pub(crate) struct SignInCookies {
    key: SignInKey,
    /// The associated data of every seal.
    bound: Vec<u8>,
}

impl SignInCookies {
    /// The cookies made under `key` for the client `client_id` of `issuer`, which answers at
    /// `redirect_uri`.
    pub(crate) fn new(key: SignInKey, issuer: &str, client_id: &str, redirect_uri: &str) -> Self {
        let mut bound = Vec::new();
        for part in [VERSION, issuer, client_id, redirect_uri] {
            // With its length before it, no two sets of parts give the same bytes.
            bound.extend_from_slice(&(part.len() as u64).to_be_bytes());
            bound.extend_from_slice(part.as_bytes());
        }
        Self { key, bound }
    }

    /// Start a sign-in: the value of its login cookie, and what goes to the provider.
    pub(crate) fn start(&self, start: &SignInStart) -> (String, SignInValues) {
        let random = random32();
        let mut plain = Zeroizing::new(Vec::with_capacity(PLAIN + TAG));
        plain.extend_from_slice(&start.started_at.to_be_bytes());
        plain.extend_from_slice(&start.counters.cancelled.to_be_bytes());
        plain.extend_from_slice(&start.counters.changes.to_be_bytes());
        // No session has an id with a SHA-256 of zeros.
        plain.extend_from_slice(&start.step_up.unwrap_or_default());
        let (key, nonce) = self.seal_key(&random);
        key.seal_in_place_append_tag(nonce, aead::Aad::from(&self.bound), &mut *plain)
            .expect("a sign-in is shorter than the limit of AES-GCM");
        let mut value = Vec::with_capacity(SEALED);
        value.extend_from_slice(&random);
        value.extend_from_slice(&plain);
        (format!("{VERSION}{}", b64(&value)), self.values(&random))
    }

    /// The sign-in of the login cookie `value`, when this server's key and settings made it.
    pub(crate) fn open(&self, value: &str) -> Option<(SignInStart, SignInValues)> {
        let sealed = URL_SAFE_NO_PAD.decode(value.strip_prefix(VERSION)?).ok()?;
        let sealed: [u8; SEALED] = sealed.try_into().ok()?;
        let (random, sealed) = sealed.split_first_chunk::<RANDOM>()?;
        let mut buf = Zeroizing::new(sealed.to_vec());
        let (key, nonce) = self.seal_key(random);
        let plain = key
            .open_in_place(nonce, aead::Aad::from(&self.bound), &mut buf)
            .ok()?;
        let (started_at, rest) = plain.split_first_chunk::<8>()?;
        let (cancelled, rest) = rest.split_first_chunk::<8>()?;
        let (changes, session) = rest.split_first_chunk::<8>()?;
        let session = <[u8; 32]>::try_from(session).ok()?;
        let start = SignInStart {
            started_at: i64::from_be_bytes(*started_at),
            counters: SignInCounters {
                cancelled: i64::from_be_bytes(*cancelled),
                changes: i64::from_be_bytes(*changes),
            },
            step_up: (session != [0; 32]).then_some(session),
        };
        Some((start, self.values(random)))
    }

    /// The key and the nonce of the seal over these random bytes.
    fn seal_key(&self, random: &[u8; RANDOM]) -> (aead::LessSafeKey, aead::Nonce) {
        let key = self.key.value(SEAL_KEY, random);
        let key = aead::UnboundKey::new(&aead::AES_256_GCM, &key[..])
            .expect("an AES-256 key has 32 bytes");
        let nonce = self.key.value(SEAL_NONCE, random);
        let mut first = [0u8; aead::NONCE_LEN];
        first.copy_from_slice(&nonce[..aead::NONCE_LEN]);
        (
            aead::LessSafeKey::new(key),
            aead::Nonce::assume_unique_for_key(first),
        )
    }

    fn values(&self, random: &[u8; RANDOM]) -> SignInValues {
        SignInValues {
            state: b64(&self.key.value(STATE, random)[..]),
            nonce: b64(&self.key.value(OIDC_NONCE, random)[..]),
            verifier: Zeroizing::new(b64(&self.key.value(VERIFIER, random)[..])),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(of: &[u8]) -> SignInKey {
        SignInKey(hmac::Key::new(hmac::HMAC_SHA256, of))
    }

    fn cookies() -> SignInCookies {
        SignInCookies::new(
            key(b"k"),
            "https://idp.example",
            "console",
            "https://a.example/admin/ui/callback",
        )
    }

    fn a_start() -> SignInStart {
        SignInStart {
            started_at: 1_800_000_000,
            counters: SignInCounters {
                cancelled: 3,
                changes: 70_000,
            },
            step_up: None,
        }
    }

    /// A cookie gives back what it was made with, for a sign-in and a step-up alike, and both
    /// have one length.
    #[test]
    fn a_cookie_gives_back_its_sign_in() {
        let c = cookies();
        let plain = a_start();
        let up = SignInStart {
            step_up: Some([9; 32]),
            ..plain
        };
        let mut lengths = Vec::new();
        for start in [plain, up] {
            let (value, sent) = c.start(&start);
            let (got, values) = c.open(&value).expect("it opens");
            assert_eq!(got, start);
            assert_eq!(values.state, sent.state);
            assert_eq!(values.nonce, sent.nonce);
            assert_eq!(*values.verifier, *sent.verifier);
            lengths.push(value.len());
        }
        assert_eq!(lengths, [142, 142]);
    }

    /// The cookie and the values of a sign-in are these for these bytes: with another label,
    /// order or encoding, a sign-in that one node started would end on a node of another build.
    /// The expected values were made with Python's `hmac` and `cryptography`.
    #[test]
    fn the_form_is_fixed() {
        let value = "v1.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9MT7saOJ9xHfyVKvE8raSfXiuiEhq6\
                     _6rNcZ8FZsCVHT5uSsLrYMURTA6oc69rC_VU5UIdMbK6tAUVmciZ6IqowKk4RL6PLcA";
        let (start, values) = cookies().open(value).expect("it opens");
        let up = SignInStart {
            step_up: Some([9; 32]),
            ..a_start()
        };
        assert_eq!(start, up);
        assert_eq!(values.state, "WH5lNf7vVa4tbVpYc_vJiLcAyr5KjyGdFQPAY7YSuSk");
        assert_eq!(values.nonce, "jbOz5c9XB60kW6oVHCAHn5PasaI2Hyk5KVnB_lAfxm8");
        assert_eq!(
            *values.verifier,
            "YaY14mBRbZqz0T-zYkQBOuEEV07NrJlxjPRHb7GxwFQ"
        );
    }

    /// Nothing the provider or the browser sees repeats between two sign-ins, or is one of the
    /// other values of the same one. The verifier is not in the cookie.
    #[test]
    fn every_value_is_its_own() {
        let c = cookies();
        let (a, va) = c.start(&a_start());
        let (b, vb) = c.start(&a_start());
        let all = [
            &a,
            &b,
            &va.state,
            &va.nonce,
            &*va.verifier,
            &vb.state,
            &vb.nonce,
            &*vb.verifier,
        ];
        for (i, x) in all.iter().enumerate() {
            for y in &all[i + 1..] {
                assert_ne!(x, y);
            }
        }
        for v in [&va.state, &va.nonce, &*va.verifier] {
            assert_eq!(v.len(), 43);
            let raw = URL_SAFE_NO_PAD.decode(v).unwrap();
            let cookie = URL_SAFE_NO_PAD.decode(&a[VERSION.len()..]).unwrap();
            assert!(!cookie.windows(8).any(|w| raw.windows(8).any(|r| r == w)));
        }
    }

    /// A value with any byte changed, cut short, longer, of another version or in another
    /// spelling does not open.
    #[test]
    fn a_changed_cookie_does_not_open() {
        let c = cookies();
        let (value, _) = c.start(&a_start());
        let raw = URL_SAFE_NO_PAD.decode(&value[VERSION.len()..]).unwrap();
        assert_eq!(raw.len(), SEALED);
        for i in 0..raw.len() {
            let mut other = raw.clone();
            other[i] ^= 1;
            assert!(
                c.open(&format!("{VERSION}{}", b64(&other))).is_none(),
                "{i}"
            );
        }
        for n in [0, RANDOM, SEALED - 1] {
            assert!(c.open(&format!("{VERSION}{}", b64(&raw[..n]))).is_none());
        }
        let longer = [&raw[..], &[0]].concat();
        for other in [
            format!("{VERSION}{}", b64(&longer)),
            format!("v2.{}", b64(&raw)),
            b64(&raw),
            format!("{value}="),
            format!(" {value}"),
            VERSION.to_owned(),
            String::new(),
        ] {
            assert!(c.open(&other).is_none(), "{other:?}");
        }
        assert!(c.open(&value).is_some());
    }

    /// A cookie made under another key, or for another issuer, client or callback, does not
    /// open, also where the parts moved between two settings.
    #[test]
    fn a_cookie_of_another_server_does_not_open() {
        let of = |k: &[u8], issuer: &str, client: &str, back: &str| {
            SignInCookies::new(key(k), issuer, client, back)
        };
        let ours = of(b"k", "iss", "client", "back");
        for other in [
            of(b"K", "iss", "client", "back"),
            of(b"k", "is", "sclient", "back"),
            of(b"k", "iss", "clientb", "ack"),
            of(b"k", "other", "client", "back"),
            of(b"k", "iss", "other", "back"),
            of(b"k", "iss", "client", "other"),
        ] {
            assert!(ours.open(&other.start(&a_start()).0).is_none());
            assert!(other.open(&ours.start(&a_start()).0).is_none());
        }
        assert!(of(b"k", "iss", "client", "back")
            .open(&ours.start(&a_start()).0)
            .is_some());
    }

    /// The key comes from the issuer key: the same file gives the same key, whatever secret is
    /// passed with it, another file another one, and a key service's secret is used when there
    /// is no file.
    #[test]
    fn the_key_follows_the_issuer_key() {
        let config = || attenuo_token::IssuerConfig {
            issuer: "https://a.example".into(),
            audience: "a".into(),
            max_depth: 4,
            default_ttl: time::Duration::seconds(300),
        };
        let issuer = Issuer::generate(config());
        let again = Issuer::from_pem(config(), &issuer.private_key_pem()).unwrap();
        let other = Issuer::generate(config());
        let value = |k: &SignInKey| *k.value(STATE, &[1; 32]);
        let ours = value(&SignInKey::of(&issuer, b"one"));
        assert_eq!(ours, value(&SignInKey::of(&again, b"two")));
        assert_ne!(ours, value(&SignInKey::of(&other, b"one")));
        // An audit key of the node's own changes nothing.
        let with_audit = again.with_audit_key(other).unwrap();
        assert_eq!(ours, value(&SignInKey::of(&with_audit, b"three")));
        // Nor does it matter whether tokens are signed with delegated keys.
        let delegated = with_audit.with_delegated_tokens();
        assert_eq!(ours, value(&SignInKey::of(&delegated, b"four")));
        // What is made from the issuer key for another use is another secret.
        assert!(delegated.file_key_secret(KEY_LABEL).is_some());
        assert_ne!(
            delegated.file_key_secret(KEY_LABEL),
            delegated.file_key_secret("another use")
        );
        // Two nodes with one key service: what the service gave at start decides.
        let service = || {
            let signer = attenuo_token::testing::HedgedSigner::new();
            Issuer::with_external_signer(config(), std::sync::Arc::new(signer)).unwrap()
        };
        let secret = value(&SignInKey::of(&service(), b"one"));
        assert_eq!(secret, value(&SignInKey::of(&service(), b"one")));
        assert_ne!(secret, value(&SignInKey::of(&service(), b"two")));
        assert_ne!(secret, ours);
    }
}
