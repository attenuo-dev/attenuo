//! What console sign-in keeps with the browser (ADR-0050): the login cookie, which is a sign-in
//! in progress, and the browser cookie of one that signed in here before, both sealed, and the
//! session cookie, which is signed. The server keeps nothing for the first two.
//!
//! A value is `v1.` and base64url of 32 random bytes and a sealed part, of one length for each
//! of the two. The login cookie seals when the sign-in started, the store's counters then
//! ([`SignInCounters`]) and, for a step-up, the SHA-256 of the session's id and whose session it
//! is. `state`, `nonce` and the PKCE verifier are not in it. The server makes each of them from
//! its key and the random bytes, under a label of its own, so neither the cookie nor what the
//! provider sees gives the verifier. The browser cookie seals whose sign-in it was and on what
//! day. An account is a keyed tag in both ([`Account`]).
//!
//! **One rule keeps the seal sound.** The AES-256-GCM key and its nonce are made from the
//! server's key and the random bytes, so they are used once as long as the bytes are.
//! [`SignInCookies::seal`] is the only code that seals, under bytes it has just made itself.
//! Bytes that came in a request are only opened ([`SignInCookies::unseal`]), and no cookie is
//! sealed again to change or renew it.
//!
//! The version, the issuer, the client id and the `redirect_uri` are bound in as associated data:
//! a cookie of another provider or client does not open, and a change of these settings ends the
//! sign-ins in progress. The two kinds have labels of their own, so neither opens as the other.
//!
//! The session cookie hides nothing from its browser, so it is not sealed: `v1.` and base64url
//! of the session's id, when the session ends at the latest, whose it is, whose turns its look-ups wait
//! in ([`SessionCookie`]) and
//! an HMAC over these and the same associated data, under a label of its own. It says that a
//! server with this key and these settings made it, and no more: whether the session lives is
//! for the store to say.

use attenuo_audit::SignInCounters;
use attenuo_token::Issuer;
use aws_lc_rs::{aead, hmac};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use zeroize::Zeroizing;

use super::lookups::Asks;
use crate::oidc_client::{b64, random32};

/// Begins every value: the version of the form.
const VERSION: &str = "v1.";
/// The random bytes of a cookie.
const RANDOM: usize = 32;
/// The bytes of an [`Account`]: its tag, and one for `tenants_only`.
const ACCOUNT: usize = 16 + 1;
/// What a login cookie seals: three numbers of 8 bytes, big-endian, the 32 bytes of the session
/// and its account.
const LOGIN: usize = 3 * 8 + 32 + ACCOUNT;
/// What a browser cookie seals: a day, 8 bytes, big-endian, and an account.
const BROWSER: usize = 8 + ACCOUNT;
/// The tag of AES-256-GCM.
const TAG: usize = 16;
/// What a session cookie signs: the 32 bytes of the id, the end, 8 bytes, big-endian, the tag of
/// the account, and one byte for `waits_with_tenants`.
const SESSION: usize = 32 + 8 + 16 + 1;
/// The HMAC of a session cookie.
const MAC: usize = 32;
/// The characters of a session cookie.
const SESSION_CHARS: usize = VERSION.len() + ((SESSION + MAC) * 4).div_ceil(3);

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

    /// The value for `label` of `parts`: for a cookie, its random bytes.
    fn value(&self, label: &'static [u8], parts: &[&[u8]]) -> Zeroizing<[u8; 32]> {
        let mut mac = hmac::Context::with_key(&self.0);
        mac.update(label);
        for part in parts {
            mac.update(part);
        }
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(mac.sign().as_ref());
        out
    }
}

/// The labels of the seal of one kind of cookie.
struct Seal {
    key: &'static [u8],
    nonce: &'static [u8],
}

// Each ends in a NUL and none begins another, so no two values under two labels are ever made
// from the same input. The random bytes after a label have one length.
const LOGIN_SEAL: Seal = Seal {
    key: b"login cookie key\0",
    nonce: b"login cookie nonce\0",
};
const BROWSER_SEAL: Seal = Seal {
    key: b"browser cookie key\0",
    nonce: b"browser cookie nonce\0",
};
const STATE: &[u8] = b"state\0";
const OIDC_NONCE: &[u8] = b"nonce\0";
const VERIFIER: &[u8] = b"code_verifier\0";
const ACCOUNT_TAG: &[u8] = b"account\0";
const SESSION_MAC: &[u8] = b"session cookie\0";
const SESSION_ACCOUNT: &[u8] = b"session account\0";

/// An account of the provider, as the places for known browsers count it: a tag that only this
/// server's key gives, and what it may take of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Account {
    /// The start of an HMAC of the issuer and the subject.
    pub(crate) tag: [u8; 16],
    /// All of its roles came from tenants.
    pub(crate) tenants_only: bool,
}

impl Account {
    fn to_bytes(self) -> [u8; ACCOUNT] {
        let mut out = [0; ACCOUNT];
        out[..16].copy_from_slice(&self.tag);
        out[16] = u8::from(self.tenants_only);
        out
    }

    fn from_bytes(bytes: &[u8; ACCOUNT]) -> Option<Self> {
        let (tag, [flag]) = bytes.split_first_chunk::<16>()? else {
            return None;
        };
        Some(Self {
            tag: *tag,
            tenants_only: *flag != 0,
        })
    }
}

/// What the cookie of a console session says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SessionCookie {
    /// The session's id. The store knows it by its SHA-256.
    pub(crate) id: [u8; 32],
    /// The latest end of the session, as it was made: Unix seconds. Only to refuse early; the
    /// store has the end that counts.
    pub(crate) ends_at: i64,
    /// Whose session it is ([`SignInCookies::session_account`]).
    pub(crate) account: [u8; 16],
    /// Whether all roles of the account came from tenants' files at the sign-in: for the line in
    /// which its look-ups wait ([`SessionCookie::asks`]), and for nothing else. What the account may do is worked out from the store's
    /// row at each request.
    pub(crate) waits_with_tenants: bool,
}

impl SessionCookie {
    /// In whose turns a look-up of this session waits.
    pub(crate) fn asks(&self) -> Asks {
        Asks {
            account: self.account,
            of_tenants: self.waits_with_tenants,
        }
    }
}

/// What a step-up is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct StepUpOf {
    /// The session: the SHA-256 of its id.
    pub(crate) session: [u8; 32],
    /// Whose session it is.
    pub(crate) account: Account,
}

/// What a sign-in's cookie says about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SignInStart {
    /// Unix seconds.
    pub(crate) started_at: i64,
    /// The store's counters when it started.
    pub(crate) counters: SignInCounters,
    /// `None` for a sign-in.
    pub(crate) step_up: Option<StepUpOf>,
}

/// The values of a sign-in that go to the provider: `state` and `nonce` as they are, the PKCE
/// verifier as its hash until the code is redeemed. 43 characters each.
pub(crate) struct SignInValues {
    pub(crate) state: String,
    pub(crate) nonce: String,
    pub(crate) verifier: Zeroizing<String>,
}

/// Makes and opens the cookies of one provider and client.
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
        // No session has an id with a SHA-256 of zeros.
        let (session, account) = start.step_up.map_or(([0; 32], [0; ACCOUNT]), |s| {
            (s.session, s.account.to_bytes())
        });
        let plain: [&[u8]; 5] = [
            &start.started_at.to_be_bytes(),
            &start.counters.cancelled.to_be_bytes(),
            &start.counters.changes.to_be_bytes(),
            &session,
            &account,
        ];
        let (value, random) = self.seal(&LOGIN_SEAL, &plain.concat());
        (value, self.values(&random))
    }

    /// The sign-in of the login cookie `value`, when this server's key and settings made it.
    pub(crate) fn open(&self, value: &str) -> Option<(SignInStart, SignInValues)> {
        let (plain, random) = self.unseal::<LOGIN>(&LOGIN_SEAL, value)?;
        let (started_at, rest) = plain.split_first_chunk::<8>()?;
        let (cancelled, rest) = rest.split_first_chunk::<8>()?;
        let (changes, rest) = rest.split_first_chunk::<8>()?;
        let (session, account) = rest.split_first_chunk::<32>()?;
        let step_up = if *session == [0; 32] {
            None
        } else {
            Some(StepUpOf {
                session: *session,
                account: Account::from_bytes(account.try_into().ok()?)?,
            })
        };
        let start = SignInStart {
            started_at: i64::from_be_bytes(*started_at),
            counters: SignInCounters {
                cancelled: i64::from_be_bytes(*cancelled),
                changes: i64::from_be_bytes(*changes),
            },
            step_up,
        };
        Some((start, self.values(&random)))
    }

    /// The account `subject` of `issuer`.
    pub(crate) fn account(&self, issuer: &str, subject: &str, tenants_only: bool) -> Account {
        let length = (issuer.len() as u64).to_be_bytes();
        let parts = [&length[..], issuer.as_bytes(), subject.as_bytes()];
        let mut tag = [0; 16];
        tag.copy_from_slice(&self.key.value(ACCOUNT_TAG, &parts)[..16]);
        Account { tag, tenants_only }
    }

    /// The account `subject` of `issuer` in a session cookie: another tag than the one of
    /// [`Self::account`], so that the two cookies of a browser do not name it alike.
    pub(crate) fn session_account(&self, issuer: &str, subject: &str) -> [u8; 16] {
        let length = (issuer.len() as u64).to_be_bytes();
        let parts = [&length[..], issuer.as_bytes(), subject.as_bytes()];
        let mut tag = [0; 16];
        tag.copy_from_slice(&self.key.value(SESSION_ACCOUNT, &parts)[..16]);
        tag
    }

    /// The value of the cookie of `session`.
    pub(crate) fn session(&self, session: &SessionCookie) -> String {
        let SessionCookie {
            id,
            ends_at,
            account,
            waits_with_tenants,
        } = session;
        let mark = [u8::from(*waits_with_tenants)];
        let said = [&id[..], &ends_at.to_be_bytes(), account, &mark].concat();
        let mac = self.session_mac(&said).sign();
        format!("{VERSION}{}", b64(&[&said, mac.as_ref()].concat()))
    }

    /// What the session cookie `value` says, when this server's key and settings made it. One of
    /// another length is not decoded.
    pub(crate) fn open_session(&self, value: &str) -> Option<SessionCookie> {
        if value.len() != SESSION_CHARS {
            return None;
        }
        let raw = URL_SAFE_NO_PAD.decode(value.strip_prefix(VERSION)?).ok()?;
        let (said, mac) = raw.split_first_chunk::<SESSION>()?;
        let ours = self.session_mac(said).sign();
        if !crate::routes::admin::constant_time_eq(ours.as_ref(), mac) {
            return None;
        }
        let (id, rest) = said.split_first_chunk::<32>()?;
        let (ends_at, rest) = rest.split_first_chunk::<8>()?;
        let (account, mark) = rest.split_first_chunk::<16>()?;
        Some(SessionCookie {
            id: *id,
            ends_at: i64::from_be_bytes(*ends_at),
            account: *account,
            waits_with_tenants: match mark {
                [0] => false,
                [1] => true,
                _ => return None,
            },
        })
    }

    /// The HMAC over what a session cookie says, which has one length, and the bound settings.
    fn session_mac(&self, said: &[u8]) -> hmac::Context {
        let mut mac = hmac::Context::with_key(&self.key.0);
        mac.update(SESSION_MAC);
        mac.update(&self.bound);
        mac.update(said);
        mac
    }

    /// The browser cookie of `account`, which signed in on `day` (days since 1970).
    pub(crate) fn browser(&self, account: Account, day: i64) -> String {
        let plain = [&day.to_be_bytes()[..], &account.to_bytes()].concat();
        self.seal(&BROWSER_SEAL, &plain).0
    }

    /// Whose browser cookie `value` is, and the day it was made on.
    pub(crate) fn known(&self, value: &str) -> Option<(Account, i64)> {
        let (plain, _) = self.unseal::<BROWSER>(&BROWSER_SEAL, value)?;
        let (day, account) = plain.split_first_chunk::<8>()?;
        let account = Account::from_bytes(account.try_into().ok()?)?;
        Some((account, i64::from_be_bytes(*day)))
    }

    /// `plain` as a cookie of the kind `seal`, under random bytes made here, and those.
    fn seal(&self, seal: &Seal, plain: &[u8]) -> (String, [u8; RANDOM]) {
        let random = random32();
        let mut sealed = Zeroizing::new(Vec::with_capacity(plain.len() + TAG));
        sealed.extend_from_slice(plain);
        let (key, nonce) = self.seal_key(seal, &random);
        key.seal_in_place_append_tag(nonce, aead::Aad::from(&self.bound), &mut *sealed)
            .expect("a cookie is shorter than the limit of AES-GCM");
        let value = [&random[..], &sealed[..]].concat();
        (format!("{VERSION}{}", b64(&value)), random)
    }

    /// The `N` bytes and the random bytes of a cookie of the kind `seal`.
    fn unseal<const N: usize>(
        &self,
        seal: &Seal,
        value: &str,
    ) -> Option<(Zeroizing<[u8; N]>, [u8; RANDOM])> {
        let raw = URL_SAFE_NO_PAD.decode(value.strip_prefix(VERSION)?).ok()?;
        if raw.len() != RANDOM + N + TAG {
            return None;
        }
        let (random, sealed) = raw.split_first_chunk::<RANDOM>()?;
        let mut buf = Zeroizing::new(sealed.to_vec());
        let (key, nonce) = self.seal_key(seal, random);
        let plain = key
            .open_in_place(nonce, aead::Aad::from(&self.bound), &mut buf)
            .ok()?;
        let mut out = Zeroizing::new([0; N]);
        out.copy_from_slice(plain);
        Some((out, *random))
    }

    /// The key and the nonce of a seal over these random bytes.
    fn seal_key(&self, seal: &Seal, random: &[u8; RANDOM]) -> (aead::LessSafeKey, aead::Nonce) {
        let key = self.key.value(seal.key, &[random]);
        let key = aead::UnboundKey::new(&aead::AES_256_GCM, &key[..])
            .expect("an AES-256 key has 32 bytes");
        let nonce = self.key.value(seal.nonce, &[random]);
        let mut first = [0u8; aead::NONCE_LEN];
        first.copy_from_slice(&nonce[..aead::NONCE_LEN]);
        (
            aead::LessSafeKey::new(key),
            aead::Nonce::assume_unique_for_key(first),
        )
    }

    fn values(&self, random: &[u8; RANDOM]) -> SignInValues {
        SignInValues {
            state: b64(&self.key.value(STATE, &[random])[..]),
            nonce: b64(&self.key.value(OIDC_NONCE, &[random])[..]),
            verifier: Zeroizing::new(b64(&self.key.value(VERIFIER, &[random])[..])),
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

    fn a_step_up() -> StepUpOf {
        StepUpOf {
            session: [9; 32],
            account: Account {
                tag: [7; 16],
                tenants_only: true,
            },
        }
    }

    /// A cookie gives back what it was made with, for a sign-in and a step-up alike, and both
    /// have one length.
    #[test]
    fn a_cookie_gives_back_its_sign_in() {
        let c = cookies();
        let plain = a_start();
        let up = SignInStart {
            step_up: Some(a_step_up()),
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
        assert_eq!(lengths, [165, 165]);
    }

    /// The cookie and the values of a sign-in are these for these bytes: with another label,
    /// order or encoding, a sign-in that one node started would end on a node of another build.
    /// The expected values were made with Python's `hmac` and `cryptography`.
    #[test]
    fn the_form_is_fixed() {
        let value = "v1.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9MT7saOJ9xHfyVKvE8raSfXiuiEhq6\
                     _6rNcZ8FZsCVHT5uSsLrYMURTA6oc69rC_VU5UIdMbK6tPUkUQ_iH2gjVo3kvwDRwDNLchGn5fSA7b\
                     wEz362YG2pWA";
        let (start, values) = cookies().open(value).expect("it opens");
        let up = SignInStart {
            step_up: Some(a_step_up()),
            ..a_start()
        };
        assert_eq!(start, up);
        assert_eq!(values.state, "WH5lNf7vVa4tbVpYc_vJiLcAyr5KjyGdFQPAY7YSuSk");
        assert_eq!(values.nonce, "jbOz5c9XB60kW6oVHCAHn5PasaI2Hyk5KVnB_lAfxm8");
        assert_eq!(
            *values.verifier,
            "YaY14mBRbZqz0T-zYkQBOuEEV07NrJlxjPRHb7GxwFQ"
        );
        let browser = "v1.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh_aixxzETWv4OnCI4jwxbkah8GA3H0l\
                       1SqysqvjUP6FB0CpyJBakm7-OA";
        let alice = cookies().account("https://idp.example", "alice", false);
        assert_eq!(hex::encode(alice.tag), "17d34f6479afb980ae45e4b1dd150427");
        assert_eq!(cookies().known(browser), Some((alice, 20_833)));
    }

    /// A browser cookie gives back its account and day, has one length, and is no login cookie,
    /// as a login cookie is no browser cookie. An account is of one issuer and one subject.
    #[test]
    fn a_browser_cookie_says_whose_it_is() {
        let c = cookies();
        let a = c.account("https://idp.example", "a", true);
        let value = c.browser(a, 20_000);
        assert_eq!(value.len(), 101);
        assert_eq!(c.known(&value), Some((a, 20_000)));
        assert_ne!(c.browser(a, 20_000), value);
        assert!(c.open(&value).is_none());
        assert!(c.known(&c.start(&a_start()).0).is_none());
        for (issuer, subject) in [
            ("https://idp.example", "b"),
            ("https://idp.exampl", "ea"),
            ("https://idp.examplea", ""),
        ] {
            assert_ne!(c.account(issuer, subject, true).tag, a.tag);
        }
        let other = SignInCookies::new(key(b"K"), "https://idp.example", "console", "back");
        assert_ne!(other.account("https://idp.example", "a", true).tag, a.tag);
        assert!(other.known(&value).is_none());
        let mut raw = URL_SAFE_NO_PAD.decode(&value[VERSION.len()..]).unwrap();
        for i in 0..raw.len() {
            raw[i] ^= 1;
            assert!(c.known(&format!("{VERSION}{}", b64(&raw))).is_none(), "{i}");
            raw[i] ^= 1;
        }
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
        assert_eq!(raw.len(), RANDOM + LOGIN + TAG);
        for i in 0..raw.len() {
            let mut other = raw.clone();
            other[i] ^= 1;
            assert!(
                c.open(&format!("{VERSION}{}", b64(&other))).is_none(),
                "{i}"
            );
        }
        for n in [0, RANDOM, raw.len() - 1] {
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
            let session = SessionCookie {
                id: [7; 32],
                ends_at: 1_800_000_000,
                account: [9; 16],
                waits_with_tenants: false,
            };
            assert!(ours.open_session(&other.session(&session)).is_none());
            assert!(ours.open_session(&ours.session(&session)).is_some());
        }
        assert!(of(b"k", "iss", "client", "back")
            .open(&ours.start(&a_start()).0)
            .is_some());
    }

    /// The session cookie says what it was made of, in one form: the value was worked out apart
    /// from this code. Another length, letter or alphabet is none, and so is one of another
    /// server or of another kind.
    #[test]
    fn a_session_cookie_has_one_form() {
        let c = cookies();
        let session = SessionCookie {
            id: std::array::from_fn(|i| u8::try_from(i).unwrap()),
            ends_at: 1_800_000_000,
            account: c.session_account("https://idp.example", "alice"),
            waits_with_tenants: true,
        };
        let value = c.session(&session);
        assert_eq!(value, "v1.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8AAAAAa0nSAGPmMrcclgtsy94BbjVceS4BHDUz1T3l_yVXW4YcUDEoTXcqOm0jLKTbxgzPlzZSTfI");
        assert_eq!(value.len(), SESSION_CHARS);
        assert_eq!(c.open_session(&value), Some(session));
        let of_platform = SessionCookie {
            waits_with_tenants: false,
            ..session
        };
        let other = "v1.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8AAAAAa0nSAGPmMrcclgtsy94BbjVceS4AqbFEk59Bsq6MeVfNSIKleUPu3EfQMM52QduwKiNW6ic";
        assert_eq!(c.session(&of_platform), other);
        assert_eq!(c.open_session(other), Some(of_platform));
        // No other value of the last byte, whoever signed it.
        for mark in 0..=u8::MAX {
            let mut said = URL_SAFE_NO_PAD.decode(&value[3..]).unwrap();
            said.truncate(SESSION);
            said[SESSION - 1] = mark;
            let mac = c.session_mac(&said).sign();
            let signed = format!("{VERSION}{}", b64(&[&said, mac.as_ref()].concat()));
            assert_eq!(c.open_session(&signed).is_some(), mark < 2, "{mark}");
        }
        for at in 0..value.len() {
            let mut other = value.clone().into_bytes();
            other[at] = if other[at] == b'A' { b'B' } else { b'A' };
            let other = String::from_utf8(other).unwrap();
            // Two bits of the last letter are no part of the value: only zeros are taken.
            assert_eq!(c.open_session(&other), None, "{at}");
        }
        for other in [
            format!("{value}="),
            format!("{value}A"),
            value[..value.len() - 1].to_owned(),
            value[3..].to_owned(),
            String::new(),
            c.start(&a_start()).0,
            c.browser(c.account("https://idp.example", "alice", false), 20_000),
        ] {
            assert_eq!(c.open_session(&other), None, "{other}");
        }
        assert!(c.open(&value).is_none() && c.known(&value).is_none());
        // Another tag than the one in the browser cookie, and another for each account.
        let tag = |issuer, subject| c.session_account(issuer, subject);
        assert_ne!(
            session.account,
            c.account("https://idp.example", "alice", false).tag
        );
        assert_ne!(tag("ab", "c"), tag("a", "bc"));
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
        let value = |k: &SignInKey| *k.value(STATE, &[&[1; 32]]);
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
