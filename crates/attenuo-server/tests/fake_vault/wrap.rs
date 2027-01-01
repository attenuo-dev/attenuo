//! The part of the fake Vault that holds `aes256-gcm96` keys, for the key wrapper
//! (`attenuo_kms::vault::VaultWrapper`): `keys`, `encrypt`, `decrypt`, `rewrap` and
//! `auth/token/lookup-self`, with real AES-256-GCM from `aws-lc-rs`.
//!
//! It answers as Vault 1.20 was seen to (docs/design/byok-plan.md, PR 9): the texts of its
//! errors, the ciphertext form `vault:v<n>:<base64 of nonce, ciphertext and tag>`, the
//! associated data checked by `decrypt`, and a `rewrap` that knows no associated data.
//!
//! What a refusal says is read from the source of `hashicorp/vault`: `vault/request_handling.go`
//! (`fetchACLTokenEntryAndEntity`, `CheckToken`, `handleRequest`) and
//! `sdk/logical/response_util.go` (`RespondError`) at v1.13.0 and v1.20.0. An answer has one
//! string in `errors`, and several causes are listed inside it.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

use aws_lc_rs::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde_json::{json, Value};
use tokio::sync::Semaphore;

/// What a request asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Op {
    ReadKey,
    Encrypt,
    Decrypt,
    Rewrap,
    LookupSelf,
}

/// How a request goes wrong before the fake looks at it.
#[derive(Debug, Clone)]
pub enum Fault {
    /// Close the connection without an answer.
    Drop,
    /// Wait, then answer as Vault does.
    Slow(Duration),
    /// Wait until the test gives this a permit, then answer as Vault does.
    Held(Arc<Semaphore>),
    /// Answer as a node of Vault that does not know the token.
    DeadToken,
    /// This status and Vault's error form with these texts.
    Errors(u16, Vec<String>),
    /// This status and body.
    Raw(u16, String),
    /// Answer `{"errors": [...]}` that repeats the request's body and token.
    Echo(u16),
}

/// Whether `lookup-self` and the keys accept the fake's token.
#[derive(Default)]
struct Rights {
    /// Keys the token's policy does not cover.
    denied_keys: HashSet<String>,
    /// The token's policy does not cover `lookup-self`.
    no_lookup: bool,
    /// The token's policy has `create` on `encrypt`, which makes a missing key.
    may_create: bool,
}

pub struct AeadKey {
    ty: String,
    versions: Vec<[u8; 32]>,
    min_decryption: u64,
    derived: bool,
    exportable: bool,
    plaintext_backup: bool,
    deletion_allowed: bool,
}

impl AeadKey {
    fn new() -> Self {
        Self {
            ty: "aes256-gcm96".into(),
            versions: vec![random()],
            min_decryption: 1,
            derived: false,
            exportable: false,
            plaintext_backup: false,
            deletion_allowed: false,
        }
    }

    fn cipher(&self, version: u64) -> LessSafeKey {
        let raw = &self.versions[usize::try_from(version - 1).unwrap()];
        LessSafeKey::new(UnboundKey::new(&AES_256_GCM, raw).unwrap())
    }

    fn seal(&self, version: u64, plain: &[u8], aad: &[u8]) -> String {
        let nonce: [u8; 12] = random();
        let mut buf = plain.to_vec();
        self.cipher(version)
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut buf,
            )
            .unwrap();
        let blob = [nonce.as_slice(), &buf].concat();
        format!("vault:v{version}:{}", STANDARD.encode(blob))
    }

    /// The plaintext of `text`, or the text of Vault's refusal.
    fn open(&self, text: &str, aad: &[u8]) -> Result<Vec<u8>, &'static str> {
        let rest = text
            .strip_prefix("vault:v")
            .ok_or("invalid ciphertext: no prefix")?;
        let (version, b64) = rest
            .split_once(':')
            .ok_or("invalid ciphertext: wrong number of fields")?;
        let version: u64 = version
            .parse()
            .map_err(|_| "invalid ciphertext: version number could not be decoded")?;
        if version > self.versions.len() as u64 {
            return Err("invalid ciphertext: version is too new");
        }
        if version < self.min_decryption {
            return Err("ciphertext or signature version is disallowed by policy (too old)");
        }
        let mut blob = STANDARD
            .decode(b64)
            .map_err(|_| "invalid ciphertext: could not decode base64")?;
        if blob.len() < 12 + 16 {
            return Err("invalid ciphertext length");
        }
        let nonce: [u8; 12] = blob[..12].try_into().unwrap();
        self.cipher(version)
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad),
                &mut blob[12..],
            )
            .map(|p| p.to_vec())
            .map_err(|_| "cipher: message authentication failed")
    }
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    SystemRandom::new().fill(&mut b).unwrap();
    b
}

/// The wrapping keys and what the tests set about them.
#[derive(Default)]
pub struct WrapState {
    keys: HashMap<String, AeadKey>,
    rights: Rights,
    /// Answers `associated_data` as a Vault before 1.13: not looked at.
    ignores_aad: Option<Ignores>,
    /// The `associated_data` of every request that had one, decoded.
    aads: Vec<(Op, Vec<u8>)>,
    /// Refuses a token it does not know in the words of a Vault before 1.17.
    old_words: bool,
    faults: HashMap<Op, VecDeque<Option<Fault>>>,
    calls: HashMap<Op, usize>,
    namespace: Option<String>,
}

/// How a Vault that does not know `associated_data` answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ignores {
    /// With the warning Vault 1.12 adds (`sdk/framework/backend.go`, `HandleRequest`).
    WithWarning,
    /// With nothing.
    Silently,
}

/// A refusal by policy, the same at v1.13.0 and v1.20.0: one cause in go-multierror's form.
fn denied() -> (u16, Value) {
    (
        403,
        json!({"errors": ["1 error occurred:\n\t* permission denied\n\n"]}),
    )
}

fn refused(text: &str) -> (u16, Value) {
    (400, json!({ "errors": [text] }))
}

/// The operation and key of a path under `mount`.
fn parse<'a>(mount: &str, path: &'a str) -> Option<(Op, &'a str)> {
    if path == "/v1/auth/token/lookup-self" {
        return Some((Op::LookupSelf, ""));
    }
    let rest = path.strip_prefix(&format!("/v1/{mount}/"))?;
    let (op, key) = rest.split_once('/')?;
    let op = match op {
        "keys" => Op::ReadKey,
        "encrypt" => Op::Encrypt,
        "decrypt" => Op::Decrypt,
        "rewrap" => Op::Rewrap,
        _ => return None,
    };
    Some((op, key))
}

impl WrapState {
    /// The refusal of a token that is not known. Before 1.17 the bare error; from 1.17 on two
    /// causes in go-multierror's form.
    pub fn dead_token(&self) -> (u16, Value) {
        let text = if self.old_words {
            "permission denied"
        } else {
            "2 errors occurred:\n\t* permission denied\n\t* invalid token\n\n"
        };
        (403, json!({ "errors": [text] }))
    }

    /// Count a request for a wrapping key and take the fault set for it. The signer's own
    /// key read is not one.
    pub fn arrived(
        &mut self,
        mount: &str,
        signer_key: &str,
        path: &str,
        namespace: Option<String>,
    ) -> Option<Fault> {
        let (op, key) = parse(mount, path)?;
        if op == Op::ReadKey && key == signer_key {
            return None;
        }
        self.namespace = namespace;
        *self.calls.entry(op).or_default() += 1;
        let list = self.faults.get_mut(&op)?;
        // The last fault stays until it is taken away.
        if list.len() > 1 {
            list.pop_front().flatten()
        } else {
            list.front().cloned().flatten()
        }
    }

    /// The answer to a request whose token is accepted; `None` for a path that is not one of
    /// this part's.
    pub fn answer(
        &mut self,
        mount: &str,
        method: &str,
        path: &str,
        token: &str,
        body: &[u8],
    ) -> Option<(u16, Value)> {
        let (op, name) = parse(mount, path)?;
        let wants = match op {
            Op::ReadKey | Op::LookupSelf => "GET",
            _ => "POST",
        };
        if method != wants {
            return Some((405, json!({"errors": ["unsupported operation"]})));
        }
        if op == Op::LookupSelf {
            return Some(if self.rights.no_lookup {
                denied()
            } else {
                (
                    200,
                    json!({"data": {"id": token, "policies": ["default"], "ttl": 3600}}),
                )
            });
        }
        if self.rights.denied_keys.contains(name) {
            return Some(denied());
        }
        if op == Op::Encrypt && !self.keys.contains_key(name) {
            // Vault asks for `create` on a key that is not there.
            if !self.rights.may_create {
                return Some(denied());
            }
            self.keys.insert(name.to_owned(), AeadKey::new());
        }
        let Some(key) = self.keys.get(name) else {
            return Some(match op {
                Op::ReadKey => (404, json!({"errors": []})),
                _ => refused("encryption key not found"),
            });
        };
        if op == Op::ReadKey {
            let versions: serde_json::Map<String, Value> = (key.min_decryption
                ..=key.versions.len() as u64)
                .map(|n| (n.to_string(), json!(1_767_225_600)))
                .collect();
            return Some((
                200,
                json!({"data": {
                    "name": name,
                    "type": key.ty,
                    "derived": key.derived,
                    "exportable": key.exportable,
                    "allow_plaintext_backup": key.plaintext_backup,
                    "deletion_allowed": key.deletion_allowed,
                    "latest_version": key.versions.len(),
                    "min_decryption_version": key.min_decryption,
                    "min_encryption_version": 0,
                    "keys": versions,
                }}),
            ));
        }
        let Ok(req) = serde_json::from_slice::<Value>(body) else {
            return Some(refused("error parsing JSON"));
        };
        let field = |name: &str| req[name].as_str().map(str::to_owned);
        let sent = field("associated_data").map(|b| STANDARD.decode(b).unwrap());
        if let Some(aad) = &sent {
            self.aads.push((op, aad.clone()));
        }
        let warnings = match (self.ignores_aad, &sent) {
            (Some(Ignores::WithWarning), Some(_)) => {
                json!(["Endpoint ignored these unrecognized parameters: [associated_data]"])
            }
            _ => Value::Null,
        };
        let aad = sent
            .filter(|_| self.ignores_aad.is_none() && op != Op::Rewrap)
            .unwrap_or_default();
        let latest = key.versions.len() as u64;
        Some(match op {
            Op::Encrypt => {
                let version = req["key_version"].as_u64().filter(|v| *v > 0);
                let version = version.unwrap_or(latest);
                if version > latest {
                    return Some(refused(
                        "requested version for encryption is higher than the latest key version",
                    ));
                }
                let plain = STANDARD.decode(field("plaintext").unwrap()).unwrap();
                (
                    200,
                    json!({"data": {
                        "ciphertext": key.seal(version, &plain, &aad),
                        "key_version": version,
                    }, "warnings": warnings}),
                )
            }
            Op::Decrypt => match key.open(&field("ciphertext").unwrap(), &aad) {
                Ok(plain) => (
                    200,
                    json!({"data": {"plaintext": STANDARD.encode(plain)}, "warnings": warnings}),
                ),
                Err(why) => refused(why),
            },
            _ => match key.open(&field("ciphertext").unwrap(), &aad) {
                Ok(plain) => (
                    200,
                    json!({"data": {
                        "ciphertext": key.seal(latest, &plain, &aad),
                        "key_version": latest,
                    }}),
                ),
                Err(why) => refused(why),
            },
        })
    }
}

/// What a test does to the wrapping keys, as an operator does in Vault.
impl super::FakeVault {
    fn wrapping<T>(&self, f: impl FnOnce(&mut WrapState) -> T) -> T {
        f(&mut self.state.lock().unwrap().wrap)
    }

    fn wrap_key<T>(&self, name: &str, f: impl FnOnce(&mut AeadKey) -> T) -> T {
        self.wrapping(|w| f(w.keys.get_mut(name).expect("a wrapping key")))
    }

    /// `vault write -f <mount>/keys/<name>`; a key of that name before is gone.
    pub fn make_wrap_key(&self, name: &str) {
        self.wrapping(|w| w.keys.insert(name.to_owned(), AeadKey::new()));
    }

    /// Rotate the key. Returns the new latest version.
    pub fn rotate_wrap_key(&self, name: &str) -> u64 {
        self.wrap_key(name, |k| {
            k.versions.push(random());
            k.versions.len() as u64
        })
    }

    /// Raise `min_decryption_version`, which disables the versions below it.
    pub fn disable_wrap_versions_below(&self, name: &str, min: u64) {
        self.wrap_key(name, |k| k.min_decryption = min);
    }

    /// Set `deletion_allowed` and delete the key.
    pub fn delete_wrap_key(&self, name: &str) {
        self.wrap_key(name, |k| k.deletion_allowed = true);
        self.wrapping(|w| w.keys.remove(name));
    }

    /// Delete the key, and give it for [`Self::put_wrap_key`].
    pub fn take_wrap_key(&self, name: &str) -> AeadKey {
        self.wrapping(|w| w.keys.remove(name).expect("a wrapping key"))
    }

    /// The key that [`Self::take_wrap_key`] gave is back, as from a backup of Vault.
    pub fn put_wrap_key(&self, name: &str, key: AeadKey) {
        self.wrapping(|w| w.keys.insert(name.to_owned(), key));
    }

    /// Whether there is a wrapping key `name`.
    pub fn has_wrap_key(&self, name: &str) -> bool {
        self.wrapping(|w| w.keys.contains_key(name))
    }

    pub fn set_wrap_key_type(&self, name: &str, ty: &str) {
        self.wrap_key(name, |k| k.ty = ty.to_owned());
    }

    pub fn set_wrap_key_derived(&self, name: &str) {
        self.wrap_key(name, |k| k.derived = true);
    }

    pub fn set_wrap_key_exportable(&self, name: &str) {
        self.wrap_key(name, |k| k.exportable = true);
    }

    /// Undo [`Self::set_wrap_key_exportable`], which no Vault does.
    pub fn set_wrap_key_kept(&self, name: &str) {
        self.wrap_key(name, |k| k.exportable = false);
    }

    pub fn set_wrap_key_plaintext_backup(&self, name: &str) {
        self.wrap_key(name, |k| k.plaintext_backup = true);
    }

    pub fn allow_wrap_key_deletion(&self, name: &str) {
        self.wrap_key(name, |k| k.deletion_allowed = true);
    }

    /// Take the key `name` out of the token's policy, or put it back.
    pub fn deny_wrap_key(&self, name: &str, denied: bool) {
        self.wrapping(|w| {
            if denied {
                w.rights.denied_keys.insert(name.to_owned());
            } else {
                w.rights.denied_keys.remove(name);
            }
        });
    }

    /// Take `lookup-self` out of the token's policy.
    pub fn deny_lookup_self(&self) {
        self.wrapping(|w| w.rights.no_lookup = true);
    }

    /// Give the token's policy `create` on `encrypt`.
    pub fn let_encrypt_create(&self) {
        self.wrapping(|w| w.rights.may_create = true);
    }

    /// Behave as a Vault before 1.13, which does not know `associated_data`.
    pub fn ignore_associated_data(&self, how: Ignores) {
        self.wrapping(|w| w.ignores_aad = Some(how));
    }

    /// The associated data of every request for `op` that had one, as the bytes Vault binds.
    pub fn associated_data(&self, op: Op) -> Vec<Vec<u8>> {
        self.wrapping(|w| {
            let of_op = w.aads.iter().filter(|(o, _)| *o == op);
            of_op.map(|(_, aad)| aad.clone()).collect()
        })
    }

    /// Refuse a token that is not known in the words of a Vault before 1.17.
    pub fn use_old_words(&self) {
        self.wrapping(|w| w.old_words = true);
    }

    /// Make every request for `op` go wrong so from now on (`None` to stop).
    pub fn set_fault(&self, op: Op, fault: Option<Fault>) {
        self.set_faults(op, vec![fault]);
    }

    /// Make the next requests for `op` go wrong so, in order; the last one goes on.
    pub fn set_faults(&self, op: Op, faults: Vec<Option<Fault>>) {
        self.wrapping(|w| w.faults.insert(op, faults.into()));
    }

    /// Requests received for `op`, answered or not.
    pub fn calls(&self, op: Op) -> usize {
        self.wrapping(|w| w.calls.get(&op).copied().unwrap_or(0))
    }

    /// The namespace of the last request for a wrapping key.
    pub fn namespace(&self) -> Option<String> {
        self.wrapping(|w| w.namespace.clone())
    }
}
