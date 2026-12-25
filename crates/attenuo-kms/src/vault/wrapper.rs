//! The `vault` backend: a KEK that is a Transit key of type `aes256-gcm96` and never leaves
//! Vault.
//!
//! - **Wrap**: read the key (`GET keys/<key>`: its type, that it is not derived and cannot be
//!   taken out of Vault, its latest version), then `POST encrypt/<key>` with that version and
//!   the wrap context as associated data. The read comes first also because an `encrypt` to a
//!   key that does not exist makes one, if the token's policy lets it.
//! - **Unwrap**: `POST decrypt/<key>` with the stored text and the same associated data.
//! - **Rewrap**: an unwrap and a wrap. Vault's own `rewrap` uses no associated data, so it
//!   refuses every key wrapped here; the key is in this process's memory for a moment, in
//!   buffers that are zeroed.
//!
//! What is stored is Vault's text as it is, `vault:v<n>:<base64>`, and `n` as the KEK version.
//!
//! **Which failure withdraws keys.** Only an answer in Vault's own form that says so about this
//! key. After a `403`, which Vault gives for a dead token and for a refused key alike, the
//! token file is read again, then `auth/token/lookup-self` is asked with the token that was
//! refused: refused too, it is the credential; answered, the request is made once more, and a
//! second `403` means the key, unless one of the two said that the token is not valid. Vault
//! says so from 1.17 on; before, in a cluster whose nodes disagree about a token for a moment, a
//! dead token can be taken for a refused key. Anything else, an unanswered `lookup-self`
//! included, says that Vault could not be used.

use std::fmt;
use std::future::Future;
use std::path::{Path as FilePath, PathBuf};
use std::sync::mpsc::{sync_channel, RecvTimeoutError};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aws_lc_rs::rand::{SecureRandom as _, SystemRandom};
use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;
use serde::Deserialize;
use subtle::ConstantTimeEq as _;
use zeroize::Zeroizing;

use super::client::{
    check_key, check_token, Answer, Call, ClientError, ClientErrorKind, Path, TokenInUse,
    TokenReader, TokenRefresh, VaultClient, VaultClientConfig, VaultConfigError, MAX_TOKEN_BYTES,
};
use crate::blocking::blocking;
use crate::file::{read_checked, Unread};
use crate::wrapper::{
    KeyPurpose, KeyWrapper, WrapContext, WrapError, WrapErrorKind, Wrapped, KEY_LEN,
};

/// The backend's name, also bound in the associated data.
const BACKEND: &str = "vault";

/// The Transit key type this backend uses.
const KEY_TYPE: &str = "aes256-gcm96";

/// How often one request is made when Vault cannot be reached or answers 5xx.
const TRIES: u32 = 2;

/// The time between two tries.
const RETRY_AFTER: Duration = Duration::from_millis(50);

/// The longest a refused call waits for the token file to be read again ([`reread_wait`]).
const REREAD_WAIT: Duration = Duration::from_secs(1);

/// The base64 text of 32 bytes, with padding.
const KEY_TEXT_LEN: usize = 44;

/// The base64 text of a 12-byte nonce, 32 encrypted bytes and a 16-byte tag.
const BLOB_TEXT_LEN: usize = 80;

/// The key id of the key [`VaultWrapper::check`] wraps, and one it was not wrapped for.
const CHECK_IDS: [&str; 2] = ["start-check", "start-check-other"];

/// How to reach the Transit mount that holds KEKs.
pub struct VaultSettings<'a> {
    /// The config section, for messages: `[encryption.vault]`.
    pub section: &'a str,
    /// The Vault server: scheme, host and port. `https://`, or `http://` to a loopback
    /// address written as one.
    pub address: &'a str,
    /// The Transit mount's path.
    pub mount: &'a str,
    /// The Vault namespace.
    pub namespace: Option<&'a str>,
    /// The file that holds the token. It is held to the rules of a key file (its owner and
    /// mode), and read again when Vault refuses the token.
    pub token_path: &'a FilePath,
    /// The only certificate authorities to trust; `None` for the built-in ones.
    pub roots: Option<Vec<reqwest::Certificate>>,
    /// The longest a connection takes to open. A call ends at its own deadline.
    pub timeout: Duration,
}

/// A Transit mount's connection and the thread its calls run on, shared by every
/// [`VaultWrapper`] of the mount, so that many tenants' keys need one token, one pool of
/// connections and one thread.
pub struct VaultConnection {
    client: Arc<VaultClient>,
    mount: String,
    /// `<namespace>:` or nothing, for [`KeyWrapper::key_ref`].
    namespace: String,
    runtime: tokio::runtime::Handle,
    /// Dropped with the connection, which ends the thread.
    _stop: tokio::sync::oneshot::Sender<()>,
}

impl fmt::Debug for VaultConnection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultConnection")
            .field("client", &self.client)
            .finish_non_exhaustive()
    }
}

/// The token in the file at `path`, under the rules of a key file; or why not, and whether the
/// file is only missing or could not be read now ([`VaultConfigError::is_token_unread`]).
fn read_token_file(path: &FilePath) -> Result<Zeroizing<String>, (String, bool)> {
    let at = path.display();
    let max = u64::try_from(MAX_TOKEN_BYTES + 2).unwrap_or(u64::MAX);
    let bytes = read_checked(path, max).map_err(|e| match e {
        Unread::Missing(why) => (
            format!("token_path {at}: the file does not exist ({why})"),
            true,
        ),
        Unread::Refused(why) => (format!("token_path {at}: {why}"), false),
        Unread::Io(why) => (
            format!("token_path {at}: cannot read the file ({why})"),
            true,
        ),
    })?;
    let text = std::str::from_utf8(&bytes).map_err(|_| {
        (
            format!("token_path {at}: the file is not UTF-8 text"),
            false,
        )
    })?;
    Ok(Zeroizing::new(text.to_owned()))
}

impl VaultConnection {
    /// The connection of `s`: read the token and start the thread. Nothing is sent.
    ///
    /// # Errors
    ///
    /// A [`VaultConfigError`] for a setting [`VaultClient::new`] refuses, a token file that is
    /// missing, breaks a file rule or holds no token, and a thread that cannot be started. It
    /// holds no token.
    pub fn open(s: VaultSettings<'_>) -> Result<Arc<Self>, VaultConfigError> {
        let path: PathBuf = s.token_path.to_owned();
        Self::start(
            s,
            Box::new(move || read_token_file(&path).map_err(|(why, _)| why)),
        )
    }

    /// [`VaultConnection::open`], with `read_again` in the place of the token file when Vault
    /// refuses the token. Tests only.
    ///
    /// # Errors
    ///
    /// As [`VaultConnection::open`].
    #[cfg(feature = "testing")]
    pub fn open_reading_with(
        s: VaultSettings<'_>,
        read_again: TokenReader,
    ) -> Result<Arc<Self>, VaultConfigError> {
        Self::start(s, read_again)
    }

    fn start(s: VaultSettings<'_>, read_again: TokenReader) -> Result<Arc<Self>, VaultConfigError> {
        let at = s.section;
        let raw = read_token_file(s.token_path).map_err(|(why, unread)| {
            let text = format!("{at} {why}");
            if unread {
                VaultConfigError::token_unread(text)
            } else {
                VaultConfigError::new(text)
            }
        })?;
        let token = check_token(at, &raw)?;
        let client = VaultClient::new(VaultClientConfig {
            section: at,
            carries: "every key it wraps",
            address: s.address,
            mount: s.mount,
            namespace: s.namespace,
            timeout: s.timeout,
            roots: s.roots,
            token,
            read_again: Some(read_again),
        })?;
        let no_thread =
            |e: std::io::Error| VaultConfigError::new(format!("{at}: starting its thread: {e}"));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(no_thread)?;
        let handle = runtime.handle().clone();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        std::thread::Builder::new()
            .name("attenuo-vault-kek".into())
            .spawn(move || {
                let _ = runtime.block_on(stopped);
                // Not waiting for a name lookup that hangs.
                runtime.shutdown_background();
            })
            .map_err(no_thread)?;
        Ok(Arc::new(Self {
            client: Arc::new(client),
            mount: s.mount.to_owned(),
            namespace: s.namespace.map(|n| format!("{n}:")).unwrap_or_default(),
            runtime: handle,
            _stop: stop,
        }))
    }

    /// Run `fut` on the connection's thread and wait for it until `by`.
    fn run<T: Send + 'static>(
        &self,
        by: Instant,
        fut: impl Future<Output = Result<T, WrapError>> + Send + 'static,
    ) -> Result<T, WrapError> {
        let left = by.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(too_late());
        }
        let (done, result) = sync_channel(1);
        self.runtime.spawn(async move {
            let out = tokio::time::timeout_at(by.into(), fut)
                .await
                .unwrap_or_else(|_| Err(too_late()));
            let _ = done.send(out);
        });
        match blocking(|| result.recv_timeout(left)) {
            Ok(out) => out,
            Err(RecvTimeoutError::Timeout) => Err(too_late()),
            Err(RecvTimeoutError::Disconnected) => Err(WrapError::new(
                WrapErrorKind::Unavailable,
                "the call to Vault ended without an answer",
            )),
        }
    }
}

fn too_late() -> WrapError {
    WrapError::new(
        WrapErrorKind::Timeout,
        "Vault did not answer before the deadline",
    )
}

/// What [`VaultWrapper::check`] found out about the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct VaultKeyState {
    /// The key's latest version, which new keys are wrapped under.
    pub latest_version: u32,
    /// Whether the key can be deleted now. Destroying it, which shreds what it wraps, needs
    /// this set in Vault first; left unset it guards against a deletion by mistake.
    pub deletion_allowed: bool,
}

/// Why [`VaultWrapper::check`] failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum VaultCheckError {
    /// Vault answered, and the key, the token's policy or the server is not one to use. It
    /// stays so until an operator changes it.
    #[error("the Vault key {key_ref} cannot be used: {why}")]
    Unsuitable {
        /// The key ([`KeyWrapper::key_ref`]).
        key_ref: String,
        /// What is wrong and what to do.
        why: String,
    },
    /// A call failed.
    #[error(transparent)]
    Failed(#[from] WrapError),
}

/// The `vault` backend ([module documentation](crate::vault)).
#[derive(Clone)]
pub struct VaultWrapper {
    connection: Arc<VaultConnection>,
    key: Arc<Key>,
}

impl fmt::Debug for VaultWrapper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VaultWrapper")
            .field("key_ref", &self.key.key_ref)
            .finish_non_exhaustive()
    }
}

/// One Transit key: what the calls on the connection's thread need.
struct Key {
    client: Arc<VaultClient>,
    name: String,
    key_ref: String,
}

impl VaultWrapper {
    /// The wrapper whose KEK is the key `key` of `connection`'s mount. Nothing is sent: a
    /// server asks [`VaultWrapper::check`] before it relies on the key.
    ///
    /// # Errors
    ///
    /// As [`check_key`], naming `section`.
    pub fn new(
        connection: &Arc<VaultConnection>,
        section: &str,
        key: &str,
    ) -> Result<Self, VaultConfigError> {
        check_key(section, key)?;
        Ok(Self {
            key: Arc::new(Key {
                client: Arc::clone(&connection.client),
                name: key.to_owned(),
                key_ref: format!("{}{}/{key}", connection.namespace, connection.mount),
            }),
            connection: Arc::clone(connection),
        })
    }

    /// Have Vault encrypt `key` for `ctx`.
    fn seal(
        &self,
        key: &[u8; KEY_LEN],
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Sealed, WrapError> {
        let mut dek = Box::new(Zeroizing::new([0u8; KEY_LEN]));
        dek.copy_from_slice(key);
        let ctx = ctx.clone();
        self.run(deadline, |kek| async move {
            kek.seal(&dek, &ctx, deadline).await
        })
    }

    fn run<T: Send + 'static, F>(
        &self,
        by: Instant,
        f: impl FnOnce(Arc<Key>) -> F,
    ) -> Result<T, WrapError>
    where
        F: Future<Output = Result<T, WrapError>> + Send + 'static,
    {
        self.connection.run(by, f(Arc::clone(&self.key)))
    }

    /// The check a server makes at start: the key is of type `aes256-gcm96`, not derived and
    /// cannot be taken out of Vault (neither exportable nor open to a plaintext backup); the
    /// token may ask `auth/token/lookup-self`, without which a refused key looks like a
    /// refused token; and a new key wraps, unwraps, and does not unwrap for another context.
    /// The last is refused of a Vault that ignores associated data (before 1.13), whether it
    /// says so in its answer or not.
    ///
    /// # Errors
    ///
    /// [`VaultCheckError::Unsuitable`] when one of these does not hold;
    /// [`VaultCheckError::Failed`] when Vault could not be asked, or refuses the token or the
    /// key.
    pub fn check(&self, deadline: Instant) -> Result<VaultKeyState, VaultCheckError> {
        let unsuitable = |why: String| VaultCheckError::Unsuitable {
            key_ref: self.key.key_ref.clone(),
            why,
        };
        let state = match self.run(deadline, |key| async move { key.read(deadline).await })? {
            KeyState::Usable(state) => state,
            KeyState::Unsuitable(why) => return Err(unsuitable(why.into())),
        };
        let may_look_up = self.run(deadline, |key| async move {
            match key.look_up(&key.client.token(), deadline).await {
                Ok(()) => Ok(true),
                Err(e) if e.kind() == WrapErrorKind::CredentialRefused => Ok(false),
                Err(e) => Err(e),
            }
        })?;
        if !may_look_up {
            return Err(unsuitable(
                "the token works, but its policy does not let it read \
                 auth/token/lookup-self (Vault's `default` policy does), so a refused key \
                 could not be told from a refused token"
                    .into(),
            ));
        }
        let [mine, other] = CHECK_IDS
            .map(|id| WrapContext::new("platform", id, KeyPurpose::Dek).expect("a valid context"));
        let mut fresh = Zeroizing::new([0u8; KEY_LEN]);
        SystemRandom::new().fill(&mut fresh[..]).map_err(|_| {
            WrapError::new(
                WrapErrorKind::Unavailable,
                "the system random source failed",
            )
        })?;
        let wrapped = match self.seal(&fresh, &mine, deadline)? {
            Sealed::Bound(wrapped) => wrapped,
            Sealed::Unbound => return Err(unsuitable(NOT_BOUND.into())),
        };
        let back = self.unwrap(&wrapped, &mine, deadline)?;
        if !bool::from(back[..].ct_eq(&fresh[..])) {
            return Err(unsuitable(
                "Vault gave another key back than the one it wrapped".into(),
            ));
        }
        match self.unwrap(&wrapped, &other, deadline) {
            Err(e) if e.kind() == WrapErrorKind::UnwrapRefused => Ok(state),
            Err(e) => Err(e.into()),
            Ok(_) => Err(unsuitable(
                "Vault unwraps a key for another context than it was wrapped for: it ignores \
                 `associated_data`, which Transit takes from Vault 1.13 on"
                    .into(),
            )),
        }
    }
}

impl KeyWrapper for VaultWrapper {
    fn backend(&self) -> &'static str {
        BACKEND
    }

    /// `<mount>/<key>`, with `<namespace>:` before it when there is one.
    fn key_ref(&self) -> &str {
        &self.key.key_ref
    }

    fn wrap(
        &self,
        key: &[u8; KEY_LEN],
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Wrapped, WrapError> {
        self.seal(key, ctx, deadline)?.bound(&self.key)
    }

    fn unwrap(
        &self,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, WrapError> {
        let (wrapped, ctx) = (wrapped.clone(), ctx.clone());
        // Boxed, so that what crosses the threads is a pointer and no copy stays behind.
        let key = self.run(deadline, |kek| async move {
            kek.unwrap(&wrapped, &ctx, deadline).await
        })?;
        Ok(Zeroizing::new(**key))
    }

    /// Unwrap, then wrap under the latest version: Vault's own `rewrap` takes no associated
    /// data. The key is in this process's memory while both are made.
    fn rewrap(
        &self,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Wrapped, WrapError> {
        let (wrapped, ctx) = (wrapped.clone(), ctx.clone());
        self.run(deadline, |kek| async move {
            let key = kek.unwrap(&wrapped, &ctx, deadline).await?;
            kek.seal(&key, &ctx, deadline).await?.bound(&kek)
        })
    }
}

/// What a key read says.
enum KeyState {
    Usable(VaultKeyState),
    Unsuitable(&'static str),
}

/// What an `encrypt` gave.
enum Sealed {
    Bound(Wrapped),
    /// Vault said that it did not look at the associated data, so the key is bound to nothing.
    Unbound,
}

impl Sealed {
    /// The wrapped key, if it may be stored.
    fn bound(self, kek: &Key) -> Result<Wrapped, WrapError> {
        match self {
            Self::Bound(wrapped) => Ok(wrapped),
            Self::Unbound => Err(kek.bad(NOT_BOUND)),
        }
    }
}

/// Why a key that Vault did not bind is not used.
const NOT_BOUND: &str = "Vault answered that it ignored `associated_data`, which Transit takes \
     from Vault 1.13 on, so the wrapped key is not bound to its tenant and id; it is not used";

/// Why a key that Vault gave back without a look at its binding is not used.
const NOT_CHECKED: &str = "Vault answered that it ignored `associated_data`, which Transit takes \
     from Vault 1.13 on, so it did not check which tenant and id the key was wrapped for; the \
     key is not used";

/// Whether the `warnings` of an answer say that `associated_data` was not looked at. Vault names
/// a parameter it does not know in a warning and goes on without it. The start check refuses
/// such a Vault; one that says so later took its place since.
fn ignored_the_binding(warnings: &serde_json::Value) -> bool {
    warnings.to_string().contains("associated_data")
}

/// A request body: its JSON and where the one value in it that must not be repeated is.
struct Body {
    json: Zeroizing<Vec<u8>>,
    secret: std::ops::Range<usize>,
}

impl Body {
    /// `{"<name>":"<value>","associated_data":"<base64 of aad>"<rest>}`. Built by hand, in one
    /// buffer that is zeroed: `value` is written by `write`, and holds only characters that
    /// JSON does not escape, as `rest` does.
    fn new(name: &str, len: usize, write: impl FnOnce(&mut [u8]), aad: &[u8], rest: &str) -> Self {
        let aad = STANDARD.encode(aad);
        let head = format!("{{\"{name}\":\"");
        let tail = format!("\",\"associated_data\":\"{aad}\"{rest}}}");
        let mut json = Zeroizing::new(Vec::with_capacity(head.len() + len + tail.len()));
        json.extend_from_slice(head.as_bytes());
        let value = json.len()..json.len() + len;
        json.resize(value.end, 0);
        write(&mut json[value.clone()]);
        // Of a wrapped key, the part after `vault:v<n>:`.
        let secret = value.end - len.min(BLOB_TEXT_LEN)..value.end;
        json.extend_from_slice(tail.as_bytes());
        Self { json, secret }
    }

    fn secret(&self) -> &str {
        std::str::from_utf8(&self.json[self.secret.clone()]).unwrap_or_default()
    }
}

/// The base64 part of `vault:v<version>:<base64>`, if it is one of 60 bytes (a nonce, 32
/// encrypted bytes and a tag), and `text` nothing else.
fn wrapped_text(text: &str, version: u32) -> Option<&str> {
    let b64 = text.strip_prefix(&format!("vault:v{version}:"))?;
    let raw = (b64.len() == BLOB_TEXT_LEN)
        .then(|| STANDARD.decode(b64).ok())
        .flatten()?;
    (raw.len() == 60).then_some(b64)
}

#[derive(Deserialize)]
struct Data<T> {
    data: T,
    /// Vault's `warnings`, a list of strings or `null`. In any form: only a name is looked for.
    #[serde(default)]
    warnings: serde_json::Value,
}

#[derive(Deserialize)]
struct KeyAnswer {
    #[serde(rename = "type")]
    ty: String,
    derived: bool,
    exportable: bool,
    #[serde(default)]
    allow_plaintext_backup: bool,
    #[serde(default)]
    deletion_allowed: bool,
    latest_version: u32,
}

#[derive(Deserialize)]
struct Encrypted {
    ciphertext: String,
}

/// The text is borrowed from the answer's buffer, which is zeroed; base64 needs no escape, so
/// a text that is not borrowable is not one.
#[derive(Deserialize)]
struct Decrypted<'a> {
    #[serde(borrow)]
    plaintext: &'a str,
}

/// The `id` is the token itself, so it is borrowed too.
#[derive(Deserialize)]
struct LookedUp<'a> {
    #[serde(borrow)]
    id: &'a str,
}

impl Key {
    fn error(&self, kind: WrapErrorKind, why: impl fmt::Display) -> WrapError {
        WrapError::new(kind, format!("the Vault key {}: {why}", self.key_ref))
    }

    fn bad(&self, why: &str) -> WrapError {
        self.error(WrapErrorKind::BadResponse, why)
    }

    /// Read the key and hold it to the rules of a KEK.
    async fn read(&self, by: Instant) -> Result<KeyState, WrapError> {
        let answer = self.ask("keys", None, by).await?;
        let Data { data: key, .. }: Data<KeyAnswer> = serde_json::from_slice(answer.bytes())
            .map_err(|_| self.bad("the answer does not describe a Transit key"))?;
        Ok(if key.ty != KEY_TYPE {
            KeyState::Unsuitable("it is not of type aes256-gcm96")
        } else if key.derived {
            KeyState::Unsuitable("it is derived; make one with derived=false")
        } else if key.exportable {
            KeyState::Unsuitable(
                "it is exportable, so it can be read out of Vault, and Vault does not let that \
                 be taken back; make a new key",
            )
        } else if key.allow_plaintext_backup {
            KeyState::Unsuitable(
                "it allows a plaintext backup, so it can be read out of Vault, and Vault does \
                 not let that be taken back; make a new key",
            )
        } else if key.latest_version == 0 {
            return Err(self.bad("the key has no version"));
        } else {
            KeyState::Usable(VaultKeyState {
                latest_version: key.latest_version,
                deletion_allowed: key.deletion_allowed,
            })
        })
    }

    async fn seal(
        &self,
        dek: &[u8; KEY_LEN],
        ctx: &WrapContext,
        by: Instant,
    ) -> Result<Sealed, WrapError> {
        let version = match self.read(by).await? {
            KeyState::Usable(state) => state.latest_version,
            // As a key file that others can read.
            KeyState::Unsuitable(why) => return Err(self.error(WrapErrorKind::KeyDenied, why)),
        };
        let body = Body::new(
            "plaintext",
            KEY_TEXT_LEN,
            |out| {
                STANDARD
                    .encode_slice(dek, out)
                    .expect("44 characters for 32 bytes");
            },
            &ctx.associated_data(BACKEND, version),
            &format!(",\"key_version\":{version}"),
        );
        let answer = self.ask("encrypt", Some(&body), by).await?;
        let Data { data, warnings }: Data<Encrypted> = serde_json::from_slice(answer.bytes())
            .map_err(|_| self.bad("the answer has no `data.ciphertext`"))?;
        if ignored_the_binding(&warnings) {
            return Ok(Sealed::Unbound);
        }
        if wrapped_text(&data.ciphertext, version).is_none() {
            return Err(self.bad(&format!(
                "what it answered is not a 32-byte key wrapped under version {version} \
                 (`vault:v{version}:<base64>`)"
            )));
        }
        Ok(Sealed::Bound(Wrapped::new(
            version,
            data.ciphertext.into_bytes(),
        )))
    }

    async fn unwrap(
        &self,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        by: Instant,
    ) -> Result<Box<Zeroizing<[u8; KEY_LEN]>>, WrapError> {
        let version = wrapped.kek_version();
        // Checked before anything is sent, so the text is safe to put in JSON and the version
        // in the associated data is the one the text names.
        let text = std::str::from_utf8(wrapped.as_bytes())
            .ok()
            .filter(|t| wrapped_text(t, version).is_some())
            .ok_or_else(|| {
                self.error(
                    WrapErrorKind::UnwrapRefused,
                    format!(
                        "the stored bytes are not a key it wrapped under version {version} \
                         (`vault:v{version}:<base64>`)"
                    ),
                )
            })?;
        let body = Body::new(
            "ciphertext",
            text.len(),
            |out| out.copy_from_slice(text.as_bytes()),
            &ctx.associated_data(BACKEND, version),
            "",
        );
        let answer = self.ask("decrypt", Some(&body), by).await?;
        let not_a_key = || self.bad("what it answered is not a key of 32 bytes in base64");
        let Data { data, warnings }: Data<Decrypted<'_>> =
            serde_json::from_slice(answer.bytes()).map_err(|_| not_a_key())?;
        if ignored_the_binding(&warnings) {
            return Err(self.bad(NOT_CHECKED));
        }
        if data.plaintext.len() != KEY_TEXT_LEN {
            return Err(not_a_key());
        }
        // Room for what 44 characters can hold at most.
        let mut raw = Zeroizing::new([0u8; 33]);
        let n = STANDARD
            .decode_slice(data.plaintext, &mut raw[..])
            .map_err(|_| not_a_key())?;
        if n != KEY_LEN {
            return Err(not_a_key());
        }
        let mut key = Box::new(Zeroizing::new([0u8; KEY_LEN]));
        key.copy_from_slice(&raw[..KEY_LEN]);
        Ok(key)
    }

    /// `GET <op>/<key>`, or `POST` with `body`, and place every failure in its class.
    async fn ask(&self, op: &str, body: Option<&Body>, by: Instant) -> Result<Answer, WrapError> {
        let mut token = self.client.token();
        let refused = match self.try_ask(op, body, &token, by).await {
            Err(e) if e.kind() == ClientErrorKind::Denied => e,
            other => return other.map_err(|e| self.place(op, &e)),
        };
        // The token may have been replaced since: by another call already, or in its file.
        let refused = if self.reread(&token, by).await {
            token = self.client.token();
            match self.try_ask(op, body, &token, by).await {
                Err(e) if e.kind() == ClientErrorKind::Denied => e,
                other => return other.map_err(|e| self.place(op, &e)),
            }
        } else {
            refused
        };
        self.look_up(&token, by).await?;
        // The token works. A key-class error withdraws keys, so it takes a refusal after that
        // answer, in Vault's own words.
        match self.try_ask(op, body, &token, by).await {
            Ok(answer) => Ok(answer),
            Err(e) if e.kind() == ClientErrorKind::Denied => {
                let (kind, note) = if [&refused, &e].into_iter().any(denies_the_token) {
                    // One node of Vault knows the token and another does not (it was revoked
                    // or made a moment ago). That is about the credential, whoever asks next.
                    (
                        WrapErrorKind::CredentialRefused,
                        "Vault called the token invalid, and knew it when asked about it",
                    )
                } else if denies(&refused) && denies(&e) {
                    (WrapErrorKind::KeyDenied, "the token itself is accepted")
                } else {
                    (WrapErrorKind::BadResponse, "the token itself is accepted")
                };
                Err(self.error(kind, format!("{op}: {} ({note})", e.detail())))
            }
            Err(e) => Err(self.place(op, &e)),
        }
    }

    /// One request, made again once when Vault cannot be reached or answers 5xx.
    async fn try_ask(
        &self,
        op: &str,
        body: Option<&Body>,
        token: &TokenInUse,
        by: Instant,
    ) -> Result<Answer, ClientError> {
        let path = format!("{op}/{}", self.name);
        let mut tries = 1;
        loop {
            let result = self
                .client
                .call(Call {
                    path: Path::Mount(&path),
                    body: body.map(|b| b.json.clone()),
                    token,
                    by,
                })
                .await
                .map_err(|e| e.without(&[body.map(Body::secret).unwrap_or_default()]));
            match result {
                Err(e) if tries < TRIES && worth_another_try(&e) => {
                    tries += 1;
                    tokio::time::sleep(RETRY_AFTER).await;
                }
                result => return result,
            }
        }
    }

    /// Whether requests now use another token than `used`, which was refused, after its file is
    /// read again if they did not yet. The wait for the file is short ([`REREAD_WAIT`]): the
    /// file may be on a filesystem that hangs, and Vault can still say whether it is the token
    /// or the key that it refuses.
    async fn reread(&self, used: &TokenInUse, by: Instant) -> bool {
        let now = Instant::now();
        let wait = reread_wait(by.saturating_duration_since(now));
        match self.client.refresh_token_in_task(used, now + wait).await {
            TokenRefresh::New => {
                tracing::info!(key_ref = %self.key_ref, "read a new Vault token from its file");
            }
            TokenRefresh::Failed(why) => {
                tracing::warn!(
                    key_ref = %self.key_ref,
                    error = %why,
                    "the Vault token was refused and its file cannot be read again"
                );
            }
            TokenRefresh::NotAToken => {
                tracing::warn!(
                    key_ref = %self.key_ref,
                    "the Vault token was refused and its file, read again, does not hold a \
                     token (one line of printable ASCII with no space); the old one is kept"
                );
            }
            TokenRefresh::StillReading => {
                tracing::warn!(
                    key_ref = %self.key_ref,
                    waited_ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX),
                    "the Vault token was refused and its file has not been read again in time; \
                     the old one is kept until it is"
                );
            }
            TokenRefresh::Replaced | TokenRefresh::Same | TokenRefresh::NoSource => {}
        }
        !self.client.token().is(used)
    }

    /// Ask Vault whether it knows `token`. `Ok` only for an answer that shows it does.
    async fn look_up(&self, token: &TokenInUse, by: Instant) -> Result<(), WrapError> {
        let op = "auth/token/lookup-self";
        let answer = self
            .client
            .call(Call {
                path: Path::Root(op),
                body: None,
                token,
                by,
            })
            .await
            .map_err(|e| match e.kind() {
                ClientErrorKind::Denied => self.error(
                    WrapErrorKind::CredentialRefused,
                    format!("Vault refused the token ({op}: {})", e.detail()),
                ),
                // Not known whether it was the token: Vault could not be used.
                ClientErrorKind::Timeout => self.error(
                    WrapErrorKind::Timeout,
                    format!("Vault refused a request, and {op}: {}", e.detail()),
                ),
                ClientErrorKind::BadResponse => self.error(
                    WrapErrorKind::BadResponse,
                    format!("Vault refused a request, and {op}: {}", e.detail()),
                ),
                _ => self.error(
                    WrapErrorKind::Unavailable,
                    format!("Vault refused a request, and {op}: {}", e.detail()),
                ),
            })?;
        let known = serde_json::from_slice::<Data<LookedUp<'_>>>(answer.bytes())
            .is_ok_and(|a| !a.data.id.is_empty());
        if known {
            Ok(())
        } else {
            Err(self.bad(&format!(
                "Vault refused a request, and {op} did not answer with a token"
            )))
        }
    }

    /// The error of a failed request that is not a `401` or `403`.
    fn place(&self, op: &str, e: &ClientError) -> WrapError {
        use WrapErrorKind as Kind;
        let kind = match (e.kind(), e.status()) {
            (ClientErrorKind::Timeout, _) => Kind::Timeout,
            // Unreachable, redirected by a standby, sealed or failing, not able to serve yet
            // (412, 472, 473), or too many requests.
            (ClientErrorKind::Unavailable | ClientErrorKind::RateLimited, _) => Kind::Unavailable,
            (_, Some(400)) => refusal(e),
            // A key that is not there; every other 404 (no such mount, another server) comes
            // with words or in another form.
            (_, Some(404)) if op == "keys" && e.vault_errors() == Some(&[]) => Kind::KeyNotFound,
            _ => Kind::BadResponse,
        };
        self.error(kind, format!("{op}: {}", e.detail()))
    }
}

/// How long a refused call with `left` until its deadline waits for the token file: at most a
/// quarter of it, so that enough is left to ask Vault about the token.
fn reread_wait(left: Duration) -> Duration {
    (left / 4).min(REREAD_WAIT)
}

/// Whether one of Vault's `errors` holds `words`.
fn says(e: &ClientError, words: &str) -> bool {
    e.vault_errors()
        .is_some_and(|l| l.iter().any(|s| s.contains(words)))
}

/// Whether `e` is Vault's refusal by policy. It is always a `403`; a `401` is not Vault's.
fn denies(e: &ClientError) -> bool {
    e.status() == Some(403) && says(e, "permission denied")
}

/// Whether `e` says that Vault does not know the token. From Vault 1.17 on the refusal of a
/// token that is dead or unknown holds both "permission denied" and "invalid token"; an older
/// Vault says "permission denied" alone, or "bad token" where it looks the token up.
fn denies_the_token(e: &ClientError) -> bool {
    says(e, "invalid token") || says(e, "bad token")
}

/// What a `400` says. Only the words Vault has for a key that is gone, a version that is
/// disabled and a wrapped key that does not open are taken as such. Any other `400` is about
/// a request Vault did not understand (another version of Vault, a proxy): it says nothing
/// about the key, so it withdraws nothing, and the cached keys end at their bound.
fn refusal(e: &ClientError) -> WrapErrorKind {
    if says(e, "version is too new") {
        // "invalid ciphertext: version is too new" comes from a node that has not seen a
        // rotation yet, or from a Vault restored from before it. The key is as good as it was.
        // Only this row is meant, so it is the kind that pauses one row.
        WrapErrorKind::BadResponse
    } else if says(e, "encryption key not found") || says(e, "no such key version") {
        WrapErrorKind::KeyNotFound
    } else if says(e, "version is disallowed by policy (too old)") {
        WrapErrorKind::KeyDisabled
    } else if says(e, "message authentication failed") || says(e, "invalid ciphertext") {
        WrapErrorKind::UnwrapRefused
    } else {
        WrapErrorKind::BadResponse
    }
}

/// Whether a request that failed with `e` is made again: not reached or failing for a moment.
/// Not a redirect, which would answer the same, nor a `429`, which asks for fewer requests,
/// nor any other status below 500.
fn worth_another_try(e: &ClientError) -> bool {
    e.kind() == ClientErrorKind::Unavailable && !e.status().is_some_and(|s| s < 500)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_body_is_json_and_knows_its_secret() {
        let ctx = WrapContext::new("acme", "dek-1", KeyPurpose::Dek).unwrap();
        let aad = ctx.associated_data(BACKEND, 3);
        let body = Body::new(
            "plaintext",
            4,
            |out| out.copy_from_slice(b"QUJD"),
            &aad,
            ",\"key_version\":3",
        );
        let v: serde_json::Value = serde_json::from_slice(&body.json).unwrap();
        assert_eq!(
            v,
            serde_json::json!({
                "plaintext": "QUJD",
                "associated_data": STANDARD.encode(&aad),
                "key_version": 3,
            })
        );
        assert_eq!(body.secret(), "QUJD");
        assert_eq!(body.json.len(), body.json.capacity(), "one buffer");
    }

    #[test]
    fn most_of_a_calls_time_is_left_after_the_token_file() {
        for (left, wait) in [(0, 0), (400, 100), (4_000, 1_000), (60_000, 1_000)] {
            let [left, wait] = [left, wait].map(Duration::from_millis);
            assert_eq!(reread_wait(left), wait);
        }
    }

    #[test]
    fn only_vaults_form_of_a_wrapped_key_is_one() {
        let b64 = STANDARD.encode([7u8; 60]);
        assert_eq!(
            wrapped_text(&format!("vault:v12:{b64}"), 12),
            Some(b64.as_str())
        );
        for bad in [
            format!("vault:v1:{b64}"),
            format!("vault:v012:{b64}"),
            format!("vault:v12:{b64}\n"),
            format!(" vault:v12:{b64}"),
            format!("vault:v12:{}", STANDARD.encode([7u8; 59])),
            format!("vault:v12:{}", STANDARD.encode([7u8; 61])),
            format!("vault:v12:{}\"", &b64[..79]),
            b64.clone(),
            String::new(),
        ] {
            assert_eq!(wrapped_text(&bad, 12), None, "{bad:?}");
        }
    }
}
