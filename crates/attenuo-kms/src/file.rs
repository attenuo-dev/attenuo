//! The `file` backend: a KEK of 32 random bytes in base64, in a file owned by the server's
//! account and closed to everyone else, or owned by root and readable only by its group,
//! wrapping keys with AES-256-GCM in this process. Replace the file atomically (write a new
//! file, then rename it over the old one): a file rewritten in place can be read half written.

use std::fmt;
#[cfg(unix)]
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Instant;

use aws_lc_rs::aead;
use aws_lc_rs::hkdf;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::wrapper::{KeyWrapper, WrapContext, WrapError, WrapErrorKind, Wrapped, KEY_LEN};

/// The largest key file read. A key file holds 44 characters and a newline.
pub const MAX_KEY_FILE_BYTES: u64 = 1024;

/// The HKDF-SHA256 info that turns the KEK into the AES-256-GCM key that wraps. The KEK
/// itself is never used as a key.
const WRAP_KEY_INFO: &[u8] = b"attenuo-kek-file-wrap-v1";

/// The KEK version of every key the `file` backend wraps.
const FILE_KEK_VERSION: u32 = 1;

/// The backend's name, also bound in the associated data.
const BACKEND: &str = "file";

const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// A wrapped key: the nonce, the encrypted key and the tag.
const BLOB_LEN: usize = NONCE_LEN + KEY_LEN + TAG_LEN;
/// The base64 text of 32 bytes, with padding.
const KEY_TEXT_LEN: usize = 44;

/// The `file` backend.
///
/// The KEK is read by [`FileWrapper::open`] and kept in memory, in a buffer zeroed when the
/// wrapper drops. Every wrap, unwrap and rewrap reads the file again (the key cache keeps
/// those calls to one per key per `cache_seconds`) and compares it with that key in constant
/// time. A file that is gone or holds another key fails with
/// [`WrapErrorKind::KeyNotFound`], one that no longer passes the file rules with
/// [`WrapErrorKind::KeyDenied`]; both are key-class, so the cache drops the tenant's keys.
/// When the file holds the first key again, calls work again. A file with another key is
/// never taken up.
///
/// The file rules are those of the TLS private key and the upstream credential files
/// (ADR-0030): a regular file of at most [`MAX_KEY_FILE_BYTES`], opened without blocking,
/// and either owned by the server's account with no bit for its group or others (mode
/// `0600` or `0400`), or owned by root with at most read for its group and nothing for
/// others (mode `0640` or `0440`); no setuid, setgid or sticky
/// bit. It holds the base64 (standard alphabet, with padding) of 32 bytes, and may end with
/// one newline. A key of 32 zero bytes is refused. On a system without Unix owners and
/// modes the backend is refused, since these rules cannot be checked there.
///
/// Keys are wrapped with AES-256-GCM under a key derived from the KEK (HKDF-SHA256, info
/// `attenuo-kek-file-wrap-v1`), with a random 96-bit nonce each. Every node that uses the
/// file shares that key for the KEK's whole life. With n wraps, two nonces are equal with a
/// chance of about n^2 / 2^97, and AES-GCM with random nonces is used within NIST's limit of
/// 2^32 encryptions per key. A KEK wraps one key per data key and per index key, a few per
/// tenant per process start and per day: even a million wraps give a chance of about
/// 2^-57, so the volume keeps it far inside the limit.
pub struct FileWrapper {
    path: PathBuf,
    key_ref: String,
    rng: SystemRandom,
    /// The KEK read at open.
    kek: Box<Zeroizing<[u8; KEY_LEN]>>,
    /// The AES-256-GCM key derived from it.
    wrap_key: aead::LessSafeKey,
    /// Runs before each read of the file, with the attempt number (0 or 1).
    #[cfg(feature = "testing")]
    before_read: std::sync::Mutex<Option<BeforeRead>>,
}

/// A test hook run before each read of the key file.
#[cfg(feature = "testing")]
pub type BeforeRead = Box<dyn Fn(usize) + Send + Sync>;

impl fmt::Debug for FileWrapper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileWrapper")
            .field("path", &self.path)
            .field("key", &format_args!("[redacted]"))
            .finish()
    }
}

impl FileWrapper {
    /// Read the KEK from `path`.
    ///
    /// # Errors
    ///
    /// [`WrapErrorKind::KeyNotFound`] when the file does not exist;
    /// [`WrapErrorKind::KeyDenied`] when it breaks a file rule or holds no valid key, and on
    /// a system without Unix owners and modes; [`WrapErrorKind::Unavailable`] for another
    /// error of the system. The message names the file and the rule, never what the file
    /// holds.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, WrapError> {
        let path = path.as_ref().to_path_buf();
        let key_ref = path.display().to_string();
        let kek = read_with_retry(&path, &|_| {})?;
        let wrap_key = wrap_key(&kek);
        Ok(Self {
            path,
            key_ref,
            rng: SystemRandom::new(),
            kek,
            wrap_key,
            #[cfg(feature = "testing")]
            before_read: std::sync::Mutex::new(None),
        })
    }

    /// Run `hook` before each read of the key file from now on, with the attempt number
    /// (0, and 1 for the read again after a refusal). Tests only.
    #[cfg(feature = "testing")]
    pub fn set_before_read(&self, hook: Option<BeforeRead>) {
        *self
            .before_read
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = hook;
    }

    /// Read the key file, with the test hook if there is one.
    fn read(&self) -> Result<Box<Zeroizing<[u8; KEY_LEN]>>, WrapError> {
        #[cfg(feature = "testing")]
        {
            let hook = self
                .before_read
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(h) = hook.as_ref() {
                return read_with_retry(&self.path, h.as_ref());
            }
        }
        read_with_retry(&self.path, &|_| {})
    }

    /// The path of the key file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Check the deadline, read the file again and compare it with the KEK, check the
    /// deadline again. No lock is held: nothing here changes the wrapper.
    fn check(&self, deadline: Instant) -> Result<(), WrapError> {
        self.check_deadline(deadline)?;
        let again = self.read()?;
        if !bool::from(again[..].ct_eq(&self.kek[..])) {
            return Err(WrapError::new(
                WrapErrorKind::KeyNotFound,
                format!(
                    "the key file {} now holds another key than the one the server started \
                     with; keys wrapped under the first key cannot be used without it",
                    self.key_ref
                ),
            ));
        }
        self.check_deadline(deadline)
    }

    fn check_deadline(&self, deadline: Instant) -> Result<(), WrapError> {
        if Instant::now() >= deadline {
            return Err(WrapError::new(
                WrapErrorKind::Timeout,
                format!(
                    "the deadline passed while the key file {} was used",
                    self.key_ref
                ),
            ));
        }
        Ok(())
    }

    fn refused(&self, why: &str) -> WrapError {
        WrapError::new(
            WrapErrorKind::UnwrapRefused,
            format!(
                "the wrapped key does not unwrap under the key file {}: {why}",
                self.key_ref
            ),
        )
    }

    fn wrap_checked(&self, key: &[u8; KEY_LEN], ctx: &WrapContext) -> Result<Wrapped, WrapError> {
        let mut nonce = [0u8; NONCE_LEN];
        self.rng.fill(&mut nonce).map_err(|_| {
            WrapError::new(
                WrapErrorKind::Unavailable,
                "the system random source failed",
            )
        })?;
        // Room for the tag up front, so no copy of the key is left behind by a reallocation.
        let mut buf = Zeroizing::new(Vec::with_capacity(KEY_LEN + TAG_LEN));
        buf.extend_from_slice(key);
        self.wrap_key
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(ctx.associated_data(BACKEND, FILE_KEK_VERSION)),
                &mut *buf,
            )
            .expect("a 32-byte plaintext is within AES-GCM's limit");
        let mut blob = Vec::with_capacity(BLOB_LEN);
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&buf);
        Ok(Wrapped::new(FILE_KEK_VERSION, blob))
    }

    fn unwrap_checked(
        &self,
        wrapped: &Wrapped,
        ctx: &WrapContext,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, WrapError> {
        if wrapped.kek_version() != FILE_KEK_VERSION {
            return Err(self.refused("the file backend has only KEK version 1"));
        }
        let blob = wrapped.as_bytes();
        if blob.len() != BLOB_LEN {
            return Err(self.refused("it is not a key wrapped by the file backend"));
        }
        let nonce: [u8; NONCE_LEN] = blob[..NONCE_LEN].try_into().expect("12 bytes");
        let mut buf = Zeroizing::new(blob[NONCE_LEN..].to_vec());
        let opened = self
            .wrap_key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(ctx.associated_data(BACKEND, wrapped.kek_version())),
                &mut buf[..],
            )
            .map_err(|_| {
                self.refused(
                    "another key file, another tenant, key id or purpose, or changed bytes",
                )
            })?;
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        key.copy_from_slice(opened);
        Ok(key)
    }
}

impl KeyWrapper for FileWrapper {
    fn backend(&self) -> &'static str {
        BACKEND
    }

    fn key_ref(&self) -> &str {
        &self.key_ref
    }

    fn wrap(
        &self,
        key: &[u8; KEY_LEN],
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Wrapped, WrapError> {
        self.check(deadline)?;
        self.wrap_checked(key, ctx)
    }

    fn unwrap(
        &self,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, WrapError> {
        self.check(deadline)?;
        self.unwrap_checked(wrapped, ctx)
    }

    /// The file backend has one KEK version, so a rewrap unwraps and wraps again under the
    /// same key with a new nonce.
    fn rewrap(
        &self,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Wrapped, WrapError> {
        self.check(deadline)?;
        let key = self.unwrap_checked(wrapped, ctx)?;
        self.wrap_checked(&key, ctx)
    }
}

/// An HKDF output length for `aws-lc-rs`'s `expand`.
struct Len(usize);

impl hkdf::KeyType for Len {
    fn len(&self) -> usize {
        self.0
    }
}

/// The AES-256-GCM key that wraps: HKDF-SHA256 of the KEK, empty salt, info
/// `attenuo-kek-file-wrap-v1`.
fn wrap_key(kek: &[u8; KEY_LEN]) -> aead::LessSafeKey {
    let mut okm = Zeroizing::new([0u8; KEY_LEN]);
    hkdf::Salt::new(hkdf::HKDF_SHA256, &[])
        .extract(kek)
        .expand(&[WRAP_KEY_INFO], Len(KEY_LEN))
        .and_then(|o| o.fill(&mut okm[..]))
        .expect("a 32-byte HKDF-SHA256 output");
    aead::LessSafeKey::new(
        aead::UnboundKey::new(&aead::AES_256_GCM, &okm[..]).expect("a 32-byte AES-256 key"),
    )
}

/// Why an owner-checked file was not read. The text never holds what the file does.
pub(crate) enum Unread {
    /// It does not exist, with the system's reason.
    #[cfg_attr(not(unix), allow(dead_code))] // no file is read there
    Missing(String),
    /// It breaks a rule: its type, owner, mode or size, or it may not be opened.
    Refused(String),
    /// Another error of the system.
    #[cfg_attr(not(unix), allow(dead_code))]
    Io(String),
}

/// The bytes of the file at `path`, held to the rules of the key file: a regular file of at
/// most `max` bytes, owned by this process's account and open to nobody else, or owned by root
/// and at most readable by its group. For a file that says where the KEK is and who may use
/// it, beside the key file itself. The buffer is zeroed when it drops.
///
/// # Errors
///
/// As [`FileWrapper::open`], for the file rules. The message names the file and the rule,
/// never what the file holds.
pub fn read_private_file(path: &Path, max: u64) -> Result<Zeroizing<Vec<u8>>, WrapError> {
    read_checked(path, max).map_err(|e| {
        let (kind, why) = match e {
            Unread::Missing(why) => (WrapErrorKind::KeyNotFound, why),
            Unread::Refused(why) => (WrapErrorKind::KeyDenied, why),
            Unread::Io(why) => (WrapErrorKind::Unavailable, why),
        };
        let shown = path.display();
        WrapError::new(kind, format!("the file {shown} cannot be used: {why}"))
    })
}

/// The bytes of the file at `path` after the file rules (a regular file of at most `max`
/// bytes, opened without blocking, whose owner and mode pass [`key_mode_ok`]), in a buffer
/// that is zeroed when it drops.
#[cfg(unix)]
pub(crate) fn read_checked(path: &Path, max: u64) -> Result<Zeroizing<Vec<u8>>, Unread> {
    let io = |e: std::io::Error| {
        let not_found = matches!(
            e.kind(),
            std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
        ) || e.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error());
        if not_found {
            Unread::Missing(e.to_string())
        } else if e.kind() == std::io::ErrorKind::PermissionDenied {
            Unread::Refused(format!("cannot open it ({e})"))
        } else {
            Unread::Io(e.to_string())
        }
    };
    let file = open_nonblocking(path).map_err(io)?;
    let meta = file.metadata().map_err(io)?;
    if !meta.is_file() {
        return Err(Unread::Refused("not a regular file".into()));
    }
    check_key_mode(&meta).map_err(Unread::Refused)?;
    // One bounded read into room for all of it at once, so no reallocation leaves a copy
    // behind; a file longer than the bound is refused whatever its metadata says.
    let cap = usize::try_from(max).unwrap_or(usize::MAX).saturating_add(1);
    let mut text = Zeroizing::new(Vec::with_capacity(cap));
    file.take(max.saturating_add(1))
        .read_to_end(&mut text)
        .map_err(io)?;
    if text.len() >= cap {
        return Err(Unread::Refused(format!("larger than {max} bytes")));
    }
    Ok(text)
}

/// On a system without Unix owners and modes, the file rules cannot be checked, so no such
/// file is read.
#[cfg(not(unix))]
pub(crate) fn read_checked(_: &Path, _: u64) -> Result<Zeroizing<Vec<u8>>, Unread> {
    Err(Unread::Refused(
        "this system has no Unix file owners and modes, so who can read the file cannot be \
         checked"
            .into(),
    ))
}

/// The KEK in the file at `path`, after every file rule.
fn read_key_file(path: &Path) -> Result<Box<Zeroizing<[u8; KEY_LEN]>>, WrapError> {
    let shown = path.display();
    let denied = |why: &str| {
        WrapError::new(
            WrapErrorKind::KeyDenied,
            format!("the key file {shown} cannot be used: {why}"),
        )
    };
    let text = read_checked(path, MAX_KEY_FILE_BYTES).map_err(|e| match e {
        Unread::Missing(why) => WrapError::new(
            WrapErrorKind::KeyNotFound,
            format!("the key file {shown} does not exist ({why})"),
        ),
        Unread::Refused(why) => denied(&why),
        Unread::Io(why) => WrapError::new(
            WrapErrorKind::Unavailable,
            format!("cannot read the key file {shown} ({why})"),
        ),
    })?;
    parse_key_text(&text).ok_or_else(|| {
        denied(
            "it does not hold a key. It must hold 32 random bytes in base64 and nothing else \
             (44 characters, standard alphabet with padding, one newline at most at the end), \
             as `openssl rand -base64 32` writes; a key of 32 zero bytes is refused",
        )
    })
}

/// Read the key file, and once more at once if the first read is refused for its contents
/// or a file rule: a key file rewritten in place (not replaced by a rename) can be seen
/// half written for a moment, and that must not withdraw every key of the file. `hook`
/// runs before each read with the attempt number.
fn read_with_retry(
    path: &Path,
    hook: &dyn Fn(usize),
) -> Result<Box<Zeroizing<[u8; KEY_LEN]>>, WrapError> {
    hook(0);
    match read_key_file(path) {
        Err(e) if e.kind() == WrapErrorKind::KeyDenied => {
            hook(1);
            read_key_file(path)
        }
        other => other,
    }
}

/// The key in a key file's text: the base64 of 32 bytes that are not all zero, with one
/// newline (`\n` or `\r\n`) at most after it. `None` for anything else; the reason is not
/// given, since it could quote the text.
fn parse_key_text(text: &[u8]) -> Option<Box<Zeroizing<[u8; KEY_LEN]>>> {
    let body = text
        .strip_suffix(b"\r\n")
        .or_else(|| text.strip_suffix(b"\n"))
        .unwrap_or(text);
    if body.len() != KEY_TEXT_LEN {
        return None;
    }
    let mut out = Zeroizing::new([0u8; 48]);
    let n = STANDARD.decode_slice(body, &mut out[..]).ok()?;
    if n != KEY_LEN {
        return None;
    }
    let mut key = Box::new(Zeroizing::new([0u8; KEY_LEN]));
    key.copy_from_slice(&out[..KEY_LEN]);
    if bool::from(key[..].ct_eq(&[0u8; KEY_LEN][..])) {
        return None;
    }
    Some(key)
}

/// Open `path` for reading without blocking on a FIFO or a device (`O_NONBLOCK`, which a
/// regular file ignores).
#[cfg(unix)]
fn open_nonblocking(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    // `O_NONBLOCK` is a small positive flag; the cast cannot change it.
    #[allow(clippy::cast_possible_wrap)]
    options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32);
    options.open(path)
}

#[cfg(unix)]
fn check_key_mode(meta: &std::fs::Metadata) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    key_mode_ok(meta.uid(), meta.mode(), rustix::process::geteuid().as_raw())
}

/// The key file rule (PostgreSQL's for `ssl_key_file`, as the server's TLS key and upstream
/// credential files): owned by the server's effective user `euid` or by root; no bit for
/// others; the group at most read, and only when root owns the file; no setuid, setgid or
/// sticky bit. Only the permission bits of `mode` are read.
#[cfg(unix)]
fn key_mode_ok(file_uid: u32, mode: u32, euid: u32) -> Result<(), String> {
    let perm = mode & 0o7777;
    if file_uid != euid && file_uid != 0 {
        return Err(format!(
            "it is owned by uid {file_uid}, which is neither the server's account (uid {euid}) \
             nor root; make the server's account its owner with mode 0600, or root with mode \
             0640 and the server's group"
        ));
    }
    if perm & 0o007 != 0 {
        return Err(format!(
            "it has mode {perm:04o}, which gives others access; use mode 0600 or 0400"
        ));
    }
    if perm & 0o030 != 0 {
        return Err(format!(
            "it has mode {perm:04o}, which lets its group write or execute it; use mode 0600 \
             or 0400"
        ));
    }
    if perm & 0o040 != 0 && file_uid != 0 {
        return Err(format!(
            "it has mode {perm:04o} and is not owned by root, so its group may read it; use \
             mode 0600 or 0400, or make root the owner (0640, the server's group)"
        ));
    }
    if perm & 0o7000 != 0 {
        return Err(format!(
            "it has mode {perm:04o}, with a setuid, setgid or sticky bit; use mode 0600"
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn the_mode_rule() {
        let me = 1000;
        assert!(key_mode_ok(me, 0o100600, me).is_ok());
        assert!(key_mode_ok(me, 0o400, me).is_ok());
        assert!(key_mode_ok(0, 0o640, me).is_ok());
        assert!(key_mode_ok(0, 0o440, me).is_ok());
        assert!(key_mode_ok(me, 0o640, me).is_err());
        assert!(key_mode_ok(me, 0o604, me).is_err());
        assert!(key_mode_ok(0, 0o644, me).is_err());
        assert!(key_mode_ok(0, 0o660, me).is_err());
        assert!(key_mode_ok(me, 0o4600, me).is_err());
        assert!(key_mode_ok(1001, 0o600, me).is_err());
    }

    /// Another file than the key, under the key file's rules: its bytes, or a refusal that says
    /// which rule and nothing of what it holds.
    #[cfg(unix)]
    #[test]
    fn a_private_file_is_held_to_the_rules_of_the_key_file() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("kms.toml");
        std::fs::write(&path, "what it holds").unwrap();
        let mode = |m| std::fs::set_permissions(&path, std::fs::Permissions::from_mode(m)).unwrap();
        mode(0o600);
        assert_eq!(&*read_private_file(&path, 13).unwrap(), b"what it holds");
        let refused = |path: &Path, max, kind| {
            let e = read_private_file(path, max).unwrap_err();
            assert_eq!(e.kind(), kind, "{e}");
            assert!(!e.to_string().contains("what it holds"), "{e}");
        };
        refused(&path, 12, WrapErrorKind::KeyDenied);
        refused(dir.path(), 13, WrapErrorKind::KeyDenied);
        refused(&dir.path().join("none"), 13, WrapErrorKind::KeyNotFound);
        for m in [0o604, 0o606] {
            mode(m);
            refused(&path, 13, WrapErrorKind::KeyDenied);
        }
    }

    #[test]
    fn key_text_forms() {
        let rng = SystemRandom::new();
        let mut raw = [0u8; KEY_LEN];
        rng.fill(&mut raw).unwrap();
        raw[0] |= 1;
        let text = STANDARD.encode(raw);
        for ok in [text.clone(), format!("{text}\n"), format!("{text}\r\n")] {
            let k = parse_key_text(ok.as_bytes()).expect("a valid key text");
            assert_eq!(&k[..], &raw[..]);
        }
        let no_pad = text.trim_end_matches('=').to_owned();
        let url = text.replace('+', "-").replace('/', "_");
        let mut bad = vec![
            String::new(),
            format!("{text}\n\n"),
            format!(" {text}"),
            format!("{text} "),
            no_pad,
            STANDARD.encode(&raw[..31]),
            STANDARD.encode([raw.as_slice(), &[7]].concat()),
            STANDARD.encode([0u8; KEY_LEN]),
            hex(&raw),
        ];
        if url != text {
            bad.push(url);
        }
        for b in bad {
            assert!(parse_key_text(b.as_bytes()).is_none(), "{b:?}");
        }
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}
