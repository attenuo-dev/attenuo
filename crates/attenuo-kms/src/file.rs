//! The `file` backend: a KEK of 32 random bytes in base64, in a file only the server's account
//! can read, wrapping keys with AES-256-GCM in this process.

use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use ring::aead;
use ring::hkdf;
use ring::rand::{SecureRandom, SystemRandom};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::clock::{Clock, ClockReading};
use crate::wrapper::{KeyWrapper, WrapContext, WrapError, WrapErrorKind, Wrapped, KEY_LEN};

/// The largest key file read. A key file holds 44 characters and a newline.
pub const MAX_KEY_FILE_BYTES: u64 = 1024;

/// The HKDF-SHA256 info that turns the KEK into the AES-256-GCM key that wraps. The KEK
/// itself is never used as a key.
const WRAP_KEY_INFO: &[u8] = b"attenuo-kek-file-wrap-v1";

/// The KEK version of every key the `file` backend wraps.
const FILE_KEK_VERSION: u32 = 1;

const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
/// A wrapped key: the nonce, the encrypted key and the tag.
const BLOB_LEN: usize = NONCE_LEN + KEY_LEN + TAG_LEN;
/// The base64 text of 32 bytes, with padding.
const KEY_TEXT_LEN: usize = 44;

/// The `file` backend.
///
/// The KEK is read once by [`FileWrapper::open`] and kept in memory, zeroed when the wrapper
/// drops. The file is read again when it is `reread_every` old (measured as the cache
/// measures, [`ClockReading::since`]) at the next wrap or unwrap. If it is gone, holds another
/// key or no longer passes the file rules, every call fails with a key-class error
/// ([`WrapErrorKind::KeyNotFound`] or [`WrapErrorKind::KeyDenied`]), and the file is read
/// again at every call until it holds the first key again. A new key takes a restart.
///
/// The file rules are those of the TLS private key and the upstream credential files
/// (ADR-0030): a regular file of at most [`MAX_KEY_FILE_BYTES`], opened without blocking, and
/// on Unix owned by the server's account with mode `0600` or `0400`, or by root with at most
/// group read (`0640`). It holds the base64 (standard alphabet, with padding) of 32 bytes,
/// and may end with one newline. A key of 32 zero bytes is refused.
pub struct FileWrapper {
    path: PathBuf,
    key_ref: String,
    reread_every: Duration,
    clock: Arc<dyn Clock>,
    rng: SystemRandom,
    state: Mutex<State>,
}

struct State {
    /// The KEK read at open.
    kek: Box<Zeroizing<[u8; KEY_LEN]>>,
    /// The AES-256-GCM key derived from it.
    wrap_key: aead::LessSafeKey,
    /// When the file was last read.
    checked: ClockReading,
    /// Why the file cannot be used, as found at the last read.
    problem: Option<WrapError>,
}

impl fmt::Debug for FileWrapper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileWrapper")
            .field("path", &self.path)
            .field("reread_every", &self.reread_every)
            .field("key", &format_args!("[redacted]"))
            .finish()
    }
}

impl FileWrapper {
    /// Read the KEK from `path`. The file is read again when it is `reread_every` old (the
    /// cache's `cache_seconds`), on `clock`. Marks the process not dumpable
    /// ([`crate::process`]).
    ///
    /// # Errors
    ///
    /// [`WrapErrorKind::KeyNotFound`] when the file does not exist;
    /// [`WrapErrorKind::KeyDenied`] when it breaks a file rule or holds no valid key;
    /// [`WrapErrorKind::Unavailable`] for another error of the system. The message names the
    /// file and the rule, never what the file holds.
    pub fn open(
        path: impl AsRef<Path>,
        reread_every: Duration,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, WrapError> {
        crate::process::protect();
        let path = path.as_ref().to_path_buf();
        let key_ref = path.display().to_string();
        let kek = read_key_file(&path)?;
        let wrap_key = wrap_key(&kek);
        let checked = clock.now();
        Ok(Self {
            path,
            key_ref,
            reread_every,
            clock,
            rng: SystemRandom::new(),
            state: Mutex::new(State {
                kek,
                wrap_key,
                checked,
                problem: None,
            }),
        })
    }

    /// The path of the key file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Lock the state after reading the file again if it is due: every `reread_every`, and at
    /// every call while the last read found a problem.
    fn current(&self) -> Result<std::sync::MutexGuard<'_, State>, WrapError> {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = self.clock.now();
        if st.problem.is_some() || now.since(&st.checked) >= self.reread_every {
            st.problem = match read_key_file(&self.path) {
                Ok(again) => {
                    if bool::from(again[..].ct_eq(&st.kek[..])) {
                        None
                    } else {
                        Some(WrapError::new(
                            WrapErrorKind::KeyNotFound,
                            format!(
                                "the key file {} now holds another key than the one the \
                                 server started with; put the first key back, or restart \
                                 with the new key once every wrapped key is under it",
                                self.key_ref
                            ),
                        ))
                    }
                }
                Err(e) => Some(e),
            };
            st.checked = now;
        }
        match &st.problem {
            Some(e) => Err(e.clone()),
            None => Ok(st),
        }
    }

    fn check_deadline(&self, deadline: Instant) -> Result<(), WrapError> {
        if Instant::now() >= deadline {
            return Err(WrapError::new(
                WrapErrorKind::Timeout,
                format!(
                    "the deadline passed before the key file {} was used",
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
}

impl KeyWrapper for FileWrapper {
    fn backend(&self) -> &'static str {
        "file"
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
        self.check_deadline(deadline)?;
        let st = self.current()?;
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
        st.wrap_key
            .seal_in_place_append_tag(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(ctx.associated_data()),
                &mut *buf,
            )
            .expect("a 32-byte plaintext is within AES-GCM's limit");
        let mut blob = Vec::with_capacity(BLOB_LEN);
        blob.extend_from_slice(&nonce);
        blob.extend_from_slice(&buf);
        Ok(Wrapped::new(FILE_KEK_VERSION, blob))
    }

    fn unwrap(
        &self,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, WrapError> {
        self.check_deadline(deadline)?;
        let st = self.current()?;
        if wrapped.kek_version() != FILE_KEK_VERSION {
            return Err(self.refused("the file backend has only KEK version 1"));
        }
        let blob = wrapped.as_bytes();
        if blob.len() != BLOB_LEN {
            return Err(self.refused("it is not a key wrapped by the file backend"));
        }
        let nonce: [u8; NONCE_LEN] = blob[..NONCE_LEN].try_into().expect("12 bytes");
        let mut buf = Zeroizing::new(blob[NONCE_LEN..].to_vec());
        let opened = st
            .wrap_key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(nonce),
                aead::Aad::from(ctx.associated_data()),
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

    fn rewrap(
        &self,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Wrapped, WrapError> {
        let key = self.unwrap(wrapped, ctx, deadline)?;
        self.wrap(&key, ctx, deadline)
    }
}

/// An HKDF output length for `ring`'s `expand`.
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

/// The KEK in the file at `path`, after every file rule.
fn read_key_file(path: &Path) -> Result<Box<Zeroizing<[u8; KEY_LEN]>>, WrapError> {
    let shown = path.display();
    let denied = |why: String| {
        WrapError::new(
            WrapErrorKind::KeyDenied,
            format!("the key file {shown} cannot be used: {why}"),
        )
    };
    let io = |e: std::io::Error| match e.kind() {
        std::io::ErrorKind::NotFound => WrapError::new(
            WrapErrorKind::KeyNotFound,
            format!("the key file {shown} does not exist"),
        ),
        std::io::ErrorKind::PermissionDenied => denied(format!("cannot open it ({e})")),
        _ => WrapError::new(
            WrapErrorKind::Unavailable,
            format!("cannot read the key file {shown} ({e})"),
        ),
    };
    let file = open_nonblocking(path).map_err(io)?;
    let meta = file.metadata().map_err(io)?;
    if !meta.is_file() {
        return Err(denied("not a regular file".into()));
    }
    check_key_mode(&meta).map_err(denied)?;
    let too_big = || denied(format!("larger than {MAX_KEY_FILE_BYTES} bytes"));
    if meta.len() > MAX_KEY_FILE_BYTES {
        return Err(too_big());
    }
    // Room for all of it at once, so no reallocation leaves a copy behind.
    let cap = usize::try_from(MAX_KEY_FILE_BYTES).expect("1024 fits") + 1;
    let mut text = Zeroizing::new(Vec::with_capacity(cap));
    file.take(MAX_KEY_FILE_BYTES + 1)
        .read_to_end(&mut text)
        .map_err(io)?;
    if text.len() > cap - 1 {
        return Err(too_big());
    }
    parse_key_text(&text).ok_or_else(|| {
        denied(
            "it does not hold a key. It must hold 32 random bytes in base64 and nothing else \
             (44 characters, standard alphabet with padding, one newline at most at the end), \
             as `openssl rand -base64 32` writes; a key of 32 zero bytes is refused"
                .into(),
        )
    })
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

/// Open `path` for reading without blocking on a FIFO or a device: on Unix with
/// `O_NONBLOCK`, which a regular file ignores.
fn open_nonblocking(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // `O_NONBLOCK` is a small positive flag; the cast cannot change it.
        #[allow(clippy::cast_possible_wrap)]
        options.custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32);
    }
    options.open(path)
}

#[cfg(unix)]
fn check_key_mode(meta: &std::fs::Metadata) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    key_mode_ok(meta.uid(), meta.mode(), rustix::process::geteuid().as_raw())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)]
fn check_key_mode(_meta: &std::fs::Metadata) -> Result<(), String> {
    Ok(())
}

/// The key file rule (PostgreSQL's for `ssl_key_file`, as the server's TLS key and upstream
/// credential files): owned by the server's effective user `euid` or by root; no bit for
/// others; the group at most read, and only when root owns the file; no setuid, setgid or
/// sticky bit. Only the permission bits of `mode` are read.
#[cfg_attr(not(unix), allow(dead_code))]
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
