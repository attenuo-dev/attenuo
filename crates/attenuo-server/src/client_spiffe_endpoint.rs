//! The SPIFFE Federation `https_spiffe` profile of a bundle endpoint (ADR-0034), for the
//! sources of [`crate::client_spiffe`] whose entries set `tls_client_spiffe_bundle_profile =
//! "https_spiffe"`.
//!
//! In this profile the bundle endpoint presents an X.509-SVID, not a web certificate. The
//! TLS check of every fetch ([`SvidVerifier`]) is:
//!
//! 1. The chain. rustls's own server path check
//!    ([`rustls::client::verify_server_cert_signed_by_trust_anchor`], rustls-webpki with
//!    [`webpki::KeyUsage::server_auth`]) from the SVID, through at most
//!    [`MAX_INTERMEDIATES`](crate::client_cert::MAX_INTERMEDIATES) intermediates the endpoint
//!    sent, to a root of the bundle held ([`Trust`]) that is within its dates. That checks every
//!    signature, the dates of the SVID and of every intermediate, `basicConstraints` (the SVID
//!    must not be a CA, every issuer must be one), `serverAuth` in the extended key usage when
//!    the SVID has that extension, and unknown critical extensions. The built-in web PKI roots
//!    are never trusted here, and neither is a `tls_client_spiffe_bundle_ca_pem_path`.
//! 2. The SVID. It is not a CA certificate (`CA:TRUE` is refused here too); it has a
//!    `keyUsage` extension with `digitalSignature` and without `keyCertSign` and `cRLSign`
//!    (X509-SVID §4.3); and it carries exactly one URI name, counted in the DER (every
//!    encoding of `[6]`), readable as UTF-8 text, and equal byte for byte to
//!    `tls_client_spiffe_bundle_endpoint_spiffe_id`.
//! 3. No host name check: the configured SPIFFE ID is the endpoint's name in this profile.
//!
//! The signature of the handshake is checked by rustls's own functions
//! ([`rustls::crypto::verify_tls12_signature`], [`rustls::crypto::verify_tls13_signature`]),
//! with the algorithms of the server's TLS provider. TLS session resumption is off, and no
//! connection is kept between fetches ([`crate::idp::jwks::fetch_client_with_tls`]): every
//! fetch makes a full handshake, checked against the bundle held at that time. Every date is
//! the server's clock.
//!
//! # The bundle held
//!
//! At start (and when an agents reload builds a new source) the bundle held is the one of the
//! state file (`tls_client_spiffe_bundle_state_path`) when that file exists and was written
//! for the entry's settings with the bootstrap file of today, else the one of the bootstrap file
//! (`tls_client_spiffe_bundle_bootstrap_path`). The state file records the SHA-256 of the
//! bootstrap file it was written with: when the bootstrap file changed since, the new
//! bootstrap bundle is held (a warning says so), and the next good fetch replaces the state
//! file. Changing the bootstrap file is the way out after a compromise of the endpoint or of a
//! root. The bundle held, where it came from and its roots digest are logged. Every bundle a fetch puts
//! in force, by the rules of [`crate::client_spiffe`] (sequence floor included), becomes the
//! bundle held at once, and is written to the state file ([`write_state`]). Only its roots
//! within their dates check the endpoint. Its age does not matter here: past the maximum age
//! a bundle authenticates no client, but it still checks the endpoint, as the specification
//! asks a consumer to keep the last bundle.
//!
//! The bootstrap and state bundles are read by the rules of a fetched one
//! ([`crate::client_spiffe::parse`]). They only check the endpoint: no client is
//! authenticated with them, so the first request after a start still waits for a fetch.
//!
//! # The state file
//!
//! Written atomically (a new file of mode 0600 in the same directory, flushed, renamed over
//! the old one, and the directory flushed) after a fetch put a bundle with other roots or
//! another sequence in force. One writer at a time per state file in the process (a lock per
//! canonical path), and a source an agents reload replaced writes no more ([`Endpoint::retire`]),
//! so an old source never overwrites what the new one wrote. Read as data an attacker may
//! have changed, though only someone who can write the server's state directory can (a
//! warning says so when the directory is writable by group or others): a regular file, opened
//! without following a symbolic link (`O_NOFOLLOW` on Unix), of at most [`MAX_STATE_BYTES`],
//! on Unix owned by the server's user and not writable by group or others ([`owner_and_mode`]),
//! of format [`STATE_FORMAT`], with exactly the members [`state_document`] writes, and a
//! bundle that passes [`crate::client_spiffe::parse`]. A file that breaks any rule refuses
//! the start (or the reload): the message says to remove it, which makes the bootstrap bundle
//! the one held again. A good file written with another bootstrap file, or for another URL,
//! trust domain or endpoint SPIFFE ID than the entry's, is not used ([`StateRead::Stale`]).
//!
//! The team of a tenant may change its directory while the server runs. A tenant's state file is
//! therefore reached beneath the tenant's directory at each read, write and rename, with no link
//! followed at any component ([`StatePlace::Tenant`]). When a directory on its path became a link
//! or is gone since the load, nothing is written and the log says so.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use base64::Engine as _;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, SignatureScheme};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::client_spiffe::{Parsed, Roots, MAX_BUNDLE_BYTES};
use crate::tenancy::beneath::Placed;
use crate::tenancy::files::{DirState, WrittenFile};
use crate::tenancy::paths::{its_own, NotOwn, ReadFile, TenantDir, WrittenPlace};

/// The `attenuo_spiffe_bundle_state` version [`state_document`] writes, and the only one read.
/// Version 2 added `bootstrap_sha256`; a file of version 1 (never released) is refused with
/// the message to remove it.
pub(crate) const STATE_FORMAT: u64 = 2;
/// Largest state file read: a bundle and a few names.
pub(crate) const MAX_STATE_BYTES: usize = MAX_BUNDLE_BYTES + 64 * 1024;
/// The longest presented URI name a refusal names in the log.
const LOGGED_NAME_CHARS: usize = 256;

/// Where the bundle held came from, for the log lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TrustFrom {
    /// `tls_client_spiffe_bundle_bootstrap_path`.
    Bootstrap,
    /// `tls_client_spiffe_bundle_state_path`, read at start or reload.
    StateFile,
    /// A fetch of this process.
    Fetched,
}

impl TrustFrom {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Bootstrap => "bootstrap file",
            Self::StateFile => "state file",
            Self::Fetched => "last fetch",
        }
    }
}

/// The bundle held for the endpoint: the roots that check its SVID. Shared by the source and
/// its TLS verifier.
pub(crate) struct Trust(Mutex<(Arc<Roots>, TrustFrom)>);

impl Trust {
    pub(crate) fn new(roots: Arc<Roots>, from: TrustFrom) -> Self {
        Self(Mutex::new((roots, from)))
    }

    /// The roots held, and where they came from.
    pub(crate) fn get(&self) -> (Arc<Roots>, TrustFrom) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn set(&self, roots: Arc<Roots>, from: TrustFrom) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = (roots, from);
    }
}

/// The `https_spiffe` settings of one source, and its endpoint trust.
pub(crate) struct Endpoint {
    /// `tls_client_spiffe_bundle_endpoint_spiffe_id`.
    pub(crate) id: String,
    /// `tls_client_spiffe_bundle_bootstrap_path` as written, and the SHA-256 of its bytes.
    pub(crate) bootstrap_path: PathBuf,
    pub(crate) bootstrap_sha256: String,
    /// `tls_client_spiffe_bundle_state_path` as written, and as [`canonical`] makes it.
    pub(crate) state_path: PathBuf,
    pub(crate) state_key: PathBuf,
    /// Where the state file is read and written after the load.
    pub(crate) state_place: StatePlace,
    pub(crate) trust: Arc<Trust>,
    /// The roots digest and sequence the state file holds, as far as this source knows; read
    /// and set under `write_lock`.
    pub(crate) persisted: Mutex<Option<(String, Option<u64>)>>,
    /// The writers' lock of the state file, shared by every source of the process with the
    /// same `state_key` ([`state_lock`]).
    pub(crate) write_lock: Arc<tokio::sync::Mutex<()>>,
    /// Set when an agents reload replaced the source: it writes the state file no more.
    retired: AtomicBool,
    /// Set when the state file was [`StateRead::Stale`] at load: it is set aside when the
    /// source goes in force ([`Endpoint::set_aside_stale_state`]).
    stale: AtomicBool,
}

/// Where a source's state file is.
#[derive(Debug, Clone)]
pub(crate) enum StatePlace {
    /// The platform's, at its path, links in it followed.
    Path(PathBuf),
    /// A tenant's: reached beneath the tenant's directory each time, no link followed.
    Tenant(WrittenPlace),
}

impl StatePlace {
    /// The place of the state file `path`: beneath the tenant's directory while a tenant's files
    /// are checked or its state is built on this thread ([`crate::tenancy::files::written`]).
    ///
    /// # Errors
    ///
    /// For a tenant's source whose state file was not read with the tenant's files: it is never
    /// taken for the platform's.
    pub(crate) fn of(path: &Path) -> Result<Self, String> {
        match crate::tenancy::files::written(path) {
            Some(read) => Ok(Self::Tenant(read?.place.clone())),
            None if crate::idp::jwks::build_egress().is_some() => {
                Err("not among the tenant's checked files".into())
            }
            None => Ok(Self::Path(path.to_path_buf())),
        }
    }

    /// The state file as it is on disk now, `None` when there is none.
    pub(crate) fn read(&self) -> Result<Option<ReadFile>, String> {
        match self {
            Self::Path(path) => state_on_disk(path),
            Self::Tenant(place) => {
                let dir = place
                    .open_dir()
                    .map_err(|e| format!("its directory cannot be read ({e})"))?;
                state_in(&dir, place)
            }
        }
    }

    /// Put `bytes` in the place of the state file atomically: a new file of mode 0600 (on Unix)
    /// next to it, flushed, renamed over it, and the directory flushed. The temporary file is
    /// removed on failure. A directory that cannot be flushed is told apart: the file is in its
    /// place then. In a tenant's directory all of it is done in the open directory.
    pub(crate) fn write(&self, bytes: &[u8]) -> std::io::Result<Placed> {
        match self {
            Self::Path(path) => write_state(path, bytes),
            Self::Tenant(place) => {
                let tmp = temporary_name(&place.name().to_string_lossy());
                place.open_dir()?.replace(place.name(), tmp.as_ref(), bytes)
            }
        }
    }

    /// Rename the state file to `<name>.stale` in its directory, replacing an older one.
    pub(crate) fn set_aside(&self) -> std::io::Result<()> {
        let stale = |name: &std::ffi::OsStr| {
            let mut aside = name.to_owned();
            aside.push(".stale");
            aside
        };
        match self {
            Self::Path(path) => std::fs::rename(path, stale(path.as_os_str())),
            Self::Tenant(place) => place.open_dir()?.rename(place.name(), &stale(place.name())),
        }
    }
}

impl std::fmt::Debug for Endpoint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Endpoint")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

/// The bootstrap files read for the sources of one list at one load, by path: the sources that
/// name one file hold one bundle from it, until each has fetched its own.
#[derive(Default)]
pub(crate) struct Bootstraps(std::collections::HashMap<PathBuf, (Arc<Roots>, String)>);

impl Bootstraps {
    /// [`read_bootstrap`], once for each path.
    fn read(&mut self, path: &Path) -> Result<(Arc<Roots>, String), String> {
        if let Some(read) = self.0.get(path) {
            return Ok(read.clone());
        }
        let read = read_bootstrap(path)?;
        self.0.insert(path.to_owned(), read.clone());
        Ok(read)
    }
}

/// What a source of `key` (the normalised URL) for `trust_domain` is checked by.
pub(crate) struct Settings<'a> {
    pub(crate) id: &'a str,
    pub(crate) bootstrap_path: &'a Path,
    pub(crate) state_path: &'a Path,
}

impl Endpoint {
    /// Read the bootstrap file, unless `bootstraps` has it, and the state file (when it exists)
    /// of `settings`, for the source of `key` and `trust_domain`, at `now`. A message without
    /// the entry's name. Logs what is held and its warnings, unless `quiet`.
    pub(crate) fn load(
        settings: &Settings<'_>,
        bootstraps: &mut Bootstraps,
        key: &str,
        trust_domain: &str,
        now: i64,
        quiet: bool,
    ) -> Result<Self, String> {
        let (bootstrap, bootstrap_sha256) =
            bootstraps.read(settings.bootstrap_path).map_err(|e| {
                format!(
                    "tls_client_spiffe_bundle_bootstrap_path {:?}: {e}",
                    settings.bootstrap_path.display().to_string()
                )
            })?;
        let state = read_state(
            settings.state_path,
            key,
            trust_domain,
            settings.id,
            &bootstrap_sha256,
        )
        .map_err(|e| {
            format!(
                "tls_client_spiffe_bundle_state_path {:?}: {e}. Remove the file to start again \
                 from the bundle of tls_client_spiffe_bundle_bootstrap_path",
                settings.state_path.display().to_string()
            )
        })?;
        let mut stale = false;
        let (roots, from, persisted) = match state {
            StateRead::Held { parsed, roots } => {
                let mark = (roots.sha256().to_owned(), parsed.sequence);
                (roots, TrustFrom::StateFile, Some(mark))
            }
            StateRead::Stale(why) => {
                if !quiet {
                    tracing::warn!(
                        trust_domain,
                        state_path = %settings.state_path.display(),
                        bootstrap_path = %settings.bootstrap_path.display(),
                        bootstrap_sha256 = %bootstrap_sha256,
                        "SPIFFE state file not used: {why}. The bundle of the bootstrap file is \
                         held for the https_spiffe bundle endpoint, not the state file's. The \
                         state file is set aside (renamed to <name>.stale) when the source goes in \
                         force, so that it cannot be used again"
                    );
                }
                stale = true;
                (bootstrap, TrustFrom::Bootstrap, None)
            }
            StateRead::Missing => (bootstrap, TrustFrom::Bootstrap, None),
        };
        if !quiet {
            log_held(settings, trust_domain, &roots, from, now);
        }
        let state_place = StatePlace::of(settings.state_path).map_err(|e| {
            format!(
                "tls_client_spiffe_bundle_state_path {:?}: {e}",
                settings.state_path.display().to_string()
            )
        })?;
        let state_key = canonical(settings.state_path);
        Ok(Self {
            id: settings.id.to_owned(),
            bootstrap_path: settings.bootstrap_path.to_path_buf(),
            bootstrap_sha256,
            state_path: settings.state_path.to_path_buf(),
            write_lock: state_lock(&state_key),
            state_key,
            state_place,
            trust: Arc::new(Trust::new(roots, from)),
            persisted: Mutex::new(persisted),
            retired: AtomicBool::new(false),
            stale: AtomicBool::new(stale),
        })
    }

    /// When the state file was stale at load: rename it to `<name>.stale` in its directory
    /// (replacing an older one), so that a later config with the old bootstrap file, or the
    /// old settings, can never make it the bundle held again. Called when the source goes in
    /// force (at start, and by an agents reload right before the swap), not when a list is
    /// only checked. Under the state file's writers' lock, and only while the file is still
    /// stale for this source (`key`, `trust_domain`): a file a new fetch wrote is kept. Best
    /// effort: a failure is a warn line.
    pub(crate) fn set_aside_stale_state(&self, key: &str, trust_domain: &str) {
        if !self.stale.swap(false, Ordering::SeqCst) {
            return;
        }
        let (place, path, key, td, id, boot) = (
            self.state_place.clone(),
            self.state_path.clone(),
            key.to_owned(),
            trust_domain.to_owned(),
            self.id.clone(),
            self.bootstrap_sha256.clone(),
        );
        let run = move || set_aside(&place, &path, &key, &td, &id, &boot);
        match self.write_lock.clone().try_lock_owned() {
            Ok(guard) => {
                run();
                drop(guard);
            }
            Err(_) => match tokio::runtime::Handle::try_current() {
                Ok(handle) => {
                    let lock = self.write_lock.clone();
                    handle.spawn(async move {
                        let _writer = lock.lock().await;
                        run();
                    });
                }
                Err(_) => run(),
            },
        }
    }

    /// Whether the state file was stale at load and is still to be set aside.
    pub(crate) fn is_stale(&self) -> bool {
        self.stale.load(Ordering::SeqCst)
    }

    /// The settings that must be equal for a reload to keep a source's bundle.
    pub(crate) fn reload_key(&self) -> (&str, &str, &Path) {
        (&self.id, &self.bootstrap_sha256, &self.state_key)
    }

    /// The source was replaced by an agents reload: it writes the state file no more.
    pub(crate) fn retire(&self) {
        self.retired.store(true, Ordering::SeqCst);
    }

    pub(crate) fn retired(&self) -> bool {
        self.retired.load(Ordering::SeqCst)
    }
}

/// Rename the state file at `place` (`path` names it in the log) to `<name>.stale` when it is
/// still stale for the source of `key`, `trust_domain`, `endpoint_id` and `bootstrap_sha256`.
fn set_aside(
    place: &StatePlace,
    path: &Path,
    key: &str,
    trust_domain: &str,
    endpoint_id: &str,
    bootstrap_sha256: &str,
) {
    // The file on disk now, never one read before: it is about to be renamed.
    let now = place.read().and_then(|read| {
        judge_state(
            read.as_ref(),
            key,
            trust_domain,
            endpoint_id,
            bootstrap_sha256,
        )
    });
    if !matches!(now, Ok(StateRead::Stale(_))) {
        return;
    }
    match place.set_aside() {
        Ok(()) => tracing::info!(
            trust_domain,
            state_path = %path.display(),
            set_aside_as = %format_args!("{}.stale", path.display()),
            "SPIFFE state file not used, set aside: it can no longer be the bundle held"
        ),
        Err(e) => tracing::warn!(
            trust_domain,
            state_path = %path.display(),
            error = %e,
            "SPIFFE state file not used, and it could not be set aside: remove it, or a later \
             config with the bootstrap file it was written with makes it the bundle held again"
        ),
    }
}

/// Log what a source holds for its bundle endpoint, and warn of a directory of the state file
/// that others can change and of a bundle with no root within its dates.
fn log_held(settings: &Settings<'_>, trust_domain: &str, roots: &Roots, from: TrustFrom, now: i64) {
    #[cfg(unix)]
    {
        if let Ok(dir) = state_dir(settings.state_path) {
            let euid = rustix::process::geteuid().as_raw();
            if let Some(why) = state_dir_warning(dir.uid, euid, dir.mode) {
                tracing::warn!(
                    trust_domain,
                    state_path = %settings.state_path.display(),
                    "the directory of tls_client_spiffe_bundle_state_path {why}. Give the \
                     directory to the server's user alone (mode 0700)"
                );
            }
        }
    }
    tracing::info!(
        trust_domain,
        endpoint_spiffe_id = settings.id,
        endpoint_trust = from.label(),
        roots_sha256 = roots.sha256(),
        roots_in_date = roots.in_date_count(now),
        "SPIFFE bundle held for the https_spiffe bundle endpoint"
    );
    if roots.in_date_count(now) == 0 {
        tracing::warn!(
            trust_domain,
            endpoint_trust = from.label(),
            "no root of the SPIFFE bundle held for the https_spiffe bundle endpoint is \
             within its dates: no fetch can succeed. Put the trust domain's current bundle \
             in tls_client_spiffe_bundle_bootstrap_path, remove the state file, and reload \
             (a new bootstrap file wins over the state file in any case, and the server sets \
             the old state file aside)"
        );
    }
}

/// Why the directory of the state file should be warned of, from its owner `uid` and `mode`
/// and the server's `euid`: someone other than the server's user can change what is in it.
pub(crate) fn state_dir_warning(uid: u32, euid: u32, mode: u32) -> Option<&'static str> {
    if uid != euid {
        return Some(
            "is not owned by the user the server runs as: its owner can remove or replace the \
             state file, and so make the server hold the bootstrap bundle, an older bundle or \
             refuse to start",
        );
    }
    if mode & 0o022 == 0 {
        return None;
    }
    if mode & 0o1000 != 0 {
        return Some(
            "is writable by its group or by others, with the sticky bit: they cannot remove or \
             rename the server's state file, but while it does not exist they can create a \
             file of their own in its place, which refuses the start",
        );
    }
    Some(
        "is writable by its group or by others: they can remove or replace the state file, and \
         so make the server hold the bootstrap bundle, an older bundle or refuse to start",
    )
}

/// The directory of a file path (`.` for a bare name).
fn parent_dir(path: &Path) -> &Path {
    match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    }
}

/// `path` with its directory made canonical (symbolic links and `..` resolved) and its file
/// name kept, so that two spellings of one file compare equal even before the file exists.
/// Absolute without resolving anything when the directory cannot be read.
pub(crate) fn canonical(path: &Path) -> PathBuf {
    // A tenant's files were resolved when they were read.
    if crate::tenancy::files::holds(path) {
        return path.to_path_buf();
    }
    let absolute = || std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let Some(name) = path.file_name() else {
        return absolute();
    };
    match std::fs::canonicalize(parent_dir(path)) {
        Ok(dir) => dir.join(name),
        Err(_) => absolute(),
    }
}

/// The writers' lock of the state file `key` (a [`canonical`] path), one per path in the
/// process while a source holds it.
fn state_lock(key: &Path) -> Arc<tokio::sync::Mutex<()>> {
    type Locks = BTreeMap<PathBuf, Weak<tokio::sync::Mutex<()>>>;
    static LOCKS: Mutex<Locks> = Mutex::new(Locks::new());
    let mut locks = LOCKS.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(lock) = locks.get(key).and_then(Weak::upgrade) {
        return lock;
    }
    let lock = Arc::new(tokio::sync::Mutex::new(()));
    locks.insert(key.to_path_buf(), Arc::downgrade(&lock));
    if crate::client_spiffe::walk_at(locks.len()) {
        locks.retain(|_, w| w.strong_count() > 0);
    }
    lock
}

/// The owner and mode rule of the state file on Unix: owned by `euid` (the user the server
/// runs as, which writes it) and not writable by its group or by others.
pub(crate) fn owner_and_mode(uid: u32, euid: u32, mode: u32) -> Result<(), &'static str> {
    if mode & 0o022 != 0 {
        return Err(
            "the file is writable by its group or by others; the server writes it with \
                    mode 0600",
        );
    }
    if uid != euid {
        return Err("the file is not owned by the user the server runs as, which writes it");
    }
    Ok(())
}

/// Open `path` for reading, with `O_NONBLOCK` on Unix so that a FIFO does not block the open
/// (the caller then refuses what is not a regular file). Without `follow`, a symbolic link is
/// refused by the open itself (`O_NOFOLLOW`) on Unix, and by a check before the open
/// elsewhere.
fn open(path: &Path, follow: bool) -> std::io::Result<std::fs::File> {
    #[cfg(unix)]
    if follow {
        use std::os::unix::fs::OpenOptionsExt;
        return std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed())
            .open(path);
    }
    #[cfg(not(unix))]
    if follow {
        return std::fs::File::open(path);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(flags.bits().cast_signed())
            .open(path)
    }
    #[cfg(not(unix))]
    {
        if std::fs::symlink_metadata(path)?.file_type().is_symlink() {
            return Err(std::io::Error::other(SymlinkRefused));
        }
        std::fs::File::open(path)
    }
}

/// Whether an open without following failed on a symbolic link.
fn is_symlink_refusal(e: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        e.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error())
    }
    #[cfg(not(unix))]
    {
        e.get_ref()
            .is_some_and(|inner| inner.is::<SymlinkRefused>())
    }
}

/// The error of [`open`] for a symbolic link where the platform has no `O_NOFOLLOW`.
#[cfg(not(unix))]
#[derive(Debug)]
struct SymlinkRefused;

#[cfg(not(unix))]
impl std::fmt::Display for SymlinkRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("a symbolic link")
    }
}

#[cfg(not(unix))]
impl std::error::Error for SymlinkRefused {}

/// The bytes of a small regular file (a symbolic link to one is followed when `follow`),
/// checked on the open file, read with a bound. `Ok(None)` when it does not exist.
fn read_small(
    path: &Path,
    max: usize,
    follow: bool,
) -> Result<Option<(Vec<u8>, std::fs::File)>, String> {
    read_opened(open(path, follow), max, follow)
}

/// [`read_small`] of a file opened as `file`.
fn read_opened(
    file: std::io::Result<std::fs::File>,
    max: usize,
    follow: bool,
) -> Result<Option<(Vec<u8>, std::fs::File)>, String> {
    use std::io::Read;
    let unreadable = |e: std::io::Error| format!("cannot read the file ({e})");
    let file = match file {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if !follow && is_symlink_refusal(&e) => {
            return Err("not a regular file (a symbolic link is refused)".into())
        }
        Err(e) => return Err(unreadable(e)),
    };
    let meta = file.metadata().map_err(unreadable)?;
    if !meta.is_file() {
        return Err("not a regular file".into());
    }
    let too_big = || format!("the file is larger than {} KiB", max / 1024);
    if meta.len() > max as u64 {
        return Err(too_big());
    }
    let mut bytes = Vec::new();
    (&file)
        .take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(unreadable)?;
    if bytes.len() > max {
        return Err(too_big());
    }
    Ok(Some((bytes, file)))
}

/// A bundle document read by the rules of a fetched one, as roots.
fn bundle_roots(doc: &Value) -> Result<(Parsed, Arc<Roots>), String> {
    let parsed = crate::client_spiffe::parse(doc)?;
    let roots = Roots::new(parsed.roots.clone())?;
    Ok((parsed, Arc::new(roots)))
}

/// The bootstrap bundle file: a SPIFFE bundle document, by the rules of a fetched one; its
/// roots and the SHA-256 of the file's bytes. A symbolic link is followed: the operator's
/// file, which a Kubernetes ConfigMap or Secret volume mounts as one.
pub(crate) fn read_bootstrap(path: &Path) -> Result<(Arc<Roots>, String), String> {
    // A tenant's state being built: the bytes its tenants reload checked
    // (`crate::tenancy::files`).
    let bytes = match crate::tenancy::files::checked(path, MAX_BUNDLE_BYTES as u64) {
        Some(checked) => checked?,
        None => {
            read_small(path, MAX_BUNDLE_BYTES, true)?
                .ok_or_else(|| "cannot read the file (it does not exist)".to_owned())?
                .0
        }
    };
    let doc = crate::idp::jwks::key_document(&bytes).map_err(|e| {
        format!(
            "not a JSON document in which each member stands once (a SPIFFE bundle, as \
             `spire-server bundle show -format spiffe` prints it): {e}"
        )
    })?;
    let (_, roots) = bundle_roots(&doc)?;
    Ok((roots, hex::encode(Sha256::digest(&bytes))))
}

/// What the state file gives the source.
pub(crate) enum StateRead {
    /// There is no state file.
    Missing,
    /// A state file of this source: its bundle is the one held.
    Held { parsed: Parsed, roots: Arc<Roots> },
    /// A good state file written with another bootstrap file than today's, or for other
    /// settings than the entry's (why, for the warning): the bootstrap bundle is held, and the
    /// next good fetch replaces the file.
    Stale(&'static str),
}

/// The members of a state file, all of them.
const STATE_MEMBERS: [&str; 7] = [
    "attenuo_spiffe_bundle_state",
    "bundle_url",
    "trust_domain",
    "endpoint_spiffe_id",
    "bootstrap_sha256",
    "fetched_at",
    "bundle",
];

/// The state file for the source of `key`, `trust_domain` and `endpoint_id`, whose bootstrap
/// file has the SHA-256 `bootstrap_sha256` today. See the module docs for the rules. A
/// tenant's, while its files are checked, is the one read with them
/// ([`crate::tenancy::files::written`]).
pub(crate) fn read_state(
    path: &Path,
    key: &str,
    trust_domain: &str,
    endpoint_id: &str,
    bootstrap_sha256: &str,
) -> Result<StateRead, String> {
    let judge = |read: &Result<Option<ReadFile>, String>| {
        let read = read.as_ref().map_err(Clone::clone)?;
        judge_state(
            read.as_ref(),
            key,
            trust_domain,
            endpoint_id,
            bootstrap_sha256,
        )
    };
    match crate::tenancy::files::written(path) {
        Some(read) => judge(&read?.file),
        None => judge(&state_on_disk(path)),
    }
}

/// The state file at `path` as it is on disk now, `None` when there is none.
fn state_on_disk(path: &Path) -> Result<Option<ReadFile>, String> {
    let Some((bytes, file)) = read_small(path, MAX_STATE_BYTES, false)? else {
        return Ok(None);
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot read the file ({e})"))?;
    Ok(Some(with_owner(bytes, &meta)))
}

/// A tenant's state file at `place` in its open directory `dir`, `None` when there is none. As
/// any file of a tenant, it must be the tenant's own before and after the read
/// ([`crate::tenancy::paths::its_own`]). The server itself may replace it meanwhile, with a
/// bundle just fetched, so a file that was replaced is opened and read again, twice at most.
fn state_in(
    dir: &crate::tenancy::beneath::Dir,
    place: &WrittenPlace,
) -> Result<Option<ReadFile>, String> {
    let mut left = 2;
    loop {
        match state_once(dir, place)? {
            Err(NotOwn::Replaced) if left > 0 => left -= 1,
            Err(why) => return Err(format!("the file {why}")),
            Ok(read) => return Ok(read),
        }
    }
}

/// One read of [`state_in`]: the inner error is what the looks at the name say.
fn state_once(
    dir: &crate::tenancy::beneath::Dir,
    place: &WrittenPlace,
) -> Result<Result<Option<ReadFile>, NotOwn>, String> {
    let own = |file: &std::fs::File| its_own(dir, place.name(), file);
    let opened = dir.open_file(place.name());
    if let Ok(Err(why)) = opened.as_ref().map(own) {
        return Ok(Err(why));
    }
    let Some((bytes, file)) = read_opened(opened, MAX_STATE_BYTES, false)? else {
        return Ok(Ok(None));
    };
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot read the file ({e})"))?;
    Ok(own(&file).map(|()| Some(with_owner(bytes, &meta))))
}

/// `bytes`, with the owner and mode of the file they were read from.
fn with_owner(bytes: Vec<u8>, meta: &std::fs::Metadata) -> ReadFile {
    #[cfg(unix)]
    let (uid, mode) = {
        use std::os::unix::fs::MetadataExt;
        (meta.uid(), meta.mode())
    };
    #[cfg(not(unix))]
    let (uid, mode) = {
        let _ = meta;
        (0, 0)
    };
    ReadFile {
        bytes: bytes.into(),
        uid,
        mode,
    }
}

/// The state file at `canonical` in the tenant's directory `tenant`, and its own directory, both
/// through one open handle, for the tenant's checked files ([`crate::tenancy::files`]).
///
/// # Errors
///
/// When `canonical` is no place of that directory.
pub(crate) fn read_written(tenant: &TenantDir, canonical: &Path) -> Result<WrittenFile, String> {
    let place = tenant.written_place(canonical)?;
    let unreadable = |e: std::io::Error| format!("its directory cannot be read ({e})");
    let (file, dir) = match tenant.dir_of(&place) {
        Ok(dir) => {
            let state = dir.owner_and_mode().map(|(uid, mode)| DirState {
                is_dir: true,
                uid,
                mode,
            });
            (state_in(&dir, &place), state.map_err(unreadable))
        }
        Err(e) => {
            let why = unreadable(e);
            (Err(why.clone()), Err(why))
        }
    };
    Ok(WrittenFile { place, file, dir })
}

/// The directory of the state file `path` as it is now.
fn dir_on_disk(path: &Path) -> Result<DirState, String> {
    let meta = std::fs::metadata(parent_dir(path))
        .map_err(|e| format!("its directory cannot be read ({e})"))?;
    #[cfg(unix)]
    let (uid, mode) = {
        use std::os::unix::fs::MetadataExt;
        (meta.uid(), meta.mode())
    };
    #[cfg(not(unix))]
    let (uid, mode) = (0, 0);
    Ok(DirState {
        is_dir: meta.is_dir(),
        uid,
        mode,
    })
}

/// The directory of the state file `path`: [`dir_on_disk`], or as it was read with a tenant's
/// files.
fn state_dir(path: &Path) -> Result<DirState, String> {
    match crate::tenancy::files::written(path) {
        Some(read) => read?.dir.clone(),
        None => dir_on_disk(path),
    }
}

/// What the state file `read` gives the source ([`read_state`]).
fn judge_state(
    read: Option<&ReadFile>,
    key: &str,
    trust_domain: &str,
    endpoint_id: &str,
    bootstrap_sha256: &str,
) -> Result<StateRead, String> {
    let Some(read) = read else {
        return Ok(StateRead::Missing);
    };
    #[cfg(unix)]
    owner_and_mode(read.uid, rustix::process::geteuid().as_raw(), read.mode)?;
    let doc = crate::idp::jwks::key_document(&read.bytes)
        .map_err(|e| format!("not a JSON document in which each member stands once: {e}"))?;
    let Some(obj) = doc.as_object() else {
        return Err("not a JSON object".into());
    };
    // The version first, so that a file of another version is named as such.
    if obj
        .get("attenuo_spiffe_bundle_state")
        .and_then(Value::as_u64)
        != Some(STATE_FORMAT)
    {
        return Err(format!(
            "attenuo_spiffe_bundle_state is not {STATE_FORMAT}, the only version this server \
             reads (an earlier build wrote version 1)"
        ));
    }
    if obj.len() != STATE_MEMBERS.len() || !STATE_MEMBERS.iter().all(|m| obj.contains_key(*m)) {
        return Err(format!(
            "not a state file of this server: it must hold exactly the members {}",
            STATE_MEMBERS.join(", ")
        ));
    }
    if obj["fetched_at"].as_i64().is_none() {
        return Err("fetched_at is not an integer".into());
    }
    let Some(recorded) = obj["bootstrap_sha256"].as_str() else {
        return Err("bootstrap_sha256 is not a string".into());
    };
    let (parsed, roots) =
        bundle_roots(&obj["bundle"]).map_err(|e| format!("its bundle is refused: {e}"))?;
    // A new bootstrap file wins over everything the state file says: the operator's way out.
    if recorded != bootstrap_sha256 {
        return Ok(StateRead::Stale(
            "the bootstrap file changed since the state file was written",
        ));
    }
    let matches = |member: &str, want: &str| obj[member].as_str() == Some(want);
    if !matches("bundle_url", key)
        || !matches("trust_domain", trust_domain)
        || !matches("endpoint_spiffe_id", endpoint_id)
    {
        return Ok(StateRead::Stale(
            "the state file was written for another bundle URL, trust domain or endpoint \
             SPIFFE ID than the entry's",
        ));
    }
    Ok(StateRead::Held { parsed, roots })
}

/// The state file's content for a bundle of `roots` and `sequence` that a fetch at
/// `fetched_at` put in force, for the source of `key`, `trust_domain` and `endpoint_id`
/// whose bootstrap file has the SHA-256 `bootstrap_sha256`. The bundle holds one `x509-svid`
/// key per root, with the root alone in `x5c`, and the `spiffe_sequence`: what
/// [`crate::client_spiffe::parse`] reads back.
pub(crate) fn state_document(
    key: &str,
    trust_domain: &str,
    endpoint_id: &str,
    bootstrap_sha256: &str,
    fetched_at: i64,
    roots: &[CertificateDer<'_>],
    sequence: Option<u64>,
) -> Vec<u8> {
    let keys: Vec<Value> = roots
        .iter()
        .map(|r| {
            json!({"use": "x509-svid",
                   "x5c": [base64::engine::general_purpose::STANDARD.encode(r.as_ref())]})
        })
        .collect();
    let mut bundle = json!({ "keys": keys });
    if let Some(s) = sequence {
        bundle["spiffe_sequence"] = s.into();
    }
    let doc = json!({
        "attenuo_spiffe_bundle_state": STATE_FORMAT,
        "bundle_url": key,
        "trust_domain": trust_domain,
        "endpoint_spiffe_id": endpoint_id,
        "bootstrap_sha256": bootstrap_sha256,
        "fetched_at": fetched_at,
        "bundle": bundle,
    });
    let mut out = serde_json::to_vec_pretty(&doc).unwrap_or_default();
    out.push(b'\n');
    out
}

/// A name for the file that is renamed over `name` once it is written, new at each call.
fn temporary_name(name: &str) -> String {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    format!(".{name}.{}.{n}.tmp", std::process::id())
}

/// [`StatePlace::write`] for the platform's state file at `path`.
pub(crate) fn write_state(path: &Path, bytes: &[u8]) -> std::io::Result<Placed> {
    use std::io::Write;
    let dir = parent_dir(path);
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = dir.join(temporary_name(&name));
    let written = (|| {
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut file = o.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    #[cfg(unix)]
    if let Err(e) = std::fs::File::open(dir).and_then(|dir| dir.sync_all()) {
        return Ok(Placed::NotFlushed(e));
    }
    Ok(Placed::Flushed)
}

/// Whether the state file's directory exists: checked at start, since the file is written
/// only after a fetch.
pub(crate) fn check_state_dir(path: &Path) -> Result<(), String> {
    if path.file_name().is_none() {
        return Err("names no file".into());
    }
    if state_dir(path)?.is_dir {
        Ok(())
    } else {
        Err("its directory is not a directory".into())
    }
}

/// Why the endpoint's certificate was refused, in the fetch error of the log. Its `Debug` is
/// its text, since rustls shows the cause of a refused certificate with `Debug`.
struct Refused(String);

impl std::fmt::Debug for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, f)
    }
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the bundle endpoint's X.509-SVID is refused (https_spiffe): {}",
            self.0
        )
    }
}

impl std::error::Error for Refused {}

/// The `keyUsage` (2.5.29.15) rule of X509-SVID §4.3 for a leaf: present, with
/// `digitalSignature`, without `keyCertSign` and `cRLSign`.
fn key_usage_ok(cert: &[u8]) -> Result<(), &'static str> {
    let unreadable = "its keyUsage extension cannot be read";
    let Some(ext) = crate::client_pki::extension(cert, &[0x55, 0x1d, 0x0f]) else {
        return Err(unreadable);
    };
    let Some(value) = ext else {
        return Err("it has no keyUsage extension (an X.509-SVID has one, with digitalSignature)");
    };
    let Some((bits, rest)) = crate::client_pki::expect(value, 0x03) else {
        return Err(unreadable);
    };
    let Some((&unused, bytes)) = bits.split_first() else {
        return Err(unreadable);
    };
    if !rest.is_empty() || unused > 7 {
        return Err(unreadable);
    }
    let first = bytes.first().copied().unwrap_or(0);
    if first & 0x80 == 0 {
        return Err("its keyUsage has no digitalSignature");
    }
    // keyCertSign (bit 5) and cRLSign (bit 6).
    if first & 0x06 != 0 {
        return Err(
            "its keyUsage has keyCertSign or cRLSign, which an X.509-SVID leaf must not have",
        );
    }
    Ok(())
}

/// The check of the module docs: `end_entity` (with `intermediates`) is an X.509-SVID for
/// `id` that chains to a root of `roots` within its dates at `now` (Unix seconds).
pub(crate) fn check_svid(
    id: &str,
    roots: &Roots,
    end_entity: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    now: i64,
) -> Result<(), String> {
    if intermediates.len() > crate::client_cert::MAX_INTERMEDIATES {
        return Err(format!(
            "it was sent with {} intermediates; at most {} are read",
            intermediates.len(),
            crate::client_cert::MAX_INTERMEDIATES
        ));
    }
    let Some(anchors) = roots.in_date(now) else {
        return Err("no root of the bundle held for the endpoint is within its dates".into());
    };
    let store = rustls::RootCertStore {
        roots: anchors.trust_anchors().to_vec(),
    };
    let parsed = rustls::server::ParsedCertificate::try_from(end_entity)
        .map_err(|e| format!("it cannot be read ({e})"))?;
    let useful = crate::client_pki::useful_intermediates(end_entity.as_ref(), intermediates);
    let at = UnixTime::since_unix_epoch(std::time::Duration::from_secs(
        u64::try_from(now).unwrap_or(0),
    ));
    rustls::client::verify_server_cert_signed_by_trust_anchor(
        &parsed,
        &store,
        &useful,
        at,
        crate::client_cert::provider()
            .signature_verification_algorithms
            .all,
    )
    .map_err(|e| format!("it does not chain to a root of the bundle held ({e})"))?;
    if crate::client_pki::is_ca(end_entity.as_ref()) {
        return Err("it is a CA certificate (basicConstraints CA:TRUE)".into());
    }
    key_usage_ok(end_entity.as_ref()).map_err(str::to_owned)?;
    let ee =
        webpki::EndEntityCert::try_from(end_entity).map_err(|_| "it cannot be read".to_owned())?;
    // Counted in the DER, every encoding of a URI name included; then read.
    match crate::client_pki::uri_name_count(end_entity.as_ref()) {
        None => return Err("its subjectAltName extension cannot be read".into()),
        Some(1) => {}
        Some(n) => {
            return Err(format!(
                "it carries {n} URI names; an X.509-SVID carries exactly one"
            ))
        }
    }
    let names: Vec<&str> = ee.valid_uri_names().collect();
    if names.len() != 1 {
        return Err(
            "its one URI name cannot be read (it is not UTF-8 text, or not encoded as a \
             primitive [6])"
                .into(),
        );
    }
    if names[0] != id {
        let shown: String = names[0].chars().take(LOGGED_NAME_CHARS).collect();
        return Err(format!(
            "its SPIFFE ID {shown:?} is not tls_client_spiffe_bundle_endpoint_spiffe_id {id:?}"
        ));
    }
    Ok(())
}

/// The TLS check of an `https_spiffe` bundle endpoint ([`check_svid`] against the bundle
/// held), with rustls's own handshake signature checks.
pub(crate) struct SvidVerifier {
    id: String,
    trust: Arc<Trust>,
    clock: Arc<dyn attenuo_core::Clock>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl std::fmt::Debug for SvidVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SvidVerifier")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl ServerCertVerifier for SvidVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        // No host name check in this profile: the SPIFFE ID is the endpoint's name.
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        // The server's clock, as for every other date of the bundle source.
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let now = self.clock.now_utc().unix_timestamp();
        let (roots, _) = self.trust.get();
        check_svid(&self.id, &roots, end_entity, intermediates, now).map_err(|e| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::Other(rustls::OtherError(
                Arc::new(Refused(e)),
            )))
        })?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The HTTP client of an `https_spiffe` source: [`SvidVerifier`] for `id` against `trust`,
/// no session resumption, a new connection per fetch, `https://` only.
pub(crate) fn client(
    id: &str,
    trust: Arc<Trust>,
    clock: Arc<dyn attenuo_core::Clock>,
) -> Result<crate::idp::jwks::FetchClient, String> {
    let verifier = Arc::new(SvidVerifier {
        id: id.to_owned(),
        trust,
        clock,
        provider: attenuo_tls::outgoing_provider(),
    });
    let mut config = rustls::ClientConfig::builder_with_provider(attenuo_tls::outgoing_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("the TLS configuration cannot be made ({e})"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    // A resumed session skips the certificate check: every fetch is checked against the
    // bundle held at that time.
    config.resumption = rustls::client::Resumption::disabled();
    crate::idp::jwks::fetch_client_with_tls(crate::client_spiffe::FETCH_TIMEOUT, config)
}

#[cfg(test)]
mod tests {
    //! Real TLS sockets: a bundle endpoint on 127.0.0.1 whose certificate and bundle a test
    //! swaps, and certificates made here.

    use super::*;
    use crate::client_spiffe::{BundleSource, Profile, Sources, NEVER_FETCHED};
    use attenuo_core::Clock as _;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const TD: &str = "example.org";
    const ENDPOINT_ID: &str = "spiffe://example.org/spire/server";

    /// A CA made for one test.
    struct TestCa {
        params: rcgen::CertificateParams,
        key: rcgen::KeyPair,
        cert: rcgen::Certificate,
    }

    impl TestCa {
        fn new(name: &str) -> Self {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params
                .distinguished_name
                .push(rcgen::DnType::CommonName, name);
            params.key_usages = vec![
                rcgen::KeyUsagePurpose::KeyCertSign,
                rcgen::KeyUsagePurpose::CrlSign,
            ];
            let cert = params.self_signed(&key).unwrap();
            Self { params, key, cert }
        }

        /// A certificate this CA issues, as SPIRE issues its server's X.509-SVID (the
        /// endpoint's SPIFFE ID as the one URI name, `digitalSignature`, `serverAuth` and
        /// `clientAuth`, valid from a day ago for 30 days), then `edit`; with its key.
        fn svid(
            &self,
            edit: impl FnOnce(&mut rcgen::CertificateParams),
        ) -> (
            Vec<CertificateDer<'static>>,
            rustls::pki_types::PrivateKeyDer<'static>,
        ) {
            let key = rcgen::KeyPair::generate().unwrap();
            let now = time::OffsetDateTime::now_utc();
            let mut p = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            p.subject_alt_names = vec![uri(ENDPOINT_ID)];
            p.is_ca = rcgen::IsCa::ExplicitNoCa;
            p.key_usages = vec![
                rcgen::KeyUsagePurpose::DigitalSignature,
                rcgen::KeyUsagePurpose::KeyEncipherment,
                rcgen::KeyUsagePurpose::KeyAgreement,
            ];
            p.extended_key_usages = vec![
                rcgen::ExtendedKeyUsagePurpose::ServerAuth,
                rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            ];
            p.not_before = now - time::Duration::days(1);
            p.not_after = now + time::Duration::days(30);
            edit(&mut p);
            let cert = p
                .signed_by(&key, &rcgen::Issuer::from_params(&self.params, &self.key))
                .unwrap();
            (
                vec![cert.der().clone()],
                rustls::pki_types::PrivateKeyDer::Pkcs8(key.serialize_der().into()),
            )
        }
    }

    fn uri(u: &str) -> rcgen::SanType {
        rcgen::SanType::URI(u.try_into().unwrap())
    }

    /// The bundle document of `roots`.
    fn doc(roots: &[&TestCa], sequence: u64) -> Value {
        let keys: Vec<Value> = roots
            .iter()
            .map(|r| {
                json!({"use": "x509-svid", "kty": "EC", "crv": "P-256",
                       "x5c": [base64::engine::general_purpose::STANDARD.encode(r.cert.der())]})
            })
            .collect();
        json!({"keys": keys, "spiffe_sequence": sequence})
    }

    type Identity = (
        Vec<CertificateDer<'static>>,
        rustls::pki_types::PrivateKeyDer<'static>,
    );

    /// A bundle endpoint on 127.0.0.1: TLS with the identity set last, answering every
    /// request with the document set last. Counts the handshakes that succeeded.
    struct TestEndpoint {
        port: u16,
        now: Arc<Mutex<(Arc<rustls::ServerConfig>, Vec<u8>)>>,
        handshakes: Arc<AtomicUsize>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Drop for TestEndpoint {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    /// Post-quantum only: whoever connects here has to offer it (ADR-0048).
    fn server_config(id: Identity) -> Arc<rustls::ServerConfig> {
        let provider = attenuo_tls::provider(attenuo_tls::KeyExchange::RequirePostQuantum);
        server_config_with(provider, id)
    }

    fn server_config_with(
        provider: Arc<rustls::crypto::CryptoProvider>,
        id: Identity,
    ) -> Arc<rustls::ServerConfig> {
        Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(id.0, id.1)
                .unwrap(),
        )
    }

    /// The answer to a request: a keep-alive one, so that only the client decides whether a
    /// connection is used again.
    fn answer(doc: &Value) -> Vec<u8> {
        let body = doc.to_string();
        format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\
             \r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    impl TestEndpoint {
        async fn start(id: Identity, doc: &Value) -> Self {
            Self::start_config(server_config(id), doc).await
        }

        /// The endpoint with a TLS configuration of the test's own.
        async fn start_config(config: Arc<rustls::ServerConfig>, doc: &Value) -> Self {
            let now = Arc::new(Mutex::new((config, answer(doc))));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let handshakes = Arc::new(AtomicUsize::new(0));
            let (n, h) = (now.clone(), handshakes.clone());
            let task = tokio::spawn(async move {
                loop {
                    let Ok((tcp, _)) = listener.accept().await else {
                        return;
                    };
                    let config = n.lock().unwrap().0.clone();
                    let (n, h) = (n.clone(), h.clone());
                    tokio::spawn(async move {
                        let acceptor = tokio_rustls::TlsAcceptor::from(config);
                        let Ok(mut tls) = acceptor.accept(tcp).await else {
                            return;
                        };
                        h.fetch_add(1, Ordering::SeqCst);
                        // Every request of the connection, until the client closes it.
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 1024];
                        loop {
                            while let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                buf.drain(..end + 4);
                                let answer = n.lock().unwrap().1.clone();
                                if tls.write_all(&answer).await.is_err() {
                                    return;
                                }
                            }
                            match tls.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                            }
                        }
                    });
                }
            });
            Self {
                port,
                now,
                handshakes,
                task,
            }
        }

        fn set(&self, id: Identity, doc: &Value) {
            self.set_config(server_config(id), doc);
        }

        fn set_config(&self, config: Arc<rustls::ServerConfig>, doc: &Value) {
            *self.now.lock().unwrap() = (config, answer(doc));
        }

        fn url(&self) -> String {
            format!("https://127.0.0.1:{}/bundle", self.port)
        }

        fn handshakes(&self) -> usize {
            self.handshakes.load(Ordering::SeqCst)
        }
    }

    /// The files of an `https_spiffe` source.
    struct Files {
        dir: tempfile::TempDir,
    }

    impl Files {
        fn new(bootstrap: &[&TestCa]) -> Self {
            let f = Self {
                dir: tempfile::tempdir().unwrap(),
            };
            f.bootstrap(bootstrap);
            f
        }

        fn bootstrap(&self, roots: &[&TestCa]) {
            std::fs::write(self.bootstrap_path(), doc(roots, 1).to_string()).unwrap();
        }

        fn bootstrap_path(&self) -> PathBuf {
            self.dir.path().join("bootstrap.json")
        }

        fn state_path(&self) -> PathBuf {
            self.dir.path().join("state.json")
        }
    }

    /// The `https_spiffe` source of `url` with `files`, as a start (or a restart) makes it.
    fn source(
        clock: &Arc<attenuo_core::ManualClock>,
        url: &str,
        files: &Files,
    ) -> Result<BundleSource, String> {
        let (b, s) = (files.bootstrap_path(), files.state_path());
        let settings = Settings {
            id: ENDPOINT_ID,
            bootstrap_path: &b,
            state_path: &s,
        };
        Sources::new(clock.clone(), None, Vec::new()).source(url, TD, Profile::Spiffe(&settings))
    }

    fn now(clock: &attenuo_core::ManualClock) -> i64 {
        clock.now_utc().unix_timestamp()
    }

    fn sha(roots: &[&TestCa]) -> String {
        crate::client_spiffe::roots_sha256(
            &roots
                .iter()
                .map(|r| r.cert.der().clone())
                .collect::<Vec<_>>(),
        )
    }

    /// The roots the source's endpoint trust holds, and where they came from.
    fn held(s: &BundleSource) -> (String, TrustFrom) {
        let (roots, from) = s.inner.endpoint.as_ref().unwrap().trust.get();
        (roots.sha256().to_owned(), from)
    }

    /// One fetch of the source's endpoint with its own client, outside the source's timers:
    /// the error text of a refusal.
    async fn fetch(s: &BundleSource) -> Result<Value, String> {
        crate::idp::jwks::fetch_json(&s.inner.client, &s.inner.url, MAX_BUNDLE_BYTES).await
    }

    /// What the state file gives a source of `s`'s settings and today's bootstrap file.
    fn state_of(files: &Files, s: &BundleSource) -> Result<StateRead, String> {
        read_state(
            &files.state_path(),
            &s.inner.key,
            TD,
            ENDPOINT_ID,
            &boot_sha(files),
        )
    }

    /// The SHA-256 of the bootstrap file's bytes.
    fn boot_sha(files: &Files) -> String {
        hex::encode(Sha256::digest(
            std::fs::read(files.bootstrap_path()).unwrap(),
        ))
    }

    /// Whether the state file holds the roots `want` for `s` and today's bootstrap file, once
    /// a write reached it (the write runs after the fetch answered its callers).
    async fn state_roots(files: &Files, s: &BundleSource, want: &str) -> bool {
        for _ in 0..250 {
            if let Ok(StateRead::Held { roots, .. }) = state_of(files, s) {
                if roots.sha256() == want {
                    return true;
                }
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    /// What `f` logs, and its result.
    fn logged<T>(f: impl FnOnce() -> T) -> (T, String) {
        #[derive(Clone, Default)]
        struct Buf(Arc<Mutex<Vec<u8>>>);
        impl std::io::Write for Buf {
            fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(b);
                Ok(b.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let buf = Buf::default();
        let w = buf.clone();
        let sub = tracing_subscriber::fmt()
            .with_writer(move || w.clone())
            .with_ansi(false)
            .finish();
        // A second dispatcher that lives as long as the process. Without it, a
        // test's dispatcher can be the only one when another test drops its own,
        // and tracing's cached callsite interest and max level, rebuilt from the
        // dispatchers alive at that moment, can then leave this test's events off.
        static KEEP: std::sync::OnceLock<tracing::Dispatch> = std::sync::OnceLock::new();
        KEEP.get_or_init(|| tracing::Dispatch::new(tracing_subscriber::registry()));
        let out = tracing::subscriber::with_default(sub, f);
        let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        (out, text)
    }

    #[tokio::test]
    async fn a_good_svid_is_accepted_and_its_bundle_kept() {
        let root = TestCa::new("example.org SPIRE root");
        let endpoint = TestEndpoint::start(root.svid(|_| {}), &doc(&[&root], 1)).await;
        let files = Files::new(&[&root]);
        let clock = attenuo_core::ManualClock::new();
        let s = source(&clock, &endpoint.url(), &files).unwrap();
        assert_eq!(held(&s), (sha(&[&root]), TrustFrom::Bootstrap));
        let b = s.bundle(now(&clock), |_| true).await.unwrap();
        assert_eq!(b.roots.sha256(), sha(&[&root]));
        assert_eq!(held(&s), (sha(&[&root]), TrustFrom::Fetched));
        assert!(state_roots(&files, &s, &sha(&[&root])).await);
        // The endpoint keeps connections open; the client does not use one again: every fetch
        // is a full handshake, checked against the bundle held then.
        assert_eq!(endpoint.handshakes(), 1);
        let counted = attenuo_tls::outgoing_key_exchanges()
            .any(|(to, group, n)| to == "key_url" && group == "x25519mlkem768" && n > 0);
        assert!(counted);
        assert!(fetch(&s).await.is_ok());
        assert_eq!(endpoint.handshakes(), 2, "one handshake per fetch");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(files.state_path())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // No temporary file is left next to it.
        let names: Vec<String> = std::fs::read_dir(files.dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert!(names.iter().all(|n| !n.ends_with(".tmp")), "{names:?}");
        // TLS 1.2 too: the handshake signature is checked by rustls's own function. That
        // version has no post-quantum key exchange, so this endpoint takes the older groups.
        let provider = crate::client_cert::provider();
        endpoint.set_config(
            server_config_with(provider.clone(), root.svid(|_| {})),
            &doc(&[&root], 1),
        );
        let verifier = Arc::new(SvidVerifier {
            id: ENDPOINT_ID.into(),
            trust: s.inner.endpoint.as_ref().unwrap().trust.clone(),
            clock: clock.clone(),
            provider: provider.clone(),
        });
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS12])
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(verifier)
            .with_no_client_auth();
        config.resumption = rustls::client::Resumption::disabled();
        let tls12 =
            crate::idp::jwks::fetch_client_with_tls(Duration::from_secs(5), config).unwrap();
        assert!(
            crate::idp::jwks::fetch_json(&tls12, &endpoint.url(), MAX_BUNDLE_BYTES)
                .await
                .is_ok()
        );
    }

    /// A server certificate resolver that presents a chain with a key of the test's choice,
    /// whether it is the chain's or not.
    #[derive(Debug)]
    struct Presents(Arc<rustls::sign::CertifiedKey>);

    impl rustls::server::ResolvesServerCert for Presents {
        fn resolve(
            &self,
            _: rustls::server::ClientHello<'_>,
        ) -> Option<Arc<rustls::sign::CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    /// A server configuration of one TLS version that presents `chain` and signs the
    /// handshake with `key`.
    fn signing_with(
        version: &'static rustls::SupportedProtocolVersion,
        chain: Vec<CertificateDer<'static>>,
        key: &rustls::pki_types::PrivateKeyDer<'static>,
    ) -> Arc<rustls::ServerConfig> {
        let provider = crate::client_cert::provider();
        let signer = provider
            .key_provider
            .load_private_key(key.clone_key())
            .unwrap();
        let certified = rustls::sign::CertifiedKey::new(chain, signer);
        Arc::new(
            rustls::ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[version])
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(Presents(Arc::new(certified)))),
        )
    }

    #[tokio::test]
    async fn a_good_svid_with_another_key_is_refused_on_tls_1_3_and_1_2() {
        let root = TestCa::new("example.org SPIRE root");
        let (chain, key) = root.svid(|_| {});
        // Another key of the same kind: the good SVID chain, signed for by a key that is not
        // its own, as an endpoint that copied the SVID without its key would present it.
        let (_, other_key) = root.svid(|_| {});
        let endpoint = TestEndpoint::start(root.svid(|_| {}), &doc(&[&root], 1)).await;
        let files = Files::new(&[&root]);
        let clock = attenuo_core::ManualClock::new();
        let s = source(&clock, &endpoint.url(), &files).unwrap();
        for version in [&rustls::version::TLS13, &rustls::version::TLS12] {
            // The control: the chain with its own key is accepted on this version.
            endpoint.set_config(
                signing_with(version, chain.clone(), &key),
                &doc(&[&root], 1),
            );
            let ok = fetch(&s).await;
            assert!(ok.is_ok(), "{version:?}: {ok:?}");
            endpoint.set_config(
                signing_with(version, chain.clone(), &other_key),
                &doc(&[&root], 1),
            );
            let e = fetch(&s).await.expect_err(&format!("{version:?}"));
            // The certificate check passed; the handshake signature did not.
            assert!(!e.contains("https_spiffe"), "{version:?}: {e}");
            assert!(
                e.to_ascii_lowercase().contains("signature"),
                "{version:?}: {e}"
            );
        }
    }

    #[tokio::test]
    async fn an_endpoint_certificate_that_is_not_the_svid_is_refused() {
        let root = TestCa::new("example.org SPIRE root");
        let other_td = TestCa::new("other.org SPIRE root");
        let stranger = TestCa::new("a CA the bundle does not hold");
        let web = TestCa::new("stand-in web PKI CA");
        let endpoint = TestEndpoint::start(root.svid(|_| {}), &doc(&[&root], 1)).await;
        let files = Files::new(&[&root]);
        let clock = attenuo_core::ManualClock::new();
        // The stand-in web roots are where the built-in web PKI roots are: this profile never
        // trusts them.
        crate::idp::jwks::STAND_IN_WEB_ROOTS.with(|r| {
            *r.borrow_mut() = vec![reqwest::Certificate::from_der(web.cert.der()).unwrap()];
        });
        let s = source(&clock, &endpoint.url(), &files).unwrap();
        crate::idp::jwks::STAND_IN_WEB_ROOTS.with(|r| r.borrow_mut().clear());
        assert!(fetch(&s).await.is_ok(), "the good SVID first");
        let past = time::OffsetDateTime::now_utc() - time::Duration::days(2);
        let ip = rcgen::SanType::IpAddress([127, 0, 0, 1].into());
        let cases: Vec<(Identity, &str)> = vec![
            (
                root.svid(|p| p.subject_alt_names = vec![uri("spiffe://example.org/other")]),
                "is not tls_client_spiffe_bundle_endpoint_spiffe_id",
            ),
            (
                other_td.svid(|p| {
                    p.subject_alt_names = vec![uri("spiffe://other.org/spire/server")];
                }),
                "does not chain to a root of the bundle held",
            ),
            (
                other_td.svid(|_| {}),
                "does not chain to a root of the bundle held",
            ),
            (
                stranger.svid(|_| {}),
                "does not chain to a root of the bundle held",
            ),
            // A web certificate, valid for the host, from a web PKI CA.
            (
                web.svid(|p| p.subject_alt_names = vec![ip.clone()]),
                "does not chain to a root of the bundle held",
            ),
            // A web certificate for the host from the bundle's own root: not an SVID.
            (
                root.svid(|p| p.subject_alt_names = vec![ip.clone()]),
                "carries 0 URI names",
            ),
            (
                root.svid(|p| {
                    p.not_before = past - time::Duration::days(1);
                    p.not_after = past;
                }),
                "expired",
            ),
            (
                root.svid(|p| {
                    p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
                    p.key_usages = vec![
                        rcgen::KeyUsagePurpose::DigitalSignature,
                        rcgen::KeyUsagePurpose::KeyCertSign,
                    ];
                }),
                "does not chain to a root of the bundle held",
            ),
            (
                root.svid(|p| {
                    p.subject_alt_names = vec![uri(ENDPOINT_ID), uri("spiffe://example.org/x")];
                }),
                "carries 2 URI names",
            ),
            (
                root.svid(|p| {
                    p.subject_alt_names = vec![uri(ENDPOINT_ID), uri(ENDPOINT_ID)];
                }),
                "carries 2 URI names",
            ),
            (
                root.svid(|p| {
                    p.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
                }),
                "does not chain to a root of the bundle held",
            ),
            (
                root.svid(|p| p.key_usages = Vec::new()),
                "has no keyUsage extension",
            ),
            (
                root.svid(|p| p.key_usages = vec![rcgen::KeyUsagePurpose::KeyEncipherment]),
                "has no digitalSignature",
            ),
            (
                root.svid(|p| {
                    p.key_usages = vec![
                        rcgen::KeyUsagePurpose::DigitalSignature,
                        rcgen::KeyUsagePurpose::CrlSign,
                    ];
                }),
                "keyCertSign or cRLSign",
            ),
        ];
        for (i, (id, want)) in cases.into_iter().enumerate() {
            endpoint.set(id, &doc(&[&root], 1));
            let e = fetch(&s).await.expect_err(&format!("case {i}"));
            assert!(e.contains("https_spiffe"), "case {i}: {e}");
            assert!(e.contains(want), "case {i}: {want}: {e}");
        }
        // Other names next to the one URI name are not a refusal.
        endpoint.set(
            root.svid(|p| p.subject_alt_names = vec![uri(ENDPOINT_ID), ip.clone()]),
            &doc(&[&root], 1),
        );
        assert!(fetch(&s).await.is_ok());
        // Through the source: refused, and no bundle is in force.
        endpoint.set(
            root.svid(|p| p.subject_alt_names = vec![uri("spiffe://example.org/other")]),
            &doc(&[&root], 1),
        );
        assert_eq!(
            s.bundle(now(&clock), |_| true).await.err(),
            Some(NEVER_FETCHED)
        );
        assert_eq!(held(&s).1, TrustFrom::Bootstrap);
        assert!(!files.state_path().exists());
    }

    #[test]
    fn the_svid_check_counts_intermediates_and_needs_a_root_in_date() {
        let root = TestCa::new("root");
        let (chain, _) = root.svid(|_| {});
        let roots = Roots::new(vec![root.cert.der().clone()]).unwrap();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        assert!(check_svid(ENDPOINT_ID, &roots, &chain[0], &[], now).is_ok());
        let many = vec![root.cert.der().clone(); crate::client_cert::MAX_INTERMEDIATES + 1];
        let e = check_svid(ENDPOINT_ID, &roots, &chain[0], &many, now).unwrap_err();
        assert!(e.contains("intermediates"), "{e}");
        // Past the root's dates (rcgen's default end), no root checks the endpoint.
        let far = 5_000_000_000_000;
        let e = check_svid(ENDPOINT_ID, &roots, &chain[0], &[], far).unwrap_err();
        assert!(e.contains("within its dates"), "{e}");
        // An intermediate the endpoint sends is used.
        let mid_key = rcgen::KeyPair::generate().unwrap();
        let mut mid_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        mid_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        mid_params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "intermediate");
        let mid_cert = mid_params
            .signed_by(
                &mid_key,
                &rcgen::Issuer::from_params(&root.params, &root.key),
            )
            .unwrap();
        let mid = TestCa {
            params: mid_params,
            key: mid_key,
            cert: mid_cert,
        };
        let (leaf, _) = mid.svid(|_| {});
        assert!(check_svid(ENDPOINT_ID, &roots, &leaf[0], &[], now).is_err());
        assert!(check_svid(
            ENDPOINT_ID,
            &roots,
            &leaf[0],
            &[mid.cert.der().clone()],
            now
        )
        .is_ok());
    }

    /// A DER element: `tag`, a definite length, `content`.
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = content.len();
        if len < 0x80 {
            out.push(u8::try_from(len).unwrap());
        } else {
            let bytes: Vec<u8> = len
                .to_be_bytes()
                .into_iter()
                .skip_while(|b| *b == 0)
                .collect();
            out.push(0x80 | u8::try_from(bytes.len()).unwrap());
            out.extend_from_slice(&bytes);
        }
        out.extend_from_slice(content);
        out
    }

    #[test]
    fn the_svid_check_counts_uri_names_in_the_der_and_reads_them() {
        let root = TestCa::new("root");
        let roots = Roots::new(vec![root.cert.der().clone()]).unwrap();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        // An SVID whose subjectAltName is the DER `names` (the elements of its SEQUENCE).
        let with_san = |names: &[Vec<u8>]| {
            let san = tlv(0x30, &names.concat());
            root.svid(|p| {
                p.subject_alt_names = Vec::new();
                p.custom_extensions = vec![rcgen::CustomExtension::from_oid_content(
                    &[2, 5, 29, 17],
                    san,
                )];
            })
            .0
            .remove(0)
        };
        let good = tlv(0x86, ENDPOINT_ID.as_bytes());
        let check = |cert: &CertificateDer<'_>| check_svid(ENDPOINT_ID, &roots, cert, &[], now);
        // The hand-built encoding of the good name is accepted (the control).
        assert_eq!(check(&with_san(std::slice::from_ref(&good))), Ok(()));
        // A constructed [6] next to the good name: rustls-webpki skips it, the DER count does
        // not.
        let constructed = tlv(0xa6, &tlv(0x16, b"spiffe://example.org/x"));
        let e = check(&with_san(&[good.clone(), constructed.clone()])).unwrap_err();
        assert!(e.contains("carries 2 URI names"), "{e}");
        // A constructed [6] alone: one name in the DER, none readable.
        let e = check(&with_san(std::slice::from_ref(&constructed))).unwrap_err();
        assert!(e.contains("its one URI name cannot be read"), "{e}");
        // A URI name that is not UTF-8, alone and next to the good name.
        let not_utf8 = tlv(0x86, b"spiffe://example.org/\xff\xfe");
        let e = check(&with_san(std::slice::from_ref(&not_utf8))).unwrap_err();
        assert!(e.contains("its one URI name cannot be read"), "{e}");
        assert!(e.contains("not UTF-8"), "{e}");
        let e = check(&with_san(&[not_utf8, good])).unwrap_err();
        assert!(e.contains("carries 2 URI names"), "{e}");
    }

    #[test]
    fn a_long_presented_name_is_cut_in_the_refusal() {
        let root = TestCa::new("root");
        let roots = Roots::new(vec![root.cert.der().clone()]).unwrap();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let long = format!("spiffe://example.org/{}", "a".repeat(400));
        let (chain, _) = root.svid(|p| p.subject_alt_names = vec![uri(&long)]);
        let e = check_svid(ENDPOINT_ID, &roots, &chain[0], &[], now).unwrap_err();
        let shown = &long[..LOGGED_NAME_CHARS];
        assert!(e.contains(&format!("{shown:?}")), "{e}");
        assert!(!e.contains(&long[..LOGGED_NAME_CHARS + 1]), "{e}");
    }

    #[test]
    fn the_state_file_owner_and_mode_rule() {
        assert_eq!(owner_and_mode(1000, 1000, 0o100600), Ok(()));
        assert_eq!(owner_and_mode(1000, 1000, 0o100644), Ok(()));
        assert_eq!(owner_and_mode(1000, 1000, 0o100400), Ok(()));
        for mode in [0o100620, 0o100602, 0o100666, 0o100660] {
            let e = owner_and_mode(1000, 1000, mode).unwrap_err();
            assert!(e.contains("writable by its group or by others"), "{mode:o}");
        }
        let e = owner_and_mode(0, 1000, 0o100600).unwrap_err();
        assert!(e.contains("not owned by the user"), "{e}");
        let e = owner_and_mode(1000, 0, 0o100600).unwrap_err();
        assert!(e.contains("not owned by the user"), "{e}");
    }

    #[tokio::test]
    async fn a_rotation_is_followed_and_the_next_fetch_uses_the_new_bundle() {
        let (r1, r2, r3) = (
            TestCa::new("example.org root 1"),
            TestCa::new("example.org root 2"),
            TestCa::new("example.org root 3"),
        );
        let endpoint = TestEndpoint::start(r1.svid(|_| {}), &doc(&[&r1, &r2], 2)).await;
        let files = Files::new(&[&r1]);
        let clock = attenuo_core::ManualClock::new();
        let s = source(&clock, &endpoint.url(), &files).unwrap();
        let refresh = Duration::from_secs(crate::client_spiffe::MAX_REFRESH_SECS as u64);
        // Checked with the bootstrap bundle {r1}; the endpoint publishes r2 ahead.
        let b = s.bundle(now(&clock), |_| true).await.unwrap();
        assert_eq!(b.roots.sha256(), sha(&[&r1, &r2]));
        assert_eq!(held(&s), (sha(&[&r1, &r2]), TrustFrom::Fetched));
        assert_eq!(endpoint.handshakes(), 1);
        // The endpoint's SVID now comes from r2, and r1 leaves the bundle. The fetch is
        // checked with the bundle held, {r1, r2}, which holds r2.
        endpoint.set(r2.svid(|_| {}), &doc(&[&r2], 3));
        clock.advance(refresh);
        let b = s.bundle(now(&clock), |_| true).await.unwrap();
        assert_eq!(b.roots.sha256(), sha(&[&r2]));
        assert_eq!(held(&s), (sha(&[&r2]), TrustFrom::Fetched));
        assert_eq!(endpoint.handshakes(), 2, "a new handshake per fetch");
        assert!(state_roots(&files, &s, &sha(&[&r2])).await);
        // The next fetch is checked with the new bundle {r2}: an SVID from r1 is refused now.
        endpoint.set(r1.svid(|_| {}), &doc(&[&r1, &r2], 4));
        let e = fetch(&s).await.unwrap_err();
        assert!(e.contains("does not chain"), "{e}");
        // An older sequence is refused while the bundle in force may be used, even over a
        // connection the bundle held vouches for: the bundle held stays.
        endpoint.set(r2.svid(|_| {}), &doc(&[&r3], 1));
        clock.advance(refresh);
        let b = s.bundle(now(&clock), |_| true).await.unwrap();
        assert_eq!(b.roots.sha256(), sha(&[&r2]));
        assert_eq!(held(&s).0, sha(&[&r2]));
        // A bundle that does not hold the root of the endpoint's own SVID is accepted (the
        // specification allows it); the next fetch then fails until the endpoint's SVID
        // changes.
        endpoint.set(r2.svid(|_| {}), &doc(&[&r3], 5));
        clock.advance(Duration::from_secs(60));
        let b = s.bundle(now(&clock), |_| true).await.unwrap();
        assert_eq!(b.roots.sha256(), sha(&[&r3]));
        let e = fetch(&s).await.unwrap_err();
        assert!(e.contains("does not chain"), "{e}");
        endpoint.set(r3.svid(|_| {}), &doc(&[&r3], 6));
        assert!(fetch(&s).await.is_ok());
        // Past the maximum age the bundle authenticates no client, but it still checks the
        // endpoint: the next good fetch is accepted.
        clock.advance(Duration::from_secs(
            crate::client_spiffe::MAX_AGE_SECS as u64 + 1,
        ));
        endpoint.set(r3.svid(|_| {}), &doc(&[&r3], 7));
        assert!(s.bundle(now(&clock), |_| true).await.is_ok());
        assert_eq!(held(&s), (sha(&[&r3]), TrustFrom::Fetched));
    }

    #[tokio::test]
    async fn a_restart_checks_the_endpoint_against_the_state_file() {
        let (r1, r2) = (TestCa::new("root 1"), TestCa::new("root 2"));
        let endpoint = TestEndpoint::start(r1.svid(|_| {}), &doc(&[&r1, &r2], 2)).await;
        let files = Files::new(&[&r1]);
        let clock = attenuo_core::ManualClock::new();
        let s = source(&clock, &endpoint.url(), &files).unwrap();
        s.bundle(now(&clock), |_| true).await.unwrap();
        endpoint.set(r2.svid(|_| {}), &doc(&[&r2], 3));
        clock.advance(Duration::from_secs(
            crate::client_spiffe::MAX_REFRESH_SECS as u64,
        ));
        s.bundle(now(&clock), |_| true).await.unwrap();
        assert!(state_roots(&files, &s, &sha(&[&r2])).await);
        drop(s);
        // A restart: the bootstrap file still holds only r1, which the endpoint no longer
        // uses. The state file holds r2.
        let s = source(&clock, &endpoint.url(), &files).unwrap();
        assert_eq!(held(&s), (sha(&[&r2]), TrustFrom::StateFile));
        // No client is authenticated with the state file's bundle: the first request fetches.
        let b = s.bundle(now(&clock), |_| true).await.unwrap();
        assert_eq!(b.roots.sha256(), sha(&[&r2]));
        drop(s);
        // Without the state file the bootstrap bundle is held again: stale after the
        // rotation, so the endpoint is refused, and no client is authenticated.
        std::fs::remove_file(files.state_path()).unwrap();
        let s = source(&clock, &endpoint.url(), &files).unwrap();
        assert_eq!(held(&s), (sha(&[&r1]), TrustFrom::Bootstrap));
        assert_eq!(
            s.bundle(now(&clock), |_| true).await.err(),
            Some(NEVER_FETCHED)
        );
        // The operator's way out: the current bundle in the bootstrap file.
        files.bootstrap(&[&r2]);
        let s = source(&clock, &endpoint.url(), &files).unwrap();
        assert!(s.bundle(now(&clock), |_| true).await.is_ok());
    }

    /// The sources of one list that name one bootstrap file hold one bundle from it, each
    /// source the one of the file it names, and the next load reads the files again.
    #[test]
    fn sources_of_one_list_share_the_bundle_of_a_bootstrap_file() {
        let (r1, r2) = (TestCa::new("root-1"), TestCa::new("root-2"));
        let (one, two) = (Files::new(&[&r1]), Files::new(&[&r2]));
        let states = tempfile::tempdir().unwrap();
        let clock = attenuo_core::ManualClock::new();
        let load = || {
            let mut list = Sources::new(clock.clone(), None, Vec::new());
            [&one, &two, &one, &two]
                .iter()
                .enumerate()
                .map(|(i, files)| {
                    let settings = Settings {
                        id: ENDPOINT_ID,
                        bootstrap_path: &files.bootstrap_path(),
                        state_path: &states.path().join(format!("{i}.json")),
                    };
                    let url = format!("https://127.0.0.1:1/{i}");
                    let s = list.source(&url, TD, Profile::Spiffe(&settings)).unwrap();
                    s.inner.endpoint.as_ref().unwrap().trust.get().0
                })
                .collect::<Vec<_>>()
        };
        let roots = load();
        assert!(Arc::ptr_eq(&roots[0], &roots[2]) && Arc::ptr_eq(&roots[1], &roots[3]));
        for (i, want) in [(0, sha(&[&r1])), (1, sha(&[&r2]))] {
            assert_eq!(roots[i].sha256(), want);
        }
        one.bootstrap(&[&r2]);
        let now = load();
        assert!(now.iter().all(|r| r.sha256() == sha(&[&r2])));
        assert!(!Arc::ptr_eq(&now[0], &now[1]));
    }

    #[tokio::test]
    async fn a_new_bootstrap_file_wins_over_the_state_file() {
        let (r1, r2) = (TestCa::new("root 1"), TestCa::new("root 2"));
        let endpoint = TestEndpoint::start(r1.svid(|_| {}), &doc(&[&r1], 1)).await;
        let files = Files::new(&[&r1]);
        let clock = attenuo_core::ManualClock::new();
        let s = source(&clock, &endpoint.url(), &files).unwrap();
        s.bundle(now(&clock), |_| true).await.unwrap();
        assert!(state_roots(&files, &s, &sha(&[&r1])).await);
        drop(s);
        // A restart with the same bootstrap file: the state file's bundle, logged as such.
        let (s, log) = logged(|| source(&clock, &endpoint.url(), &files).unwrap());
        assert_eq!(held(&s), (sha(&[&r1]), TrustFrom::StateFile));
        assert!(log.contains("SPIFFE bundle held"), "{log}");
        assert!(log.contains("endpoint_trust=\"state file\""), "{log}");
        assert!(log.contains(&sha(&[&r1])), "{log}");
        assert!(!log.contains("WARN"), "{log}");
        drop(s);
        // r1 is compromised: the operator puts a bundle of r2 alone in the bootstrap file, and
        // the endpoint moves to r2. The state file (r1) loses.
        files.bootstrap(&[&r2]);
        endpoint.set(r2.svid(|_| {}), &doc(&[&r2], 2));
        let (s, log) = logged(|| source(&clock, &endpoint.url(), &files).unwrap());
        assert_eq!(held(&s), (sha(&[&r2]), TrustFrom::Bootstrap));
        assert!(log.contains("WARN"), "{log}");
        assert!(
            log.contains("the bootstrap file changed since the state file was written"),
            "{log}"
        );
        assert!(log.contains("The state file is set aside"), "{log}");
        assert!(log.contains("endpoint_trust=\"bootstrap file\""), "{log}");
        assert!(log.contains(&sha(&[&r2])), "{log}");
        // The state file still holds r1 until a good fetch replaces it.
        assert!(matches!(state_of(&files, &s), Ok(StateRead::Stale(_))));
        s.bundle(now(&clock), |_| true).await.unwrap();
        assert!(state_roots(&files, &s, &sha(&[&r2])).await);
        drop(s);
        let s = source(&clock, &endpoint.url(), &files).unwrap();
        assert_eq!(held(&s), (sha(&[&r2]), TrustFrom::StateFile));
        drop(s);
        // Other bytes of the same bundle in the bootstrap file count as a new one: the state
        // file is replaced at the next fetch even though the bundle it holds is the same.
        std::fs::write(files.bootstrap_path(), format!("{}\n", doc(&[&r2], 1))).unwrap();
        let s = source(&clock, &endpoint.url(), &files).unwrap();
        assert_eq!(held(&s), (sha(&[&r2]), TrustFrom::Bootstrap));
        s.bundle(now(&clock), |_| true).await.unwrap();
        assert!(state_roots(&files, &s, &sha(&[&r2])).await);
        drop(s);
        // A state file written for other settings is not used either; it is replaced too.
        let url = endpoint.url();
        let key = crate::clientauth::normalised_url(&url);
        let boot = boot_sha(&files);
        for (k, td, id) in [
            ("https://127.0.0.1:2/bundle", TD, ENDPOINT_ID),
            (key.as_str(), "other.org", ENDPOINT_ID),
            (key.as_str(), TD, "spiffe://example.org/other"),
        ] {
            let other = state_document(k, td, id, &boot, 1, &[r1.cert.der().clone()], Some(9));
            std::fs::remove_file(files.state_path()).unwrap();
            let _ = write_state(&files.state_path(), &other).unwrap();
            let (s, log) = logged(|| source(&clock, &url, &files).unwrap());
            assert_eq!(
                held(&s),
                (sha(&[&r2]), TrustFrom::Bootstrap),
                "{k} {td} {id}"
            );
            assert!(log.contains("written for another bundle URL"), "{log}");
            s.bundle(now(&clock), |_| true).await.unwrap();
            assert!(state_roots(&files, &s, &sha(&[&r2])).await, "{k} {td} {id}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_state_directory_others_can_write_is_warned_of() {
        use std::os::unix::fs::PermissionsExt;
        let root = TestCa::new("root");
        let files = Files::new(&[&root]);
        let clock = attenuo_core::ManualClock::new();
        let url = "https://127.0.0.1:1/bundle";
        let warned = "writable by its group or by others: they can remove or replace";
        let set = |mode| {
            std::fs::set_permissions(files.dir.path(), std::fs::Permissions::from_mode(mode))
                .unwrap();
        };
        set(0o700);
        let (_, log) = logged(|| source(&clock, url, &files).unwrap());
        assert!(!log.contains(warned), "{log}");
        for mode in [0o770, 0o707, 0o777] {
            set(mode);
            let (_, log) = logged(|| source(&clock, url, &files).unwrap());
            assert!(log.contains(warned), "{mode:o}: {log}");
        }
        set(0o700);
    }

    #[test]
    fn the_state_directory_warning_rule() {
        let euid = 1000;
        assert_eq!(state_dir_warning(euid, euid, 0o40700), None);
        assert_eq!(state_dir_warning(euid, euid, 0o40755), None);
        for mode in [0o40770, 0o40707, 0o40777] {
            let why = state_dir_warning(euid, euid, mode).unwrap();
            assert!(why.contains("they can remove or replace"), "{mode:o}");
        }
        for mode in [0o41777, 0o41770] {
            let why = state_dir_warning(euid, euid, mode).unwrap();
            assert!(why.contains("sticky bit"), "{mode:o}");
            assert!(why.contains("cannot remove or rename"), "{mode:o}");
        }
        // Another owner, whatever the mode.
        for mode in [0o40700, 0o40755, 0o41777] {
            let why = state_dir_warning(0, euid, mode).unwrap();
            assert!(
                why.contains("not owned by the user the server runs as"),
                "{mode:o}"
            );
        }
        // The sticky bit alone is no warning.
        assert_eq!(state_dir_warning(euid, euid, 0o41700), None);
    }

    #[test]
    fn a_stale_state_file_is_set_aside_and_never_held_again() {
        let (r1, r2) = (TestCa::new("root 1"), TestCa::new("root 2"));
        let files = Files::new(&[&r1]);
        let clock = attenuo_core::ManualClock::new();
        let url = "https://127.0.0.1:1/bundle";
        let key = crate::clientauth::normalised_url(url);
        let aside = files.dir.path().join("state.json.stale");
        // A state file written with the bootstrap file {r1}, holding a bundle of the attacker's
        // choice ({r2} here stands for it).
        let old_boot = boot_sha(&files);
        let attacker = state_document(
            &key,
            TD,
            ENDPOINT_ID,
            &old_boot,
            1,
            &[r2.cert.der().clone()],
            Some(9),
        );
        let _ = write_state(&files.state_path(), &attacker).unwrap();
        // The operator recovers with a new bootstrap file; no fetch succeeds yet.
        let r3 = TestCa::new("root 3");
        files.bootstrap(&[&r3]);
        let s = source(&clock, url, &files).unwrap();
        assert_eq!(held(&s), (sha(&[&r3]), TrustFrom::Bootstrap));
        // A list that is only checked leaves the file where it is.
        assert!(files.state_path().exists());
        // The source goes in force: the stale file is set aside.
        let (_, log) = logged(|| {
            s.inner
                .endpoint
                .as_ref()
                .unwrap()
                .set_aside_stale_state(&s.inner.key, TD);
        });
        assert!(!files.state_path().exists());
        assert!(aside.exists());
        assert!(log.contains("set aside"), "{log}");
        // The old bootstrap file comes back (a config rollback): the attacker's bundle is not
        // held again.
        files.bootstrap(&[&r1]);
        assert_eq!(boot_sha(&files), old_boot);
        let s = source(&clock, url, &files).unwrap();
        assert_eq!(held(&s), (sha(&[&r1]), TrustFrom::Bootstrap));
        // Once only: a second call does nothing.
        s.inner
            .endpoint
            .as_ref()
            .unwrap()
            .set_aside_stale_state(&s.inner.key, TD);
        assert!(aside.exists());
        // A newer stale file replaces an older one set aside.
        files.bootstrap(&[&r3]);
        let newer = state_document(
            &key,
            TD,
            ENDPOINT_ID,
            &old_boot,
            2,
            &[r1.cert.der().clone()],
            Some(10),
        );
        let _ = write_state(&files.state_path(), &newer).unwrap();
        let s = source(&clock, url, &files).unwrap();
        s.inner
            .endpoint
            .as_ref()
            .unwrap()
            .set_aside_stale_state(&s.inner.key, TD);
        assert!(!files.state_path().exists());
        assert_eq!(std::fs::read(&aside).unwrap(), newer);
        // A file that is no longer stale when the source goes in force (a fetch of the new
        // source wrote it) is kept.
        let _ = write_state(&files.state_path(), &attacker).unwrap();
        let s = source(&clock, url, &files).unwrap();
        let fresh = state_document(
            &key,
            TD,
            ENDPOINT_ID,
            &boot_sha(&files),
            3,
            &[r3.cert.der().clone()],
            Some(11),
        );
        std::fs::remove_file(files.state_path()).unwrap();
        let _ = write_state(&files.state_path(), &fresh).unwrap();
        s.inner
            .endpoint
            .as_ref()
            .unwrap()
            .set_aside_stale_state(&s.inner.key, TD);
        assert_eq!(std::fs::read(files.state_path()).unwrap(), fresh);
    }

    /// A write of the state file that waits for the one before it, which a disk can hold up for
    /// as long as it likes, keeps no place of the request whose fetch it follows.
    #[tokio::test]
    async fn a_write_of_the_state_file_that_waits_keeps_no_place() {
        let r1 = TestCa::new("root 1");
        let endpoint = TestEndpoint::start(r1.svid(|_| {}), &doc(&[&r1], 1)).await;
        let files = Files::new(&[&r1]);
        let clock = attenuo_core::ManualClock::new();
        let source = source(&clock, &endpoint.url(), &files).unwrap();
        let state = source.inner.endpoint.as_ref().unwrap();
        let write_before = state.write_lock.lock().await;
        let place = Arc::new(());
        let request = source.bundle(now(&clock), |_| true);
        crate::place::holding(Arc::clone(&place), request)
            .await
            .unwrap();
        let given_back = async {
            while Arc::strong_count(&place) > 1 {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(20), given_back)
            .await
            .expect("the place is given back while the write waits");
        assert!(matches!(state_of(&files, &source), Ok(StateRead::Missing)));
        drop(write_before);
        assert!(state_roots(&files, &source, &sha(&[&r1])).await);
    }

    #[tokio::test]
    async fn a_replaced_source_writes_the_state_file_no_more() {
        let (r1, r2, r3) = (
            TestCa::new("root 1"),
            TestCa::new("root 2"),
            TestCa::new("root 3"),
        );
        let endpoint = TestEndpoint::start(r1.svid(|_| {}), &doc(&[&r1], 1)).await;
        let files = Files::new(&[&r1]);
        let clock = attenuo_core::ManualClock::new();
        let old = source(&clock, &endpoint.url(), &files).unwrap();
        // The same state file by another spelling (L-8): one writers' lock.
        let (b, odd) = (
            files.bootstrap_path(),
            files.dir.path().join(".").join("state.json"),
        );
        let settings = Settings {
            id: ENDPOINT_ID,
            bootstrap_path: &b,
            state_path: &odd,
        };
        let new = Sources::new(clock.clone(), None, Vec::new())
            .source(&endpoint.url(), TD, Profile::Spiffe(&settings))
            .unwrap();
        let (o, n) = (
            old.inner.endpoint.as_ref().unwrap(),
            new.inner.endpoint.as_ref().unwrap(),
        );
        assert_eq!(o.state_key, n.state_key);
        assert!(Arc::ptr_eq(&o.write_lock, &n.write_lock));
        assert_eq!(o.reload_key(), n.reload_key());
        // The reload replaces `old`: from now on only `new` writes.
        new.inherit(&old);
        o.retire();
        endpoint.set(r1.svid(|_| {}), &doc(&[&r1, &r3], 3));
        new.bundle(now(&clock), |_| true).await.unwrap();
        assert!(state_roots(&files, &new, &sha(&[&r1, &r3])).await);
        // A fetch of the old source still running (a request that holds the old lists):
        // its bundle is in force for it, but it is not written, by its own write after the
        // fetch or by a later one.
        endpoint.set(r1.svid(|_| {}), &doc(&[&r1, &r2], 2));
        old.bundle(now(&clock), |_| true).await.unwrap();
        crate::client_spiffe::persist(&old.inner).await;
        let _wait = n.write_lock.lock().await;
        assert!(
            matches!(state_of(&files, &new),
                Ok(StateRead::Held { roots, .. }) if roots.sha256() == sha(&[&r1, &r3])),
            "the retired source left the state file as the new one wrote it"
        );
    }

    #[tokio::test]
    async fn a_reload_keeps_the_endpoint_trust() {
        let (r1, r2) = (TestCa::new("root 1"), TestCa::new("root 2"));
        let endpoint = TestEndpoint::start(r1.svid(|_| {}), &doc(&[&r2], 2)).await;
        let files = Files::new(&[&r1]);
        let clock = attenuo_core::ManualClock::new();
        let old = source(&clock, &endpoint.url(), &files).unwrap();
        old.bundle(now(&clock), |_| true).await.unwrap();
        // Before the state file is written the reload builds its source from the bootstrap
        // file; inheriting gives it the bundle in force, and so the endpoint trust.
        std::fs::remove_file(files.state_path()).ok();
        let new = source(&clock, &endpoint.url(), &files).unwrap();
        new.inherit(&old);
        assert_eq!(held(&new), (sha(&[&r2]), TrustFrom::Fetched));
    }

    #[test]
    fn the_state_file_is_read_as_untrusted_data() {
        let root = TestCa::new("root");
        let files = Files::new(&[&root]);
        let url = "https://127.0.0.1:1/bundle";
        let clock = attenuo_core::ManualClock::new();
        let key = crate::clientauth::normalised_url(url);
        let boot = boot_sha(&files);
        let good = |key: &str, td: &str, id: &str| {
            state_document(key, td, id, &boot, 1, &[root.cert.der().clone()], Some(3))
        };
        let write = |bytes: &[u8]| {
            let _ = std::fs::remove_file(files.state_path());
            let _ = write_state(&files.state_path(), bytes).unwrap();
        };
        write(&good(&key, TD, ENDPOINT_ID));
        let s = source(&clock, url, &files).unwrap();
        assert_eq!(held(&s), (sha(&[&root]), TrustFrom::StateFile));
        let leaf = TestCa::new("x").svid(|_| {}).0.remove(0);
        let mut not_ca: Value = serde_json::from_slice(&good(&key, TD, ENDPOINT_ID)).unwrap();
        not_ca["bundle"] = json!({"keys": [{"use": "x509-svid",
            "x5c": [base64::engine::general_purpose::STANDARD.encode(&leaf)]}]});
        let member = |edit: &dyn Fn(&mut serde_json::Map<String, Value>)| {
            let mut v: Value = serde_json::from_slice(&good(&key, TD, ENDPOINT_ID)).unwrap();
            edit(v.as_object_mut().unwrap());
            v.to_string().into_bytes()
        };
        // A file of version 1, as the first build of this profile wrote it: no
        // bootstrap_sha256.
        let v1 = member(&|o| {
            o.insert("attenuo_spiffe_bundle_state".into(), 1.into());
            o.remove("bootstrap_sha256");
        });
        // The good file, with the first member of its bundle there twice.
        let twice = |bytes: &[u8]| {
            let text = std::str::from_utf8(bytes).unwrap();
            let (from, to) = ("\"bundle\": {", "\"bundle\": {\"keys\": [],");
            assert!(text.contains(from), "{text}");
            text.replacen(from, to, 1).into_bytes()
        };
        for (bytes, want) in [
            (b"not json".to_vec(), "not a JSON document"),
            (twice(&good(&key, TD, ENDPOINT_ID)), "duplicate member"),
            (b"[]".to_vec(), "not a JSON object"),
            (
                member(&|o| {
                    o.insert("more".into(), true.into());
                }),
                "exactly the members",
            ),
            (
                member(&|o| {
                    o.remove("bootstrap_sha256");
                }),
                "exactly the members",
            ),
            (
                member(&|o| {
                    o.insert("bootstrap_sha256".into(), 1.into());
                }),
                "bootstrap_sha256 is not a string",
            ),
            (
                member(&|o| {
                    o.insert("fetched_at".into(), "now".into());
                }),
                "fetched_at is not an integer",
            ),
            (v1, "is not 2, the only version this server reads"),
            (
                member(&|o| {
                    o.remove("attenuo_spiffe_bundle_state");
                }),
                "the only version this server reads",
            ),
            (not_ca.to_string().into_bytes(), "its bundle is refused"),
            (vec![b' '; MAX_STATE_BYTES + 1], "larger than"),
        ] {
            write(&bytes);
            let e = source(&clock, url, &files).unwrap_err();
            assert!(
                e.contains("tls_client_spiffe_bundle_state_path"),
                "{want}: {e}"
            );
            assert!(e.contains("Remove the file"), "{want}: {e}");
            assert!(e.contains(want), "{want}: {e}");
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            write(&good(&key, TD, ENDPOINT_ID));
            for mode in [0o620, 0o602, 0o666] {
                std::fs::set_permissions(files.state_path(), std::fs::Permissions::from_mode(mode))
                    .unwrap();
                let e = source(&clock, url, &files).unwrap_err();
                assert!(e.contains("writable by its group or by others"), "{e}");
            }
            std::fs::set_permissions(files.state_path(), std::fs::Permissions::from_mode(0o644))
                .unwrap();
            assert!(
                source(&clock, url, &files).is_ok(),
                "readable by others is fine"
            );
            // A symbolic link is refused, even to a good file.
            let real = files.dir.path().join("real.json");
            std::fs::rename(files.state_path(), &real).unwrap();
            std::os::unix::fs::symlink(&real, files.state_path()).unwrap();
            let e = source(&clock, url, &files).unwrap_err();
            assert!(e.contains("symbolic link"), "{e}");
            std::fs::remove_file(files.state_path()).unwrap();
            // A FIFO is refused, and does not block the open.
            crate::test_mkfifo(&files.state_path());
            let e = source(&clock, url, &files).unwrap_err();
            assert!(e.contains("not a regular file"), "{e}");
            std::fs::remove_file(files.state_path()).unwrap();
        }
        // A missing state file is the bootstrap bundle; a bad bootstrap file refuses.
        let _ = std::fs::remove_file(files.state_path());
        assert_eq!(
            held(&source(&clock, url, &files).unwrap()).1,
            TrustFrom::Bootstrap
        );
        for (bytes, want) in [
            (b"{".to_vec(), "not a JSON document"),
            (br#"{"keys": [], "keys": []}"#.to_vec(), "duplicate member"),
            (br#"{"keys": []}"#.to_vec(), "no x509-svid key"),
        ] {
            std::fs::write(files.bootstrap_path(), bytes).unwrap();
            let e = source(&clock, url, &files).unwrap_err();
            assert!(e.contains("tls_client_spiffe_bundle_bootstrap_path"), "{e}");
            assert!(e.contains(want), "{want}: {e}");
        }
        std::fs::remove_file(files.bootstrap_path()).unwrap();
        let e = source(&clock, url, &files).unwrap_err();
        assert!(e.contains("cannot read the file"), "{e}");
        // A FIFO as the bootstrap file is refused, and does not block the open.
        #[cfg(unix)]
        {
            crate::test_mkfifo(&files.bootstrap_path());
            let e = source(&clock, url, &files).unwrap_err();
            assert!(e.contains("tls_client_spiffe_bundle_bootstrap_path"), "{e}");
            assert!(e.contains("not a regular file"), "{e}");
        }
    }

    #[test]
    fn the_sources_refuse_what_cannot_work() {
        let root = TestCa::new("root");
        let files = Files::new(&[&root]);
        let clock = attenuo_core::ManualClock::new();
        let (b, st) = (files.bootstrap_path(), files.state_path());
        fn settings<'a>(bootstrap_path: &'a Path, state_path: &'a Path) -> Settings<'a> {
            Settings {
                id: ENDPOINT_ID,
                bootstrap_path,
                state_path,
            }
        }
        let set = |state| settings(&b, state);
        let one = set(&st);
        let (other_state, no_dir, plain_state) = (
            files.dir.path().join("b"),
            files.dir.path().join("no/such/dir/state.json"),
            files.dir.path().join("c"),
        );
        let mut sources = Sources::new(clock.clone(), None, Vec::new());
        let url = "https://127.0.0.1:1/bundle";
        let first = sources.source(url, TD, Profile::Spiffe(&one)).unwrap();
        // The same URL, the same settings: the same source.
        assert!(sources
            .source("HTTPS://127.0.0.1:1/bundle", TD, Profile::Spiffe(&one))
            .unwrap()
            .is(&first));
        // The same URL with https_web, or other settings: refused.
        for e in [
            sources
                .source(url, TD, Profile::Web { ca_pem_path: None })
                .unwrap_err(),
            sources
                .source(url, TD, Profile::Spiffe(&set(&other_state)))
                .unwrap_err(),
        ] {
            assert!(e.contains("entries that share a bundle URL"), "{e}");
        }
        // Another URL with the same state file.
        let e = sources
            .source("https://127.0.0.1:2/bundle", TD, Profile::Spiffe(&one))
            .unwrap_err();
        assert!(
            e.contains("each bundle URL needs a state file of its own"),
            "{e}"
        );
        // The state file is not the bootstrap file, and its directory exists.
        let e = sources
            .source("https://127.0.0.1:3/bundle", TD, Profile::Spiffe(&set(&b)))
            .unwrap_err();
        assert!(e.contains("must not be"), "{e}");
        // Other spellings of the same files: compared with their directories made canonical.
        let sub = files.dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        let dotted = sub.join("..").join("bootstrap.json");
        let e = sources
            .source(
                "https://127.0.0.1:3/bundle",
                TD,
                Profile::Spiffe(&set(&dotted)),
            )
            .unwrap_err();
        assert!(e.contains("must not be"), "{e}");
        let st_dotted = sub.join("..").join("state.json");
        let e = sources
            .source(
                "https://127.0.0.1:2/bundle",
                TD,
                Profile::Spiffe(&set(&st_dotted)),
            )
            .unwrap_err();
        assert!(
            e.contains("each bundle URL needs a state file of its own"),
            "{e}"
        );
        let through_link = files.dir.path().join("link").join("state.json");
        #[cfg(unix)]
        {
            let link = files.dir.path().join("link");
            std::os::unix::fs::symlink(files.dir.path(), &link).unwrap();
            let e = sources
                .source(
                    "https://127.0.0.1:2/bundle",
                    TD,
                    Profile::Spiffe(&set(&through_link)),
                )
                .unwrap_err();
            assert!(
                e.contains("each bundle URL needs a state file of its own"),
                "{e}"
            );
        }
        let e = sources
            .source(
                "https://127.0.0.1:4/bundle",
                TD,
                Profile::Spiffe(&set(&no_dir)),
            )
            .unwrap_err();
        assert!(e.contains("its directory cannot be read"), "{e}");
        // No TLS is no profile: plain http:// is refused, even on loopback.
        let e = sources
            .source(
                "http://127.0.0.1:5/bundle",
                TD,
                Profile::Spiffe(&set(&plain_state)),
            )
            .unwrap_err();
        assert!(e.contains("must be https://"), "{e}");
        // An https_web source keeps its own TLS client: no endpoint trust.
        let web = sources
            .source(
                "https://127.0.0.1:6/bundle",
                TD,
                Profile::Web { ca_pem_path: None },
            )
            .unwrap();
        assert!(web.inner.endpoint.is_none());
    }
}
