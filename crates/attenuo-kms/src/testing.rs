//! Test doubles: a clock moved by hand and a fake key service with failure hooks. Behind the
//! `testing` feature; never in a release build.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant, SystemTime};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use zeroize::Zeroizing;

use crate::clock::{Clock, ClockReading};
use crate::wrapper::{KeyWrapper, WrapContext, WrapError, WrapErrorKind, Wrapped, KEY_LEN};

/// A clock the test moves. It starts at a boot time of one hour and the wall time of
/// 2026-01-01.
#[derive(Debug)]
pub struct ManualClock(Mutex<ClockReading>);

impl Default for ManualClock {
    fn default() -> Self {
        Self(Mutex::new(ClockReading {
            boot: Duration::from_secs(3600),
            monotonic: Duration::from_secs(3600),
            wall: SystemTime::UNIX_EPOCH + Duration::from_secs(1_767_225_600),
        }))
    }
}

impl ManualClock {
    fn with(&self, f: impl FnOnce(&mut ClockReading)) {
        f(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner));
    }

    /// Time passes while the host runs: every clock moves by `d`.
    pub fn advance(&self, d: Duration) {
        self.with(|r| {
            r.boot += d;
            r.monotonic += d;
            r.wall += d;
        });
    }

    /// The host is suspended for `d`: the boot and wall clocks move, `Instant` does not.
    pub fn suspend(&self, d: Duration) {
        self.with(|r| {
            r.boot += d;
            r.wall += d;
        });
    }

    /// The wall clock is set forward by `d`; nothing else moves.
    pub fn wall_forward(&self, d: Duration) {
        self.with(|r| r.wall += d);
    }

    /// The wall clock is set back by `d`; nothing else moves.
    pub fn wall_back(&self, d: Duration) {
        self.with(|r| r.wall -= d);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> ClockReading {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// A key the fake holds: the KEK version that wrapped it, the context it was wrapped for and its
/// bytes.
type Stored = (u32, WrapContext, Zeroizing<[u8; KEY_LEN]>);

/// A fake key service. It wraps by keeping the key and handing out a random handle bound to
/// the context, and counts its calls. Hooks make the next calls fail: for every tenant (a
/// shared credential or an outage) or for one tenant (that tenant's key). Its KEK has versions, as
/// one at Vault has: it wraps with the newest, and says no to a wrapped key whose version was
/// disabled or is not the one that it names.
#[derive(Default)]
pub struct FakeWrapper {
    keys: Mutex<HashMap<Vec<u8>, Stored>>,
    fail_all: Mutex<Option<WrapErrorKind>>,
    fail_tenant: Mutex<HashMap<String, WrapErrorKind>>,
    unwraps: AtomicU64,
    unwraps_by_tenant: Mutex<HashMap<String, u64>>,
    on_unwrap: Mutex<Option<OnUnwrap>>,
    versions: Mutex<Versions>,
}

/// The versions of the fake's KEK: the newest, and the oldest that still unwraps.
#[derive(Clone, Copy)]
struct Versions {
    newest: u32,
    allowed_from: u32,
}

impl Default for Versions {
    fn default() -> Self {
        Self {
            newest: 1,
            allowed_from: 1,
        }
    }
}

/// A function the fake runs inside each unwrap, before it answers.
pub type OnUnwrap = Box<dyn Fn() + Send + Sync>;

impl std::fmt::Debug for FakeWrapper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeWrapper")
            .field("unwraps", &self.unwraps())
            .finish_non_exhaustive()
    }
}

impl FakeWrapper {
    /// Fail every call with `kind` from now on (`None` to stop).
    pub fn fail_all(&self, kind: Option<WrapErrorKind>) {
        *self.fail_all.lock().unwrap_or_else(PoisonError::into_inner) = kind;
    }

    /// Fail every call for `tenant` with `kind` from now on (`None` to stop).
    pub fn fail_tenant(&self, tenant: &str, kind: Option<WrapErrorKind>) {
        let mut m = self
            .fail_tenant
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match kind {
            Some(k) => m.insert(tenant.to_owned(), k),
            None => m.remove(tenant),
        };
    }

    /// Run `f` inside every unwrap call from now on, before the answer (to move a clock
    /// while a call is under way). `None` to stop.
    pub fn on_unwrap(&self, f: Option<OnUnwrap>) {
        *self
            .on_unwrap
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = f;
    }

    /// Wrap with version `newest` from now on.
    pub fn wrap_with(&self, newest: u32) {
        let mut versions = self.versions.lock().unwrap_or_else(PoisonError::into_inner);
        versions.newest = newest;
    }

    /// Unwrap nothing that a version before `oldest` wrapped from now on.
    pub fn allow_from(&self, oldest: u32) {
        let mut versions = self.versions.lock().unwrap_or_else(PoisonError::into_inner);
        versions.allowed_from = oldest;
    }

    fn versions(&self) -> Versions {
        *self.versions.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many unwrap calls were made, failed ones included.
    pub fn unwraps(&self) -> u64 {
        self.unwraps.load(Ordering::SeqCst)
    }

    /// How many unwrap calls were made for `tenant`.
    pub fn unwraps_for(&self, tenant: &str) -> u64 {
        self.unwraps_by_tenant
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(tenant)
            .copied()
            .unwrap_or(0)
    }

    fn hook(&self, ctx: &WrapContext) -> Result<(), WrapError> {
        let all = *self.fail_all.lock().unwrap_or_else(PoisonError::into_inner);
        let one = self
            .fail_tenant
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(ctx.tenant())
            .copied();
        match all.or(one) {
            Some(kind) => Err(WrapError::new(
                kind,
                "the fake key service was told to fail",
            )),
            None => Ok(()),
        }
    }
}

impl KeyWrapper for FakeWrapper {
    fn backend(&self) -> &'static str {
        "fake"
    }

    fn key_ref(&self) -> &str {
        "fake-kek"
    }

    fn wrap(
        &self,
        key: &[u8; KEY_LEN],
        ctx: &WrapContext,
        _deadline: Instant,
    ) -> Result<Wrapped, WrapError> {
        self.hook(ctx)?;
        let version = self.versions().newest;
        let mut handle = vec![0u8; 16];
        SystemRandom::new()
            .fill(&mut handle)
            .map_err(|_| WrapError::new(WrapErrorKind::Unavailable, "random source"))?;
        self.keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(handle.clone(), (version, ctx.clone(), Zeroizing::new(*key)));
        Ok(Wrapped::new(version, handle))
    }

    fn unwrap(
        &self,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        _deadline: Instant,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, WrapError> {
        self.unwraps.fetch_add(1, Ordering::SeqCst);
        *self
            .unwraps_by_tenant
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(ctx.tenant().to_owned())
            .or_default() += 1;
        if let Some(f) = &*self
            .on_unwrap
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
        {
            f();
        }
        self.hook(ctx)?;
        let (asked, allowed_from) = (wrapped.kek_version(), self.versions().allowed_from);
        let keys = self.keys.lock().unwrap_or_else(PoisonError::into_inner);
        match keys.get(wrapped.as_bytes()) {
            Some((v, c, _)) if c == ctx && *v == asked && asked < allowed_from => {
                Err(WrapError::new(
                    WrapErrorKind::KeyDisabled,
                    "this version of the KEK is disabled",
                ))
            }
            Some((v, c, k)) if c == ctx && *v == asked => Ok(Zeroizing::new(**k)),
            _ => Err(WrapError::new(
                WrapErrorKind::UnwrapRefused,
                "the fake key service has no such key for this context",
            )),
        }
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
