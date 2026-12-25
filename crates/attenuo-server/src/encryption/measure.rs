//! The metrics of `[encryption]`: each call to the key service, by operation and result, and
//! how long it took; the data keys made; and what the server holds now. They are written only
//! by a server that has the section.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Instant;

use attenuo_audit::record_seal::HeaderOnlyCounts;
use attenuo_kms::{KeyPurpose, KeyWrapper, WrapContext, WrapError, Wrapped, KEY_LEN};
use zeroize::Zeroizing;

use super::outage::KeyState;
use super::service::WeakKeys;
use crate::metrics::{header_lines, Histogram, PREFIX};

/// The operations, as the label `op` names them.
const OPS: [&str; 3] = ["wrap", "unwrap", "rewrap"];

/// The upper bounds of the call times, in seconds: from a key file to the longest deadline.
const BOUNDS: &[f64] = &[0.001, 0.005, 0.025, 0.1, 0.25, 1.0, 2.5, 5.0, 10.0];

/// A key service whose calls are counted.
pub(super) struct Measured {
    inner: Arc<dyn KeyWrapper>,
    /// By operation and result (`ok`, or the kind of the error).
    calls: Mutex<BTreeMap<(usize, &'static str), u64>>,
    times: [Histogram; OPS.len()],
    deks: AtomicU64,
}

impl Measured {
    pub(super) fn new(inner: Arc<dyn KeyWrapper>) -> Self {
        Self {
            inner,
            calls: Mutex::default(),
            times: OPS.map(|_| Histogram::new(BOUNDS)),
            deks: AtomicU64::new(0),
        }
    }

    fn call<T>(
        &self,
        op: usize,
        f: impl FnOnce(&dyn KeyWrapper) -> Result<T, WrapError>,
    ) -> Result<T, WrapError> {
        let began = Instant::now();
        let answer = f(&*self.inner);
        self.times[op].observe(began.elapsed());
        let result = answer.as_ref().map_or_else(|e| e.kind().as_str(), |_| "ok");
        let mut calls = self.calls.lock().unwrap_or_else(PoisonError::into_inner);
        *calls.entry((op, result)).or_default() += 1;
        answer
    }
}

impl KeyWrapper for Measured {
    fn backend(&self) -> &'static str {
        self.inner.backend()
    }
    fn key_ref(&self) -> &str {
        self.inner.key_ref()
    }
    fn wrap(
        &self,
        key: &[u8; KEY_LEN],
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Wrapped, WrapError> {
        let wrapped = self.call(0, |k| k.wrap(key, ctx, deadline))?;
        if ctx.purpose() == KeyPurpose::Dek {
            self.deks.fetch_add(1, Ordering::Relaxed);
        }
        Ok(wrapped)
    }
    fn unwrap(
        &self,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Zeroizing<[u8; KEY_LEN]>, WrapError> {
        self.call(1, |k| k.unwrap(wrapped, ctx, deadline))
    }
    fn rewrap(
        &self,
        wrapped: &Wrapped,
        ctx: &WrapContext,
        deadline: Instant,
    ) -> Result<Wrapped, WrapError> {
        self.call(2, |k| k.rewrap(wrapped, ctx, deadline))
    }
}

/// What `GET /metrics` shows of a server's keys.
pub struct KeyMetrics {
    pub(super) kms: Arc<Measured>,
    /// Not held: the metrics may outlive the stores, and the keys hold one open.
    pub(super) keys: WeakKeys,
    /// The records with their header only, once the log is open.
    pub(super) header_only: Arc<OnceLock<HeaderOnlyCounts>>,
}

impl fmt::Debug for KeyMetrics {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("KeyMetrics").finish_non_exhaustive()
    }
}

impl KeyMetrics {
    /// Write the series to `out`.
    pub(crate) fn render(&self, out: &mut String) {
        let name = "encryption_kms_requests_total";
        header_lines(
            out,
            name,
            "Calls to the key service of [encryption], by operation and result.",
            "counter",
        );
        let backend = self.kms.backend();
        let calls = self.kms.calls.lock();
        for ((op, result), n) in calls.unwrap_or_else(PoisonError::into_inner).iter() {
            let op = OPS[*op];
            let _ = writeln!(
                out,
                "{PREFIX}_{name}{{backend=\"{backend}\",op=\"{op}\",result=\"{result}\"}} {n}"
            );
        }
        let name = "encryption_kms_request_duration_seconds";
        header_lines(
            out,
            name,
            "Time of one call to the key service, by operation.",
            "histogram",
        );
        for (op, times) in OPS.iter().zip(&self.kms.times) {
            times.render_samples(out, name, &format!("op=\"{op}\","));
        }
        let name = "encryption_header_only_records_total";
        header_lines(
            out,
            name,
            "Audit records written with their header only while the keys could not be used.",
            "counter",
        );
        let written = self.header_only.get();
        for (kind, n) in [
            ("denial", written.map_or(0, HeaderOnlyCounts::denials)),
            (
                "revocation",
                written.map_or(0, HeaderOnlyCounts::revocations),
            ),
        ] {
            let _ = writeln!(out, "{PREFIX}_{name}{{kind=\"{kind}\"}} {n}");
        }
        let Some(keys) = self.keys.upgrade() else {
            return;
        };
        let failing = u64::from(keys.state() != KeyState::Up);
        let cached = keys.cached_keys() as u64;
        let deks = self.kms.deks.load(Ordering::Relaxed);
        for (name, help, kind, value) in [
            (
                "encryption_kms_failing",
                "1 while the last call to the key service failed or the keys cannot be used, those of the \
                 run limits included.",
                "gauge",
                failing,
            ),
            (
                "encryption_keys_cached",
                "Unwrapped keys held in memory.",
                "gauge",
                cached,
            ),
            (
                "encryption_deks_created_total",
                "Data keys made and wrapped by this process.",
                "counter",
                deks,
            ),
        ] {
            header_lines(out, name, help, kind);
            let _ = writeln!(out, "{PREFIX}_{name} {value}");
        }
        let Some(used) = keys.in_use() else {
            return;
        };
        for (name, help, value) in [
            (
                "encryption_dek_age_seconds",
                "Age of the data key that records and values are sealed with now.",
                used.dek.map(|(age, _)| age.as_secs()),
            ),
            (
                "encryption_dek_seals",
                "Encryptions counted for that data key.",
                used.dek.map(|(_, seals)| seals),
            ),
            (
                "encryption_index_key_age_seconds",
                "Age of the index key that the tags of new records are made with.",
                used.index.map(|age| age.as_secs()),
            ),
            (
                "encryption_index_keys",
                "Index keys of the audit log: a search by name looks for a tag under each.",
                used.index_keys.map(|n| n as u64),
            ),
        ] {
            if let Some(value) = value {
                header_lines(out, name, help, "gauge");
                let _ = writeln!(out, "{PREFIX}_{name} {value}");
            }
        }
    }
}
