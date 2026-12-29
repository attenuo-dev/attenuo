//! A measurement, not a check: the time of one `add_spans` call on a run at the cap
//! (`MAX_SPANS_PER_RUN`), so each call drops the oldest result, for results of 10, 500 and
//! 2,000 fingerprints (2,000 is `MAX_FINGERPRINTS_PER_VALUE`, a text result of about 9 KB),
//! on a SQLite store in memory and on a file. Ignored by default; run it with
//!
//! ```sh
//! cargo test --release -p attenuo-audit --test span_add_cost -- --ignored --nocapture
//! ```
//!
//! It uses only the public store API, so the same file runs against an older tree. The
//! numbers of 2026-11-30 are in `docs/design/bench/2026-11-30-vm-span-counts.md`.

#[path = "common/without_bounds.rs"]
mod without_bounds;

use std::time::Instant;

use attenuo_audit::{LeaseRegistry, RunState, SqliteLeaseStore, MAX_SPANS_PER_RUN};
use attenuo_core::fingerprint::{Fingerprint, FingerprintKind};
use attenuo_core::LeaseId;
use time::{Duration, OffsetDateTime};

fn fps(prefix: &str, n: usize) -> Vec<Fingerprint> {
    (0..n)
        .map(|i| Fingerprint::of(FingerprintKind::Leaf, &format!("{prefix}-{i}")))
        .collect()
}

/// Median and 90th percentile, in microseconds, of `calls` calls on a full run.
fn measure(store: &SqliteLeaseStore, per: usize, calls: usize) -> (f64, f64) {
    let run = LeaseId::new("run");
    store
        .register(&run, None, OffsetDateTime::now_utc() + Duration::hours(1))
        .unwrap();
    let fill = MAX_SPANS_PER_RUN / per;
    let warm = 10;
    let sets: Vec<Vec<Fingerprint>> = (0..fill + warm + calls)
        .map(|k| fps(&format!("r{k}"), per))
        .collect();
    for (k, set) in sets.iter().enumerate().take(fill + warm) {
        store.add_spans(&run, k as u64 + 1, set).unwrap();
    }
    let mut us: Vec<f64> = sets
        .iter()
        .enumerate()
        .skip(fill + warm)
        .map(|(k, set)| {
            let t = Instant::now();
            store.add_spans(&run, k as u64 + 1, set).unwrap();
            t.elapsed().as_secs_f64() * 1e6
        })
        .collect();
    us.sort_by(f64::total_cmp);
    (us[us.len() / 2], us[us.len() * 9 / 10])
}

#[test]
#[ignore = "a measurement; run with --release -- --ignored --nocapture"]
fn add_spans_time_on_a_full_run() {
    let dir = tempfile::tempdir().unwrap();
    for (per, calls) in [(10, 400), (500, 150), (2_000, 80)] {
        let mem = SqliteLeaseStore::open_in_memory().unwrap();
        let (p50, p90) = measure(&mem, per, calls);
        println!("memory {per:>5} spans per result: p50 {p50:>9.1} us, p90 {p90:>9.1} us");
        let file = SqliteLeaseStore::open(dir.path().join(format!("{per}.sqlite"))).unwrap();
        let (p50, p90) = measure(&file, per, calls);
        println!("file   {per:>5} spans per result: p50 {p50:>9.1} us, p90 {p90:>9.1} us");
    }
}
