//! Lightweight process-global keyring and KMS metrics rendered in Prometheus text format.
//!
//! No keyset, key id or tenant label is ever recorded.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Duration;

/// Histogram upper bounds in seconds for `seal_keyring_unwrap_seconds`.
const UNWRAP_BUCKETS: &[f64] = &[
    0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

static KEYRING_LOADS: AtomicU64 = AtomicU64::new(0);
static KEYRING_FAILURES: AtomicU64 = AtomicU64::new(0);
static KEYRING_EVICTIONS: AtomicU64 = AtomicU64::new(0);
static KEYRING_KEYSETS_LOADED: AtomicU64 = AtomicU64::new(0);

static UNWRAP_BUCKETS_COUNTS: [AtomicU64; 12] = [const { AtomicU64::new(0) }; 12];
static UNWRAP_COUNT: AtomicU64 = AtomicU64::new(0);
static UNWRAP_SUM_NANOS: AtomicU64 = AtomicU64::new(0);

type KmsKey = (&'static str, &'static str, &'static str);

fn kms_counts() -> &'static Mutex<BTreeMap<KmsKey, u64>> {
    static MAP: OnceLock<Mutex<BTreeMap<KmsKey, u64>>> = OnceLock::new();
    MAP.get_or_init(|| Mutex::new(BTreeMap::new()))
}

pub(crate) fn inc_keyring_loads() {
    KEYRING_LOADS.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn inc_keyring_failures() {
    KEYRING_FAILURES.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn inc_keyring_evictions() {
    KEYRING_EVICTIONS.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn set_keyring_keysets_loaded(count: usize) {
    KEYRING_KEYSETS_LOADED.store(count as u64, Ordering::Relaxed);
}

pub(crate) fn observe_unwrap(elapsed: Duration) {
    let seconds = elapsed.as_secs_f64();
    for (bound, bucket) in UNWRAP_BUCKETS.iter().zip(&UNWRAP_BUCKETS_COUNTS) {
        if seconds <= *bound {
            bucket.fetch_add(1, Ordering::Relaxed);
        }
    }
    UNWRAP_COUNT.fetch_add(1, Ordering::Relaxed);
    let nanos = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
    UNWRAP_SUM_NANOS.fetch_add(nanos, Ordering::Relaxed);
}

pub(crate) fn inc_kms_request(kms: &'static str, operation: &'static str, outcome: &'static str) {
    let mut map = kms_counts().lock().unwrap_or_else(PoisonError::into_inner);
    *map.entry((kms, operation, outcome)).or_insert(0) += 1;
}

/// Appends the keyring and KMS metrics in Prometheus text exposition format.
pub fn render_prometheus(out: &mut String) {
    let _ = writeln!(out, "# TYPE seal_keyring_loads_total counter");
    let _ = writeln!(
        out,
        "seal_keyring_loads_total {}",
        KEYRING_LOADS.load(Ordering::Relaxed)
    );

    let _ = writeln!(out, "# TYPE seal_keyring_failures_total counter");
    let _ = writeln!(
        out,
        "seal_keyring_failures_total {}",
        KEYRING_FAILURES.load(Ordering::Relaxed)
    );

    let _ = writeln!(out, "# TYPE seal_keyring_evictions_total counter");
    let _ = writeln!(
        out,
        "seal_keyring_evictions_total {}",
        KEYRING_EVICTIONS.load(Ordering::Relaxed)
    );

    let _ = writeln!(out, "# TYPE seal_keyring_keysets_loaded gauge");
    let _ = writeln!(
        out,
        "seal_keyring_keysets_loaded {}",
        KEYRING_KEYSETS_LOADED.load(Ordering::Relaxed)
    );

    let count = UNWRAP_COUNT.load(Ordering::Relaxed);
    let sum_seconds = (UNWRAP_SUM_NANOS.load(Ordering::Relaxed) as f64) / 1_000_000_000.0;
    let _ = writeln!(out, "# TYPE seal_keyring_unwrap_seconds histogram");
    for (bound, bucket) in UNWRAP_BUCKETS.iter().zip(&UNWRAP_BUCKETS_COUNTS) {
        let _ = writeln!(
            out,
            "seal_keyring_unwrap_seconds_bucket{{le=\"{bound}\"}} {}",
            bucket.load(Ordering::Relaxed)
        );
    }
    let _ = writeln!(
        out,
        "seal_keyring_unwrap_seconds_bucket{{le=\"+Inf\"}} {count}"
    );
    let _ = writeln!(out, "seal_keyring_unwrap_seconds_sum {sum_seconds}");
    let _ = writeln!(out, "seal_keyring_unwrap_seconds_count {count}");

    let map = kms_counts().lock().unwrap_or_else(PoisonError::into_inner);
    if !map.is_empty() {
        let _ = writeln!(out, "# TYPE seal_kms_requests_total counter");
        for ((kms, operation, outcome), value) in &*map {
            let _ = writeln!(
                out,
                "seal_kms_requests_total{{kms=\"{kms}\",operation=\"{operation}\",outcome=\"{outcome}\"}} {value}"
            );
        }
    }
}
