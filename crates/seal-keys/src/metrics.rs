//! Lightweight process-global keyring and KMS metrics rendered in Prometheus text format.
//!
//! No keyset, key id or tenant label is ever recorded.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};
use std::time::Duration;

/// Quantiles rendered for `seal_keyring_unwrap_seconds`, matching the defaults of
/// `metrics-exporter-prometheus`.
const SUMMARY_QUANTILES: &[(&str, f64)] = &[
    ("0", 0.0),
    ("0.5", 0.5),
    ("0.9", 0.9),
    ("0.95", 0.95),
    ("0.99", 0.99),
    ("0.999", 0.999),
    ("1", 1.0),
];

/// Bounded sliding sample window for exact summary quantile calculation.
const SUMMARY_WINDOW: usize = 1024;

static KEYRING_LOADS: AtomicU64 = AtomicU64::new(0);
static KEYRING_FAILURES: AtomicU64 = AtomicU64::new(0);
static KEYRING_EVICTIONS: AtomicU64 = AtomicU64::new(0);
static KEYRING_KEYSETS_LOADED: AtomicU64 = AtomicU64::new(0);

struct SummaryState {
    samples: Vec<f64>,
    next: usize,
    count: u64,
    sum: f64,
}

impl SummaryState {
    fn new() -> Self {
        Self {
            samples: Vec::new(),
            next: 0,
            count: 0,
            sum: 0.0,
        }
    }

    fn record(&mut self, value: f64) {
        if self.samples.len() < SUMMARY_WINDOW {
            self.samples.push(value);
        } else {
            self.samples[self.next] = value;
            self.next = (self.next + 1) % SUMMARY_WINDOW;
        }
        self.count += 1;
        self.sum += value;
    }

    fn snapshot(&self) -> (Vec<f64>, u64, f64) {
        let mut sorted = self.samples.clone();
        sorted.sort_by(f64::total_cmp);
        (sorted, self.count, self.sum)
    }
}

fn unwrap_summary() -> &'static Mutex<SummaryState> {
    static SUMMARY: OnceLock<Mutex<SummaryState>> = OnceLock::new();
    SUMMARY.get_or_init(|| Mutex::new(SummaryState::new()))
}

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
    let mut state = unwrap_summary()
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    state.record(elapsed.as_secs_f64());
}

pub(crate) fn inc_kms_request(kms: &'static str, operation: &'static str, outcome: &'static str) {
    let mut map = kms_counts().lock().unwrap_or_else(PoisonError::into_inner);
    *map.entry((kms, operation, outcome)).or_insert(0) += 1;
}

fn quantile(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let last = sorted.len() - 1;
    let rank = (q * (last as f64)).round() as usize;
    sorted[rank.min(last)]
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

    let (sorted, count, sum) = unwrap_summary()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .snapshot();
    let _ = writeln!(out, "# TYPE seal_keyring_unwrap_seconds summary");
    for &(label, q) in SUMMARY_QUANTILES {
        let _ = writeln!(
            out,
            "seal_keyring_unwrap_seconds{{quantile=\"{label}\"}} {}",
            quantile(&sorted, q)
        );
    }
    let _ = writeln!(out, "seal_keyring_unwrap_seconds_sum {sum}");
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn summary_computes_expected_quantiles_sum_and_count() {
        let mut summary = SummaryState::new();
        for ms in 1..=100 {
            summary.record(f64::from(ms) / 1000.0);
        }
        let (sorted, count, sum) = summary.snapshot();
        assert_eq!(count, 100);
        assert!((sum - 5.05).abs() < 1e-9);
        assert!((quantile(&sorted, 0.0) - 0.001).abs() < 1e-9);
        assert!((quantile(&sorted, 0.5) - 0.051).abs() < 0.002);
        assert!((quantile(&sorted, 0.99) - 0.099).abs() < 0.002);
        assert!((quantile(&sorted, 1.0) - 0.100).abs() < 1e-9);
    }

    #[test]
    fn summary_window_stays_bounded() {
        let mut summary = SummaryState::new();
        for i in 0..(SUMMARY_WINDOW * 3) {
            summary.record(i as f64);
        }
        assert_eq!(summary.samples.len(), SUMMARY_WINDOW);
        assert_eq!(summary.count, (SUMMARY_WINDOW * 3) as u64);
    }
}
