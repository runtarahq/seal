//! Lightweight service metrics rendered in Prometheus text format.
//!
//! Metrics carry no keyset, item or caller-identifying labels.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

static CONN_REFUSED_LIMIT: AtomicU64 = AtomicU64::new(0);
static CONN_REFUSED_UNKNOWN: AtomicU64 = AtomicU64::new(0);
static CONN_REFUSED_HANDSHAKES: AtomicU64 = AtomicU64::new(0);
static CONN_REFUSED_TLS: AtomicU64 = AtomicU64::new(0);
static ACCEPT_FAILURES: AtomicU64 = AtomicU64::new(0);
static CERTIFICATE_RELOADS: AtomicU64 = AtomicU64::new(0);
static AUDIT_FAILURES: AtomicU64 = AtomicU64::new(0);
static AUDIT_DROPPED: AtomicU64 = AtomicU64::new(0);

/// Why a caller connection was refused.
#[derive(Clone, Copy, Debug)]
pub(crate) enum RefuseReason {
    Limit,
    Unknown,
    Handshakes,
    Tls,
}

pub(crate) fn inc_connection_refused(reason: RefuseReason) {
    let counter = match reason {
        RefuseReason::Limit => &CONN_REFUSED_LIMIT,
        RefuseReason::Unknown => &CONN_REFUSED_UNKNOWN,
        RefuseReason::Handshakes => &CONN_REFUSED_HANDSHAKES,
        RefuseReason::Tls => &CONN_REFUSED_TLS,
    };
    counter.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn inc_accept_failures() {
    ACCEPT_FAILURES.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn inc_certificate_reloads() {
    CERTIFICATE_RELOADS.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn inc_audit_failures() {
    AUDIT_FAILURES.fetch_add(1, Ordering::Relaxed);
}

pub(crate) fn inc_audit_dropped() {
    AUDIT_DROPPED.fetch_add(1, Ordering::Relaxed);
}

/// Renders all service, keyring and KMS metrics in Prometheus text exposition format.
#[must_use]
pub fn render_prometheus() -> String {
    let mut out = String::with_capacity(1024);
    seal_keys::metrics::render_prometheus(&mut out);

    let refused = [
        (
            "handshakes",
            CONN_REFUSED_HANDSHAKES.load(Ordering::Relaxed),
        ),
        ("limit", CONN_REFUSED_LIMIT.load(Ordering::Relaxed)),
        ("tls", CONN_REFUSED_TLS.load(Ordering::Relaxed)),
        ("unknown", CONN_REFUSED_UNKNOWN.load(Ordering::Relaxed)),
    ];
    if refused.iter().any(|(_, value)| *value > 0) {
        let _ = writeln!(out, "# TYPE seal_connections_refused_total counter");
        for (reason, value) in refused {
            if value > 0 {
                let _ = writeln!(
                    out,
                    "seal_connections_refused_total{{reason=\"{reason}\"}} {value}"
                );
            }
        }
    }

    let _ = writeln!(out, "# TYPE seal_accept_failures_total counter");
    let _ = writeln!(
        out,
        "seal_accept_failures_total {}",
        ACCEPT_FAILURES.load(Ordering::Relaxed)
    );

    let _ = writeln!(out, "# TYPE seal_certificate_reloads_total counter");
    let _ = writeln!(
        out,
        "seal_certificate_reloads_total {}",
        CERTIFICATE_RELOADS.load(Ordering::Relaxed)
    );

    let _ = writeln!(out, "# TYPE seal_audit_failures_total counter");
    let _ = writeln!(
        out,
        "seal_audit_failures_total {}",
        AUDIT_FAILURES.load(Ordering::Relaxed)
    );

    let _ = writeln!(out, "# TYPE seal_audit_dropped_total counter");
    let _ = writeln!(
        out,
        "seal_audit_dropped_total {}",
        AUDIT_DROPPED.load(Ordering::Relaxed)
    );

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_valid_prometheus_text() {
        let text = render_prometheus();
        assert!(text.contains("# TYPE seal_keyring_loads_total counter"));
        assert!(text.contains("seal_keyring_loads_total "));
        assert!(text.contains("# TYPE seal_keyring_unwrap_seconds summary"));
        assert!(text.contains("seal_keyring_unwrap_seconds{quantile=\"0.99\"}"));
        assert!(text.contains("seal_keyring_unwrap_seconds_sum "));
        assert!(text.contains("seal_keyring_unwrap_seconds_count "));
        assert!(text.contains("seal_audit_failures_total "));
    }
}
