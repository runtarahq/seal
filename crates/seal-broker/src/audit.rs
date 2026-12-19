//! One record per `send`, session or `verify`. Written by seal, so a compromised caller cannot hide its use.
//!
//! A record has a fixed schema of identifiers and counts: never headers, bodies or
//! query strings. The one text a caller writes into it is an SSH command.

use std::sync::Arc;
use std::time::SystemTime;

use serde::Serialize;
use tokio::time::Instant;

use crate::body::Progress;
use crate::error::ErrorCode;

/// The audit record's fixed schema.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AuditRecord {
    /// When the request started, in seconds since the Unix epoch.
    pub ts: u64,
    /// The operation.
    pub op: &'static str,
    /// The caller's identity.
    pub caller: String,
    /// The keyset.
    pub keyset: String,
    /// The item.
    pub item: String,
    /// The names of the sealed fields presented.
    pub fields: Vec<String>,
    /// Fields bound to another record, as `field=keyset/item`: shared values.
    pub shared: Vec<String>,
    /// The index of the matched rule for each field that matched, in field order.
    pub rules: Vec<usize>,
    /// The method.
    pub method: String,
    /// The destination host, if the URL was valid.
    pub host: Option<String>,
    /// The destination path without its query string, if the URL was valid.
    pub path: Option<String>,
    /// The response's status, if there was one.
    pub status: Option<u16>,
    /// Request body bytes sent.
    pub bytes_in: u64,
    /// Response body bytes returned.
    pub bytes_out: u64,
    /// How long it took.
    pub ms: u64,
    /// How it ended.
    pub outcome: Outcome,
    /// The error code, if it failed.
    pub code: Option<&'static str>,
    /// How a Postgres session logged in, such as `scram-sha-256-plus`.
    pub pg_auth: Option<&'static str>,
    /// For `verify`: whether the code matched.
    pub verified: Option<bool>,
    /// For `presign`: how long the URL lasts, in seconds.
    pub expires_s: Option<u32>,
    /// For `admit`: the policy each field was to be sealed under, as `field=digest`,
    /// the digest being the SHA-256 of the policy's canonical JSON in base64url.
    pub policies: Vec<String>,
    /// For an SSH command: the command as the caller sent it. It is the caller's text,
    /// not a sealed value; a caller keeps its own secrets out of it, on stdin.
    pub command: Option<String>,
    /// For an SSH command: the exit status it reported.
    pub exit_status: Option<u32>,
    /// For an SSH command: the signal that ended it, such as `KILL`.
    pub exit_signal: Option<String>,
    /// For an FTPS rename: the new path. `path` has the one renamed.
    pub to: Option<String>,
    /// For an `encrypt` injection: how the plaintext was encrypted, such as
    /// `rsa_oaep_sha256`.
    pub encrypt_scheme: Option<&'static str>,
    /// For an `encrypt` injection: the fingerprint of the key it was encrypted to, in
    /// base64. A public value, not a secret, and nothing of the plaintext or the
    /// ciphertext.
    pub key_id: Option<String>,
}

/// How a request ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The response was returned in full.
    Ok,
    /// Refused before anything reached the provider.
    Refused,
    /// Failed after the provider may have received the request.
    Failed,
    /// The caller went away, or seal stopped.
    Cancelled,
    /// A Postgres session logged in. A session may last hours, so its use is recorded
    /// when it begins, and what it did in a second record when it ends.
    Started,
}

/// A record could not be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditFailed;

/// Where audit records go.
pub trait AuditSink: Send + Sync {
    /// Writes a record. A failure fails the request rather than leaving it unaudited.
    ///
    /// # Errors
    ///
    /// Returns [`AuditFailed`] if the record could not be written.
    fn record(&self, record: &AuditRecord) -> Result<(), AuditFailed>;

    /// Whether records can be written now. A record is written when a request ends,
    /// which is after its credential was used, so a sink that could not write one says
    /// so here, and nothing more is used until it can.
    ///
    /// # Errors
    ///
    /// Returns [`AuditFailed`] while records cannot be written.
    fn ready(&self) -> Result<(), AuditFailed> {
        Ok(())
    }
}

/// Where the time comes from.
pub trait Clock: Send + Sync {
    /// The current time.
    fn now(&self) -> SystemTime;
}

/// The system's clock.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }
}

/// A record being filled in. If it is dropped unwritten, the caller went away, and it
/// writes itself as cancelled, so that every request leaves a record.
pub(crate) struct AuditGuard {
    sink: Arc<dyn AuditSink>,
    started: Instant,
    progress: Arc<Progress>,
    record: Option<AuditRecord>,
}

impl AuditGuard {
    pub(crate) fn new(
        sink: Arc<dyn AuditSink>,
        record: AuditRecord,
        progress: Arc<Progress>,
    ) -> Self {
        Self {
            sink,
            started: Instant::now(),
            progress,
            record: Some(record),
        }
    }

    pub(crate) fn update(&mut self, change: impl FnOnce(&mut AuditRecord)) {
        if let Some(record) = &mut self.record {
            change(record);
        }
    }

    /// Writes the record.
    pub(crate) fn finish(
        mut self,
        outcome: Outcome,
        code: Option<ErrorCode>,
    ) -> Result<(), AuditFailed> {
        self.write(outcome, code)
    }

    fn write(&mut self, outcome: Outcome, code: Option<ErrorCode>) -> Result<(), AuditFailed> {
        let Some(mut record) = self.record.take() else {
            return Ok(());
        };
        record.bytes_in = self.progress.bytes_in();
        record.bytes_out = self.progress.bytes_out();
        record.outcome = outcome;
        record.code = code.map(ErrorCode::as_str);
        record.ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
        self.sink.record(&record)
    }
}

impl Drop for AuditGuard {
    fn drop(&mut self) {
        // Nothing can be returned to a caller that has gone.
        let _ = self.write(Outcome::Cancelled, None);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[derive(Default)]
    struct Memory(Mutex<Vec<AuditRecord>>);

    impl AuditSink for Memory {
        fn record(&self, record: &AuditRecord) -> Result<(), AuditFailed> {
            self.0.lock().unwrap().push(record.clone());
            Ok(())
        }
    }

    fn record() -> AuditRecord {
        AuditRecord {
            ts: 1,
            op: "send",
            caller: "app".to_owned(),
            keyset: "acme".to_owned(),
            item: "c_1".to_owned(),
            fields: vec!["token".to_owned()],
            shared: vec![],
            rules: vec![0],
            method: "GET".to_owned(),
            host: Some("api.example.com".to_owned()),
            path: Some("/v2/orders".to_owned()),
            status: Some(200),
            bytes_in: 1,
            bytes_out: 2,
            ms: 0,
            outcome: Outcome::Ok,
            code: None,
            pg_auth: None,
            verified: None,
            expires_s: None,
            policies: vec![],
            command: None,
            exit_status: None,
            exit_signal: None,
            to: None,
            encrypt_scheme: None,
            key_id: None,
        }
    }

    #[tokio::test]
    async fn the_schema_is_the_documented_one() {
        let json = serde_json::to_value(record()).unwrap();
        let keys: Vec<&str> = json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            [
                "bytes_in",
                "bytes_out",
                "caller",
                "code",
                "command",
                "encrypt_scheme",
                "exit_signal",
                "exit_status",
                "expires_s",
                "fields",
                "host",
                "item",
                "key_id",
                "keyset",
                "method",
                "ms",
                "op",
                "outcome",
                "path",
                "pg_auth",
                "policies",
                "rules",
                "shared",
                "status",
                "to",
                "ts",
                "verified"
            ]
        );
        assert_eq!(json["outcome"], "ok");
    }

    #[tokio::test]
    async fn finishing_writes_once_with_the_outcome() {
        let memory = Arc::new(Memory::default());
        let guard = AuditGuard::new(memory.clone(), record(), Arc::new(Progress::new()));
        guard
            .finish(Outcome::Failed, Some(ErrorCode::UpstreamReset))
            .unwrap();
        let records = memory.0.lock().unwrap();
        assert_eq!(
            records.len(),
            1,
            "dropping after finishing writes nothing more"
        );
        assert_eq!(records[0].outcome, Outcome::Failed);
        assert_eq!(records[0].code, Some("UPSTREAM_RESET"));
    }

    #[tokio::test]
    async fn dropping_unwritten_records_a_cancellation() {
        let memory = Arc::new(Memory::default());
        drop(AuditGuard::new(
            memory.clone(),
            record(),
            Arc::new(Progress::new()),
        ));
        assert_eq!(memory.0.lock().unwrap()[0].outcome, Outcome::Cancelled);
    }

    #[tokio::test]
    async fn a_failing_sink_is_reported() {
        struct Failing;
        impl AuditSink for Failing {
            fn record(&self, _: &AuditRecord) -> Result<(), AuditFailed> {
                Err(AuditFailed)
            }
        }
        let guard = AuditGuard::new(Arc::new(Failing), record(), Arc::new(Progress::new()));
        assert_eq!(guard.finish(Outcome::Ok, None), Err(AuditFailed));
    }
}
