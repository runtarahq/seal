//! Client for applications using seal: in-process, Unix socket or mTLS, behind one
//! interface, so an application changes mode by configuration, not code.
//!
//! The in-process mode links the opening code and is behind the `in-process` feature:
//! without it, an application cannot open sealed values at all.

#![forbid(unsafe_code)]

mod grpc;
#[cfg(feature = "in-process")]
mod in_process;

use std::collections::BTreeMap;
use std::fmt;
/// A value wiped from memory when dropped: what [`SealClient::presign`] returns.
pub use zeroize::Zeroizing;

use async_trait::async_trait;
use bytes::Bytes;
use http_body_util::combinators::UnsyncBoxBody;
use seal_format::{Envelope, FieldName, ItemId, KeysetId, Policy};

pub use grpc::{ClientTls, GrpcClient, mtls, unix};
#[cfg(feature = "in-process")]
pub use in_process::{InProcessClient, in_process};

/// Where the private keys are, which decides what a compromised application gets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// In this process: the application can read every credential.
    InProcess,
    /// Another process on this host, over a Unix socket.
    Unix,
    /// Another machine, over mutual TLS.
    Mtls,
}

impl Mode {
    /// The name `Info` reports.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InProcess => "in_process",
            Self::Unix => "unix",
            Self::Mtls => "mtls",
        }
    }
}

/// A request or response body. Errors end it.
pub type Body = UnsyncBoxBody<Bytes, SealError>;

/// What seal reported. Matches seal's error codes, plus `Transport` when seal could not
/// be reached at all.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
#[allow(missing_docs)]
pub enum ErrorCode {
    CallerDenied,
    BadRequest,
    OpenFailed,
    KeysetUnknown,
    KeysUnavailable,
    PolicyDenied,
    DestinationRefused,
    Conflict,
    BodyTooLarge,
    ResponseTooLarge,
    ResponseUnparseable,
    UpstreamConnect,
    UpstreamTls,
    UpstreamTimeout,
    UpstreamReset,
    PgAuthFailed,
    LimitExceeded,
    Internal,
    /// An intake envelope is past its time, or a policy is no longer the one it names:
    /// make a new offer and have the secret sealed again.
    IntakeStale,
    /// An intake envelope's secret is not an object of fields, lacks a field that is
    /// not optional, or holds one too large to seal.
    IntakeInvalid,
    /// An SSH server did not prove it holds any of the rule's pinned host keys.
    SshHostKey,
    /// An SSH login failed.
    SshAuthFailed,
    /// An FTP login failed.
    FtpAuthFailed,
    /// An FTP server refused an operation, such as a file that is not there. The detail
    /// ends with the server's reply code, such as 550.
    FtpRefused,
    /// seal could not be reached, or did not say why.
    Transport,
}

impl ErrorCode {
    const NAMES: &'static [(&'static str, Self)] = &[
        ("CALLER_DENIED", Self::CallerDenied),
        ("BAD_REQUEST", Self::BadRequest),
        ("OPEN_FAILED", Self::OpenFailed),
        ("KEYSET_UNKNOWN", Self::KeysetUnknown),
        ("KEYS_UNAVAILABLE", Self::KeysUnavailable),
        ("POLICY_DENIED", Self::PolicyDenied),
        ("DESTINATION_REFUSED", Self::DestinationRefused),
        ("CONFLICT", Self::Conflict),
        ("BODY_TOO_LARGE", Self::BodyTooLarge),
        ("RESPONSE_TOO_LARGE", Self::ResponseTooLarge),
        ("RESPONSE_UNPARSEABLE", Self::ResponseUnparseable),
        ("UPSTREAM_CONNECT", Self::UpstreamConnect),
        ("UPSTREAM_TLS", Self::UpstreamTls),
        ("UPSTREAM_TIMEOUT", Self::UpstreamTimeout),
        ("UPSTREAM_RESET", Self::UpstreamReset),
        ("PG_AUTH_FAILED", Self::PgAuthFailed),
        ("LIMIT_EXCEEDED", Self::LimitExceeded),
        ("INTERNAL", Self::Internal),
        ("INTAKE_STALE", Self::IntakeStale),
        ("INTAKE_INVALID", Self::IntakeInvalid),
        ("SSH_HOST_KEY", Self::SshHostKey),
        ("SSH_AUTH_FAILED", Self::SshAuthFailed),
        ("FTP_AUTH_FAILED", Self::FtpAuthFailed),
        ("FTP_REFUSED", Self::FtpRefused),
        ("TRANSPORT", Self::Transport),
    ];

    /// The code for a name on the wire.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::NAMES
            .iter()
            .find(|(known, _)| *known == name)
            .map(|(_, code)| *code)
    }

    /// The name on the wire.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        Self::NAMES
            .iter()
            .find(|(_, code)| *code == self)
            .map_or("TRANSPORT", |(name, _)| name)
    }

    /// Whether trying again may help. `POLICY_DENIED` is a bug or an attack, never this.
    #[must_use]
    pub fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::KeysUnavailable
                | Self::UpstreamConnect
                | Self::UpstreamTls
                | Self::UpstreamTimeout
                | Self::UpstreamReset
                | Self::LimitExceeded
                | Self::Transport
        )
    }
}

/// A refusal or failure. Carries identifiers and static text only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealError {
    /// What happened.
    pub code: ErrorCode,
    /// Identifiers and static text.
    pub detail: String,
}

impl SealError {
    pub(crate) fn new(code: ErrorCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for SealError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.detail)
    }
}

impl std::error::Error for SealError {}

/// A sealed value presented with a request.
///
/// It opens against its envelope's keyset and, unless it names one, the request's
/// item. seal refuses a value bound to another record unless its sealer marked it
/// shared, such as a platform OAuth app's client secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealedValue {
    /// The sealed value.
    pub envelope: Envelope,
    /// The record it is bound to, if not the request's.
    pub item: Option<ItemId>,
}

impl SealedValue {
    /// A value bound to another record.
    #[must_use]
    pub fn from_record(envelope: Envelope, item: ItemId) -> Self {
        Self {
            envelope,
            item: Some(item),
        }
    }
}

impl From<Envelope> for SealedValue {
    fn from(envelope: Envelope) -> Self {
        Self {
            envelope,
            item: None,
        }
    }
}

/// A request to send through seal. It holds no credentials.
pub struct SendRequest {
    /// The keyset the values are sealed to.
    pub keyset: KeysetId,
    /// The record the values belong to.
    pub item: ItemId,
    /// The sealed values, by field name.
    pub sealed: BTreeMap<FieldName, SealedValue>,
    /// Plain parts of a credential, by field name.
    pub plain: BTreeMap<FieldName, String>,
    /// The request, with an absolute URL.
    pub request: http::Request<Body>,
}

/// A URL to presign: an object a sealed storage credential's rule allows. It holds no
/// credentials, but what comes back is one.
pub struct PresignRequest {
    /// The keyset the values are sealed to.
    pub keyset: KeysetId,
    /// The record the values belong to.
    pub item: ItemId,
    /// The sealed values, by field name: the signing key, and a session token if any.
    pub sealed: BTreeMap<FieldName, SealedValue>,
    /// Plain parts of a credential, by field name.
    pub plain: BTreeMap<FieldName, String>,
    /// The method the URL is for: `GET`, `HEAD`, `PUT` or `DELETE`.
    pub method: http::Method,
    /// The object's URL.
    pub url: String,
    /// How long the URL is to last, in seconds, within what the rule allows.
    pub expires_s: u32,
}

/// A message to check against a sealed secret, such as a webhook and its signature. It
/// holds no credentials.
pub struct VerifyRequest {
    /// The keyset the request is for.
    pub keyset: KeysetId,
    /// The record the request is for.
    pub item: ItemId,
    /// The field the secret is sealed as.
    pub field: FieldName,
    /// The sealed secret, whose policy must have `verify`.
    pub value: SealedValue,
    /// The message, as the provider signed it: for Slack, `v0:<timestamp>:<body>`.
    pub message: Bytes,
    /// The code that came with the message, decoded to bytes.
    pub mac: Vec<u8>,
}

/// One field to have sealed from an intake envelope.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmitOutput {
    /// The policy to seal it under: the one the application derived when it made the
    /// offer, derived again. seal refuses any other.
    pub policy: Policy,
    /// Whether the field may be absent, such as one the user left blank. An absent
    /// optional field has no value in the answer.
    pub optional: bool,
}

/// An intake envelope to admit: secrets sealed where they were entered, under an
/// [`Offer`](seal_format::Offer). It holds no credentials the application can read.
pub struct AdmitRequest {
    /// The keyset the envelope is sealed to.
    pub keyset: KeysetId,
    /// The record the envelope is bound to.
    pub item: ItemId,
    /// The intake envelope.
    pub envelope: Envelope,
    /// The fields to seal, by name.
    pub outputs: BTreeMap<FieldName, AdmitOutput>,
}

/// A Postgres session to open through seal. It holds no credentials.
pub struct ConnectRequest {
    /// The keyset the values are sealed to.
    pub keyset: KeysetId,
    /// The record the values belong to.
    pub item: ItemId,
    /// The sealed values, by field name: a password, a client certificate's key, or both.
    pub sealed: BTreeMap<FieldName, SealedValue>,
    /// Plain parts of a credential, by field name.
    pub plain: BTreeMap<FieldName, String>,
    /// The server's host, as the policy names it.
    pub host: String,
    /// The server's port.
    pub port: u16,
}

/// A byte stream to a session through seal, wrapping its end of an in-memory pipe.
macro_rules! session_stream {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        pub struct $name {
            inner: tokio::io::DuplexStream,
            /// Held for a command: see [`SshExec`].
            _guard: Option<std::sync::Arc<StopGuard>>,
        }

        impl $name {
            pub(crate) fn new(inner: tokio::io::DuplexStream) -> Self {
                Self { inner, _guard: None }
            }

            #[allow(dead_code)]
            pub(crate) fn guarded(
                inner: tokio::io::DuplexStream,
                guard: std::sync::Arc<StopGuard>,
            ) -> Self {
                Self {
                    inner,
                    _guard: Some(guard),
                }
            }
        }

        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }

        impl tokio::io::AsyncRead for $name {
            fn poll_read(
                self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &mut tokio::io::ReadBuf<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
            }
        }

        impl tokio::io::AsyncWrite for $name {
            fn poll_write(
                self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
                buf: &[u8],
            ) -> std::task::Poll<std::io::Result<usize>> {
                std::pin::Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
            }

            fn poll_flush(
                self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
            }

            fn poll_shutdown(
                self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<std::io::Result<()>> {
                std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
            }
        }
    };
}

session_stream! {
    /// A Postgres session through seal, as a byte stream. Use it with `tokio-postgres`'
    /// `Config::connect_raw`, with no TLS and no password: the leg to seal is already
    /// protected, and seal logs in. A login seal refuses comes back as a Postgres error.
    PgStream
}

/// The channel an SSH session opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SshChannel {
    /// The `sftp` subsystem: the stream carries SFTP, as to the server's `sftp-server`.
    Sftp,
}

/// An SSH session to open through seal. It holds no credentials.
pub struct SshConnectRequest {
    /// The keyset the values are sealed to.
    pub keyset: KeysetId,
    /// The record the values belong to.
    pub item: ItemId,
    /// The sealed values, by field name: a private key or a password.
    pub sealed: BTreeMap<FieldName, SealedValue>,
    /// Plain parts of a credential, by field name: the user, where the policy takes it
    /// from a field.
    pub plain: BTreeMap<FieldName, String>,
    /// The server's host, as the policy names it.
    pub host: String,
    /// The server's port.
    pub port: u16,
    /// The channel to open.
    pub channel: SshChannel,
}

/// A command to run over SSH through seal. It holds no credentials.
pub struct SshExecRequest {
    /// The keyset the values are sealed to.
    pub keyset: KeysetId,
    /// The record the values belong to.
    pub item: ItemId,
    /// The sealed values, by field name: a private key or a password.
    pub sealed: BTreeMap<FieldName, SealedValue>,
    /// Plain parts of a credential, by field name: the user, where the policy takes it
    /// from a field.
    pub plain: BTreeMap<FieldName, String>,
    /// The server's host, as the policy names it.
    pub host: String,
    /// The server's port.
    pub port: u16,
    /// The command, as the server's shell for the user runs it: quoting its arguments
    /// is the application's to do. At most 4096 bytes. It is written into seal's audit
    /// record, so pass secrets of the application's own on its input, not in it.
    pub command: String,
}

/// How a command ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SshExit {
    /// It exited with this status.
    Status(u32),
    /// A signal ended it, named as SSH names signals, such as `KILL`.
    Signal(String),
}

/// A command running through seal.
///
/// Read `stdout` and `stderr` at the same time, or drop the one not wanted: as with any
/// pipe, a command waits when the output nobody reads fills up. Shutting down `stdout`'s
/// write side ends the command's input. Dropping `stdout`, `stderr` and `exit` all
/// before the command ends stops it: seal sends it `TERM`.
#[derive(Debug)]
pub struct SshExec {
    /// The command's input and output.
    pub stdout: SshStream,
    /// The command's error output. Writing to it does nothing.
    pub stderr: SshStream,
    /// How it ended, once it has.
    pub exit: SshExitFuture,
}

/// How a command ended, once it has: its exit status or signal, or why seal could not
/// say, such as the session reaching `ssh_max_session` or the server going away.
pub struct SshExitFuture {
    receiver: tokio::sync::oneshot::Receiver<Result<SshExit, SealError>>,
    _guard: std::sync::Arc<StopGuard>,
}

impl SshExitFuture {
    pub(crate) fn new(
        receiver: tokio::sync::oneshot::Receiver<Result<SshExit, SealError>>,
        guard: std::sync::Arc<StopGuard>,
    ) -> Self {
        Self {
            receiver,
            _guard: guard,
        }
    }
}

impl std::fmt::Debug for SshExitFuture {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshExitFuture").finish_non_exhaustive()
    }
}

impl std::future::Future for SshExitFuture {
    type Output = Result<SshExit, SealError>;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        std::pin::Pin::new(&mut self.get_mut().receiver)
            .poll(cx)
            .map(|received| {
                received.unwrap_or_else(|_| {
                    Err(SealError::new(
                        ErrorCode::Transport,
                        "the session ended without saying how the command ended",
                    ))
                })
            })
    }
}

/// Stops a command when the last part of its [`SshExec`] is dropped.
pub(crate) struct StopGuard(Option<Box<dyn FnOnce() + Send + Sync>>);

impl StopGuard {
    pub(crate) fn new(stop: impl FnOnce() + Send + Sync + 'static) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self(Some(Box::new(stop))))
    }
}

impl Drop for StopGuard {
    fn drop(&mut self) {
        if let Some(stop) = self.0.take() {
            stop();
        }
    }
}

session_stream! {
    /// An SSH channel through seal, as a byte stream: for [`SshChannel::Sftp`], an SFTP
    /// client speaks over it as over an SSH client's `sftp` subsystem. seal has already
    /// checked the server's host key and logged in, so there is no SSH here, only the
    /// channel's bytes. The stream ends when the channel does.
    SshStream
}

/// What an FTPS session does.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FtpOperation {
    /// Lists a directory; empty for the one the user logs in to.
    List(String),
    /// Downloads a file.
    Get(String),
    /// Uploads a file, replacing any that is there.
    Put(String),
    /// Deletes a file.
    Delete(String),
    /// Renames a file or directory.
    Rename {
        /// Its path.
        from: String,
        /// Its new path.
        to: String,
    },
    /// Makes a directory.
    Mkdir(String),
    /// Removes an empty directory.
    Rmdir(String),
}

/// One operation on an FTPS server through seal. It holds no credentials.
pub struct FtpRequest {
    /// The keyset the values are sealed to.
    pub keyset: KeysetId,
    /// The record the values belong to.
    pub item: ItemId,
    /// The sealed values, by field name: the password.
    pub sealed: BTreeMap<FieldName, SealedValue>,
    /// Plain parts of a credential, by field name: the user, where the policy takes it
    /// from a field.
    pub plain: BTreeMap<FieldName, String>,
    /// The server's host, as the policy names it.
    pub host: String,
    /// The server's port.
    pub port: u16,
    /// What to do. Each path is at most 1024 bytes, with no line end, and is written
    /// into seal's audit record.
    pub operation: FtpOperation,
}

/// What an entry of a directory is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FtpEntryKind {
    /// A file.
    File,
    /// A directory.
    Directory,
    /// A symbolic link.
    Link,
    /// Anything else the server lists.
    Other,
}

/// One entry of a directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FtpEntry {
    /// Its name, without the directory.
    pub name: String,
    /// What it is.
    pub kind: FtpEntryKind,
    /// Its size in bytes, where the server says.
    pub size: Option<u64>,
    /// When it last changed, in seconds since the Unix epoch, where the server's
    /// listing says so unambiguously: from servers that offer `MLSD`.
    pub modified: Option<u64>,
}

/// What an FTPS operation came to.
#[derive(Debug)]
#[non_exhaustive]
pub enum FtpReply {
    /// A change was made: a delete, a rename, or a directory made or removed.
    Done,
    /// A listing's entries.
    Listing(Vec<FtpEntry>),
    /// A download or an upload, under way.
    Transfer(FtpTransfer),
}

/// A download or an upload through seal.
///
/// A download's file is read from `stream` to its end; `done` then says whether the
/// server sent all of it. An upload's file is written to `stream`, and shutting the
/// stream down ends it; `done` then says whether the server took all of it. Dropping
/// an upload's stream without shutting it down abandons the upload: seal cuts it off,
/// the server does not take it as complete, and `done` is an error. Dropping `stream`
/// and `done` both before the transfer ends abandons it too.
///
/// A file abandoned part-way may be left on the server, as with any FTP client: upload
/// under a temporary name and rename it once `done` says the upload completed.
#[derive(Debug)]
pub struct FtpTransfer {
    /// The file.
    pub stream: FtpStream,
    /// Whether the transfer completed, once it has ended.
    pub done: FtpDone,
}

/// A file being transferred through seal: a download's to read, or an upload's to
/// write.
pub struct FtpStream {
    inner: tokio::io::DuplexStream,
    /// Called if the stream is dropped without being shut down: an upload's abandoning.
    abandon: Option<Box<dyn FnOnce() + Send + Sync>>,
    _guard: std::sync::Arc<StopGuard>,
}

impl FtpStream {
    pub(crate) fn new(
        inner: tokio::io::DuplexStream,
        abandon: Option<Box<dyn FnOnce() + Send + Sync>>,
        guard: std::sync::Arc<StopGuard>,
    ) -> Self {
        Self {
            inner,
            abandon,
            _guard: guard,
        }
    }
}

impl Drop for FtpStream {
    fn drop(&mut self) {
        // Before the pipe closes, so that seal sees the abandoning before the end.
        if let Some(abandon) = self.abandon.take() {
            abandon();
        }
    }
}

impl std::fmt::Debug for FtpStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FtpStream").finish_non_exhaustive()
    }
}

impl tokio::io::AsyncRead for FtpStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for FtpStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let shut = std::pin::Pin::new(&mut this.inner).poll_shutdown(cx);
        if matches!(shut, std::task::Poll::Ready(Ok(()))) {
            // The file's end, not an abandoning.
            this.abandon = None;
        }
        shut
    }
}

/// Whether a transfer completed, once it has ended: the server's confirmation, or why
/// not, such as [`ErrorCode::FtpRefused`] or the session reaching `ftps_max_session`.
pub struct FtpDone {
    receiver: tokio::sync::oneshot::Receiver<Result<(), SealError>>,
    _guard: std::sync::Arc<StopGuard>,
}

impl FtpDone {
    pub(crate) fn new(
        receiver: tokio::sync::oneshot::Receiver<Result<(), SealError>>,
        guard: std::sync::Arc<StopGuard>,
    ) -> Self {
        Self {
            receiver,
            _guard: guard,
        }
    }
}

impl std::fmt::Debug for FtpDone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FtpDone").finish_non_exhaustive()
    }
}

impl std::future::Future for FtpDone {
    type Output = Result<(), SealError>;

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        std::pin::Pin::new(&mut self.get_mut().receiver)
            .poll(cx)
            .map(|received| {
                received.unwrap_or_else(|_| {
                    Err(SealError::new(
                        ErrorCode::Transport,
                        "the session ended without saying whether the transfer completed",
                    ))
                })
            })
    }
}

/// The buffer between an application and a session.
pub(crate) const SESSION_BUFFER: usize = 64 * 1024;

/// Cancels a running query through seal: the cancel request goes to the server over a
/// new session, so any seal instance can forward it. `request` presents the same values
/// as the session's.
///
/// # Errors
///
/// A refusal from seal, or [`ErrorCode::Transport`] if the cancel could not be sent.
#[cfg(feature = "postgres")]
pub async fn cancel_pg(
    client: &dyn SealClient,
    request: ConnectRequest,
    token: &tokio_postgres::CancelToken,
) -> Result<(), SealError> {
    let stream = client.connect_pg(request).await?;
    token
        .cancel_query_raw(stream, tokio_postgres::NoTls)
        .await
        .map_err(|_| SealError::new(ErrorCode::Transport, "the cancel could not be sent"))
}

/// What came back.
pub struct SendResponse {
    /// The response. A redirect is returned, never followed.
    pub response: http::Response<Body>,
    /// Values sealed from the response, by field name.
    pub sealed_fields: BTreeMap<FieldName, Envelope>,
    /// Claims of sealed values that are JWTs, in plaintext, where the policy names
    /// them in `expose_claims`: by field name, each a JSON object. seal does not check
    /// the token's signature.
    pub claims: BTreeMap<FieldName, String>,
}

/// What seal says about itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Info {
    /// The mode.
    pub mode: String,
    /// seal's version.
    pub version: String,
    /// The largest capped buffer.
    pub buffer_cap: u64,
}

/// A wrapped private key, made by `generate_keyset` or `rotate`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WrappedKey {
    /// The keyset.
    pub keyset: String,
    /// The key's id.
    pub kid: String,
    /// The public key, in base64url.
    pub public: String,
    /// When it was made, in seconds since the Unix epoch.
    pub created: u64,
    /// The wrapping key's id.
    pub wrap_id: String,
    /// The wrapped private key, in base64url.
    pub wrapped: String,
}

/// A keyset's public key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKeyInfo {
    /// The key's id.
    pub kid: String,
    /// The public key, in base64url.
    pub public: String,
    /// When it was made.
    pub created: u64,
}

/// seal, wherever it runs.
#[async_trait]
pub trait SealClient: Send + Sync {
    /// The mode.
    fn mode(&self) -> Mode;

    /// Sends a request using sealed values.
    async fn send(&self, request: SendRequest) -> Result<SendResponse, SealError>;

    /// A presigned S3 URL, or a Blob URL with a shared access signature, for one object.
    /// It works only where the signing value's rule sets `allow_presign`, and for no
    /// longer than that allows. Unlike everything else seal returns, the URL is a
    /// credential: whoever holds it can use it without seal until it expires, so keep
    /// it out of logs and give it the shortest life that will do. It is wiped from
    /// memory when dropped; a copy made of it is not.
    async fn presign(&self, request: PresignRequest) -> Result<Zeroizing<String>, SealError>;

    /// Whether a message's authentication code was made with a sealed secret. seal
    /// compares the whole code and never returns one, so this can check a webhook's
    /// signature but cannot make one. A code that does not match is `Ok(false)`.
    async fn verify(&self, request: VerifyRequest) -> Result<bool, SealError>;

    /// Has the fields of an intake envelope sealed as values to store, each bound to
    /// the envelope's record and to the field of its name. seal seals a field only
    /// under the policy the envelope names for it, so the policies here must be the
    /// ones the offer was made from. Either every field asked for comes back, or the
    /// call fails. [`ErrorCode::IntakeStale`] means the secret has to be sealed again
    /// under a new offer.
    async fn admit(
        &self,
        request: AdmitRequest,
    ) -> Result<BTreeMap<FieldName, Envelope>, SealError>;

    /// Opens a Postgres session. seal logs in with the sealed credential; the stream
    /// then carries the session.
    async fn connect_pg(&self, request: ConnectRequest) -> Result<PgStream, SealError>;

    /// Opens an SSH channel. seal connects to the server, goes on only if it proves it
    /// holds one of the rule's pinned host keys, logs in with the sealed key or
    /// password, and opens the channel; this returns once all of that is done, so a
    /// refusal is an error with its code, such as [`ErrorCode::SshHostKey`] or
    /// [`ErrorCode::SshAuthFailed`]. The stream then carries the channel's bytes.
    async fn connect_ssh(&self, request: SshConnectRequest) -> Result<SshStream, SealError>;

    /// Runs one command over SSH. seal checks the host key and logs in as for
    /// [`connect_ssh`](Self::connect_ssh), and this returns once the server has taken
    /// the command, so a refusal is an error with its code. What the command may do is
    /// for the server's configuration of the user, not for seal. A command that exits
    /// with a status other than 0 is not an error: its status is in
    /// [`SshExec::exit`].
    async fn ssh_exec(&self, request: SshExecRequest) -> Result<SshExec, SealError>;

    /// Does one operation on an FTPS server, logging in with a sealed password: seal
    /// verifies the server's certificate as the policy says, and sends the password
    /// only then. A listing or a change comes back when it is done; a download or an
    /// upload as soon as the server has taken it, as an [`FtpTransfer`]. A refusal is an
    /// error with its code, such as [`ErrorCode::UpstreamTls`],
    /// [`ErrorCode::FtpAuthFailed`] or [`ErrorCode::FtpRefused`].
    async fn ftp(&self, request: FtpRequest) -> Result<FtpReply, SealError>;

    /// What seal says about itself.
    async fn info(&self) -> Result<Info, SealError>;

    /// Administrative: makes a keyset's first key.
    async fn generate_keyset(&self, keyset: &KeysetId) -> Result<WrappedKey, SealError>;

    /// Administrative: adds a key, which becomes current.
    async fn rotate(&self, keyset: &KeysetId) -> Result<WrappedKey, SealError>;

    /// A keyset's public keys, oldest first: the last is the one to seal to. Over gRPC
    /// the caller must be allowed to use the keyset, or administer it.
    async fn public_keys(&self, keyset: &KeysetId) -> Result<Vec<PublicKeyInfo>, SealError>;

    /// Deletes every key of a keyset from the key source, when a tenant leaves. This
    /// cannot be undone: nothing sealed to the keyset opens again, from here or from a
    /// backup of the values. Over gRPC the caller must be allowed to destroy keysets
    /// and to use this one. Other instances stop using it within `max_stale`, and
    /// copies of the wrapped keys in backups of the key source are not touched.
    async fn destroy_keyset(&self, keyset: &KeysetId) -> Result<(), SealError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_code_has_a_name_that_maps_back() {
        for (name, code) in ErrorCode::NAMES {
            assert_eq!(ErrorCode::from_name(name), Some(*code));
            assert_eq!(code.as_str(), *name);
        }
        assert_eq!(ErrorCode::from_name("NOPE"), None);
    }

    #[test]
    fn a_policy_refusal_is_never_retryable() {
        assert!(!ErrorCode::PolicyDenied.is_retryable());
        assert!(!ErrorCode::OpenFailed.is_retryable());
        assert!(ErrorCode::Transport.is_retryable());
    }
}
