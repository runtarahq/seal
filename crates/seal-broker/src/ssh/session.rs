//! One SSH session through seal: the server's host key, the login, one channel, then the
//! relay.
//!
//! seal is the SSH client. It connects to an address it has checked, offers a fixed set
//! of algorithms, and goes on only if the server proves it holds one of the rule's pinned
//! host keys: nothing about the credential leaves seal before that. It logs in with the
//! sealed key, signing with `ring`, or the sealed password, then opens the one channel
//! the caller asked for: the `sftp` subsystem, or one command. The caller gets that
//! channel's bytes and nothing else: no other channel, and none the server opens toward
//! seal, such as a forwarded agent, X11 or a remote port forward, is ever accepted.
//!
//! What the user may do there, such as which commands it may run, is for the server's
//! configuration of the user, not for seal.

use std::borrow::Cow;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use russh::client::{self, AuthResult, Handle};
use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PublicKeyOrCertificate};
use russh::{
    ChannelMsg, ChannelOpenFailure, Disconnect, Names, Preferred, Sig, Signer, cipher, compression,
    kex, mac,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::audit::{AuditRecord, AuditSink, Outcome};
use crate::client::HttpClient;
use crate::error::{BrokerError, ErrorCode};
use crate::relay::{RelayLimits, relay};
use crate::ssh::key::UserKey;

/// Key exchanges seal offers: hybrid post-quantum first, then X25519, the NIST curves,
/// and finite-field groups of 2048 bits or more with SHA-2. Never SHA-1. Strict key
/// exchange is asked for.
const KEX: &[kex::Name] = &[
    kex::MLKEM768X25519_SHA256,
    kex::CURVE25519,
    kex::CURVE25519_PRE_RFC_8731,
    kex::ECDH_SHA2_NISTP256,
    kex::ECDH_SHA2_NISTP384,
    kex::ECDH_SHA2_NISTP521,
    kex::DH_G16_SHA512,
    kex::DH_G14_SHA256,
    kex::EXTENSION_SUPPORT_AS_CLIENT,
    kex::EXTENSION_OPENSSH_STRICT_KEX_AS_CLIENT,
];

/// Authenticated encryption only. ChaCha20-Poly1305 is open to prefix truncation
/// (Terrapin) without strict key exchange, so a session that negotiates it without
/// strict key exchange is ended before the login.
const CIPHERS: &[cipher::Name] = &[
    cipher::AES_256_GCM,
    cipher::AES_128_GCM,
    cipher::CHACHA20_POLY1305,
];

/// Unused with the ciphers above, which carry their own integrity, but a list must name
/// one.
const MACS: &[mac::Name] = &[mac::HMAC_SHA512_ETM, mac::HMAC_SHA256_ETM];

const NO_COMPRESSION: &[compression::Name] = &[compression::NONE];

/// How often a command's session asks the server whether it is there. A command may
/// run for a long time without a byte either way, so its session is held to the
/// server answering, not to bytes moving.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);

/// How many keepalives in a row may go unanswered before a command's session ends.
const KEEPALIVE_MAX: usize = 3;

/// The channel a session opens.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SshChannel {
    /// The `sftp` subsystem. The caller speaks SFTP over the session's bytes.
    Sftp,
    /// One command, as the server's shell for the user runs it. The caller's bytes are
    /// its input and its output; its error output and how it ended come apart. It runs
    /// whatever the server lets the user run: seal does not choose commands.
    Exec(String),
}

impl SshChannel {
    /// The channel's name, for the audit record.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Sftp => "sftp",
            Self::Exec(_) => "exec",
        }
    }
}

/// How a command ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SshExit {
    /// It exited with this status.
    Status(u32),
    /// A signal ended it, named as SSH names signals, such as `KILL`.
    Signal(String),
}

/// What a session logs in with. Each is dropped, and so wiped, once the login is over.
pub(crate) enum Credential {
    Key(Box<UserKey>),
    Password(Zeroizing<String>),
}

impl Credential {
    fn method(&self) -> &'static str {
        match self {
            Self::Key(_) => "publickey",
            Self::Password(_) => "password",
        }
    }
}

/// A session that passed every check that needs no network: its values opened, the
/// policy allows the server, and the key or password is usable. It holds the credential
/// until the login, and audits itself once, however it ends.
pub struct SshSession {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) user: String,
    /// The pinned host keys, as SSH encodes them.
    pub(crate) host_keys: Vec<Vec<u8>>,
    pub(crate) credential: Option<Credential>,
    pub(crate) channel: SshChannel,
    pub(crate) allow_private: bool,
    pub(crate) connect_timeout: Duration,
    pub(crate) relay: RelayLimits,
    pub(crate) client: Arc<HttpClient>,
    pub(crate) audit: Arc<dyn AuditSink>,
    pub(crate) record: Option<AuditRecord>,
    pub(crate) started: Instant,
    pub(crate) opened: Option<tokio::sync::oneshot::Sender<()>>,
}

impl std::fmt::Debug for SshSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SshSession")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("channel", &self.channel)
            .finish_non_exhaustive()
    }
}

impl Drop for SshSession {
    fn drop(&mut self) {
        // A session never run still leaves its record.
        if let Some(mut record) = self.record.take() {
            record.outcome = Outcome::Cancelled;
            let _ = self.audit.record(&record);
        }
    }
}

/// What a session did, for its record.
#[derive(Default)]
struct Progress {
    contacted: bool,
    caller_to_server: u64,
    server_to_caller: u64,
    /// The caller went away before the command ended.
    stopped: bool,
}

/// What a command's session has besides the caller's stream.
struct Exec<'a> {
    stderr: &'a mut (dyn AsyncWrite + Unpin + Send),
    stop: Pin<&'a mut (dyn Future<Output = ()> + Send)>,
}

/// A session with its channel open.
struct Opened {
    handle: Handle<Pinned>,
    channel: russh::Channel<client::Msg>,
    permit: tokio::sync::OwnedSemaphorePermit,
    /// Set if the server stopped answering keepalives.
    keepalive_lost: Arc<AtomicBool>,
}

/// Why a command's relay stopped before the command ended.
enum Interrupted {
    /// The caller went away.
    CallerGone,
    /// The session reached its limit.
    Limit,
}

/// Relays a command: the caller's bytes to its input, its output to the caller and its
/// error output to `stderr`, until the server closes the channel. Returns how the
/// command ended, or `None` if the server never said. If `stop` resolves or the session
/// reaches its limit first, the command is sent `TERM`.
async fn exec_relay<C>(
    caller: &mut C,
    exec: Exec<'_>,
    channel: russh::Channel<client::Msg>,
    max_session: Duration,
    progress: &mut Progress,
) -> Result<Option<SshExit>, BrokerError>
where
    C: AsyncRead + AsyncWrite + Unpin + Send,
{
    let Exec { stderr, stop } = exec;
    let (mut reader, writer) = channel.split();
    let (mut from_caller, mut to_caller) = tokio::io::split(caller);
    let sent = AtomicU64::new(0);
    let received = AtomicU64::new(0);
    let input = async {
        let mut stdin = writer.make_writer();
        let mut buffer = vec![0; 32 * 1024];
        loop {
            match from_caller.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(read) => {
                    if stdin.write_all(&buffer[..read]).await.is_err() {
                        break;
                    }
                    sent.fetch_add(read as u64, Ordering::Relaxed);
                }
            }
        }
        let _ = stdin.flush().await;
        // The caller is done: the command sees the end of its input.
        let _ = writer.eof().await;
        std::future::pending::<()>().await;
    };
    let output = async {
        let mut exit = None;
        // Output the caller no longer takes, such as error output it never reads, is
        // dropped, so that the command is not held up by it: only `stop` ends a command.
        let (mut taking_out, mut taking_err) = (true, true);
        loop {
            match reader.wait().await {
                Some(ChannelMsg::Data { data }) => {
                    received.fetch_add(data.len() as u64, Ordering::Relaxed);
                    if taking_out {
                        taking_out = to_caller.write_all(&data).await.is_ok();
                    }
                }
                // The only extended data SSH defines is error output.
                Some(ChannelMsg::ExtendedData { data, ext: 1 }) => {
                    received.fetch_add(data.len() as u64, Ordering::Relaxed);
                    if taking_err {
                        taking_err = stderr.write_all(&data).await.is_ok();
                    }
                }
                Some(ChannelMsg::ExitStatus { exit_status }) => {
                    exit = Some(SshExit::Status(exit_status));
                }
                Some(ChannelMsg::ExitSignal { signal_name, .. }) => {
                    exit = Some(SshExit::Signal(signal_text(&signal_name)));
                }
                Some(ChannelMsg::Eof) => {
                    let _ = to_caller.flush().await;
                    let _ = stderr.flush().await;
                }
                Some(ChannelMsg::Close) | None => break,
                Some(_) => {}
            }
        }
        let _ = to_caller.shutdown().await;
        let _ = stderr.shutdown().await;
        Ok::<_, Interrupted>(exit)
    };
    // Its input never ends it: after the input's end, it waits for the output.
    tokio::pin!(input, output);
    let ended = tokio::select! {
        ended = &mut output => ended,
        () = &mut input => Err(Interrupted::CallerGone),
        () = stop => Err(Interrupted::CallerGone),
        () = tokio::time::sleep(max_session) => Err(Interrupted::Limit),
    };
    progress.caller_to_server = sent.load(Ordering::Relaxed);
    progress.server_to_caller = received.load(Ordering::Relaxed);
    match ended {
        Ok(exit) => Ok(exit),
        Err(interrupted) => {
            // OpenSSH passes the signal on to the command; the channel closes after.
            let _ = writer.signal(Sig::TERM).await;
            match interrupted {
                Interrupted::CallerGone => {
                    progress.stopped = true;
                    Err(BrokerError::new(
                        ErrorCode::UpstreamReset,
                        "the caller went away before the command ended",
                    ))
                }
                Interrupted::Limit => Err(BrokerError::new(
                    ErrorCode::UpstreamTimeout,
                    "the session reached its limit",
                )),
            }
        }
    }
}

/// A signal's name as the audit record and the caller see it. A name the server makes
/// up is kept only if it looks like one.
fn signal_text(signal: &Sig) -> String {
    let name = match signal {
        Sig::ABRT => "ABRT",
        Sig::ALRM => "ALRM",
        Sig::FPE => "FPE",
        Sig::HUP => "HUP",
        Sig::ILL => "ILL",
        Sig::INT => "INT",
        Sig::KILL => "KILL",
        Sig::PIPE => "PIPE",
        Sig::QUIT => "QUIT",
        Sig::SEGV => "SEGV",
        Sig::TERM => "TERM",
        Sig::USR1 => "USR1",
        Sig::Custom(name)
            if !name.is_empty()
                && name.len() <= 32
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_') =>
        {
            name.as_str()
        }
        Sig::Custom(_) => "unknown",
    };
    name.to_owned()
}

impl SshSession {
    /// Resolves once the channel is open and the session is the caller's: the server
    /// proved its host key, the login was accepted and the channel granted. If the
    /// session ends before that, the receiver sees its sender dropped, and
    /// [`run`](Self::run) returns why. A caller that has to report a refusal as such,
    /// rather than as a stream that closes, waits for one or the other before it hands
    /// the stream on: SFTP has no way to carry seal's error.
    pub fn opened(&mut self) -> tokio::sync::oneshot::Receiver<()> {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        self.opened = Some(sender);
        receiver
    }

    /// Runs the session over the caller's stream until it ends. The caller's bytes are
    /// the channel's: for SFTP, the caller speaks SFTP as to the server's subsystem.
    ///
    /// # Errors
    ///
    /// Why it was refused or ended early. Before the channel is open the caller's stream
    /// is closed with nothing written to it.
    pub async fn run<C>(self, caller: C) -> Result<(), BrokerError>
    where
        C: AsyncRead + AsyncWrite + Unpin + Send,
    {
        if !matches!(self.channel, SshChannel::Sftp) {
            return Err(BrokerError::new(
                ErrorCode::Internal,
                "a command's session runs with run_exec",
            ));
        }
        self.finish(caller, None).await.map(|_| ())
    }

    /// Runs a command's session until the command ends. The caller's stream is its input
    /// and its output: closing the stream's write side ends the input, as end of file.
    /// Its error output goes to `stderr`. Output the caller stops taking is dropped,
    /// and the command goes on. If `stop` resolves first, because the caller went away,
    /// the command is sent `TERM` and the session ends, recorded as cancelled.
    ///
    /// # Errors
    ///
    /// Why it was refused or ended early, including the caller stopping it. Before the
    /// command starts the caller's stream is closed with nothing written to it.
    pub async fn run_exec<C, E, S>(
        self,
        caller: C,
        mut stderr: E,
        stop: S,
    ) -> Result<SshExit, BrokerError>
    where
        C: AsyncRead + AsyncWrite + Unpin + Send,
        E: AsyncWrite + Unpin + Send,
        S: Future<Output = ()> + Send,
    {
        if !matches!(self.channel, SshChannel::Exec(_)) {
            return Err(BrokerError::new(
                ErrorCode::Internal,
                "an SFTP session runs with run",
            ));
        }
        tokio::pin!(stop);
        let exec = Exec {
            stderr: &mut stderr,
            stop: stop.as_mut(),
        };
        self.finish(caller, Some(exec))
            .await?
            .ok_or_else(|| BrokerError::new(ErrorCode::Internal, "the command has no exit"))
    }

    /// Drives the session and writes its record, however it ends.
    async fn finish<C>(
        mut self,
        caller: C,
        exec: Option<Exec<'_>>,
    ) -> Result<Option<SshExit>, BrokerError>
    where
        C: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let mut caller = caller;
        let mut progress = Progress::default();
        let result = self.drive(&mut caller, exec, &mut progress).await;
        if let Some(mut record) = self.record.take() {
            record.bytes_in = progress.caller_to_server;
            record.bytes_out = progress.server_to_caller;
            record.ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
            match &result {
                Ok(exit) => {
                    record.outcome = Outcome::Ok;
                    match exit {
                        Some(SshExit::Status(status)) => record.exit_status = Some(*status),
                        Some(SshExit::Signal(signal)) => record.exit_signal = Some(signal.clone()),
                        None => {}
                    }
                }
                Err(_) if progress.stopped => record.outcome = Outcome::Cancelled,
                Err(error) => {
                    record.outcome = if progress.contacted {
                        Outcome::Failed
                    } else {
                        Outcome::Refused
                    };
                    record.code = Some(error.code().as_str());
                }
            }
            self.audit.record(&record).map_err(|_| {
                BrokerError::new(ErrorCode::Internal, "could not write the audit record")
            })?;
        }
        result
    }

    async fn drive<C>(
        &mut self,
        caller: &mut C,
        exec: Option<Exec<'_>>,
        progress: &mut Progress,
    ) -> Result<Option<SshExit>, BrokerError>
    where
        C: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let credential = self.credential.take().ok_or_else(|| {
            BrokerError::new(ErrorCode::Internal, "the session has no credential")
        })?;
        progress.contacted = true;
        // Everything up to an open channel has the connection's deadline: a server that
        // goes quiet would otherwise hold the session, and the credential, for as long as
        // it likes.
        let opened = tokio::time::timeout(self.connect_timeout, self.open(credential))
            .await
            .map_err(|_| {
                BrokerError::new(
                    ErrorCode::UpstreamTimeout,
                    "the SSH server did not open the session in time",
                )
            })?;
        let Opened {
            handle,
            channel,
            permit: _permit,
            keepalive_lost,
        } = opened?;

        // The session is the caller's from here, for as long as it lasts, so it is
        // recorded before the caller can use it: the record of its end may be hours
        // away, and is lost if seal is killed first.
        if let Some(record) = &self.record {
            let mut started = record.clone();
            started.outcome = Outcome::Started;
            started.ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
            self.audit.record(&started).map_err(|_| {
                BrokerError::new(ErrorCode::Internal, "could not write the audit record")
            })?;
        }
        if let Some(opened) = self.opened.take() {
            let _ = opened.send(());
        }

        if let Some(exec) = exec {
            let ended = exec_relay(caller, exec, channel, self.relay.max_session, progress).await;
            let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
            return match ended {
                Ok(Some(exit)) => Ok(Some(exit)),
                Ok(None) if keepalive_lost.load(Ordering::Acquire) => Err(BrokerError::new(
                    ErrorCode::UpstreamTimeout,
                    "the SSH server stopped answering",
                )),
                Ok(None) => Err(BrokerError::new(
                    ErrorCode::UpstreamReset,
                    "the SSH server closed the channel without saying how the command ended",
                )),
                Err(error) => Err(error),
            };
        }
        let relayed = relay(caller, channel.into_stream(), self.relay).await;
        progress.caller_to_server = relayed.caller_to_server;
        progress.server_to_caller = relayed.server_to_caller;
        let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
        relayed.result.map(|()| None)
    }

    /// Connects, checks the host key, logs in and opens the channel.
    async fn open(&self, credential: Credential) -> Result<Opened, BrokerError> {
        let addresses = self
            .client
            .permitted_host_addresses(&self.host, self.port, self.allow_private)
            .await?;
        let (stream, permit) = self.connect_any(&addresses).await?;
        let keepalive_lost = Arc::new(AtomicBool::new(false));
        let handler = Pinned {
            host_keys: self.host_keys.clone(),
            keepalive_lost: Arc::clone(&keepalive_lost),
        };
        let mut handle = client::connect_stream(Arc::new(self.config()), stream, handler)
            .await
            .map_err(SshFailure::into_error)?;

        let method = credential.method();
        let accepted = match credential {
            Credential::Key(key) => {
                let hash = if key.is_rsa() {
                    Some(rsa_hash(&handle).await?)
                } else {
                    None
                };
                let mut signer = KeySigner(key.as_ref());
                handle
                    .authenticate_publickey_with(
                        self.user.as_str(),
                        key.public_key().clone(),
                        hash,
                        &mut signer,
                    )
                    .await
                    .map_err(SshFailure::into_error)?
                // The key is dropped here, and its buffers wiped where seal holds them.
            }
            Credential::Password(password) => {
                // russh keeps a copy of the password in a String of its own until the
                // request is written; see the threat model.
                handle
                    .authenticate_password(self.user.as_str(), password.as_str())
                    .await
                    .map_err(|error| SshFailure::Transport(error).into_error())?
            }
        };
        if !matches!(accepted, AuthResult::Success) {
            return Err(BrokerError::new(
                ErrorCode::SshAuthFailed,
                if method == "publickey" {
                    "the SSH server did not accept the key"
                } else {
                    "the SSH server did not accept the password"
                },
            ));
        }

        let mut channel = handle.channel_open_session().await.map_err(|_| {
            BrokerError::new(
                ErrorCode::UpstreamReset,
                "the SSH server refused a session channel",
            )
        })?;
        let refused = match &self.channel {
            SshChannel::Sftp => {
                channel.request_subsystem(true, "sftp").await.map_err(|_| {
                    BrokerError::new(ErrorCode::UpstreamReset, "the SSH server closed")
                })?;
                "the SSH server does not offer SFTP to this user"
            }
            SshChannel::Exec(command) => {
                // No terminal, no environment and no forwarding: the command alone.
                channel.exec(true, command.as_bytes()).await.map_err(|_| {
                    BrokerError::new(ErrorCode::UpstreamReset, "the SSH server closed")
                })?;
                "the SSH server refused to run the command for this user"
            }
        };
        loop {
            match channel.wait().await {
                Some(ChannelMsg::Success) => break,
                Some(ChannelMsg::Failure) => {
                    return Err(BrokerError::new(ErrorCode::PolicyDenied, refused));
                }
                // Window changes and the like, before the reply.
                Some(ChannelMsg::WindowAdjusted { .. }) => {}
                Some(_) | None => {
                    return Err(BrokerError::new(
                        ErrorCode::UpstreamReset,
                        "the SSH server closed the channel",
                    ));
                }
            }
        }
        Ok(Opened {
            handle,
            channel,
            permit,
            keepalive_lost,
        })
    }

    fn config(&self) -> client::Config {
        client::Config {
            preferred: Preferred {
                kex: Cow::Borrowed(KEX),
                key: Cow::Owned(host_key_algorithms(&self.host_keys)),
                host_key_certificates: Cow::Borrowed(&[]),
                cipher: Cow::Borrowed(CIPHERS),
                mac: Cow::Borrowed(MACS),
                compression: Cow::Borrowed(NO_COMPRESSION),
            },
            // The relay has its own limits; russh's would end a quiet SFTP session.
            inactivity_timeout: None,
            // A command is held to the server answering instead, since it may run for a
            // long time with nothing to say.
            keepalive_interval: matches!(self.channel, SshChannel::Exec(_))
                .then_some(KEEPALIVE_INTERVAL),
            keepalive_max: KEEPALIVE_MAX,
            nodelay: true,
            ..client::Config::default()
        }
    }

    async fn connect_any(
        &self,
        addresses: &[SocketAddr],
    ) -> Result<(tokio::net::TcpStream, tokio::sync::OwnedSemaphorePermit), BrokerError> {
        let mut last = BrokerError::new(ErrorCode::UpstreamConnect, "could not connect");
        for address in addresses {
            match self
                .client
                .connect_counted(*address, self.connect_timeout)
                .await
            {
                Ok(connected) => return Ok(connected),
                Err(error) if error.code() == ErrorCode::LimitExceeded => return Err(error),
                Err(error) => last = error,
            }
        }
        Err(last)
    }
}

/// The host key algorithms to offer: those of the pinned keys and no others, so that a
/// server with several keys shows one of those pinned. An RSA key is offered with SHA-2
/// only.
fn host_key_algorithms(host_keys: &[Vec<u8>]) -> Vec<Algorithm> {
    let mut algorithms = Vec::new();
    let mut add = |algorithm: Algorithm| {
        if !algorithms.contains(&algorithm) {
            algorithms.push(algorithm);
        }
    };
    for blob in host_keys {
        let name = blob
            .get(4..)
            .zip(blob.get(..4))
            .and_then(|(rest, length)| {
                let length = u32::from_be_bytes(length.try_into().ok()?) as usize;
                rest.get(..length)
            })
            .unwrap_or_default();
        match name {
            b"ssh-ed25519" => add(Algorithm::Ed25519),
            b"ecdsa-sha2-nistp256" => add(Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            }),
            b"ecdsa-sha2-nistp384" => add(Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP384,
            }),
            b"ecdsa-sha2-nistp521" => add(Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP521,
            }),
            b"ssh-rsa" => {
                add(Algorithm::Rsa {
                    hash: Some(HashAlg::Sha512),
                });
                add(Algorithm::Rsa {
                    hash: Some(HashAlg::Sha256),
                });
            }
            _ => {}
        }
    }
    algorithms
}

/// The hash an RSA key signs the login with: SHA-512 or SHA-256, whichever the server
/// says it takes, and SHA-256 if it does not say. Never SHA-1.
async fn rsa_hash(handle: &Handle<Pinned>) -> Result<HashAlg, BrokerError> {
    match handle.best_supported_rsa_hash().await {
        Ok(Some(Some(HashAlg::Sha512))) => Ok(HashAlg::Sha512),
        Ok(Some(Some(_)) | None) => Ok(HashAlg::Sha256),
        Ok(Some(None)) => Err(BrokerError::new(
            ErrorCode::SshAuthFailed,
            "the SSH server takes RSA signatures with SHA-1 only",
        )),
        Err(_) => Err(BrokerError::new(
            ErrorCode::UpstreamReset,
            "the SSH server closed",
        )),
    }
}

/// Why russh stopped, as seal tells it.
#[derive(Debug)]
pub(crate) enum SshFailure {
    /// The server did not prove it holds a pinned host key.
    HostKey,
    /// ChaCha20-Poly1305 without strict key exchange.
    NotStrict,
    /// Signing the login failed.
    Sign(BrokerError),
    /// Anything else in the transport.
    Transport(russh::Error),
}

impl From<russh::Error> for SshFailure {
    fn from(error: russh::Error) -> Self {
        Self::Transport(error)
    }
}

impl From<russh::SendError> for SshFailure {
    fn from(_: russh::SendError) -> Self {
        Self::Transport(russh::Error::SendError)
    }
}

impl SshFailure {
    fn into_error(self) -> BrokerError {
        match self {
            Self::HostKey => BrokerError::new(
                ErrorCode::SshHostKey,
                "the SSH server did not prove it holds a pinned host key",
            ),
            Self::NotStrict => BrokerError::new(
                ErrorCode::UpstreamTls,
                "the SSH server chose ChaCha20-Poly1305 without strict key exchange",
            ),
            Self::Sign(error) => error,
            Self::Transport(russh::Error::ConnectionTimeout | russh::Error::KeepaliveTimeout) => {
                BrokerError::new(ErrorCode::UpstreamTimeout, "the SSH server timed out")
            }
            Self::Transport(russh::Error::NoCommonAlgo { .. }) => BrokerError::new(
                ErrorCode::UpstreamTls,
                "the SSH server offers none of the algorithms seal allows",
            ),
            Self::Transport(_) => {
                BrokerError::new(ErrorCode::UpstreamReset, "the SSH connection failed")
            }
        }
    }
}

/// The handler russh calls back: it checks the host key and refuses everything the
/// server might open toward seal.
pub(crate) struct Pinned {
    host_keys: Vec<Vec<u8>>,
    /// Set if the session ended because the server stopped answering keepalives.
    keepalive_lost: Arc<AtomicBool>,
}

impl client::Handler for Pinned {
    type Error = SshFailure;

    async fn disconnected(
        &mut self,
        reason: client::DisconnectReason<Self::Error>,
    ) -> Result<(), Self::Error> {
        match reason {
            client::DisconnectReason::ReceivedDisconnect(_) => Ok(()),
            client::DisconnectReason::Error(error) => {
                if matches!(error, SshFailure::Transport(russh::Error::KeepaliveTimeout)) {
                    self.keepalive_lost.store(true, Ordering::Release);
                }
                Err(error)
            }
        }
    }

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        // russh has checked the key exchange's signature with this key; seal checks the
        // key is one pinned. A certificate is never offered for, so never pinned.
        let PublicKeyOrCertificate::PublicKey { key, .. } = server_public_key else {
            return Err(SshFailure::HostKey);
        };
        let blob = key.to_bytes().map_err(|_| SshFailure::HostKey)?;
        if self.host_keys.contains(&blob) {
            Ok(true)
        } else {
            Err(SshFailure::HostKey)
        }
    }

    async fn kex_done(
        &mut self,
        _shared_secret: Option<&[u8]>,
        names: &Names,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        if names.cipher == cipher::CHACHA20_POLY1305 && !names.strict_kex() {
            return Err(SshFailure::NotStrict);
        }
        Ok(())
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        _connected_address: &str,
        _connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn server_channel_open_forwarded_streamlocal(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        _socket_path: &str,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn should_accept_unknown_server_channel(
        &mut self,
        _id: russh::ChannelId,
        _channel_type: &str,
    ) -> bool {
        false
    }

    async fn server_channel_open_session(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn server_channel_open_direct_tcpip(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        _host_to_connect: &str,
        _port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn server_channel_open_direct_streamlocal(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        _socket_path: &str,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }

    async fn server_channel_open_x11(
        &mut self,
        _channel: russh::Channel<client::Msg>,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        reply
            .reject(ChannelOpenFailure::AdministrativelyProhibited)
            .await;
        Ok(())
    }
}

/// Signs the login with the sealed key, for russh, which never sees the key.
struct KeySigner<'a>(&'a UserKey);

impl Signer for KeySigner<'_> {
    type Error = SshFailure;

    async fn auth_sign(
        &mut self,
        _key: &russh::keys::agent::AgentIdentity,
        hash_alg: Option<HashAlg>,
        mut to_sign: Vec<u8>,
    ) -> Result<Vec<u8>, Self::Error> {
        let signature = self.0.sign(hash_alg, &to_sign).map_err(SshFailure::Sign)?;
        to_sign.extend_from_slice(&signature);
        Ok(to_sign)
    }
}
