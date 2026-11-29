//! One SSH session through seal: the server's host key, the login, one channel, then the
//! relay.
//!
//! seal is the SSH client. It connects to an address it has checked, offers a fixed set
//! of algorithms, and goes on only if the server proves it holds one of the rule's pinned
//! host keys: nothing about the credential leaves seal before that. It logs in with the
//! sealed key, signing with `ring`, or the sealed password, then opens the one channel
//! the caller asked for. The caller gets that channel's bytes and nothing else: no other
//! channel, and none the server opens toward seal, such as a forwarded agent, X11 or a
//! remote port forward, is ever accepted.

use std::borrow::Cow;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use russh::client::{self, AuthResult, Handle};
use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PublicKeyOrCertificate};
use russh::{
    ChannelMsg, ChannelOpenFailure, Disconnect, Names, Preferred, Signer, cipher, compression, kex,
    mac,
};
use tokio::io::{AsyncRead, AsyncWrite};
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

/// The channel a session opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SshChannel {
    /// The `sftp` subsystem. The caller speaks SFTP over the session's bytes.
    Sftp,
}

impl SshChannel {
    /// The channel's name, for the audit record.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sftp => "sftp",
        }
    }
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
    pub async fn run<C>(mut self, caller: C) -> Result<(), BrokerError>
    where
        C: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let mut caller = caller;
        let mut progress = Progress::default();
        let result = self.drive(&mut caller, &mut progress).await;
        if let Some(mut record) = self.record.take() {
            record.bytes_in = progress.caller_to_server;
            record.bytes_out = progress.server_to_caller;
            record.ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
            match &result {
                Ok(()) => record.outcome = Outcome::Ok,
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

    async fn drive<C>(&mut self, caller: &mut C, progress: &mut Progress) -> Result<(), BrokerError>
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
        let (handle, channel, _permit) = opened?;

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

        let relayed = relay(caller, channel.into_stream(), self.relay).await;
        progress.caller_to_server = relayed.caller_to_server;
        progress.server_to_caller = relayed.server_to_caller;
        let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
        relayed.result
    }

    /// Connects, checks the host key, logs in and opens the channel.
    async fn open(
        &self,
        credential: Credential,
    ) -> Result<
        (
            Handle<Pinned>,
            russh::Channel<client::Msg>,
            tokio::sync::OwnedSemaphorePermit,
        ),
        BrokerError,
    > {
        let addresses = self
            .client
            .permitted_host_addresses(&self.host, self.port, self.allow_private)
            .await?;
        let (stream, permit) = self.connect_any(&addresses).await?;
        let handler = Pinned {
            host_keys: self.host_keys.clone(),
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
        match self.channel {
            SshChannel::Sftp => channel
                .request_subsystem(true, "sftp")
                .await
                .map_err(|_| BrokerError::new(ErrorCode::UpstreamReset, "the SSH server closed"))?,
        }
        loop {
            match channel.wait().await {
                Some(ChannelMsg::Success) => break,
                Some(ChannelMsg::Failure) => {
                    return Err(BrokerError::new(
                        ErrorCode::PolicyDenied,
                        "the SSH server does not offer SFTP to this user",
                    ));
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
        Ok((handle, channel, permit))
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
}

impl client::Handler for Pinned {
    type Error = SshFailure;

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
