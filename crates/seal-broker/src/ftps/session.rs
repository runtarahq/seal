//! One FTPS session through seal: the server's certificate, the login, one operation,
//! then `QUIT`.
//!
//! seal is the FTP client. It connects to an address it has checked, starts TLS, at
//! once or with `AUTH TLS`, and goes on only if the server's certificate is the one the
//! rule names: the password is sent only after that. It protects every data connection
//! (`PROT P`), opens them passively to the address of the control connection whatever
//! the server's reply names, so that a server cannot point one elsewhere, and resumes
//! the control connection's TLS session on each, as servers require.
//!
//! The caller asks for one operation: a listing, a download, an upload, or a change
//! such as a rename. It never speaks FTP, so nothing it sends reaches the control
//! connection but the paths, which are checked first. What the user may do there is for
//! the server's configuration, not for seal.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Waker};
use std::time::Duration;

use rustls::pki_types::ServerName;
use seal_format::policy::FtpsTls;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use zeroize::Zeroizing;

use crate::audit::{AuditRecord, AuditSink, Outcome};
use crate::client::HttpClient;
use crate::error::{BrokerError, ErrorCode};
use crate::ftps::listing::{self, FtpEntry};
use crate::ftps::reply::{self, Reply, ReplyError};

/// The longest path an operation may name, in bytes.
pub const MAX_PATH: usize = 1024;

/// The most entries a listing may have.
const MAX_ENTRIES: usize = 100_000;

/// How long seal waits for the server to answer `QUIT`.
const QUIT_WAIT: Duration = Duration::from_secs(5);

/// What one session does.
#[derive(Clone, Debug, PartialEq, Eq)]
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

impl FtpOperation {
    /// Its name, as the audit record has it.
    #[must_use]
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::List(_) => "list",
            Self::Get(_) => "get",
            Self::Put(_) => "put",
            Self::Delete(_) => "delete",
            Self::Rename { .. } => "rename",
            Self::Mkdir(_) => "mkdir",
            Self::Rmdir(_) => "rmdir",
        }
    }

    /// The path it is for; for a rename, the one renamed.
    #[must_use]
    pub fn path(&self) -> &str {
        match self {
            Self::List(path)
            | Self::Get(path)
            | Self::Put(path)
            | Self::Delete(path)
            | Self::Mkdir(path)
            | Self::Rmdir(path)
            | Self::Rename { from: path, .. } => path,
        }
    }

    /// A rename's new path.
    #[must_use]
    pub fn to(&self) -> Option<&str> {
        match self {
            Self::Rename { to, .. } => Some(to),
            _ => None,
        }
    }

    /// Whether the caller's stream carries a file: a download's or an upload's.
    #[must_use]
    pub fn transfers(&self) -> bool {
        matches!(self, Self::Get(_) | Self::Put(_))
    }
}

/// Refuses an operation whose paths could not be sent as they are: each goes on the
/// control connection as part of a command, so a line end or control character in one
/// could inject another command or flag.
///
/// # Errors
///
/// [`ErrorCode::BadRequest`] if a path is empty or blank (but a listing's), longer than
/// [`MAX_PATH`] bytes, or holds a control character, or if a listing's path starts with
/// `-` (after any leading whitespace), which some servers read as `ls` options.
pub fn check_operation(operation: &FtpOperation) -> Result<(), BrokerError> {
    let bad = |detail| Err(BrokerError::new(ErrorCode::BadRequest, detail));
    let mut paths = vec![operation.path()];
    paths.extend(operation.to());
    for path in paths {
        if path.len() > MAX_PATH {
            return bad("a path is longer than 1024 bytes");
        }
        if path.chars().any(char::is_control) {
            return bad("a path holds a control character");
        }
    }
    match operation {
        FtpOperation::List(path) if path.trim_start().starts_with('-') => {
            bad("a listing's path cannot start with -")
        }
        FtpOperation::List(_) => Ok(()),
        _ if paths_empty(operation) => bad("a path is empty"),
        _ => Ok(()),
    }
}

fn paths_empty(operation: &FtpOperation) -> bool {
    operation.path().trim().is_empty() || operation.to().is_some_and(|to| to.trim().is_empty())
}

/// What an operation came to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FtpOutcome {
    /// It was done: a transfer, completed, or a change, made.
    Done,
    /// A listing's entries.
    Listing(Vec<FtpEntry>),
}

/// A session that passed every check that needs no network: its values opened, the
/// policy allows the server, and the user, the password and the paths can be sent. It
/// holds the password until the login, and audits itself once, however it ends.
pub struct FtpSession {
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) user: Option<Zeroizing<String>>,
    pub(crate) password: Option<Zeroizing<String>>,
    pub(crate) implicit_tls: bool,
    pub(crate) tls: FtpsTls,
    pub(crate) operation: FtpOperation,
    pub(crate) allow_private: bool,
    pub(crate) connect_timeout: Duration,
    pub(crate) idle_timeout: Duration,
    pub(crate) max_session: Duration,
    pub(crate) buffer_cap: usize,
    pub(crate) buffers: Arc<Semaphore>,
    pub(crate) client: Arc<HttpClient>,
    pub(crate) audit: Arc<dyn AuditSink>,
    pub(crate) record: Option<AuditRecord>,
    pub(crate) started: Instant,
    pub(crate) opened: Option<tokio::sync::oneshot::Sender<()>>,
}

impl std::fmt::Debug for FtpSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FtpSession")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("operation", &self.operation)
            .finish_non_exhaustive()
    }
}

impl Drop for FtpSession {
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
    /// The server's last final reply to the operation.
    reply: Option<u16>,
    /// The caller went away before the operation ended.
    stopped: bool,
}

/// The control connection, over TLS, with what every data connection needs.
struct Control {
    stream: BufReader<TlsStream<TcpStream>>,
    /// The address the control connection went to: the one data connections go to.
    peer: IpAddr,
    connector: TlsConnector,
    name: ServerName<'static>,
    wait: Duration,
    /// The code of the last reply read: a refusal's, for the record.
    last: Option<u16>,
    _permit: OwnedSemaphorePermit,
}

fn reply_failed(error: ReplyError) -> BrokerError {
    match error {
        ReplyError::Closed => BrokerError::new(
            ErrorCode::UpstreamReset,
            "the FTP server closed the connection",
        ),
        ReplyError::Invalid => BrokerError::new(
            ErrorCode::UpstreamReset,
            "the FTP server's reply is not valid",
        ),
    }
}

fn refused(detail: &'static str, reply: &Reply) -> BrokerError {
    BrokerError::with_reply(ErrorCode::FtpRefused, detail, reply.code)
}

impl Control {
    /// The next reply, within the wait.
    async fn reply(&mut self) -> Result<Reply, BrokerError> {
        let reply = tokio::time::timeout(self.wait, reply::read(&mut self.stream))
            .await
            .map_err(|_| {
                BrokerError::new(ErrorCode::UpstreamTimeout, "the FTP server did not answer")
            })?
            .map_err(reply_failed)?;
        self.last = Some(reply.code);
        Ok(reply)
    }

    /// Sends a command, which the caller has checked holds no line end.
    async fn send(&mut self, line: &[u8]) -> Result<(), BrokerError> {
        let written = async {
            let stream = self.stream.get_mut();
            stream.write_all(line).await?;
            stream.write_all(b"\r\n").await?;
            stream.flush().await
        };
        tokio::time::timeout(self.wait, written)
            .await
            .map_err(|_| {
                BrokerError::new(ErrorCode::UpstreamTimeout, "the FTP server took nothing")
            })?
            .map_err(|_| {
                BrokerError::new(
                    ErrorCode::UpstreamReset,
                    "the FTP server closed the connection",
                )
            })
    }

    /// Sends a command and reads its reply.
    async fn command(&mut self, line: &str) -> Result<Reply, BrokerError> {
        self.send(line.as_bytes()).await?;
        self.reply().await
    }

    /// Sends a command that must complete.
    async fn expect(&mut self, line: &str, detail: &'static str) -> Result<Reply, BrokerError> {
        let reply = self.command(line).await?;
        if reply.is_completion() {
            Ok(reply)
        } else {
            Err(refused(detail, &reply))
        }
    }

    /// Says goodbye, as far as the server lets it within a few seconds.
    async fn quit(mut self) {
        let _ = tokio::time::timeout(QUIT_WAIT, async {
            if self.send(b"QUIT").await.is_ok() {
                let _ = reply::read(&mut self.stream).await;
            }
            let _ = self.stream.get_mut().shutdown().await;
        })
        .await;
    }
}

/// Whether `stop` has already resolved, without waiting for it.
fn fired<S: Future<Output = ()> + ?Sized>(stop: &mut Pin<&mut S>) -> bool {
    stop.as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
        .is_ready()
}

impl FtpSession {
    /// Resolves once the server has taken the operation: for a transfer or a listing,
    /// once it is under way; for a change, once it is made. If the session ends before
    /// that, the receiver sees its sender dropped, and [`run`](Self::run) returns why.
    pub fn opened(&mut self) -> tokio::sync::oneshot::Receiver<()> {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        self.opened = Some(sender);
        receiver
    }

    /// Runs the session. For a download the file is written to `caller`, which is then
    /// shut down; for an upload it is read from `caller` until its end. If `stop`
    /// resolves first, because the caller went away, a transfer is abandoned: an upload
    /// ends without the server being told it is complete, and the session is recorded
    /// as cancelled. Other operations do not use `caller`.
    ///
    /// # Errors
    ///
    /// Why it was refused or ended early, including the caller stopping it.
    pub async fn run<C, S>(mut self, mut caller: C, stop: S) -> Result<FtpOutcome, BrokerError>
    where
        C: AsyncRead + AsyncWrite + Unpin + Send,
        S: Future<Output = ()> + Send,
    {
        tokio::pin!(stop);
        let mut progress = Progress::default();
        let result = self.drive(&mut caller, stop, &mut progress).await;
        // Whatever happened, a download's reader sees its end.
        let _ = caller.shutdown().await;
        if let Some(mut record) = self.record.take() {
            record.bytes_in = progress.caller_to_server;
            record.bytes_out = progress.server_to_caller;
            record.status = progress.reply;
            record.ms = u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX);
            match &result {
                Ok(_) => record.outcome = Outcome::Ok,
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

    async fn drive<C, S>(
        &mut self,
        caller: &mut C,
        mut stop: Pin<&mut S>,
        progress: &mut Progress,
    ) -> Result<FtpOutcome, BrokerError>
    where
        C: AsyncRead + AsyncWrite + Unpin + Send,
        S: Future<Output = ()> + Send + ?Sized,
    {
        let user = self
            .user
            .take()
            .ok_or_else(|| BrokerError::new(ErrorCode::Internal, "the session has no user"))?;
        let password = self
            .password
            .take()
            .ok_or_else(|| BrokerError::new(ErrorCode::Internal, "the session has no password"))?;
        // Everything up to the login has the connection's deadline: a server that goes
        // quiet would otherwise hold the session, and the password, as long as it likes.
        let logged_in = tokio::select! {
            biased;
            () = stop.as_mut() => {
                progress.stopped = true;
                return Err(BrokerError::new(
                    ErrorCode::UpstreamReset,
                    "the caller went away before the login ended",
                ));
            }
            result = tokio::time::timeout(
                self.connect_timeout,
                self.log_in(user, password, progress),
            ) => result,
        };
        let mut control = logged_in.map_err(|_| {
            BrokerError::new(
                ErrorCode::UpstreamTimeout,
                "the FTP server did not log in in time",
            )
        })??;
        control.wait = self.idle_timeout;
        let result = tokio::time::timeout(
            self.max_session,
            self.operate(&mut control, caller, stop, progress),
        )
        .await
        .unwrap_or_else(|_| {
            Err(BrokerError::new(
                ErrorCode::UpstreamTimeout,
                "the session reached its limit",
            ))
        });
        // A refusal's code is the server's answer to the operation.
        if let Err(error) = &result
            && error.code() == ErrorCode::FtpRefused
        {
            progress.reply = control.last;
        }
        if !progress.stopped {
            control.quit().await;
        }
        result
    }

    /// Connects, starts TLS, checks the certificate and logs in.
    async fn log_in(
        &self,
        user: Zeroizing<String>,
        password: Zeroizing<String>,
        progress: &mut Progress,
    ) -> Result<Control, BrokerError> {
        let addresses = self
            .client
            .permitted_host_addresses(&self.host, self.port, self.allow_private)
            .await?;
        progress.contacted = true;
        let (stream, permit) = self.connect_any(&addresses).await?;
        let peer = stream
            .peer_addr()
            .map_err(|_| BrokerError::new(ErrorCode::UpstreamConnect, "could not connect"))?
            .ip();
        let (connector, name) = super::tls::connector(&self.tls, &self.host, &self.client.roots())?;
        let stream = if self.implicit_tls {
            self.handshake(&connector, &name, stream).await?
        } else {
            let mut plain = BufReader::new(stream);
            let greeting = self.plain_reply(&mut plain).await?;
            if greeting.code != 220 {
                return Err(BrokerError::with_reply(
                    ErrorCode::UpstreamConnect,
                    "the FTP server did not greet",
                    greeting.code,
                ));
            }
            tokio::time::timeout(
                self.connect_timeout,
                plain.get_mut().write_all(b"AUTH TLS\r\n"),
            )
            .await
            .map_err(|_| {
                BrokerError::new(ErrorCode::UpstreamTimeout, "the FTP server took nothing")
            })?
            .map_err(|_| {
                BrokerError::new(
                    ErrorCode::UpstreamReset,
                    "the FTP server closed the connection",
                )
            })?;
            let reply = self.plain_reply(&mut plain).await?;
            if reply.code != 234 {
                return Err(BrokerError::with_reply(
                    ErrorCode::UpstreamTls,
                    "the FTP server does not offer TLS",
                    reply.code,
                ));
            }
            // Anything sent before TLS starts would be read as if it came over TLS.
            if !plain.buffer().is_empty() {
                return Err(BrokerError::new(
                    ErrorCode::UpstreamTls,
                    "the FTP server sent more before TLS started",
                ));
            }
            self.handshake(&connector, &name, plain.into_inner())
                .await?
        };
        let mut control = Control {
            stream: BufReader::new(stream),
            peer,
            connector,
            name,
            wait: self.connect_timeout,
            last: None,
            _permit: permit,
        };
        if self.implicit_tls {
            let greeting = control.reply().await?;
            if greeting.code != 220 {
                return Err(BrokerError::with_reply(
                    ErrorCode::UpstreamConnect,
                    "the FTP server did not greet",
                    greeting.code,
                ));
            }
        }

        let mut user_line = Zeroizing::new(Vec::with_capacity(user.len() + 5));
        user_line.extend_from_slice(b"USER ");
        user_line.extend_from_slice(user.as_bytes());
        drop(user);
        control.send(&user_line).await?;
        drop(user_line);
        let user_reply = control.reply().await?;
        match user_reply.code {
            // Logged in already: the password is not needed, and not sent.
            230 => drop(password),
            331 => {
                let mut line = Zeroizing::new(Vec::with_capacity(password.len() + 5));
                line.extend_from_slice(b"PASS ");
                line.extend_from_slice(password.as_bytes());
                drop(password);
                control.send(&line).await?;
                drop(line);
                let reply = control.reply().await?;
                if !matches!(reply.code, 230 | 202) {
                    return Err(BrokerError::with_reply(
                        ErrorCode::FtpAuthFailed,
                        "the FTP server did not accept the password",
                        reply.code,
                    ));
                }
            }
            code => {
                drop(password);
                return Err(BrokerError::with_reply(
                    ErrorCode::FtpAuthFailed,
                    "the FTP server did not accept the user",
                    code,
                ));
            }
        }
        // Every data connection over TLS too, or none at all.
        for command in ["PBSZ 0", "PROT P"] {
            let reply = control.command(command).await?;
            if !reply.is_completion() {
                return Err(BrokerError::with_reply(
                    ErrorCode::UpstreamTls,
                    "the FTP server does not protect data connections",
                    reply.code,
                ));
            }
        }
        control
            .expect("TYPE I", "the FTP server refused binary transfers")
            .await?;
        Ok(control)
    }

    async fn plain_reply(&self, plain: &mut BufReader<TcpStream>) -> Result<Reply, BrokerError> {
        tokio::time::timeout(self.connect_timeout, reply::read(plain))
            .await
            .map_err(|_| {
                BrokerError::new(ErrorCode::UpstreamTimeout, "the FTP server did not answer")
            })?
            .map_err(reply_failed)
    }

    async fn handshake(
        &self,
        connector: &TlsConnector,
        name: &ServerName<'static>,
        stream: TcpStream,
    ) -> Result<TlsStream<TcpStream>, BrokerError> {
        tokio::time::timeout(
            self.connect_timeout,
            connector.connect(name.clone(), stream),
        )
        .await
        .map_err(|_| BrokerError::new(ErrorCode::UpstreamTimeout, "TLS timed out"))?
        .map_err(|_| BrokerError::new(ErrorCode::UpstreamTls, "TLS with the FTP server failed"))
    }

    async fn connect_any(
        &self,
        addresses: &[SocketAddr],
    ) -> Result<(TcpStream, OwnedSemaphorePermit), BrokerError> {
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

    /// The operation has started, or a change is made: the caller may go on.
    fn mark_opened(&mut self) -> Result<(), BrokerError> {
        // A transfer is the caller's from here, for as long as it lasts, so it is
        // recorded before the caller can use it: the record of its end may be hours
        // away, and is lost if seal is killed first.
        if self.operation.transfers()
            && let Some(record) = &self.record
        {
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
        Ok(())
    }

    /// Runs an operation step, aborting promptly if `stop` resolves.
    async fn cancellable<S, T, F>(
        mut stop: Pin<&mut S>,
        progress: &mut Progress,
        detail: &'static str,
        future: F,
    ) -> Result<T, BrokerError>
    where
        S: Future<Output = ()> + Send + ?Sized,
        F: Future<Output = Result<T, BrokerError>>,
    {
        tokio::select! {
            biased;
            () = stop.as_mut() => {
                progress.stopped = true;
                Err(BrokerError::new(ErrorCode::UpstreamReset, detail))
            }
            result = future => result,
        }
    }

    async fn buffer_permit<S>(
        &self,
        stop: Pin<&mut S>,
        progress: &mut Progress,
    ) -> Result<OwnedSemaphorePermit, BrokerError>
    where
        S: Future<Output = ()> + Send + ?Sized,
    {
        let acquire = async {
            tokio::time::timeout(
                self.connect_timeout,
                Arc::clone(&self.buffers).acquire_owned(),
            )
            .await
            .ok()
            .and_then(Result::ok)
            .ok_or_else(|| {
                BrokerError::new(ErrorCode::LimitExceeded, "too many requests are buffering")
            })
        };
        Self::cancellable(
            stop,
            progress,
            "the caller went away before the listing started",
            acquire,
        )
        .await
    }

    async fn operate<C, S>(
        &mut self,
        control: &mut Control,
        caller: &mut C,
        mut stop: Pin<&mut S>,
        progress: &mut Progress,
    ) -> Result<FtpOutcome, BrokerError>
    where
        C: AsyncRead + AsyncWrite + Unpin + Send,
        S: Future<Output = ()> + Send + ?Sized,
    {
        let simple = |verb: &str, path: &str| format!("{verb} {path}");
        let cancelled = "the caller went away before the operation ended";
        let outcome = match self.operation.clone() {
            FtpOperation::List(path) => {
                let _buffer_permit = self.buffer_permit(stop.as_mut(), progress).await?;
                let features =
                    Self::cancellable(stop.as_mut(), progress, cancelled, control.command("FEAT"))
                        .await?;
                let mlsd = features.code == 211 && reply::offers_mlsd(&features);
                let verb = if mlsd { "MLSD" } else { "LIST" };
                let command = if path.is_empty() {
                    verb.to_owned()
                } else {
                    simple(verb, &path)
                };
                let data = Self::cancellable(
                    stop.as_mut(),
                    progress,
                    cancelled,
                    self.open_data(control, &command),
                )
                .await?;
                self.mark_opened()?;
                let entries = self
                    .read_listing(data, mlsd, stop.as_mut(), progress)
                    .await?;
                self.complete(control, stop.as_mut(), progress).await?;
                FtpOutcome::Listing(entries)
            }
            FtpOperation::Get(path) => {
                let data = Self::cancellable(
                    stop.as_mut(),
                    progress,
                    cancelled,
                    self.open_data(control, &simple("RETR", &path)),
                )
                .await?;
                self.mark_opened()?;
                self.download(data, caller, stop.as_mut(), progress).await?;
                self.complete(control, stop.as_mut(), progress).await?;
                FtpOutcome::Done
            }
            FtpOperation::Put(path) => {
                let data = Self::cancellable(
                    stop.as_mut(),
                    progress,
                    cancelled,
                    self.open_data(control, &simple("STOR", &path)),
                )
                .await?;
                self.mark_opened()?;
                self.upload(data, caller, stop.as_mut(), progress).await?;
                self.complete(control, stop.as_mut(), progress).await?;
                FtpOutcome::Done
            }
            FtpOperation::Delete(path) => {
                let reply = Self::cancellable(
                    stop.as_mut(),
                    progress,
                    cancelled,
                    control.expect(&simple("DELE", &path), "the FTP server did not delete"),
                )
                .await?;
                progress.reply = Some(reply.code);
                self.mark_opened()?;
                FtpOutcome::Done
            }
            FtpOperation::Mkdir(path) => {
                let reply = Self::cancellable(
                    stop.as_mut(),
                    progress,
                    cancelled,
                    control.expect(
                        &simple("MKD", &path),
                        "the FTP server did not make the directory",
                    ),
                )
                .await?;
                progress.reply = Some(reply.code);
                self.mark_opened()?;
                FtpOutcome::Done
            }
            FtpOperation::Rmdir(path) => {
                let reply = Self::cancellable(
                    stop.as_mut(),
                    progress,
                    cancelled,
                    control.expect(
                        &simple("RMD", &path),
                        "the FTP server did not remove the directory",
                    ),
                )
                .await?;
                progress.reply = Some(reply.code);
                self.mark_opened()?;
                FtpOutcome::Done
            }
            FtpOperation::Rename { from, to } => {
                let reply = Self::cancellable(
                    stop.as_mut(),
                    progress,
                    cancelled,
                    control.command(&simple("RNFR", &from)),
                )
                .await?;
                if reply.code != 350 {
                    progress.reply = Some(reply.code);
                    return Err(refused("the FTP server did not rename", &reply));
                }
                let reply = Self::cancellable(
                    stop.as_mut(),
                    progress,
                    cancelled,
                    control.expect(&simple("RNTO", &to), "the FTP server did not rename"),
                )
                .await?;
                progress.reply = Some(reply.code);
                self.mark_opened()?;
                FtpOutcome::Done
            }
        };
        Ok(outcome)
    }

    /// Opens a passive data connection for a command, and sends the command. Returns
    /// once the server has taken it and TLS on the data connection is up.
    async fn open_data(
        &self,
        control: &mut Control,
        command: &str,
    ) -> Result<(TlsStream<TcpStream>, OwnedSemaphorePermit), BrokerError> {
        let reply = control.command("EPSV").await?;
        let port = if reply.code == 229 {
            reply::extended_passive_port(&reply)
        } else if (500..=502).contains(&reply.code) {
            // Not understood: an older server, with PASV only.
            let reply = control.command("PASV").await?;
            if reply.code != 227 {
                return Err(refused("the FTP server refused a data connection", &reply));
            }
            reply::passive_port(&reply)
        } else {
            return Err(refused("the FTP server refused a data connection", &reply));
        }
        .ok_or_else(|| {
            BrokerError::new(
                ErrorCode::UpstreamReset,
                "the FTP server's passive reply is not valid",
            )
        })?;
        // The control connection's address, whatever the server named.
        let (stream, permit) = self
            .client
            .connect_counted(SocketAddr::new(control.peer, port), self.connect_timeout)
            .await?;
        control.send(command.as_bytes()).await?;
        // Some servers answer before TLS on the data connection is up, and others only
        // after, so both go on at once.
        let connector = control.connector.clone();
        let handshake = tokio::time::timeout(
            self.connect_timeout,
            connector.connect(control.name.clone(), stream),
        );
        tokio::pin!(handshake);
        let mut data = None;
        let reply = {
            let answer = control.reply();
            tokio::pin!(answer);
            loop {
                tokio::select! {
                    reply = &mut answer => break reply?,
                    connected = &mut handshake, if data.is_none() => {
                        data = Some(connected);
                    }
                }
            }
        };
        if !reply.is_preliminary() {
            return Err(refused("the FTP server refused the operation", &reply));
        }
        let connected = match data {
            Some(connected) => connected,
            None => handshake.await,
        };
        let stream = connected
            .map_err(|_| BrokerError::new(ErrorCode::UpstreamTimeout, "TLS timed out"))?
            .map_err(|_| {
                BrokerError::new(
                    ErrorCode::UpstreamTls,
                    "TLS on the FTP data connection failed",
                )
            })?;
        Ok((stream, permit))
    }

    /// The server's final reply to a transfer: done, or why not.
    async fn complete<S>(
        &self,
        control: &mut Control,
        stop: Pin<&mut S>,
        progress: &mut Progress,
    ) -> Result<(), BrokerError>
    where
        S: Future<Output = ()> + Send + ?Sized,
    {
        let reply = Self::cancellable(
            stop,
            progress,
            "the caller went away before the transfer completed",
            control.reply(),
        )
        .await?;
        progress.reply = Some(reply.code);
        if reply.is_completion() {
            Ok(())
        } else {
            Err(refused(
                "the FTP server did not complete the transfer",
                &reply,
            ))
        }
    }

    async fn read_listing<S>(
        &self,
        data: (TlsStream<TcpStream>, OwnedSemaphorePermit),
        mlsd: bool,
        mut stop: Pin<&mut S>,
        progress: &mut Progress,
    ) -> Result<Vec<FtpEntry>, BrokerError>
    where
        S: Future<Output = ()> + Send + ?Sized,
    {
        let (mut stream, _permit) = data;
        let mut entries = Vec::new();
        let mut line_buf = Vec::new();
        let mut total_bytes: usize = 0;
        let mut buffer = vec![0; 64 * 1024];
        let parse = if mlsd {
            listing::parse_mlsd_line
        } else {
            listing::parse_list_line
        };
        let push_line = |raw: &[u8], entries: &mut Vec<FtpEntry>| -> Result<(), BrokerError> {
            let text = String::from_utf8_lossy(raw);
            if let Some(entry) = parse(&text) {
                if entries.len() >= MAX_ENTRIES {
                    return Err(BrokerError::new(
                        ErrorCode::ResponseTooLarge,
                        "the listing has too many entries",
                    ));
                }
                entries.push(entry);
            }
            Ok(())
        };
        loop {
            let read = tokio::select! {
                biased;
                () = stop.as_mut() => {
                    progress.stopped = true;
                    return Err(BrokerError::new(
                        ErrorCode::UpstreamReset,
                        "the caller went away before the listing ended",
                    ));
                }
                read = tokio::time::timeout(self.idle_timeout, stream.read(&mut buffer)) => read,
            };
            match read {
                Err(_) => {
                    return Err(BrokerError::new(
                        ErrorCode::UpstreamTimeout,
                        "the FTP server sent nothing in time",
                    ));
                }
                // TLS close_notify proves the server ended the listing rather than a
                // network attacker truncating the TCP stream.
                Ok(Ok(0)) => break,
                Ok(Err(_)) => {
                    return Err(BrokerError::new(
                        ErrorCode::UpstreamReset,
                        "the FTP data connection failed",
                    ));
                }
                Ok(Ok(read)) => {
                    progress.server_to_caller += read as u64;
                    total_bytes = total_bytes.saturating_add(read);
                    if total_bytes > self.buffer_cap {
                        return Err(BrokerError::new(
                            ErrorCode::ResponseTooLarge,
                            "the listing is too large",
                        ));
                    }
                    let mut rest = &buffer[..read];
                    while let Some(newline) = rest.iter().position(|byte| *byte == b'\n') {
                        let piece = &rest[..newline];
                        if line_buf.len().saturating_add(piece.len()) > listing::MAX_LINE_BYTES {
                            return Err(BrokerError::new(
                                ErrorCode::ResponseTooLarge,
                                "a listing line is too long",
                            ));
                        }
                        if line_buf.is_empty() {
                            push_line(piece, &mut entries)?;
                        } else {
                            line_buf.extend_from_slice(piece);
                            push_line(&line_buf, &mut entries)?;
                            line_buf.clear();
                        }
                        rest = &rest[newline + 1..];
                    }
                    if !rest.is_empty() {
                        if line_buf.len().saturating_add(rest.len()) > listing::MAX_LINE_BYTES {
                            return Err(BrokerError::new(
                                ErrorCode::ResponseTooLarge,
                                "a listing line is too long",
                            ));
                        }
                        line_buf.extend_from_slice(rest);
                    }
                }
            }
        }
        if !line_buf.is_empty() {
            push_line(&line_buf, &mut entries)?;
        }
        close(stream, self.idle_timeout).await;
        Ok(entries)
    }

    async fn download<C, S>(
        &self,
        data: (TlsStream<TcpStream>, OwnedSemaphorePermit),
        caller: &mut C,
        mut stop: Pin<&mut S>,
        progress: &mut Progress,
    ) -> Result<(), BrokerError>
    where
        C: AsyncWrite + Unpin,
        S: Future<Output = ()> + Send + ?Sized,
    {
        let (mut stream, _permit) = data;
        let mut buffer = vec![0; 64 * 1024];
        let gone = |progress: &mut Progress| {
            progress.stopped = true;
            BrokerError::new(
                ErrorCode::UpstreamReset,
                "the caller went away before the download ended",
            )
        };
        loop {
            let read = tokio::select! {
                biased;
                () = stop.as_mut() => return Err(gone(progress)),
                read = tokio::time::timeout(self.idle_timeout, stream.read(&mut buffer)) => read,
            };
            match read {
                Err(_) => {
                    return Err(BrokerError::new(
                        ErrorCode::UpstreamTimeout,
                        "the FTP server sent nothing in time",
                    ));
                }
                // TLS close_notify proves the server ended the file rather than a
                // network attacker truncating the TCP stream.
                Ok(Ok(0)) => break,
                Ok(Err(_)) => {
                    return Err(BrokerError::new(
                        ErrorCode::UpstreamReset,
                        "the FTP data connection failed",
                    ));
                }
                Ok(Ok(read)) => {
                    let written = tokio::select! {
                        biased;
                        () = stop.as_mut() => return Err(gone(progress)),
                        written = tokio::time::timeout(
                            self.idle_timeout,
                            caller.write_all(&buffer[..read]),
                        ) => written,
                    };
                    match written {
                        Err(_) => {
                            return Err(BrokerError::new(
                                ErrorCode::UpstreamTimeout,
                                "the caller took nothing in time",
                            ));
                        }
                        Ok(Err(_)) => return Err(gone(progress)),
                        Ok(Ok(())) => progress.server_to_caller += read as u64,
                    }
                }
            }
        }
        // The server waits for the data connection to close before its final reply.
        close(stream, self.idle_timeout).await;
        let _ = tokio::time::timeout(self.idle_timeout, caller.flush()).await;
        Ok(())
    }

    async fn upload<C, S>(
        &self,
        data: (TlsStream<TcpStream>, OwnedSemaphorePermit),
        caller: &mut C,
        mut stop: Pin<&mut S>,
        progress: &mut Progress,
    ) -> Result<(), BrokerError>
    where
        C: AsyncRead + Unpin,
        S: Future<Output = ()> + Send + ?Sized,
    {
        let (mut stream, _permit) = data;
        let mut buffer = vec![0; 64 * 1024];
        let gone = |progress: &mut Progress| {
            progress.stopped = true;
            // Dropped without TLS's close_notify: the server sees the upload cut off,
            // not ended.
            BrokerError::new(
                ErrorCode::UpstreamReset,
                "the caller went away before the upload ended",
            )
        };
        loop {
            let read = tokio::select! {
                biased;
                () = stop.as_mut() => return Err(gone(progress)),
                read = tokio::time::timeout(self.idle_timeout, caller.read(&mut buffer)) => read,
            };
            match read {
                Err(_) => {
                    return Err(BrokerError::new(
                        ErrorCode::UpstreamTimeout,
                        "the caller sent nothing in time",
                    ));
                }
                // The end of the file, unless the caller went away: then the end of its
                // stream is not the end of the file.
                Ok(Ok(0)) => {
                    if fired(&mut stop) {
                        return Err(gone(progress));
                    }
                    break;
                }
                Ok(Err(_)) => return Err(gone(progress)),
                Ok(Ok(read)) => {
                    let written = tokio::select! {
                        biased;
                        () = stop.as_mut() => return Err(gone(progress)),
                        written = tokio::time::timeout(
                            self.idle_timeout,
                            stream.write_all(&buffer[..read]),
                        ) => written,
                    };
                    match written {
                        Err(_) => {
                            return Err(BrokerError::new(
                                ErrorCode::UpstreamTimeout,
                                "the FTP server took nothing in time",
                            ));
                        }
                        Ok(Err(_)) => {
                            return Err(BrokerError::new(
                                ErrorCode::UpstreamReset,
                                "the FTP data connection failed",
                            ));
                        }
                        Ok(Ok(())) => progress.caller_to_server += read as u64,
                    }
                }
            }
        }
        // TLS's close_notify ends the file. The server answers with its own, after
        // sending a TLS 1.3 session ticket, which is read and kept as the session's.
        tokio::time::timeout(self.idle_timeout, stream.shutdown())
            .await
            .map_err(|_| {
                BrokerError::new(
                    ErrorCode::UpstreamTimeout,
                    "the FTP server took nothing in time",
                )
            })?
            .map_err(|_| {
                BrokerError::new(ErrorCode::UpstreamReset, "the FTP data connection failed")
            })?;
        let _ = tokio::time::timeout(self.idle_timeout, drain(&mut stream)).await;
        Ok(())
    }
}

/// Ends a data connection seal has read to its end: TLS's close_notify, then the
/// connection is dropped.
async fn close(mut stream: TlsStream<TcpStream>, wait: Duration) {
    let _ = tokio::time::timeout(wait, stream.shutdown()).await;
}

/// Reads a data connection to its end, keeping nothing.
async fn drain(stream: &mut TlsStream<TcpStream>) {
    let mut buffer = [0; 4096];
    while let Ok(read) = stream.read(&mut buffer).await {
        if read == 0 {
            break;
        }
    }
}

/// Whether `value` can be sent as an FTP password: no line end or NUL.
pub(crate) fn sendable(value: &str) -> bool {
    !value.contains(['\r', '\n', '\0'])
}

/// Whether `value` can be sent as an FTP username: no control characters.
pub(crate) fn sendable_user(value: &str) -> bool {
    !value.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn paths_that_would_be_another_command_are_refused() {
        let ok = |operation: FtpOperation| check_operation(&operation).unwrap();
        let bad = |operation: FtpOperation| {
            assert_eq!(
                check_operation(&operation).unwrap_err().code(),
                ErrorCode::BadRequest,
                "{operation:?}"
            );
        };
        ok(FtpOperation::List(String::new()));
        ok(FtpOperation::List("incoming".to_owned()));
        ok(FtpOperation::Get("files/report 2026.csv".to_owned()));
        ok(FtpOperation::Rename {
            from: "a".to_owned(),
            to: "b/c".to_owned(),
        });
        bad(FtpOperation::Get(String::new()));
        bad(FtpOperation::Get("a\r\nDELE b".to_owned()));
        bad(FtpOperation::Put("a\nb".to_owned()));
        bad(FtpOperation::Delete("a\0".to_owned()));
        bad(FtpOperation::Rename {
            from: "a".to_owned(),
            to: String::new(),
        });
        bad(FtpOperation::Rename {
            from: "a".to_owned(),
            to: "b\rQUIT".to_owned(),
        });
        bad(FtpOperation::Mkdir("x".repeat(MAX_PATH + 1)));
        ok(FtpOperation::Mkdir("x".repeat(MAX_PATH)));
        bad(FtpOperation::List("-R".to_owned()));
        bad(FtpOperation::List(" -R".to_owned()));
        bad(FtpOperation::List("   -la".to_owned()));
        bad(FtpOperation::List("\t-R".to_owned()));
        bad(FtpOperation::Get("   ".to_owned()));
        bad(FtpOperation::Get("a\x1bb".to_owned()));
        bad(FtpOperation::Rename {
            from: "a".to_owned(),
            to: "  ".to_owned(),
        });
        assert!(sendable("ingest"));
        assert!(!sendable("ingest\r\nDELE x"));
        assert!(sendable_user("ingest"));
        assert!(!sendable_user("ingest\t"));
        assert!(!sendable_user("ingest\x1b"));
    }
}
