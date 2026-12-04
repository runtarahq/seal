//! Listeners. A Unix socket identifies callers by uid, from the peer's credentials; TCP
//! uses TLS 1.3 with client certificates and identifies callers by subject. Either way an
//! unknown caller is refused when it connects, before any request is read.

use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::{Arc, PoisonError, RwLock};
use std::task::{Context, Poll};
use std::time::Duration;

use futures_util::Stream;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::server::WebPkiClientVerifier;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio_rustls::TlsAcceptor;
use tonic::transport::server::Connected;

use crate::callers::{CallerMap, Identity, certificate_identities};

/// A caller's connection, which tells the service who is calling.
pub struct CallerStream<S> {
    inner: S,
    identity: Identity,
    _permit: OwnedSemaphorePermit,
}

impl<S> Connected for CallerStream<S> {
    type ConnectInfo = Identity;

    fn connect_info(&self) -> Identity {
        self.identity.clone()
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CallerStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CallerStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Accepted connections, as a stream for tonic.
pub struct Incoming<S> {
    receiver: mpsc::Receiver<CallerStream<S>>,
}

impl<S> Stream for Incoming<S> {
    type Item = Result<CallerStream<S>, io::Error>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.get_mut()
            .receiver
            .poll_recv(cx)
            .map(|item| item.map(Ok))
    }
}

/// Refuses a socket in a directory its group or others can write: any of them could
/// replace the socket with their own, and callers would then talk to an impostor.
fn check_socket_directory(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let directory = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        if std::fs::metadata(directory)?.permissions().mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the socket's directory is writable by its group or others",
            ));
        }
    }
    let _ = path;
    Ok(())
}

/// Listens on a Unix socket, accepting only known uids.
///
/// # Errors
///
/// Returns an error if the socket cannot be bound, or if its directory is writable
/// by its group or others.
pub fn unix(
    path: &Path,
    callers: Arc<CallerMap>,
    max_connections: usize,
) -> io::Result<Incoming<tokio::net::UnixStream>> {
    check_socket_directory(path)?;
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let listener = UnixListener::bind(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Peer credentials decide who may call, but nobody else needs to connect at all.
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    }
    let (sender, receiver) = mpsc::channel(16);
    let connections = Arc::new(Semaphore::new(max_connections));
    tokio::spawn(async move {
        loop {
            let stream = match listener.accept().await {
                Ok((stream, _)) => stream,
                Err(error) => {
                    accept_failed(&error).await;
                    continue;
                }
            };
            let Ok(permit) = Arc::clone(&connections).try_acquire_owned() else {
                metrics::counter!("seal_connections_refused_total", "reason" => "limit")
                    .increment(1);
                continue;
            };
            let identity = match stream.peer_cred() {
                Ok(credentials) => Identity::Uid(credentials.uid()),
                Err(_) => continue,
            };
            if callers.get(&identity).is_none() {
                metrics::counter!("seal_connections_refused_total", "reason" => "unknown")
                    .increment(1);
                tracing::warn!(
                    caller_kind = "uid",
                    "refused a connection from an unknown caller"
                );
                continue;
            }
            let caller = CallerStream {
                inner: stream,
                identity,
                _permit: permit,
            };
            if sender.send(caller).await.is_err() {
                return;
            }
        }
    });
    Ok(Incoming { receiver })
}

/// How many TLS handshakes may be under way for each connection callers may have.
const HANDSHAKES_PER_CONNECTION: usize = 4;

/// A failed `accept` is no reason to stop listening: the usual cause is too many open
/// files, which passes as connections close. The pause keeps the loop from spinning
/// until then.
pub(crate) async fn accept_failed(error: &io::Error) {
    metrics::counter!("seal_accept_failures_total").increment(1);
    tracing::warn!(kind = ?error.kind(), "could not accept a connection");
    tokio::time::sleep(Duration::from_millis(100)).await;
}

/// TLS settings that reload when their files change.
pub struct ReloadingTls {
    current: RwLock<Arc<rustls::ServerConfig>>,
    files: [PathBuf; 3],
    fingerprint: RwLock<Vec<u8>>,
}

impl ReloadingTls {
    /// Loads the certificate, key and client CA.
    ///
    /// # Errors
    ///
    /// Returns an error naming which file is not valid.
    pub fn load(cert: &Path, key: &Path, client_ca: &Path) -> Result<Arc<Self>, String> {
        let files = [cert.to_owned(), key.to_owned(), client_ca.to_owned()];
        let (config, fingerprint) = build_tls(&files)?;
        Ok(Arc::new(Self {
            current: RwLock::new(Arc::new(config)),
            files,
            fingerprint: RwLock::new(fingerprint),
        }))
    }

    /// The configuration for a new connection. Existing connections keep theirs.
    #[must_use]
    pub fn current(&self) -> Arc<rustls::ServerConfig> {
        Arc::clone(&self.current.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Reloads if the files changed. A change that does not load is logged and the old
    /// configuration kept, so a half-written renewal cannot take the service down.
    pub fn reload_if_changed(&self) -> bool {
        let Ok(contents) = read_all(&self.files) else {
            return false;
        };
        if *self
            .fingerprint
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            == contents
        {
            return false;
        }
        match build_tls(&self.files) {
            Ok((config, fingerprint)) => {
                *self.current.write().unwrap_or_else(PoisonError::into_inner) = Arc::new(config);
                *self
                    .fingerprint
                    .write()
                    .unwrap_or_else(PoisonError::into_inner) = fingerprint;
                tracing::info!("reloaded the service's certificates");
                metrics::counter!("seal_certificate_reloads_total").increment(1);
                true
            }
            Err(_) => {
                tracing::warn!("changed certificate files did not load; keeping the old ones");
                false
            }
        }
    }
}

/// The service's own TLS key lets whoever has it pass as seal to a caller, and be handed
/// sealed values and requests. One that everyone on the host can read is refused. One
/// its group can read is often mounted that way by something else, so seal says so and
/// goes on.
fn key_is_private_enough(key: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(key)
            .map_err(|_| format!("{} cannot be read", key.display()))?
            .permissions()
            .mode();
        if mode & 0o007 != 0 {
            return Err(format!(
                "{} can be read by everyone on the host, and it is the service's private key",
                key.display()
            ));
        }
        if mode & 0o070 != 0 {
            tracing::warn!("the service's TLS key can be read by its group");
        }
    }
    Ok(())
}

fn read_all(files: &[PathBuf; 3]) -> io::Result<Vec<u8>> {
    let mut all = Vec::new();
    for file in files {
        all.extend_from_slice(&std::fs::read(file)?);
        all.push(0);
    }
    Ok(all)
}

fn build_tls(files: &[PathBuf; 3]) -> Result<(rustls::ServerConfig, Vec<u8>), String> {
    let contents = read_all(files).map_err(|_| "cannot read the TLS files".to_owned())?;
    let [cert, key, client_ca] = files;
    let chain = CertificateDer::pem_file_iter(cert)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|_| format!("{} is not a PEM certificate chain", cert.display()))?;
    key_is_private_enough(key)?;
    let key = PrivateKeyDer::from_pem_file(key)
        .map_err(|_| format!("{} is not a PEM private key", key.display()))?;
    let mut roots = rustls::RootCertStore::empty();
    for ca in CertificateDer::pem_file_iter(client_ca)
        .map_err(|_| format!("{} is not a PEM certificate", client_ca.display()))?
    {
        let ca = ca.map_err(|_| format!("{} is not a PEM certificate", client_ca.display()))?;
        roots
            .add(ca)
            .map_err(|_| format!("{} is not a valid CA", client_ca.display()))?;
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), Arc::clone(&provider))
            .build()
            .map_err(|_| "the client CA cannot verify certificates".to_owned())?;
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| "TLS 1.3 is not available".to_owned())?
        .with_client_cert_verifier(verifier)
        .with_single_cert(chain, key)
        .map_err(|_| "the certificate and key do not match".to_owned())?;
    config.alpn_protocols = vec![b"h2".to_vec()];
    // A resumed session is not asked for its certificate again, and each one hands out
    // new tickets, so a caller could go on past its certificate's expiry for as long as
    // it kept resuming. Every connection does a full handshake instead.
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    config.send_tls13_tickets = 0;
    Ok((config, contents))
}

/// Polls the certificate files for changes.
pub fn spawn_reloader(tls: &Arc<ReloadingTls>, interval: Duration) {
    let tls = Arc::downgrade(tls);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(interval).await;
            let Some(tls) = tls.upgrade() else { return };
            tls.reload_if_changed();
        }
    });
}

/// The identities of a verified client certificate: its subject and its subject
/// alternative names, in the forms callers are configured in.
fn identities_of(stream: &tokio_rustls::server::TlsStream<tokio::net::TcpStream>) -> Vec<Identity> {
    stream
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|certificates| certificates.first())
        .and_then(|certificate| x509_parser::parse_x509_certificate(certificate.as_ref()).ok())
        .map(|(_, parsed)| certificate_identities(&parsed))
        .unwrap_or_default()
}

/// Listens on TCP with TLS 1.3, accepting only known certificate subjects.
///
/// # Errors
///
/// Returns an error if the address cannot be bound.
pub async fn tcp(
    address: std::net::SocketAddr,
    tls: Arc<ReloadingTls>,
    callers: Arc<CallerMap>,
    max_connections: usize,
    handshake_timeout: Duration,
) -> io::Result<(
    Incoming<tokio_rustls::server::TlsStream<tokio::net::TcpStream>>,
    std::net::SocketAddr,
)> {
    let listener = TcpListener::bind(address).await?;
    let local = listener.local_addr()?;
    let (sender, receiver) = mpsc::channel(16);
    let connections = Arc::new(Semaphore::new(max_connections));
    let handshakes = Arc::new(Semaphore::new(
        max_connections.saturating_mul(HANDSHAKES_PER_CONNECTION),
    ));
    tokio::spawn(async move {
        loop {
            let stream = match listener.accept().await {
                Ok((stream, _)) => stream,
                Err(error) => {
                    accept_failed(&error).await;
                    continue;
                }
            };
            // A peer that has not shown a certificate yet takes a place among the
            // handshakes, not among the callers' connections, so strangers who connect
            // and say nothing cannot keep callers out.
            let Ok(handshake) = Arc::clone(&handshakes).try_acquire_owned() else {
                metrics::counter!("seal_connections_refused_total", "reason" => "handshakes")
                    .increment(1);
                continue;
            };
            if sender.is_closed() {
                return;
            }
            let (tls, callers, sender) = (tls.current(), Arc::clone(&callers), sender.clone());
            let connections = Arc::clone(&connections);
            // Handshakes run on their own, so one slow peer cannot hold up the others.
            tokio::spawn(async move {
                let accepted =
                    tokio::time::timeout(handshake_timeout, TlsAcceptor::from(tls).accept(stream))
                        .await;
                let Ok(Ok(stream)) = accepted else {
                    metrics::counter!("seal_connections_refused_total", "reason" => "tls")
                        .increment(1);
                    return;
                };
                let Some(identity) = callers.identify(identities_of(&stream)) else {
                    metrics::counter!("seal_connections_refused_total", "reason" => "unknown")
                        .increment(1);
                    tracing::warn!(
                        caller_kind = "certificate",
                        "refused a connection from an unknown caller"
                    );
                    return;
                };
                drop(handshake);
                let Ok(permit) = connections.try_acquire_owned() else {
                    metrics::counter!("seal_connections_refused_total", "reason" => "limit")
                        .increment(1);
                    return;
                };
                let _ = sender
                    .send(CallerStream {
                        inner: stream,
                        identity,
                        _permit: permit,
                    })
                    .await;
            });
        }
    });
    Ok((Incoming { receiver }, local))
}

#[cfg(all(test, unix))]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[tokio::test]
    async fn a_socket_is_refused_in_a_directory_others_can_write() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("seal.sock");
        let callers = Arc::new(CallerMap::default());
        let set = |mode| {
            std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(mode))
                .unwrap();
        };
        for mode in [0o770, 0o757, 0o777] {
            set(mode);
            let error = unix(&path, Arc::clone(&callers), 1).err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::PermissionDenied, "{mode:o}");
            assert!(!path.exists());
        }
        // As the systemd unit has it, and a socket left by an earlier run is replaced.
        set(0o750);
        drop(unix(&path, Arc::clone(&callers), 1).unwrap());
        unix(&path, callers, 1).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o660
        );
    }

    #[test]
    fn a_session_is_never_resumed_without_its_certificate_being_checked() {
        let directory = tempfile::tempdir().unwrap();
        let pki = seal_testkit::pki::TestPki::new("callers");
        let server = pki.server(&["localhost"]);
        let files = ["tls.crt", "tls.key", "ca.crt"].map(|name| directory.path().join(name));
        std::fs::write(&files[0], &server.cert_pem).unwrap();
        std::fs::write(&files[1], &server.key_pem).unwrap();
        std::fs::write(&files[2], &pki.ca_pem).unwrap();
        let mode = |mode| {
            std::fs::set_permissions(&files[1], std::fs::Permissions::from_mode(mode)).unwrap();
        };
        mode(0o600);
        let (config, _) = build_tls(&files).unwrap();
        assert_eq!(config.send_tls13_tickets, 0);
        assert!(!config.session_storage.can_cache());

        // The service's key is private: one everyone can read is refused, and one its
        // group can read, as a mounted secret often is, only warned of.
        for others in [0o644, 0o604, 0o606] {
            mode(others);
            assert!(build_tls(&files).is_err(), "{others:o}");
        }
        mode(0o640);
        build_tls(&files).unwrap();
    }

    #[tokio::test]
    async fn tls_negotiates_hybrid_post_quantum_key_exchange() {
        let directory = tempfile::tempdir().unwrap();
        let pki = seal_testkit::pki::TestPki::new("callers");
        let server = pki.server(&["localhost"]);
        let client = pki.client("app");
        let files = ["tls.crt", "tls.key", "ca.crt"].map(|name| directory.path().join(name));
        std::fs::write(&files[0], &server.cert_pem).unwrap();
        std::fs::write(&files[1], &server.key_pem).unwrap();
        std::fs::write(&files[2], &pki.ca_pem).unwrap();
        std::fs::set_permissions(&files[1], std::fs::Permissions::from_mode(0o600)).unwrap();
        let (server_config, _) = build_tls(&files).unwrap();

        let mut roots = rustls::RootCertStore::empty();
        roots.add(pki.ca_der.clone()).unwrap();
        let client_config = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_client_auth_cert(vec![client.cert_der.clone()], client.key_der())
        .unwrap();

        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let acceptor = TlsAcceptor::from(Arc::new(server_config));
        let server_task = tokio::spawn(async move {
            let tls = acceptor.accept(server_io).await.unwrap();
            tls.get_ref()
                .1
                .negotiated_key_exchange_group()
                .map(|group| group.name())
        });

        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_config));
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let client_tls = connector.connect(name, client_io).await.unwrap();
        let client_group = client_tls
            .get_ref()
            .1
            .negotiated_key_exchange_group()
            .map(|group| group.name());
        let server_group = server_task.await.unwrap();

        assert_eq!(client_group, Some(rustls::NamedGroup::X25519MLKEM768));
        assert_eq!(server_group, Some(rustls::NamedGroup::X25519MLKEM768));
    }
}
