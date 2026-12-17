//! An FTPS server for tests, made with rustls: explicit (`AUTH TLS`) or implicit TLS, a
//! login by password, passive data connections over TLS, and files in memory. Like
//! vsftpd with `require_ssl_reuse`, it refuses a data connection whose TLS session does
//! not resume the control connection's, unless set up not to.
//!
//! It records what it saw, and can be set up to misbehave: to offer no TLS, to name
//! another address for a data connection, to send more in plaintext after `AUTH TLS`, or
//! to say nothing at all.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustls::ServerConfig;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

use crate::pki::Issued;

/// Which TLS versions the server speaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Versions {
    /// TLS 1.2 and 1.3.
    Both,
    /// TLS 1.2 only.
    Tls12,
    /// TLS 1.3 only.
    Tls13,
}

/// How the server misbehaves, if it does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Misbehaviour {
    /// It does not.
    None,
    /// It refuses `AUTH TLS`.
    NoTls,
    /// It sends a reply in plaintext right after `234`, as an attacker on the path
    /// would to have it read as if it came over TLS.
    PlaintextAfterAuthTls,
    /// Its `PASV` reply names another address, and it refuses `EPSV`, so that only
    /// `PASV` is used.
    PassiveElsewhere,
    /// It greets, then says nothing more.
    Silent,
    /// It refuses `PROT P`.
    NoProtection,
    /// It drops the data TLS stream without sending `close_notify`, then still sends
    /// `226 Transfer done.` on the control channel (simulating TLS truncation).
    TruncateData,
    /// Its `EPSV` reply names a privileged port (443).
    PrivilegedPassivePort,
    /// On a listing, it writes one entry and stalls until the client disconnects.
    StallListing,
}

/// How the server is set up.
#[derive(Clone)]
pub struct Setup {
    /// Its certificate.
    pub certificate: Issued,
    /// The user it lets in.
    pub user: String,
    /// That user's password.
    pub password: String,
    /// TLS from the start of the connection, rather than with `AUTH TLS`.
    pub implicit_tls: bool,
    /// The TLS versions it speaks.
    pub versions: Versions,
    /// Whether a data connection must resume the control connection's TLS session.
    pub require_reuse: bool,
    /// Whether `FEAT` lists `MLST`, so that listings use `MLSD`; otherwise `LIST`.
    pub mlsd: bool,
    /// How it misbehaves.
    pub misbehaviour: Misbehaviour,
    /// The files it starts with, by path, and its directories.
    pub files: BTreeMap<String, Vec<u8>>,
    /// If set, returned verbatim on `LIST` / `MLSD` instead of generating from `files`.
    pub raw_listing: Option<Vec<u8>>,
}

impl Setup {
    /// A server with `certificate` that lets `user` in with `password`, over explicit
    /// TLS of either version, requiring session reuse, with `MLSD`.
    #[must_use]
    pub fn new(certificate: Issued, user: &str, password: &str) -> Self {
        Self {
            certificate,
            user: user.to_owned(),
            password: password.to_owned(),
            implicit_tls: false,
            versions: Versions::Both,
            require_reuse: true,
            mlsd: true,
            misbehaviour: Misbehaviour::None,
            files: BTreeMap::new(),
            raw_listing: None,
        }
    }
}

/// What the server saw.
#[derive(Default, Debug)]
pub struct Seen {
    /// Every command, as sent, but a password, which is `PASS` and its length.
    pub commands: Vec<String>,
    /// Every password tried.
    pub passwords: Vec<String>,
    /// For each data connection, whether its TLS session resumed the control one's.
    pub resumed: Vec<bool>,
    /// Every connection accepted, control and data.
    pub connections: usize,
}

/// The state the server keeps between sessions.
#[derive(Default)]
struct State {
    files: BTreeMap<String, Vec<u8>>,
    directories: BTreeSet<String>,
    seen: Seen,
}

/// A running server, stopped when dropped.
pub struct MockFtps {
    /// The loopback port it listens on.
    pub port: u16,
    state: Arc<Mutex<State>>,
    task: JoinHandle<()>,
}

impl Drop for MockFtps {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockFtps {
    /// Starts a server on a loopback port.
    pub async fn start(setup: Setup) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new(State {
            files: setup.files.clone(),
            directories: BTreeSet::new(),
            seen: Seen::default(),
        }));
        let acceptor = TlsAcceptor::from(Arc::new(server_config(&setup)));
        let shared = Arc::clone(&state);
        let task = tokio::spawn(async move {
            let setup = Arc::new(setup);
            while let Ok((stream, _)) = listener.accept().await {
                shared.lock().unwrap().seen.connections += 1;
                let setup = Arc::clone(&setup);
                let state = Arc::clone(&shared);
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    let _ = serve(stream, &setup, &state, &acceptor).await;
                });
            }
        });
        Self { port, state, task }
    }

    /// What it saw.
    pub fn seen<T>(&self, read: impl FnOnce(&Seen) -> T) -> T {
        read(&self.state.lock().unwrap().seen)
    }

    /// A file's contents, if it is there.
    #[must_use]
    pub fn file(&self, path: &str) -> Option<Vec<u8>> {
        self.state.lock().unwrap().files.get(path).cloned()
    }

    /// Whether a directory is there.
    #[must_use]
    pub fn has_directory(&self, path: &str) -> bool {
        self.state.lock().unwrap().directories.contains(path)
    }
}

fn server_config(setup: &Setup) -> ServerConfig {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let versions: &[&rustls::SupportedProtocolVersion] = match setup.versions {
        Versions::Both => &[&rustls::version::TLS13, &rustls::version::TLS12],
        Versions::Tls12 => &[&rustls::version::TLS12],
        Versions::Tls13 => &[&rustls::version::TLS13],
    };
    let chain =
        vec![CertificateDer::from_pem_slice(setup.certificate.cert_pem.as_bytes()).unwrap()];
    let key = PrivateKeyDer::from_pem_slice(setup.certificate.key_pem.as_bytes()).unwrap();
    // The default keeps sessions, so that both versions resume.
    ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .unwrap()
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

async fn send<S: AsyncWrite + Unpin>(stream: &mut S, line: &str) -> std::io::Result<()> {
    stream.write_all(format!("{line}\r\n").as_bytes()).await?;
    stream.flush().await
}

async fn read_line<S: AsyncRead + Unpin>(stream: &mut BufReader<S>) -> Option<String> {
    let mut line = String::new();
    match stream.read_line(&mut line).await {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(line.trim_end_matches(['\r', '\n']).to_owned()),
    }
}

async fn serve(
    stream: TcpStream,
    setup: &Setup,
    state: &Mutex<State>,
    acceptor: &TlsAcceptor,
) -> std::io::Result<()> {
    let control: Box<dyn Stream> = if setup.implicit_tls {
        let mut tls = acceptor.accept(stream).await?;
        send(&mut tls, "220 mock FTPS ready").await?;
        Box::new(tls)
    } else {
        let mut plain = BufReader::new(stream);
        send(plain.get_mut(), "220 mock FTPS ready").await?;
        loop {
            let Some(line) = read_line(&mut plain).await else {
                return Ok(());
            };
            state.lock().unwrap().seen.commands.push(line.clone());
            if setup.misbehaviour == Misbehaviour::Silent {
                std::future::pending::<()>().await;
            }
            if line.eq_ignore_ascii_case("AUTH TLS") {
                if setup.misbehaviour == Misbehaviour::NoTls {
                    send(plain.get_mut(), "500 AUTH not understood").await?;
                    continue;
                }
                let mut reply = "234 Proceed with negotiation.\r\n".to_owned();
                if setup.misbehaviour == Misbehaviour::PlaintextAfterAuthTls {
                    reply.push_str("230 Logged in, says the attacker.\r\n");
                }
                plain.get_mut().write_all(reply.as_bytes()).await?;
                break;
            }
            send(plain.get_mut(), "530 Please use AUTH TLS first.").await?;
        }
        Box::new(acceptor.accept(plain.into_inner()).await?)
    };
    session(BufReader::new(control), setup, state, acceptor).await
}

/// Normalises a path to the form the server keeps files under.
fn path(argument: &str) -> String {
    argument.trim_start_matches('/').to_owned()
}

#[allow(clippy::too_many_lines)]
async fn session(
    mut control: BufReader<Box<dyn Stream>>,
    setup: &Setup,
    state: &Mutex<State>,
    acceptor: &TlsAcceptor,
) -> std::io::Result<()> {
    let mut user = None;
    let mut logged_in = false;
    let mut protected = false;
    let mut passive: Option<TcpListener> = None;
    let mut rename_from: Option<String> = None;
    loop {
        let Some(line) = read_line(&mut control).await else {
            return Ok(());
        };
        let (verb, argument) = line
            .split_once(' ')
            .map_or((line.as_str(), ""), |(verb, argument)| (verb, argument));
        let verb = verb.to_ascii_uppercase();
        {
            let mut state = state.lock().unwrap();
            if verb == "PASS" {
                state.seen.commands.push(format!("PASS {}", argument.len()));
                state.seen.passwords.push(argument.to_owned());
            } else {
                state.seen.commands.push(line.clone());
            }
        }
        let out = control.get_mut();
        if !logged_in
            && !matches!(
                verb.as_str(),
                "USER" | "PASS" | "QUIT" | "FEAT" | "PBSZ" | "PROT"
            )
        {
            send(out, "530 Please login with USER and PASS.").await?;
            continue;
        }
        match verb.as_str() {
            "USER" => {
                user = Some(argument.to_owned());
                send(out, "331 Please specify the password.").await?;
            }
            "PASS" => {
                if user.as_deref() == Some(setup.user.as_str()) && argument == setup.password {
                    logged_in = true;
                    send(out, "230 Login successful.").await?;
                } else {
                    send(out, "530 Login incorrect.").await?;
                }
            }
            "PBSZ" => send(out, "200 PBSZ=0").await?,
            "PROT" => {
                if setup.misbehaviour == Misbehaviour::NoProtection {
                    send(out, "536 PROT P not supported.").await?;
                } else if argument.eq_ignore_ascii_case("P") {
                    protected = true;
                    send(out, "200 PROT now Private.").await?;
                } else {
                    send(out, "536 Only P.").await?;
                }
            }
            "TYPE" => send(out, "200 Switching to Binary mode.").await?,
            "FEAT" => {
                let mlst = if setup.mlsd {
                    " MLST type*;size*;modify*;\r\n"
                } else {
                    ""
                };
                out.write_all(
                    format!(
                        "211-Features:\r\n EPSV\r\n PASV\r\n PBSZ\r\n PROT\r\n{mlst}211 End\r\n"
                    )
                    .as_bytes(),
                )
                .await?;
            }
            "EPSV" => {
                if setup.misbehaviour == Misbehaviour::PassiveElsewhere {
                    send(out, "502 EPSV not implemented.").await?;
                    continue;
                }
                if setup.misbehaviour == Misbehaviour::PrivilegedPassivePort {
                    send(out, "229 Entering Extended Passive Mode (|||443|)").await?;
                    continue;
                }
                let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
                let port = listener.local_addr()?.port();
                passive = Some(listener);
                send(
                    out,
                    &format!("229 Entering Extended Passive Mode (|||{port}|)"),
                )
                .await?;
            }
            "PASV" => {
                let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
                let port = listener.local_addr()?.port();
                passive = Some(listener);
                let address = if setup.misbehaviour == Misbehaviour::PassiveElsewhere {
                    "169,254,169,254"
                } else {
                    "127,0,0,1"
                };
                send(
                    out,
                    &format!(
                        "227 Entering Passive Mode ({address},{},{}).",
                        port / 256,
                        port % 256
                    ),
                )
                .await?;
            }
            "RETR" | "STOR" | "LIST" | "MLSD" => {
                let Some(listener) = passive.take() else {
                    send(out, "425 Use PASV or EPSV first.").await?;
                    continue;
                };
                if !protected {
                    send(out, "521 Data connections must be encrypted.").await?;
                    continue;
                }
                let name = path(argument);
                let file = state.lock().unwrap().files.get(&name).cloned();
                if verb == "RETR" && file.is_none() {
                    send(out, "550 Failed to open file.").await?;
                    continue;
                }
                let accepted =
                    tokio::time::timeout(Duration::from_secs(10), listener.accept()).await;
                let Ok(Ok((stream, _))) = accepted else {
                    send(out, "425 Failed to establish connection.").await?;
                    continue;
                };
                state.lock().unwrap().seen.connections += 1;
                // As vsftpd: the preliminary reply, then TLS on the data connection.
                send(out, "150 Here comes the data.").await?;
                let Ok(mut data) = acceptor.accept(stream).await else {
                    send(out, "522 TLS on the data connection failed.").await?;
                    continue;
                };
                let resumed =
                    data.get_ref().1.handshake_kind() == Some(rustls::HandshakeKind::Resumed);
                state.lock().unwrap().seen.resumed.push(resumed);
                if setup.require_reuse && !resumed {
                    drop(data);
                    send(out, "522 SSL connection failed: session reuse required").await?;
                    continue;
                }
                match verb.as_str() {
                    "RETR" => {
                        data.write_all(&file.unwrap_or_default()).await?;
                        data.flush().await?;
                        if setup.misbehaviour == Misbehaviour::TruncateData {
                            // Close TCP without TLS close_notify, then send 226.
                            drop(data);
                        } else {
                            data.shutdown().await?;
                            // Waits for the client to close its side, as vsftpd does.
                            let mut rest = Vec::new();
                            let _ = data.read_to_end(&mut rest).await;
                        }
                    }
                    "STOR" => {
                        let mut contents = Vec::new();
                        let complete = data.read_to_end(&mut contents).await.is_ok();
                        let _ = data.shutdown().await;
                        if !complete {
                            send(out, "426 Failure reading network stream.").await?;
                            continue;
                        }
                        state.lock().unwrap().files.insert(name, contents);
                    }
                    _ => {
                        let listing = match &setup.raw_listing {
                            Some(raw) => raw.clone(),
                            None => {
                                let state = state.lock().unwrap();
                                listing(&state, &name, verb == "MLSD").into_bytes()
                            }
                        };
                        data.write_all(&listing).await?;
                        data.flush().await?;
                        if setup.misbehaviour == Misbehaviour::StallListing {
                            let mut rest = [0_u8; 16];
                            let _ =
                                tokio::time::timeout(Duration::from_secs(30), data.read(&mut rest))
                                    .await;
                            return Ok(());
                        }
                        if setup.misbehaviour == Misbehaviour::TruncateData {
                            drop(data);
                        } else {
                            data.shutdown().await?;
                            let mut rest = Vec::new();
                            let _ = data.read_to_end(&mut rest).await;
                        }
                    }
                }
                send(out, "226 Transfer done.").await?;
            }
            "DELE" => {
                let removed = state
                    .lock()
                    .unwrap()
                    .files
                    .remove(&path(argument))
                    .is_some();
                if removed {
                    send(out, "250 Delete operation successful.").await?;
                } else {
                    send(out, "550 Delete operation failed.").await?;
                }
            }
            "MKD" => {
                let _ = state.lock().unwrap().directories.insert(path(argument));
                send(out, &format!("257 \"/{}\" created", path(argument))).await?;
            }
            "RMD" => {
                let removed = state.lock().unwrap().directories.remove(&path(argument));
                if removed {
                    send(out, "250 Remove directory operation successful.").await?;
                } else {
                    send(out, "550 Remove directory operation failed.").await?;
                }
            }
            "RNFR" => {
                let exists = state.lock().unwrap().files.contains_key(&path(argument));
                if exists {
                    rename_from = Some(path(argument));
                    send(out, "350 Ready for RNTO.").await?;
                } else {
                    send(out, "550 RNFR command failed.").await?;
                }
            }
            "RNTO" => {
                let Some(from) = rename_from.take() else {
                    send(out, "503 RNFR required first.").await?;
                    continue;
                };
                {
                    let mut state = state.lock().unwrap();
                    let contents = state.files.remove(&from).unwrap_or_default();
                    state.files.insert(path(argument), contents);
                }
                send(out, "250 Rename successful.").await?;
            }
            "QUIT" => {
                send(out, "221 Goodbye.").await?;
                let _ = out.shutdown().await;
                return Ok(());
            }
            _ => send(out, "502 Command not implemented.").await?,
        }
    }
}

/// A directory's listing, in `MLSD`'s form or `ls -l`'s.
fn listing(state: &State, directory: &str, mlsd: bool) -> String {
    let prefix = if directory.is_empty() {
        String::new()
    } else {
        format!("{}/", directory.trim_end_matches('/'))
    };
    let mut out = String::new();
    if !mlsd {
        out.push_str("total 0\r\n");
    }
    for (name, contents) in &state.files {
        let Some(name) = name.strip_prefix(&prefix) else {
            continue;
        };
        if name.contains('/') {
            continue;
        }
        if mlsd {
            out.push_str(&format!(
                "type=file;size={};modify=20261216220412; {name}\r\n",
                contents.len()
            ));
        } else {
            out.push_str(&format!(
                "-rw-r--r--    1 1000     1000     {:>8} Dec 16 22:04 {name}\r\n",
                contents.len()
            ));
        }
    }
    for name in &state.directories {
        let Some(name) = name.strip_prefix(&prefix) else {
            continue;
        };
        if name.contains('/') || name.is_empty() {
            continue;
        }
        if mlsd {
            out.push_str(&format!("type=dir;modify=20261216220412; {name}\r\n"));
        } else {
            out.push_str(&format!(
                "drwxr-xr-x    2 1000     1000         4096 Dec 16 22:04 {name}\r\n"
            ));
        }
    }
    out
}
