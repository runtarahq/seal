//! An SSH server for tests, made with russh: it checks a login by key or password,
//! grants the `sftp` subsystem, and echoes what the channel carries in place of SFTP.
//! It also runs a few made-up commands, which [`Connection::exec_request`] lists.
//! It records what it saw, and can be set up to refuse, offer other algorithms, or try
//! to open channels toward its client.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::{PrivateKey, PublicKey};
use russh::server::{self, Auth, Msg, PublicKeyOffer, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, Preferred, Sig};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

/// What the server saw.
#[derive(Default)]
pub struct Seen {
    /// Every login attempt, by method, before or after a signature.
    pub attempts: Vec<&'static str>,
    /// The user of each attempt.
    pub users: Vec<String>,
    /// Every subsystem asked for.
    pub subsystems: Vec<String>,
    /// Whether each channel the server tried to open toward seal was opened.
    pub opened_toward_seal: Vec<bool>,
    /// Every command asked for.
    pub commands: Vec<String>,
    /// Every signal sent to a command, by name.
    pub signals: Vec<String>,
    /// Every channel request other than a subsystem or a command, such as a terminal,
    /// an environment variable or agent forwarding.
    pub other_requests: Vec<&'static str>,
}

/// How the server is set up.
pub struct Setup {
    /// The host key it proves it holds.
    pub host_key: PrivateKey,
    /// The user it lets in.
    pub user: String,
    /// The password it takes for that user.
    pub password: String,
    /// The keys it takes for that user.
    pub authorized: Vec<PublicKey>,
    /// Whether it grants the `sftp` subsystem.
    pub offer_sftp: bool,
    /// Whether it tries to open channels toward seal once the subsystem is granted.
    pub open_toward_seal: bool,
    /// The algorithms it offers.
    pub preferred: Preferred,
}

impl Setup {
    /// A server with `host_key` that lets `user` in with `password` or any of
    /// `authorized`, and grants the `sftp` subsystem.
    #[must_use]
    pub fn new(
        host_key: PrivateKey,
        user: &str,
        password: &str,
        authorized: Vec<PublicKey>,
    ) -> Self {
        Self {
            host_key,
            user: user.to_owned(),
            password: password.to_owned(),
            authorized,
            offer_sftp: true,
            open_toward_seal: false,
            preferred: Preferred::default(),
        }
    }

    /// As [`Setup::new`], from a host key and public keys in OpenSSH's text formats.
    ///
    /// # Panics
    ///
    /// If a key does not parse.
    #[must_use]
    pub fn from_openssh(host_key: &str, user: &str, password: &str, authorized: &[&str]) -> Self {
        Self::new(
            PrivateKey::from_openssh(host_key).unwrap(),
            user,
            password,
            authorized
                .iter()
                .map(|key| PublicKey::from_openssh(key.trim()).unwrap())
                .collect(),
        )
    }
}

/// A running server, stopped when dropped.
pub struct MockSsh {
    /// The loopback port it listens on.
    pub port: u16,
    seen: Arc<Mutex<Seen>>,
    task: JoinHandle<()>,
}

impl Drop for MockSsh {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockSsh {
    /// Starts a server on a loopback port.
    ///
    /// # Panics
    ///
    /// If it cannot listen.
    pub async fn start(setup: Setup) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Seen::default()));
        let config = Arc::new(server::Config {
            keys: vec![setup.host_key.clone()],
            preferred: setup.preferred.clone(),
            auth_rejection_time: Duration::ZERO,
            auth_rejection_time_initial: Some(Duration::ZERO),
            ..server::Config::default()
        });
        let setup = Arc::new(setup);
        let task = {
            let seen = Arc::clone(&seen);
            tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        return;
                    };
                    let handler = Connection {
                        setup: Arc::clone(&setup),
                        seen: Arc::clone(&seen),
                        running: HashMap::new(),
                    };
                    let config = Arc::clone(&config);
                    tokio::spawn(async move {
                        if let Ok(session) = server::run_stream(config, stream, handler).await {
                            let _ = session.await;
                        }
                    });
                }
            })
        };
        Self { port, seen, task }
    }

    /// Reads what the server saw.
    ///
    /// # Panics
    ///
    /// If a connection panicked holding the record.
    pub fn seen<T>(&self, read: impl FnOnce(&Seen) -> T) -> T {
        read(&self.seen.lock().unwrap())
    }
}

/// A server connection.
pub struct Connection {
    setup: Arc<Setup>,
    seen: Arc<Mutex<Seen>>,
    /// Commands running on a channel, which end when their input does or on a signal.
    running: HashMap<ChannelId, Running>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Running {
    /// Echoes its input, and exits 0 at its end.
    Cat,
    /// Ignores its input, and ends only on a signal.
    Sleep,
}

impl Connection {
    fn attempt(&self, method: &'static str, user: &str) {
        let mut seen = self.seen.lock().unwrap();
        seen.attempts.push(method);
        seen.users.push(user.to_owned());
    }

    fn authorized(&self, key: &PublicKey) -> bool {
        self.setup
            .authorized
            .iter()
            .any(|authorized| authorized.key_data() == key.key_data())
    }
}

impl server::Handler for Connection {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.attempt("password", user);
        Ok(
            if user == self.setup.user && password == self.setup.password {
                Auth::Accept
            } else {
                Auth::reject()
            },
        )
    }

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        self.attempt("publickey offered", user);
        Ok(if self.authorized(offer.public_key) {
            Auth::Accept
        } else {
            Auth::reject()
        })
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        // russh has verified the signature by now.
        self.attempt("publickey", user);
        Ok(
            if user == self.setup.user && self.authorized(key.public_key) {
                Auth::Accept
            } else {
                Auth::reject()
            },
        )
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        reply.accept().await;
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.seen.lock().unwrap().subsystems.push(name.to_owned());
        if name != "sftp" || !self.setup.offer_sftp {
            return session.channel_failure(channel);
        }
        session.channel_success(channel)?;
        if self.setup.open_toward_seal {
            let handle = session.handle();
            let seen = Arc::clone(&self.seen);
            tokio::spawn(async move {
                let opened = [
                    handle.channel_open_agent().await.is_ok(),
                    handle.channel_open_session().await.is_ok(),
                    handle.channel_open_x11("127.0.0.1", 6000).await.is_ok(),
                    handle
                        .channel_open_forwarded_tcpip("127.0.0.1", 80, "127.0.0.1", 5000)
                        .await
                        .is_ok(),
                    handle
                        .channel_open_direct_tcpip("127.0.0.1", 80, "127.0.0.1", 5000)
                        .await
                        .is_ok(),
                ];
                seen.lock().unwrap().opened_toward_seal.extend(opened);
            });
        }
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.data(channel, bytes::Bytes::copy_from_slice(data))
    }

    /// As `sftp-server` does, the subsystem ends when its input does, and so does `cat`.
    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        match self.running.get(&channel) {
            Some(Running::Sleep) => Ok(()),
            Some(Running::Cat) => {
                session.exit_status_request(channel, 0)?;
                finish(session, channel)
            }
            None => finish(session, channel),
        }
    }

    /// The commands it knows:
    ///
    /// - `echo TEXT`: TEXT and a newline, then exit 0;
    /// - `fail N`: `oops` and a newline on error output, then exit N;
    /// - `big N`: N bytes of `x`, then exit 0;
    /// - `cat`: its input echoed, then exit 0 at the input's end;
    /// - `kill`: ended by `KILL`;
    /// - `sleep`: nothing, until a signal ends it;
    /// - `refuse`: the request refused.
    ///
    /// Anything else exits 127.
    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let command = String::from_utf8_lossy(data).into_owned();
        self.seen.lock().unwrap().commands.push(command.clone());
        let (name, argument) = command.split_once(' ').unwrap_or((command.as_str(), ""));
        if name == "refuse" {
            return session.channel_failure(channel);
        }
        session.channel_success(channel)?;
        match name {
            "echo" => {
                session.data(channel, format!("{argument}\n").into_bytes())?;
                session.exit_status_request(channel, 0)?;
                finish(session, channel)
            }
            "fail" => {
                session.extended_data(channel, 1, b"oops\n".to_vec())?;
                session.exit_status_request(channel, argument.parse().unwrap_or(1))?;
                finish(session, channel)
            }
            "big" => {
                let mut left: usize = argument.parse().unwrap_or(0);
                while left > 0 {
                    let chunk = left.min(32 * 1024);
                    session.data(channel, vec![b'x'; chunk])?;
                    left -= chunk;
                }
                session.exit_status_request(channel, 0)?;
                finish(session, channel)
            }
            "cat" => {
                self.running.insert(channel, Running::Cat);
                Ok(())
            }
            "kill" => {
                session.exit_signal_request(channel, Sig::KILL, false, "", "")?;
                finish(session, channel)
            }
            "sleep" => {
                self.running.insert(channel, Running::Sleep);
                Ok(())
            }
            _ => {
                session.exit_status_request(channel, 127)?;
                finish(session, channel)
            }
        }
    }

    async fn signal(
        &mut self,
        channel: ChannelId,
        signal: Sig,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let name = match &signal {
            Sig::TERM => "TERM".to_owned(),
            Sig::KILL => "KILL".to_owned(),
            other => format!("{other:?}"),
        };
        self.seen.lock().unwrap().signals.push(name);
        if self.running.remove(&channel).is_some() {
            session.exit_signal_request(channel, signal, false, "", "")?;
            finish(session, channel)?;
        }
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        _term: &str,
        _col_width: u32,
        _row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.seen.lock().unwrap().other_requests.push("pty");
        session.channel_failure(channel)
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        _variable_name: &str,
        _variable_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.seen.lock().unwrap().other_requests.push("env");
        session.channel_failure(channel)
    }

    async fn agent_request(
        &mut self,
        _channel: ChannelId,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        self.seen.lock().unwrap().other_requests.push("agent");
        Ok(false)
    }
}

/// Ends a channel, as a command's end does.
fn finish(session: &mut Session, channel: ChannelId) -> Result<(), russh::Error> {
    session.eof(channel)?;
    session.close(channel)
}
