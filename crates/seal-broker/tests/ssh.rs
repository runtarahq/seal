//! SSH sessions in the broker, against an SSH server in the test: what is checked before
//! any connection, the host key, the login with a key or a password, the SFTP channel,
//! and the relay. The server echoes what the channel carries in place of SFTP.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use russh::keys::{PrivateKey, PublicKey};
use russh::server::{self, Auth, Msg, PublicKeyOffer, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, Preferred, cipher, kex};
use seal_broker::audit::Outcome;
use seal_broker::ssh::session::SshChannel;
use seal_broker::{BrokerError, ErrorCode, SshConnectRequest};
use seal_format::{Envelope, Policy};
use serde_json::{Value, json};
use support::{HOST, Harness, Options, field, item, keyset, rule_policy};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;

macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/ssh/",
            $name
        ))
    };
}

const USER: &str = "ingest";
const PASSWORD: &str = "correct horse";

/// A `.pub` file as a rule pins it: the algorithm and the key, without the comment.
fn pinned(file: &str) -> String {
    file.split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

fn public(file: &str) -> PublicKey {
    PublicKey::from_openssh(file.trim()).unwrap()
}

/// What the server saw.
#[derive(Default)]
struct Seen {
    /// Every login attempt, by method, before or after a signature.
    attempts: Vec<&'static str>,
    users: Vec<String>,
    subsystems: Vec<String>,
    /// Whether each channel the server tried to open toward seal was opened.
    opened_toward_seal: Vec<bool>,
}

struct Setup {
    host_key: PrivateKey,
    authorized: Vec<PublicKey>,
    offer_sftp: bool,
    open_toward_seal: bool,
    preferred: Preferred,
}

impl Setup {
    fn new() -> Self {
        Self {
            host_key: PrivateKey::from_openssh(fixture!("host_ed25519")).unwrap(),
            authorized: vec![
                public(fixture!("user_ed25519.pub")),
                public(fixture!("user_p256.pub")),
                public(fixture!("user_rsa.pub")),
            ],
            offer_sftp: true,
            open_toward_seal: false,
            preferred: Preferred::default(),
        }
    }
}

struct MockSsh {
    port: u16,
    seen: Arc<Mutex<Seen>>,
    task: JoinHandle<()>,
}

impl Drop for MockSsh {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl MockSsh {
    async fn start(setup: Setup) -> Self {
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

    fn seen<T>(&self, read: impl FnOnce(&Seen) -> T) -> T {
        read(&self.seen.lock().unwrap())
    }
}

struct Connection {
    setup: Arc<Setup>,
    seen: Arc<Mutex<Seen>>,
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
        Ok(if user == USER && password == PASSWORD {
            Auth::Accept
        } else {
            Auth::reject()
        })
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
        Ok(if user == USER && self.authorized(key.public_key) {
            Auth::Accept
        } else {
            Auth::reject()
        })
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

    /// As `sftp-server` does, the subsystem ends when its input does.
    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        session.eof(channel)?;
        session.close(channel)
    }
}

fn destination(server: &MockSsh, host_key: &str) -> Value {
    json!({
        "scheme": "ssh", "host": HOST, "port": server.port,
        "user": { "literal": USER },
        "host_keys": [pinned(host_key)],
    })
}

fn key_policy(server: &MockSsh) -> Policy {
    rule_policy(&json!({
        "destination": destination(server, fixture!("host_ed25519.pub")),
        "allow_private_destination": true,
        "inject": { "ssh_key": {} },
    }))
}

fn password_policy(server: &MockSsh) -> Policy {
    rule_policy(&json!({
        "destination": destination(server, fixture!("host_ed25519.pub")),
        "allow_private_destination": true,
        "inject": { "ssh_password": {} },
    }))
}

fn request(server: &MockSsh, name: &str, value: &Envelope) -> SshConnectRequest {
    SshConnectRequest {
        caller: "test-app".to_owned(),
        keyset: keyset(),
        item: item(),
        sealed: BTreeMap::from([(field(name), value.clone().into())]),
        plain: BTreeMap::new(),
        host: HOST.to_owned(),
        port: server.port,
        channel: SshChannel::Sftp,
    }
}

fn harness() -> Harness {
    let mut options = Options::default();
    options.network.private_rule_cidrs = vec!["127.0.0.0/8".parse().unwrap()];
    options.limits.connect_timeout = Duration::from_secs(5);
    Harness::with(options)
}

/// Starts a session, and returns the caller's end and the session's result.
async fn session(
    harness: &Harness,
    request: SshConnectRequest,
) -> (DuplexStream, JoinHandle<Result<(), BrokerError>>) {
    let session = harness.broker.open_ssh_session(request).await.unwrap();
    let (caller, seal_end) = tokio::io::duplex(1 << 16);
    (caller, tokio::spawn(session.run(seal_end)))
}

/// Sends bytes through the channel and reads the echo.
async fn echo(caller: &mut DuplexStream, bytes: &[u8]) {
    caller.write_all(bytes).await.unwrap();
    let mut back = vec![0; bytes.len()];
    tokio::time::timeout(Duration::from_secs(5), caller.read_exact(&mut back))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(back, bytes);
}

/// Runs a session that is expected to fail, and returns its error.
async fn failed(harness: &Harness, request: SshConnectRequest) -> BrokerError {
    let (_caller, task) = session(harness, request).await;
    task.await.unwrap().unwrap_err()
}

#[tokio::test]
async fn a_key_logs_in_and_the_sftp_channel_relays() {
    let server = MockSsh::start(Setup::new()).await;
    let harness = harness();
    let key = harness.seal(
        "key",
        fixture!("user_ed25519").as_bytes(),
        &key_policy(&server),
    );
    let (mut caller, task) = session(&harness, request(&server, "key", &key)).await;

    echo(&mut caller, b"\x00\x00\x00\x05\x01\x00\x00\x00\x03").await;
    // A session may last hours: that it began is on record before the caller can use it.
    let started = harness.audit.all();
    assert_eq!(started.len(), 1);
    assert_eq!(started[0].outcome, Outcome::Started);
    assert_eq!(
        (started[0].op, started[0].method.as_str()),
        ("connect", "sftp")
    );
    echo(&mut caller, &[7; 40_000]).await;
    drop(caller);
    task.await.unwrap().unwrap();

    let records = harness.audit.all();
    assert_eq!(records.len(), 2);
    let ended = &records[1];
    assert_eq!(ended.outcome, Outcome::Ok);
    assert_eq!(ended.bytes_in, 40_009);
    assert_eq!(ended.bytes_out, 40_009);
    assert_eq!(ended.host, Some(format!("{HOST}:{}", server.port)));
    server.seen(|seen| {
        assert_eq!(seen.subsystems, ["sftp"]);
        assert!(seen.users.iter().all(|user| user == USER));
        assert!(!seen.attempts.contains(&"password"));
        assert_eq!(seen.attempts.last(), Some(&"publickey"));
    });
}

#[tokio::test]
async fn ecdsa_and_rsa_keys_log_in_in_any_accepted_format() {
    let server = MockSsh::start(Setup::new()).await;
    let harness = harness();
    for secret in [
        fixture!("user_p256"),
        fixture!("user_p256_pkcs8.pem"),
        fixture!("user_rsa"),
        fixture!("user_rsa_pkcs1.pem"),
        fixture!("user_rsa_pkcs8.pem"),
    ] {
        let key = harness.seal("key", secret.as_bytes(), &key_policy(&server));
        let (mut caller, task) = session(&harness, request(&server, "key", &key)).await;
        echo(&mut caller, b"sftp").await;
        drop(caller);
        task.await.unwrap().unwrap();
    }
}

#[tokio::test]
async fn a_password_logs_in() {
    let server = MockSsh::start(Setup::new()).await;
    let harness = harness();
    let password = harness.seal("password", PASSWORD.as_bytes(), &password_policy(&server));
    let (mut caller, task) = session(&harness, request(&server, "password", &password)).await;
    echo(&mut caller, b"sftp").await;
    drop(caller);
    task.await.unwrap().unwrap();
    server.seen(|seen| assert_eq!(seen.attempts, ["password"]));
}

#[tokio::test]
async fn an_rsa_host_key_is_checked() {
    let mut setup = Setup::new();
    setup.host_key = PrivateKey::from_openssh(fixture!("host_rsa")).unwrap();
    let server = MockSsh::start(setup).await;
    let harness = harness();
    let policy = rule_policy(&json!({
        "destination": destination(&server, fixture!("host_rsa.pub")),
        "allow_private_destination": true,
        "inject": { "ssh_key": {} },
    }));
    let key = harness.seal("key", fixture!("user_ed25519").as_bytes(), &policy);
    let (mut caller, task) = session(&harness, request(&server, "key", &key)).await;
    echo(&mut caller, b"sftp").await;
    drop(caller);
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn a_server_without_a_pinned_host_key_hears_no_login() {
    let mut setup = Setup::new();
    // The server holds another Ed25519 key than the one pinned.
    setup.host_key = PrivateKey::from_openssh(fixture!("user_ed25519")).unwrap();
    let server = MockSsh::start(setup).await;
    let harness = harness();
    for (name, secret, policy) in [
        ("key", fixture!("user_ed25519"), key_policy(&server)),
        ("password", PASSWORD, password_policy(&server)),
    ] {
        let value = harness.seal(name, secret.as_bytes(), &policy);
        let error = failed(&harness, request(&server, name, &value)).await;
        assert_eq!(error.code(), ErrorCode::SshHostKey);
    }
    server.seen(|seen| {
        assert!(seen.attempts.is_empty());
        assert!(seen.users.is_empty());
    });
    let records = harness.audit.all();
    assert_eq!(records.len(), 2);
    assert!(
        records
            .iter()
            .all(|record| record.outcome == Outcome::Failed && record.code == Some("SSH_HOST_KEY"))
    );
}

#[tokio::test]
async fn a_server_with_only_another_kind_of_host_key_is_refused() {
    // Only the pinned key's algorithm is offered, so a server that holds an RSA key and
    // no pinned Ed25519 one cannot present its RSA key instead.
    let mut setup = Setup::new();
    setup.host_key = PrivateKey::from_openssh(fixture!("host_rsa")).unwrap();
    let server = MockSsh::start(setup).await;
    let harness = harness();
    let key = harness.seal(
        "key",
        fixture!("user_ed25519").as_bytes(),
        &key_policy(&server),
    );
    let error = failed(&harness, request(&server, "key", &key)).await;
    assert_eq!(error.code(), ErrorCode::UpstreamTls);
    server.seen(|seen| assert!(seen.attempts.is_empty()));
}

#[tokio::test]
async fn chacha20_without_strict_key_exchange_ends_before_the_login() {
    let mut setup = Setup::new();
    setup.preferred = Preferred {
        kex: Cow::Borrowed(&[kex::CURVE25519]),
        cipher: Cow::Borrowed(&[cipher::CHACHA20_POLY1305]),
        ..Preferred::default()
    };
    let server = MockSsh::start(setup).await;
    let harness = harness();
    let password = harness.seal("password", PASSWORD.as_bytes(), &password_policy(&server));
    let error = failed(&harness, request(&server, "password", &password)).await;
    assert_eq!(error.code(), ErrorCode::UpstreamTls);
    server.seen(|seen| assert!(seen.attempts.is_empty()));
}

#[tokio::test]
async fn a_rejected_login_fails_without_the_servers_words() {
    let mut setup = Setup::new();
    setup.authorized.clear();
    let server = MockSsh::start(setup).await;
    let harness = harness();
    let key = harness.seal(
        "key",
        fixture!("user_ed25519").as_bytes(),
        &key_policy(&server),
    );
    let error = failed(&harness, request(&server, "key", &key)).await;
    assert_eq!(error.code(), ErrorCode::SshAuthFailed);
    let password = harness.seal("password", b"wrong", &password_policy(&server));
    let error = failed(&harness, request(&server, "password", &password)).await;
    assert_eq!(error.code(), ErrorCode::SshAuthFailed);
    assert_eq!(error.detail(), "the SSH server did not accept the password");
}

#[tokio::test]
async fn a_server_that_offers_no_sftp_is_refused() {
    let mut setup = Setup::new();
    setup.offer_sftp = false;
    let server = MockSsh::start(setup).await;
    let harness = harness();
    let key = harness.seal(
        "key",
        fixture!("user_ed25519").as_bytes(),
        &key_policy(&server),
    );
    let error = failed(&harness, request(&server, "key", &key)).await;
    assert_eq!(error.code(), ErrorCode::PolicyDenied);
    server.seen(|seen| assert_eq!(seen.subsystems, ["sftp"]));
}

#[tokio::test]
async fn channels_the_server_opens_toward_seal_are_refused() {
    let mut setup = Setup::new();
    setup.open_toward_seal = true;
    let server = MockSsh::start(setup).await;
    let harness = harness();
    let key = harness.seal(
        "key",
        fixture!("user_ed25519").as_bytes(),
        &key_policy(&server),
    );
    let (mut caller, task) = session(&harness, request(&server, "key", &key)).await;
    echo(&mut caller, b"sftp").await;
    // The server's attempts finish while the session goes on.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while server.seen(|seen| seen.opened_toward_seal.len()) < 5 {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    server.seen(|seen| assert_eq!(seen.opened_toward_seal, [false; 5]));
    echo(&mut caller, b"still sftp").await;
    drop(caller);
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn a_server_that_says_nothing_times_out() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let held = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(30)).await;
        drop(stream);
    });
    let mut options = Options::default();
    options.network.private_rule_cidrs = vec!["127.0.0.0/8".parse().unwrap()];
    options.limits.connect_timeout = Duration::from_millis(300);
    let harness = Harness::with(options);
    let policy = rule_policy(&json!({
        "destination": {
            "scheme": "ssh", "host": HOST, "port": port,
            "user": { "literal": USER },
            "host_keys": [pinned(fixture!("host_ed25519.pub"))],
        },
        "allow_private_destination": true,
        "inject": { "ssh_password": {} },
    }));
    let password = harness.seal("password", PASSWORD.as_bytes(), &policy);
    let request = SshConnectRequest {
        port,
        ..request_for("password", &password)
    };
    let error = failed(&harness, request).await;
    assert_eq!(error.code(), ErrorCode::UpstreamTimeout);
    held.abort();
}

/// A request for a server the harness does not start.
fn request_for(name: &str, value: &Envelope) -> SshConnectRequest {
    SshConnectRequest {
        caller: "test-app".to_owned(),
        keyset: keyset(),
        item: item(),
        sealed: BTreeMap::from([(field(name), value.clone().into())]),
        plain: BTreeMap::new(),
        host: HOST.to_owned(),
        port: 22,
        channel: SshChannel::Sftp,
    }
}

#[tokio::test]
async fn an_unusable_key_is_refused_before_any_connection() {
    let server = MockSsh::start(Setup::new()).await;
    let harness = harness();
    for secret in [
        fixture!("user_p521"),
        fixture!("user_encrypted"),
        fixture!("user_rsa1024"),
        "not a key",
    ] {
        let key = harness.seal("key", secret.as_bytes(), &key_policy(&server));
        let error = harness
            .broker
            .open_ssh_session(request(&server, "key", &key))
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::BadRequest);
        assert!(error.detail().starts_with("the SSH key cannot be used"));
    }
    let password = harness.seal("password", &[0xff, 0xfe], &password_policy(&server));
    let error = harness
        .broker
        .open_ssh_session(request(&server, "password", &password))
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::BadRequest);
    assert_eq!(harness.lookups(), 0);
    assert_eq!(harness.connects(), 0);
    assert!(
        harness
            .audit
            .all()
            .iter()
            .all(|record| record.outcome == Outcome::Refused)
    );
}

#[tokio::test]
async fn a_value_for_another_server_or_port_is_refused_before_any_connection() {
    let server = MockSsh::start(Setup::new()).await;
    let harness = harness();
    let key = harness.seal(
        "key",
        fixture!("user_ed25519").as_bytes(),
        &key_policy(&server),
    );
    for (host, port) in [("elsewhere.test", server.port), (HOST, server.port + 1)] {
        let request = SshConnectRequest {
            host: host.to_owned(),
            port,
            ..request(&server, "key", &key)
        };
        let error = harness.broker.open_ssh_session(request).await.unwrap_err();
        assert_eq!(error.code(), ErrorCode::PolicyDenied);
    }
    // A Postgres or HTTP value does not open an SSH session.
    let postgres = harness.seal(
        "password",
        b"pw",
        &rule_policy(&json!({
            "destination": {
                "scheme": "postgres", "host": HOST, "port": server.port,
                "databases": ["app"], "user": { "literal": USER },
            },
            "allow_private_destination": true,
            "inject": { "pg_password": {} },
        })),
    );
    let error = harness
        .broker
        .open_ssh_session(request(&server, "password", &postgres))
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::PolicyDenied);
    assert_eq!(harness.connects(), 0);
}

#[tokio::test]
async fn the_user_may_be_a_plain_field_the_rule_names() {
    let server = MockSsh::start(Setup::new()).await;
    let harness = harness();
    let policy = rule_policy(&json!({
        "destination": {
            "scheme": "ssh", "host": HOST, "port": server.port,
            "user": { "field": "user" },
            "host_keys": [pinned(fixture!("host_ed25519.pub"))],
        },
        "allow_private_destination": true,
        "inject": { "ssh_key": {} },
        "plain": ["user"],
    }));
    let key = harness.seal("key", fixture!("user_ed25519").as_bytes(), &policy);
    let mut request = request(&server, "key", &key);
    request.plain = BTreeMap::from([(field("user"), USER.to_owned())]);
    let (mut caller, task) = session(&harness, request).await;
    echo(&mut caller, b"sftp").await;
    drop(caller);
    task.await.unwrap().unwrap();
    server.seen(|seen| assert!(seen.users.iter().all(|user| user == USER)));
}

#[tokio::test]
async fn a_session_never_run_is_recorded_as_cancelled() {
    let server = MockSsh::start(Setup::new()).await;
    let harness = harness();
    let key = harness.seal(
        "key",
        fixture!("user_ed25519").as_bytes(),
        &key_policy(&server),
    );
    let session = harness
        .broker
        .open_ssh_session(request(&server, "key", &key))
        .await
        .unwrap();
    drop(session);
    let records = harness.audit.all();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].outcome, Outcome::Cancelled);
    assert_eq!(harness.connects(), 0);
}

/// Against a real OpenSSH server, which runs `sftp-server` for the subsystem: SFTP's
/// handshake and a path resolved, through seal, with each kind of key. Needs a server
/// that holds `host_ed25519`, lets `SEAL_TEST_SSHD_USER` in with the `user_*.pub` keys,
/// and listens on loopback at `SEAL_TEST_SSHD_PORT`:
///
/// ```sh
/// SEAL_TEST_SSHD_PORT=2299 SEAL_TEST_SSHD_USER=$USER \
///   cargo test -p seal-broker --test ssh -- --ignored a_real_openssh_server
/// ```
#[tokio::test]
#[ignore = "needs an OpenSSH server; see the comment"]
async fn a_real_openssh_server_serves_sftp_through_seal() {
    let port: u16 = std::env::var("SEAL_TEST_SSHD_PORT")
        .expect("SEAL_TEST_SSHD_PORT")
        .parse()
        .unwrap();
    let user = std::env::var("SEAL_TEST_SSHD_USER").expect("SEAL_TEST_SSHD_USER");
    let harness = harness();
    let policy = rule_policy(&json!({
        "destination": {
            "scheme": "ssh", "host": HOST, "port": port,
            "user": { "literal": user },
            "host_keys": [pinned(fixture!("host_ed25519.pub"))],
        },
        "allow_private_destination": true,
        "inject": { "ssh_key": {} },
    }));
    for secret in [
        fixture!("user_ed25519"),
        fixture!("user_p256"),
        fixture!("user_rsa"),
    ] {
        let key = harness.seal("key", secret.as_bytes(), &policy);
        let request = SshConnectRequest {
            port,
            ..request_for("key", &key)
        };
        let (mut caller, task) = session(&harness, request).await;

        // SSH_FXP_INIT, version 3; the server answers SSH_FXP_VERSION.
        caller
            .write_all(&[0, 0, 0, 5, 1, 0, 0, 0, 3])
            .await
            .unwrap();
        let (kind, _) = sftp_packet(&mut caller).await;
        assert_eq!(kind, 2);
        // SSH_FXP_REALPATH of "." with request id 7; the server answers SSH_FXP_NAME.
        let mut realpath = vec![0, 0, 0, 10, 16, 0, 0, 0, 7, 0, 0, 0, 1, b'.'];
        realpath[3] = u8::try_from(realpath.len() - 4).unwrap();
        caller.write_all(&realpath).await.unwrap();
        let (kind, body) = sftp_packet(&mut caller).await;
        assert_eq!(kind, 104);
        assert_eq!(&body[..4], &[0, 0, 0, 7]);
        drop(caller);
        task.await.unwrap().unwrap();
    }
}

async fn sftp_packet(caller: &mut DuplexStream) -> (u8, Vec<u8>) {
    let read = async {
        let length = caller.read_u32().await.unwrap() as usize;
        let mut packet = vec![0; length];
        caller.read_exact(&mut packet).await.unwrap();
        (packet[0], packet[1..].to_vec())
    };
    tokio::time::timeout(Duration::from_secs(5), read)
        .await
        .unwrap()
}
