//! SSH sessions in the broker, against an SSH server in the test: what is checked before
//! any connection, the host key, the login with a key or a password, the SFTP channel,
//! and the relay. The server, `seal_testkit::mock_ssh`, echoes what the channel carries
//! in place of SFTP.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::time::Duration;

use russh::keys::{PrivateKey, PublicKey};
use russh::{Preferred, cipher, kex};
use seal_broker::audit::Outcome;
use seal_broker::ssh::session::{SshChannel, SshExit};
use seal_broker::{BrokerError, ErrorCode, SshConnectRequest};
use seal_format::{Envelope, Policy};
use seal_testkit::mock_ssh::{MockSsh, Setup};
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

/// The server most tests use: the Ed25519 host key, and the user's Ed25519, P-256 and
/// RSA keys.
fn setup() -> Setup {
    Setup::new(
        PrivateKey::from_openssh(fixture!("host_ed25519")).unwrap(),
        USER,
        PASSWORD,
        vec![
            public(fixture!("user_ed25519.pub")),
            public(fixture!("user_p256.pub")),
            public(fixture!("user_rsa.pub")),
        ],
    )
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
    let server = MockSsh::start(setup()).await;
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
    let server = MockSsh::start(setup()).await;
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
    let server = MockSsh::start(setup()).await;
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
    let mut setup = setup();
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
    let mut setup = setup();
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
    let mut setup = setup();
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
    let mut setup = setup();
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
    let mut setup = setup();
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
    let mut setup = setup();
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
    let mut setup = setup();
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
    let server = MockSsh::start(setup()).await;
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
    let server = MockSsh::start(setup()).await;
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
    let server = MockSsh::start(setup()).await;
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
    let server = MockSsh::start(setup()).await;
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

fn exec_request(server: &MockSsh, value: &Envelope, command: &str) -> SshConnectRequest {
    SshConnectRequest {
        channel: SshChannel::Exec(command.to_owned()),
        ..request(server, "key", value)
    }
}

/// A command's session as the caller has it: its input and output, its error output,
/// what stops it, and how it ended.
struct Command {
    io: DuplexStream,
    stderr: DuplexStream,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: JoinHandle<Result<SshExit, BrokerError>>,
}

impl Command {
    async fn output(&mut self) -> (Vec<u8>, Vec<u8>) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let (read_out, read_err) = tokio::join!(
            self.io.read_to_end(&mut out),
            self.stderr.read_to_end(&mut err)
        );
        read_out.unwrap();
        read_err.unwrap();
        (out, err)
    }

    async fn exit(self) -> Result<SshExit, BrokerError> {
        tokio::time::timeout(Duration::from_secs(5), self.task)
            .await
            .unwrap()
            .unwrap()
    }
}

async fn command(harness: &Harness, request: SshConnectRequest) -> Command {
    let session = harness.broker.open_ssh_session(request).await.unwrap();
    let (io, seal_end) = tokio::io::duplex(1 << 16);
    let (stderr, seal_stderr) = tokio::io::duplex(1 << 16);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(session.run_exec(seal_end, seal_stderr, async move {
        // Only a stop sent stops it: a dropped sender is a caller that finished.
        if stopped.await.is_err() {
            std::future::pending::<()>().await;
        }
    }));
    Command {
        io,
        stderr,
        stop: Some(stop),
        task,
    }
}

#[tokio::test]
async fn a_command_runs_and_its_output_error_output_and_status_come_back() {
    let server = MockSsh::start(setup()).await;
    let harness = harness();
    let key = harness.seal(
        "key",
        fixture!("user_ed25519").as_bytes(),
        &key_policy(&server),
    );

    let mut run = command(&harness, exec_request(&server, &key, "echo hello")).await;
    assert_eq!(run.output().await, (b"hello\n".to_vec(), Vec::new()));
    assert_eq!(run.exit().await.unwrap(), SshExit::Status(0));

    let mut run = command(&harness, exec_request(&server, &key, "fail 3")).await;
    assert_eq!(run.output().await, (Vec::new(), b"oops\n".to_vec()));
    assert_eq!(run.exit().await.unwrap(), SshExit::Status(3));

    let records = harness.audit.all();
    let ended: Vec<_> = records
        .iter()
        .filter(|record| record.outcome != Outcome::Started)
        .collect();
    assert_eq!(ended.len(), 2);
    assert_eq!(ended[0].method, "exec");
    assert_eq!(ended[0].command.as_deref(), Some("echo hello"));
    assert_eq!(ended[0].exit_status, Some(0));
    assert_eq!(ended[0].bytes_out, 6);
    assert_eq!(ended[1].exit_status, Some(3));
    assert_eq!(
        ended[1].outcome,
        Outcome::Ok,
        "a status is the command's, not seal's"
    );
    assert_eq!(
        records
            .iter()
            .filter(|record| record.outcome == Outcome::Started)
            .count(),
        2
    );
    server.seen(|seen| {
        assert_eq!(seen.commands, ["echo hello", "fail 3"]);
        assert!(seen.subsystems.is_empty());
        // No terminal, no environment and no agent: the command alone.
        assert!(seen.other_requests.is_empty());
    });
}

#[tokio::test]
async fn a_command_reads_its_input_to_the_end() {
    let server = MockSsh::start(setup()).await;
    let harness = harness();
    let key = harness.seal(
        "key",
        fixture!("user_ed25519").as_bytes(),
        &key_policy(&server),
    );
    let mut run = command(&harness, exec_request(&server, &key, "cat")).await;
    let input = vec![5_u8; 200_000];
    let (mut reader, mut writer) = tokio::io::split(&mut run.io);
    let (written, echoed) = tokio::join!(
        async {
            writer.write_all(&input).await.unwrap();
            // The end of the caller's input is the command's.
            writer.shutdown().await.unwrap();
        },
        async {
            let mut out = Vec::new();
            reader.read_to_end(&mut out).await.unwrap();
            out
        }
    );
    let () = written;
    assert_eq!(echoed, input);
    assert_eq!(run.exit().await.unwrap(), SshExit::Status(0));
    assert_eq!(harness.audit.last().bytes_in, 200_000);
    assert_eq!(harness.audit.last().bytes_out, 200_000);
}

#[tokio::test]
async fn a_command_a_signal_ends_says_which() {
    let server = MockSsh::start(setup()).await;
    let harness = harness();
    let key = harness.seal(
        "key",
        fixture!("user_ed25519").as_bytes(),
        &key_policy(&server),
    );
    let run = command(&harness, exec_request(&server, &key, "kill")).await;
    assert_eq!(
        run.exit().await.unwrap(),
        SshExit::Signal("KILL".to_owned())
    );
    let record = harness.audit.last();
    assert_eq!(record.exit_signal.as_deref(), Some("KILL"));
    assert_eq!(record.exit_status, None);
}

#[tokio::test]
async fn a_command_the_server_refuses_is_refused() {
    let server = MockSsh::start(setup()).await;
    let harness = harness();
    let key = harness.seal(
        "key",
        fixture!("user_ed25519").as_bytes(),
        &key_policy(&server),
    );
    let run = command(&harness, exec_request(&server, &key, "refuse")).await;
    let error = run.exit().await.unwrap_err();
    assert_eq!(error.code(), ErrorCode::PolicyDenied);
    assert_eq!(harness.audit.last().outcome, Outcome::Failed);
}

#[tokio::test]
async fn a_command_the_caller_leaves_is_sent_term() {
    let server = MockSsh::start(setup()).await;
    let harness = harness();
    let key = harness.seal(
        "key",
        fixture!("user_ed25519").as_bytes(),
        &key_policy(&server),
    );
    let mut run = command(&harness, exec_request(&server, &key, "sleep")).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while harness.audit.all().is_empty() {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    run.stop.take().unwrap().send(()).unwrap();
    run.exit().await.unwrap_err();
    signalled(&server).await;
    assert_eq!(harness.audit.last().outcome, Outcome::Cancelled);
}

#[tokio::test]
async fn a_quiet_command_outlasts_the_idle_timeout_but_not_the_session_limit() {
    let server = MockSsh::start(setup()).await;
    let mut options = Options::default();
    options.network.private_rule_cidrs = vec!["127.0.0.0/8".parse().unwrap()];
    options.limits.connect_timeout = Duration::from_secs(5);
    options.limits.idle_timeout = Duration::from_millis(100);
    options.limits.ssh_max_session = Duration::from_millis(1500);
    let harness = Harness::with(options);
    let key = harness.seal(
        "key",
        fixture!("user_ed25519").as_bytes(),
        &key_policy(&server),
    );
    let started = tokio::time::Instant::now();
    let run = command(&harness, exec_request(&server, &key, "sleep")).await;
    let error = run.exit().await.unwrap_err();
    assert!(
        started.elapsed() >= Duration::from_millis(1400),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(error.code(), ErrorCode::UpstreamTimeout);
    signalled(&server).await;
}

/// Waits for the server to have been sent `TERM`, and nothing else.
async fn signalled(server: &MockSsh) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while server.seen(|seen| seen.signals.is_empty()) {
        assert!(tokio::time::Instant::now() < deadline, "no signal");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    server.seen(|seen| assert_eq!(seen.signals, ["TERM"]));
}

#[tokio::test]
async fn a_command_seal_will_not_send_is_refused_before_any_connection() {
    let server = MockSsh::start(setup()).await;
    let harness = harness();
    let key = harness.seal(
        "key",
        fixture!("user_ed25519").as_bytes(),
        &key_policy(&server),
    );
    for command in [String::new(), "x".repeat(4097), "echo a\0b".to_owned()] {
        let error = harness
            .broker
            .open_ssh_session(exec_request(&server, &key, &command))
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::BadRequest);
    }
    harness
        .broker
        .open_ssh_session(exec_request(&server, &key, &"x".repeat(4096)))
        .await
        .unwrap();
    assert_eq!(harness.connects(), 0);
}

#[tokio::test]
async fn a_large_output_is_relayed_and_counted() {
    let server = MockSsh::start(setup()).await;
    let harness = harness();
    let key = harness.seal(
        "key",
        fixture!("user_ed25519").as_bytes(),
        &key_policy(&server),
    );
    let mut run = command(&harness, exec_request(&server, &key, "big 3000000")).await;
    let (out, _) = run.output().await;
    assert_eq!(out.len(), 3_000_000);
    assert_eq!(run.exit().await.unwrap(), SshExit::Status(0));
    assert_eq!(harness.audit.last().bytes_out, 3_000_000);
}

#[tokio::test]
async fn an_sftp_session_and_a_command_run_only_their_own_way() {
    let server = MockSsh::start(setup()).await;
    let harness = harness();
    let key = harness.seal(
        "key",
        fixture!("user_ed25519").as_bytes(),
        &key_policy(&server),
    );
    let session = harness
        .broker
        .open_ssh_session(exec_request(&server, &key, "echo hi"))
        .await
        .unwrap();
    let (_caller, seal_end) = tokio::io::duplex(1024);
    assert_eq!(
        session.run(seal_end).await.unwrap_err().code(),
        ErrorCode::Internal
    );
    assert_eq!(harness.connects(), 0);
}

#[tokio::test]
async fn output_the_caller_does_not_take_does_not_stop_the_command() {
    let server = MockSsh::start(setup()).await;
    let harness = harness();
    let key = harness.seal(
        "key",
        fixture!("user_ed25519").as_bytes(),
        &key_policy(&server),
    );
    let run = command(&harness, exec_request(&server, &key, "big 500000")).await;
    let Command {
        io,
        stderr,
        task,
        stop,
        ..
    } = run;
    drop((io, stderr));
    let exit = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(exit.unwrap(), SshExit::Status(0));
    drop(stop);
    server.seen(|seen| assert!(seen.signals.is_empty()));
}

/// A key whose user is a sealed companion, and the companion, each pinning `key_pins`
/// and `user_pins`.
fn key_and_sealed_user(
    harness: &Harness,
    server: &MockSsh,
    key_pins: &[&str],
    user_pins: &[&str],
) -> SshConnectRequest {
    let destination = |pins: &[&str]| {
        json!({
            "scheme": "ssh", "host": HOST, "port": server.port,
            "user": { "field": "user" },
            "host_keys": pins.iter().map(|pin| pinned(pin)).collect::<Vec<_>>(),
        })
    };
    let key = harness.seal(
        "key",
        fixture!("user_ed25519").as_bytes(),
        &rule_policy(&json!({
            "destination": destination(key_pins),
            "allow_private_destination": true,
            "inject": { "ssh_key": {} },
        })),
    );
    let user = harness.seal(
        "user",
        USER.as_bytes(),
        &rule_policy(&json!({
            "destination": destination(user_pins),
            "allow_private_destination": true,
            "inject": { "companion": {} },
        })),
    );
    let mut request = request(server, "key", &key);
    request.sealed.insert(field("user"), user.into());
    request
}

#[tokio::test]
async fn a_sealed_companion_must_pin_the_same_host_keys() {
    let server = MockSsh::start(setup()).await;
    let harness = harness();
    let (ed25519, rsa) = (fixture!("host_ed25519.pub"), fixture!("host_rsa.pub"));

    // The same keys: the companion's user logs in.
    let request = key_and_sealed_user(&harness, &server, &[ed25519, rsa], &[ed25519, rsa]);
    let (mut caller, task) = session(&harness, request).await;
    echo(&mut caller, b"sftp").await;
    drop(caller);
    task.await.unwrap().unwrap();
    server.seen(|seen| {
        assert!(!seen.users.is_empty());
        assert!(seen.users.iter().all(|user| user == USER));
    });

    // The same keys in another order, a key fewer, or another key: refused before any
    // connection. A value sealed with 0.4.0 whose companion pins its keys
    // otherwise is now refused, and is sealed again with the key's pins.
    let connects = harness.connects();
    for (key_pins, user_pins) in [
        (&[ed25519, rsa][..], &[rsa, ed25519][..]),
        (&[ed25519, rsa][..], &[ed25519][..]),
        (&[ed25519][..], &[rsa][..]),
    ] {
        let request = key_and_sealed_user(&harness, &server, key_pins, user_pins);
        let error = harness.broker.open_ssh_session(request).await.unwrap_err();
        assert_eq!(error.code(), ErrorCode::PolicyDenied, "{error}");
        assert!(
            error.detail().contains("disagree on SSH host keys"),
            "{error}"
        );
    }
    assert_eq!(harness.connects(), connects);
}
