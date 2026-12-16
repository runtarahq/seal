//! FTPS sessions in the broker, against an FTPS server in the test: what is checked
//! before any connection, the server's certificate, the login, each operation, session
//! resumption on data connections, and servers that misbehave. The server is
//! `seal_testkit::mock_ftps`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::collections::BTreeMap;
use std::time::Duration;

use seal_broker::audit::Outcome;
use seal_broker::ftps::listing::{FtpEntry, FtpEntryKind};
use seal_broker::ftps::session::{FtpOperation, FtpOutcome};
use seal_broker::{BrokerError, ErrorCode, FtpRequest};
use seal_format::policy::SpkiPin;
use seal_format::{Envelope, Policy};
use seal_testkit::mock_ftps::{Misbehaviour, MockFtps, Setup, Versions};
use seal_testkit::pki::{Issued, TestPki};
use serde_json::{Value, json};
use support::{HOST, Harness, Options, field, item, keyset, rule_policy};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

const USER: &str = "ingest";
const PASSWORD: &str = "correct horse";

fn pin(certificate: &Issued) -> String {
    let parsed = webpki_spki(&certificate.cert_der);
    SpkiPin::of_public_key(&parsed).as_str().to_owned()
}

/// The DER `SubjectPublicKeyInfo` of a certificate: the second element of its
/// `TBSCertificate` after the version, serial, signature algorithm, issuer and validity.
fn webpki_spki(der: &[u8]) -> Vec<u8> {
    fn element(input: &[u8]) -> (&[u8], &[u8]) {
        // Tag, then a short or long length.
        let (length, header) = match input[1] {
            short if short < 0x80 => (short as usize, 2),
            long => {
                let count = (long & 0x7f) as usize;
                let length = input[2..2 + count]
                    .iter()
                    .fold(0_usize, |total, byte| (total << 8) | *byte as usize);
                (length, 2 + count)
            }
        };
        (&input[..header + length], &input[header + length..])
    }
    fn contents(input: &[u8]) -> &[u8] {
        let header = if input[1] < 0x80 {
            2
        } else {
            2 + (input[1] & 0x7f) as usize
        };
        &input[header..]
    }
    let certificate = contents(element(der).0);
    let tbs = contents(element(certificate).0);
    let mut rest = tbs;
    // An explicit version, then serial, signature, issuer, validity, subject.
    if rest[0] == 0xa0 {
        rest = element(rest).1;
    }
    for _ in 0..5 {
        rest = element(rest).1;
    }
    element(rest).0.to_vec()
}

struct Server {
    mock: MockFtps,
    certificate: Issued,
}

async fn server(change: impl FnOnce(&mut Setup)) -> Server {
    let certificate = TestPki::self_signed(&[HOST]);
    let mut setup = Setup::new(certificate.clone(), USER, PASSWORD);
    setup
        .files
        .insert("files/report.csv".to_owned(), b"id,total\n1,42\n".to_vec());
    change(&mut setup);
    Server {
        mock: MockFtps::start(setup).await,
        certificate,
    }
}

impl Server {
    fn destination(&self, tls: Value) -> Value {
        json!({
            "scheme": "ftps", "host": HOST, "port": self.mock.port,
            "user": { "literal": USER },
            "tls": tls,
        })
    }

    fn policy(&self) -> Policy {
        self.policy_with(json!({ "pin": [pin(&self.certificate)] }), |_| {})
    }

    fn policy_with(&self, tls: Value, change: impl FnOnce(&mut Value)) -> Policy {
        let mut rule = json!({
            "destination": self.destination(tls),
            "allow_private_destination": true,
            "inject": { "ftp_password": {} },
        });
        change(&mut rule);
        rule_policy(&rule)
    }

    fn request(&self, value: &Envelope, operation: FtpOperation) -> FtpRequest {
        FtpRequest {
            caller: "test-app".to_owned(),
            keyset: keyset(),
            item: item(),
            sealed: BTreeMap::from([(field("password"), value.clone().into())]),
            plain: BTreeMap::new(),
            host: HOST.to_owned(),
            port: self.mock.port,
            operation,
        }
    }
}

fn harness() -> Harness {
    let mut options = Options::default();
    options.network.private_rule_cidrs = vec!["127.0.0.0/8".parse().unwrap()];
    options.limits.connect_timeout = Duration::from_secs(5);
    options.limits.idle_timeout = Duration::from_secs(5);
    Harness::with(options)
}

/// Runs an operation to its end, with `caller` as the application's end.
async fn run(
    harness: &Harness,
    request: FtpRequest,
    caller: DuplexStream,
) -> Result<FtpOutcome, BrokerError> {
    let session = harness.broker.open_ftp_session(request).await?;
    session.run(caller, std::future::pending()).await
}

async fn download(harness: &Harness, request: FtpRequest) -> Result<Vec<u8>, BrokerError> {
    let (mut application, seal_end) = tokio::io::duplex(1 << 16);
    let reader = tokio::spawn(async move {
        let mut contents = Vec::new();
        application.read_to_end(&mut contents).await.unwrap();
        contents
    });
    run(harness, request, seal_end).await?;
    Ok(reader.await.unwrap())
}

async fn upload(
    harness: &Harness,
    request: FtpRequest,
    contents: Vec<u8>,
) -> Result<(), BrokerError> {
    let (mut application, seal_end) = tokio::io::duplex(1 << 16);
    let writer = tokio::spawn(async move {
        application.write_all(&contents).await.unwrap();
        application.shutdown().await.unwrap();
        application
    });
    let outcome = run(harness, request, seal_end).await;
    drop(writer.await);
    outcome.map(|_| ())
}

async fn list(harness: &Harness, request: FtpRequest) -> Result<Vec<FtpEntry>, BrokerError> {
    let (_application, seal_end) = tokio::io::duplex(1 << 16);
    match run(harness, request, seal_end).await? {
        FtpOutcome::Listing(entries) => Ok(entries),
        FtpOutcome::Done => panic!("not a listing"),
    }
}

async fn done(harness: &Harness, request: FtpRequest) -> Result<(), BrokerError> {
    let (_application, seal_end) = tokio::io::duplex(1 << 16);
    assert_eq!(run(harness, request, seal_end).await?, FtpOutcome::Done);
    Ok(())
}

#[tokio::test]
async fn every_operation_works_and_each_data_connection_resumes_the_session() {
    for versions in [Versions::Both, Versions::Tls12, Versions::Tls13] {
        let server = server(|setup| setup.versions = versions).await;
        let harness = harness();
        let value = harness.seal("password", PASSWORD.as_bytes(), &server.policy());
        let request = |operation| server.request(&value, operation);

        let report = download(
            &harness,
            request(FtpOperation::Get("files/report.csv".to_owned())),
        )
        .await
        .unwrap();
        assert_eq!(report, b"id,total\n1,42\n");

        let large: Vec<u8> = (0..3_000_000_u32)
            .map(|index| (index % 251) as u8)
            .collect();
        upload(
            &harness,
            request(FtpOperation::Put("files/large.bin".to_owned())),
            large.clone(),
        )
        .await
        .unwrap();
        assert_eq!(server.mock.file("files/large.bin").unwrap(), large);
        let back = download(
            &harness,
            request(FtpOperation::Get("/files/large.bin".to_owned())),
        )
        .await
        .unwrap();
        assert_eq!(back, large);

        let entries = list(&harness, request(FtpOperation::List("files".to_owned())))
            .await
            .unwrap();
        assert_eq!(
            entries,
            [
                FtpEntry {
                    name: "large.bin".to_owned(),
                    kind: FtpEntryKind::File,
                    size: Some(3_000_000),
                    modified: Some(1_797_458_652),
                },
                FtpEntry {
                    name: "report.csv".to_owned(),
                    kind: FtpEntryKind::File,
                    size: Some(14),
                    modified: Some(1_797_458_652),
                },
            ]
        );

        done(
            &harness,
            request(FtpOperation::Rename {
                from: "files/large.bin".to_owned(),
                to: "files/moved.bin".to_owned(),
            }),
        )
        .await
        .unwrap();
        assert!(server.mock.file("files/large.bin").is_none());
        done(
            &harness,
            request(FtpOperation::Delete("files/moved.bin".to_owned())),
        )
        .await
        .unwrap();
        assert!(server.mock.file("files/moved.bin").is_none());
        done(
            &harness,
            request(FtpOperation::Mkdir("incoming".to_owned())),
        )
        .await
        .unwrap();
        assert!(server.mock.has_directory("incoming"));
        done(
            &harness,
            request(FtpOperation::Rmdir("incoming".to_owned())),
        )
        .await
        .unwrap();
        assert!(!server.mock.has_directory("incoming"));

        // Every data connection resumed the control connection's session: the server
        // requires it, as vsftpd does.
        server.mock.seen(|seen| {
            assert_eq!(seen.resumed, [true; 4], "{versions:?}");
            assert_eq!(seen.passwords, [PASSWORD; 8]);
        });
        let records = harness.audit.all();
        let operations: Vec<(&str, Outcome)> = records
            .iter()
            .map(|record| (record.method.as_str(), record.outcome))
            .collect();
        assert_eq!(
            operations,
            [
                ("get", Outcome::Started),
                ("get", Outcome::Ok),
                ("put", Outcome::Started),
                ("put", Outcome::Ok),
                ("get", Outcome::Started),
                ("get", Outcome::Ok),
                ("list", Outcome::Ok),
                ("rename", Outcome::Ok),
                ("delete", Outcome::Ok),
                ("mkdir", Outcome::Ok),
                ("rmdir", Outcome::Ok),
            ]
        );
        let put = &records[3];
        assert_eq!(put.op, "ftp");
        assert_eq!(put.path.as_deref(), Some("files/large.bin"));
        assert_eq!(put.bytes_in, 3_000_000);
        assert_eq!(put.status, Some(226));
        assert_eq!(records[5].bytes_out, 3_000_000);
        assert_eq!(records[7].to.as_deref(), Some("files/moved.bin"));
    }
}

#[tokio::test]
async fn implicit_tls_and_a_list_listing_work() {
    let server = server(|setup| {
        setup.implicit_tls = true;
        setup.mlsd = false;
    })
    .await;
    let harness = harness();
    let policy = server.policy_with(json!({ "pin": [pin(&server.certificate)] }), |rule| {
        rule["destination"]["implicit_tls"] = json!(true);
    });
    let value = harness.seal("password", PASSWORD.as_bytes(), &policy);
    let entries = list(
        &harness,
        server.request(&value, FtpOperation::List("files".to_owned())),
    )
    .await
    .unwrap();
    assert_eq!(
        entries,
        [FtpEntry {
            name: "report.csv".to_owned(),
            kind: FtpEntryKind::File,
            size: Some(14),
            modified: None,
        }]
    );
    // TLS came first: the server saw no AUTH TLS.
    server
        .mock
        .seen(|seen| assert!(!seen.commands.iter().any(|command| command == "AUTH TLS")));
}

#[tokio::test]
async fn a_certificate_from_a_ca_of_the_rules_own_is_verified() {
    let pki = TestPki::new("ftp ca");
    let certificate = pki.server(&[HOST]);
    let server = {
        let mut setup = Setup::new(certificate.clone(), USER, PASSWORD);
        setup.files.insert("a".to_owned(), b"a".to_vec());
        Server {
            mock: MockFtps::start(setup).await,
            certificate,
        }
    };
    let harness = harness();
    let value = harness.seal(
        "password",
        PASSWORD.as_bytes(),
        &server.policy_with(json!({ "ca": pki.ca_pem }), |_| {}),
    );
    let contents = download(
        &harness,
        server.request(&value, FtpOperation::Get("a".to_owned())),
    )
    .await
    .unwrap();
    assert_eq!(contents, b"a");
    // The configured roots do not have it.
    let value = harness.seal(
        "password",
        PASSWORD.as_bytes(),
        &server.policy_with(json!("verify_full"), |_| {}),
    );
    let error = done(
        &harness,
        server.request(&value, FtpOperation::Delete("a".to_owned())),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code(), ErrorCode::UpstreamTls);
}

#[tokio::test]
async fn a_server_that_cannot_be_verified_hears_no_password() {
    let server = server(|_| {}).await;
    let harness = harness();
    let other = TestPki::self_signed(&[HOST]);
    for tls in [
        // Another key pinned.
        json!({ "pin": [pin(&other)] }),
        // A self-signed certificate that says it is a CA cannot be verified as one.
        json!({ "ca": server.certificate.cert_pem }),
        json!("verify_full"),
    ] {
        let value = harness.seal(
            "password",
            PASSWORD.as_bytes(),
            &server.policy_with(tls, |_| {}),
        );
        let error = done(
            &harness,
            server.request(&value, FtpOperation::Delete("x".to_owned())),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), ErrorCode::UpstreamTls, "{error}");
    }
    server.mock.seen(|seen| {
        assert!(seen.passwords.is_empty());
        assert!(
            !seen
                .commands
                .iter()
                .any(|command| command.starts_with("USER"))
        );
    });
    let records = harness.audit.all();
    assert_eq!(records.len(), 3);
    assert!(
        records
            .iter()
            .all(|record| record.outcome == Outcome::Failed && record.code == Some("UPSTREAM_TLS"))
    );
}

#[tokio::test]
async fn a_wrong_password_and_a_refused_operation_have_their_codes() {
    let server = server(|_| {}).await;
    let harness = harness();
    let wrong = harness.seal("password", b"not the password", &server.policy());
    let error = done(
        &harness,
        server.request(&wrong, FtpOperation::Delete("x".to_owned())),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code(), ErrorCode::FtpAuthFailed);
    assert!(!error.detail().contains("incorrect"), "{error}");

    let value = harness.seal("password", PASSWORD.as_bytes(), &server.policy());
    let error = download(
        &harness,
        server.request(&value, FtpOperation::Get("missing".to_owned())),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code(), ErrorCode::FtpRefused);
    assert_eq!(error.detail(), "the FTP server refused the operation: 550");
    let error = done(
        &harness,
        server.request(&value, FtpOperation::Delete("missing".to_owned())),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code(), ErrorCode::FtpRefused);
    let records = harness.audit.all();
    assert_eq!(records[0].status, None);
    assert_eq!(records[0].code, Some("FTP_AUTH_FAILED"));
    assert_eq!(records[1].status, Some(550));
    assert_eq!(records[2].status, Some(550));
    assert_eq!(records[2].code, Some("FTP_REFUSED"));
}

#[tokio::test]
async fn a_passive_reply_naming_another_address_is_not_followed() {
    // The server names 169.254.169.254; seal goes to the address it checked.
    let server = server(|setup| setup.misbehaviour = Misbehaviour::PassiveElsewhere).await;
    let harness = harness();
    let value = harness.seal("password", PASSWORD.as_bytes(), &server.policy());
    let report = download(
        &harness,
        server.request(&value, FtpOperation::Get("files/report.csv".to_owned())),
    )
    .await
    .unwrap();
    assert_eq!(report, b"id,total\n1,42\n");
    let targets = harness.connect.targets.lock().unwrap().clone();
    assert!(
        targets.iter().all(|target| target.ip().is_loopback()),
        "{targets:?}"
    );
}

#[tokio::test]
async fn servers_that_misbehave_before_the_login_hear_no_password() {
    for (misbehaviour, code) in [
        (Misbehaviour::NoTls, ErrorCode::UpstreamTls),
        (Misbehaviour::PlaintextAfterAuthTls, ErrorCode::UpstreamTls),
        (Misbehaviour::Silent, ErrorCode::UpstreamTimeout),
    ] {
        let server = server(|setup| setup.misbehaviour = misbehaviour).await;
        let mut options = Options::default();
        options.network.private_rule_cidrs = vec!["127.0.0.0/8".parse().unwrap()];
        options.limits.connect_timeout = Duration::from_secs(1);
        let harness = Harness::with(options);
        let value = harness.seal("password", PASSWORD.as_bytes(), &server.policy());
        let error = done(
            &harness,
            server.request(&value, FtpOperation::Delete("x".to_owned())),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), code, "{misbehaviour:?}: {error}");
        server
            .mock
            .seen(|seen| assert!(seen.passwords.is_empty(), "{misbehaviour:?}"));
    }
    // A server that will not protect data connections has had the password, but is
    // given nothing else.
    let server = server(|setup| setup.misbehaviour = Misbehaviour::NoProtection).await;
    let harness = harness();
    let value = harness.seal("password", PASSWORD.as_bytes(), &server.policy());
    let error = download(
        &harness,
        server.request(&value, FtpOperation::Get("files/report.csv".to_owned())),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code(), ErrorCode::UpstreamTls);
    server.mock.seen(|seen| {
        assert!(
            !seen
                .commands
                .iter()
                .any(|command| command.starts_with("RETR"))
        )
    });
}

#[tokio::test]
async fn a_data_connection_that_does_not_resume_is_what_servers_refuse() {
    // Checked against the mock itself: a client that does not resume is refused, so the
    // tests above show seal resumes.
    let server = server(|_| {}).await;
    let harness = harness();
    let value = harness.seal("password", PASSWORD.as_bytes(), &server.policy());
    download(
        &harness,
        server.request(&value, FtpOperation::Get("files/report.csv".to_owned())),
    )
    .await
    .unwrap();
    server.mock.seen(|seen| assert_eq!(seen.resumed, [true]));
}

#[tokio::test]
async fn an_upload_the_caller_abandons_is_not_completed() {
    let server = server(|_| {}).await;
    let harness = harness();
    let value = harness.seal("password", PASSWORD.as_bytes(), &server.policy());
    let session = harness
        .broker
        .open_ftp_session(server.request(&value, FtpOperation::Put("partial.bin".to_owned())))
        .await
        .unwrap();
    let (mut application, seal_end) = tokio::io::duplex(1 << 16);
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let task = tokio::spawn(session.run(seal_end, async move {
        let _ = stopped.await;
    }));
    application.write_all(&[7; 100_000]).await.unwrap();
    // The application goes away: it stops, and its stream ends with it.
    drop(stop);
    drop(application);
    let error = task.await.unwrap().unwrap_err();
    assert_eq!(error.code(), ErrorCode::UpstreamReset);
    assert_eq!(harness.audit.last().outcome, Outcome::Cancelled);
    // The server saw the upload cut off, not ended.
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(server.mock.file("partial.bin").is_none());
}

#[tokio::test]
async fn paths_users_and_passwords_that_would_be_commands_are_refused_before_any_connection() {
    let server = server(|_| {}).await;
    let harness = harness();
    let value = harness.seal("password", PASSWORD.as_bytes(), &server.policy());
    for operation in [
        FtpOperation::Get("a\r\nDELE b".to_owned()),
        FtpOperation::Delete(String::new()),
        FtpOperation::List("-R".to_owned()),
        FtpOperation::Rename {
            from: "a".to_owned(),
            to: "b\nRMD c".to_owned(),
        },
    ] {
        let error = harness
            .broker
            .open_ftp_session(server.request(&value, operation))
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::BadRequest);
    }
    let injected = harness.seal(
        "password",
        b"secret\r\nDELE files/report.csv",
        &server.policy(),
    );
    let error = harness
        .broker
        .open_ftp_session(server.request(&injected, FtpOperation::List(String::new())))
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::BadRequest);
    assert!(!error.detail().contains("secret"));
    // The user, from a plain field, likewise.
    let policy = server.policy_with(json!({ "pin": [pin(&server.certificate)] }), |rule| {
        rule["destination"]["user"] = json!({ "field": "user" });
        rule["plain"] = json!(["user"]);
    });
    let value = harness.seal("password", PASSWORD.as_bytes(), &policy);
    let mut request = server.request(&value, FtpOperation::List(String::new()));
    request
        .plain
        .insert(field("user"), "ingest\r\nDELE x".to_owned());
    let error = harness.broker.open_ftp_session(request).await.unwrap_err();
    assert_eq!(error.code(), ErrorCode::BadRequest);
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
async fn a_value_for_another_server_or_kind_is_refused_before_any_connection() {
    let server = server(|_| {}).await;
    let harness = harness();
    let value = harness.seal("password", PASSWORD.as_bytes(), &server.policy());
    let mut other_port = server.request(&value, FtpOperation::List(String::new()));
    other_port.port += 1;
    let error = harness
        .broker
        .open_ftp_session(other_port)
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::PolicyDenied);
    // An SSH password is not an FTP one, at the same host and port.
    let ssh = harness.seal(
        "password",
        PASSWORD.as_bytes(),
        &rule_policy(&json!({
            "destination": {
                "scheme": "ssh", "host": HOST, "port": server.mock.port,
                "user": { "literal": USER },
                "host_keys": ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBWvL3pH6xOwvBt7xdxGzMbq0bTjrix85cxIWAIUkAdU"],
            },
            "allow_private_destination": true,
            "inject": { "ssh_password": {} },
        })),
    );
    let error = harness
        .broker
        .open_ftp_session(server.request(&ssh, FtpOperation::List(String::new())))
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::PolicyDenied);
    assert_eq!(harness.connects(), 0);
}

#[tokio::test]
async fn the_user_may_be_a_plain_field_the_rule_names() {
    let server = server(|_| {}).await;
    let harness = harness();
    let policy = server.policy_with(json!({ "pin": [pin(&server.certificate)] }), |rule| {
        rule["destination"]["user"] = json!({ "field": "user" });
        rule["plain"] = json!(["user"]);
    });
    let value = harness.seal("password", PASSWORD.as_bytes(), &policy);
    let mut request = server.request(&value, FtpOperation::Get("files/report.csv".to_owned()));
    request.plain.insert(field("user"), USER.to_owned());
    assert_eq!(
        download(&harness, request).await.unwrap(),
        b"id,total\n1,42\n"
    );
}

#[tokio::test]
async fn an_ftp_password_is_refused_at_an_http_or_ssh_endpoint() {
    let server = server(|_| {}).await;
    let harness = harness();
    let value = harness.seal("password", PASSWORD.as_bytes(), &server.policy());
    let port = server.mock.port;
    for url in [
        format!("https://{HOST}:{port}/"),
        format!("http://{HOST}:{port}/"),
    ] {
        let error = harness
            .get(&url, &[("password", &value)])
            .await
            .err()
            .unwrap();
        assert_eq!(error.code(), ErrorCode::PolicyDenied, "{url}");
    }
    let error = harness
        .broker
        .open_ssh_session(seal_broker::SshConnectRequest {
            caller: "test-app".to_owned(),
            keyset: keyset(),
            item: item(),
            sealed: BTreeMap::from([(field("password"), value.clone().into())]),
            plain: BTreeMap::new(),
            host: HOST.to_owned(),
            port,
            channel: seal_broker::ssh::session::SshChannel::Sftp,
        })
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::PolicyDenied);
    assert_eq!(harness.connects(), 0);
}
