//! FTPS through seal against real servers, vsftpd, ProFTPD and Pure-FTPd, in all three
//! modes: listings, downloads and uploads, the changes, and refusals, with a
//! certificate that is pinned, or verified against a CA of the server's own.
//! Explicit and implicit TLS, and TLS 1.3 and 1.2: vsftpd and ProFTPD require each data
//! connection to resume the control connection's TLS session.
//! They need Docker, so they are ignored by default; CI's container job runs them with
//! `--ignored`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::collections::BTreeMap;
use std::time::Duration;

use seal_client::{
    ErrorCode, FtpEntry, FtpEntryKind, FtpOperation, FtpReply, FtpRequest, FtpTransfer, Mode,
};
use seal_format::policy::SpkiPin;
use seal_format::{Envelope, Policy};
use seal_testkit::containers::{
    self, Container, FTPS_LARGE_FILE, FTPS_REPORT, FtpServer, FtpsSetup,
};
use seal_testkit::pki::{Issued, TestPki};
use serde_json::{Value, json};
use support::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// One test per mode and server.
macro_rules! server_matrix_docker {
    ($($name:ident => $body:expr;)*) => {$(
        mod $name {
            use super::*;

            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            #[ignore = "needs Docker"]
            async fn vsftpd_in_process() {
                ($body)(FtpServer::Vsftpd, Mode::InProcess).await;
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            #[ignore = "needs Docker"]
            async fn vsftpd_unix() {
                ($body)(FtpServer::Vsftpd, Mode::Unix).await;
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            #[ignore = "needs Docker"]
            async fn vsftpd_mtls() {
                ($body)(FtpServer::Vsftpd, Mode::Mtls).await;
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            #[ignore = "needs Docker"]
            async fn proftpd_in_process() {
                ($body)(FtpServer::Proftpd, Mode::InProcess).await;
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            #[ignore = "needs Docker"]
            async fn proftpd_unix() {
                ($body)(FtpServer::Proftpd, Mode::Unix).await;
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            #[ignore = "needs Docker"]
            async fn proftpd_mtls() {
                ($body)(FtpServer::Proftpd, Mode::Mtls).await;
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            #[ignore = "needs Docker"]
            async fn pure_ftpd_in_process() {
                ($body)(FtpServer::PureFtpd, Mode::InProcess).await;
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            #[ignore = "needs Docker"]
            async fn pure_ftpd_unix() {
                ($body)(FtpServer::PureFtpd, Mode::Unix).await;
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            #[ignore = "needs Docker"]
            async fn pure_ftpd_mtls() {
                ($body)(FtpServer::PureFtpd, Mode::Mtls).await;
            }
        }
    )*};
}

const USER: &str = "ingest";
const PASSWORD: &str = "SEALCANARY-ftps-password";

struct Server {
    _container: Container,
    port: u16,
    certificate: Issued,
    implicit_tls: bool,
}

async fn server(
    kind: FtpServer,
    implicit_tls: bool,
    tls12_only: bool,
    certificate: Issued,
) -> Server {
    let container = containers::ftps(&FtpsSetup {
        server: kind,
        implicit_tls,
        tls12_only,
        cert_pem: &certificate.cert_pem,
        key_pem: &certificate.key_pem,
        user: USER,
        password: PASSWORD,
    })
    .await
    .expect("the FTPS server starts");
    let port = container.port(if implicit_tls { 990 } else { 21 }).unwrap();
    Server {
        _container: container,
        port,
        certificate,
        implicit_tls,
    }
}

impl Server {
    fn pin(&self) -> Value {
        json!({ "pin": [SpkiPin::of_public_key(&self.certificate.spki_der).as_str()] })
    }

    fn policy(&self, tls: Value) -> Policy {
        let mut destination = json!({
            "scheme": "ftps", "host": HOST, "port": self.port,
            "user": { "literal": USER },
            "tls": tls,
        });
        if self.implicit_tls {
            destination["implicit_tls"] = json!(true);
        }
        policy(&json!({ "rules": [{
            "destination": destination,
            "allow_private_destination": true,
            "inject": { "ftp_password": {} },
        }] }))
    }

    fn request(&self, value: &Envelope, operation: FtpOperation) -> FtpRequest {
        FtpRequest {
            keyset: keyset(),
            item: item(),
            sealed: BTreeMap::from([(field("password"), value.clone().into())]),
            plain: BTreeMap::new(),
            host: HOST.to_owned(),
            port: self.port,
            operation,
        }
    }
}

async fn download(instance: &Instance, request: FtpRequest) -> Vec<u8> {
    let FtpReply::Transfer(FtpTransfer { mut stream, done }) =
        instance.client.ftp(request).await.unwrap()
    else {
        panic!("not a transfer");
    };
    let mut file = Vec::new();
    stream.read_to_end(&mut file).await.unwrap();
    done.await.unwrap();
    file
}

async fn upload(instance: &Instance, request: FtpRequest, file: &[u8]) {
    let FtpReply::Transfer(FtpTransfer { mut stream, done }) =
        instance.client.ftp(request).await.unwrap()
    else {
        panic!("not a transfer");
    };
    stream.write_all(file).await.unwrap();
    stream.shutdown().await.unwrap();
    done.await.unwrap();
}

async fn list(instance: &Instance, request: FtpRequest) -> Vec<FtpEntry> {
    match instance.client.ftp(request).await.unwrap() {
        FtpReply::Listing(entries) => entries,
        other => panic!("not a listing: {other:?}"),
    }
}

async fn change(instance: &Instance, request: FtpRequest) {
    assert!(matches!(
        instance.client.ftp(request).await.unwrap(),
        FtpReply::Done
    ));
}

/// The FTPS records, once there are `count` of them.
async fn records(instance: &Instance, count: usize) -> Vec<Value> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let records: Vec<Value> = instance
            .setup
            .audit_records()
            .into_iter()
            .filter(|record| record["op"] == "ftp")
            .collect();
        if records.len() >= count || tokio::time::Instant::now() >= deadline {
            return records;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Everything an application does with a server: a listing, downloads, an upload under
/// a temporary name renamed into place and read back, a directory made and removed, a
/// file deleted.
async fn operations(instance: &Instance, server: &Server, value: &Envelope) {
    let request = |operation| server.request(value, operation);
    let mut names: Vec<(String, FtpEntryKind, Option<u64>)> =
        list(instance, request(FtpOperation::List("files".to_owned())))
            .await
            .into_iter()
            .map(|entry| (entry.name, entry.kind, entry.size))
            .collect();
    names.sort_by(|a, b| a.0.cmp(&b.0));
    assert_eq!(
        names,
        [
            (
                "large.bin".to_owned(),
                FtpEntryKind::File,
                Some(FTPS_LARGE_FILE as u64)
            ),
            (
                "report.csv".to_owned(),
                FtpEntryKind::File,
                Some(FTPS_REPORT.len() as u64)
            ),
        ]
    );
    assert_eq!(
        download(
            instance,
            request(FtpOperation::Get("files/report.csv".to_owned()))
        )
        .await,
        FTPS_REPORT.as_bytes()
    );
    let large = download(
        instance,
        request(FtpOperation::Get("files/large.bin".to_owned())),
    )
    .await;
    assert_eq!(large.len(), FTPS_LARGE_FILE);
    assert!(large.chunks(5).all(|chunk| b"seal\n".starts_with(chunk)));

    let file: Vec<u8> = (0..1_500_000_u32)
        .map(|index| (index % 249) as u8)
        .collect();
    upload(
        instance,
        request(FtpOperation::Put("files/upload.part".to_owned())),
        &file,
    )
    .await;
    change(
        instance,
        request(FtpOperation::Rename {
            from: "files/upload.part".to_owned(),
            to: "files/upload.bin".to_owned(),
        }),
    )
    .await;
    assert_eq!(
        download(
            instance,
            request(FtpOperation::Get("files/upload.bin".to_owned()))
        )
        .await,
        file
    );
    change(instance, request(FtpOperation::Mkdir("archive".to_owned()))).await;
    let names: Vec<(String, FtpEntryKind)> =
        list(instance, request(FtpOperation::List(String::new())))
            .await
            .into_iter()
            .map(|entry| (entry.name, entry.kind))
            .filter(|(name, _)| name == "archive")
            .collect();
    assert_eq!(names, [("archive".to_owned(), FtpEntryKind::Directory)]);
    change(instance, request(FtpOperation::Rmdir("archive".to_owned()))).await;
    change(
        instance,
        request(FtpOperation::Delete("files/upload.bin".to_owned())),
    )
    .await;
    let error = instance
        .client
        .ftp(request(FtpOperation::Get("files/upload.bin".to_owned())))
        .await
        .err()
        .unwrap();
    assert_eq!(error.code, ErrorCode::FtpRefused, "{error}");
}

server_matrix_docker! {
    ftps_through_seal => |kind: FtpServer, mode: Mode| async move { scenario(kind, mode).await };
}

async fn scenario(kind: FtpServer, mode: Mode) {
    let server = server(kind, false, false, TestPki::self_signed(&[HOST])).await;
    let instance = start(mode, Options::default(), &[]).await;
    let value = instance
        .setup
        .seal(
            "password",
            PASSWORD.as_bytes(),
            &server.policy(server.pin()),
        )
        .await;
    operations(&instance, &server, &value).await;

    let records = records(&instance, 15).await;
    let operations: Vec<(&str, &str)> = records
        .iter()
        .map(|record| {
            (
                record["method"].as_str().unwrap(),
                record["outcome"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        operations,
        [
            ("list", "ok"),
            ("get", "started"),
            ("get", "ok"),
            ("get", "started"),
            ("get", "ok"),
            ("put", "started"),
            ("put", "ok"),
            ("rename", "ok"),
            ("get", "started"),
            ("get", "ok"),
            ("mkdir", "ok"),
            ("list", "ok"),
            ("rmdir", "ok"),
            ("delete", "ok"),
            ("get", "failed"),
        ],
        "{records:?}"
    );
    assert!(records[4]["bytes_out"].as_u64().unwrap() >= FTPS_LARGE_FILE as u64);
    assert_eq!(records[6]["bytes_in"], 1_500_000);
    assert_eq!(records[6]["status"], 226);
    assert_eq!(records[7]["to"], "files/upload.bin");
    assert_eq!(records[14]["status"], 550);
    assert_eq!(records[14]["code"], "FTP_REFUSED");

    // Refusals come back with their codes, before any transfer.
    let wrong_password = instance
        .setup
        .seal(
            "password",
            b"SEALCANARY-not-the-password",
            &server.policy(server.pin()),
        )
        .await;
    let error = instance
        .client
        .ftp(server.request(&wrong_password, FtpOperation::List(String::new())))
        .await
        .err()
        .unwrap();
    assert_eq!(error.code, ErrorCode::FtpAuthFailed, "{error}");
    // Another key pinned: the server's certificate is refused, and no password sent.
    let other = TestPki::self_signed(&[HOST]);
    let elsewhere = instance
        .setup
        .seal(
            "password",
            PASSWORD.as_bytes(),
            &server.policy(json!({ "pin": [SpkiPin::of_public_key(&other.spki_der).as_str()] })),
        )
        .await;
    let error = instance
        .client
        .ftp(server.request(&elsewhere, FtpOperation::List(String::new())))
        .await
        .err()
        .unwrap();
    assert_eq!(error.code, ErrorCode::UpstreamTls, "{error}");
    // The certificate says it is a CA, so it cannot verify as one.
    let as_ca = instance
        .setup
        .seal(
            "password",
            PASSWORD.as_bytes(),
            &server.policy(json!({ "ca": server.certificate.cert_pem })),
        )
        .await;
    let error = instance
        .client
        .ftp(server.request(&as_ca, FtpOperation::List(String::new())))
        .await
        .err()
        .unwrap();
    assert_eq!(error.code, ErrorCode::UpstreamTls, "{error}");
}

/// Implicit TLS, on port 990, where the server has it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs Docker"]
async fn implicit_tls_through_seal() {
    for kind in [FtpServer::Vsftpd, FtpServer::Proftpd] {
        let server = server(kind, true, false, TestPki::self_signed(&[HOST])).await;
        let instance = start(Mode::InProcess, Options::default(), &[]).await;
        let value = instance
            .setup
            .seal(
                "password",
                PASSWORD.as_bytes(),
                &server.policy(server.pin()),
            )
            .await;
        operations(&instance, &server, &value).await;
    }
}

/// TLS 1.2 only: the session resumed is TLS 1.2's, not a TLS 1.3 ticket.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs Docker"]
async fn tls12_through_seal() {
    for implicit_tls in [false, true] {
        let server = server(
            FtpServer::Proftpd,
            implicit_tls,
            true,
            TestPki::self_signed(&[HOST]),
        )
        .await;
        let instance = start(Mode::Unix, Options::default(), &[]).await;
        let value = instance
            .setup
            .seal(
                "password",
                PASSWORD.as_bytes(),
                &server.policy(server.pin()),
            )
            .await;
        operations(&instance, &server, &value).await;
    }
}

/// A certificate from a CA of the server's own, verified with the host name.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs Docker"]
async fn a_ca_verified_certificate_through_seal() {
    let pki = TestPki::new("partner ca");
    for kind in [FtpServer::Vsftpd, FtpServer::PureFtpd] {
        let server = server(kind, false, false, pki.server(&[HOST])).await;
        let instance = start(Mode::Mtls, Options::default(), &[]).await;
        let value = instance
            .setup
            .seal(
                "password",
                PASSWORD.as_bytes(),
                &server.policy(json!({ "ca": pki.ca_pem })),
            )
            .await;
        operations(&instance, &server, &value).await;
        // The same server, verified against the public roots, is refused.
        let public = instance
            .setup
            .seal(
                "password",
                PASSWORD.as_bytes(),
                &server.policy(json!("verify_full")),
            )
            .await;
        let error = instance
            .client
            .ftp(server.request(&public, FtpOperation::List(String::new())))
            .await
            .err()
            .unwrap();
        assert_eq!(error.code, ErrorCode::UpstreamTls, "{error}");
    }
}
