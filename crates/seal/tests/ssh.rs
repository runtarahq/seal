//! SFTP through seal against a real OpenSSH server, in all three modes, with
//! `russh-sftp` as the application's client over the stream `connect_ssh` returns: the
//! way an application downloads and uploads files with a credential it never holds.
//! They need Docker, so they are ignored by default; CI's container job runs them with
//! `--ignored`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::collections::BTreeMap;
use std::time::Duration;

use russh_sftp::client::SftpSession;
use russh_sftp::client::error::Error as SftpError;
use russh_sftp::protocol::StatusCode;
use seal_client::{ErrorCode, Mode, SshChannel, SshConnectRequest};
use seal_format::{Envelope, Policy};
use seal_testkit::containers::{self, Container, OPENSSH_LARGE_FILE, OPENSSH_REPORT, OpensshSetup};
use serde_json::{Value, json};
use support::*;

macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../seal-broker/tests/fixtures/ssh/",
            $name
        ))
    };
}

/// One test per mode.
macro_rules! mode_matrix_docker {
    ($($name:ident => $body:expr;)*) => {$(
        mod $name {
            use super::*;

            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            #[ignore = "needs Docker"]
            async fn in_process() {
                ($body)(Mode::InProcess).await;
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            #[ignore = "needs Docker"]
            async fn unix() {
                ($body)(Mode::Unix).await;
            }

            #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
            #[ignore = "needs Docker"]
            async fn mtls() {
                ($body)(Mode::Mtls).await;
            }
        }
    )*};
}

const USER: &str = "ingest";
const READER: &str = "reader";
const PASSWORD: &str = "SEALCANARY-sftp-password";

/// A `.pub` file as a rule pins it: the algorithm and the key, without the comment.
fn pinned(file: &str) -> String {
    file.split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

struct Server {
    _container: Container,
    port: u16,
}

async fn server() -> Server {
    let authorized_keys = [
        fixture!("user_ed25519.pub"),
        fixture!("user_p256.pub"),
        fixture!("user_p384.pub"),
        fixture!("user_rsa.pub"),
    ]
    .concat();
    let container = containers::openssh(&OpensshSetup {
        host_ed25519: fixture!("host_ed25519"),
        host_rsa: fixture!("host_rsa"),
        user: USER,
        password: PASSWORD,
        authorized_keys: &authorized_keys,
        reader: READER,
        reader_keys: fixture!("user_ed25519.pub"),
    })
    .await
    .expect("OpenSSH starts");
    let port = container.port(2222).unwrap();
    Server {
        _container: container,
        port,
    }
}

impl Server {
    fn policy(&self, user: &str, host_keys: &[&str], inject: Value) -> Policy {
        let host_keys: Vec<String> = host_keys.iter().map(|key| pinned(key)).collect();
        policy(&json!({ "rules": [{
            "destination": {
                "scheme": "ssh", "host": HOST, "port": self.port,
                "user": { "literal": user },
                "host_keys": host_keys,
            },
            "allow_private_destination": true,
            "inject": inject,
        }] }))
    }

    fn request(&self, name: &str, value: &Envelope) -> SshConnectRequest {
        SshConnectRequest {
            keyset: keyset(),
            item: item(),
            sealed: BTreeMap::from([(field(name), value.clone().into())]),
            plain: BTreeMap::new(),
            host: HOST.to_owned(),
            port: self.port,
            channel: SshChannel::Sftp,
        }
    }
}

/// An SFTP session over the stream seal returns.
async fn sftp(instance: &Instance, request: SshConnectRequest) -> SftpSession {
    let stream = instance.client.connect_ssh(request).await.unwrap();
    SftpSession::new(stream).await.unwrap()
}

fn status(error: &SftpError) -> Option<StatusCode> {
    match error {
        SftpError::Status(status) => Some(status.status_code),
        _ => None,
    }
}

/// The records of SFTP sessions, once there are `count` of them.
async fn records(instance: &Instance, count: usize) -> Vec<Value> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let records: Vec<Value> = instance
            .setup
            .audit_records()
            .into_iter()
            .filter(|record| record["op"] == "connect" && record["method"] == "sftp")
            .collect();
        if records.len() >= count || tokio::time::Instant::now() >= deadline {
            return records;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

mode_matrix_docker! {
    sftp_through_seal => |mode: Mode| async move { scenario(mode).await };
}

async fn scenario(mode: Mode) {
    let server = server().await;
    let instance = start(mode, Options::default(), &[]).await;
    let setup = &instance.setup;
    let ed25519_host = fixture!("host_ed25519.pub");

    // An Ed25519 key: download, list, upload, and the upload read back.
    let key = setup
        .seal(
            "key",
            fixture!("user_ed25519").as_bytes(),
            &server.policy(USER, &[ed25519_host], json!({ "ssh_key": {} })),
        )
        .await;
    let session = sftp(&instance, server.request("key", &key)).await;
    assert_eq!(
        session.read("files/report.csv").await.unwrap(),
        OPENSSH_REPORT.as_bytes()
    );
    let large = session.read("files/large.bin").await.unwrap();
    assert_eq!(large.len(), OPENSSH_LARGE_FILE);
    assert!(large.chunks(5).all(|chunk| b"seal\n".starts_with(chunk)));
    let mut names: Vec<String> = session
        .read_dir("files")
        .await
        .unwrap()
        .map(|entry| entry.file_name().to_string())
        .collect();
    names.sort();
    assert_eq!(names, ["large.bin", "report.csv"]);
    let upload = vec![9_u8; 1_500_000];
    session.write("files/upload.bin", &upload).await.unwrap();
    assert_eq!(session.read("files/upload.bin").await.unwrap(), upload);
    session.close().await.unwrap();
    drop(session);
    let sessions = records(&instance, 2).await;
    assert_eq!(sessions[0]["outcome"], "started");
    assert_eq!(sessions[1]["outcome"], "ok", "{sessions:?}");
    assert!(sessions[1]["bytes_out"].as_u64().unwrap() > OPENSSH_LARGE_FILE as u64);

    // An RSA key, signing with SHA-2, to a rule that pins only the RSA host key: the
    // server has to prove that one.
    let key = setup
        .seal(
            "key",
            fixture!("user_rsa").as_bytes(),
            &server.policy(USER, &[fixture!("host_rsa.pub")], json!({ "ssh_key": {} })),
        )
        .await;
    let session = sftp(&instance, server.request("key", &key)).await;
    assert_eq!(
        session.canonicalize(".").await.unwrap(),
        format!("/home/{USER}").as_str()
    );
    session.close().await.unwrap();

    // ECDSA keys and a password.
    for secret in [fixture!("user_p256"), fixture!("user_p384")] {
        let key = setup
            .seal(
                "key",
                secret.as_bytes(),
                &server.policy(USER, &[ed25519_host], json!({ "ssh_key": {} })),
            )
            .await;
        let session = sftp(&instance, server.request("key", &key)).await;
        assert!(session.try_exists("files/report.csv").await.unwrap());
    }
    let password = setup
        .seal(
            "password",
            PASSWORD.as_bytes(),
            &server.policy(USER, &[ed25519_host], json!({ "ssh_password": {} })),
        )
        .await;
    let session = sftp(&instance, server.request("password", &password)).await;
    assert!(session.try_exists("files/report.csv").await.unwrap());

    // What the server allows a user is its configuration's to limit: this one reads,
    // inside a chroot, and cannot write.
    let key = setup
        .seal(
            "key",
            fixture!("user_ed25519").as_bytes(),
            &server.policy(READER, &[ed25519_host], json!({ "ssh_key": {} })),
        )
        .await;
    let session = sftp(&instance, server.request("key", &key)).await;
    assert_eq!(session.canonicalize(".").await.unwrap(), "/");
    assert_eq!(
        session.read("/files/report.csv").await.unwrap(),
        OPENSSH_REPORT.as_bytes()
    );
    let refused = session.write("/files/new.csv", b"x").await.unwrap_err();
    assert_eq!(
        status(&refused),
        Some(StatusCode::PermissionDenied),
        "{refused:?}"
    );

    // Refusals come back with their codes, before any stream.
    let wrong_host = setup
        .seal(
            "password",
            PASSWORD.as_bytes(),
            &server.policy(
                USER,
                &[fixture!("user_ed25519.pub")],
                json!({ "ssh_password": {} }),
            ),
        )
        .await;
    let error = instance
        .client
        .connect_ssh(server.request("password", &wrong_host))
        .await
        .err()
        .unwrap();
    assert_eq!(error.code, ErrorCode::SshHostKey);
    let wrong_password = setup
        .seal(
            "password",
            b"SEALCANARY-not-the-password",
            &server.policy(USER, &[ed25519_host], json!({ "ssh_password": {} })),
        )
        .await;
    let error = instance
        .client
        .connect_ssh(server.request("password", &wrong_password))
        .await
        .err()
        .unwrap();
    assert_eq!(error.code, ErrorCode::SshAuthFailed);
    // A key the server does not know.
    let unknown = setup
        .seal(
            "key",
            fixture!("user_p256").as_bytes(),
            &server.policy(READER, &[ed25519_host], json!({ "ssh_key": {} })),
        )
        .await;
    let error = instance
        .client
        .connect_ssh(server.request("key", &unknown))
        .await
        .err()
        .unwrap();
    assert_eq!(error.code, ErrorCode::SshAuthFailed);
}
