//! What only the service does: callers, certificates, restarts, several instances,
//! limits, health and the CLI.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::io::Write as _;
use std::process::Command;
use std::time::Duration;

use seal_client::{ErrorCode, Mode, SealClient};
use seal_format::KeysetId;
use seal_testkit::pki::{Issued, TestPki};
use serde_json::json;
use support::*;

fn token_policy(provider: &MockProvider) -> seal_format::Policy {
    policy(&json!({ "rules": [plain_rule(provider, &bearer())] }))
}

async fn eventually<F, Fut>(within: Duration, mut condition: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let started = tokio::time::Instant::now();
    while !condition().await {
        assert!(
            started.elapsed() < within,
            "the condition did not hold within {within:?}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

// Callers.

#[tokio::test]
async fn acceptance_an_unknown_uid_is_refused() {
    let uid = nix::unistd::getuid().as_raw();
    let callers = format!(
        "[[callers]]\nname = \"someone-else\"\nunix_uid = {}\nkeysets = [\"*\"]\n",
        uid + 1
    );
    let options = Options {
        callers: Some(callers),
        ..Options::default()
    };
    let instance = start(Mode::Unix, options, &[]).await;
    let error = instance.client.info().await.err().unwrap();
    assert_eq!(error.code, ErrorCode::Transport);
}

#[tokio::test]
async fn a_certificate_from_another_ca_is_refused() {
    let instance = start(Mode::Mtls, Options::default(), &[]).await;
    let stranger = TestPki::new("someone else");
    let mut tls = client_tls(&instance.setup, &stranger.client("test-app"));
    tls.ca_pem = instance.setup.pki.ca_pem.clone();
    let address = instance
        .process
        .as_ref()
        .unwrap()
        .address
        .strip_prefix("tcp:")
        .unwrap()
        .to_owned();
    let client = seal_client::mtls(&[address], &tls).unwrap();
    assert_eq!(
        client.info().await.err().unwrap().code,
        ErrorCode::Transport
    );
}

#[tokio::test]
async fn a_caller_is_known_by_the_name_its_certificate_was_issued_for() {
    let callers = "[[callers]]\nname = \"app\"\ncert_san = \"spiffe://example.org/app\"\nkeysets = [\"acme\"]\n";
    let options = Options {
        callers: Some(callers.to_owned()),
        ..Options::default()
    };
    let instance = start(Mode::Mtls, options, &[]).await;
    let address = instance
        .process
        .as_ref()
        .unwrap()
        .address
        .strip_prefix("tcp:")
        .unwrap()
        .to_owned();
    let pki = &instance.setup.pki;
    let connect = |issued: &Issued| {
        seal_client::mtls(
            std::slice::from_ref(&address),
            &client_tls(&instance.setup, issued),
        )
        .unwrap()
    };
    let named = pki.client_with_names("whatever", &[], &["spiffe://example.org/app"]);
    assert_eq!(connect(&named).info().await.unwrap().mode, "mtls");
    // The same CA, a common name that spells the URI, and another URI.
    for other in [
        pki.client("spiffe://example.org/app"),
        pki.client_with_names("app", &[], &["spiffe://example.org/other"]),
    ] {
        assert_eq!(
            connect(&other).info().await.err().unwrap().code,
            ErrorCode::Transport
        );
    }
}

#[tokio::test]
async fn acceptance_a_certificate_with_an_unknown_subject_is_refused() {
    let instance = start(Mode::Mtls, Options::default(), &[]).await;
    let other = instance.setup.pki.client("not-listed");
    let address = instance
        .process
        .as_ref()
        .unwrap()
        .address
        .strip_prefix("tcp:")
        .unwrap()
        .to_owned();
    let client = seal_client::mtls(&[address], &client_tls(&instance.setup, &other)).unwrap();
    assert_eq!(
        client.info().await.err().unwrap().code,
        ErrorCode::Transport
    );
    assert_eq!(
        instance.client.info().await.unwrap().mode,
        "mtls",
        "the listed caller still works"
    );
}

#[tokio::test]
async fn a_caller_is_limited_to_its_keysets_and_admin_calls_need_admin() {
    let provider = MockProvider::plain().await;
    let uid = nix::unistd::getuid().as_raw();
    let callers = format!("[[callers]]\nname = \"app\"\nunix_uid = {uid}\nkeysets = [\"other\"]\n");
    let options = Options {
        callers: Some(callers),
        ..Options::default()
    };
    let instance = start(Mode::Unix, options, &[&provider]).await;
    let token = instance
        .setup
        .seal("token", b"SEALCANARY-token", &token_policy(&provider))
        .await;
    let error = instance
        .client
        .send(get(&url(&provider, "/quiet"), &[("token", &token)]))
        .await
        .err()
        .unwrap();
    assert_eq!(error.code, ErrorCode::CallerDenied);
    assert!(provider.received().is_empty());
    let webhook =
        seal_format::policy::builder::webhook_hmac(seal_format::policy::HmacHash::Sha256).unwrap();
    let verify = seal_client::VerifyRequest {
        keyset: keyset(),
        item: item(),
        field: field("secret"),
        value: instance
            .setup
            .seal("secret", b"SEALCANARY-signing", &webhook)
            .await
            .into(),
        message: bytes::Bytes::from_static(b"message"),
        mac: vec![0; 32],
    };
    let error = instance.client.verify(verify).await.err().unwrap();
    assert_eq!(error.code, ErrorCode::CallerDenied);
    let presign = seal_client::PresignRequest {
        keyset: keyset(),
        item: item(),
        sealed: std::collections::BTreeMap::from([(field("token"), token.clone().into())]),
        plain: std::collections::BTreeMap::new(),
        method: http::Method::GET,
        url: url(&provider, "/object"),
        expires_s: 60,
    };
    let error = instance.client.presign(presign).await.err().unwrap();
    assert_eq!(error.code, ErrorCode::CallerDenied);
    let keyset = KeysetId::new("other").unwrap();
    assert_eq!(
        instance
            .client
            .generate_keyset(&keyset)
            .await
            .err()
            .unwrap()
            .code,
        ErrorCode::CallerDenied
    );
    // The public keys of a keyset it may use are its to read, though not another's.
    assert_eq!(
        instance
            .client
            .public_keys(&keyset)
            .await
            .err()
            .unwrap()
            .code,
        ErrorCode::KeysetUnknown
    );
    assert_eq!(
        instance
            .client
            .public_keys(&support::keyset())
            .await
            .err()
            .unwrap()
            .code,
        ErrorCode::CallerDenied
    );
    assert_eq!(
        instance
            .client
            .destroy_keyset(&keyset)
            .await
            .err()
            .unwrap()
            .code,
        ErrorCode::CallerDenied
    );
    // What it tried is in the audit log, each attempt refused.
    let records = instance.setup.audit_records();
    let refused: Vec<(&str, &str)> = records
        .iter()
        .filter(|record| record["code"] != "KEYSET_UNKNOWN")
        .map(|record| {
            assert_eq!(record["outcome"], "refused");
            assert_eq!(record["code"], "CALLER_DENIED");
            assert_eq!(record["caller"], "app");
            (
                record["op"].as_str().unwrap(),
                record["keyset"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        refused,
        [
            ("send", "acme"),
            ("verify", "acme"),
            ("presign", "acme"),
            ("generate", "other"),
            ("public_keys", "acme"),
            ("destroy_keyset", "other"),
        ]
    );
}

/// A caller that lists its operations is held to them in the keysets it may use: one
/// that only checks webhooks can send nothing with what it is handed.
#[tokio::test]
async fn a_caller_is_limited_to_the_operations_it_lists() {
    let provider = MockProvider::plain().await;
    let uid = nix::unistd::getuid().as_raw();
    let callers = format!(
        "[[callers]]\nname = \"intake\"\nunix_uid = {uid}\nkeysets = [\"acme\"]\noperations = [\"verify\"]\n"
    );
    let options = Options {
        callers: Some(callers),
        ..Options::default()
    };
    let instance = start(Mode::Unix, options, &[&provider]).await;
    let token = instance
        .setup
        .seal("token", b"SEALCANARY-token", &token_policy(&provider))
        .await;
    let error = instance
        .client
        .send(get(&url(&provider, "/quiet"), &[("token", &token)]))
        .await
        .err()
        .unwrap();
    assert_eq!(error.code, ErrorCode::CallerDenied);
    assert!(provider.received().is_empty());
    let connect = seal_client::ConnectRequest {
        keyset: keyset(),
        item: item(),
        sealed: std::collections::BTreeMap::from([(field("token"), token.clone().into())]),
        plain: std::collections::BTreeMap::new(),
        host: "db.example.org".to_owned(),
        port: 5432,
    };
    let error = instance.client.connect_pg(connect).await.err().unwrap();
    assert_eq!(error.code, ErrorCode::CallerDenied);
    // An SSH session is a connection too.
    let ssh = seal_client::SshConnectRequest {
        keyset: keyset(),
        item: item(),
        sealed: std::collections::BTreeMap::from([(field("token"), token.clone().into())]),
        plain: std::collections::BTreeMap::new(),
        host: "sftp.example.org".to_owned(),
        port: 22,
        channel: seal_client::SshChannel::Sftp,
    };
    let error = instance.client.connect_ssh(ssh).await.err().unwrap();
    assert_eq!(error.code, ErrorCode::CallerDenied);
    let presign = seal_client::PresignRequest {
        keyset: keyset(),
        item: item(),
        sealed: std::collections::BTreeMap::from([(field("token"), token.into())]),
        plain: std::collections::BTreeMap::new(),
        method: http::Method::GET,
        url: url(&provider, "/object"),
        expires_s: 60,
    };
    let error = instance.client.presign(presign).await.err().unwrap();
    assert_eq!(error.code, ErrorCode::CallerDenied);
    let admit = seal_client::AdmitRequest {
        keyset: keyset(),
        item: item(),
        envelope: instance
            .setup
            .seal("intake", b"{}", &token_policy(&provider))
            .await,
        outputs: std::collections::BTreeMap::from([(
            field("token"),
            seal_client::AdmitOutput {
                policy: token_policy(&provider),
                optional: false,
            },
        )]),
    };
    let error = instance.client.admit(admit).await.err().unwrap();
    assert_eq!(error.code, ErrorCode::CallerDenied);

    // The call it lists is answered: a signature that is wrong is `false`, not refused.
    let webhook =
        seal_format::policy::builder::webhook_hmac(seal_format::policy::HmacHash::Sha256).unwrap();
    let verify = seal_client::VerifyRequest {
        keyset: keyset(),
        item: item(),
        field: field("secret"),
        value: instance
            .setup
            .seal("secret", b"SEALCANARY-signing", &webhook)
            .await
            .into(),
        message: bytes::Bytes::from_static(b"message"),
        mac: vec![0; 32],
    };
    assert!(!instance.client.verify(verify).await.unwrap());

    let records = instance.setup.audit_records();
    let refused: Vec<&str> = records
        .iter()
        .filter(|record| record["outcome"] == "refused")
        .map(|record| {
            assert_eq!(record["code"], "CALLER_DENIED");
            assert_eq!(record["caller"], "intake");
            assert_eq!(record["keyset"], "acme");
            record["op"].as_str().unwrap()
        })
        .collect();
    assert_eq!(refused, ["send", "connect", "connect", "presign", "admit"]);
}

/// An application needs no administrative rights to take in a secret: the public key of
/// a keyset it may use is its to read, and admitting is an operation like sending.
#[tokio::test]
async fn a_caller_that_is_not_an_admin_makes_an_offer_and_admits() {
    let provider = MockProvider::plain().await;
    let uid = nix::unistd::getuid().as_raw();
    let callers = format!("[[callers]]\nname = \"app\"\nunix_uid = {uid}\nkeysets = [\"acme\"]\n");
    let options = Options {
        callers: Some(callers),
        ..Options::default()
    };
    let instance = start(Mode::Unix, options, &[&provider]).await;
    let policy = token_policy(&provider);
    let token = field("token");

    let keys = instance.client.public_keys(&keyset()).await.unwrap();
    let key = keys.last().unwrap();
    let (kid, public) = instance.setup.current_key().await;
    assert_eq!(
        (key.kid.clone(), key.public.clone()),
        (kid.to_string(), public.to_base64url())
    );
    let record = instance.setup.audit_records().pop().unwrap();
    assert_eq!(
        (&record["op"], &record["caller"], &record["outcome"]),
        (&json!("public_keys"), &json!("app"), &json!("ok"))
    );
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let offer = seal_format::Offer::for_intake(
        seal_format::PublicKey::from_base64url(&key.public).unwrap(),
        seal_format::KeyId::new(key.kid.clone()).unwrap(),
        keyset(),
        item(),
        &std::collections::BTreeMap::from([(token.clone(), policy.clone())]),
        now + 60,
    )
    .unwrap();
    instance
        .setup
        .canaries
        .lock()
        .unwrap()
        .register(&seal_testkit::canary::Canary::from_value(
            "SEALCANARY-entered",
        ));
    let members = std::collections::BTreeMap::from([(
        token.clone(),
        seal_format::intake::Value::Text("SEALCANARY-entered"),
    )]);
    let envelope = offer.seal(&seal_format::intake::object(&members)).unwrap();

    let sealed = instance
        .client
        .admit(seal_client::AdmitRequest {
            keyset: keyset(),
            item: item(),
            envelope,
            outputs: std::collections::BTreeMap::from([(
                token.clone(),
                seal_client::AdmitOutput {
                    policy,
                    optional: false,
                },
            )]),
        })
        .await
        .unwrap();
    let (secret, _) = instance.setup.open("token", &sealed[&token]).await;
    assert_eq!(secret, b"SEALCANARY-entered");

    // It still makes no keys.
    let error = instance.client.rotate(&keyset()).await.err().unwrap();
    assert_eq!(error.code, ErrorCode::CallerDenied);
}

/// Making keysets and ending them are separate permissions: an admin caller cannot
/// destroy one, and a caller that can is held to the keysets it may use.
#[tokio::test]
async fn destroying_a_keyset_needs_its_own_permission_and_the_keyset() {
    let provider = MockProvider::plain().await;
    let instance = start(Mode::Unix, Options::default(), &[&provider]).await;
    let error = instance
        .client
        .destroy_keyset(&keyset())
        .await
        .err()
        .unwrap();
    assert_eq!(error.code, ErrorCode::CallerDenied);
    let record = instance.setup.audit_records().pop().unwrap();
    assert_eq!(
        (&record["op"], &record["keyset"], &record["code"]),
        (
            &json!("destroy_keyset"),
            &json!("acme"),
            &json!("CALLER_DENIED")
        )
    );
    // The keyset is as it was.
    let token = instance
        .setup
        .seal("token", b"SEALCANARY-token", &token_policy(&provider))
        .await;
    instance
        .client
        .send(get(&url(&provider, "/quiet"), &[("token", &token)]))
        .await
        .unwrap();

    let uid = nix::unistd::getuid().as_raw();
    let callers = format!(
        "[[callers]]\nname = \"offboarding\"\nunix_uid = {uid}\nkeysets = [\"acme\"]\nadmin = true\ndestroy_keysets = true\n"
    );
    let options = Options {
        callers: Some(callers),
        ..Options::default()
    };
    let instance = start(Mode::Unix, options, &[&provider]).await;
    let fresh = KeysetId::new("fresh").unwrap();
    instance.client.generate_keyset(&fresh).await.unwrap();
    let error = instance.client.destroy_keyset(&fresh).await.err().unwrap();
    assert_eq!(error.code, ErrorCode::CallerDenied);
    instance.client.public_keys(&fresh).await.unwrap();
}

#[tokio::test]
async fn a_destroyed_keyset_opens_nothing_and_the_call_is_recorded() {
    let provider = MockProvider::plain().await;
    let uid = nix::unistd::getuid().as_raw();
    let callers = format!(
        "[[callers]]\nname = \"offboarding\"\nunix_uid = {uid}\nkeysets = [\"*\"]\ndestroy_keysets = true\n"
    );
    let options = Options {
        callers: Some(callers),
        ..Options::default()
    };
    let instance = start(Mode::Unix, options, &[&provider]).await;
    let token = instance
        .setup
        .seal("token", b"SEALCANARY-token", &token_policy(&provider))
        .await;
    let send = || {
        instance
            .client
            .send(get(&url(&provider, "/quiet"), &[("token", &token)]))
    };
    send().await.unwrap();

    instance.client.destroy_keyset(&keyset()).await.unwrap();
    let record = instance.setup.audit_records().pop().unwrap();
    assert_eq!(
        (&record["op"], &record["keyset"], &record["outcome"]),
        (&json!("destroy_keyset"), &json!("acme"), &json!("ok"))
    );
    assert_eq!(record["caller"], "offboarding");

    assert_eq!(send().await.err().unwrap().code, ErrorCode::KeysetUnknown);
    assert_eq!(provider.received().len(), 1);
    assert_eq!(
        instance
            .client
            .destroy_keyset(&keyset())
            .await
            .err()
            .unwrap()
            .code,
        ErrorCode::KeysetUnknown
    );
}

#[tokio::test]
async fn the_client_fails_over_to_an_endpoint_that_answers() {
    let instance = start(Mode::Unix, Options::default(), &[]).await;
    let live = instance
        .process
        .as_ref()
        .unwrap()
        .address
        .strip_prefix("unix:")
        .unwrap()
        .to_owned();
    let dead = instance.setup.dir.path().join("nobody-listens.sock");
    let client = seal_client::unix(&[dead, live.into()]).unwrap();
    assert_eq!(client.info().await.unwrap().mode, "unix");
    // And keeps using the one that answered.
    assert_eq!(client.info().await.unwrap().mode, "unix");
    let nothing = seal_client::unix(&[instance.setup.dir.path().join("nothing.sock")]).unwrap();
    assert_eq!(
        nothing.info().await.err().unwrap().code,
        ErrorCode::Transport
    );
}

// Certificates.

#[tokio::test]
async fn certificates_reload_when_their_files_change() {
    let mut setup = Setup::new(None).await;
    // Start with a certificate for the wrong name, which the client refuses.
    let wrong = setup.pki.server(&["old.test"]);
    let (cert, key, ca) = write_tls(&setup, &wrong);
    let listen = format!(
        "[listen]\ntcp = \"127.0.0.1:0\"\ntls = {{ cert = {:?}, key = {:?}, client_ca = {:?} }}\nreload_interval = \"100ms\"\n",
        cert.display().to_string(),
        key.display().to_string(),
        ca.display().to_string()
    );
    let path = write_config(
        &setup,
        &setup.config_text(Mode::Mtls, &Options::default(), &listen),
    );
    let process = spawn(&path);
    let address = process.address.strip_prefix("tcp:").unwrap().to_owned();
    let client = seal_client::mtls(
        std::slice::from_ref(&address),
        &client_tls(&setup, &setup.client),
    )
    .unwrap();
    assert_eq!(
        client.info().await.err().unwrap().code,
        ErrorCode::Transport
    );

    let right = setup.pki.server(&[SERVER_NAME]);
    std::fs::write(&key, &right.key_pem).unwrap();
    std::fs::write(&cert, &right.cert_pem).unwrap();
    eventually(Duration::from_secs(10), || async {
        let client = seal_client::mtls(
            std::slice::from_ref(&address),
            &client_tls(&setup, &setup.client),
        )
        .unwrap();
        client.info().await.is_ok()
    })
    .await;
    setup.provider_cas.clear();
    // The log is read on another thread, so it can trail the reload a little.
    eventually(Duration::from_secs(10), || async {
        process
            .stderr
            .lock()
            .unwrap()
            .contains("reloaded the service's certificates")
    })
    .await;
}

// Restarts and several instances.

#[tokio::test]
async fn acceptance_a_restarted_instance_serves_the_same_values() {
    let provider = MockProvider::plain().await;
    let setup = Setup::new(None).await;
    let token = setup
        .seal("token", b"SEALCANARY-s3cret", &token_policy(&provider))
        .await;
    for _ in 0..2 {
        let (client, process) = connect(Mode::Unix, &Options::default(), &setup).await;
        let response = client
            .send(get(&url(&provider, "/quiet"), &[("token", &token)]))
            .await
            .unwrap();
        text(response).await;
        drop(client);
        drop(process);
    }
    let received = provider.received();
    assert_eq!(received.len(), 2);
    assert!(
        received
            .iter()
            .all(|request| request.header("authorization") == Some("Bearer SEALCANARY-s3cret"))
    );
}

fn fast_refresh() -> Options {
    Options {
        keys: "refresh_interval = \"1s\"\nmax_stale = \"3s\"\nmax_unwrap_age = \"20s\"\n"
            .to_owned(),
        ..Options::default()
    }
}

#[tokio::test]
async fn acceptance_a_rotation_and_a_deletion_on_one_instance_reach_another_within_max_stale() {
    let provider = MockProvider::plain().await;
    let shared = tempfile::tempdir().unwrap();
    let keys = shared.path().join("keys");
    let options = Options {
        keys_dir: Some(keys.clone()),
        ..fast_refresh()
    };
    let one = start(Mode::Unix, options.clone(), &[&provider]).await;
    let two = start(Mode::Unix, options, &[&provider]).await;

    // A value sealed to the first key, which instance two has loaded and is using.
    let old_token = one
        .setup
        .seal("token", b"SEALCANARY-old-token", &token_policy(&provider))
        .await;
    async fn send_with(
        instance: &Instance,
        url: &str,
        token: &seal_format::Envelope,
    ) -> Result<(), ErrorCode> {
        let response = instance
            .client
            .send(get(url, &[("token", token)]))
            .await
            .map_err(|error| error.code)?;
        text(response).await;
        Ok(())
    }
    let echo = url(&provider, "/quiet");
    send_with(&two, &echo, &old_token).await.unwrap();

    // Rotate on instance one.
    let rotated = one.client.rotate(&keyset()).await.unwrap();
    let new_token = one
        .setup
        .seal("token", b"SEALCANARY-new-token", &token_policy(&provider))
        .await;
    assert_eq!(new_token.kid().as_str(), rotated.kid);
    let response = two
        .client
        .send(get(&url(&provider, "/quiet"), &[("token", &new_token)]))
        .await
        .unwrap();
    text(response).await;

    // Delete the old key in the store: instance two, in constant use, stops opening it.
    let old_kid = old_token.kid().to_string();
    std::fs::remove_file(keys.join("acme").join(format!("{old_kid}.json"))).unwrap();
    let started = tokio::time::Instant::now();
    loop {
        match send_with(&two, &echo, &old_token).await {
            Ok(()) => {}
            Err(code) => {
                assert_eq!(code, ErrorCode::OpenFailed);
                break;
            }
        }
        assert!(
            started.elapsed() < Duration::from_secs(3) + Duration::from_secs(2),
            "not within max_stale"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

#[tokio::test]
async fn acceptance_reseal_round_trips_a_rotation() {
    let provider = MockProvider::plain().await;
    let instance = start(Mode::Unix, Options::default(), &[&provider]).await;
    let token = instance
        .setup
        .seal("token", b"SEALCANARY-s3cret", &token_policy(&provider))
        .await;
    let rotated = instance.client.rotate(&keyset()).await.unwrap();

    let input = instance.setup.dir.path().join("values.jsonl");
    let output = instance.setup.dir.path().join("resealed.jsonl");
    let line = json!({ "item": item().as_str(), "field": "token", "envelope": token });
    std::fs::File::create(&input)
        .unwrap()
        .write_all(format!("{line}\n").as_bytes())
        .unwrap();
    let config = write_config(
        &instance.setup,
        &instance.setup.config_text(
            Mode::Unix,
            &Options::default(),
            "[listen]\nunix = \"/unused\"\n",
        ),
    );
    let result = Command::new(env!("CARGO_BIN_EXE_seal"))
        .args(["reseal", "--keyset", "acme", "--config"])
        .arg(&config)
        .arg("--in")
        .arg(&input)
        .arg("--out")
        .arg(&output)
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains("resealed 1 values"));

    let resealed: serde_json::Value =
        serde_json::from_str(std::fs::read_to_string(&output).unwrap().trim()).unwrap();
    let envelope =
        seal_format::Envelope::from_json(resealed["envelope"].to_string().as_bytes()).unwrap();
    assert_eq!(envelope.kid().as_str(), rotated.kid);
    assert!(
        !std::fs::read_to_string(&output)
            .unwrap()
            .contains("SEALCANARY-s3cret")
    );
    let response = instance
        .client
        .send(get(&url(&provider, "/quiet"), &[("token", &envelope)]))
        .await
        .unwrap();
    text(response).await;
    assert_eq!(
        provider.received()[0].header("authorization"),
        Some("Bearer SEALCANARY-s3cret")
    );

    // Running it again changes nothing, and it never overwrites its output.
    let again = Command::new(env!("CARGO_BIN_EXE_seal"))
        .args(["reseal", "--keyset", "acme", "--config"])
        .arg(&config)
        .arg("--in")
        .arg(&output)
        .arg("--out")
        .arg(&output)
        .output()
        .unwrap();
    assert!(!again.status.success());
}

/// Runs `seal reseal` over these lines, and returns whether it succeeded, what it
/// printed and the lines it wrote.
fn run_reseal(
    setup: &Setup,
    name: &str,
    lines: &[serde_json::Value],
    extra: &[&str],
) -> (bool, String, Vec<serde_json::Value>) {
    let input = setup.dir.path().join(format!("{name}.in.jsonl"));
    let output = setup.dir.path().join(format!("{name}.out.jsonl"));
    let text: String = lines.iter().map(|line| format!("{line}\n")).collect();
    std::fs::write(&input, text).unwrap();
    let config = write_config(
        setup,
        &setup.config_text(
            Mode::Unix,
            &Options::default(),
            "[listen]\nunix = \"/unused\"\n",
        ),
    );
    let result = Command::new(env!("CARGO_BIN_EXE_seal"))
        .args(["reseal", "--keyset", "acme", "--config"])
        .arg(&config)
        .arg("--in")
        .arg(&input)
        .arg("--out")
        .arg(&output)
        .args(extra)
        .output()
        .unwrap();
    let printed = format!(
        "{}{}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    let written = std::fs::read_to_string(&output)
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    (result.status.success(), printed, written)
}

/// A provider moves, or an integration changes how it authenticates: whoever runs seal
/// can give stored values a new policy without anyone entering the secrets again. The
/// application cannot, since only seal's host can open them.
#[tokio::test]
async fn reseal_gives_a_value_a_new_policy_only_when_told_to() {
    let provider = MockProvider::plain().await;
    let instance = start(Mode::Unix, Options::default(), &[&provider]).await;
    let setup = &instance.setup;
    let token = setup
        .seal("token", b"SEALCANARY-s3cret", &token_policy(&provider))
        .await;
    let kept = setup
        .seal("kept", b"SEALCANARY-kept", &token_policy(&provider))
        .await;
    let api_key = json!({ "rules": [plain_rule(
        &provider,
        &json!({ "header": { "name": "X-Api-Key", "format": "{}" } }),
    )] });
    let line = |field: &str, envelope: &seal_format::Envelope| json!({ "item": item().as_str(), "field": field, "envelope": envelope });
    let mut moved = line("token", &token);
    moved["policy"] = api_key.clone();
    let lines = [moved.clone(), line("kept", &kept)];

    // Not without the flag, whatever the input says.
    let (ok, printed, _) = run_reseal(setup, "unflagged", &lines, &[]);
    assert!(!ok);
    assert!(
        printed.contains("line 1") && printed.contains("--rewrite-policies"),
        "{printed}"
    );
    assert!(!printed.contains("SEALCANARY"));

    let (ok, printed, written) = run_reseal(setup, "flagged", &lines, &["--rewrite-policies"]);
    assert!(ok, "{printed}");
    assert!(
        printed.contains("resealed 1 values, 1 with a new policy"),
        "{printed}"
    );
    assert_eq!(written.len(), 2);
    assert!(
        written[0].get("policy").is_none(),
        "the output is only values"
    );
    assert_eq!(
        written[1],
        line("kept", &kept),
        "a value with nothing to change is kept"
    );
    assert!(
        !serde_json::to_string(&written)
            .unwrap()
            .contains("SEALCANARY")
    );

    let envelope =
        seal_format::Envelope::from_json(written[0]["envelope"].to_string().as_bytes()).unwrap();
    let response = instance
        .client
        .send(get(&url(&provider, "/quiet"), &[("token", &envelope)]))
        .await
        .unwrap();
    text(response).await;
    let received = &provider.received()[0];
    assert_eq!(received.header("x-api-key"), Some("SEALCANARY-s3cret"));
    assert_eq!(received.header("authorization"), None);

    // Naming the policy a value already has changes nothing.
    let mut same = line("token", &envelope);
    same["policy"] = api_key.clone();
    let (ok, printed, written) = run_reseal(setup, "same", &[same], &["--rewrite-policies"]);
    assert!(
        ok && printed.contains("resealed 0 values, 0 with a new policy"),
        "{printed}"
    );
    assert_eq!(written[0], line("token", &envelope));

    // A new policy must be valid, and cannot make a value shared.
    let mut invalid = moved.clone();
    invalid["policy"]["rules"][0]["inject"] =
        json!({ "header": { "name": "Host", "format": "{}" } });
    let mut shared = moved;
    shared["policy"]["shared"] = json!(true);
    // An intake envelope is admitted, not stored: it gets no policy here, and no value
    // is made one.
    let outputs = std::collections::BTreeMap::from([(field("token"), token_policy(&provider))]);
    let intake = seal_format::Policy::for_intake(&outputs, u64::MAX).unwrap();
    let mut from_intake = line(
        "intake",
        &setup
            .seal("intake", b"{\"token\":\"SEALCANARY-entered\"}", &intake)
            .await,
    );
    from_intake["policy"] = api_key.clone();
    let mut to_intake = line("token", &envelope);
    to_intake["policy"] = serde_json::to_value(&intake).unwrap();
    for (name, line, reason) in [
        ("invalid", invalid, "its new policy is not valid"),
        ("shared", shared, "cannot change whether a value is shared"),
        ("from-intake", from_intake, "is an intake envelope"),
        ("to-intake", to_intake, "cannot be made an intake envelope"),
    ] {
        let (ok, printed, written) = run_reseal(setup, name, &[line], &["--rewrite-policies"]);
        assert!(!ok && printed.contains(reason), "{printed}");
        assert!(written.is_empty());
    }
}

// Limits.

#[tokio::test]
async fn the_rate_per_caller_is_enforced() {
    let provider = MockProvider::plain().await;
    let options = Options {
        limits: "rate_per_caller = \"2/m\"\n".to_owned(),
        ..Options::default()
    };
    let instance = start(Mode::Unix, options, &[&provider]).await;
    let token = instance
        .setup
        .seal("token", b"SEALCANARY-token", &token_policy(&provider))
        .await;
    for _ in 0..2 {
        text(
            instance
                .client
                .send(get(&url(&provider, "/quiet"), &[("token", &token)]))
                .await
                .unwrap(),
        )
        .await;
    }
    let error = instance
        .client
        .send(get(&url(&provider, "/quiet"), &[("token", &token)]))
        .await
        .err()
        .unwrap();
    assert_eq!(error.code, ErrorCode::LimitExceeded);
    assert!(error.code.is_retryable());
    assert_eq!(provider.received().len(), 2);
}

#[tokio::test]
async fn concurrent_streams_are_limited() {
    let provider = MockProvider::plain().await;
    let options = Options {
        limits: "max_concurrent_streams = 1\n".to_owned(),
        ..Options::default()
    };
    let instance = start(Mode::Unix, options, &[&provider]).await;
    let token = instance
        .setup
        .seal("token", b"SEALCANARY-token", &token_policy(&provider))
        .await;
    let holding = instance
        .client
        .send(get(&url(&provider, "/stall"), &[("token", &token)]))
        .await
        .unwrap();
    let error = instance
        .client
        .send(get(&url(&provider, "/quiet"), &[("token", &token)]))
        .await
        .err()
        .unwrap();
    assert_eq!(error.code, ErrorCode::LimitExceeded);
    drop(holding);
    eventually(Duration::from_secs(5), || async {
        instance
            .client
            .send(get(&url(&provider, "/quiet"), &[("token", &token)]))
            .await
            .is_ok()
    })
    .await;
}

// Health, metrics and startup.

#[tokio::test]
async fn health_metrics_and_readiness_are_served() {
    let provider = MockProvider::plain().await;
    let options = Options {
        metrics: true,
        ..Options::default()
    };
    let instance = start(Mode::Unix, options, &[&provider]).await;
    let token = instance
        .setup
        .seal("token", b"SEALCANARY-token", &token_policy(&provider))
        .await;
    text(
        instance
            .client
            .send(get(&url(&provider, "/quiet"), &[("token", &token)]))
            .await
            .unwrap(),
    )
    .await;

    let logs = instance.logs();
    let address = logs
        .lines()
        .find(|line| line.contains("serving metrics"))
        .and_then(|line| line.split("address=").nth(1))
        .map(|rest| rest.split_whitespace().next().unwrap().to_owned())
        .unwrap();
    let fetch = |path: &str| {
        let output = Command::new("curl")
            .args(["-s", "-o", "-", "-w", "\n%{http_code}"])
            .arg(format!("http://{address}{path}"))
            .output()
            .unwrap();
        String::from_utf8(output.stdout).unwrap()
    };
    assert!(fetch("/healthz").ends_with("200"));
    assert!(fetch("/readyz").ends_with("200"));
    let metrics = fetch("/metrics");
    assert!(metrics.ends_with("200"));
    assert!(metrics.contains("seal_keyring"), "{metrics}");
    assert!(
        metrics.contains("seal_keyring_unwrap_seconds{quantile=\"0.99\"}"),
        "{metrics}"
    );
    assert!(
        metrics.contains("seal_keyring_unwrap_seconds_count "),
        "{metrics}"
    );
    assert!(!metrics.contains("acme"), "metrics carry no keyset names");

    // CLI help subcommand exits 0 and bad arguments exit 2 (matching clap).
    let help = Command::new(env!("CARGO_BIN_EXE_seal"))
        .args(["help", "reseal"])
        .output()
        .unwrap();
    assert!(help.status.success());
    assert!(
        String::from_utf8(help.stdout)
            .unwrap()
            .contains("--rewrite-policies")
    );
    let bad = Command::new(env!("CARGO_BIN_EXE_seal"))
        .args(["serve", "--unknown-flag"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
}

#[test]
fn startup_refuses_a_memory_ceiling_over_the_budget_and_check_config_explains() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let setup = runtime.block_on(Setup::new(None));
    let options = Options {
        limits: "memory_budget = \"64MiB\"\n".to_owned(),
        ..Options::default()
    };
    let config = write_config(
        &setup,
        &setup.config_text(
            Mode::Unix,
            &options,
            "[listen]\nunix = \"/tmp/unused.sock\"\n",
        ),
    );

    let check = Command::new(env!("CARGO_BIN_EXE_seal"))
        .args(["check-config", "--config"])
        .arg(&config)
        .output()
        .unwrap();
    assert!(!check.status.success());
    let printed = String::from_utf8_lossy(&check.stdout);
    assert!(
        printed.contains("streams") && printed.contains("over the budget"),
        "{printed}"
    );

    let serve = Command::new(env!("CARGO_BIN_EXE_seal"))
        .args(["serve", "--config"])
        .arg(&config)
        .output()
        .unwrap();
    assert!(!serve.status.success());
    assert!(String::from_utf8_lossy(&serve.stderr).contains("memory ceiling"));

    let good = write_config(
        &setup,
        &setup.config_text(
            Mode::Unix,
            &Options::default(),
            "[listen]\nunix = \"/tmp/unused.sock\"\n",
        ),
    );
    let check = Command::new(env!("CARGO_BIN_EXE_seal"))
        .args(["check-config", "--config"])
        .arg(&good)
        .output()
        .unwrap();
    assert!(
        check.status.success(),
        "{}",
        String::from_utf8_lossy(&check.stdout)
    );
}

#[cfg(unix)]
#[test]
fn a_configuration_others_can_write_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let setup = runtime.block_on(Setup::new(None));
    let config = write_config(
        &setup,
        &setup.config_text(
            Mode::Unix,
            &Options::default(),
            "[listen]\nunix = \"/tmp/x.sock\"\n",
        ),
    );
    std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o666)).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_seal"))
        .args(["check-config", "--config"])
        .arg(&config)
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("writable by its group or others"));
}

#[test]
fn rewrap_moves_the_keys_to_a_new_wrapping_key_in_place() {
    use seal_keys::{DirKeySource, FileKeyWrap, Keyring, KeyringConfig, Keys};
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let setup = runtime.block_on(Setup::new(None));
    let config_text = setup.config_text(
        Mode::Unix,
        &Options::default(),
        "[listen]\nunix = \"/tmp/x.sock\"\n",
    );
    let run = |args: &[&std::ffi::OsStr]| {
        Command::new(env!("CARGO_BIN_EXE_seal"))
            .args(args)
            .output()
            .unwrap()
    };
    let new_kek = setup.dir.path().join("kek-2");
    assert!(
        run(&[
            "keygen".as_ref(),
            "--wrapping-key".as_ref(),
            new_kek.as_ref()
        ])
        .status
        .success()
    );
    let rewrap = |config: &std::path::Path, more: &[&str]| {
        let mut args: Vec<&std::ffi::OsStr> =
            vec!["rewrap".as_ref(), "--config".as_ref(), config.as_ref()];
        args.extend(more.iter().map(AsRef::<std::ffi::OsStr>::as_ref));
        run(&args)
    };
    let current = |kek: &std::path::Path| {
        let _guard = runtime.enter();
        let keyring = Keyring::new(
            std::sync::Arc::new(DirKeySource::new(&setup.keys_dir, 16)),
            std::sync::Arc::new(FileKeyWrap::from_file(kek).unwrap()),
            KeyringConfig::default(),
        )
        .unwrap();
        runtime.block_on(keyring.current_public_key(&keyset()))
    };
    let before = current(&setup.kek).unwrap();
    let kek = format!("wrap = {{ file = {:?} }}", setup.kek);
    assert!(config_text.contains(&kek));

    // With the new wrapping key alone, the keys cannot be read, and nothing is changed.
    let only_new = write_config(
        &setup,
        &config_text.replace(&kek, &format!("wrap = {{ file = {new_kek:?} }}")),
    );
    let refused = rewrap(&only_new, &[]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("not configured"));
    assert_eq!(current(&setup.kek).unwrap(), before);

    // The new one current, and the old one still unwrapping.
    let both = write_config(
        &setup,
        &config_text.replace(
            &kek,
            &format!(
                "wrap = {{ file = {new_kek:?} }}\nunwrap_also = [{{ file = {:?} }}]",
                setup.kek
            ),
        ),
    );
    let dry = rewrap(&both, &["--dry-run"]);
    assert!(
        dry.status.success(),
        "{}",
        String::from_utf8_lossy(&dry.stderr)
    );
    assert!(String::from_utf8_lossy(&dry.stdout).contains("would re-wrap 2 keys and leave 0"));
    assert_eq!(
        current(&setup.kek).unwrap(),
        before,
        "a dry run changes nothing"
    );

    let done = rewrap(&both, &[]);
    assert!(
        done.status.success(),
        "{}",
        String::from_utf8_lossy(&done.stderr)
    );
    assert!(String::from_utf8_lossy(&done.stdout).contains("re-wrapped 2 keys and left 0"));

    // The new wrapping key gives the keys the old one gave, and the old one no longer
    // does, so it can be taken out of the configuration.
    assert_eq!(current(&new_kek).unwrap(), before);
    assert!(current(&setup.kek).is_err());
    let again = rewrap(&only_new, &[]);
    assert!(
        again.status.success(),
        "{}",
        String::from_utf8_lossy(&again.stderr)
    );
    assert!(String::from_utf8_lossy(&again.stdout).contains("re-wrapped 0 keys and left 2"));

    // The same wrapping key cannot be named twice.
    let twice = write_config(
        &setup,
        &config_text.replace(
            &kek,
            &format!("{kek}\nunwrap_also = [{{ file = {:?} }}]", setup.kek),
        ),
    );
    let refused = rewrap(&twice, &[]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("twice"));
}

#[cfg(unix)]
#[test]
fn rewrap_moves_the_keys_to_a_kms_and_seal_then_wraps_with_it() {
    use std::os::unix::fs::PermissionsExt;

    use seal_keys::{
        DirKeySource, FileKeyWrap, KeyWrap, Keyring, KeyringConfig, Keys, OvhKmsAuth, OvhKmsConfig,
        OvhKmsWrap,
    };
    use seal_testkit::mock_kms::serve_ovh;
    use seal_testkit::mock_provider::{Alpn, MockProvider};
    use seal_testkit::pki::TestPki;

    const OKMS: &str = "11111111-2222-3333-4444-555555555555";
    const KEY: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";
    const TOKEN: &str = "a-personal-access-token";

    let runtime = tokio::runtime::Runtime::new().unwrap();
    let setup = runtime.block_on(Setup::new(None));
    let kms_pki = TestPki::new("KMS CA");
    let kms = runtime.block_on(MockProvider::tls_with(
        &kms_pki,
        Alpn::Http1,
        &["localhost"],
        None,
    ));
    serve_ovh(&kms, OKMS, KEY, Some(TOKEN));
    let endpoint = format!("https://localhost:{}", kms.port());

    let ca = setup.dir.path().join("kms-ca.crt");
    std::fs::write(&ca, &kms_pki.ca_pem).unwrap();
    let token = setup.dir.path().join("kms-token");
    std::fs::write(&token, format!("{TOKEN}\n")).unwrap();
    let new_wrap = format!(
        "{{ ovh_kms = {{ endpoint = {endpoint:?}, okms_id = {OKMS:?}, key_id = {KEY:?}, \
         token_file = {token:?}, ca = {ca:?} }} }}"
    );

    let config_text = setup.config_text(
        Mode::Unix,
        &Options::default(),
        "[listen]\nunix = \"/tmp/x.sock\"\n",
    );
    // The KMS is current, and the wrapping key file still unwraps.
    let kek = format!("wrap = {{ file = {:?} }}", setup.kek);
    assert!(config_text.contains(&kek));
    let config = write_config(
        &setup,
        &config_text.replace(
            &kek,
            &format!(
                "wrap = {new_wrap}\nunwrap_also = [{{ file = {:?} }}]",
                setup.kek
            ),
        ),
    );
    let run = |args: &[&std::ffi::OsStr]| {
        Command::new(env!("CARGO_BIN_EXE_seal"))
            .args(args)
            .output()
            .unwrap()
    };
    let rewrap = || run(&["rewrap".as_ref(), "--config".as_ref(), config.as_ref()]);

    // A token that others can read is not used, and nothing is sent to the KMS.
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o644)).unwrap();
    let refused = rewrap();
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("accessible to its group or others"));
    assert!(kms.received().is_empty());
    std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();

    let file_wrap = || -> std::sync::Arc<dyn KeyWrap> {
        std::sync::Arc::new(FileKeyWrap::from_file(&setup.kek).unwrap())
    };
    let current = |wrap: std::sync::Arc<dyn KeyWrap>, name: &str| {
        let _guard = runtime.enter();
        let keyring = Keyring::new(
            std::sync::Arc::new(DirKeySource::new(&setup.keys_dir, 16)),
            wrap,
            KeyringConfig::default(),
        )
        .unwrap();
        runtime.block_on(keyring.current_public_key(&name.parse().unwrap()))
    };
    let before = current(file_wrap(), "acme").unwrap();

    let done = rewrap();
    assert!(
        done.status.success(),
        "{}",
        String::from_utf8_lossy(&done.stderr)
    );
    assert!(String::from_utf8_lossy(&done.stdout).contains("re-wrapped 2 keys"));
    // Each key is wrapped by the KMS, and unwrapped by it again to see that it opens.
    assert_eq!(kms.received().len(), 4);

    // The KMS gives the keys the wrapping key file gave, and the file no longer does.
    let kms_wrap = || -> std::sync::Arc<dyn KeyWrap> {
        std::sync::Arc::new(
            OvhKmsWrap::new(&OvhKmsConfig {
                endpoint: endpoint.clone(),
                okms_id: OKMS.to_owned(),
                key_id: KEY.to_owned(),
                auth: OvhKmsAuth::Token(TOKEN.to_owned().into()),
                ca_pem: Some(kms_pki.ca_pem.clone()),
                timeout: std::time::Duration::from_secs(5),
            })
            .unwrap(),
        )
    };
    assert_eq!(current(kms_wrap(), "acme").unwrap(), before);
    assert!(current(file_wrap(), "acme").is_err());

    // Configured with the KMS alone, seal wraps a new keyset's key with it.
    let with_kms = write_config(
        &setup,
        &config_text.replace(&kek, &format!("wrap = {new_wrap}")),
    );
    let made = run(&[
        "keygen".as_ref(),
        "--config".as_ref(),
        with_kms.as_ref(),
        "--keyset".as_ref(),
        "fresh".as_ref(),
    ]);
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    assert!(current(kms_wrap(), "fresh").is_ok());
    let stored = std::fs::read_dir(setup.keys_dir.join("fresh"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let stored = std::fs::read_to_string(stored.path()).unwrap();
    assert!(
        stored.contains(&format!("ovh-kms:{OKMS}/{KEY}")),
        "{stored}"
    );
}

#[cfg(all(unix, feature = "aws-kms"))]
#[test]
fn seal_configured_with_aws_kms_wraps_and_re_wraps_with_it() {
    use std::os::unix::fs::PermissionsExt;

    use seal_testkit::mock_kms::serve_aws;
    use seal_testkit::mock_provider::{Alpn, MockProvider};
    use seal_testkit::pki::TestPki;

    const ARN: &str =
        "arn:aws:kms:eu-central-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab";

    let runtime = tokio::runtime::Runtime::new().unwrap();
    let setup = runtime.block_on(Setup::new(None));
    let kms_pki = TestPki::new("KMS CA");
    let kms = runtime.block_on(MockProvider::tls_with(
        &kms_pki,
        Alpn::Http1,
        &["localhost"],
        None,
    ));
    serve_aws(&kms, ARN, "AKIAIOSFODNN7EXAMPLE");

    let ca = setup.dir.path().join("kms-ca.crt");
    std::fs::write(&ca, &kms_pki.ca_pem).unwrap();
    let credentials = setup.dir.path().join("aws-credentials");
    std::fs::write(
        &credentials,
        "[seal]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = a-secret\n",
    )
    .unwrap();
    std::fs::set_permissions(&credentials, std::fs::Permissions::from_mode(0o600)).unwrap();
    let new_wrap = format!(
        "{{ aws_kms = {{ key_arn = {ARN:?}, credentials_file = {credentials:?}, profile = \"seal\", \
         endpoint = \"https://localhost:{}\", ca = {ca:?} }} }}",
        kms.port()
    );

    let config_text = setup.config_text(
        Mode::Unix,
        &Options::default(),
        "[listen]\nunix = \"/tmp/x.sock\"\n",
    );
    // The KMS is current, and the wrapping key file still unwraps.
    let kek = format!("wrap = {{ file = {:?} }}", setup.kek);
    assert!(config_text.contains(&kek));
    let config = write_config(
        &setup,
        &config_text.replace(
            &kek,
            &format!(
                "wrap = {new_wrap}\nunwrap_also = [{{ file = {:?} }}]",
                setup.kek
            ),
        ),
    );
    let run = |args: &[&std::ffi::OsStr]| {
        Command::new(env!("CARGO_BIN_EXE_seal"))
            .args(args)
            .output()
            .unwrap()
    };
    let done = run(&["rewrap".as_ref(), "--config".as_ref(), config.as_ref()]);
    assert!(
        done.status.success(),
        "{}",
        String::from_utf8_lossy(&done.stderr)
    );
    // Each key is wrapped by the KMS, and unwrapped by it again to see that it opens.
    assert_eq!(kms.received().len(), 4);

    // Configured with the KMS alone, seal reads the re-wrapped keys and wraps new ones.
    let with_kms = write_config(
        &setup,
        &config_text.replace(&kek, &format!("wrap = {new_wrap}")),
    );
    let made = run(&[
        "keygen".as_ref(),
        "--config".as_ref(),
        with_kms.as_ref(),
        "--keyset".as_ref(),
        "fresh".as_ref(),
    ]);
    assert!(
        made.status.success(),
        "{}",
        String::from_utf8_lossy(&made.stderr)
    );
    let stored = std::fs::read_dir(setup.keys_dir.join("fresh"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap();
    let stored = std::fs::read_to_string(stored.path()).unwrap();
    assert!(stored.contains(&format!("aws-kms:{ARN}")), "{stored}");

    // Back to the wrapping key file, with the KMS unwrapping each key.
    let back = write_config(
        &setup,
        &config_text.replace(&kek, &format!("{kek}\nunwrap_also = [{new_wrap}]")),
    );
    let before = kms.received().len();
    let returned = run(&["rewrap".as_ref(), "--config".as_ref(), back.as_ref()]);
    assert!(
        returned.status.success(),
        "{}",
        String::from_utf8_lossy(&returned.stderr)
    );
    assert!(String::from_utf8_lossy(&returned.stdout).contains("re-wrapped 3 keys"));
    assert_eq!(kms.received().len(), before + 3);
}

/// A configuration that wraps with AWS KMS and names no credentials file, and an empty
/// key directory for it.
#[cfg(feature = "aws-kms")]
fn aws_kms_config_without_credentials(setup: &Setup, wrap: &str, keys: &str) -> std::path::PathBuf {
    let config_text = setup.config_text(
        Mode::Unix,
        &Options::default(),
        "[listen]\nunix = \"/tmp/x.sock\"\n",
    );
    let empty = setup.dir.path().join(keys);
    std::fs::create_dir(&empty).unwrap();
    let kek = format!("wrap = {{ file = {:?} }}", setup.kek);
    let source = format!("source = {{ dir = {:?} }}", setup.keys_dir);
    write_config(
        setup,
        &config_text
            .replace(&kek, &format!("wrap = {wrap}"))
            .replace(&source, &format!("source = {{ dir = {empty:?} }}")),
    )
}

#[cfg(feature = "aws-kms")]
#[test]
fn seal_with_aws_kms_and_no_credentials_file_uses_what_the_sdk_finds() {
    use seal_testkit::mock_kms::{
        aws_role_credentials, serve_aws, serve_aws_container_credentials,
        serve_aws_instance_metadata,
    };
    use seal_testkit::mock_provider::{Alpn, MockProvider};
    use seal_testkit::pki::TestPki;

    const ARN: &str =
        "arn:aws:kms:eu-central-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab";
    const KEY_ID: &str = "ASIAROLEEXAMPLE";

    let runtime = tokio::runtime::Runtime::new().unwrap();
    let setup = runtime.block_on(Setup::new(None));
    let kms_pki = TestPki::new("KMS CA");
    let kms = runtime.block_on(MockProvider::tls_with(
        &kms_pki,
        Alpn::Http1,
        &["localhost"],
        None,
    ));
    serve_aws(&kms, ARN, KEY_ID);
    let role = std::sync::Arc::new(std::sync::Mutex::new(aws_role_credentials(
        KEY_ID,
        Duration::from_secs(3600),
    )));
    // The task's role, as ECS gives it to a container.
    let container = runtime.block_on(MockProvider::plain());
    serve_aws_container_credentials(&container, "/v2/credentials/task", Some("a-token"), &role);
    // The instance profile's role, as EC2 gives it to an instance.
    let metadata = runtime.block_on(MockProvider::plain());
    serve_aws_instance_metadata(&metadata, Some("seal-role"), &role);

    let ca = setup.dir.path().join("kms-ca.crt");
    std::fs::write(&ca, &kms_pki.ca_pem).unwrap();
    let wrap = format!(
        "{{ aws_kms = {{ key_arn = {ARN:?}, endpoint = \"https://localhost:{}\", ca = {ca:?} }} }}",
        kms.port()
    );
    let config = aws_kms_config_without_credentials(&setup, &wrap, "keys-found");
    // Nothing of the machine's own AWS settings reaches seal: no variables, no `~/.aws`.
    let home = setup.dir.path().join("home");
    std::fs::create_dir(&home).unwrap();
    let keygen = |keyset: &str, variables: &[(&str, String)]| {
        Command::new(env!("CARGO_BIN_EXE_seal"))
            .args(["keygen", "--keyset", keyset, "--config"])
            .arg(&config)
            .env_clear()
            .env("HOME", &home)
            .envs(
                variables
                    .iter()
                    .map(|(name, value)| (*name, value.as_str())),
            )
            .output()
            .unwrap()
    };
    let token = format!("session-of-{KEY_ID}");

    let from_environment = keygen(
        "environment",
        &[
            ("AWS_ACCESS_KEY_ID", KEY_ID.to_owned()),
            ("AWS_SECRET_ACCESS_KEY", "a-secret".to_owned()),
            ("AWS_SESSION_TOKEN", "an-environment-token".to_owned()),
            // The KMS is the configured one, whatever the environment says.
            ("AWS_ENDPOINT_URL", "https://127.0.0.1:1".to_owned()),
            ("AWS_ENDPOINT_URL_KMS", "https://127.0.0.1:1".to_owned()),
            ("AWS_REGION", "us-west-2".to_owned()),
        ],
    );
    assert!(
        from_environment.status.success(),
        "{}",
        String::from_utf8_lossy(&from_environment.stderr)
    );
    let sent = kms.received();
    assert_eq!(sent.len(), 1);
    assert_eq!(
        sent[0].header("x-amz-security-token"),
        Some("an-environment-token")
    );

    let from_container = keygen(
        "container",
        &[
            (
                "AWS_CONTAINER_CREDENTIALS_FULL_URI",
                format!("http://{}/v2/credentials/task", container.address()),
            ),
            ("AWS_CONTAINER_AUTHORIZATION_TOKEN", "a-token".to_owned()),
        ],
    );
    assert!(
        from_container.status.success(),
        "{}",
        String::from_utf8_lossy(&from_container.stderr)
    );
    assert_eq!(container.received().len(), 1);
    let sent = kms.received();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[1].header("x-amz-security-token"), Some(token.as_str()));

    let from_metadata = keygen(
        "metadata",
        &[(
            "AWS_EC2_METADATA_SERVICE_ENDPOINT",
            format!("http://{}", metadata.address()),
        )],
    );
    assert!(
        from_metadata.status.success(),
        "{}",
        String::from_utf8_lossy(&from_metadata.stderr)
    );
    // Version 2: a session is asked for first.
    let asked = metadata.received();
    assert_eq!(
        (asked[0].method.as_str(), asked[0].uri.as_str()),
        ("PUT", "/latest/api/token")
    );
    assert!(
        asked
            .iter()
            .any(|request| request.uri.ends_with("/seal-role"))
    );
    let sent = kms.received();
    assert_eq!(sent.len(), 3);
    assert_eq!(sent[2].header("x-amz-security-token"), Some(token.as_str()));

    // An answer that is not credentials is not printed, though it may hold some.
    *role.lock().unwrap() = serde_json::json!({
        "AccessKeyId": KEY_ID,
        "SecretAccessKey": "a-canary-secret-access-key",
        "Token": 7,
    });
    let malformed = keygen(
        "malformed",
        &[
            (
                "AWS_CONTAINER_CREDENTIALS_FULL_URI",
                format!("http://{}/v2/credentials/task", container.address()),
            ),
            ("AWS_CONTAINER_AUTHORIZATION_TOKEN", "a-token".to_owned()),
            ("AWS_EC2_METADATA_DISABLED", "true".to_owned()),
        ],
    );
    assert!(!malformed.status.success());
    let logged = String::from_utf8_lossy(&malformed.stderr);
    assert!(logged.contains("the KMS could not be asked"), "{logged}");
    assert!(!logged.contains("a-canary-secret-access-key"), "{logged}");
    assert!(!logged.contains("a-token"), "{logged}");
    assert_eq!(kms.received().len(), 3);

    // With nothing to find, seal says so and sends the KMS nothing.
    let nothing = keygen(
        "nothing",
        &[("AWS_EC2_METADATA_DISABLED", "true".to_owned())],
    );
    assert!(!nothing.status.success());
    assert_eq!(kms.received().len(), 3);
}

#[cfg(not(feature = "aws-kms"))]
#[test]
fn a_seal_built_without_aws_kms_refuses_a_configuration_that_asks_for_it() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let setup = runtime.block_on(Setup::new(None));
    let config_text = setup.config_text(
        Mode::Unix,
        &Options::default(),
        "[listen]\nunix = \"/tmp/x.sock\"\n",
    );
    let kek = format!("wrap = {{ file = {:?} }}", setup.kek);
    let wrap =
        "wrap = { aws_kms = { key_arn = \"arn:aws:kms:eu-central-1:123456789012:key/1234abcd\" } }";
    let config = write_config(&setup, &config_text.replace(&kek, wrap));
    for command in ["check-config", "serve"] {
        let output = Command::new(env!("CARGO_BIN_EXE_seal"))
            .args([command, "--config"])
            .arg(&config)
            .output()
            .unwrap();
        assert!(!output.status.success(), "{command}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("aws-kms feature"),
            "{command}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn destroy_keyset_deletes_one_keyset_once_its_name_is_confirmed() {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let setup = runtime.block_on(Setup::new(None));
    let config = write_config(
        &setup,
        &setup.config_text(
            Mode::Unix,
            &Options::default(),
            "[listen]\nunix = \"/tmp/x.sock\"\n",
        ),
    );
    let destroy = |keyset: &str, confirm: &str| {
        Command::new(env!("CARGO_BIN_EXE_seal"))
            .args(["destroy-keyset", "--config"])
            .arg(&config)
            .args(["--keyset", keyset, "--confirm", confirm])
            .output()
            .unwrap()
    };
    let (acme, platform) = (setup.keys_dir.join("acme"), setup.keys_dir.join("platform"));
    assert!(acme.is_dir() && platform.is_dir());

    // Without its name repeated, nothing is touched.
    assert!(!destroy("acme", "yes").status.success());
    assert!(!destroy("acme", "platform").status.success());
    assert!(acme.is_dir());

    let done = destroy("acme", "acme");
    assert!(
        done.status.success(),
        "{}",
        String::from_utf8_lossy(&done.stderr)
    );
    assert!(String::from_utf8_lossy(&done.stdout).starts_with("destroyed keyset acme"));
    assert!(!acme.exists());
    assert!(platform.is_dir(), "another keyset is left alone");

    // There is nothing left to destroy, and no path to walk out of the directory by.
    assert!(!destroy("acme", "acme").status.success());
    assert!(!destroy("../kek", "../kek").status.success());
    assert!(setup.kek.exists());
}

#[test]
fn keygen_makes_wrapping_keys_and_keysets_and_version_prints() {
    let directory = tempfile::tempdir().unwrap();
    let kek = directory.path().join("kek");
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_seal"))
            .args(args)
            .output()
            .unwrap()
    };
    let made = run(&["keygen", "--wrapping-key", kek.to_str().unwrap()]);
    assert!(made.status.success());
    assert!(
        !run(&["keygen", "--wrapping-key", kek.to_str().unwrap()])
            .status
            .success(),
        "never replaced"
    );

    let version = run(&["version"]);
    assert!(String::from_utf8_lossy(&version.stdout).starts_with("seal "));
}

// A caller that stops reading.

#[tokio::test]
async fn a_caller_that_stops_taking_a_response_does_not_hold_its_audit_record() {
    // The provider has had the request, and the record of that is written when the
    // response ends. A caller that takes the head and then nothing would keep it
    // unwritten, past every deadline, for as long as it held the stream.
    let provider = MockProvider::plain().await;
    provider.respond(
        "/big",
        CannedResponse::ok("application/octet-stream", &vec![b'a'; 16 * 1024 * 1024]),
    );
    let options = Options {
        limits: "idle_timeout = \"1s\"\nfirst_byte_timeout = \"10s\"\n".to_owned(),
        ..Options::default()
    };
    let instance = start(Mode::Unix, options, &[&provider]).await;
    let token = instance
        .setup
        .seal("token", b"SEALCANARY-token", &token_policy(&provider))
        .await;
    let held = instance
        .client
        .send(get(&url(&provider, "/big"), &[("token", &token)]))
        .await
        .unwrap();
    eventually(Duration::from_secs(10), || async {
        instance.setup.audit_records().iter().any(|record| {
            record["op"] == "send" && record["path"] == "/big" && record["outcome"] == "cancelled"
        })
    })
    .await;
    // What the caller then reads is cut short, and says so.
    let error = read(held).await.unwrap_err();
    assert_eq!(error.code, ErrorCode::UpstreamTimeout);
    // And the place it held is free again.
    assert!(
        instance
            .client
            .send(get(&url(&provider, "/quiet"), &[("token", &token)]))
            .await
            .is_ok()
    );
}

// Stopping.

#[cfg(unix)]
#[tokio::test]
async fn stopping_ends_what_is_still_running_and_records_it() {
    // seal lets requests under way finish when it is told to stop. One that does not
    // finish would keep it running until its supervisor killed it, and a killed
    // process writes no record of what it was doing.
    let provider = MockProvider::plain().await;
    let options = Options {
        limits: "idle_timeout = \"60s\"\nshutdown_grace = \"1s\"\n".to_owned(),
        ..Options::default()
    };
    let mut instance = start(Mode::Unix, options, &[&provider]).await;
    let token = instance
        .setup
        .seal("token", b"SEALCANARY-token", &token_policy(&provider))
        .await;
    let holding = instance
        .client
        .send(get(&url(&provider, "/stall"), &[("token", &token)]))
        .await
        .unwrap();
    let mut process = instance.process.take().unwrap();
    let status = Command::new("kill")
        .args(["-TERM", &process.pid().to_string()])
        .status()
        .unwrap();
    assert!(status.success());
    let started = std::time::Instant::now();
    let exit = loop {
        if let Some(exit) = process.try_wait() {
            break exit;
        }
        assert!(
            started.elapsed() < Duration::from_secs(20),
            "seal did not stop: {}",
            process.stderr.lock().unwrap()
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert!(exit.success(), "{exit:?}");
    assert!(instance.setup.audit_records().iter().any(|record| {
        record["op"] == "send" && record["path"] == "/stall" && record["outcome"] == "cancelled"
    }));
    drop(holding);
}
