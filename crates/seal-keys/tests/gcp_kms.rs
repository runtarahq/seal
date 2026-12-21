//! The Google Cloud KMS wrapper against stand-ins for Cloud KMS, the metadata server
//! and the OAuth 2.0 token endpoint.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rsa::{KeySize, PrivateDecryptingKey};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use seal_format::id::KeyId;
use seal_format::{KeysetId, PrivateKey};
use seal_keys::{GcpCredentials, GcpKmsConfig, GcpKmsWrap, KeyError, KeyWrap};
use seal_testkit::mock_kms::{
    GcpExpectedToken, serve_gcp, serve_gcp_metadata, serve_gcp_oauth_token,
};
use seal_testkit::mock_provider::{Alpn, CannedResponse, MockProvider};
use seal_testkit::pki::TestPki;
use serde_json::json;

const KEY_NAME: &str =
    "projects/demo-project/locations/europe-west1/keyRings/seal/cryptoKeys/wrapping";

struct GcpEnv {
    kms: MockProvider,
    kms_pki: TestPki,
    metadata: MockProvider,
    token: GcpExpectedToken,
}

async fn setup(initial_token: &str, expires_in: u64) -> GcpEnv {
    let kms_pki = TestPki::new("GCP KMS CA");
    let kms = MockProvider::tls_with(&kms_pki, Alpn::Http1, &["localhost"], None).await;
    let metadata = MockProvider::plain().await;
    let token = Arc::new(Mutex::new(initial_token.to_owned()));
    serve_gcp(&kms, KEY_NAME, &token);
    serve_gcp_metadata(&metadata, "default", &token, expires_in);
    GcpEnv {
        kms,
        kms_pki,
        metadata,
        token,
    }
}

fn metadata_wrap(env: &GcpEnv) -> GcpKmsWrap {
    GcpKmsWrap::new(&GcpKmsConfig {
        key_name: KEY_NAME.to_owned(),
        credentials: GcpCredentials::Metadata {
            endpoint: Some(format!("http://127.0.0.1:{}", env.metadata.port())),
            service_account: None,
        },
        endpoint: Some(format!("https://localhost:{}", env.kms.port())),
        ca_pem: Some(env.kms_pki.ca_pem.clone()),
        timeout: Duration::from_secs(5),
    })
    .unwrap()
}

fn keyset() -> KeysetId {
    KeysetId::new("acme").unwrap()
}

fn kid() -> KeyId {
    KeyId::new("k1").unwrap()
}

fn generate_rsa_pkcs8_pem() -> String {
    let key = PrivateDecryptingKey::generate(KeySize::Rsa2048).unwrap();
    let der = key.as_der().unwrap();
    let b64 = STANDARD.encode(der.as_ref());
    let mut pem = String::from("-----BEGIN PRIVATE KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).unwrap());
        pem.push('\n');
    }
    pem.push_str("-----END PRIVATE KEY-----\n");
    pem
}

#[tokio::test]
async fn metadata_auth_wraps_unwraps_and_caches_token() {
    let env = setup("ya29.first-token", 3600).await;
    let wrap = metadata_wrap(&env);
    let (key, public) = PrivateKey::generate();

    let wrapped = wrap.wrap(&keyset(), &kid(), &key).await.unwrap();
    assert!(!key.expose(|bytes| wrapped.windows(bytes.len()).any(|window| window == bytes)));
    let unwrapped = wrap.unwrap(&keyset(), &kid(), &wrapped).await.unwrap();
    assert_eq!(unwrapped.public_key().unwrap(), public);

    // Token was fetched once from the metadata server and cached for the decrypt call.
    let meta_reqs = env.metadata.received();
    assert_eq!(meta_reqs.len(), 1);
    assert_eq!(meta_reqs[0].header("metadata-flavor"), Some("Google"));

    let kms_reqs = env.kms.received();
    assert_eq!(kms_reqs.len(), 2);
    assert_eq!(kms_reqs[0].uri, format!("/v1/{KEY_NAME}:encrypt"));
    assert_eq!(kms_reqs[1].uri, format!("/v1/{KEY_NAME}:decrypt"));
    for req in &kms_reqs {
        assert_eq!(req.header("authorization"), Some("Bearer ya29.first-token"));
    }
}

#[tokio::test]
async fn a_401_refreshes_the_cached_token_once() {
    let env = setup("ya29.old-token", 3600).await;
    let wrap = metadata_wrap(&env);
    let (key, public) = PrivateKey::generate();

    let wrapped = wrap.wrap(&keyset(), &kid(), &key).await.unwrap();
    assert_eq!(env.metadata.received().len(), 1);

    // Rotate expected token on both KMS and metadata server while old token is still cached.
    *env.token.lock().unwrap() = "ya29.rotated-token".to_owned();

    let unwrapped = wrap.unwrap(&keyset(), &kid(), &wrapped).await.unwrap();
    assert_eq!(unwrapped.public_key().unwrap(), public);
    // Metadata server was asked a second time after the 401.
    assert_eq!(env.metadata.received().len(), 2);
}

#[tokio::test]
async fn service_account_json_signs_jwt_and_exchanges_token() {
    let pki = TestPki::new("GCP CA");
    let kms = MockProvider::tls_with(&pki, Alpn::Http1, &["localhost"], None).await;
    let oauth = MockProvider::tls_with(&pki, Alpn::Http1, &["localhost"], None).await;
    let token = Arc::new(Mutex::new("ya29.sa-token".to_owned()));
    serve_gcp(&kms, KEY_NAME, &token);
    serve_gcp_oauth_token(&oauth, &token, 3600);

    let dir = tempfile::tempdir().unwrap();
    let sa_path = dir.path().join("sa.json");
    let sa_json = json!({
        "type": "service_account",
        "client_email": "seal@demo-project.iam.gserviceaccount.com",
        "private_key_id": "key-id-1",
        "private_key": generate_rsa_pkcs8_pem(),
        "token_uri": format!("https://localhost:{}/token", oauth.port()),
    });
    std::fs::write(&sa_path, sa_json.to_string()).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sa_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let wrap = GcpKmsWrap::new(&GcpKmsConfig {
        key_name: KEY_NAME.to_owned(),
        credentials: GcpCredentials::ServiceAccountFile(sa_path.clone()),
        endpoint: Some(format!("https://localhost:{}", kms.port())),
        ca_pem: Some(pki.ca_pem.clone()),
        timeout: Duration::from_secs(5),
    })
    .unwrap();

    let (key, public) = PrivateKey::generate();
    let wrapped = wrap.wrap(&keyset(), &kid(), &key).await.unwrap();
    let unwrapped = wrap.unwrap(&keyset(), &kid(), &wrapped).await.unwrap();
    assert_eq!(unwrapped.public_key().unwrap(), public);
    assert_eq!(oauth.received().len(), 1);

    // If the file becomes readable by others, a forced refresh refuses it.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&sa_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let wrap2 = GcpKmsWrap::new(&GcpKmsConfig {
            key_name: KEY_NAME.to_owned(),
            credentials: GcpCredentials::ServiceAccountFile(sa_path),
            endpoint: Some(format!("https://localhost:{}", kms.port())),
            ca_pem: Some(pki.ca_pem),
            timeout: Duration::from_secs(5),
        })
        .unwrap();
        assert_eq!(
            wrap2.wrap(&keyset(), &kid(), &key).await.err(),
            Some(KeyError::Unavailable)
        );
    }
}

#[tokio::test]
async fn a_wrapped_key_does_not_unwrap_under_another_keyset_or_kid() {
    let env = setup("ya29.tok", 3600).await;
    let wrap = metadata_wrap(&env);
    let (key, _) = PrivateKey::generate();
    let wrapped = wrap.wrap(&keyset(), &kid(), &key).await.unwrap();

    let other_keyset = KeysetId::new("other").unwrap();
    let other_kid = KeyId::new("k2").unwrap();
    assert_eq!(
        wrap.unwrap(&other_keyset, &kid(), &wrapped).await.err(),
        Some(KeyError::Unavailable)
    );
    assert_eq!(
        wrap.unwrap(&keyset(), &other_kid, &wrapped).await.err(),
        Some(KeyError::Unavailable)
    );
    assert!(wrap.unwrap(&keyset(), &kid(), &wrapped).await.is_ok());
}

#[tokio::test]
async fn untrusted_ca_and_malformed_answers_are_refused() {
    let env = setup("ya29.tok", 3600).await;
    let wrong_ca_wrap = GcpKmsWrap::new(&GcpKmsConfig {
        key_name: KEY_NAME.to_owned(),
        credentials: GcpCredentials::Metadata {
            endpoint: Some(format!("http://127.0.0.1:{}", env.metadata.port())),
            service_account: None,
        },
        endpoint: Some(format!("https://localhost:{}", env.kms.port())),
        ca_pem: Some(TestPki::new("stranger").ca_pem),
        timeout: Duration::from_secs(5),
    })
    .unwrap();
    let (key, _) = PrivateKey::generate();
    assert_eq!(
        wrong_ca_wrap.wrap(&keyset(), &kid(), &key).await.err(),
        Some(KeyError::Unavailable)
    );
    assert!(env.kms.received().is_empty());

    let wrap = metadata_wrap(&env);
    let encrypt = format!("/v1/{KEY_NAME}:encrypt");
    let decrypt = format!("/v1/{KEY_NAME}:decrypt");
    for body in [
        "not json",
        "{}",
        r#"{"ciphertext":""}"#,
        r#"{"ciphertext":"not base64!"}"#,
    ] {
        env.kms.respond(
            &encrypt,
            CannedResponse::ok("application/json", body.as_bytes()),
        );
        assert_eq!(
            wrap.wrap(&keyset(), &kid(), &key).await.err(),
            Some(KeyError::Unavailable)
        );
    }
    for body in [
        "not json",
        "{}",
        r#"{"plaintext":"not base64!"}"#,
        r#"{"plaintext":"c2hvcnQ="}"#,
    ] {
        env.kms.respond(
            &decrypt,
            CannedResponse::ok("application/json", body.as_bytes()),
        );
        assert_eq!(
            wrap.unwrap(&keyset(), &kid(), b"fake-bytes").await.err(),
            Some(KeyError::Unavailable)
        );
    }
}

#[tokio::test]
async fn token_file_wraps_rotates_on_401_and_refuses_open_permissions() {
    let env = setup("ya29.file-token-1", 3600).await;
    let dir = tempfile::tempdir().unwrap();
    let tok_path = dir.path().join("gcp-token");
    std::fs::write(&tok_path, "ya29.file-token-1\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let wrap = GcpKmsWrap::new(&GcpKmsConfig {
        key_name: KEY_NAME.to_owned(),
        credentials: GcpCredentials::TokenFile(tok_path.clone()),
        endpoint: Some(format!("https://localhost:{}", env.kms.port())),
        ca_pem: Some(env.kms_pki.ca_pem.clone()),
        timeout: Duration::from_secs(5),
    })
    .unwrap();

    let (key, public) = PrivateKey::generate();
    let wrapped = wrap.wrap(&keyset(), &kid(), &key).await.unwrap();

    // Rotate expected token on KMS and update the file on disk: 401 triggers re-read.
    *env.token.lock().unwrap() = "ya29.file-token-2".to_owned();
    std::fs::write(&tok_path, "ya29.file-token-2\n").unwrap();
    let unwrapped = wrap.unwrap(&keyset(), &kid(), &wrapped).await.unwrap();
    assert_eq!(unwrapped.public_key().unwrap(), public);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let wrap2 = GcpKmsWrap::new(&GcpKmsConfig {
            key_name: KEY_NAME.to_owned(),
            credentials: GcpCredentials::TokenFile(tok_path),
            endpoint: Some(format!("https://localhost:{}", env.kms.port())),
            ca_pem: Some(env.kms_pki.ca_pem),
            timeout: Duration::from_secs(5),
        })
        .unwrap();
        assert_eq!(
            wrap2.wrap(&keyset(), &kid(), &key).await.err(),
            Some(KeyError::Unavailable)
        );
    }
}
