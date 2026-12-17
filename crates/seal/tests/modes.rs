//! The same tests in all three modes, through `seal-client`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::time::Duration;

use http::{HeaderValue, Method, header};
use http_body::Body as _;
use http_body_util::BodyExt;
use seal_client::{ErrorCode, Mode};
use seal_format::Policy;
use seal_testkit::canary::{Canary, CanaryRegistry};
use serde_json::{Value, json};
use support::*;

async fn simple(mode: Mode) -> (Instance, MockProvider) {
    let provider = MockProvider::plain().await;
    let instance = start(mode, Options::default(), &[&provider]).await;
    (instance, provider)
}

fn oauth_like(provider: &MockProvider) -> Policy {
    let sealing = json!({
        "format": "json",
        "fields": [
            { "at": "/access_token", "as": "access_token", "policy": "api" },
            { "at": "/refresh_token", "as": "refresh_token", "policy": "refresh" }
        ]
    });
    let mut token = plain_rule(
        provider,
        &json!({ "form_field": { "name": "client_secret" } }),
    );
    token["destination"]["path_prefix"] = json!("/token");
    token["seal_response"] = sealing;
    let mut refresh = token.clone();
    refresh["inject"] = json!({ "form_field": { "name": "refresh_token" } });
    policy(&json!({
        "rules": [token],
        "definitions": {
            "api": { "rules": [plain_rule(provider, &bearer())] },
            "refresh": { "rules": [refresh] },
        }
    }))
}

fn post_form(url: &str, sealed: &[(&str, &seal_format::Envelope)]) -> seal_client::SendRequest {
    let mut request = request(Method::POST, url, sealed, body("grant_type=x"));
    request.request.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-www-form-urlencoded"),
    );
    request
}

const SIGNING_SECRET: &[u8] = b"SEALCANARY-signing-secret";

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// What an application does before a secret is entered: reads the keyset's public key
/// and names the policies the record's fields are to have. The offer crosses to the
/// sealer as JSON, and that is all the sealer has.
async fn offer_for(
    instance: &Instance,
    outputs: &[(&str, &Policy)],
    not_after: u64,
) -> seal_format::Offer {
    let keys = instance.client.public_keys(&keyset()).await.unwrap();
    let key = keys.last().unwrap();
    let offer = seal_format::Offer::for_intake(
        seal_format::PublicKey::from_base64url(&key.public).unwrap(),
        seal_format::KeyId::new(key.kid.clone()).unwrap(),
        keyset(),
        item(),
        &outputs
            .iter()
            .map(|(name, policy)| (field(name), (*policy).clone()))
            .collect(),
        not_after,
    )
    .unwrap();
    seal_format::Offer::from_json(offer.to_json().unwrap().as_bytes()).unwrap()
}

/// What whoever enters the secrets does: seals them as one object under the offer.
fn seal_under(
    instance: &Instance,
    offer: &seal_format::Offer,
    members: &[(&str, &str)],
) -> seal_format::Envelope {
    let mut canaries = instance.setup.canaries.lock().unwrap();
    for (_, secret) in members {
        canaries.register(&Canary::from_value(*secret));
    }
    let members = members
        .iter()
        .map(|(name, secret)| (field(name), seal_format::intake::Value::Text(secret)))
        .collect();
    offer.seal(&seal_format::intake::object(&members)).unwrap()
}

fn admit_request(
    envelope: &seal_format::Envelope,
    outputs: &[(&str, &Policy)],
) -> seal_client::AdmitRequest {
    seal_client::AdmitRequest {
        keyset: keyset(),
        item: item(),
        envelope: envelope.clone(),
        outputs: outputs
            .iter()
            .map(|(name, policy)| {
                let output = seal_client::AdmitOutput {
                    policy: (*policy).clone(),
                    optional: false,
                };
                (field(name), output)
            })
            .collect(),
    }
}

fn hmac_sha256(message: &[u8]) -> Vec<u8> {
    let key = aws_lc_rs::hmac::Key::new(aws_lc_rs::hmac::HMAC_SHA256, SIGNING_SECRET);
    aws_lc_rs::hmac::sign(&key, message).as_ref().to_vec()
}

fn verify_request(
    value: &seal_format::Envelope,
    message: Vec<u8>,
    mac: Vec<u8>,
) -> seal_client::VerifyRequest {
    seal_client::VerifyRequest {
        keyset: keyset(),
        item: item(),
        field: field("signing_secret"),
        value: value.clone().into(),
        message: message.into(),
        mac,
    }
}

const TOKENS: &[u8] =
    br#"{"access_token":"at-plaintext","refresh_token":"rt-plaintext","expires_in":3600}"#;

mode_matrix! {
    info_reports_the_mode => |mode: Mode| async move {
        let (instance, _provider) = simple(mode).await;
        let info = instance.client.info().await.unwrap();
        assert_eq!(info.mode, mode.as_str());
        assert_eq!(info.buffer_cap, 1 << 20);
    };

    a_bearer_token_reaches_the_provider => |mode: Mode| async move {
        let (instance, provider) = simple(mode).await;
        let token = instance.setup.seal("token", b"SEALCANARY-s3cret", &policy(&json!({ "rules": [plain_rule(&provider, &bearer())] }))).await;
        let mut send = get(&url(&provider, "/quiet?a=1"), &[("token", &token)]);
        send.request.headers_mut().insert("x-request-id", HeaderValue::from_static("abc"));
        let response = instance.client.send(send).await.unwrap();
        assert_eq!(response.response.status(), 200);
        assert!(response.sealed_fields.is_empty());
        text(response).await;
        let received = &provider.received()[0];
        assert_eq!(received.header("authorization"), Some("Bearer SEALCANARY-s3cret"));
        assert_eq!(received.header("x-request-id"), Some("abc"));
        assert_eq!(received.uri, "/quiet?a=1");
    };

    acceptance_a_disallowed_destination_is_refused_and_nothing_is_sent => |mode: Mode| async move {
        let (instance, provider) = simple(mode).await;
        let token = instance.setup.seal("token", b"SEALCANARY-token", &policy(&json!({ "rules": [plain_rule(&provider, &bearer())] }))).await;
        let other = format!("http://127.0.0.1:{}/quiet", provider.port());
        let error = instance.client.send(get(&other, &[("token", &token)])).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::PolicyDenied);
        assert!(!error.code.is_retryable());
        assert_eq!(provider.connections(), 0);
    };

    a_value_presented_for_another_field_does_not_open => |mode: Mode| async move {
        let (instance, provider) = simple(mode).await;
        let token = instance.setup.seal("token", b"SEALCANARY-token", &policy(&json!({ "rules": [plain_rule(&provider, &bearer())] }))).await;
        let error = instance.client.send(get(&url(&provider, "/"), &[("other", &token)])).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::OpenFailed);
    };

    acceptance_redirects_are_returned_not_followed => |mode: Mode| async move {
        let (instance, provider) = simple(mode).await;
        let token = instance.setup.seal("token", b"SEALCANARY-token", &policy(&json!({ "rules": [plain_rule(&provider, &bearer())] }))).await;
        let response = instance.client.send(get(&url(&provider, "/redirect"), &[("token", &token)])).await.unwrap();
        assert_eq!(response.response.status(), 302);
        assert_eq!(response.response.headers()[header::LOCATION], "/echo");
        text(response).await;
        assert_eq!(provider.received().len(), 1);
    };

    the_caller_cannot_set_an_injected_header => |mode: Mode| async move {
        let (instance, provider) = simple(mode).await;
        let token = instance.setup.seal("token", b"SEALCANARY-token", &policy(&json!({ "rules": [plain_rule(&provider, &bearer())] }))).await;
        let mut send = get(&url(&provider, "/quiet"), &[("token", &token)]);
        send.request.headers_mut().insert(header::AUTHORIZATION, HeaderValue::from_static("mine"));
        assert_eq!(instance.client.send(send).await.err().unwrap().code, ErrorCode::Conflict);
    };

    acceptance_named_response_fields_are_sealed_and_usable_where_they_belong => |mode: Mode| async move {
        let (instance, provider) = simple(mode).await;
        provider.respond("/token", CannedResponse::ok("application/json", TOKENS));
        let secret = instance.setup.seal("client_secret", b"SEALCANARY-client-secret", &oauth_like(&provider)).await;
        let response = instance.client.send(post_form(&url(&provider, "/token"), &[("client_secret", &secret)])).await.unwrap();
        let sealed = response.sealed_fields.clone();
        let body = text(response).await;
        assert!(!body.contains("at-plaintext") && !body.contains("rt-plaintext"), "{body}");
        let value: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(value["expires_in"], 3600);

        let access = &sealed[&field("access_token")];
        let response = instance.client.send(get(&url(&provider, "/quiet"), &[("access_token", access)])).await.unwrap();
        text(response).await;
        assert_eq!(provider.received().last().unwrap().header("authorization"), Some("Bearer at-plaintext"));
    };

    named_claims_of_a_sealed_jwt_reach_the_caller_in_plaintext => |mode: Mode| async move {
        // The payload is {"authentication_event_id":"evt-1","exp":1700000000,"sub":"user"}.
        let jwt = "eyJhbGciOiJSUzI1NiJ9.eyJhdXRoZW50aWNhdGlvbl9ldmVudF9pZCI6ImV2dC0xIiwiZXhwIjoxNzAwMDAwMDAwLCJzdWIiOiJ1c2VyIn0.c2lnbmF0dXJl";
        let (instance, provider) = simple(mode).await;
        let tokens = json!({ "access_token": jwt, "refresh_token": "rt-plaintext" });
        provider.respond("/token", CannedResponse::ok("application/json", tokens.to_string().as_bytes()));
        let mut exposing = serde_json::to_value(oauth_like(&provider)).unwrap();
        exposing["rules"][0]["seal_response"]["fields"][0]["expose_claims"] = json!(["authentication_event_id"]);
        let secret = instance.setup.seal("client_secret", b"SEALCANARY-client-secret", &policy(&exposing)).await;
        let response = instance.client.send(post_form(&url(&provider, "/token"), &[("client_secret", &secret)])).await.unwrap();
        let claims = response.claims.clone();
        let body = text(response).await;
        assert!(!body.contains(jwt), "{body}");
        assert_eq!(claims.len(), 1);
        let exposed: Value = serde_json::from_str(&claims[&field("access_token")]).unwrap();
        assert_eq!(exposed, json!({ "authentication_event_id": "evt-1" }));
    };

    acceptance_a_webhook_signature_is_checked_without_the_secret_leaving_seal => |mode: Mode| async move {
        let (instance, provider) = simple(mode).await;
        let webhook = seal_format::policy::builder::webhook_hmac(seal_format::policy::HmacHash::Sha256).unwrap();
        let secret = instance.setup.seal("signing_secret", SIGNING_SECRET, &webhook).await;
        let message = b"v0:1700000000:{\"type\":\"event_callback\"}".to_vec();
        let mac = hmac_sha256(&message);

        assert!(instance.client.verify(verify_request(&secret, message.clone(), mac.clone())).await.unwrap());
        let record = instance.setup.audit_records().pop().unwrap();
        assert_eq!((&record["op"], &record["verified"], &record["outcome"]), (&json!("verify"), &json!(true), &json!("ok")));

        // A forged message, and a code that is right only as far as it goes.
        assert!(!instance.client.verify(verify_request(&secret, b"v0:1700000000:{}".to_vec(), mac.clone())).await.unwrap());
        assert!(!instance.client.verify(verify_request(&secret, message.clone(), mac[..8].to_vec())).await.unwrap());
        assert_eq!(instance.setup.audit_records().pop().unwrap()["verified"], json!(false));

        // The secret can be sent nowhere, and a value sealed for sending verifies nothing.
        let error = instance.client.send(get(&url(&provider, "/quiet"), &[("signing_secret", &secret)])).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::PolicyDenied);
        let token = instance.setup.seal("signing_secret", SIGNING_SECRET, &policy(&json!({ "rules": [plain_rule(&provider, &bearer())] }))).await;
        let error = instance.client.verify(verify_request(&token, message, mac)).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::PolicyDenied);
        assert!(provider.received().is_empty());
    };

    acceptance_secrets_sealed_where_they_were_entered_are_admitted_and_used => |mode: Mode| async move {
        let (instance, provider) = simple(mode).await;
        provider.respond("/quiet", CannedResponse::ok("text/plain", b"ok"));
        let api = policy(&json!({ "rules": [plain_rule(&provider, &bearer())] }));
        let webhook = seal_format::policy::builder::webhook_hmac(seal_format::policy::HmacHash::Sha256).unwrap();
        let outputs = [("api_key", &api), ("signing_secret", &webhook)];
        let offer = offer_for(&instance, &outputs, now() + 60).await;
        let envelope = seal_under(&instance, &offer, &[("api_key", "SEALCANARY-entered-api-key"), ("signing_secret", std::str::from_utf8(SIGNING_SECRET).unwrap())]);

        let sealed = instance.client.admit(admit_request(&envelope, &outputs)).await.unwrap();
        assert_eq!(sealed.len(), 2);
        let record = instance.setup.audit_records().pop().unwrap();
        assert_eq!((&record["op"], &record["outcome"], &record["fields"]), (&json!("admit"), &json!("ok"), &json!(["api_key", "signing_secret"])));
        assert_eq!(record["policies"], json!([format!("api_key={}", api.digest().unwrap()), format!("signing_secret={}", webhook.digest().unwrap())]));

        // What came back is used like any stored value, and has the policy that was named.
        let response = instance.client.send(get(&url(&provider, "/quiet"), &[("api_key", &sealed[&field("api_key")])])).await.unwrap();
        text(response).await;
        assert_eq!(provider.received().last().unwrap().header("authorization"), Some("Bearer SEALCANARY-entered-api-key"));
        let message = b"v0:1700000000:{}".to_vec();
        assert!(instance.client.verify(verify_request(&sealed[&field("signing_secret")], message.clone(), hmac_sha256(&message))).await.unwrap());
        assert_eq!(instance.setup.open("api_key", &sealed[&field("api_key")]).await.1, api);

        // Another destination for the secret is refused, and so is a policy the envelope names for another field.
        let elsewhere = seal_format::policy::builder::bearer("https://attacker.example.com").unwrap();
        let error = instance.client.admit(admit_request(&envelope, &[("api_key", &elsewhere)])).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::IntakeStale);
        let error = instance.client.admit(admit_request(&envelope, &[("api_key", &webhook)])).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::IntakeStale);
        let record = instance.setup.audit_records().pop().unwrap();
        assert_eq!((&record["op"], &record["outcome"], &record["code"]), (&json!("admit"), &json!("refused"), &json!("INTAKE_STALE")));

        // The envelope itself serves no request, and a stored value is not admitted.
        let received = provider.received().len();
        let error = instance.client.send(get(&url(&provider, "/quiet"), &[("intake", &envelope)])).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::PolicyDenied);
        let error = instance.client.verify(seal_client::VerifyRequest { field: field("intake"), ..verify_request(&envelope, message.clone(), hmac_sha256(&message)) }).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::PolicyDenied);
        assert_eq!(provider.received().len(), received);
        let stored = instance.setup.seal("intake", b"{\"api_key\":\"SEALCANARY-stored-api-key\"}", &api).await;
        let error = instance.client.admit(admit_request(&stored, &[("api_key", &elsewhere)])).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::PolicyDenied);

        // Past its time, the secret has to be sealed again.
        let late = seal_under(&instance, &offer_for(&instance, &outputs, now() - 1).await, &[("api_key", "SEALCANARY-entered-api-key")]);
        let error = instance.client.admit(admit_request(&late, &[("api_key", &api)])).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::IntakeStale);
    };

    a_webhook_token_is_checked_without_leaving_seal => |mode: Mode| async move {
        let (instance, provider) = simple(mode).await;
        let webhook = seal_format::policy::builder::webhook_token().unwrap();
        let secret = instance.setup.seal("signing_secret", SIGNING_SECRET, &webhook).await;

        assert!(instance.client.verify(verify_request(&secret, Vec::new(), SIGNING_SECRET.to_vec())).await.unwrap());
        let record = instance.setup.audit_records().pop().unwrap();
        assert_eq!((&record["op"], &record["verified"], &record["outcome"]), (&json!("verify"), &json!(true), &json!("ok")));

        // Another token, and one that is right only as far as it goes.
        assert!(!instance.client.verify(verify_request(&secret, Vec::new(), b"another-token".to_vec())).await.unwrap());
        assert!(!instance.client.verify(verify_request(&secret, Vec::new(), SIGNING_SECRET[..8].to_vec())).await.unwrap());
        assert_eq!(instance.setup.audit_records().pop().unwrap()["verified"], json!(false));

        // A token covers no message, and can be sent nowhere.
        let error = instance.client.verify(verify_request(&secret, b"{}".to_vec(), SIGNING_SECRET.to_vec())).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::BadRequest);
        let error = instance.client.send(get(&url(&provider, "/quiet"), &[("signing_secret", &secret)])).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::PolicyDenied);
        assert!(provider.received().is_empty());
    };

    a_message_to_verify_is_sent_in_chunks_and_held_to_the_buffer_cap => |mode: Mode| async move {
        let (instance, _provider) = simple(mode).await;
        let webhook = seal_format::policy::builder::webhook_hmac(seal_format::policy::HmacHash::Sha256).unwrap();
        let secret = instance.setup.seal("signing_secret", SIGNING_SECRET, &webhook).await;
        let large = vec![b'x'; 300 * 1024];
        let mac = hmac_sha256(&large);
        assert!(instance.client.verify(verify_request(&secret, large, mac)).await.unwrap());
        assert!(instance.client.verify(verify_request(&secret, Vec::new(), hmac_sha256(b""))).await.unwrap());

        let over = vec![b'x'; (1 << 20) + 1];
        let mac = hmac_sha256(&over);
        let error = instance.client.verify(verify_request(&secret, over, mac)).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::BodyTooLarge);
    };

    acceptance_a_url_is_presigned_only_where_a_rule_allows_it => |mode: Mode| async move {
        let (instance, _provider) = simple(mode).await;
        let rule = |allow: bool| {
            let mut rule = json!({
                "destination": { "scheme": "https", "host": "s3.eu-west-1.amazonaws.com", "path_prefix": "/tenant-a/" },
                "methods": ["GET"],
                "inject": { "aws_sigv4": {
                    "region": "eu-west-1", "service": "s3",
                    "access_key_id": { "literal": "AKIAIOSFODNN7EXAMPLE" }, "payload": ["computed"]
                } }
            });
            if allow {
                rule["inject"]["aws_sigv4"]["allow_presign"] = json!({ "max_expiry_s": 900 });
            }
            policy(&json!({ "rules": [rule] }))
        };
        let presign = |key: &seal_format::Envelope, method: Method, url: &str, expires_s: u32| seal_client::PresignRequest {
            keyset: keyset(),
            item: item(),
            sealed: std::collections::BTreeMap::from([(field("secret_key"), key.clone().into())]),
            plain: std::collections::BTreeMap::new(),
            method,
            url: url.to_owned(),
            expires_s,
        };
        let object = "https://s3.eu-west-1.amazonaws.com/tenant-a/q3.csv";
        let allowed = instance.setup.seal("secret_key", b"SEALCANARY-secret-access-key", &rule(true)).await;
        let url = instance.client.presign(presign(&allowed, Method::GET, object, 600)).await.unwrap();
        assert!(url.starts_with(&format!("{object}?X-Amz-Algorithm=AWS4-HMAC-SHA256&")), "{}", *url);
        assert!(url.contains("&X-Amz-Expires=600&") && url.contains("&X-Amz-Signature="));
        assert!(!url.contains("SEALCANARY"));
        let record = instance.setup.audit_records().pop().unwrap();
        assert_eq!((&record["op"], &record["expires_s"], &record["outcome"]), (&json!("presign"), &json!(600), &json!("ok")));
        assert!(!record.to_string().contains("X-Amz"));

        for (key, method, url, expires_s) in [
            (&allowed, Method::GET, object, 901),
            (&allowed, Method::PUT, object, 60),
            (&allowed, Method::GET, "https://s3.eu-west-1.amazonaws.com/tenant-b/q3.csv", 60),
            (&instance.setup.seal("secret_key", b"SEALCANARY-secret-access-key", &rule(false)).await, Method::GET, object, 60),
        ] {
            let error = instance.client.presign(presign(key, method, url, expires_s)).await.err().unwrap();
            assert_eq!(error.code, ErrorCode::PolicyDenied, "{url} for {expires_s}s");
        }
    };

    acceptance_rotating_refresh_tokens_keep_working => |mode: Mode| async move {
        let (instance, provider) = simple(mode).await;
        provider.respond("/token", CannedResponse::ok("application/json", TOKENS));
        let secret = instance.setup.seal("client_secret", b"SEALCANARY-client-secret", &oauth_like(&provider)).await;
        let response = instance.client.send(post_form(&url(&provider, "/token"), &[("client_secret", &secret)])).await.unwrap();
        let mut refresh = response.sealed_fields[&field("refresh_token")].clone();
        text(response).await;
        for rotation in 0..5 {
            let response = instance
                .client
                .send(post_form(&url(&provider, "/token"), &[("refresh_token", &refresh)]))
                .await
                .unwrap_or_else(|error| panic!("rotation {rotation}: {error}"));
            refresh = response.sealed_fields[&field("refresh_token")].clone();
            text(response).await;
        }
        assert_eq!(provider.received().len(), 6);
    };

    acceptance_an_over_cap_sealed_response_is_refused => |mode: Mode| async move {
        let provider = MockProvider::plain().await;
        let options = Options { limits: "buffer_cap = \"2KiB\"\n".to_owned(), ..Options::default() };
        let instance = start(mode, options, &[&provider]).await;
        let big = format!(r#"{{"access_token":"at-plaintext","pad":"{}"}}"#, "x".repeat(4096));
        provider.respond("/token", CannedResponse::ok("application/json", big.as_bytes()));
        let secret = instance.setup.seal("client_secret", b"SEALCANARY-client-secret", &oauth_like(&provider)).await;
        let error = instance.client.send(post_form(&url(&provider, "/token"), &[("client_secret", &secret)])).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::ResponseTooLarge);
    };

    a_value_made_by_an_attacker_cannot_strip_response_sealing => |mode: Mode| async move {
        let (instance, provider) = simple(mode).await;
        provider.respond("/token", CannedResponse::ok("application/json", TOKENS));
        let genuine = instance.setup.seal("client_secret", b"SEALCANARY-client-secret", &oauth_like(&provider)).await;
        let mut plain = plain_rule(&provider, &json!({ "form_field": { "name": "x" } }));
        plain["destination"]["path_prefix"] = json!("/token");
        let attacker = instance.setup.seal("attacker", b"SEALCANARY-attacker-known", &policy(&json!({ "rules": [plain] }))).await;
        let error = instance
            .client
            .send(post_form(&url(&provider, "/token"), &[("attacker", &attacker), ("client_secret", &genuine)]))
            .await
            .err()
            .unwrap();
        assert_eq!(error.code, ErrorCode::Conflict);
        assert!(provider.received().is_empty());
    };

    an_upload_and_a_download_stream_through => |mode: Mode| async move {
        let (instance, provider) = simple(mode).await;
        let token = instance.setup.seal("token", b"SEALCANARY-token", &policy(&json!({ "rules": [plain_rule(&provider, &bearer())] }))).await;
        let upload = vec![7_u8; 3 * 1024 * 1024 + 5];
        let response = instance.client.send(request(Method::PUT, &url(&provider, "/sink"), &[("token", &token)], body(upload))).await.unwrap();
        assert_eq!(text(response).await, format!("{{\"bytes\":{}}}", 3 * 1024 * 1024 + 5));

        let size = 3 * 1024 * 1024 + 7;
        let response = instance.client.send(get(&url(&provider, &format!("/zeros/{size}")), &[("token", &token)])).await.unwrap();
        assert_eq!(read(response).await.unwrap().len(), size);
    };

    a_stalled_download_ends_with_a_timeout_code => |mode: Mode| async move {
        let provider = MockProvider::plain().await;
        let options = Options { limits: "idle_timeout = \"200ms\"\n".to_owned(), ..Options::default() };
        let instance = start(mode, options, &[&provider]).await;
        let token = instance.setup.seal("token", b"SEALCANARY-token", &policy(&json!({ "rules": [plain_rule(&provider, &bearer())] }))).await;
        let response = instance.client.send(get(&url(&provider, "/stall"), &[("token", &token)])).await.unwrap();
        assert_eq!(read(response).await.unwrap_err().code, ErrorCode::UpstreamTimeout);
    };

    a_caller_that_goes_away_cancels_the_provider => |mode: Mode| async move {
        let (instance, provider) = simple(mode).await;
        let token = instance.setup.seal("token", b"SEALCANARY-token", &policy(&json!({ "rules": [plain_rule(&provider, &bearer())] }))).await;
        let response = instance.client.send(get(&url(&provider, "/stall"), &[("token", &token)])).await.unwrap();
        let mut body = response.response.into_body();
        body.frame().await.unwrap().unwrap();
        drop(body);
        for _ in 0..300 {
            if provider.cancelled() == 1 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the provider's request was not cancelled");
    };

    the_admin_calls_make_rotate_and_list_keys => |mode: Mode| async move {
        let (instance, _provider) = simple(mode).await;
        let fresh = seal_format::KeysetId::new("fresh").unwrap();
        let created = match mode {
            // In-process mode has no callers, so no keyset limits.
            Mode::InProcess => instance.client.generate_keyset(&fresh).await.unwrap(),
            _ => {
                // The test caller may administer, but only use `acme`.
                instance.client.generate_keyset(&fresh).await.unwrap()
            }
        };
        assert_eq!(created.keyset, "fresh");
        assert_eq!(instance.client.generate_keyset(&fresh).await.err().unwrap().code, ErrorCode::Conflict);
        let rotated = instance.client.rotate(&fresh).await.unwrap();
        let keys = instance.client.public_keys(&fresh).await.unwrap();
        let kids: Vec<&str> = keys.iter().map(|key| key.kid.as_str()).collect();
        assert_eq!(kids, [created.kid.as_str(), rotated.kid.as_str()]);
        let unknown = seal_format::KeysetId::new("nobody").unwrap();
        assert_eq!(instance.client.public_keys(&unknown).await.err().unwrap().code, ErrorCode::KeysetUnknown);
    };

    every_send_leaves_an_audit_record => |mode: Mode| async move {
        let (instance, provider) = simple(mode).await;
        let token = instance.setup.seal("token", b"SEALCANARY-token", &policy(&json!({ "rules": [plain_rule(&provider, &bearer())] }))).await;
        let response = instance.client.send(get(&url(&provider, "/quiet?q=SECRETQUERY"), &[("token", &token)])).await.unwrap();
        text(response).await;
        let _ = instance.client.send(get(&format!("http://127.0.0.1:{}/", provider.port()), &[("token", &token)])).await;
        let records = instance.setup.audit_records();
        let sends: Vec<&Value> = records.iter().filter(|record| record["op"] == "send").collect();
        assert_eq!(sends.len(), 2);
        assert_eq!(sends[0]["outcome"], "ok");
        assert_eq!(sends[0]["path"], "/quiet");
        assert_eq!(sends[1]["outcome"], "refused");
        assert_eq!(sends[1]["code"], "POLICY_DENIED");
        let expected_caller = if mode == Mode::InProcess { "in-process" } else { "test-app" };
        assert_eq!(sends[0]["caller"], expected_caller);
        assert!(!std::fs::read_to_string(&instance.setup.audit).unwrap().contains("SECRETQUERY"));
    };

    acceptance_a_canary_never_appears_in_logs_audit_or_errors => |mode: Mode| async move {
        let (instance, provider) = simple(mode).await;
        let canary = Canary::generate().unwrap();
        let mut registry = CanaryRegistry::new();
        registry.register(&canary);
        let value = instance.setup.seal("token", canary.value().as_bytes(), &policy(&json!({ "rules": [plain_rule(&provider, &json!({ "header": { "name": "X-Key", "format": "{}" } }))] }))).await;

        provider.respond("/canned", CannedResponse::ok("text/plain", b"fine"));
        let mut seen = Vec::new();
        let response = instance.client.send(get(&url(&provider, "/canned"), &[("token", &value)])).await.unwrap();
        seen.push(format!("{:?}", response.response.headers()));
        seen.push(text(response).await);
        for attempt in [
            instance.client.send(get(&format!("http://127.0.0.1:{}/", provider.port()), &[("token", &value)])).await,
            instance.client.send(get(&url(&provider, "/"), &[("wrong", &value)])).await,
        ] {
            match attempt {
                Ok(response) => seen.push(text(response).await),
                Err(error) => seen.push(format!("{error} {error:?}")),
            }
        }
        for text in &seen {
            assert!(registry.scan("caller", text).is_empty(), "{text}");
        }
        let audit = std::fs::read_to_string(&instance.setup.audit).unwrap();
        assert!(registry.scan("audit", &audit).is_empty());
        assert!(registry.scan("logs", &instance.logs()).is_empty());
        assert!(provider.received().iter().any(|received| received.header("x-key") == Some(canary.value())));
    };
}

#[tokio::test]
async fn a_streamed_body_reports_no_exact_size_before_it_ends() {
    let (instance, provider) = simple(Mode::Unix).await;
    let token = instance
        .setup
        .seal(
            "token",
            b"x",
            &policy(&json!({ "rules": [plain_rule(&provider, &bearer())] })),
        )
        .await;
    let response = instance
        .client
        .send(get(&url(&provider, "/zeros/10"), &[("token", &token)]))
        .await
        .unwrap();
    assert!(response.response.body().size_hint().exact().is_none());
    text(response).await;
}

const ASSUME_ROLE: &[u8] = br#"<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials><AccessKeyId>ASIAEXAMPLE</AccessKeyId><SecretAccessKey>sk-plaintext</SecretAccessKey><SessionToken>st-plaintext</SessionToken></Credentials></AssumeRoleResult></AssumeRoleResponse>"#;

mode_matrix! {
    named_xml_response_fields_are_sealed => |mode: Mode| async move {
        let (instance, provider) = simple(mode).await;
        provider.respond("/sts", CannedResponse::ok("text/xml", ASSUME_ROLE));
        let credentials = "AssumeRoleResponse/AssumeRoleResult/Credentials";
        let mut rule = plain_rule(&provider, &json!({ "form_field": { "name": "client_secret" } }));
        rule["seal_response"] = json!({
            "format": "xml",
            "fields": [
                { "at": format!("{credentials}/SecretAccessKey"), "as": "secret_key", "policy": "api" },
                { "at": format!("{credentials}/SessionToken"), "as": "session_token", "policy": "api" },
            ]
        });
        let policy = policy(&json!({ "rules": [rule], "definitions": { "api": { "rules": [plain_rule(&provider, &bearer())] } } }));
        let secret = instance.setup.seal("client_secret", b"SEALCANARY-client-secret", &policy).await;
        let response = instance.client.send(post_form(&url(&provider, "/sts"), &[("client_secret", &secret)])).await.unwrap();
        let sealed = response.sealed_fields.clone();
        let body = text(response).await;
        assert!(!body.contains("sk-plaintext") && !body.contains("st-plaintext"), "{body}");
        assert!(body.contains("<AccessKeyId>ASIAEXAMPLE</AccessKeyId>"));
        let (plaintext, _) = instance.setup.open("secret_key", &sealed[&field("secret_key")]).await;
        assert_eq!(plaintext, b"sk-plaintext");
    };

    a_client_certificate_reaches_the_provider => |mode: Mode| async move {
        let clients = seal_testkit::pki::TestPki::new("client CA");
        let server = seal_testkit::pki::TestPki::new("provider CA");
        let provider = MockProvider::tls_with(&server, seal_testkit::mock_provider::Alpn::Both, &[HOST], Some(&clients.ca_der)).await;
        let instance = start_trusting(mode, Options::default(), &[provider.ca().unwrap()]).await;
        let issued = clients.client("tenant-a");
        let policy = policy(&json!({ "rules": [{
            "destination": { "scheme": "https", "host": HOST, "port": provider.port() },
            "inject": { "client_cert": { "cert": { "literal": issued.cert_pem } } },
        }] }));
        let key = instance.setup.seal("client_key", issued.key_pem.as_bytes(), &policy).await;
        let target = format!("https://{HOST}:{}/quiet", provider.port());
        for _ in 0..2 {
            let response = instance.client.send(get(&target, &[("client_key", &key)])).await.unwrap();
            assert_eq!(response.response.status(), 200);
            text(response).await;
        }
        assert_eq!(provider.client_certificates(), [Some(issued.cert_der.as_ref().to_vec())], "one connection, reused");

        let mut registry = CanaryRegistry::new();
        registry.register(&Canary::from_value(issued.key_pem.trim()));
        assert!(registry.scan("logs", &instance.logs()).is_empty());
    };
}

fn pg_policy(server: &seal_testkit::mock_postgres::MockPostgres) -> Policy {
    policy(&json!({ "rules": [{
        "destination": {
            "scheme": "postgres", "host": HOST, "port": server.port(),
            "databases": ["app"], "user": { "literal": "app_user" },
            "tls": { "ca": server.ca_pem },
        },
        "inject": { "pg_password": {} },
    }] }))
}

fn pg_request(
    server: &seal_testkit::mock_postgres::MockPostgres,
    password: &seal_format::Envelope,
) -> seal_client::ConnectRequest {
    seal_client::ConnectRequest {
        keyset: keyset(),
        item: item(),
        sealed: std::collections::BTreeMap::from([(field("password"), password.clone().into())]),
        plain: std::collections::BTreeMap::new(),
        host: HOST.to_owned(),
        port: server.port(),
    }
}

fn pg_startup() -> Vec<u8> {
    let mut body = (3_u32 << 16).to_be_bytes().to_vec();
    body.extend_from_slice(b"user\0app_user\0database\0app\0\0");
    let mut packet = u32::try_from(body.len() + 4)
        .unwrap()
        .to_be_bytes()
        .to_vec();
    packet.extend_from_slice(&body);
    packet
}

mode_matrix! {
    a_postgres_session_logs_in_and_relays => |mode: Mode| async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let server = seal_testkit::mock_postgres::MockPostgres::start_scram(HOST, b"SEALCANARY-password").await;
        let instance = start(mode, Options::default(), &[]).await;
        let password = instance.setup.seal("password", b"SEALCANARY-password", &pg_policy(&server)).await;
        let mut stream = instance.client.connect_pg(pg_request(&server, &password)).await.unwrap();
        stream.write_all(&pg_startup()).await.unwrap();
        let mut hello = [0; 15];
        stream.read_exact(&mut hello).await.unwrap();
        assert_eq!((hello[0], hello[9]), (b'R', b'Z'));
        let large = vec![7_u8; 300_000];
        stream.write_all(&large).await.unwrap();
        let mut echo = vec![0; large.len()];
        stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(echo, large);
        drop(stream);
        assert_eq!(server.startup_param(0, "user").as_deref(), Some("app_user"));
    };

    a_postgres_session_the_policy_refuses_fails_to_open => |mode: Mode| async move {
        let server = seal_testkit::mock_postgres::MockPostgres::start_scram(HOST, b"SEALCANARY-password").await;
        let instance = start(mode, Options::default(), &[]).await;
        let password = instance.setup.seal("password", b"SEALCANARY-password", &pg_policy(&server)).await;
        let mut request = pg_request(&server, &password);
        request.port += 1;
        let error = instance.client.connect_pg(request).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::PolicyDenied);
        assert!(server.packets().is_empty());
    };

    a_postgres_cancel_goes_through_a_session_of_its_own => |mode: Mode| async move {
        use tokio::io::AsyncWriteExt;
        let server = seal_testkit::mock_postgres::MockPostgres::start_scram(HOST, b"SEALCANARY-password").await;
        let instance = start(mode, Options::default(), &[]).await;
        let password = instance.setup.seal("password", b"SEALCANARY-password", &pg_policy(&server)).await;
        let mut stream = instance.client.connect_pg(pg_request(&server, &password)).await.unwrap();
        let mut cancel = 16_u32.to_be_bytes().to_vec();
        cancel.extend_from_slice(&80_877_102_u32.to_be_bytes());
        cancel.extend_from_slice(&[0, 0, 0, 42, 1, 2, 3, 4]);
        stream.write_all(&cancel).await.unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while server.packets().is_empty() && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(server.packets()[0], cancel[4..]);
    };
}

macro_rules! ssh_fixture {
    ($name:literal) => {
        include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../seal-broker/tests/fixtures/ssh/",
            $name
        ))
    };
}

const SSH_USER: &str = "ingest";
const SSH_PASSWORD: &str = "SEALCANARY-ssh-password";

/// A `.pub` file as a rule pins it: the algorithm and the key, without the comment.
fn ssh_pinned(file: &str) -> String {
    file.split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ")
}

async fn ssh_server() -> seal_testkit::mock_ssh::MockSsh {
    seal_testkit::mock_ssh::MockSsh::start(seal_testkit::mock_ssh::Setup::from_openssh(
        ssh_fixture!("host_ed25519"),
        SSH_USER,
        SSH_PASSWORD,
        &[ssh_fixture!("user_ed25519.pub")],
    ))
    .await
}

fn ssh_policy(server: &seal_testkit::mock_ssh::MockSsh, host_key: &str, inject: Value) -> Policy {
    policy(&json!({ "rules": [{
        "destination": {
            "scheme": "ssh", "host": HOST, "port": server.port,
            "user": { "literal": SSH_USER },
            "host_keys": [ssh_pinned(host_key)],
        },
        "allow_private_destination": true,
        "inject": inject,
    }] }))
}

fn ssh_request(
    server: &seal_testkit::mock_ssh::MockSsh,
    name: &str,
    value: &seal_format::Envelope,
) -> seal_client::SshConnectRequest {
    seal_client::SshConnectRequest {
        keyset: keyset(),
        item: item(),
        sealed: std::collections::BTreeMap::from([(field(name), value.clone().into())]),
        plain: std::collections::BTreeMap::new(),
        host: HOST.to_owned(),
        port: server.port,
        channel: seal_client::SshChannel::Sftp,
    }
}

/// The records of SSH sessions, which a session writes when it begins and when it ends.
async fn ssh_records(instance: &Instance, count: usize) -> Vec<Value> {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let records: Vec<Value> = instance
            .setup
            .audit_records()
            .into_iter()
            .filter(|record| record["op"] == "connect" && record["method"] == "sftp")
            .collect();
        if records.len() >= count || std::time::Instant::now() >= deadline {
            return records;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

mode_matrix! {
    an_ssh_session_logs_in_with_a_key_and_relays_its_channel => |mode: Mode| async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let server = ssh_server().await;
        let instance = start(mode, Options::default(), &[]).await;
        let key = instance.setup.seal(
            "key",
            ssh_fixture!("user_ed25519").as_bytes(),
            &ssh_policy(&server, ssh_fixture!("host_ed25519.pub"), json!({ "ssh_key": {} })),
        ).await;
        let mut stream = instance.client.connect_ssh(ssh_request(&server, "key", &key)).await.unwrap();
        // The session began before the stream was handed over.
        let records = ssh_records(&instance, 1).await;
        assert_eq!(records[0]["outcome"], "started");
        let large = vec![7_u8; 300_000];
        stream.write_all(&large).await.unwrap();
        let mut echo = vec![0; large.len()];
        stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(echo, large);
        stream.shutdown().await.unwrap();
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).await.unwrap();
        assert!(rest.is_empty());
        let records = ssh_records(&instance, 2).await;
        assert_eq!(records[1]["outcome"], "ok");
        assert_eq!(records[1]["bytes_in"], 300_000);
        server.seen(|seen| {
            assert_eq!(seen.subsystems, ["sftp"]);
            assert_eq!(seen.attempts.last(), Some(&"publickey"));
        });
    };

    an_ssh_session_logs_in_with_a_password => |mode: Mode| async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let server = ssh_server().await;
        let instance = start(mode, Options::default(), &[]).await;
        let password = instance.setup.seal(
            "password",
            SSH_PASSWORD.as_bytes(),
            &ssh_policy(&server, ssh_fixture!("host_ed25519.pub"), json!({ "ssh_password": {} })),
        ).await;
        let mut stream = instance.client.connect_ssh(ssh_request(&server, "password", &password)).await.unwrap();
        stream.write_all(b"sftp").await.unwrap();
        let mut echo = [0; 4];
        stream.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"sftp");
        server.seen(|seen| assert_eq!(seen.attempts, ["password"]));
    };

    an_ssh_server_without_the_pinned_host_key_is_refused_with_its_code => |mode: Mode| async move {
        let server = ssh_server().await;
        let instance = start(mode, Options::default(), &[]).await;
        // Pinned to another Ed25519 key than the server's.
        let password = instance.setup.seal(
            "password",
            SSH_PASSWORD.as_bytes(),
            &ssh_policy(&server, ssh_fixture!("user_ed25519.pub"), json!({ "ssh_password": {} })),
        ).await;
        let error = instance.client.connect_ssh(ssh_request(&server, "password", &password)).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::SshHostKey);
        server.seen(|seen| assert!(seen.attempts.is_empty(), "no login was tried"));
        let records = ssh_records(&instance, 1).await;
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["outcome"], "failed");
        assert_eq!(records[0]["code"], "SSH_HOST_KEY");
    };

    an_ssh_login_the_server_refuses_is_refused_with_its_code => |mode: Mode| async move {
        let server = ssh_server().await;
        let instance = start(mode, Options::default(), &[]).await;
        let password = instance.setup.seal(
            "password",
            b"SEALCANARY-not-the-password",
            &ssh_policy(&server, ssh_fixture!("host_ed25519.pub"), json!({ "ssh_password": {} })),
        ).await;
        let error = instance.client.connect_ssh(ssh_request(&server, "password", &password)).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::SshAuthFailed);
    };

    an_ssh_session_the_policy_refuses_fails_to_open => |mode: Mode| async move {
        let server = ssh_server().await;
        let instance = start(mode, Options::default(), &[]).await;
        let password = instance.setup.seal(
            "password",
            SSH_PASSWORD.as_bytes(),
            &ssh_policy(&server, ssh_fixture!("host_ed25519.pub"), json!({ "ssh_password": {} })),
        ).await;
        let mut request = ssh_request(&server, "password", &password);
        request.port += 1;
        let error = instance.client.connect_ssh(request).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::PolicyDenied);
        server.seen(|seen| assert!(seen.attempts.is_empty()));
    };
}

fn exec_request(
    server: &seal_testkit::mock_ssh::MockSsh,
    value: &seal_format::Envelope,
    command: &str,
) -> seal_client::SshExecRequest {
    seal_client::SshExecRequest {
        keyset: keyset(),
        item: item(),
        sealed: std::collections::BTreeMap::from([(field("key"), value.clone().into())]),
        plain: std::collections::BTreeMap::new(),
        host: HOST.to_owned(),
        port: server.port,
        command: command.to_owned(),
    }
}

async fn exec_key(
    instance: &Instance,
    server: &seal_testkit::mock_ssh::MockSsh,
) -> seal_format::Envelope {
    instance
        .setup
        .seal(
            "key",
            ssh_fixture!("user_ed25519").as_bytes(),
            &ssh_policy(
                server,
                ssh_fixture!("host_ed25519.pub"),
                json!({ "ssh_key": {} }),
            ),
        )
        .await
}

/// Reads a command's output and error output to their ends, together.
async fn exec_output(exec: &mut seal_client::SshExec) -> (Vec<u8>, Vec<u8>) {
    use tokio::io::AsyncReadExt;
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let (read_out, read_err) = tokio::join!(
        exec.stdout.read_to_end(&mut out),
        exec.stderr.read_to_end(&mut err)
    );
    read_out.unwrap();
    read_err.unwrap();
    (out, err)
}

/// The records of SSH commands that have ended.
async fn exec_records(instance: &Instance, count: usize) -> Vec<Value> {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let records: Vec<Value> = instance
            .setup
            .audit_records()
            .into_iter()
            .filter(|record| record["method"] == "exec" && record["outcome"] != "started")
            .collect();
        if records.len() >= count || std::time::Instant::now() >= deadline {
            return records;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

mode_matrix! {
    an_ssh_command_returns_its_output_error_output_and_exit => |mode: Mode| async move {
        let server = ssh_server().await;
        let instance = start(mode, Options::default(), &[]).await;
        let key = exec_key(&instance, &server).await;
        let mut exec = instance.client.ssh_exec(exec_request(&server, &key, "echo hello")).await.unwrap();
        assert_eq!(exec_output(&mut exec).await, (b"hello\n".to_vec(), Vec::new()));
        assert_eq!(exec.exit.await.unwrap(), seal_client::SshExit::Status(0));
        let mut exec = instance.client.ssh_exec(exec_request(&server, &key, "fail 3")).await.unwrap();
        assert_eq!(exec_output(&mut exec).await, (Vec::new(), b"oops\n".to_vec()));
        assert_eq!(exec.exit.await.unwrap(), seal_client::SshExit::Status(3));
        let exec = instance.client.ssh_exec(exec_request(&server, &key, "kill")).await.unwrap();
        assert_eq!(exec.exit.await.unwrap(), seal_client::SshExit::Signal("KILL".to_owned()));
        let records = exec_records(&instance, 3).await;
        assert_eq!(records[0]["command"], "echo hello");
        assert_eq!(records[0]["exit_status"], 0);
        assert_eq!(records[1]["exit_status"], 3);
        assert_eq!(records[2]["exit_signal"], "KILL");
    };

    an_ssh_command_reads_its_input_to_the_end => |mode: Mode| async move {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let server = ssh_server().await;
        let instance = start(mode, Options::default(), &[]).await;
        let key = exec_key(&instance, &server).await;
        let exec = instance.client.ssh_exec(exec_request(&server, &key, "cat")).await.unwrap();
        let seal_client::SshExec { stdout, exit, .. } = exec;
        let (mut reader, mut writer) = tokio::io::split(stdout);
        let input = vec![3_u8; 300_000];
        let (written, echoed) = tokio::join!(
            async {
                writer.write_all(&input).await.unwrap();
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
        assert_eq!(exit.await.unwrap(), seal_client::SshExit::Status(0));
    };

    an_ssh_command_the_application_drops_is_sent_term => |mode: Mode| async move {
        let server = ssh_server().await;
        let instance = start(mode, Options::default(), &[]).await;
        let key = exec_key(&instance, &server).await;
        let exec = instance.client.ssh_exec(exec_request(&server, &key, "sleep")).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(exec);
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while server.seen(|seen| seen.signals.is_empty()) {
            assert!(std::time::Instant::now() < deadline, "no signal");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        server.seen(|seen| assert_eq!(seen.signals, ["TERM"]));
        let records = exec_records(&instance, 1).await;
        assert_eq!(records[0]["outcome"], "cancelled");
    };

    an_ssh_command_that_is_refused_fails_with_its_code => |mode: Mode| async move {
        let server = ssh_server().await;
        let instance = start(mode, Options::default(), &[]).await;
        let key = exec_key(&instance, &server).await;
        let error = instance.client.ssh_exec(exec_request(&server, &key, "refuse")).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::PolicyDenied);
        let error = instance.client.ssh_exec(exec_request(&server, &key, "")).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::BadRequest);
        let wrong_host = instance.setup.seal(
            "key",
            ssh_fixture!("user_ed25519").as_bytes(),
            &ssh_policy(&server, ssh_fixture!("user_ed25519.pub"), json!({ "ssh_key": {} })),
        ).await;
        let error = instance.client.ssh_exec(exec_request(&server, &wrong_host, "echo hi")).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::SshHostKey);
        server.seen(|seen| assert_eq!(seen.commands, ["refuse"]));
    };
}

/// The harness's scan finds a sealed secret wherever seal wrote it: here, planted in
/// the audit file.
#[tokio::test]
#[should_panic(expected = "a sealed secret appeared")]
async fn the_harness_finds_a_leaked_secret() {
    let provider = MockProvider::plain().await;
    let instance = start(Mode::InProcess, Options::default(), &[&provider]).await;
    let policy = policy(&json!({ "rules": [plain_rule(&provider, &bearer())] }));
    instance
        .setup
        .seal("token", b"SEALCANARY-planted", &policy)
        .await;
    let encoded = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        "SEALCANARY-planted",
    );
    std::fs::write(
        &instance.setup.audit,
        format!("{{\"leak\":\"{encoded}\"}}\n"),
    )
    .unwrap();
}

// FTPS.

const FTP_USER: &str = "ingest";
const FTP_PASSWORD: &str = "SEALCANARY-ftp-password";

struct Ftps {
    mock: seal_testkit::mock_ftps::MockFtps,
    pin: String,
}

async fn ftps_server() -> Ftps {
    let certificate = seal_testkit::pki::TestPki::self_signed(&[HOST]);
    let pin = seal_format::policy::SpkiPin::of_public_key(&certificate.spki_der)
        .as_str()
        .to_owned();
    let mut setup = seal_testkit::mock_ftps::Setup::new(certificate, FTP_USER, FTP_PASSWORD);
    setup
        .files
        .insert("files/report.csv".to_owned(), b"id,total\n1,42\n".to_vec());
    Ftps {
        mock: seal_testkit::mock_ftps::MockFtps::start(setup).await,
        pin,
    }
}

impl Ftps {
    fn policy(&self) -> Policy {
        policy(&json!({ "rules": [{
            "destination": {
                "scheme": "ftps", "host": HOST, "port": self.mock.port,
                "user": { "literal": FTP_USER },
                "tls": { "pin": [self.pin] },
            },
            "allow_private_destination": true,
            "inject": { "ftp_password": {} },
        }] }))
    }

    fn request(
        &self,
        value: &seal_format::Envelope,
        operation: seal_client::FtpOperation,
    ) -> seal_client::FtpRequest {
        seal_client::FtpRequest {
            keyset: keyset(),
            item: item(),
            sealed: std::collections::BTreeMap::from([(field("password"), value.clone().into())]),
            plain: std::collections::BTreeMap::new(),
            host: HOST.to_owned(),
            port: self.mock.port,
            operation,
        }
    }
}

fn transfer(reply: seal_client::FtpReply) -> seal_client::FtpTransfer {
    match reply {
        seal_client::FtpReply::Transfer(transfer) => transfer,
        other => panic!("not a transfer: {other:?}"),
    }
}

/// The records of FTPS sessions.
async fn ftp_records(instance: &Instance, count: usize) -> Vec<Value> {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let records: Vec<Value> = instance
            .setup
            .audit_records()
            .into_iter()
            .filter(|record| record["op"] == "ftp")
            .collect();
        if records.len() >= count || std::time::Instant::now() >= deadline {
            return records;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

mode_matrix! {
    ftps_operations_work_through_seal => |mode: Mode| async move {
        use seal_client::{FtpEntryKind, FtpOperation, FtpReply};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let server = ftps_server().await;
        let instance = start(mode, Options::default(), &[]).await;
        let value = instance.setup.seal("password", FTP_PASSWORD.as_bytes(), &server.policy()).await;

        // An upload, as an application should: under a temporary name, renamed once
        // seal says the server took all of it.
        let file: Vec<u8> = (0..2_500_000_u32).map(|index| (index % 253) as u8).collect();
        let mut upload = transfer(
            instance.client.ftp(server.request(&value, FtpOperation::Put("files/upload.part".to_owned()))).await.unwrap(),
        );
        upload.stream.write_all(&file).await.unwrap();
        upload.stream.shutdown().await.unwrap();
        upload.done.await.unwrap();
        let renamed = instance.client.ftp(server.request(&value, FtpOperation::Rename {
            from: "files/upload.part".to_owned(),
            to: "files/upload.bin".to_owned(),
        })).await.unwrap();
        assert!(matches!(renamed, FtpReply::Done));
        assert_eq!(server.mock.file("files/upload.bin").unwrap(), file);

        let mut download = transfer(
            instance.client.ftp(server.request(&value, FtpOperation::Get("files/upload.bin".to_owned()))).await.unwrap(),
        );
        let mut back = Vec::new();
        download.stream.read_to_end(&mut back).await.unwrap();
        download.done.await.unwrap();
        assert_eq!(back, file);

        let FtpReply::Listing(entries) = instance.client.ftp(server.request(&value, FtpOperation::List("files".to_owned()))).await.unwrap() else {
            panic!("not a listing");
        };
        let names: Vec<(&str, FtpEntryKind, Option<u64>)> = entries
            .iter()
            .map(|entry| (entry.name.as_str(), entry.kind, entry.size))
            .collect();
        assert_eq!(names, [
            ("report.csv", FtpEntryKind::File, Some(14)),
            ("upload.bin", FtpEntryKind::File, Some(2_500_000)),
        ]);
        for operation in [
            FtpOperation::Mkdir("archive".to_owned()),
            FtpOperation::Rmdir("archive".to_owned()),
            FtpOperation::Delete("files/upload.bin".to_owned()),
        ] {
            assert!(matches!(instance.client.ftp(server.request(&value, operation)).await.unwrap(), FtpReply::Done));
        }
        assert!(server.mock.file("files/upload.bin").is_none());
        server.mock.seen(|seen| assert!(seen.resumed.iter().all(|resumed| *resumed)));

        let records = ftp_records(&instance, 9).await;
        let operations: Vec<(&str, &str)> = records
            .iter()
            .map(|record| (record["method"].as_str().unwrap(), record["outcome"].as_str().unwrap()))
            .collect();
        assert_eq!(operations, [
            ("put", "started"), ("put", "ok"), ("rename", "ok"),
            ("get", "started"), ("get", "ok"), ("list", "ok"),
            ("mkdir", "ok"), ("rmdir", "ok"), ("delete", "ok"),
        ]);
        assert_eq!(records[1]["bytes_in"], 2_500_000);
        assert_eq!(records[2]["to"], "files/upload.bin");
    };

    ftps_refusals_come_back_with_their_codes => |mode: Mode| async move {
        use seal_client::FtpOperation;
        let server = ftps_server().await;
        let instance = start(mode, Options::default(), &[]).await;
        let value = instance.setup.seal("password", FTP_PASSWORD.as_bytes(), &server.policy()).await;
        let error = instance.client.ftp(server.request(&value, FtpOperation::Get("missing".to_owned()))).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::FtpRefused, "{error}");
        assert!(error.detail.ends_with("550"), "{error}");
        let error = instance.client.ftp(server.request(&value, FtpOperation::Delete("missing".to_owned()))).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::FtpRefused);

        let wrong = instance.setup.seal("password", b"SEALCANARY-not-the-ftp-password", &server.policy()).await;
        let error = instance.client.ftp(server.request(&wrong, FtpOperation::List(String::new()))).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::FtpAuthFailed);

        let other = seal_testkit::pki::TestPki::self_signed(&[HOST]);
        let mut pinned_elsewhere = server.policy();
        if let seal_format::policy::Destination::Ftps { tls, .. } = &mut pinned_elsewhere.rules[0].destination {
            *tls = seal_format::policy::FtpsTls::Pin(vec![seal_format::policy::SpkiPin::of_public_key(&other.spki_der)]);
        }
        let elsewhere = instance.setup.seal("password", FTP_PASSWORD.as_bytes(), &pinned_elsewhere).await;
        let error = instance.client.ftp(server.request(&elsewhere, FtpOperation::List(String::new()))).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::UpstreamTls);

        let error = instance.client.ftp(server.request(&value, FtpOperation::Get("a\r\nDELE files/report.csv".to_owned()))).await.err().unwrap();
        assert_eq!(error.code, ErrorCode::BadRequest);
        assert!(server.mock.file("files/report.csv").is_some());
        // The password went only where it belongs, and once per login.
        server.mock.seen(|seen| {
            assert!(seen.passwords.iter().all(|password| password.starts_with("SEALCANARY")));
        });
    };

    an_ftps_upload_the_application_drops_unfinished_is_not_completed => |mode: Mode| async move {
        use seal_client::FtpOperation;
        use tokio::io::AsyncWriteExt;
        let server = ftps_server().await;
        let instance = start(mode, Options::default(), &[]).await;
        let value = instance.setup.seal("password", FTP_PASSWORD.as_bytes(), &server.policy()).await;
        let mut upload = transfer(
            instance.client.ftp(server.request(&value, FtpOperation::Put("files/partial.bin".to_owned()))).await.unwrap(),
        );
        upload.stream.write_all(&[1; 200_000]).await.unwrap();
        // Dropped without being shut down: abandoned, not ended.
        drop(upload.stream);
        let error = upload.done.await.unwrap_err();
        assert_ne!(error.code, ErrorCode::FtpRefused, "{error}");
        let records = ftp_records(&instance, 2).await;
        assert_eq!(records[1]["outcome"], "cancelled", "{records:?}");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert!(server.mock.file("files/partial.bin").is_none());
    };

    ftps_large_listing_with_long_names_streams_over_grpc => |mode: Mode| async move {
        use seal_client::{FtpOperation, FtpReply};
        // 1,200 entries with 150-byte names (~220 KiB total), exceeding the 128 KiB
        // gRPC max_encoding_message_size if batched by fixed count (F-04).
        let raw: Vec<u8> = (0..1200)
            .map(|i| format!("type=file;size=1; {prefix}-{i:04}.csv\r\n", prefix = "x".repeat(140)))
            .collect::<String>()
            .into_bytes();
        let certificate = seal_testkit::pki::TestPki::self_signed(&[HOST]);
        let pin = seal_format::policy::SpkiPin::of_public_key(&certificate.spki_der)
            .as_str()
            .to_owned();
        let mut setup = seal_testkit::mock_ftps::Setup::new(certificate, FTP_USER, FTP_PASSWORD);
        setup.raw_listing = Some(raw);
        let server = Ftps {
            mock: seal_testkit::mock_ftps::MockFtps::start(setup).await,
            pin,
        };
        let instance = start(mode, Options::default(), &[]).await;
        let value = instance.setup.seal("password", FTP_PASSWORD.as_bytes(), &server.policy()).await;
        let FtpReply::Listing(entries) = instance
            .client
            .ftp(server.request(&value, FtpOperation::List(String::new())))
            .await
            .unwrap()
        else {
            panic!("not a listing");
        };
        assert_eq!(entries.len(), 1200);
        assert_eq!(entries[0].name, format!("{}-0000.csv", "x".repeat(140)));
        assert_eq!(entries[1199].name, format!("{}-1199.csv", "x".repeat(140)));
    };
}
