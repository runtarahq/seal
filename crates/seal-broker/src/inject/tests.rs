use std::collections::BTreeSet;

use seal_format::Policy;
use seal_format::policy::Method;
use serde_json::{Value, json};

use super::*;
use crate::matcher::{Endpoint, RequestHead, decide};

const URL: &str = "https://api.example.com/v2/orders";

fn field(name: &str) -> FieldName {
    FieldName::new(name).unwrap()
}

fn one_rule(inject: &Value) -> Policy {
    let value = json!({ "rules": [{
        "destination": { "scheme": "https", "host": "api.example.com" },
        "inject": inject,
    }] });
    Policy::from_json(value.to_string().as_bytes()).unwrap()
}

/// Builds the head for one field with this injection, secret and body.
fn head_for_body(inject: &Value, secret: &[u8], body: &[u8]) -> Result<Outgoing, BrokerError> {
    let target = Target::parse(URL).unwrap();
    let policies = BTreeMap::from([(field("secret"), one_rule(inject))]);
    let plain = BTreeSet::new();
    let plan = decide(
        &policies,
        &RequestHead {
            endpoint: Endpoint::Http(&target),
            method: Method::Get,
            header_names: &[],
            plain: &plain,
            presign: false,
        },
    )
    .unwrap();
    let secrets = BTreeMap::from([(field("secret"), Secret::new(secret))]);
    let plain = BTreeMap::new();
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    build_head(
        &plan,
        &target,
        &headers,
        &Sources {
            secrets: &secrets,
            plain: &plain,
        },
        std::time::SystemTime::now(),
        Some(body),
    )
}

/// Builds the head for one field with this injection and secret.
fn head_for(
    inject: &Value,
    secret: &[u8],
    url: &str,
    caller: &HeaderMap,
) -> Result<Outgoing, BrokerError> {
    let target = Target::parse(url).unwrap();
    let policies = BTreeMap::from([(field("secret"), one_rule(inject))]);
    let plain = BTreeSet::new();
    let plan = decide(
        &policies,
        &RequestHead {
            endpoint: Endpoint::Http(&target),
            method: Method::Get,
            header_names: &[],
            plain: &plain,
            presign: false,
        },
    )
    .unwrap();
    let secrets = BTreeMap::from([(field("secret"), Secret::new(secret))]);
    let plain = BTreeMap::new();
    build_head(
        &plan,
        &target,
        caller,
        &Sources {
            secrets: &secrets,
            plain: &plain,
        },
        std::time::SystemTime::now(),
        None,
    )
}

fn headers(entries: &[(&str, &str)]) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in entries {
        map.append(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    map
}

fn bearer() -> Value {
    json!({ "header": { "name": "Authorization", "format": "Bearer {}" } })
}

#[test]
fn a_header_uses_the_template_and_is_marked_sensitive() {
    let head = head_for(&bearer(), b"s3cret", URL, &HeaderMap::new()).unwrap();
    let value = &head.headers["authorization"];
    assert_eq!(value, "Bearer s3cret");
    assert!(value.is_sensitive());
    assert!(head.body.is_none());
    assert_eq!(&*head.path_and_query, "/v2/orders");
}

#[test]
fn a_template_can_have_text_after_the_secret() {
    let inject = json!({ "header": { "name": "X-Key", "format": "a {} b" } });
    let head = head_for(&inject, b"s3cret", URL, &HeaderMap::new()).unwrap();
    assert_eq!(head.headers["x-key"], "a s3cret b");
}

#[test]
fn a_secret_that_is_not_valid_in_a_header_is_refused_and_not_echoed() {
    for secret in [&b"a\r\nX-Evil: 1"[..], b"a\nb", b"\0"] {
        let error = head_for(&bearer(), secret, URL, &HeaderMap::new()).unwrap_err();
        assert_eq!(error.code(), ErrorCode::BadRequest);
        assert!(!error.to_string().contains("Evil"));
    }
}

fn path(prefix: &str) -> Value {
    json!({ "path": { "prefix": prefix } })
}

#[test]
fn a_path_injection_goes_before_the_callers_path() {
    let url = "https://api.example.com/sendMessage?chat_id=1";
    let head = head_for(&path("/bot{}"), b"123:AA-b_c", url, &HeaderMap::new()).unwrap();
    assert_eq!(
        &*head.path_and_query,
        "/bot123:AA-b_c/sendMessage?chat_id=1"
    );
    assert_eq!(head.injected.len(), 1);
    assert_eq!(head.injected[0].as_slice(), b"123:AA-b_c");

    let head = head_for(&path("/v1/{}/api"), b"key", URL, &HeaderMap::new()).unwrap();
    assert_eq!(&*head.path_and_query, "/v1/key/api/v2/orders");
    assert!(head.injected.is_empty());
}

#[test]
fn a_secret_in_a_path_cannot_add_a_segment_or_end_the_path() {
    let raw = b"a/../b?c#d%2e e\xff";
    let encoded = b"a%2F..%2Fb%3Fc%23d%252e%20e%FF";
    let head = head_for(&path("/bot{}"), raw, URL, &HeaderMap::new()).unwrap();
    assert_eq!(
        &*head.path_and_query,
        "/bota%2F..%2Fb%3Fc%23d%252e%20e%FF/v2/orders"
    );
    assert_eq!(head.injected.len(), 2);
    assert_eq!(head.injected[0].as_slice(), encoded);
    assert_eq!(head.injected[1].as_slice(), raw);
}

#[test]
fn a_secret_that_would_make_a_dot_segment_or_an_empty_one_is_refused() {
    for (prefix, secret) in [
        ("/{}", &b"."[..]),
        ("/{}", b".."),
        ("/.{}", b"."),
        ("/{}.", b"."),
        ("/a/{}/b", b".."),
        ("/{}", b""),
        ("/bot{}", b""),
    ] {
        let error = head_for(&path(prefix), secret, URL, &HeaderMap::new()).unwrap_err();
        assert_eq!(error.code(), ErrorCode::BadRequest, "{prefix:?}");
    }
    head_for(&path("/bot{}"), b"..", URL, &HeaderMap::new()).unwrap();
}

#[test]
fn basic_auth_encodes_username_and_password() {
    let inject = json!({ "basic": { "username": { "literal": "user" } } });
    let head = head_for(&inject, b"hunter2", URL, &HeaderMap::new()).unwrap();
    // base64 of "user:hunter2".
    assert_eq!(head.headers["authorization"], "Basic dXNlcjpodW50ZXIy");
    assert!(head.headers["authorization"].is_sensitive());
}

#[test]
fn a_basic_auth_username_cannot_contain_a_colon() {
    let inject = json!({ "basic": { "username": { "literal": "us:er" } } });
    let error = head_for(&inject, b"x", URL, &HeaderMap::new()).unwrap_err();
    assert_eq!(error.code(), ErrorCode::BadRequest);
}

#[test]
fn parts_come_from_sealed_and_plain_fields() {
    let target = Target::parse(URL).unwrap();
    let policy = Policy::from_json(
        json!({ "rules": [{
            "destination": { "scheme": "https", "host": "api.example.com" },
            "inject": { "basic": { "username": { "field": "username" } } },
            "plain": ["username"],
        }] })
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    let names = BTreeSet::from([field("username")]);
    let plan = decide(
        &BTreeMap::from([(field("password"), policy.clone())]),
        &RequestHead {
            endpoint: Endpoint::Http(&target),
            method: Method::Get,
            header_names: &[],
            plain: &names,
            presign: false,
        },
    )
    .unwrap();
    let secrets = BTreeMap::from([(field("password"), Secret::new(b"hunter2"))]);
    let plain = BTreeMap::from([(field("username"), "user".to_owned())]);
    let head = build_head(
        &plan,
        &target,
        &HeaderMap::new(),
        &Sources {
            secrets: &secrets,
            plain: &plain,
        },
        std::time::SystemTime::now(),
        None,
    )
    .unwrap();
    assert_eq!(head.headers["authorization"], "Basic dXNlcjpodW50ZXIy");
}

#[test]
fn a_query_parameter_is_encoded_and_kept_after_the_callers() {
    let inject = json!({ "query": { "name": "api_key" } });
    let head = head_for(&inject, b"a b&c=d/+", URL, &HeaderMap::new()).unwrap();
    assert_eq!(
        &*head.path_and_query,
        "/v2/orders?api_key=a%20b%26c%3Dd%2F%2B"
    );
    let head = head_for(
        &inject,
        b"x",
        "https://api.example.com/a?b=1%202",
        &HeaderMap::new(),
    )
    .unwrap();
    assert_eq!(&*head.path_and_query, "/a?b=1%202&api_key=x");
}

// The caller's headers.

#[test]
fn hop_by_hop_headers_are_dropped() {
    let caller = headers(&[
        ("connection", "close, x-drop-me"),
        ("keep-alive", "timeout=5"),
        ("proxy-connection", "keep-alive"),
        ("te", "trailers"),
        ("trailer", "x-a"),
        ("transfer-encoding", "chunked"),
        ("upgrade", "websocket"),
        ("x-drop-me", "1"),
        ("x-keep-me", "1"),
    ]);
    let head = head_for(&bearer(), b"x", URL, &caller).unwrap();
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "x-drop-me",
    ] {
        assert!(!head.headers.contains_key(name), "{name}");
    }
    assert_eq!(head.headers["x-keep-me"], "1");
}

#[test]
fn host_always_comes_from_the_url() {
    let caller = headers(&[("host", "evil.example")]);
    let head = head_for(&bearer(), b"x", URL, &caller).unwrap();
    assert_eq!(head.headers["host"], "api.example.com");
    assert_eq!(head.headers.get_all("host").iter().count(), 1);
}

#[test]
fn proxy_headers_are_refused() {
    for name in [
        "proxy-authorization",
        "proxy-authenticate",
        "proxy-anything",
    ] {
        let error = head_for(&bearer(), b"x", URL, &headers(&[(name, "1")])).unwrap_err();
        assert_eq!(error.code(), ErrorCode::BadRequest, "{name}");
    }
}

#[test]
fn a_malformed_or_repeated_content_length_is_refused() {
    for caller in [
        headers(&[("content-length", "abc")]),
        headers(&[("content-length", "-1")]),
        headers(&[("content-length", "")]),
        headers(&[("content-length", "1, 2")]),
        headers(&[("content-length", "1"), ("content-length", "1")]),
    ] {
        let error = head_for(&bearer(), b"x", URL, &caller).unwrap_err();
        assert_eq!(error.code(), ErrorCode::BadRequest);
    }
    let head = head_for(&bearer(), b"x", URL, &headers(&[("content-length", "12")])).unwrap();
    assert_eq!(head.headers["content-length"], "12");
}

#[test]
fn repeated_caller_headers_are_kept() {
    let caller = headers(&[("x-a", "1"), ("x-a", "2")]);
    let head = head_for(&bearer(), b"x", URL, &caller).unwrap();
    assert_eq!(head.headers.get_all("x-a").iter().count(), 2);
}

#[test]
fn a_client_certificate_that_does_not_parse_is_refused() {
    let inject = json!({ "client_cert": { "cert": { "literal": "-----BEGIN CERTIFICATE-----" } } });
    let error = head_for(&inject, b"not a key", URL, &HeaderMap::new()).unwrap_err();
    assert_eq!(error.code(), ErrorCode::BadRequest);
}

// Body injection.

fn form_body(injected: &[(&str, &[u8])]) -> BodyInjection {
    BodyInjection::Form(
        injected
            .iter()
            .map(|(name, value)| ((*name).to_owned(), Zeroizing::new(value.to_vec())))
            .collect(),
    )
}

fn json_body(injected: &[(&str, &[u8])]) -> BodyInjection {
    BodyInjection::Json(
        injected
            .iter()
            .map(|(name, value)| ((*name).to_owned(), Zeroizing::new(value.to_vec())))
            .collect(),
    )
}

fn form_type() -> HeaderMap {
    headers(&[(
        "content-type",
        "application/x-www-form-urlencoded; charset=utf-8",
    )])
}

fn json_type() -> HeaderMap {
    headers(&[("content-type", "application/json")])
}

fn text(output: &[u8]) -> &str {
    std::str::from_utf8(output).unwrap()
}

#[test]
fn a_form_field_is_encoded_and_appended() {
    let output = apply_to_body(
        &form_body(&[("password", b"a b&c")]),
        &form_type(),
        b"user=me",
    )
    .unwrap();
    assert_eq!(text(&output), "user=me&password=a+b%26c");
    let output = apply_to_body(&form_body(&[("password", b"x")]), &form_type(), b"").unwrap();
    assert_eq!(text(&output), "password=x");
}

#[test]
fn the_caller_cannot_set_an_injected_form_field_even_encoded() {
    for body in [
        &b"password=x"[..],
        b"a=1&password=",
        b"pass%77ord=x",
        b"password",
    ] {
        let error =
            apply_to_body(&form_body(&[("password", b"s")]), &form_type(), body).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Conflict, "{}", text(body));
    }
    // Nor behind a separator some servers read and seal's parser does not.
    for body in [&b"a=1;password=x"[..], b"a=1;", b";"] {
        let error =
            apply_to_body(&form_body(&[("password", b"s")]), &form_type(), body).unwrap_err();
        assert_eq!(error.code(), ErrorCode::BadRequest, "{}", text(body));
    }
    apply_to_body(&form_body(&[("password", b"s")]), &form_type(), b"a=1%3B2").unwrap();
}

#[test]
fn form_injection_needs_a_form_body() {
    for caller in [
        HeaderMap::new(),
        json_type(),
        headers(&[("content-type", "text/plain")]),
    ] {
        let error = apply_to_body(&form_body(&[("a", b"s")]), &caller, b"x=1").unwrap_err();
        assert_eq!(error.code(), ErrorCode::BadRequest);
    }
}

#[test]
fn a_json_field_is_inserted() {
    let output = apply_to_body(
        &json_body(&[("/token", b"s3cret")]),
        &json_type(),
        br#"{"a":1}"#,
    )
    .unwrap();
    let value: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value, json!({ "a": 1, "token": "s3cret" }));
}

#[test]
fn a_json_field_creates_objects_on_the_way() {
    let output = apply_to_body(
        &json_body(&[("/auth/inner/token", b"s")]),
        &json_type(),
        br#"{"auth":{"x":1}}"#,
    )
    .unwrap();
    let value: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(
        value,
        json!({ "auth": { "x": 1, "inner": { "token": "s" } } })
    );
}

#[test]
fn a_json_pointer_is_unescaped() {
    let output = apply_to_body(&json_body(&[("/a~1b/c~0d", b"s")]), &json_type(), b"{}").unwrap();
    let value: Value = serde_json::from_slice(&output).unwrap();
    assert_eq!(value, json!({ "a/b": { "c~d": "s" } }));
}

#[test]
fn the_caller_cannot_set_an_injected_json_location() {
    for (pointer, body) in [
        ("/token", &br#"{"token":"mine"}"#[..]),
        ("/token", br#"{"token":null}"#),
        ("/token", br#"{"token":"escaped"}"#),
        ("/a/b", br#"{"a":{"b":1}}"#),
        ("/a/b", br#"{"a":"string"}"#),
        ("/a/b", br#"{"a":[1]}"#),
    ] {
        let error = apply_to_body(&json_body(&[(pointer, b"s")]), &json_type(), body).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Conflict, "{}", text(body));
    }
}

#[test]
fn json_injection_needs_a_json_object() {
    for body in [&b"[1]"[..], b"1", b"\"a\"", b"null", b"not json", b""] {
        let error = apply_to_body(&json_body(&[("/a", b"s")]), &json_type(), body).unwrap_err();
        assert_eq!(error.code(), ErrorCode::BadRequest, "{}", text(body));
    }
    let error = apply_to_body(&json_body(&[("/a", b"s")]), &form_type(), b"{}").unwrap_err();
    assert_eq!(error.code(), ErrorCode::BadRequest);
}

#[test]
fn json_structured_suffixes_are_accepted() {
    let caller = headers(&[("content-type", "application/vnd.api+json; charset=utf-8")]);
    apply_to_body(&json_body(&[("/a", b"s")]), &caller, b"{}").unwrap();
}

#[test]
fn a_secret_that_is_not_utf8_cannot_go_in_json() {
    let error = apply_to_body(&json_body(&[("/a", b"\xff")]), &json_type(), b"{}").unwrap_err();
    assert_eq!(error.code(), ErrorCode::BadRequest);
}

#[test]
fn numbers_in_a_json_body_keep_their_precision() {
    let body = br#"{"big":12345678901234567890123,"exact":0.1000000000000000000001}"#;
    let output = apply_to_body(&json_body(&[("/a", b"s")]), &json_type(), body).unwrap();
    let written = text(&output);
    assert!(written.contains("12345678901234567890123"), "{written}");
    assert!(written.contains("0.1000000000000000000001"), "{written}");
}

/// Everything but the injected field is the caller's, and is sent as the caller wrote
/// it: spacing, escapes and digits.
#[test]
fn what_the_caller_wrote_is_sent_as_written() {
    let kept = r#"{"n" : 1.50, "e":1e999, "s":"é\/", "list":[ 1 ,2 ]}"#;
    let body = format!(r#"{{ "z" : {kept}, "auth": {{ "user" : "u" }} }}"#);
    let output = apply_to_body(
        &json_body(&[("/auth/secret", b"s")]),
        &json_type(),
        body.as_bytes(),
    )
    .unwrap();
    assert_eq!(
        text(&output),
        format!(r#"{{"auth":{{"secret":"s","user":"u"}},"z":{kept}}}"#)
    );
}

/// A body can pass as JSON and still have an object seal cannot read: here, a key with
/// half of a surrogate pair. The caller may have set the injection's location in it, so
/// it is refused rather than taken to be empty.
#[test]
fn a_body_with_an_object_that_cannot_be_read_is_refused() {
    for (pointer, body) in [
        ("/a", r#"{"\ud800":1,"a":"CALLERVALUE"}"#),
        ("/a/b", r#"{"a":{"\ud800":1,"b":"CALLERVALUE"}}"#),
    ] {
        let error = apply_to_body(
            &json_body(&[(pointer, b"s")]),
            &json_type(),
            body.as_bytes(),
        )
        .unwrap_err();
        assert_eq!(error.code(), ErrorCode::BadRequest, "{pointer}");
        assert!(!error.to_string().contains("CALLERVALUE"));
    }
    // Off the injection's way, such an object is the caller's own, and is sent.
    let body = r#"{"other":{"\ud800":1}}"#;
    let output = apply_to_body(&json_body(&[("/a", b"s")]), &json_type(), body.as_bytes()).unwrap();
    assert_eq!(text(&output), r#"{"a":"s","other":{"\ud800":1}}"#);
}

/// A number too large for a float is still JSON, and the caller's to send. Found by
/// fuzzing, when the check of the output could not read what seal had rightly passed on.
#[test]
fn a_number_no_float_can_hold_is_sent_as_written() {
    let body = br#"{"x":123e578901034567890123}"#;
    let output = apply_to_body(&json_body(&[("/a/secret", b"s")]), &json_type(), body).unwrap();
    assert_eq!(
        text(&output),
        r#"{"a":{"secret":"s"},"x":123e578901034567890123}"#
    );
}

#[test]
fn a_compressed_body_is_refused() {
    let mut caller = form_type();
    caller.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    let error = apply_to_body(&form_body(&[("a", b"s")]), &caller, b"x").unwrap_err();
    assert_eq!(error.code(), ErrorCode::BadRequest);
}

#[test]
fn errors_from_body_injection_do_not_echo_the_body() {
    let error =
        apply_to_body(&json_body(&[("/a", b"s")]), &json_type(), b"SECRETVALUE").unwrap_err();
    assert!(!error.to_string().contains("SECRETVALUE"));
}

#[test]
fn debug_of_a_body_injection_does_not_show_values() {
    let debug = format!("{:?}", form_body(&[("password", b"SECRETVALUE")]));
    assert!(debug.contains("password"));
    assert!(!debug.contains("SECRETVALUE"));
}

/// Buffers that hold a secret are sized up front: one that grew would leave a copy of
/// what it held behind.
#[test]
fn bodies_with_secrets_never_grow() {
    // Every byte of this secret is escaped or encoded at its longest.
    let worst: Vec<u8> = (0_u8..32)
        .chain([b'"', b'\\', b'&', b'=', b'%', 0xff])
        .collect();
    let fields = vec![("a b/c".to_owned(), Zeroizing::new(worst.clone()))];
    let body = b"x=1&y=%20";
    let room = form_room(&fields, body);
    let output = apply_to_form(&fields, body).unwrap();
    assert!(output.len() <= room);
    assert_eq!(output.capacity(), room, "the form body grew");

    let text: Vec<u8> = (1_u8..32).chain(*b"\"\\").collect();
    let fields = vec![("/a/b/c/d/e".to_owned(), Zeroizing::new(text))];
    let body = br#"{"x":1}"#;
    let room = json_room(&fields, body);
    let output = apply_to_json(&fields, body).unwrap();
    assert!(output.len() <= room);
    assert_eq!(output.capacity(), room, "the JSON body grew");
}

/// Found by fuzzing: a body with `serde_json`'s private number token as a key is
/// refused.
#[test]
fn a_json_body_with_the_number_token_as_a_key_is_refused() {
    let fields = vec![("/token".to_owned(), Zeroizing::new(b"secret".to_vec()))];
    for body in [
        &br#"{"a":"x","$serde_json::private::Number":"1"}"#[..],
        // First in its object, it parses as a number and is gone from the document.
        br#"{"a":[{"b":{"$serde_json::private::Number":"1"}}]}"#,
        br#"{"\u0024serde_json::private::Number":"1"}"#,
        br#"{"a":"x","$serde_json\u003a:private::Number":"1"}"#,
    ] {
        let error = apply_to_json(&fields, body).unwrap_err();
        assert_eq!(
            error.code(),
            ErrorCode::BadRequest,
            "{}",
            String::from_utf8_lossy(body)
        );
    }
    for ordinary in [
        &br#"{"a":[1,2.50,{"b":null}],"c":"\"$serde_json\""}"#[..],
        br#"{"$serde_json::private::Numbers":"1","x":"\u00e9"}"#,
    ] {
        assert!(
            !mentions_number_token(ordinary),
            "{}",
            String::from_utf8_lossy(ordinary)
        );
    }
}

// Encrypting a plaintext to a key the policy vouches for.

mod encrypt_tests {
    use aws_lc_rs::rsa::{OAEP_SHA256_MGF1SHA256, OaepPrivateDecryptingKey, PrivateDecryptingKey};
    use seal_testkit::pki::{
        self, ExtendedKeyUsagePurpose, KeyKind, KeyUsagePurpose, TestPki, date_time_ymd,
    };
    use serde_json::json;

    use super::*;

    /// A body the caller sends: the certificate, and a number the plaintext names.
    fn caller_body(certificate: &str) -> Vec<u8> {
        json!({ "recipientCertificate": certificate, "timestampMs": 1_700_000_000_000_i64 })
            .to_string()
            .into_bytes()
    }

    fn encrypt_inject(
        anchors: &[String],
        subject: &serde_json::Value,
        key_usage: &serde_json::Value,
    ) -> Value {
        json!({ "encrypt": {
            "plaintext": "{}|{body:/timestampMs}",
            "scheme": "rsa_oaep_sha256",
            "recipient": { "certificate": {
                "from": { "json_field": "/recipientCertificate" },
                "anchors": anchors,
                "subject": subject,
                "key_usage": key_usage,
            } },
            "into": { "json_field": "/encryptedToken" },
            "key_id_into": {
                "target": { "json_field": "/publicKeyId" },
                "encoding": "spki_sha256_base64",
            },
        } })
    }

    /// An encryption certificate the CA signs: RSA, and able to encrypt a key.
    fn encryption_certificate(ca: &TestPki) -> pki::Issued {
        ca.certificate(
            KeyKind::Rsa,
            pki::parameters(
                &[(pki::DnType::CommonName, "encryption")],
                &[KeyUsagePurpose::KeyEncipherment],
                &[],
            ),
        )
    }

    fn head_with(inject: &Value, secret: &[u8], body: &[u8]) -> Result<Outgoing, BrokerError> {
        super::head_for_body(inject, secret, body)
    }

    fn decrypt(key_pkcs8: &[u8], ciphertext: &[u8]) -> Vec<u8> {
        let key = PrivateDecryptingKey::from_pkcs8(key_pkcs8).unwrap();
        let key = OaepPrivateDecryptingKey::new(key).unwrap();
        let mut out = vec![0_u8; 1024];
        let plaintext = key
            .decrypt(&OAEP_SHA256_MGF1SHA256, ciphertext, &mut out, None)
            .unwrap();
        plaintext.to_vec()
    }

    #[test]
    fn the_plaintext_is_the_secret_and_the_caller_value_and_nothing_of_it_is_kept() {
        let ca = TestPki::new("encryption CA");
        let issued = encryption_certificate(&ca);
        let inject = encrypt_inject(
            std::slice::from_ref(&ca.ca_pem),
            &json!({ "2.5.4.3": "encryption" }),
            &json!(["keyEncipherment"]),
        );
        let body = caller_body(&issued.cert_pem);
        let outgoing = head_with(&inject, b"the-secret", &body).unwrap();
        let written =
            apply_to_body(outgoing.body.as_ref().unwrap(), &outgoing.headers, &body).unwrap();
        let document: Value = serde_json::from_slice(&written).unwrap();

        assert_eq!(document["timestampMs"], 1_700_000_000_000_i64);
        assert!(document.get("recipientCertificate").is_none());
        let encoded = document["encryptedToken"].as_str().unwrap();
        let ciphertext = STANDARD.decode(encoded).unwrap();
        assert_eq!(
            decrypt(issued.key_pkcs8(), &ciphertext),
            b"the-secret|1700000000000".to_vec()
        );

        let expected = {
            use aws_lc_rs::digest;
            let hash: [u8; 32] = digest::digest(&digest::SHA256, &issued.spki_der)
                .as_ref()
                .try_into()
                .unwrap();
            STANDARD.encode(hash)
        };
        assert_eq!(document["publicKeyId"], expected.as_str());

        // The secret is searched for in the response; the ciphertext is not kept.
        assert!(outgoing.injected.iter().any(|seen| **seen == b"the-secret"));
        assert!(
            outgoing
                .injected
                .iter()
                .all(|seen| seen.as_slice() != ciphertext.as_slice())
        );
    }

    #[test]
    fn a_chain_the_anchor_signs_is_accepted_when_an_intermediate_comes_with_it() {
        let ca = TestPki::new("root CA");
        let intermediate = ca.intermediate("issuing CA");
        let issued = intermediate.certificate(
            KeyKind::Rsa,
            pki::parameters(
                &[(pki::DnType::CommonName, "encryption")],
                &[KeyUsagePurpose::KeyEncipherment],
                &[],
            ),
        );
        let mut inject = encrypt_inject(
            std::slice::from_ref(&ca.ca_pem),
            &json!({ "2.5.4.3": "encryption" }),
            &json!(["keyEncipherment"]),
        );
        inject["encrypt"]["recipient"]["certificate"]["intermediates_from"] =
            json!({ "json_field": "/chain" });
        let body = json!({
            "recipientCertificate": issued.cert_pem,
            "chain": [intermediate.ca_pem],
            "timestampMs": 1_700_000_000_000_i64,
        })
        .to_string()
        .into_bytes();
        let outgoing = head_with(&inject, b"the-secret", &body).unwrap();
        let written =
            apply_to_body(outgoing.body.as_ref().unwrap(), &outgoing.headers, &body).unwrap();
        let document: Value = serde_json::from_slice(&written).unwrap();
        assert!(document.get("chain").is_none());
        let ciphertext = STANDARD
            .decode(document["encryptedToken"].as_str().unwrap())
            .unwrap();
        assert_eq!(
            decrypt(issued.key_pkcs8(), &ciphertext),
            b"the-secret|1700000000000".to_vec()
        );
    }

    #[test]
    fn a_certificate_the_policy_does_not_vouch_for_is_refused_before_the_secret_is_opened() {
        let ca = TestPki::new("encryption CA");
        let stranger = TestPki::new("someone else");
        let issued = encryption_certificate(&stranger);
        let body = caller_body(&issued.cert_pem);

        // A certificate from another CA, though the right shape.
        let inject = encrypt_inject(
            std::slice::from_ref(&ca.ca_pem),
            &json!({ "2.5.4.3": "encryption" }),
            &json!(["keyEncipherment"]),
        );
        assert_eq!(
            head_with(&inject, b"the-secret", &body).unwrap_err().code(),
            ErrorCode::PolicyDenied
        );

        // The right CA, but the wrong subject.
        let issued = encryption_certificate(&ca);
        let body = caller_body(&issued.cert_pem);
        let inject = encrypt_inject(
            std::slice::from_ref(&ca.ca_pem),
            &json!({ "2.5.4.3": "another name" }),
            &json!(["keyEncipherment"]),
        );
        assert_eq!(
            head_with(&inject, b"the-secret", &body).unwrap_err().code(),
            ErrorCode::PolicyDenied
        );

        // The right subject, but not the key usage the policy names.
        let inject = encrypt_inject(
            std::slice::from_ref(&ca.ca_pem),
            &json!({ "2.5.4.3": "encryption" }),
            &json!(["dataEncipherment"]),
        );
        assert_eq!(
            head_with(&inject, b"the-secret", &body).unwrap_err().code(),
            ErrorCode::PolicyDenied
        );
    }

    #[test]
    fn a_certificate_that_is_not_valid_now_is_refused() {
        let ca = TestPki::new("encryption CA");
        let mut params = pki::parameters(
            &[(pki::DnType::CommonName, "encryption")],
            &[KeyUsagePurpose::KeyEncipherment],
            &[],
        );
        params.not_before = date_time_ymd(2020, 1, 1);
        params.not_after = date_time_ymd(2021, 1, 1);
        let issued = ca.certificate(KeyKind::Rsa, params);
        let inject = encrypt_inject(
            std::slice::from_ref(&ca.ca_pem),
            &json!({ "2.5.4.3": "encryption" }),
            &json!(["keyEncipherment"]),
        );
        assert_eq!(
            head_with(&inject, b"the-secret", &caller_body(&issued.cert_pem))
                .unwrap_err()
                .code(),
            ErrorCode::PolicyDenied
        );
    }

    #[test]
    fn an_extended_key_usage_the_policy_names_must_be_on_the_certificate() {
        let ca = TestPki::new("encryption CA");
        let issued = ca.certificate(
            KeyKind::Rsa,
            pki::parameters(
                &[(pki::DnType::CommonName, "encryption")],
                &[KeyUsagePurpose::KeyEncipherment],
                &[ExtendedKeyUsagePurpose::ClientAuth],
            ),
        );
        let mut inject = encrypt_inject(
            std::slice::from_ref(&ca.ca_pem),
            &json!({ "2.5.4.3": "encryption" }),
            &json!(["keyEncipherment"]),
        );
        inject["encrypt"]["recipient"]["certificate"]["eku"] = json!(["1.3.6.1.5.5.7.3.4"]);
        let body = caller_body(&issued.cert_pem);
        assert_eq!(
            head_with(&inject, b"the-secret", &body).unwrap_err().code(),
            ErrorCode::PolicyDenied
        );

        // The one it carries is accepted.
        inject["encrypt"]["recipient"]["certificate"]["eku"] = json!(["1.3.6.1.5.5.7.3.2"]);
        assert!(head_with(&inject, b"the-secret", &body).is_ok());
    }

    #[test]
    fn a_pinned_key_must_hash_to_a_pin_the_policy_names() {
        let ca = TestPki::new("encryption CA");
        let issued = encryption_certificate(&ca);
        let pin = seal_format::policy::SpkiPin::of_public_key(&issued.spki_der);
        let inject = json!({ "encrypt": {
            "plaintext": "{}",
            "scheme": "rsa_oaep_sha256",
            "recipient": { "pinned": {
                "spki_sha256": [pin.as_str()],
                "from": { "json_field": "/recipientCertificate" },
            } },
            "into": { "json_field": "/encryptedToken" },
        } });
        let body = caller_body(&issued.cert_pem);
        let outgoing = head_with(&inject, b"the-secret", &body).unwrap();
        let written =
            apply_to_body(outgoing.body.as_ref().unwrap(), &outgoing.headers, &body).unwrap();
        let document: Value = serde_json::from_slice(&written).unwrap();
        let ciphertext = STANDARD
            .decode(document["encryptedToken"].as_str().unwrap())
            .unwrap();
        assert_eq!(
            decrypt(issued.key_pkcs8(), &ciphertext),
            b"the-secret".to_vec()
        );

        let other = TestPki::new("someone else");
        let other = encryption_certificate(&other);
        assert_eq!(
            head_with(&inject, b"the-secret", &caller_body(&other.cert_pem))
                .unwrap_err()
                .code(),
            ErrorCode::PolicyDenied
        );
    }

    #[test]
    fn the_key_id_is_the_certificate_hash_when_the_policy_asks_for_it() {
        let ca = TestPki::new("encryption CA");
        let issued = encryption_certificate(&ca);
        let pin = seal_format::policy::SpkiPin::of_public_key(&issued.spki_der);
        let inject = json!({ "encrypt": {
            "plaintext": "{}",
            "scheme": "rsa_oaep_sha256",
            "recipient": { "pinned": {
                "spki_sha256": [pin.as_str()],
                "from": { "json_field": "/recipientCertificate" },
            } },
            "into": { "json_field": "/encryptedToken" },
            "key_id_into": {
                "target": { "json_field": "/publicKeyId" },
                "encoding": "cert_sha256_base64",
            },
        } });
        let body = caller_body(&issued.cert_pem);
        let outgoing = head_with(&inject, b"the-secret", &body).unwrap();
        let written =
            apply_to_body(outgoing.body.as_ref().unwrap(), &outgoing.headers, &body).unwrap();
        let document: Value = serde_json::from_slice(&written).unwrap();

        let expected = {
            use aws_lc_rs::digest;
            let hash: [u8; 32] = digest::digest(&digest::SHA256, issued.cert_der.as_ref())
                .as_ref()
                .try_into()
                .unwrap();
            STANDARD.encode(hash)
        };
        assert_eq!(document["publicKeyId"], expected.as_str());
        // And not the SPKI's, which is what the other encoding writes.
        assert_ne!(
            document["publicKeyId"],
            pin.as_str().trim_start_matches("sha256//")
        );
    }

    #[test]
    fn a_caller_value_that_is_missing_or_too_long_is_a_bad_request() {
        let ca = TestPki::new("encryption CA");
        let issued = encryption_certificate(&ca);
        let inject = encrypt_inject(
            std::slice::from_ref(&ca.ca_pem),
            &json!({ "2.5.4.3": "encryption" }),
            &json!(["keyEncipherment"]),
        );

        let missing = json!({ "recipientCertificate": issued.cert_pem })
            .to_string()
            .into_bytes();
        assert_eq!(
            head_with(&inject, b"the-secret", &missing)
                .unwrap_err()
                .code(),
            ErrorCode::BadRequest
        );

        let not_a_scalar = json!({
            "recipientCertificate": issued.cert_pem,
            "timestampMs": { "value": 1 },
        })
        .to_string()
        .into_bytes();
        assert_eq!(
            head_with(&inject, b"the-secret", &not_a_scalar)
                .unwrap_err()
                .code(),
            ErrorCode::BadRequest
        );

        let too_long = json!({
            "recipientCertificate": issued.cert_pem,
            "timestampMs": "1".repeat(257),
        })
        .to_string()
        .into_bytes();
        assert_eq!(
            head_with(&inject, b"the-secret", &too_long)
                .unwrap_err()
                .code(),
            ErrorCode::BadRequest
        );
    }

    #[test]
    fn a_plaintext_longer_than_the_key_takes_is_one_error_for_every_cause() {
        let ca = TestPki::new("encryption CA");
        let issued = encryption_certificate(&ca);
        let inject = encrypt_inject(
            std::slice::from_ref(&ca.ca_pem),
            &json!({ "2.5.4.3": "encryption" }),
            &json!(["keyEncipherment"]),
        );
        // RSA-2048 encrypts 190 bytes: the secret alone can be too long, or together
        // with the caller's value.
        // RSA-2048 encrypts 190 bytes, so 200 is too long alone, and 180 with the
        // caller's 13-digit value.
        for secret in [vec![b'a'; 200], vec![b'a'; 180]] {
            let error = head_with(&inject, &secret, &caller_body(&issued.cert_pem)).unwrap_err();
            assert_eq!(error.code(), ErrorCode::BadRequest);
        }
    }

    #[test]
    fn a_key_that_is_not_an_rsa_key_is_refused() {
        let ca = TestPki::new("encryption CA");
        let issued = ca.certificate(
            KeyKind::Ec,
            pki::parameters(
                &[(pki::DnType::CommonName, "encryption")],
                &[KeyUsagePurpose::KeyEncipherment],
                &[],
            ),
        );
        let inject = encrypt_inject(
            std::slice::from_ref(&ca.ca_pem),
            &json!({ "2.5.4.3": "encryption" }),
            &json!(["keyEncipherment"]),
        );
        assert_eq!(
            head_with(&inject, b"the-secret", &caller_body(&issued.cert_pem))
                .unwrap_err()
                .code(),
            ErrorCode::PolicyDenied
        );
    }
}
