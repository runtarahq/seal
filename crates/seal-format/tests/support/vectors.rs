//! Generates the files in `vectors/`, for the generator and the test to share.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use seal_format::envelope::VERSION;
use seal_format::id::KeyId;
use seal_format::intake::{self, INTAKE_FIELD};
use seal_format::policy::builder::{self, JwtOptions, OAuthClientAuth, OAuthConfig, PartSource};
use seal_format::policy::{
    AzureService, HmacHash, JwtAlg, JwtAudience, JwtClaims, JwtHeader, KeyIdEncoding, KeyUsageBit,
    PayloadMode, ResponseFormat,
};
use seal_format::seal::{EPHEMERAL_RANDOMNESS_BYTES, associated_data, seal_with_ephemeral_ikm};
use seal_format::{Binding, FieldName, ItemId, KeysetId, Policy, PrivateKey};
use serde_json::{Value, json};

/// A private key for vectors only. Never use it for anything else.
const PRIVATE_KEY: [u8; 32] = [
    0x60, 0x71, 0x82, 0x93, 0xa4, 0xb5, 0xc6, 0xd7, 0xe8, 0xf9, 0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f,
    0x60, 0x71, 0x82, 0x93, 0xa4, 0xb5, 0xc6, 0xd7, 0xe8, 0xf9, 0x0a, 0x1b, 0x2c, 0x3d, 0x4e, 0x5f,
];
const OTHER_PRIVATE_KEY: [u8; 32] = [0x48; 32];

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        write!(text, "{byte:02x}").unwrap();
        text
    })
}

fn pretty(value: &Value) -> String {
    let mut text = serde_json::to_string_pretty(value).unwrap();
    text.push('\n');
    text
}

fn oauth_policy() -> Policy {
    builder::oauth_client(&OAuthConfig {
        token_url: "https://auth.example.com/oauth/token".to_owned(),
        revoke_url: Some("https://auth.example.com/oauth/revoke".to_owned()),
        api_base: "https://api.example.com/v2/".to_owned(),
        auth: OAuthClientAuth::ClientSecretPost,
        response_format: ResponseFormat::Json,
        shared: false,
        access_token_claims: Vec::new(),
    })
    .unwrap()
    .client
}

fn jwt_policy(aud: JwtAudience) -> Policy {
    builder::oauth_client(&OAuthConfig {
        token_url: "https://auth.example.com/oauth/token".to_owned(),
        revoke_url: None,
        api_base: "https://api.example.com/".to_owned(),
        auth: OAuthClientAuth::PrivateKeyJwt(JwtOptions {
            alg: JwtAlg::PS256,
            aud,
            claims: JwtClaims {
                iss: "client".to_owned(),
                sub: Some("client".to_owned()),
                scope: None,
                extra: BTreeMap::new(),
            },
            header: JwtHeader {
                typ: None,
                kid: Some("k1".to_owned()),
                x5t_s256: None,
            },
            max_lifetime_s: 300,
        }),
        response_format: ResponseFormat::Json,
        shared: false,
        access_token_claims: Vec::new(),
    })
    .unwrap()
    .client
}

/// A synthetic certificate, in PEM, for a vector only: a shape to accept, not a key
/// anything trusts. It is fixed here rather than made per run, because the vectors must
/// be deterministic, and its subject names no provider.
const ANCHOR_PEM: &str = r"-----BEGIN CERTIFICATE-----
MIIDNzCCAh+gAwIBAgIUYhFTvEufADJ7Nn5QrKemMBLTRw0wDQYJKoZIhvcNAQEL
BQAwODEbMBkGA1UEAwwSc2VhbCB2ZWN0b3IgYW5jaG9yMRkwFwYDVQRhDBBWQVRY
WC0wMDAwMDAwMDAwMB4XDTI2MTIxOTE3Mjg0MFoXDTM2MTIxNjE3Mjg0MFowODEb
MBkGA1UEAwwSc2VhbCB2ZWN0b3IgYW5jaG9yMRkwFwYDVQRhDBBWQVRYWC0wMDAw
MDAwMDAwMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAihUJp3yIivyQ
5n2fGSy9RiLOwyT86ymPb5hi6rSAu9CDrUVRiJL2DVgGr67/6dFpEmCm7OoJinTG
qS51Yg1PGQyggHVnRtpuUTMJOlKEpUI4y3XbcwB0DMvHhDLUE/SPXPw5hCd2cMFV
/TWeZTteHbT6msAtZ2gGEhUwpK3P0Vk2Q0quA/KRtVY5UOsbt/krmfajAejVZrUV
4u9gIy7BMDNel+eYluoW7rALagpyWviNnGTrnbjlPZ7PYAwKqbONmukNFNsElE2U
9MGkLjChlm830thtU7NJu8VggD12Ye2tCAcvgeDDAv0mLG9tbfQVVz8gNB2tRqta
NrnGfqd+LwIDAQABozkwNzAdBgNVHQ4EFgQU5fn1gstPravp0K0doBoPY1fP7RQw
CwYDVR0PBAQDAgUgMAkGA1UdEwQCMAAwDQYJKoZIhvcNAQELBQADggEBADUJd1O2
RlkWD5VOd56Wh5mktoGcnmb8euUHuOPsm8bp3X1wP2pKe1/GtYkIRei3b2R22Dwi
SUJGxf7ITkR3WNDJULr+bTiD06azNOHG3wJQ5pOIS0yu55tyjjzXaNAHIo+MqLEF
0rFwlfIPhR90Hz26o8ZKtcs1cEzSWp7EQshbZeYfk2YMaQnomN04pii0RBZigoQK
YK++Jwa6I6VL31W412fuFvZwWk7kGs+U/uqDS0N5Zr1w0650gQdvf30F3n742bkn
no4BjOWTLaB/S3WeW0VFDVcDl1zHLG0oosIImf/61kRfdzBPwcZbHoYrgamov3qg
Pm7Yr1ynw6ZH9nM=
-----END CERTIFICATE-----
";

/// A certificate recipient, and what the policy holds it to.
fn certificate_terms() -> builder::CertificateTerms {
    builder::CertificateTerms {
        anchors: vec![ANCHOR_PEM.to_owned()],
        subject: vec![("2.5.4.97".to_owned(), "VATXX-0000000000".to_owned())],
        key_usage: vec![KeyUsageBit::KeyEncipherment],
        eku: Vec::new(),
    }
}

/// Policies that exercise each part of the schema, by name.
fn valid_policies() -> Vec<(&'static str, Policy)> {
    let field = |name: &str| FieldName::new(name).unwrap();
    vec![
        (
            "bearer",
            builder::bearer("https://api.example.com/v2/").unwrap(),
        ),
        (
            "api key header",
            builder::api_key_header("https://api.example.com:8443", "X-Api-Key").unwrap(),
        ),
        (
            "basic auth with a plain username",
            builder::basic(
                "https://api.example.com/",
                PartSource::Plain(field("username")),
            )
            .unwrap()
            .secret,
        ),
        ("OAuth client with a rotating refresh token", oauth_policy()),
        (
            "private key JWT, audience is the token endpoint",
            jwt_policy(JwtAudience::TokenEndpoint),
        ),
        (
            "private key JWT, exact audience with a trailing slash",
            jwt_policy(JwtAudience::Value("https://tenant.example.com/".to_owned())),
        ),
        (
            "AWS with a sealed session token",
            builder::aws(
                "eu-west-1",
                "s3",
                "https://s3.eu-west-1.amazonaws.com",
                PartSource::Plain(field("access_key_id")),
                Some(PartSource::Sealed(field("session_token"))),
                vec![PayloadMode::Computed, PayloadMode::CallerHash],
            )
            .unwrap()
            .secret,
        ),
        (
            "encrypted to a certificate the caller sends",
            builder::encrypt_certificate(
                "https://api.example.com/v2/auth/token",
                "{}|{body:/timestampMs}",
                "/recipient",
                "/encrypted",
                &certificate_terms(),
                Some(("/publicKeyId", KeyIdEncoding::SpkiSha256Base64)),
            )
            .unwrap(),
        ),
        (
            "an encrypted plaintext with text around the secret",
            builder::encrypt_certificate(
                "https://api.example.com/v2/auth/token",
                "token={} (v1)",
                "/recipient",
                "/encrypted",
                &certificate_terms(),
                None,
            )
            .unwrap(),
        ),
        (
            "an encrypted plaintext reading the most caller values",
            builder::encrypt_certificate(
                "https://api.example.com/v2/auth/token",
                "{}|{body:/a}|{body:/b}|{body:/c}|{body:/d}",
                "/recipient",
                "/encrypted",
                &certificate_terms(),
                None,
            )
            .unwrap(),
        ),
        (
            "encrypted to a pinned key",
            builder::encrypt_pinned(
                "https://api.example.com/v2/payments",
                "{}",
                "/publicKey",
                "/encrypted",
                &["sha256//47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="],
                None,
            )
            .unwrap(),
        ),
        (
            "Azure Table",
            builder::azure(
                PartSource::Literal("account".to_owned()),
                AzureService::Table,
                "https://account.table.core.windows.net",
            )
            .unwrap()
            .secret,
        ),
        (
            "client certificate",
            builder::client_cert(
                "https://api.example.com/",
                PartSource::Plain(field("cert")),
                None,
            )
            .unwrap()
            .secret,
        ),
        (
            "Postgres",
            // With the database list values were once sealed with, which is still read.
            Policy::from_json(
                br#"{"rules":[{"destination":{"scheme":"postgres","host":"db.example.com","port":5432,"databases":["app"],"user":{"literal":"app_user"}},"inject":{"pg_password":{}}}]}"#,
            )
            .unwrap(),
        ),
        (
            "host pattern",
            Policy::from_json(
                br#"{"rules":[{"destination":{"scheme":"https","host":"*.example.com"},"inject":{"header":{"name":"Authorization","format":"Bearer {}"}}}]}"#,
            )
            .unwrap(),
        ),
        (
            "SSH key, for a server with two host keys",
            builder::ssh_key("sftp.example.com", 22, "ingest", &[SSH_ED25519, SSH_P256]).unwrap(),
        ),
        (
            "FTPS password, for a server with a pinned self-signed certificate",
            Policy::from_json(
                br#"{"rules":[{"destination":{"scheme":"ftps","host":"ftp.example.com","port":990,"user":{"literal":"ingest"},"tls":{"pin":["sha256//47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="]},"implicit_tls":true},"inject":{"ftp_password":{}}}]}"#,
            )
            .unwrap(),
        ),
        ("intake naming two outputs", intake_policy()),
    ]
}

/// SSH host keys, as `ssh-keygen` writes them.
const SSH_ED25519: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIBWvL3pH6xOwvBt7xdxGzMbq0bTjrix85cxIWAIUkAdU";
const SSH_P256: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBAZnu5P8O1th6SmUzb/RlVOFrGsAm3XWDKS7a1rezL0XPyylxMKn3j9SOITjDWHJhVaa1SD/cGCrN/Iji0e9YDE=";
const SSH_RSA_1024: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDDvX9PSQhZleda25tukCRn1+8BTIBbGOdvGP1gG8wiRNwDcxPqD9H4ibBAWpNUaEBqV11u0foHa465TWDkmUHSByoEOjOzrD1vYYeVZ59BnpWcswi9xOTw2etD1qaHjxWv+fgYY9CW3eXpTyjVkkXSmPqF1KLZ7y6Dd5x3tKG05w==";

/// What an intake envelope in the vectors holds: each field's secret, whether it is
/// text, and the policy it is to be sealed under.
fn intake_outputs() -> Vec<(&'static str, Vec<u8>, bool, Policy)> {
    vec![
        (
            "api_key",
            b"sk-live \"quoted\" \\ and\ttabbed\n".to_vec(),
            true,
            builder::bearer("https://api.example.com/v2/").unwrap(),
        ),
        (
            "signing_secret",
            vec![0x00, 0xfb, 0xff, 0xfe, 0x3e, 0x3f, 0x80],
            false,
            builder::webhook_hmac(HmacHash::Sha256).unwrap(),
        ),
    ]
}

/// A time for vectors only: 2027-01-15T08:00:00Z.
const INTAKE_NOT_AFTER: u64 = 1_800_000_000;

fn intake_policy() -> Policy {
    let outputs = intake_outputs()
        .into_iter()
        .map(|(name, _, _, policy)| (FieldName::new(name).unwrap(), policy))
        .collect();
    Policy::for_intake(&outputs, INTAKE_NOT_AFTER).unwrap()
}

/// The secret of the intake envelope: one object of every field.
fn intake_object() -> Vec<u8> {
    let outputs = intake_outputs();
    let members = outputs
        .iter()
        .map(|(name, secret, is_text, _)| {
            let value = if *is_text {
                intake::Value::Text(std::str::from_utf8(secret).unwrap())
            } else {
                intake::Value::Bytes(secret)
            };
            (FieldName::new(*name).unwrap(), value)
        })
        .collect();
    intake::object(&members).to_vec()
}

/// What admitting the intake envelope gives: for each field, the value seal makes. A
/// real one is sealed with a new ephemeral key, so only its binding and plaintext are
/// fixed.
fn admitted() -> Value {
    intake_outputs()
        .iter()
        .map(|(name, secret, _, policy)| {
            let value = json!({
                "field": name,
                "secret_hex": hex(secret),
                "policy_digest": policy.digest().unwrap().to_base64url(),
                "plaintext": plaintext_of(policy, secret),
            });
            ((*name).to_owned(), value)
        })
        .collect::<serde_json::Map<String, Value>>()
        .into()
}

/// One rule's worth of JSON that a validator must refuse, by reason.
fn invalid_policies() -> Vec<(&'static str, Value)> {
    let rule = |destination: Value, inject: Value| json!({ "rules": [{ "destination": destination, "inject": inject }] });
    let https = json!({ "scheme": "https", "host": "api.example.com" });
    let bearer = json!({ "header": { "name": "Authorization", "format": "Bearer {}" } });
    let token = json!({ "scheme": "https", "host": "auth.example.com", "path_prefix": "/token" });
    let ssh = |host_key: &str| {
        json!({
            "scheme": "ssh", "host": "sftp.example.com", "port": 22,
            "user": { "literal": "u" }, "host_keys": [host_key]
        })
    };
    let encrypt_rule = |plaintext: &str| {
        json!({ "rules": [{
            "destination": { "scheme": "https", "host": "api.example.com", "path": "/v2/token" },
            "inject": { "encrypt": {
                "plaintext": plaintext,
                "scheme": "rsa_oaep_sha256",
                "recipient": { "certificate": {
                    "from": { "json_field": "/recipient" },
                    "anchors": [ANCHOR_PEM],
                    "subject": { "2.5.4.97": "VATXX-0000000000" },
                    "key_usage": ["keyEncipherment"]
                } },
                "into": { "json_field": "/encrypted" }
            } }
        }] })
    };
    let jwt = |aud: Value| {
        json!({ "jwt_assertion": {
        "alg": "RS256", "aud": aud, "claims": { "iss": "c" }, "form_field": "assertion", "max_lifetime_s": 300
    } })
    };
    vec![
        ("no rules", json!({ "rules": [] })),
        (
            "intake with a rule beside it",
            json!({
                "rules": [{ "destination": https, "inject": bearer }],
                "intake": {
                    "outputs": { "api_key": "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU" },
                    "not_after": INTAKE_NOT_AFTER
                }
            }),
        ),
        (
            "intake naming no outputs",
            json!({ "intake": { "outputs": {}, "not_after": INTAKE_NOT_AFTER } }),
        ),
        (
            "intake naming a policy itself, not its digest",
            json!({ "intake": {
                "outputs": { "api_key": { "rules": [{ "destination": https, "inject": bearer }] } },
                "not_after": INTAKE_NOT_AFTER
            } }),
        ),
        (
            "unknown field",
            json!({ "rules": [{ "destination": https, "inject": bearer, "extra": 1 }] }),
        ),
        (
            "wildcard inside a host",
            rule(
                json!({ "scheme": "https", "host": "api.*.example.com" }),
                bearer.clone(),
            ),
        ),
        (
            "uppercase host",
            rule(
                json!({ "scheme": "https", "host": "API.example.com" }),
                bearer.clone(),
            ),
        ),
        (
            "dot segment in path prefix",
            rule(
                json!({ "scheme": "https", "host": "api.example.com", "path_prefix": "/v2/../admin" }),
                bearer.clone(),
            ),
        ),
        (
            "encoded separator in path prefix",
            rule(
                json!({ "scheme": "https", "host": "api.example.com", "path_prefix": "/v2%2fadmin" }),
                bearer.clone(),
            ),
        ),
        (
            "plain http without the flag",
            rule(
                json!({ "scheme": "http", "host": "api.example.com" }),
                bearer.clone(),
            ),
        ),
        (
            "template without a placeholder",
            rule(
                https.clone(),
                json!({ "header": { "name": "A", "format": "x" } }),
            ),
        ),
        (
            "header a rule may not inject into",
            rule(
                https.clone(),
                json!({ "header": { "name": "Host", "format": "{}" } }),
            ),
        ),
        ("JWT with no audience", {
            let mut policy = rule(token.clone(), jwt(json!("token_endpoint")));
            policy["rules"][0]["inject"]["jwt_assertion"]
                .as_object_mut()
                .unwrap()
                .remove("aud");
            policy
        }),
        (
            "JWT audience as an array",
            rule(token.clone(), jwt(json!({ "value": ["a", "b"] }))),
        ),
        (
            "JWT without an exact token path",
            rule(https.clone(), jwt(json!("token_endpoint"))),
        ),
        ("response field naming an unknown definition", {
            let mut policy = rule(https.clone(), bearer.clone());
            policy["rules"][0]["seal_response"] = json!({
                "format": "json", "fields": [{ "at": "/a", "as": "a", "policy": "missing" }]
            });
            policy
        }),
        (
            "SSH destination without host keys",
            rule(
                json!({ "scheme": "ssh", "host": "sftp.example.com", "port": 22, "user": { "literal": "u" } }),
                json!({ "ssh_key": {} }),
            ),
        ),
        (
            "SSH host key with a comment",
            rule(
                ssh(&format!("{SSH_ED25519} root@sftp")),
                json!({ "ssh_key": {} }),
            ),
        ),
        (
            "SSH host key whose encoding is another algorithm's",
            rule(
                ssh(&SSH_P256.replacen("ecdsa-sha2-nistp256", "ssh-ed25519", 1)),
                json!({ "ssh_key": {} }),
            ),
        ),
        (
            "SSH RSA host key of 1024 bits",
            rule(ssh(SSH_RSA_1024), json!({ "ssh_key": {} })),
        ),
        (
            "SSH login at an HTTP destination",
            rule(https.clone(), json!({ "ssh_password": {} })),
        ),
        (
            "FTPS destination that does not verify the server",
            rule(
                json!({
                    "scheme": "ftps", "host": "ftp.example.com", "port": 21,
                    "user": { "literal": "u" }, "tls": "unverified"
                }),
                json!({ "ftp_password": {} }),
            ),
        ),
        (
            "FTPS certificate pin without its hash's name",
            rule(
                json!({
                    "scheme": "ftps", "host": "ftp.example.com", "port": 21,
                    "user": { "literal": "u" },
                    "tls": { "pin": ["47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="] }
                }),
                json!({ "ftp_password": {} }),
            ),
        ),
        (
            "FTP password at an HTTP destination",
            rule(https.clone(), json!({ "ftp_password": {} })),
        ),
        (
            "a plaintext template that would read its own ciphertext",
            json!({ "rules": [{
                "destination": { "scheme": "https", "host": "api.example.com", "path": "/v2/token" },
                "inject": { "encrypt": {
                    "plaintext": "{}|{body:/encrypted}",
                    "scheme": "rsa_oaep_sha256",
                    "recipient": { "certificate": {
                        "from": { "json_field": "/recipient" },
                        "anchors": [ANCHOR_PEM],
                        "subject": { "2.5.4.97": "VATXX-0000000000" },
                        "key_usage": ["keyEncipherment"]
                    } },
                    "into": { "json_field": "/encrypted" }
                } }
            }] }),
        ),
        (
            "an encryption over plain http",
            json!({ "rules": [{
                "destination": { "scheme": "http", "host": "api.example.com" },
                "allow_plain_http": true,
                "inject": { "encrypt": {
                    "plaintext": "{}",
                    "scheme": "rsa_oaep_sha256",
                    "recipient": { "certificate": {
                        "from": { "json_field": "/recipient" },
                        "anchors": [ANCHOR_PEM],
                        "subject": { "2.5.4.97": "VATXX-0000000000" },
                        "key_usage": ["keyEncipherment"]
                    } },
                    "into": { "json_field": "/encrypted" }
                } }
            }] }),
        ),
        (
            "a plaintext template with no secret",
            encrypt_rule("plain text"),
        ),
        (
            "a plaintext template with the secret twice",
            encrypt_rule("{} and {}"),
        ),
        (
            "a plaintext template with a caller value and no secret",
            encrypt_rule("{body:/a}"),
        ),
        (
            "a plaintext template with an unmatched {",
            encrypt_rule("{} {"),
        ),
        (
            "a plaintext template with an unmatched }",
            encrypt_rule("{} }"),
        ),
        ("a plaintext template with {{}}", encrypt_rule("{} {{}}")),
        (
            "a plaintext template reading a header",
            encrypt_rule("{} {header:x}"),
        ),
        (
            "a plaintext template with a literal",
            encrypt_rule("{} {literal}"),
        ),
        (
            "a plaintext template with an empty pointer",
            encrypt_rule("{body:} {}"),
        ),
        (
            "a plaintext template with a relative pointer",
            encrypt_rule("{body:a} {}"),
        ),
        (
            "a plaintext template with a control character in a pointer",
            encrypt_rule("{body:/\u{1}} {}"),
        ),
        (
            "a plaintext template reading more caller values than allowed",
            encrypt_rule("{body:/a}{body:/b}{body:/c}{body:/d}{body:/e} {}"),
        ),
        ("nested response policy", {
            let mut policy = rule(https, bearer);
            policy["rules"][0]["seal_response"] = json!({
                "format": "json", "fields": [{ "at": "/a", "as": "a", "policy": { "rules": [] } }]
            });
            policy
        }),
    ]
}

struct Case {
    name: &'static str,
    keyset: &'static str,
    kid: &'static str,
    item: &'static str,
    field: &'static str,
    secret: Vec<u8>,
    policy: Policy,
    ephemeral_ikm: [u8; EPHEMERAL_RANDOMNESS_BYTES],
    /// For an intake envelope: what admitting it gives.
    admitted: Option<Value>,
}

fn cases() -> Vec<Case> {
    let bearer = builder::bearer("https://api.example.com/v2/").unwrap();
    vec![
        Case {
            name: "UTF-8 secret",
            keyset: "acme",
            kid: "k3",
            item: "c_123",
            field: "api_key",
            secret: "sk-live-example".as_bytes().to_vec(),
            policy: bearer.clone(),
            ephemeral_ikm: [0x11; EPHEMERAL_RANDOMNESS_BYTES],
            admitted: None,
        },
        Case {
            name: "binary secret covering every base64url character class",
            keyset: "acme",
            kid: "k3",
            item: "c_123",
            field: "api_key",
            secret: vec![0x00, 0xfb, 0xff, 0xfe, 0x3e, 0x3f, 0x80],
            policy: bearer.clone(),
            ephemeral_ikm: [0x22; EPHEMERAL_RANDOMNESS_BYTES],
            admitted: None,
        },
        Case {
            name: "empty secret",
            keyset: "acme",
            kid: "k3",
            item: "c_123",
            field: "api_key",
            secret: Vec::new(),
            policy: bearer,
            ephemeral_ikm: [0x33; EPHEMERAL_RANDOMNESS_BYTES],
            admitted: None,
        },
        Case {
            name: "identifiers using the full alphabet, with a rotating OAuth policy",
            keyset: "Tenant_1.a:b-c",
            kid: "2026-11:k.1",
            item: "connection:0190e1a2-7f3c",
            field: "client_secret.v1",
            secret: b"client-secret-example".to_vec(),
            policy: oauth_policy(),
            ephemeral_ikm: [0x44; EPHEMERAL_RANDOMNESS_BYTES],
            admitted: None,
        },
        Case {
            name: "intake envelope: an object of fields, under a policy naming each field's policy",
            keyset: "acme",
            kid: "k3",
            item: "c_123",
            field: INTAKE_FIELD,
            secret: intake_object(),
            policy: intake_policy(),
            ephemeral_ikm: [0x55; EPHEMERAL_RANDOMNESS_BYTES],
            admitted: Some(admitted()),
        },
    ]
}

fn plaintext_of(policy: &Policy, secret: &[u8]) -> String {
    use base64::Engine;
    let canonical = String::from_utf8(policy.canonical_json().unwrap()).unwrap();
    let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(secret);
    format!("{{\"policy\":{canonical},\"secret\":{{\"b64\":\"{encoded}\"}}}}")
}

fn envelope_vectors() -> Value {
    let private = PrivateKey::from_bytes(&PRIVATE_KEY).unwrap();
    let public = private.public_key().unwrap();

    let cases: Vec<Value> = cases()
        .iter()
        .map(|case| {
            let keyset = KeysetId::new(case.keyset).unwrap();
            let kid = KeyId::new(case.kid).unwrap();
            let item = ItemId::new(case.item).unwrap();
            let field = FieldName::new(case.field).unwrap();
            let binding = Binding {
                keyset: &keyset,
                item: &item,
                field: &field,
            };
            let envelope = seal_with_ephemeral_ikm(
                &public,
                &kid,
                binding,
                &case.secret,
                &case.policy,
                &case.ephemeral_ikm,
            )
            .unwrap();
            let mut vector = json!({
                "name": case.name,
                "keyset": case.keyset,
                "kid": case.kid,
                "item": case.item,
                "field": case.field,
                "secret_hex": hex(&case.secret),
                "ephemeral_ikm_hex": hex(&case.ephemeral_ikm),
                "aad_hex": hex(&associated_data(VERSION, &kid, binding).unwrap()),
                "plaintext": plaintext_of(&case.policy, &case.secret),
                "envelope": serde_json::from_str::<Value>(&envelope.to_json().unwrap()).unwrap(),
                "must_not_open": [
                    { "change": "item", "value": "other-item" },
                    { "change": "field", "value": "other_field" },
                    { "change": "keyset", "value": "other-keyset" },
                    { "change": "kid", "value": "other-kid" },
                    { "change": "private_key_hex", "value": hex(&OTHER_PRIVATE_KEY) },
                ],
            });
            if let Some(admitted) = &case.admitted {
                vector["admitted"] = admitted.clone();
            }
            vector
        })
        .collect();

    json!({
        "description": "Sealed values with fixed ephemeral keys. See docs/format.md. The keys are for these vectors only.",
        "suite": {
            "mode": "base",
            "kem": "X-Wing",
            "kem_id": 25722,
            "kdf": "HKDF-SHA256",
            "kdf_id": 1,
            "aead": "AES-256-GCM",
            "aead_id": 2,
            "info": "seal/v2",
        },
        "private_key_hex": hex(&PRIVATE_KEY),
        "public_key_hex": hex(public.as_bytes()),
        "cases": cases,
    })
}

fn policy_vectors() -> Value {
    let valid: Vec<Value> = valid_policies()
        .iter()
        .map(|(name, policy)| {
            json!({
                "name": name,
                "canonical": String::from_utf8(policy.canonical_json().unwrap()).unwrap(),
            })
        })
        .collect();
    let invalid: Vec<Value> = invalid_policies()
        .iter()
        .map(|(name, policy)| json!({ "name": name, "policy": policy }))
        .collect();
    json!({
        "description": "Policies a validator must accept, in canonical form, and refuse. See docs/policy.md.",
        "valid": valid,
        "invalid": invalid,
    })
}

/// Each file in `vectors/`, by name.
pub fn generate() -> Vec<(&'static str, String)> {
    vec![
        ("envelope.json", pretty(&envelope_vectors())),
        ("policy.json", pretty(&policy_vectors())),
    ]
}
