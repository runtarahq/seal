use serde_json::{Value, json};

use super::ssh::tests::{ED25519, P256};
use super::*;

fn bearer_rule() -> Value {
    json!({
        "destination": { "scheme": "https", "host": "api.example.com", "port": 443, "path_prefix": "/v2/" },
        "methods": ["GET", "POST"],
        "inject": { "header": { "name": "Authorization", "format": "Bearer {}" } }
    })
}

fn parse(policy: &Value) -> Result<Policy, FormatError> {
    Policy::from_json(policy.to_string().as_bytes())
}

/// A policy with one rule, built by changing the bearer rule.
fn with_rule(change: impl FnOnce(&mut Value)) -> Result<Policy, FormatError> {
    let mut rule = bearer_rule();
    change(&mut rule);
    parse(&json!({ "rules": [rule] }))
}

fn with_destination(destination: Value) -> Result<Policy, FormatError> {
    with_rule(|rule| rule["destination"] = destination)
}

fn with_inject(inject: Value) -> Result<Policy, FormatError> {
    with_rule(|rule| rule["inject"] = inject)
}

fn https_host(host: &str) -> Value {
    json!({ "scheme": "https", "host": host })
}

fn https_prefix(prefix: &str) -> Value {
    json!({ "scheme": "https", "host": "api.example.com", "path_prefix": prefix })
}

fn token_endpoint() -> Value {
    json!({ "scheme": "https", "host": "auth.example.com", "path_prefix": "/oauth/token" })
}

fn jwt(change: impl FnOnce(&mut Value)) -> Result<Policy, FormatError> {
    let mut inject = json!({
        "alg": "RS256",
        "aud": "token_endpoint",
        "claims": { "iss": "client" },
        "form_field": "assertion",
        "max_lifetime_s": 300
    });
    change(&mut inject);
    with_rule(|rule| {
        rule["destination"] = token_endpoint();
        rule["inject"] = json!({ "jwt_assertion": inject });
    })
}

fn postgres(change: impl FnOnce(&mut Value)) -> Result<Policy, FormatError> {
    let mut destination = json!({
        "scheme": "postgres", "host": "db.example.com", "port": 5432,
        "databases": ["app"], "user": { "literal": "app_user" }
    });
    change(&mut destination);
    parse(&json!({ "rules": [{ "destination": destination, "inject": { "pg_password": {} } }] }))
}

// Accepting the schema.

#[test]
fn accepts_a_policy_with_sealed_tokens_and_definitions() {
    let policy = parse(&json!({
        "rules": [{
            "destination": { "scheme": "https", "host": "api.example.com", "port": 443, "path_prefix": "/v2/" },
            "methods": ["GET", "POST"],
            "inject": { "header": { "name": "Authorization", "format": "Bearer {}" } },
            "seal_response": {
                "format": "json",
                "fields": [
                    { "at": "/access_token", "as": "access_token", "policy": "api" },
                    { "at": "/refresh_token", "as": "refresh_token", "policy": "refresh" }
                ]
            }
        }],
        "definitions": {
            "api": { "rules": [bearer_rule()] },
            "refresh": { "rules": [{
                "destination": token_endpoint(),
                "inject": { "form_field": { "name": "refresh_token" } },
                "seal_response": {
                    "format": "json",
                    "fields": [
                        { "at": "/access_token", "as": "access_token", "policy": "api" },
                        { "at": "/refresh_token", "as": "refresh_token", "policy": "refresh" }
                    ]
                }
            }] }
        }
    }))
    .unwrap();
    assert_eq!(policy.definitions.len(), 2);
}

#[test]
fn accepts_every_inject_kind() {
    let injects = [
        json!({ "header": { "name": "X-Api-Key", "format": "{}" } }),
        json!({ "basic": { "username": { "literal": "user" } } }),
        json!({ "basic": { "username": { "field": "username" } } }),
        json!({ "query": { "name": "api_key" } }),
        json!({ "path": { "prefix": "/bot{}" } }),
        json!({ "form_field": { "name": "password" } }),
        json!({ "json_field": { "pointer": "/auth/token" } }),
        json!({ "client_cert": {
            "cert": { "field": "cert" }, "chain": { "field": "chain" },
            "ca": "-----BEGIN CERTIFICATE-----", "server_name": "provider.example.com"
        } }),
        json!({ "aws_sigv4": {
            "region": "eu-west-1", "service": "s3",
            "access_key_id": { "field": "access_key_id" },
            "session_token": { "field": "session_token" },
            "payload": ["computed", "caller_hash", "streaming"],
            "allow_unsigned_payload": true
        } }),
        json!({ "azure_shared_key": { "account": { "literal": "acct" }, "service": "table" } }),
        json!({ "companion": {} }),
    ];
    for inject in injects {
        with_inject(inject.clone()).unwrap_or_else(|e| panic!("{inject}: {e}"));
    }
}

#[test]
fn accepts_a_postgres_rule_with_each_login() {
    postgres(|_| {}).unwrap();
    let certificate = parse(&json!({ "rules": [{
        "destination": {
            "scheme": "postgres", "host": "db.example.com", "port": 5432,
            "databases": ["app"], "user": { "field": "user" },
            "tls": { "ca": "-----BEGIN CERTIFICATE-----" }, "allow_replication": true
        },
        "inject": { "client_cert": { "cert": { "field": "cert" } } }
    }] }));
    certificate.unwrap();
}

#[test]
fn accepts_both_audience_forms() {
    jwt(|_| {}).unwrap();
    let policy = jwt(|inject| inject["aud"] = json!({ "value": "https://login.salesforce.com" }));
    let Inject::JwtAssertion { aud, .. } = &policy.unwrap().rules[0].inject else {
        panic!("not a JWT rule");
    };
    assert_eq!(
        *aud,
        JwtAudience::Value("https://login.salesforce.com".to_owned())
    );
}

#[test]
fn accepts_every_jwt_algorithm_and_header_parameter() {
    for alg in ["RS256", "PS256", "ES256"] {
        jwt(|inject| inject["alg"] = json!(alg)).unwrap();
    }
    jwt(|inject| {
        inject["header"] =
            json!({ "typ": "client-authentication+jwt", "kid": "k1", "x5t#S256": "abc" });
    })
    .unwrap();
}

// Refusing what the schema does not allow.

#[test]
fn refuses_unknown_fields_everywhere() {
    let mut cases = vec![json!({ "rules": [bearer_rule()], "extra": 1 })];
    let mut rule = bearer_rule();
    rule["allow_everything"] = json!(true);
    cases.push(json!({ "rules": [rule] }));
    let mut rule = bearer_rule();
    rule["destination"]["wildcard"] = json!(true);
    cases.push(json!({ "rules": [rule] }));
    let mut rule = bearer_rule();
    rule["inject"]["header"]["typo"] = json!(1);
    cases.push(json!({ "rules": [rule] }));
    cases.push(json!({ "rules": [bearer_rule()], "definitions": { "a": { "rules": [bearer_rule()], "definitions": {} } } }));
    for case in cases {
        assert_eq!(
            parse(&case).unwrap_err(),
            FormatError::InvalidPolicy("does not match the schema"),
            "{case}"
        );
    }
}

#[test]
fn refuses_unknown_kinds_and_values() {
    with_inject(json!({ "telepathy": {} })).unwrap_err();
    with_destination(json!({ "scheme": "ftp", "host": "a.example.com" })).unwrap_err();
    with_rule(|rule| rule["methods"] = json!(["CONNECT"])).unwrap_err();
    with_rule(|rule| rule["methods"] = json!(["TRACE"])).unwrap_err();
    with_rule(|rule| rule["methods"] = json!(["get"])).unwrap_err();
    with_inject(
        json!({ "azure_shared_key": { "account": { "literal": "a" }, "service": "disk" } }),
    )
    .unwrap_err();
    jwt(|inject| inject["alg"] = json!("none")).unwrap_err();
    jwt(|inject| inject["alg"] = json!("HS256")).unwrap_err();
}

#[test]
fn refuses_not_json_and_errors_do_not_echo_the_input() {
    let error = Policy::from_json(b"{\"rules\": \"SECRETVALUE\"}").unwrap_err();
    assert!(!error.to_string().contains("SECRETVALUE"));
    Policy::from_json(b"not json").unwrap_err();
    Policy::from_json(b"").unwrap_err();
}

#[test]
fn refuses_an_empty_or_oversized_rule_list() {
    parse(&json!({ "rules": [] })).unwrap_err();
    parse(&json!({})).unwrap_err();
    let rules = vec![bearer_rule(); 16];
    parse(&json!({ "rules": rules })).unwrap();
    let rules = vec![bearer_rule(); 17];
    parse(&json!({ "rules": rules })).unwrap_err();
    with_rule(|rule| rule["methods"] = json!([])).unwrap_err();
}

#[test]
fn a_policy_may_verify_instead_of_having_rules() {
    for hash in ["sha1", "sha256", "sha512"] {
        let policy = parse(&json!({ "verify": { "hmac": { "hash": hash } } })).unwrap();
        assert!(policy.rules.is_empty());
        let canonical = policy.canonical_json().unwrap();
        assert_eq!(Policy::from_json(&canonical).unwrap(), policy);
    }
    let equals = parse(&json!({ "verify": "equals" })).unwrap();
    assert_eq!(equals.verify, Some(Verify::Equals));
    assert_eq!(equals.canonical_json().unwrap(), br#"{"verify":"equals"}"#);
    // And may do both, or be shared: a platform's webhook secret.
    parse(&json!({ "rules": [bearer_rule()], "verify": { "hmac": { "hash": "sha256" } } }))
        .unwrap();
    parse(&json!({ "verify": { "hmac": { "hash": "sha256" } }, "shared": true })).unwrap();

    for verify in [
        json!({}),
        json!("hmac"),
        json!("equal"),
        json!("Equals"),
        json!({ "equals": {} }),
        json!({ "equals": { "hash": "sha256" } }),
        json!({ "hmac": {} }),
        json!({ "hmac": { "hash": "md5" } }),
        json!({ "hmac": { "hash": "SHA256" } }),
        json!({ "hmac": { "hash": "sha256", "truncate": 8 } }),
        json!({ "rsa": { "hash": "sha256" } }),
    ] {
        assert!(parse(&json!({ "verify": verify })).is_err(), "{verify}");
    }
    assert_eq!(
        parse(&json!({})).unwrap_err(),
        FormatError::InvalidPolicy("a policy needs a rule, a verification or an intake")
    );
    // A definition's rules are what a sealed token gets, so it always has some.
    parse(&json!({
        "verify": { "hmac": { "hash": "sha256" } },
        "definitions": { "p": { "rules": [] } }
    }))
    .unwrap_err();
}

/// A token sealed from a response is for sending, whatever its parent verified.
#[test]
fn a_value_sealed_from_a_response_never_verifies() {
    let mut value = json!({
        "rules": [bearer_rule()],
        "definitions": { "p": { "rules": [bearer_rule()] } },
        "verify": { "hmac": { "hash": "sha256" } }
    });
    value["rules"][0]["seal_response"] =
        json!({ "format": "json", "fields": [{ "at": "/a", "as": "a", "policy": "p" }] });
    let policy = parse(&value).unwrap();
    let child = policy
        .for_response_field(&PolicyName::new("p").unwrap())
        .unwrap();
    assert_eq!(child.verify, None);
}

// Hosts.

#[test]
fn refuses_hosts_that_are_not_normalised() {
    for host in [
        "API.example.com",
        "*",
        "example.com.",
        "bücher.example",
        "127.1",
        "0x7f.0.0.1",
        "[::FFFF:1.2.3.4]",
        "",
        "a b.example.com",
        "user@example.com",
        "example.com:443",
        "example.com/path",
        "%65xample.com",
        "xn--0.example.com",
    ] {
        assert!(with_destination(https_host(host)).is_err(), "{host:?}");
    }
}

#[test]
fn accepts_normalised_hosts_and_ip_literals() {
    for host in [
        "api.example.com",
        "xn--bcher-kva.example",
        "127.0.0.1",
        "[::1]",
        "localhost",
    ] {
        with_destination(https_host(host)).unwrap_or_else(|e| panic!("{host}: {e}"));
    }
}

#[test]
fn a_host_may_be_a_pattern_for_the_names_under_a_domain() {
    for host in [
        "*.example.com",
        "*.smba.trafficmanager.net",
        "*.xn--bcher-kva.example",
        "*.a.b.c.example.com",
    ] {
        let policy = with_destination(https_host(host)).unwrap_or_else(|e| panic!("{host}: {e}"));
        let canonical = policy.canonical_json().unwrap();
        assert_eq!(Policy::from_json(&canonical).unwrap(), policy, "{host}");
    }
    for host in [
        // Everything under a top-level name, or under nothing.
        "*.com",
        "*.localhost",
        "*.",
        "*",
        "*.*",
        "*.*.example.com",
        // A wildcard only leads, as a whole label.
        "api.*.example.com",
        "*api.example.com",
        "api*.example.com",
        "a.*",
        "**.example.com",
        // Names under an address mean nothing.
        "*.127.0.0.1",
        "*.0.1",
        "*.[::1]",
        // And the domain is held to what a host is.
        "*.Example.com",
        "*.example.com.",
        "*.bücher.example",
        "*..example.com",
        "*.example.com:443",
        "*.example.com/path",
    ] {
        assert!(with_destination(https_host(host)).is_err(), "{host:?}");
    }
}

#[test]
fn a_pattern_matches_whole_labels_before_its_domain_and_nothing_else() {
    let pattern = Host::new("*.example.com").unwrap();
    assert!(pattern.is_pattern());
    for host in [
        "api.example.com",
        "a.b.example.com",
        "xn--bcher-kva.example.com",
    ] {
        assert!(pattern.matches(host), "{host}");
    }
    for host in [
        "example.com",
        ".example.com",
        "a..example.com",
        "badexample.com",
        "api.example.com.evil.net",
        "api.example.co",
        "api.example.comx",
        "example.com.api",
        "*.example.com",
        "a.*.example.com",
        "API.EXAMPLE.COM",
        "127.0.0.1",
        "[::1]",
        "",
    ] {
        assert!(!pattern.matches(host), "{host}");
    }
    // One host is only itself.
    let exact = Host::new("api.example.com").unwrap();
    assert!(!exact.is_pattern());
    assert!(exact.matches("api.example.com"));
    assert!(!exact.matches("a.api.example.com"));
    assert!(!exact.matches("example.com"));
}

#[test]
fn a_pattern_is_refused_where_one_host_is_meant() {
    postgres(|destination| destination["host"] = json!("*.example.com")).unwrap_err();
    jwt(|_| {}).unwrap();
    with_rule(|rule| {
        rule["destination"] = token_endpoint();
        rule["destination"]["host"] = json!("*.example.com");
        rule["inject"] = json!({ "jwt_assertion": {
            "alg": "RS256", "aud": "token_endpoint", "claims": { "iss": "client" },
            "form_field": "assertion", "max_lifetime_s": 300
        } });
    })
    .unwrap_err();
}

// Path prefixes.

#[test]
fn refuses_path_prefixes_that_could_mean_something_else() {
    for prefix in [
        "v2/",
        "",
        "/v2/../admin",
        "/..",
        "/.",
        "/./a",
        "/v2/%2e%2e/admin",
        "/v2/%2E./admin",
        "/v2%2fadmin",
        "/v2%2Fadmin",
        "/v2%5cadmin",
        "/v2\\admin",
        "//evil.example",
        "/a//b",
        "/a?x=1",
        "/a#b",
        "/a b",
        "/a\n",
    ] {
        assert!(
            with_destination(https_prefix(prefix)).is_err(),
            "{prefix:?}"
        );
    }
}

#[test]
fn accepts_ordinary_path_prefixes() {
    for prefix in ["/", "/v2", "/v2/", "/a/b/c", "/a.b/c..d", "/%41"] {
        with_destination(https_prefix(prefix)).unwrap_or_else(|e| panic!("{prefix}: {e}"));
    }
}

#[test]
fn a_destination_may_be_one_path_and_then_has_no_prefix() {
    let exact = |path: &str| json!({ "scheme": "https", "host": "api.example.com", "path": path });
    let policy = with_destination(exact("/oauth/token")).unwrap();
    assert!(matches!(
        &policy.rules[0].destination,
        Destination::Http { path: Some(path), path_prefix: None, .. } if path == "/oauth/token"
    ));
    // It is written back as it was read.
    let again = Policy::from_json(&policy.canonical_json().unwrap()).unwrap();
    assert_eq!(again, policy);

    let mut both = exact("/oauth/token");
    both["path_prefix"] = json!("/oauth/");
    with_destination(both).unwrap_err();
    // A path is held to what a prefix is.
    for path in ["oauth", "", "/a/../b", "/a%2fb", "/a//b", "/a?x=1", "/a b"] {
        assert!(with_destination(exact(path)).is_err(), "{path:?}");
    }
    postgres(|d| d["path"] = json!("/a")).unwrap_err();
}

#[test]
fn refuses_port_zero() {
    with_destination(json!({ "scheme": "https", "host": "a.example.com", "port": 0 })).unwrap_err();
    postgres(|d| d["port"] = json!(0)).unwrap_err();
}

#[test]
fn the_port_defaults_by_scheme() {
    let host = Host::new("a.example.com").unwrap();
    let destination = |scheme, port| Destination::Http {
        scheme,
        host: host.clone(),
        port,
        path_prefix: None,
        path: None,
    };
    assert_eq!(destination(Scheme::Https, None).effective_port(), 443);
    assert_eq!(destination(Scheme::Http, None).effective_port(), 80);
    assert_eq!(
        destination(Scheme::Https, Some(8443)).effective_port(),
        8443
    );
}

// Injection details.

#[test]
fn header_templates_need_exactly_one_placeholder() {
    for format in ["Bearer", "{} {}", "", "Bearer {}\r\nX: y"] {
        let inject = json!({ "header": { "name": "Authorization", "format": format } });
        assert!(with_inject(inject).is_err(), "{format:?}");
    }
}

#[test]
fn refuses_headers_a_rule_may_not_inject_into() {
    for name in [
        "Host",
        "host",
        "Content-Length",
        "Transfer-Encoding",
        "Connection",
        "Keep-Alive",
        "TE",
        "Trailer",
        "Upgrade",
        "Proxy-Authorization",
        "Proxy-Anything",
        "",
        "Bad Header",
        "Bad:Header",
        "Bad\nHeader",
    ] {
        let inject = json!({ "header": { "name": name, "format": "{}" } });
        assert!(with_inject(inject).is_err(), "{name:?}");
    }
}

#[test]
fn json_pointers_must_be_valid_and_not_the_whole_document() {
    for pointer in ["", "token", "/a~", "/a~2", "/a~b"] {
        let inject = json!({ "json_field": { "pointer": pointer } });
        assert!(with_inject(inject).is_err(), "{pointer:?}");
    }
    with_inject(json!({ "json_field": { "pointer": "/a~0b/c~1d" } })).unwrap();
}

fn s3_presign(change: impl FnOnce(&mut Value)) -> Result<Policy, FormatError> {
    let mut rule = json!({
        "destination": { "scheme": "https", "host": "s3.eu-west-1.amazonaws.com", "path_prefix": "/bucket/" },
        "methods": ["GET"],
        "inject": { "aws_sigv4": {
            "region": "eu-west-1", "service": "s3",
            "access_key_id": { "literal": "AKIAIOSFODNN7EXAMPLE" },
            "payload": ["computed"],
            "allow_presign": { "max_expiry_s": 900 }
        } }
    });
    change(&mut rule);
    parse(&json!({ "rules": [rule] }))
}

#[test]
fn presigning_is_off_unless_a_rule_allows_it_with_a_limit_and_its_methods() {
    let policy = s3_presign(|_| {}).unwrap();
    assert!(matches!(
        &policy.rules[0].inject,
        Inject::AwsSigv4 {
            allow_presign: Some(Presign { max_expiry_s: 900 }),
            ..
        }
    ));
    // Left out, it is off, and the policy is written as it always was.
    let off = s3_presign(|rule| {
        rule["inject"]["aws_sigv4"]
            .as_object_mut()
            .unwrap()
            .remove("allow_presign");
    })
    .unwrap();
    assert!(matches!(
        &off.rules[0].inject,
        Inject::AwsSigv4 {
            allow_presign: None,
            ..
        }
    ));
    assert!(
        !String::from_utf8(off.canonical_json().unwrap())
            .unwrap()
            .contains("presign")
    );

    let limit = |seconds: Value| {
        s3_presign(|rule| rule["inject"]["aws_sigv4"]["allow_presign"]["max_expiry_s"] = seconds)
    };
    limit(json!(1)).unwrap();
    limit(json!(604_800)).unwrap();
    limit(json!(0)).unwrap_err();
    limit(json!(604_801)).unwrap_err();
    limit(json!("900")).unwrap_err();
    s3_presign(|rule| rule["inject"]["aws_sigv4"]["allow_presign"] = json!({})).unwrap_err();
    s3_presign(|rule| rule["inject"]["aws_sigv4"]["allow_presign"] = json!(true)).unwrap_err();

    // A presigned URL is used without seal, so the rule says what for.
    assert_eq!(
        s3_presign(|rule| {
            rule.as_object_mut().unwrap().remove("methods");
        })
        .unwrap_err(),
        FormatError::InvalidPolicy("a rule that allows presigning names its methods")
    );
    // A presigned STS call is an identity, not a download.
    s3_presign(|rule| rule["inject"]["aws_sigv4"]["service"] = json!("sts")).unwrap_err();
    // Nor where the caller names the service: a URL is presigned for S3 and nothing else.
    s3_presign(|rule| {
        rule["inject"]["aws_sigv4"]["service"] = json!({ "field": "svc", "allowed": ["s3"] });
        rule["plain"] = json!(["svc"]);
    })
    .unwrap_err();
}

#[test]
fn only_a_blob_can_have_a_shared_access_signature() {
    let azure = |service: &str| {
        with_rule(|rule| {
            rule["destination"] = https_host("account.blob.core.windows.net");
            rule["methods"] = json!(["GET"]);
            rule["inject"] = json!({ "azure_shared_key": {
                "account": { "literal": "account" }, "service": service,
                "allow_presign": { "max_expiry_s": 3600 }
            } });
        })
    };
    azure("blob").unwrap();
    for service in ["queue", "file", "table"] {
        azure(service).unwrap_err();
    }
}

#[test]
fn an_injected_path_is_whole_segments_with_one_place_for_the_secret() {
    for prefix in ["/bot{}", "/{}", "/v1/{}/api", "/a:b@c/key={}"] {
        with_inject(json!({ "path": { "prefix": prefix } }))
            .unwrap_or_else(|error| panic!("{error} for {prefix:?}"));
    }
    for prefix in [
        "", "/bot", "bot{}", "/bot{}/", "/{}{}", "/a//{}", "/../{}", "/./{}", "/{}/..", "/a?b={}",
        "/a#{}", "/a%2f{}", "/a b{}", "/a\\{}", "/{x}{}", "/é{}",
    ] {
        let inject = json!({ "path": { "prefix": prefix } });
        assert!(with_inject(inject).is_err(), "{prefix:?}");
    }
}

#[test]
fn a_rule_may_allow_one_injected_path_prefix() {
    let policy = with_rule(|rule| rule["allow_injected_path"] = json!("/bot{}")).unwrap();
    assert_eq!(
        policy.rules[0].allow_injected_path.as_deref(),
        Some("/bot{}")
    );
    let canonical = policy.canonical_json().unwrap();
    assert_eq!(Policy::from_json(&canonical).unwrap(), policy);
    // Absent by default, and then left out of the canonical form.
    let plain = with_rule(|_| {}).unwrap();
    assert!(plain.rules[0].allow_injected_path.is_none());
    assert!(
        !String::from_utf8(plain.canonical_json().unwrap())
            .unwrap()
            .contains("allow_injected_path")
    );

    // The prefix is held to what a path rule may have.
    for prefix in ["", "/bot", "bot{}", "/bot{}/", "/{}{}", "/../{}", "/a?b={}"] {
        with_rule(|rule| rule["allow_injected_path"] = json!(prefix)).unwrap_err();
    }
    for value in [json!(true), json!(["/bot{}"]), json!(null)] {
        let parsed = with_rule(|rule| rule["allow_injected_path"] = value.clone());
        assert!(
            parsed.map_or(true, |policy| policy.rules[0].allow_injected_path.is_none()),
            "{value}"
        );
    }
    // A path rule fills the path itself, and Postgres has none.
    with_rule(|rule| {
        rule["inject"] = json!({ "path": { "prefix": "/bot{}" } });
        rule["allow_injected_path"] = json!("/bot{}");
    })
    .unwrap_err();
    parse(&json!({ "rules": [{
        "destination": {
            "scheme": "postgres", "host": "db.example.com", "port": 5432,
            "databases": ["app"], "user": { "literal": "app_user" }
        },
        "inject": { "pg_password": {} },
        "allow_injected_path": "/bot{}"
    }] }))
    .unwrap_err();
}

#[test]
fn refuses_bad_parts_and_names() {
    with_inject(json!({ "basic": { "username": { "literal": "" } } })).unwrap_err();
    with_inject(json!({ "basic": { "username": { "field": ".." } } })).unwrap_err();
    with_inject(json!({ "basic": { "username": "user" } })).unwrap_err();
    with_inject(json!({ "query": { "name": "" } })).unwrap_err();
    with_inject(json!({ "form_field": { "name": "a\nb" } })).unwrap_err();
    with_rule(|rule| rule["plain"] = json!([".."])).unwrap_err();
}

#[test]
fn sigv4_needs_a_payload_mode_and_valid_scope() {
    let sigv4 = |change: fn(&mut Value)| {
        let mut inject = json!({
            "region": "eu-west-1", "service": "s3",
            "access_key_id": { "literal": "AKIA" }, "payload": ["computed"]
        });
        change(&mut inject);
        with_inject(json!({ "aws_sigv4": inject }))
    };
    sigv4(|_| {}).unwrap();
    sigv4(|i| i["payload"] = json!([])).unwrap_err();
    sigv4(|i| {
        i["payload"] = json!([]);
        i["allow_unsigned_payload"] = json!(true);
    })
    .unwrap();
    sigv4(|i| i["payload"] = json!(["computed", "computed"])).unwrap_err();
    sigv4(|i| i["payload"] = json!(["unsigned"])).unwrap_err();
    sigv4(|i| i["region"] = json!("EU")).unwrap_err();
    sigv4(|i| i["service"] = json!("")).unwrap_err();
}

#[test]
fn a_sigv4_region_or_service_is_fixed_or_named_by_a_plain_field() {
    let sigv4 = |region: Value, service: Value, plain: Value| {
        with_rule(|rule| {
            rule["inject"] = json!({ "aws_sigv4": {
                "region": region, "service": service,
                "access_key_id": { "literal": "AKIA" }, "payload": ["computed"]
            } });
            rule["plain"] = plain;
        })
    };
    // Fixed, a policy is written as it always was.
    let fixed = sigv4(json!("eu-west-1"), json!("s3"), json!([])).unwrap();
    let canonical = String::from_utf8(fixed.canonical_json().unwrap()).unwrap();
    assert!(canonical.contains(r#""region":"eu-west-1","service":"s3""#));

    let named = sigv4(
        json!({ "field": "aws_region", "allowed": ["eu-west-1", "us-east-1"] }),
        json!({ "field": "aws_service" }),
        json!(["aws_region", "aws_service"]),
    )
    .unwrap();
    let Inject::AwsSigv4 {
        region, service, ..
    } = &named.rules[0].inject
    else {
        panic!("not SigV4")
    };
    assert_eq!((region.fixed(), service.fixed()), (None, None));
    let canonical = named.canonical_json().unwrap();
    assert!(String::from_utf8(canonical.clone()).unwrap().contains(
        r#""region":{"field":"aws_region","allowed":["eu-west-1","us-east-1"]},"service":{"field":"aws_service"}"#
    ));
    assert_eq!(Policy::from_json(&canonical).unwrap(), named);
    // One of them may be named and the other fixed.
    sigv4(
        json!("eu-west-1"),
        json!({ "field": "svc" }),
        json!(["svc"]),
    )
    .unwrap();

    let both = json!(["aws_region", "aws_service"]);
    for (region, service, plain) in [
        // The caller names it, so the rule lists it as plain.
        (json!("eu-west-1"), json!({ "field": "svc" }), json!([])),
        (json!({ "field": "r" }), json!("s3"), json!(["svc"])),
        // One field cannot be both.
        (
            json!({ "field": "x" }),
            json!({ "field": "x" }),
            json!(["x"]),
        ),
        // What may be named is held to what a fixed one is.
        (
            json!("eu-west-1"),
            json!({ "field": "aws_service", "allowed": ["S3"] }),
            both.clone(),
        ),
        (
            json!("eu-west-1"),
            json!({ "field": "aws_service", "allowed": [""] }),
            both.clone(),
        ),
        (
            json!("eu-west-1"),
            json!({ "field": "aws_service", "allowed": ["s3", "s3"] }),
            both.clone(),
        ),
        (
            json!("eu-west-1"),
            json!({ "field": "aws_service", "allowed": vec!["s3"; 17].iter().enumerate().map(|(i, s)| format!("{s}{i}")).collect::<Vec<_>>() }),
            both.clone(),
        ),
        // And there is one way to write each.
        (json!("eu-west-1"), json!({ "literal": "s3" }), both.clone()),
        (
            json!("eu-west-1"),
            json!({ "field": "aws_service", "any": true }),
            both.clone(),
        ),
        (json!("eu-west-1"), json!({ "field": ".." }), both.clone()),
        (json!("eu-west-1"), json!({}), both.clone()),
        (json!("eu-west-1"), json!(["s3"]), both.clone()),
        (json!("eu-west-1"), json!(null), both.clone()),
        (json!(1), json!("s3"), both.clone()),
    ] {
        let what = format!("{region} {service} {plain}");
        assert!(sigv4(region, service, plain).is_err(), "{what}");
    }
}

#[test]
fn a_named_scope_allows_any_value_written_as_aws_writes_them() {
    let scope = |allowed: &[&str]| NamedScope {
        field: FieldName::new("aws_service").unwrap(),
        allowed: allowed.iter().map(|value| (*value).to_owned()).collect(),
    };
    let any = scope(&[]);
    for value in ["s3", "sqs", "execute-api", "bedrock-runtime", "eu-west-1"] {
        assert!(any.allows(value), "{value}");
    }
    for value in [
        "",
        "S3",
        "s3/aws4_request",
        "s3 ",
        "s3\n",
        "s3.amazonaws.com",
        "é",
    ] {
        assert!(!any.allows(value), "{value:?}");
    }
    assert!(!any.allows(&"a".repeat(257)));
    // A list a value was sealed with is still read, and holds nothing: which services
    // a credential works with is for its own permissions.
    let some = scope(&["sqs", "sns"]);
    assert!(some.allows("sqs") && some.allows("s3"));
    assert!(!some.allows("SQS"));
}

#[test]
fn options_seal_no_longer_uses_are_still_accepted() {
    // A value sealed with them must still open. They are read and change nothing.
    let policy = with_rule(|rule| {
        rule["destination"]["path_prefix"] = json!("/bucket/");
        rule["inject"] = json!({ "aws_sigv4": {
            "region": "us-east-1", "service": "s3",
            "access_key_id": { "literal": "AKIA" }, "payload": ["computed"],
            "allow_headers": ["x-amz-acl", "x-amz-copy-source"],
            "allow_copy_from_any_bucket": true,
        } });
    });
    policy.unwrap();
}

#[test]
fn only_headers_that_say_how_to_sign_are_seals_own() {
    use super::amz_header_controls_signing;
    for name in [
        "x-amz-date",
        "x-amz-security-token",
        "x-amz-content-sha256",
        "x-amz-decoded-content-length",
        "x-amz-trailer",
    ] {
        assert!(amz_header_controls_signing(name), "{name}");
    }
    for name in [
        "x-amz-acl",
        "x-amz-grant-read",
        "x-amz-copy-source",
        "x-amz-meta-owner",
        "x-amz-target",
        "x-amz-object-lock-mode",
        "authorization",
    ] {
        assert!(!amz_header_controls_signing(name), "{name}");
    }
}

#[test]
fn client_certificates_need_valid_pem_and_https() {
    let cert = json!({ "client_cert": { "cert": { "field": "cert" } } });
    with_inject(json!({ "client_cert": { "cert": { "field": "cert" }, "ca": "not pem" } }))
        .unwrap_err();
    with_rule(|rule| {
        rule["destination"] = json!({ "scheme": "http", "host": "a.example.com" });
        rule["allow_plain_http"] = json!(true);
        rule["inject"] = cert;
    })
    .unwrap_err();
}

#[test]
fn a_literal_has_no_control_characters_but_the_line_ends_of_pem() {
    for username in ["us\ner", "user\r\n", "us\ter", "us\u{c}er", "us\u{0}er"] {
        with_inject(json!({ "basic": { "username": { "literal": username } } })).unwrap_err();
    }
    with_inject(json!({ "basic": { "username": { "literal": "a user" } } })).unwrap();

    let certificate = |literal: &str| {
        with_inject(json!({ "client_cert": {
            "cert": { "literal": literal }, "chain": { "literal": literal },
        } }))
    };
    certificate("-----BEGIN CERTIFICATE-----\r\nMIIB\n-----END CERTIFICATE-----\n").unwrap();
    certificate("-----BEGIN CERTIFICATE-----\n\u{0}").unwrap_err();
    certificate("-----BEGIN CERTIFICATE-----\t").unwrap_err();
}

// JWT assertions.

#[test]
fn jwt_lifetime_is_capped_at_five_minutes() {
    jwt(|inject| inject["max_lifetime_s"] = json!(301)).unwrap_err();
    jwt(|inject| inject["max_lifetime_s"] = json!(0)).unwrap_err();
    jwt(|inject| inject["max_lifetime_s"] = json!(1)).unwrap();
}

#[test]
fn jwt_audience_is_required_and_a_single_valid_string() {
    jwt(|inject| {
        inject.as_object_mut().unwrap().remove("aud");
    })
    .unwrap_err();
    for aud in [
        json!({ "value": "" }),
        json!({ "value": ["a", "b"] }),
        json!(["https://a.example"]),
        json!("https://a.example"),
        json!({ "value": "has:colon but not uri" }),
        json!({ "value": "a\nb" }),
        json!({ "value": "a".repeat(2049) }),
    ] {
        assert!(jwt(|inject| inject["aud"] = aud.clone()).is_err(), "{aud}");
    }
    jwt(|inject| inject["aud"] = json!({ "value": "plain-string" })).unwrap();
}

#[test]
fn an_exact_audience_is_kept_byte_for_byte() {
    let trailing_slash = "https://tenant.auth0.com/";
    let policy = jwt(|inject| inject["aud"] = json!({ "value": trailing_slash })).unwrap();
    let canonical = String::from_utf8(policy.canonical_json().unwrap()).unwrap();
    assert!(canonical.contains(&format!("\"{trailing_slash}\"")));
}

#[test]
fn a_jwt_rule_must_name_the_exact_token_endpoint() {
    for prefix in [None, Some("/"), Some("/oauth/")] {
        let mut destination = json!({ "scheme": "https", "host": "auth.example.com" });
        if let Some(prefix) = prefix {
            destination["path_prefix"] = json!(prefix);
        }
        let result = with_rule(|rule| {
            rule["destination"] = destination;
            rule["inject"] = json!({ "jwt_assertion": {
                "alg": "ES256", "aud": "token_endpoint", "claims": { "iss": "c" },
                "form_field": "assertion", "max_lifetime_s": 60
            } });
        });
        assert!(result.is_err(), "{prefix:?}");
    }
}

#[test]
fn jwt_claims_cannot_override_what_seal_sets() {
    for claim in ["aud", "exp", "iat", "nbf", "jti", "iss", "sub", "scope"] {
        let result = jwt(|inject| inject["claims"]["extra"] = json!({ claim: "x" }));
        assert!(result.is_err(), "{claim}");
    }
    jwt(|inject| inject["claims"]["extra"] = json!({ "tenant": "x" })).unwrap();
    jwt(|inject| inject["claims"]["iss"] = json!("")).unwrap_err();
    jwt(|inject| inject["claims"]["aud"] = json!("x")).unwrap_err();
    jwt(|inject| inject["header"] = json!({ "kid": "" })).unwrap_err();
    jwt(|inject| inject["header"] = json!({ "alg": "none" })).unwrap_err();
}

// What fits which destination.

#[test]
fn injection_must_fit_the_destination() {
    with_inject(json!({ "pg_password": {} })).unwrap_err();
    let on_postgres = |inject: Value| {
        parse(&json!({ "rules": [{
            "destination": {
                "scheme": "postgres", "host": "db.example.com", "port": 5432,
                "databases": ["app"], "user": { "literal": "u" }
            },
            "inject": inject
        }] }))
    };
    on_postgres(json!({ "header": { "name": "A", "format": "{}" } })).unwrap_err();
    on_postgres(json!({ "form_field": { "name": "a" } })).unwrap_err();
    on_postgres(json!({ "companion": {} })).unwrap();
}

#[test]
fn postgres_destinations_need_their_fields_and_no_http_ones() {
    postgres(|d| {
        d.as_object_mut().unwrap().remove("port");
    })
    .unwrap_err();
    // A database list is no longer needed, and one a value was sealed with is read.
    postgres(|d| {
        d.as_object_mut().unwrap().remove("databases");
    })
    .unwrap();
    postgres(|d| {
        d.as_object_mut().unwrap().remove("user");
    })
    .unwrap_err();
    postgres(|d| d["databases"] = json!([])).unwrap();
    postgres(|d| d["databases"] = json!([""])).unwrap_err();
    postgres(|d| d["path_prefix"] = json!("/a")).unwrap_err();
    postgres(|d| d["tls"] = json!({ "ca": "not pem" })).unwrap_err();
    with_destination(json!({ "scheme": "https", "host": "a.example.com", "databases": ["a"] }))
        .unwrap_err();
    with_destination(
        json!({ "scheme": "https", "host": "a.example.com", "allow_replication": true }),
    )
    .unwrap_err();
}

#[test]
fn methods_and_response_sealing_are_http_only() {
    let base = json!({
        "destination": {
            "scheme": "postgres", "host": "db.example.com", "port": 5432,
            "databases": ["app"], "user": { "literal": "u" }
        },
        "inject": { "pg_password": {} }
    });
    let mut methods = base.clone();
    methods["methods"] = json!(["GET"]);
    parse(&json!({ "rules": [methods] })).unwrap_err();

    let mut sealing = base;
    sealing["seal_response"] = json!({
        "format": "json", "fields": [{ "at": "/a", "as": "a", "policy": "p" }]
    });
    parse(&json!({ "rules": [sealing], "definitions": { "p": { "rules": [bearer_rule()] } } }))
        .unwrap_err();
}

#[test]
fn plain_http_needs_its_flag_and_the_flag_needs_plain_http() {
    let http = json!({ "scheme": "http", "host": "a.example.com" });
    with_destination(http.clone()).unwrap_err();
    with_rule(|rule| {
        rule["destination"] = http;
        rule["allow_plain_http"] = json!(true);
    })
    .unwrap();
    with_rule(|rule| rule["allow_plain_http"] = json!(true)).unwrap_err();
}

#[test]
fn weakening_flags_default_to_off() {
    let policy = with_rule(|_| {}).unwrap();
    assert!(!policy.rules[0].allow_plain_http);
    assert!(!policy.rules[0].allow_private_destination);
    let Inject::PgPassword {
        allow_md5,
        allow_cleartext_password,
        require_channel_binding,
    } = postgres(|_| {}).unwrap().rules[0].inject
    else {
        panic!("not a Postgres rule");
    };
    assert!(!allow_md5 && !allow_cleartext_password && !require_channel_binding);
}

/// To a server that is not verified, or over no TLS at all, only SCRAM will do: it
/// proves the password without sending it.
#[test]
fn a_postgres_server_may_go_unverified_or_without_tls_with_scram_only() {
    let with = |tls: Value, inject: Value| {
        parse(&json!({ "rules": [{
            "destination": {
                "scheme": "postgres", "host": "db.example.com", "port": 5432,
                "databases": ["app"], "user": { "literal": "app_user" }, "tls": tls
            },
            "inject": inject,
        }] }))
    };
    let password = |options: Value| json!({ "pg_password": options });
    for (tls, expected) in [
        ("unverified", PgTls::Unverified),
        ("plaintext", PgTls::Plaintext),
    ] {
        let policy = with(json!(tls), password(json!({}))).unwrap();
        let Destination::Postgres { tls: parsed, .. } = &policy.rules[0].destination else {
            panic!("not Postgres")
        };
        assert_eq!(*parsed, expected);
        assert!(!parsed.verifies_the_server());
        let canonical = policy.canonical_json().unwrap();
        assert!(
            String::from_utf8(canonical.clone())
                .unwrap()
                .contains(&format!(r#""tls":"{tls}""#))
        );
        assert_eq!(Policy::from_json(&canonical).unwrap(), policy);

        // The password, or an MD5 hash that stands in for it, would reach whoever answers.
        with(json!(tls), password(json!({ "allow_md5": true }))).unwrap_err();
        with(
            json!(tls),
            password(json!({ "allow_cleartext_password": true })),
        )
        .unwrap_err();
        // A client certificate's rule says how the server is verified, so it is.
        with(
            json!(tls),
            json!({ "client_cert": { "cert": { "literal": "-----BEGIN CERTIFICATE-----" } } }),
        )
        .unwrap_err();
    }
    // Channel binding ties a login to the TLS connection, which catches an impostor
    // even where the certificate is not verified. Without TLS there is nothing to bind.
    with(
        json!("unverified"),
        password(json!({ "require_channel_binding": true })),
    )
    .unwrap();
    with(
        json!("plaintext"),
        password(json!({ "require_channel_binding": true })),
    )
    .unwrap_err();

    // The verified modes are as they were.
    assert!(PgTls::VerifyFull.verifies_the_server());
    assert!(PgTls::Ca(String::new()).verifies_the_server());
    with(json!("verify_full"), password(json!({ "allow_md5": true }))).unwrap();
    for tls in [
        "require",
        "disable",
        "prefer",
        "allow",
        "verify_ca",
        "Unverified",
        "",
    ] {
        with(json!(tls), password(json!({}))).unwrap_err();
    }
    with(json!({ "unverified": {} }), password(json!({}))).unwrap_err();
}

#[test]
fn requiring_channel_binding_rules_out_the_methods_that_have_none() {
    let with = |options: Value| {
        parse(&json!({ "rules": [{
            "destination": {
                "scheme": "postgres", "host": "db.example.com", "port": 5432,
                "databases": ["app"], "user": { "literal": "app_user" }
            },
            "inject": { "pg_password": options },
        }] }))
    };
    with(json!({ "require_channel_binding": true })).unwrap();
    with(json!({ "require_channel_binding": true, "allow_md5": true })).unwrap_err();
    with(json!({ "require_channel_binding": true, "allow_cleartext_password": true })).unwrap_err();
    // Left out when it is off, so existing policies keep their canonical form.
    let policy = with(json!({ "require_channel_binding": false })).unwrap();
    assert!(
        !String::from_utf8(policy.canonical_json().unwrap())
            .unwrap()
            .contains("binding")
    );
}

#[test]
fn a_companion_rule_only_permits_use_by_another_rule() {
    with_rule(|rule| {
        rule["inject"] = json!({ "companion": {} });
        rule["plain"] = json!(["a"]);
    })
    .unwrap_err();
    let sealing = with_rule(|rule| {
        rule["inject"] = json!({ "companion": {} });
        rule["seal_response"] = json!({
            "format": "json", "fields": [{ "at": "/a", "as": "a", "policy": "p" }]
        });
    });
    sealing.unwrap_err();
}

#[test]
fn limits_cannot_be_zero() {
    with_rule(|rule| rule["limits"] = json!({ "idle_timeout_s": 30, "buffer_cap_bytes": 1024 }))
        .unwrap();
    with_rule(|rule| rule["limits"] = json!({ "idle_timeout_s": 0 })).unwrap_err();
    with_rule(|rule| rule["limits"] = json!({ "buffer_cap_bytes": 0 })).unwrap_err();
    with_rule(|rule| rule["limits"] = json!({ "unknown_limit": 1 })).unwrap_err();
}

// Definitions and response sealing.

fn sealing(fields: Value, format: &str, definitions: Value) -> Result<Policy, FormatError> {
    let mut rule = bearer_rule();
    rule["seal_response"] = json!({ "format": format, "fields": fields });
    parse(&json!({ "rules": [rule], "definitions": definitions }))
}

#[test]
fn response_fields_must_name_a_known_definition() {
    let error = sealing(
        json!([{ "at": "/a", "as": "a", "policy": "missing" }]),
        "json",
        json!({ "other": { "rules": [bearer_rule()] } }),
    )
    .unwrap_err();
    assert_eq!(
        error,
        FormatError::InvalidPolicy("seal_response names an unknown definition")
    );
}

#[test]
fn a_nested_policy_is_not_accepted_any_more() {
    sealing(
        json!([{ "at": "/a", "as": "a", "policy": { "rules": [bearer_rule()] } }]),
        "json",
        json!({}),
    )
    .unwrap_err();
}

#[test]
fn response_field_lists_are_bounded_and_have_unique_names() {
    let definitions = json!({ "p": { "rules": [bearer_rule()] } });
    sealing(json!([]), "json", definitions.clone()).unwrap_err();
    let field = |index: usize| json!({ "at": format!("/f{index}"), "as": format!("f{index}"), "policy": "p" });
    let eight: Vec<Value> = (0..8).map(field).collect();
    sealing(json!(eight), "json", definitions.clone()).unwrap();
    let nine: Vec<Value> = (0..9).map(field).collect();
    sealing(json!(nine), "json", definitions.clone()).unwrap_err();
    sealing(
        json!([{ "at": "/a", "as": "x", "policy": "p" }, { "at": "/b", "as": "x", "policy": "p" }]),
        "json",
        definitions,
    )
    .unwrap_err();
}

#[test]
fn exposed_claims_are_bounded_named_and_unique() {
    let definitions = json!({ "p": { "rules": [bearer_rule()] } });
    let exposing = |claims: Value| {
        sealing(
            json!([{ "at": "/a", "as": "a", "policy": "p", "expose_claims": claims }]),
            "json",
            definitions.clone(),
        )
    };
    let policy = exposing(json!(["exp", "authentication_event_id"])).unwrap();
    let fields = &policy.rules[0].seal_response.as_ref().unwrap().fields;
    assert_eq!(fields[0].expose_claims, ["exp", "authentication_event_id"]);
    exposing(json!(["a", "b", "c", "d", "e", "f", "g", "h"])).unwrap();
    exposing(json!(["a", "b", "c", "d", "e", "f", "g", "h", "i"])).unwrap_err();
    exposing(json!(["exp", "exp"])).unwrap_err();
    exposing(json!([""])).unwrap_err();
    exposing(json!(["a\nb"])).unwrap_err();
    exposing(json!("exp")).unwrap_err();

    // A policy that exposes nothing is written as it always was.
    let none = exposing(json!([])).unwrap();
    assert!(
        !String::from_utf8(none.canonical_json().unwrap())
            .unwrap()
            .contains("expose_claims")
    );
}

#[test]
fn field_locations_must_suit_the_format() {
    let definitions = json!({ "p": { "rules": [bearer_rule()] } });
    let at = |format: &str, at: &str| {
        sealing(
            json!([{ "at": at, "as": "a", "policy": "p" }]),
            format,
            definitions.clone(),
        )
    };
    at("json", "/access_token").unwrap();
    at("json", "access_token").unwrap_err();
    at("json", "").unwrap_err();
    at("form", "access_token").unwrap();
    at("form", "").unwrap_err();
    at(
        "xml",
        "AssumeRoleResponse/AssumeRoleResult/Credentials/SecretAccessKey",
    )
    .unwrap();
    at("xml", "/Absolute").unwrap_err();
    at("xml", "a//b").unwrap_err();
    at("xml", "a b").unwrap_err();
    at("yaml", "a").unwrap_err();
}

#[test]
fn definitions_are_bounded_and_validated() {
    let definition = json!({ "rules": [bearer_rule()] });
    let many = |count: usize| {
        let definitions: serde_json::Map<String, Value> = (0..count)
            .map(|index| (format!("d{index}"), definition.clone()))
            .collect();
        parse(&json!({ "rules": [bearer_rule()], "definitions": definitions }))
    };
    many(8).unwrap();
    many(9).unwrap_err();
    parse(&json!({ "rules": [bearer_rule()], "definitions": { "..": definition } })).unwrap_err();
    parse(&json!({ "rules": [bearer_rule()], "definitions": { "a": { "rules": [] } } }))
        .unwrap_err();
    let mut bad = bearer_rule();
    bad["destination"]["host"] = json!("api.*.example.com");
    parse(&json!({ "rules": [bearer_rule()], "definitions": { "a": { "rules": [bad] } } }))
        .unwrap_err();
    let mut dangling = bearer_rule();
    dangling["seal_response"] = json!({
        "format": "json", "fields": [{ "at": "/a", "as": "a", "policy": "missing" }]
    });
    parse(&json!({ "rules": [bearer_rule()], "definitions": { "a": { "rules": [dangling] } } }))
        .unwrap_err();
}

#[test]
fn a_definition_can_name_itself_and_rotation_does_not_change_the_policy() {
    let mut refresh = bearer_rule();
    refresh["seal_response"] = json!({
        "format": "json", "fields": [{ "at": "/refresh_token", "as": "refresh_token", "policy": "refresh" }]
    });
    let policy = parse(&json!({
        "rules": [bearer_rule()],
        "definitions": { "refresh": { "rules": [refresh] } }
    }))
    .unwrap();

    let name = PolicyName::new("refresh").unwrap();
    let first = policy.for_response_field(&name).unwrap();
    first.validate().unwrap();
    let mut current = first.clone();
    for _ in 0..100 {
        current = current.for_response_field(&name).unwrap();
        current.validate().unwrap();
        assert_eq!(
            current.canonical_json().unwrap(),
            first.canonical_json().unwrap()
        );
    }
}

#[test]
fn a_cycle_between_definitions_is_allowed() {
    let names = |other: &str| {
        let mut rule = bearer_rule();
        rule["seal_response"] = json!({
            "format": "json", "fields": [{ "at": "/t", "as": "t", "policy": other }]
        });
        json!({ "rules": [rule] })
    };
    parse(&json!({
        "rules": [bearer_rule()],
        "definitions": { "a": names("b"), "b": names("a") }
    }))
    .unwrap();
}

#[test]
fn for_response_field_refuses_an_unknown_name() {
    let policy = with_rule(|_| {}).unwrap();
    let name = PolicyName::new("missing").unwrap();
    policy.for_response_field(&name).unwrap_err();
}

// Size and the canonical form.

#[test]
fn the_size_limit_includes_definitions() {
    let padded = |length: usize| {
        let mut rule = bearer_rule();
        rule["inject"] = json!({ "header": { "name": "X-Padding", "format": format!("{}{{}}", "a".repeat(length)) } });
        rule
    };
    parse(&json!({ "rules": [padded(16 * 1024)] })).unwrap_err();
    parse(&json!({
        "rules": [bearer_rule()],
        "definitions": { "a": { "rules": [padded(16 * 1024)] } }
    }))
    .unwrap_err();
    parse(&json!({ "rules": [padded(15 * 1024)] })).unwrap();
    // A value sealed from a response gets a definition's rules with every definition:
    // here 9 KiB twice, though the policy that names it is within the limit.
    parse(&json!({
        "rules": [bearer_rule()],
        "definitions": { "a": { "rules": [padded(9 * 1024)] } }
    }))
    .unwrap_err();
    parse(&json!({
        "rules": [bearer_rule()],
        "definitions": { "a": { "rules": [padded(7 * 1024)] } }
    }))
    .unwrap();
}

#[test]
fn the_canonical_form_round_trips_and_ignores_input_formatting() {
    let compact = with_rule(|_| {}).unwrap();
    let spaced = br#"{ "rules" : [ {
        "inject": { "header": { "format": "Bearer {}", "name": "Authorization" } },
        "methods": [ "GET", "POST" ],
        "destination": { "path_prefix": "/v2/", "port": 443, "host": "api.example.com", "scheme": "https" }
    } ] }"#;
    let spaced = Policy::from_json(spaced).unwrap();
    assert_eq!(compact, spaced);
    let canonical = compact.canonical_json().unwrap();
    assert_eq!(canonical, spaced.canonical_json().unwrap());
    assert_eq!(Policy::from_json(&canonical).unwrap(), compact);
}

#[test]
fn default_values_do_not_appear_in_the_canonical_form() {
    let canonical = postgres(|d| d["tls"] = json!("verify_full")).unwrap();
    let text = String::from_utf8(canonical.canonical_json().unwrap()).unwrap();
    assert!(!text.contains("verify_full"));
    assert!(!text.contains("allow_"));
    assert_eq!(canonical, postgres(|_| {}).unwrap());
}

// Shared values and required form fields.

#[test]
fn a_shared_policy_round_trips_and_defaults_to_not_shared() {
    assert!(!with_rule(|_| {}).unwrap().shared);
    let shared = parse(&json!({ "rules": [bearer_rule()], "shared": true })).unwrap();
    assert!(shared.shared);
    let canonical = String::from_utf8(shared.canonical_json().unwrap()).unwrap();
    assert!(canonical.ends_with(r#""shared":true}"#), "{canonical}");
    assert_eq!(Policy::from_json(canonical.as_bytes()).unwrap(), shared);
    parse(&json!({ "rules": [bearer_rule()], "shared": "yes" })).unwrap_err();
}

#[test]
fn a_value_sealed_from_a_response_is_never_shared() {
    let mut refresh = bearer_rule();
    refresh["seal_response"] = json!({
        "format": "json", "fields": [{ "at": "/t", "as": "t", "policy": "refresh" }]
    });
    let policy = parse(&json!({
        "rules": [refresh.clone()],
        "definitions": { "refresh": { "rules": [refresh] } },
        "shared": true
    }))
    .unwrap();
    let token = policy
        .for_response_field(&PolicyName::new("refresh").unwrap())
        .unwrap();
    assert!(!token.shared);
}

#[test]
fn required_form_fields_are_validated() {
    let require = |value: Value| with_rule(|rule| rule["require_form"] = value);
    require(json!({ "grant_type": ["authorization_code", "refresh_token"] })).unwrap();
    for bad in [
        json!({ "grant_type": [] }),
        json!({ "grant_type": [""] }),
        json!({ "grant_type": ["a", "a"] }),
        json!({ "": ["a"] }),
        json!({ "grant_type": "refresh_token" }),
        json!({ "a\nb": ["x"] }),
    ] {
        assert!(require(bad.clone()).is_err(), "{bad}");
    }
    let many: serde_json::Map<String, Value> = (0..9)
        .map(|index| (format!("f{index}"), json!(["x"])))
        .collect();
    require(Value::Object(many)).unwrap_err();
}

#[test]
fn a_rule_cannot_require_a_field_it_injects_or_require_on_postgres() {
    let result = with_rule(|rule| {
        rule["inject"] = json!({ "form_field": { "name": "client_secret" } });
        rule["require_form"] = json!({ "client_secret": ["x"] });
    });
    result.unwrap_err();
    postgres(|_| {}).unwrap();
    let pg = parse(&json!({ "rules": [{
        "destination": { "scheme": "postgres", "host": "db.example.com", "port": 5432, "databases": ["a"], "user": { "literal": "u" } },
        "inject": { "pg_password": {} },
        "require_form": { "a": ["b"] }
    }] }));
    pg.unwrap_err();
}

fn digest_of(policy: &Value) -> String {
    parse(policy).unwrap().digest().unwrap().to_base64url()
}

fn intake(change: impl FnOnce(&mut Value)) -> Result<Policy, FormatError> {
    let mut policy = json!({ "intake": {
        "outputs": { "api_key": digest_of(&json!({ "rules": [bearer_rule()] })) },
        "not_after": 1_800_000_000_u64
    } });
    change(&mut policy);
    parse(&policy)
}

#[test]
fn an_intake_policy_names_outputs_and_a_time_and_nothing_else() {
    let policy = intake(|_| {}).unwrap();
    let named = policy.intake.as_ref().unwrap();
    assert_eq!(named.not_after, 1_800_000_000);
    assert_eq!(named.outputs.len(), 1);
    // The canonical form reads back as the same policy.
    assert_eq!(
        Policy::from_json(&policy.canonical_json().unwrap()).unwrap(),
        policy
    );

    let alone = FormatError::InvalidPolicy("an intake policy has nothing but its intake");
    assert_eq!(
        intake(|policy| policy["rules"] = json!([bearer_rule()])).unwrap_err(),
        alone
    );
    assert_eq!(
        intake(|policy| policy["shared"] = json!(true)).unwrap_err(),
        alone
    );
    assert_eq!(
        intake(|policy| policy["verify"] = json!({ "hmac": { "hash": "sha256" } })).unwrap_err(),
        alone
    );
    assert_eq!(
        intake(|policy| policy["definitions"] = json!({ "p": { "rules": [bearer_rule()] } }))
            .unwrap_err(),
        alone
    );
}

#[test]
fn an_intake_refuses_what_it_cannot_hold_to() {
    assert_eq!(
        intake(|policy| policy["intake"]["outputs"] = json!({})).unwrap_err(),
        FormatError::InvalidPolicy("an intake names no outputs")
    );
    let digest = digest_of(&json!({ "rules": [bearer_rule()] }));
    let many = |count: usize| -> Value {
        (0..count)
            .map(|index| (format!("f{index}"), json!(digest)))
            .collect::<serde_json::Map<String, Value>>()
            .into()
    };
    intake(|policy| policy["intake"]["outputs"] = many(MAX_INTAKE_OUTPUTS)).unwrap();
    assert_eq!(
        intake(|policy| policy["intake"]["outputs"] = many(MAX_INTAKE_OUTPUTS + 1)).unwrap_err(),
        FormatError::InvalidPolicy("an intake names too many outputs")
    );
    for bad in [
        json!({ "outputs": { "api_key": digest } }),
        json!({ "not_after": 1 }),
        json!({ "outputs": { "api_key": digest }, "not_after": -1 }),
        json!({ "outputs": { "api_key": digest }, "not_after": "1" }),
        json!({ "outputs": { "api_key": digest }, "not_after": 1, "context": "x" }),
        json!({ "outputs": { "api key": digest }, "not_after": 1 }),
        json!({ "outputs": { "api_key": "" }, "not_after": 1 }),
        json!({ "outputs": { "api_key": &digest[1..] }, "not_after": 1 }),
        json!({ "outputs": { "api_key": format!("{digest}=") }, "not_after": 1 }),
        json!({ "outputs": { "api_key": format!("{digest}A") }, "not_after": 1 }),
        json!({ "outputs": { "api_key": digest.replace(['-', '_'], "+") + "+" }, "not_after": 1 }),
        json!({ "outputs": { "api_key": { "rules": [bearer_rule()] } }, "not_after": 1 }),
    ] {
        assert!(
            intake(|policy| policy["intake"] = bad.clone()).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn a_digest_is_of_the_canonical_form_and_tells_policies_apart() {
    let rule = bearer_rule();
    let spaced = format!("{{ \"rules\" : [ {rule} ] }}");
    let policy = Policy::from_json(spaced.as_bytes()).unwrap();
    assert_eq!(
        policy.digest().unwrap().to_base64url(),
        digest_of(&json!({ "rules": [rule] }))
    );
    let mut other = bearer_rule();
    other["destination"]["host"] = json!("api.example.org");
    assert_ne!(
        policy.digest().unwrap(),
        parse(&json!({ "rules": [other] }))
            .unwrap()
            .digest()
            .unwrap()
    );
    // Whether a value is shared is part of what is named.
    assert_ne!(
        policy.digest().unwrap(),
        parse(&json!({ "rules": [bearer_rule()], "shared": true }))
            .unwrap()
            .digest()
            .unwrap()
    );
    let text = policy.digest().unwrap().to_base64url();
    assert_eq!(text.len(), 43);
    assert_eq!(
        PolicyDigest::from_base64url(&text).unwrap(),
        policy.digest().unwrap()
    );
}

#[test]
fn an_intake_is_built_from_its_outputs_and_none_is_an_intake() {
    let api_key = FieldName::new("api_key").unwrap();
    let bearer = parse(&json!({ "rules": [bearer_rule()] })).unwrap();
    let built =
        Policy::for_intake(&BTreeMap::from([(api_key.clone(), bearer.clone())]), 7).unwrap();
    assert_eq!(
        built.intake.as_ref().unwrap().outputs[&api_key],
        bearer.digest().unwrap()
    );
    assert_eq!(
        Policy::for_intake(&BTreeMap::from([(api_key, built)]), 7).unwrap_err(),
        FormatError::InvalidPolicy("an intake's output cannot be an intake")
    );
    Policy::for_intake(&BTreeMap::new(), 7).unwrap_err();
}

// SSH.

fn ssh(change: impl FnOnce(&mut Value)) -> Result<Policy, FormatError> {
    let mut rule = json!({
        "destination": {
            "scheme": "ssh", "host": "sftp.example.com", "port": 22,
            "user": { "literal": "ingest" }, "host_keys": [ED25519]
        },
        "inject": { "ssh_key": {} }
    });
    change(&mut rule);
    parse(&json!({ "rules": [rule] }))
}

#[test]
fn accepts_an_ssh_rule_with_a_key_or_a_password() {
    let policy = ssh(|_| {}).unwrap();
    let Destination::Ssh {
        host,
        port,
        user,
        host_keys,
    } = &policy.rules[0].destination
    else {
        panic!("not SSH");
    };
    assert_eq!(host.as_str(), "sftp.example.com");
    assert_eq!(*port, 22);
    assert_eq!(*user, Part::Literal("ingest".to_owned()));
    assert_eq!(host_keys[0].as_str(), ED25519);
    assert_eq!(policy.rules[0].inject, Inject::SshKey {});
    assert_eq!(policy.rules[0].destination.effective_port(), 22);

    let password = ssh(|r| r["inject"] = json!({ "ssh_password": {} })).unwrap();
    assert_eq!(password.rules[0].inject, Inject::SshPassword {});
    // The user can come from the record, as a plain field or a sealed companion.
    ssh(|r| {
        r["destination"]["user"] = json!({ "field": "user" });
        r["plain"] = json!(["user"]);
    })
    .unwrap();
    ssh(|r| r["inject"] = json!({ "companion": {} })).unwrap();
}

#[test]
fn an_ssh_rule_round_trips_in_one_canonical_form() {
    let policy = ssh(|r| r["destination"]["host_keys"] = json!([ED25519, P256])).unwrap();
    let text = String::from_utf8(policy.canonical_json().unwrap()).unwrap();
    assert_eq!(
        text,
        format!(
            r#"{{"rules":[{{"destination":{{"scheme":"ssh","host":"sftp.example.com","port":22,"user":{{"literal":"ingest"}},"host_keys":["{ED25519}","{P256}"]}},"inject":{{"ssh_key":{{}}}}}}]}}"#
        )
    );
    assert_eq!(Policy::from_json(text.as_bytes()).unwrap(), policy);
}

#[test]
fn ssh_destinations_need_their_fields_and_no_others() {
    for missing in ["port", "user", "host_keys"] {
        ssh(|r| {
            r["destination"].as_object_mut().unwrap().remove(missing);
        })
        .unwrap_err();
    }
    ssh(|r| r["destination"]["port"] = json!(0)).unwrap_err();
    ssh(|r| r["destination"]["host"] = json!("*.example.com")).unwrap_err();
    ssh(|r| r["destination"]["user"] = json!({ "literal": "" })).unwrap_err();
    ssh(|r| r["destination"]["user"] = json!({ "literal": "a\nb" })).unwrap_err();
    for (option, value) in [
        ("path_prefix", json!("/a")),
        ("path", json!("/a")),
        ("databases", json!(["a"])),
        ("tls", json!("unverified")),
        ("allow_replication", json!(true)),
        ("allow_replication", json!(false)),
    ] {
        ssh(|r| r["destination"][option] = value).unwrap_err();
    }
    // Host keys belong to SSH alone, and allow_replication to Postgres alone.
    with_destination(json!({ "scheme": "https", "host": "a.example.com", "host_keys": [ED25519] }))
        .unwrap_err();
    with_destination(
        json!({ "scheme": "https", "host": "a.example.com", "allow_replication": false }),
    )
    .unwrap_err();
    postgres(|d| d["host_keys"] = json!([ED25519])).unwrap_err();
}

#[test]
fn an_ssh_destination_pins_between_one_and_eight_distinct_host_keys() {
    ssh(|r| r["destination"]["host_keys"] = json!([])).unwrap_err();
    ssh(|r| r["destination"]["host_keys"] = json!([ED25519, ED25519])).unwrap_err();
    ssh(|r| r["destination"]["host_keys"] = json!(["ssh-ed25519 AAAA"])).unwrap_err();
    // Eight distinct keys, then a ninth.
    let keys: Vec<String> = (0..9_u8)
        .map(|index| {
            let mut blob = vec![0, 0, 0, 11];
            blob.extend(b"ssh-ed25519");
            blob.extend([0, 0, 0, 32]);
            blob.extend([index; 32]);
            format!(
                "ssh-ed25519 {}",
                base64::engine::general_purpose::STANDARD.encode(blob)
            )
        })
        .collect();
    ssh(|r| r["destination"]["host_keys"] = json!(keys[..8])).unwrap();
    ssh(|r| r["destination"]["host_keys"] = json!(keys)).unwrap_err();
}

#[test]
fn an_ssh_login_goes_only_to_an_ssh_destination() {
    for inject in [
        json!({ "header": { "name": "A", "format": "{}" } }),
        json!({ "basic": { "username": { "literal": "u" } } }),
        json!({ "pg_password": {} }),
        json!({ "client_cert": { "cert": { "field": "cert" } } }),
    ] {
        ssh(|r| r["inject"] = inject.clone()).unwrap_err();
    }
    for inject in [json!({ "ssh_key": {} }), json!({ "ssh_password": {} })] {
        with_inject(inject.clone()).unwrap_err();
        postgres_with_inject(inject).unwrap_err();
    }
    ssh(|r| r["inject"] = json!({ "ssh_key": { "passphrase": "x" } })).unwrap_err();
}

fn postgres_with_inject(inject: Value) -> Result<Policy, FormatError> {
    parse(&json!({ "rules": [{
        "destination": {
            "scheme": "postgres", "host": "db.example.com", "port": 5432,
            "user": { "literal": "u" }
        },
        "inject": inject
    }] }))
}

#[test]
fn an_ssh_rule_has_none_of_the_http_options() {
    for (option, value) in [
        ("methods", json!(["GET"])),
        ("allow_plain_http", json!(true)),
        ("require_form", json!({ "a": ["b"] })),
        ("allow_injected_path", json!("/bot{}")),
        (
            "seal_response",
            json!({ "format": "json", "fields": [{ "at": "/a", "as": "a", "policy": "p" }] }),
        ),
    ] {
        ssh(|r| r[option] = value).unwrap_err();
    }
    // A private address is the deployment's to allow, as for any destination.
    ssh(|r| r["allow_private_destination"] = json!(true)).unwrap();
}

#[test]
fn an_ssh_session_limit_tightens_and_is_never_zero() {
    let policy = ssh(|r| r["limits"] = json!({ "ssh_max_session_s": 600 })).unwrap();
    assert_eq!(policy.rules[0].limits.unwrap().ssh_max_session_s, Some(600));
    ssh(|r| r["limits"] = json!({ "ssh_max_session_s": 0 })).unwrap_err();
}

// FTPS.

/// The pin of the empty string's SHA-256, and another.
const PIN: &str = "sha256//47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
const OTHER_PIN: &str = "sha256//AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn ftps(change: impl FnOnce(&mut Value)) -> Result<Policy, FormatError> {
    let mut rule = json!({
        "destination": {
            "scheme": "ftps", "host": "ftp.example.com", "port": 21,
            "user": { "literal": "ingest" }
        },
        "inject": { "ftp_password": {} }
    });
    change(&mut rule);
    parse(&json!({ "rules": [rule] }))
}

#[test]
fn accepts_an_ftps_rule_verifying_the_server_each_way() {
    let policy = ftps(|_| {}).unwrap();
    let Destination::Ftps {
        host,
        port,
        user,
        implicit_tls,
        tls,
    } = &policy.rules[0].destination
    else {
        panic!("not FTPS");
    };
    assert_eq!(host.as_str(), "ftp.example.com");
    assert_eq!(*port, 21);
    assert_eq!(*user, Part::Literal("ingest".to_owned()));
    assert!(!implicit_tls);
    assert_eq!(*tls, FtpsTls::VerifyFull);
    assert_eq!(policy.rules[0].inject, Inject::FtpPassword {});
    assert_eq!(policy.rules[0].destination.effective_port(), 21);

    let implicit = ftps(|r| {
        r["destination"]["implicit_tls"] = json!(true);
        r["destination"]["port"] = json!(990);
    })
    .unwrap();
    assert!(matches!(
        implicit.rules[0].destination,
        Destination::Ftps {
            implicit_tls: true,
            ..
        }
    ));
    let pinned = ftps(|r| r["destination"]["tls"] = json!({ "pin": [PIN, OTHER_PIN] })).unwrap();
    let Destination::Ftps {
        tls: FtpsTls::Pin(pins),
        ..
    } = &pinned.rules[0].destination
    else {
        panic!("not pinned");
    };
    assert_eq!(pins[0].as_str(), PIN);
    ftps(|r| r["destination"]["tls"] = json!({ "ca": "-----BEGIN CERTIFICATE-----\nx" })).unwrap();
    // The user can come from the record, as a plain field or a sealed companion.
    ftps(|r| {
        r["destination"]["user"] = json!({ "field": "user" });
        r["plain"] = json!(["user"]);
    })
    .unwrap();
    ftps(|r| r["inject"] = json!({ "companion": {} })).unwrap();
}

#[test]
fn an_ftps_rule_round_trips_in_one_canonical_form() {
    let policy = ftps(|_| {}).unwrap();
    let text = String::from_utf8(policy.canonical_json().unwrap()).unwrap();
    assert_eq!(
        text,
        r#"{"rules":[{"destination":{"scheme":"ftps","host":"ftp.example.com","port":21,"user":{"literal":"ingest"}},"inject":{"ftp_password":{}}}]}"#
    );
    assert_eq!(Policy::from_json(text.as_bytes()).unwrap(), policy);
    // The defaults, written out, are left out.
    let written = ftps(|r| {
        r["destination"]["implicit_tls"] = json!(false);
        r["destination"]["tls"] = json!("verify_full");
    })
    .unwrap();
    assert_eq!(written, policy);
    let pinned = ftps(|r| {
        r["destination"]["implicit_tls"] = json!(true);
        r["destination"]["tls"] = json!({ "pin": [PIN] });
    })
    .unwrap();
    let text = String::from_utf8(pinned.canonical_json().unwrap()).unwrap();
    assert_eq!(
        text,
        format!(
            r#"{{"rules":[{{"destination":{{"scheme":"ftps","host":"ftp.example.com","port":21,"user":{{"literal":"ingest"}},"tls":{{"pin":["{PIN}"]}},"implicit_tls":true}},"inject":{{"ftp_password":{{}}}}}}]}}"#
        )
    );
    assert_eq!(Policy::from_json(text.as_bytes()).unwrap(), pinned);
}

#[test]
fn ftps_destinations_need_their_fields_and_no_others() {
    for missing in ["port", "user"] {
        ftps(|r| {
            r["destination"].as_object_mut().unwrap().remove(missing);
        })
        .unwrap_err();
    }
    ftps(|r| r["destination"]["port"] = json!(0)).unwrap_err();
    ftps(|r| r["destination"]["host"] = json!("*.example.com")).unwrap_err();
    ftps(|r| r["destination"]["user"] = json!({ "literal": "" })).unwrap_err();
    ftps(|r| r["destination"]["user"] = json!({ "literal": "a\r\nDELE x" })).unwrap_err();
    for (option, value) in [
        ("path_prefix", json!("/a")),
        ("path", json!("/a")),
        ("databases", json!(["a"])),
        ("allow_replication", json!(false)),
        ("host_keys", json!([ED25519])),
        // FTP sends the password itself: never to a server that may be anyone.
        ("tls", json!("unverified")),
        ("tls", json!("plaintext")),
        ("tls", json!({ "ca": "not pem" })),
        ("implicit_tls", json!("yes")),
    ] {
        ftps(|r| r["destination"][option] = value).unwrap_err();
    }
    // implicit_tls belongs to FTPS alone, and a pin to FTPS.
    with_destination(json!({ "scheme": "https", "host": "a.example.com", "implicit_tls": true }))
        .unwrap_err();
    postgres(|d| d["implicit_tls"] = json!(true)).unwrap_err();
    postgres(|d| d["tls"] = json!({ "pin": [PIN] })).unwrap_err();
    ssh(|r| r["destination"]["implicit_tls"] = json!(true)).unwrap_err();
}

#[test]
fn an_ftps_destination_pins_between_one_and_eight_distinct_keys() {
    ftps(|r| r["destination"]["tls"] = json!({ "pin": [] })).unwrap_err();
    ftps(|r| r["destination"]["tls"] = json!({ "pin": [PIN, PIN] })).unwrap_err();
    ftps(|r| r["destination"]["tls"] = json!({ "pin": ["sha256//AAAA"] })).unwrap_err();
    let pins: Vec<String> = (0..9_u8)
        .map(|index| {
            format!(
                "sha256//{}",
                base64::engine::general_purpose::STANDARD.encode([index; 32])
            )
        })
        .collect();
    ftps(|r| r["destination"]["tls"] = json!({ "pin": pins[..8] })).unwrap();
    ftps(|r| r["destination"]["tls"] = json!({ "pin": pins })).unwrap_err();
}

#[test]
fn an_ftp_password_goes_only_to_an_ftps_destination() {
    for inject in [
        json!({ "header": { "name": "A", "format": "{}" } }),
        json!({ "basic": { "username": { "literal": "u" } } }),
        json!({ "pg_password": {} }),
        json!({ "ssh_password": {} }),
        json!({ "client_cert": { "cert": { "field": "cert" } } }),
    ] {
        ftps(|r| r["inject"] = inject.clone()).unwrap_err();
    }
    with_inject(json!({ "ftp_password": {} })).unwrap_err();
    postgres_with_inject(json!({ "ftp_password": {} })).unwrap_err();
    ssh(|r| r["inject"] = json!({ "ftp_password": {} })).unwrap_err();
    ftps(|r| r["inject"] = json!({ "ftp_password": { "x": 1 } })).unwrap_err();
}

#[test]
fn an_ftps_rule_has_none_of_the_http_options() {
    for (option, value) in [
        ("methods", json!(["GET"])),
        ("allow_plain_http", json!(true)),
        ("require_form", json!({ "a": ["b"] })),
        ("allow_injected_path", json!("/bot{}")),
    ] {
        ftps(|r| r[option] = value).unwrap_err();
    }
    ftps(|r| r["allow_private_destination"] = json!(true)).unwrap();
}

#[test]
fn an_ftps_session_limit_tightens_and_is_never_zero() {
    let policy = ftps(|r| r["limits"] = json!({ "ftps_max_session_s": 600 })).unwrap();
    assert_eq!(
        policy.rules[0].limits.unwrap().ftps_max_session_s,
        Some(600)
    );
    ftps(|r| r["limits"] = json!({ "ftps_max_session_s": 0 })).unwrap_err();
}

// Encrypting a plaintext to a key the policy vouches for.

fn encrypt(change: impl FnOnce(&mut Value)) -> Result<Policy, FormatError> {
    let mut inject = json!({
        "plaintext": "{}|{body:/timestampMs}",
        "scheme": "rsa_oaep_sha256",
        "recipient": { "certificate": {
            "from": { "json_field": "/recipient" },
            "anchors": ["-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"],
            "subject": { "2.5.4.97": "VATXX-0000000000" },
            "key_usage": ["keyEncipherment"],
        } },
        "into": { "json_field": "/encrypted" },
    });
    change(&mut inject);
    with_rule(|rule| {
        rule["destination"] = json!({
            "scheme": "https", "host": "api.example.com", "path": "/v2/auth/token"
        });
        rule["inject"] = json!({ "encrypt": inject });
    })
}

#[test]
fn accepts_an_encryption_to_a_certificate_the_caller_sends() {
    let policy = encrypt(|_| ()).unwrap();
    let Inject::Encrypt {
        plaintext,
        scheme,
        recipient,
        into,
        key_id_into,
    } = &policy.rules[0].inject
    else {
        panic!("not an encryption")
    };
    assert_eq!(plaintext, "{}|{body:/timestampMs}");
    assert_eq!(*scheme, EncryptScheme::RsaOaepSha256);
    assert_eq!(*into, EncryptTarget::JsonField("/encrypted".to_owned()));
    assert!(key_id_into.is_none());
    let EncryptRecipient::Certificate {
        anchors,
        subject,
        key_usage,
        eku,
        ..
    } = recipient
    else {
        panic!("not a certificate")
    };
    assert_eq!(anchors.len(), 1);
    assert_eq!(subject["2.5.4.97"], "VATXX-0000000000");
    assert_eq!(key_usage, &[KeyUsageBit::KeyEncipherment]);
    assert!(eku.is_empty());
}

#[test]
fn accepts_an_encryption_to_a_pinned_key_and_a_key_id() {
    let policy = encrypt(|inject| {
        inject["recipient"] = json!({ "pinned": {
            "spki_sha256": ["sha256//47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="],
            "from": { "json_field": "/publicKey" },
        } });
        inject["into"] = json!({ "json_field": "/encrypted" });
        inject["key_id_into"] = json!({
            "target": { "json_field": "/publicKeyId" },
            "encoding": "cert_sha256_base64",
        });
    })
    .unwrap();
    let Inject::Encrypt { key_id_into, .. } = &policy.rules[0].inject else {
        panic!("not an encryption")
    };
    let key_id = key_id_into.as_ref().unwrap();
    assert_eq!(key_id.encoding, KeyIdEncoding::CertSha256Base64);
    assert_eq!(
        key_id.target,
        EncryptTarget::JsonField("/publicKeyId".to_owned())
    );
}

#[test]
fn refuses_a_plaintext_template_that_cannot_be_read() {
    for plaintext in [
        json!("no secret"),
        json!("{} and {}"),
        json!("{} {literal}"),
        json!("{} }"),
        json!("{header:x} {}"),
        json!("{}|{body:timestampMs}"),
    ] {
        encrypt(|inject| inject["plaintext"] = plaintext.clone()).unwrap_err();
    }
    let too_many = "{body:/a}{body:/b}{body:/c}{body:/d}{body:/e} {}";
    encrypt(|inject| inject["plaintext"] = json!(too_many)).unwrap_err();
    let long = format!("{}{{}}", "a".repeat(256));
    encrypt(|inject| inject["plaintext"] = json!(long)).unwrap_err();
}

#[test]
fn refuses_a_template_that_reads_what_the_injection_writes_or_reads() {
    for pointer in ["/encrypted", "/encrypted/values", "/recipient"] {
        let plaintext = format!("{{}}|{{body:{pointer}}}");
        encrypt(|inject| inject["plaintext"] = json!(plaintext.clone())).unwrap_err();
    }
    // Under the pointer the caller's certificate is read from, which is refused too.
    encrypt(|inject| {
        inject["plaintext"] = json!("{}|{body:/recipient/der}");
    })
    .unwrap_err();
    // A sibling that shares a prefix but no segment is fine, as is a pointer that
    // merely starts with what the certificate is read from.
    encrypt(|inject| {
        inject["plaintext"] = json!("{}|{body:/recipientValue}");
    })
    .unwrap();
}

#[test]
fn refuses_certificate_terms_a_chain_could_not_be_held_to() {
    encrypt(|inject| inject["recipient"]["certificate"]["anchors"] = json!([])).unwrap_err();
    encrypt(|inject| inject["recipient"]["certificate"]["anchors"] = json!(["not pem"]))
        .unwrap_err();
    encrypt(|inject| inject["recipient"]["certificate"]["subject"] = json!({})).unwrap_err();
    encrypt(|inject| {
        inject["recipient"]["certificate"]["subject"] = json!({ "organizationIdentifier": "x" });
    })
    .unwrap_err();
    encrypt(|inject| {
        inject["recipient"]["certificate"]["key_usage"] = json!([]);
    })
    .unwrap_err();
    encrypt(|inject| {
        inject["recipient"]["certificate"]["key_usage"] =
            json!(["keyEncipherment", "keyEncipherment"]);
    })
    .unwrap_err();
    encrypt(|inject| {
        inject["recipient"]["certificate"]["eku"] = json!(["1.3.6.1.5.5.7.3.4", "nope"]);
    })
    .unwrap_err();
    encrypt(|inject| {
        inject["recipient"]["certificate"]["intermediates_from"] = json!({ "json_field": "wrong" });
    })
    .unwrap_err();
}

#[test]
fn refuses_a_pinned_recipient_without_a_key_or_with_none() {
    encrypt(|inject| {
        inject["recipient"] = json!({ "pinned": { "spki_sha256": [], "from": "/k" } })
    })
    .unwrap_err();
    encrypt(|inject| {
        inject["recipient"] = json!({ "pinned": {
            "spki_sha256": ["sha256//not-a-pin"],
            "from": "/k",
        } });
    })
    .unwrap_err();
    encrypt(|inject| inject["recipient"] = json!({ "pinned": { "from": "/k" } })).unwrap_err();
    encrypt(|inject| {
        inject["recipient"] = json!({ "pinned": {
            "spki_sha256": ["sha256//47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="],
        } });
    })
    .unwrap_err();
}

#[test]
fn encryption_needs_https_and_a_body_to_write_into() {
    encrypt(|inject| inject["into"] = json!({ "json_field": "encrypted" })).unwrap_err();
    encrypt(|inject| inject["into"] = json!({ "form_field": "encrypted" })).unwrap_err();
    encrypt(|inject| inject["key_id_into"] = json!({ "target": { "json_field": "/k" } }))
        .unwrap_err();
    encrypt(|_| ())
        .and_then(|mut rule| {
            rule.rules[0].destination = Destination::Http {
                scheme: Scheme::Http,
                host: Host::new("api.example.com").unwrap(),
                port: None,
                path_prefix: None,
                path: Some("/v2/auth/token".to_owned()),
            };
            rule.rules[0].allow_plain_http = true;
            rule.validate()
        })
        .unwrap_err();
}

#[test]
fn refuses_unknown_encryption_fields_and_schemes() {
    encrypt(|inject| inject["unknown"] = json!(true)).unwrap_err();
    encrypt(|inject| inject["scheme"] = json!("rsa_pkcs1v15")).unwrap_err();
    encrypt(|inject| inject["recipient"]["certificate"]["unknown"] = json!(true)).unwrap_err();
    encrypt(|inject| inject["into"] = json!({ "header": "x" })).unwrap_err();
}

#[test]
fn the_builder_produces_an_encryption_rule() {
    let terms = builder::CertificateTerms {
        anchors: vec!["-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".to_owned()],
        subject: vec![("2.5.4.97".to_owned(), "VATXX-0000000000".to_owned())],
        key_usage: vec![KeyUsageBit::KeyEncipherment],
        eku: Vec::new(),
    };
    let policy = builder::encrypt_certificate(
        "https://api.example.com/v2/auth/token",
        "{}|{body:/timestampMs}",
        "/recipient",
        "/encrypted",
        &terms,
        Some(("/publicKeyId", KeyIdEncoding::SpkiSha256Base64)),
    )
    .unwrap();
    let Inject::Encrypt { key_id_into, .. } = &policy.rules[0].inject else {
        panic!("not an encryption");
    };
    assert!(key_id_into.is_some());
    builder::encrypt_certificate(
        "http://api.example.com/v2/auth/token",
        "{}",
        "/recipient",
        "/encrypted",
        &terms,
        None,
    )
    .unwrap_err();
    builder::encrypt_certificate(
        "https://api.example.com/v2/auth/token",
        "no secret",
        "/recipient",
        "/encrypted",
        &terms,
        None,
    )
    .unwrap_err();
    let pinned = builder::encrypt_pinned(
        "https://api.example.com/v2/payments",
        "{}",
        "/publicKey",
        "/encrypted",
        &["sha256//47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="],
        None,
    )
    .unwrap();
    assert!(matches!(pinned.rules[0].inject, Inject::Encrypt { .. }));
}
