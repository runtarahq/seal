//! The rules a policy must meet, before sealing and after opening.

use std::collections::{BTreeMap, BTreeSet};

use crate::id::FieldName;

use super::encrypt::{is_dotted_oid, pointers_overlap};
use super::{
    AwsScope, Definition, Destination, EncryptRecipient, EncryptSource, EncryptTarget, FtpsTls,
    Inject, JwtAudience, JwtClaims, JwtHeader, MAX_ANCHORS, MAX_BODY_VALUES, MAX_EKU,
    MAX_INTAKE_OUTPUTS, MAX_POLICY_BYTES, MAX_SUBJECT_ATTRIBUTES, Part, PgTls, Policy,
    ResponseFormat, Rule, RuleLimits, Scheme, SealResponse,
};
use crate::error::FormatError;
use crate::id::PolicyName;

const MAX_RULES: usize = 16;
const MAX_DEFINITIONS: usize = 8;
const MAX_SEALED_FIELDS: usize = 8;
const MAX_EXPOSED_CLAIMS: usize = 8;
const MAX_DATABASES: usize = 64;
const MAX_HOST_KEYS: usize = 8;
const MAX_CERTIFICATE_PINS: usize = 8;
const MAX_JWT_LIFETIME_S: u16 = 300;
const MAX_NAME_BYTES: usize = 256;
const MAX_AUDIENCE_BYTES: usize = 2048;
const MAX_REQUIRED_FIELDS: usize = 8;
const MAX_ALLOWED_VALUES: usize = 16;

/// Headers a rule may not inject into: hop-by-hop ones, and those seal sets.
const FORBIDDEN_HEADERS: &[&str] = &[
    "connection",
    "content-length",
    "host",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// Claims seal sets itself, or that have their own field in [`JwtClaims`].
const RESERVED_CLAIMS: &[&str] = &["aud", "exp", "iat", "iss", "jti", "nbf", "scope", "sub"];

fn refuse<T>(reason: &'static str) -> Result<T, FormatError> {
    Err(FormatError::InvalidPolicy(reason))
}

fn require(condition: bool, reason: &'static str) -> Result<(), FormatError> {
    if condition { Ok(()) } else { refuse(reason) }
}

fn has_control_character(value: &str) -> bool {
    value.chars().any(char::is_control)
}

pub(super) fn policy(policy: &Policy) -> Result<(), FormatError> {
    require(
        policy.definitions.len() <= MAX_DEFINITIONS,
        "too many definitions",
    )?;
    // An intake envelope's secrets go only where its outputs say, through `admit`, so
    // the policy itself allows nothing.
    if let Some(intake) = &policy.intake {
        require(
            policy.rules.is_empty()
                && policy.definitions.is_empty()
                && !policy.shared
                && policy.verify.is_none(),
            "an intake policy has nothing but its intake",
        )?;
        require(!intake.outputs.is_empty(), "an intake names no outputs")?;
        require(
            intake.outputs.len() <= MAX_INTAKE_OUTPUTS,
            "an intake names too many outputs",
        )?;
        return Ok(());
    }
    // A policy that only verifies sends its secret nowhere, and has no rules.
    require(
        !policy.rules.is_empty() || policy.verify.is_some(),
        "a policy needs a rule, a verification or an intake",
    )?;
    if !policy.rules.is_empty() {
        rules(&policy.rules, &policy.definitions)?;
    }
    for definition in policy.definitions.values() {
        rules(&definition.rules, &policy.definitions)?;
    }
    require(
        policy.canonical_json()?.len() <= MAX_POLICY_BYTES,
        "serialised policy is too large",
    )?;
    // A value sealed from a response takes a definition's rules with every definition.
    // That can be larger than this policy, and would be found out only when a response
    // came to be sealed, after the provider had acted.
    for name in policy.definitions.keys() {
        require(
            policy.for_response_field(name)?.canonical_json()?.len() <= MAX_POLICY_BYTES,
            "a response field's policy would be too large",
        )?;
    }
    Ok(())
}

fn rules(
    rules: &[Rule],
    definitions: &BTreeMap<PolicyName, Definition>,
) -> Result<(), FormatError> {
    require(!rules.is_empty(), "a rule list is empty")?;
    require(rules.len() <= MAX_RULES, "too many rules")?;
    rules.iter().try_for_each(|r| rule(r, definitions))
}

fn rule(rule: &Rule, definitions: &BTreeMap<PolicyName, Definition>) -> Result<(), FormatError> {
    destination(&rule.destination)?;
    inject(&rule.inject)?;
    injection_fits_destination(rule)?;
    presign_names_its_methods(rule)?;
    plain_http(rule)?;
    if let Some(methods) = &rule.methods {
        require(!methods.is_empty(), "a method list is empty")?;
        require(
            matches!(rule.destination, Destination::Http { .. }),
            "only HTTP rules have methods",
        )?;
    }
    if let Some(response) = &rule.seal_response {
        require(
            matches!(rule.destination, Destination::Http { .. }),
            "only HTTP rules seal responses",
        )?;
        require(
            !matches!(rule.inject, Inject::Companion { .. }),
            "a companion rule cannot seal responses",
        )?;
        seal_response(response, definitions)?;
    }
    if matches!(rule.inject, Inject::Companion { .. }) {
        require(
            rule.plain.is_empty(),
            "a companion rule has no plain fields",
        )?;
    }
    required_form(rule)?;
    // The caller names them, so they are never a sealed value's to supply.
    for field in named_scope_fields(&rule.inject) {
        require(
            rule.plain.contains(field),
            "a named region or service must be a plain field the rule lists",
        )?;
    }
    if let Some(prefix) = &rule.allow_injected_path {
        require(
            matches!(rule.destination, Destination::Http { .. }),
            "only HTTP rules allow an injected path",
        )?;
        // Two values cannot both fill the path.
        require(
            !matches!(rule.inject, Inject::Path { .. }),
            "a path rule cannot allow another injected path",
        )?;
        injected_path(prefix)?;
    }
    rule.limits.as_ref().map_or(Ok(()), limits)
}

fn required_form(rule: &Rule) -> Result<(), FormatError> {
    if rule.require_form.is_empty() {
        return Ok(());
    }
    require(
        matches!(rule.destination, Destination::Http { .. }),
        "only HTTP rules require form fields",
    )?;
    require(
        rule.require_form.len() <= MAX_REQUIRED_FIELDS,
        "too many required form fields",
    )?;
    let injected = match &rule.inject {
        Inject::FormField { name } => Some(name.as_str()),
        Inject::JwtAssertion { form_field, .. } => Some(form_field.as_str()),
        _ => None,
    };
    for (name, values) in &rule.require_form {
        parameter_name(name)?;
        // The caller would have to set it, and could not, since the rule injects it.
        require(
            Some(name.as_str()) != injected,
            "a rule cannot require a form field it injects",
        )?;
        require(
            !values.is_empty() && values.len() <= MAX_ALLOWED_VALUES,
            "a required form field needs between 1 and 16 allowed values",
        )?;
        for (index, value) in values.iter().enumerate() {
            require(
                !value.is_empty() && value.len() <= MAX_NAME_BYTES && !has_control_character(value),
                "an allowed form value is not valid",
            )?;
            require(
                !values[..index].contains(value),
                "an allowed form value repeats",
            )?;
        }
    }
    Ok(())
}

fn destination(destination: &Destination) -> Result<(), FormatError> {
    match destination {
        Destination::Http {
            port,
            path_prefix,
            path,
            ..
        } => {
            require(*port != Some(0), "port is zero")?;
            require(
                path_prefix.is_none() || path.is_none(),
                "a destination has a path or a path prefix, not both",
            )?;
            // A path is held to what a prefix is: it is compared as written.
            path.as_deref().map_or(Ok(()), self::path_prefix)?;
            path_prefix.as_deref().map_or(Ok(()), self::path_prefix)
        }
        Destination::Postgres {
            host,
            port,
            databases,
            user,
            tls,
            ..
        } => {
            require(!host.is_pattern(), "a Postgres host cannot be a pattern")?;
            require(*port != 0, "port is zero")?;
            require(databases.len() <= MAX_DATABASES, "too many databases")?;
            for database in databases {
                require(
                    !database.is_empty() && !has_control_character(database),
                    "a database name is not valid",
                )?;
            }
            part(user)?;
            match tls {
                PgTls::VerifyFull | PgTls::Unverified | PgTls::Plaintext => Ok(()),
                PgTls::Ca(ca) => pem(ca),
            }
        }
        Destination::Ssh {
            host,
            port,
            user,
            host_keys,
        } => {
            require(!host.is_pattern(), "an SSH host cannot be a pattern")?;
            require(*port != 0, "port is zero")?;
            part(user)?;
            require(
                !host_keys.is_empty() && host_keys.len() <= MAX_HOST_KEYS,
                "an SSH destination needs between 1 and 8 host keys",
            )?;
            for (index, key) in host_keys.iter().enumerate() {
                require(!host_keys[..index].contains(key), "a host key repeats")?;
            }
            Ok(())
        }
        Destination::Ftps {
            host,
            port,
            user,
            tls,
            ..
        } => {
            require(!host.is_pattern(), "an FTPS host cannot be a pattern")?;
            require(*port != 0, "port is zero")?;
            part(user)?;
            match tls {
                FtpsTls::VerifyFull => Ok(()),
                FtpsTls::Ca(ca) => pem(ca),
                FtpsTls::Pin(pins) => {
                    require(
                        !pins.is_empty() && pins.len() <= MAX_CERTIFICATE_PINS,
                        "an FTPS destination pins between 1 and 8 public keys",
                    )?;
                    for (index, pin) in pins.iter().enumerate() {
                        require(!pins[..index].contains(pin), "a certificate pin repeats")?;
                    }
                    Ok(())
                }
            }
        }
    }
}

/// Starts with `/`, with no dot segments, encoded separators or empty segments
/// that could make a path mean something other than it appears to.
fn path_prefix(prefix: &str) -> Result<(), FormatError> {
    require(prefix.starts_with('/'), "path prefix does not start with /")?;
    let lower = prefix.to_ascii_lowercase();
    require(
        !["%2e", "%2f", "%5c"]
            .iter()
            .any(|encoded| lower.contains(encoded)),
        "path prefix has an encoded dot or separator",
    )?;
    require(
        !prefix
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || matches!(c, '\\' | '?' | '#')),
        "path prefix has a character that is not allowed",
    )?;
    let segments: Vec<&str> = prefix[1..].split('/').collect();
    let last = segments.len() - 1;
    for (index, segment) in segments.iter().enumerate() {
        require(
            !matches!(*segment, "." | ".."),
            "path prefix has a dot segment",
        )?;
        // Only the last segment may be empty, which is a trailing slash.
        require(
            !segment.is_empty() || index == last,
            "path prefix has an empty segment",
        )?;
    }
    Ok(())
}

/// What a path injection puts before the caller's path: whole segments, written only
/// with characters a path keeps as they are, with one `{}` for the secret. It does not
/// end with `/`, because the caller's path starts with one.
fn injected_path(prefix: &str) -> Result<(), FormatError> {
    require(
        prefix.len() <= MAX_NAME_BYTES && prefix.matches("{}").count() == 1,
        "an injected path needs exactly one {}",
    )?;
    let written = prefix.replacen("{}", "", 1);
    require(
        written
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/".contains(&byte)),
        "an injected path has a character that is not allowed",
    )?;
    require(
        prefix.starts_with('/') && !prefix.ends_with('/'),
        "an injected path starts with / and does not end with one",
    )?;
    require(
        prefix[1..]
            .split('/')
            .all(|segment| !matches!(segment, "" | "." | "..")),
        "an injected path has an empty or dot segment",
    )
}

fn inject(inject: &Inject) -> Result<(), FormatError> {
    match inject {
        Inject::Header { name, format } => {
            header_name(name)?;
            require(
                format.matches("{}").count() == 1 && !has_control_character(format),
                "header format needs exactly one {} and no control characters",
            )
        }
        Inject::Basic { username } => part(username),
        Inject::Query { name } | Inject::FormField { name } => parameter_name(name),
        Inject::Path { prefix } => injected_path(prefix),
        Inject::JsonField { pointer } => json_pointer(pointer),
        Inject::ClientCert {
            cert,
            chain,
            ca,
            server_name,
        } => {
            pem_part(cert)?;
            chain.as_ref().map_or(Ok(()), pem_part)?;
            // A certificate is verified against one name.
            require(
                server_name.as_ref().is_none_or(|name| !name.is_pattern()),
                "a server name cannot be a pattern",
            )?;
            ca.as_deref().map_or(Ok(()), pem)
        }
        Inject::AwsSigv4 {
            region,
            service,
            access_key_id,
            session_token,
            payload,
            allow_unsigned_payload,
            allow_presign,
            ..
        } => {
            if let Some(terms) = allow_presign {
                presign(terms)?;
                require(
                    service.fixed() == Some("s3"),
                    "only S3 URLs can be presigned",
                )?;
            }
            aws_scope(region)?;
            aws_scope(service)?;
            if let (AwsScope::Named(region), AwsScope::Named(service)) = (region, service) {
                require(
                    region.field != service.field,
                    "the region and the service are named by different fields",
                )?;
            }
            part(access_key_id)?;
            session_token.as_ref().map_or(Ok(()), part)?;
            require(
                !payload.is_empty() || *allow_unsigned_payload,
                "SigV4 needs a payload mode",
            )?;
            for (index, mode) in payload.iter().enumerate() {
                require(!payload[..index].contains(mode), "a payload mode repeats")?;
            }
            Ok(())
        }
        Inject::AzureSharedKey {
            account,
            service,
            allow_presign,
        } => {
            if let Some(terms) = allow_presign {
                presign(terms)?;
                require(
                    *service == super::AzureService::Blob,
                    "only a blob can have a shared access signature",
                )?;
            }
            part(account)
        }
        Inject::JwtAssertion {
            aud,
            claims,
            header,
            form_field,
            max_lifetime_s,
            ..
        } => {
            require(
                (1..=MAX_JWT_LIFETIME_S).contains(max_lifetime_s),
                "JWT lifetime must be between 1 and 300 seconds",
            )?;
            audience(aud)?;
            jwt_claims(claims)?;
            jwt_header(header)?;
            parameter_name(form_field)
        }
        Inject::PgPassword {
            allow_md5,
            allow_cleartext_password,
            require_channel_binding,
        } => require(
            !(*require_channel_binding && (*allow_md5 || *allow_cleartext_password)),
            "require_channel_binding cannot go with allow_md5 or allow_cleartext_password",
        ),
        Inject::SshKey {}
        | Inject::SshPassword {}
        | Inject::FtpPassword {}
        | Inject::Companion { .. } => Ok(()),
        Inject::Encrypt {
            plaintext,
            recipient,
            into,
            key_id_into,
            ..
        } => {
            require(
                plaintext.len() <= MAX_NAME_BYTES,
                "a plaintext template is too long",
            )?;
            let template = super::EncryptTemplate::parse(plaintext)?;
            require(
                template.pointers().count() <= MAX_BODY_VALUES,
                "a plaintext template reads too many caller values",
            )?;
            encrypt_target(into)?;
            let mut written: Vec<&str> = target_pointer(into).into_iter().collect();
            if let Some(key_id) = key_id_into {
                encrypt_target(&key_id.target)?;
                written.extend(target_pointer(&key_id.target));
            }
            // What the template reads must not be what the injection writes, nor where
            // it reads the key from: the plaintext would then depend on the ciphertext,
            // or on the certificate it is encrypted to.
            let mut read: Vec<&str> = Vec::new();
            match recipient {
                EncryptRecipient::Pinned { from, .. } => read.push(source_pointer(from)),
                EncryptRecipient::Certificate {
                    from,
                    intermediates_from,
                    ..
                } => {
                    read.push(source_pointer(from));
                    read.extend(intermediates_from.as_ref().map(source_pointer));
                }
            }
            let held: Vec<&str> = written.into_iter().chain(read).collect();
            for pointer in template.pointers() {
                for other in &held {
                    require(
                        !pointers_overlap(pointer, other),
                        "a plaintext template reads what the injection writes or reads",
                    )?;
                }
            }
            encrypt_recipient(recipient)
        }
    }
}

fn presign(terms: &super::Presign) -> Result<(), FormatError> {
    require(
        (1..=super::MAX_PRESIGN_EXPIRY_S).contains(&terms.max_expiry_s),
        "a presigned URL lasts between a second and seven days",
    )
}

/// The key an `encrypt` rule vouches for, and the terms it is held to.
fn encrypt_recipient(recipient: &EncryptRecipient) -> Result<(), FormatError> {
    match recipient {
        EncryptRecipient::Pinned { spki_sha256, from } => {
            require(
                !spki_sha256.is_empty() && spki_sha256.len() <= MAX_CERTIFICATE_PINS,
                "a pinned recipient lists between 1 and 8 keys",
            )?;
            for (index, pin) in spki_sha256.iter().enumerate() {
                require(
                    !spki_sha256[..index].contains(pin),
                    "a certificate pin repeats",
                )?;
            }
            encrypt_source(from)
        }
        EncryptRecipient::Certificate {
            from,
            intermediates_from,
            anchors,
            subject,
            key_usage,
            eku,
        } => {
            encrypt_source(from)?;
            intermediates_from.as_ref().map_or(Ok(()), encrypt_source)?;
            require(
                !anchors.is_empty() && anchors.len() <= MAX_ANCHORS,
                "a certificate recipient lists between 1 and 8 anchors",
            )?;
            for (index, anchor) in anchors.iter().enumerate() {
                pem(anchor)?;
                require(!anchors[..index].contains(anchor), "an anchor repeats")?;
            }
            require(
                !subject.is_empty() && subject.len() <= MAX_SUBJECT_ATTRIBUTES,
                "a certificate recipient names between 1 and 8 subject attributes",
            )?;
            for (oid, value) in subject {
                require(
                    is_dotted_oid(oid),
                    "a subject attribute is not a dotted object identifier",
                )?;
                require(
                    !value.is_empty()
                        && value.len() <= MAX_NAME_BYTES
                        && !has_control_character(value),
                    "a subject attribute value is empty or has control characters",
                )?;
            }
            require(
                !key_usage.is_empty(),
                "a certificate recipient names at least one key usage",
            )?;
            for (index, bit) in key_usage.iter().enumerate() {
                require(!key_usage[..index].contains(bit), "a key usage repeats")?;
            }
            require(
                eku.len() <= MAX_EKU,
                "a certificate recipient names too many extended key usages",
            )?;
            for (index, oid) in eku.iter().enumerate() {
                require(
                    is_dotted_oid(oid),
                    "an extended key usage is not a dotted object identifier",
                )?;
                require(!eku[..index].contains(oid), "an extended key usage repeats")?;
            }
            Ok(())
        }
    }
}

fn encrypt_source(source: &EncryptSource) -> Result<(), FormatError> {
    match source {
        EncryptSource::JsonField(pointer) => json_pointer(pointer),
    }
}

/// The pointer an `encrypt` target writes into the JSON body, if it writes into one.
fn target_pointer(target: &EncryptTarget) -> Option<&str> {
    match target {
        EncryptTarget::JsonField(pointer) => Some(pointer.as_str()),
        EncryptTarget::FormField(_) => None,
    }
}

fn source_pointer(source: &EncryptSource) -> &str {
    match source {
        EncryptSource::JsonField(pointer) => pointer.as_str(),
    }
}

fn encrypt_target(target: &EncryptTarget) -> Result<(), FormatError> {
    match target {
        EncryptTarget::JsonField(pointer) => json_pointer(pointer),
        // The key the plaintext is encrypted to comes from the body, so the body is
        // JSON: a form field cannot hold the ciphertext.
        EncryptTarget::FormField(_) => {
            refuse("an encryption writes into a JSON body, so its target is a json_field")
        }
    }
}

/// A presigned URL is used without seal, so its rule says which methods it may be for
/// rather than leaving every method open.
fn presign_names_its_methods(rule: &Rule) -> Result<(), FormatError> {
    let allows = matches!(
        &rule.inject,
        Inject::AwsSigv4 {
            allow_presign: Some(_),
            ..
        } | Inject::AzureSharedKey {
            allow_presign: Some(_),
            ..
        }
    );
    require(
        !allows || rule.methods.is_some(),
        "a rule that allows presigning names its methods",
    )
}

fn injection_fits_destination(rule: &Rule) -> Result<(), FormatError> {
    match (&rule.destination, &rule.inject) {
        (
            Destination::Postgres { tls, .. },
            Inject::PgPassword {
                allow_md5,
                allow_cleartext_password,
                require_channel_binding,
            },
        ) => {
            // To a server that may be anyone, only a login that never sends the
            // password, or anything that stands in for it, will do.
            require(
                tls.verifies_the_server() || !(*allow_md5 || *allow_cleartext_password),
                "MD5 and cleartext passwords need a verified server",
            )?;
            require(
                *tls != PgTls::Plaintext || !*require_channel_binding,
                "channel binding needs TLS",
            )
        }
        (Destination::Postgres { tls, .. }, Inject::ClientCert { .. }) => require(
            tls.verifies_the_server(),
            "a client certificate needs a verified server",
        ),
        (_, Inject::Companion { .. })
        | (Destination::Ssh { .. }, Inject::SshKey {} | Inject::SshPassword {})
        | (Destination::Ftps { .. }, Inject::FtpPassword {}) => Ok(()),
        (Destination::Postgres { .. }, _) => {
            refuse("a Postgres rule injects a password or a client certificate")
        }
        (Destination::Ssh { .. }, _) => refuse("an SSH rule injects a private key or a password"),
        (Destination::Ftps { .. }, _) => refuse("an FTPS rule injects a password"),
        (_, Inject::FtpPassword {}) => refuse("only an FTPS rule injects an FTP password"),
        (Destination::Http { .. }, Inject::PgPassword { .. }) => {
            refuse("an HTTP rule cannot inject a Postgres password")
        }
        (Destination::Http { .. }, Inject::SshKey {} | Inject::SshPassword {}) => {
            refuse("an HTTP rule cannot inject an SSH login")
        }
        (
            Destination::Http {
                scheme,
                host,
                path_prefix,
                path,
                ..
            },
            inject,
        ) => {
            if matches!(inject, Inject::JwtAssertion { .. }) {
                // The assertion names its audience, which is one endpoint.
                require(!host.is_pattern(), "a JWT rule's host cannot be a pattern")?;
            }
            if matches!(inject, Inject::ClientCert { .. }) {
                require(
                    *scheme == Scheme::Https,
                    "client certificates need scheme https",
                )?;
            }
            if matches!(inject, Inject::Encrypt { .. }) {
                require(*scheme == Scheme::Https, "encryption needs scheme https")?;
            }
            if matches!(inject, Inject::JwtAssertion { .. }) {
                // The JWT may go only to this exact endpoint.
                require(
                    path.as_deref()
                        .or(path_prefix.as_deref())
                        .is_some_and(|path| path.len() > 1 && !path.ends_with('/')),
                    "a JWT rule's path prefix must be the token endpoint's full path",
                )?;
            }
            Ok(())
        }
    }
}

fn plain_http(rule: &Rule) -> Result<(), FormatError> {
    let is_plain = matches!(
        rule.destination,
        Destination::Http {
            scheme: Scheme::Http,
            ..
        }
    );
    require(
        is_plain == rule.allow_plain_http,
        "scheme http and allow_plain_http go together",
    )
}

fn seal_response(
    response: &SealResponse,
    definitions: &BTreeMap<PolicyName, Definition>,
) -> Result<(), FormatError> {
    require(!response.fields.is_empty(), "seal_response has no fields")?;
    require(
        response.fields.len() <= MAX_SEALED_FIELDS,
        "seal_response has too many fields",
    )?;
    let mut names = BTreeSet::new();
    for field in &response.fields {
        require(
            names.insert(&field.as_field),
            "seal_response repeats a field name",
        )?;
        require(
            definitions.contains_key(&field.policy),
            "seal_response names an unknown definition",
        )?;
        require(
            field.expose_claims.len() <= MAX_EXPOSED_CLAIMS,
            "a sealed field exposes too many claims",
        )?;
        for (index, claim) in field.expose_claims.iter().enumerate() {
            parameter_name(claim)?;
            require(
                !field.expose_claims[..index].contains(claim),
                "an exposed claim repeats",
            )?;
        }
        match response.format {
            ResponseFormat::Json => {
                json_pointer(&field.at)?;
            }
            ResponseFormat::Form => parameter_name(&field.at)?,
            ResponseFormat::Xml => xml_path(&field.at)?,
        }
    }
    Ok(())
}

fn limits(limits: &RuleLimits) -> Result<(), FormatError> {
    let timeouts = [
        limits.idle_timeout_s,
        limits.connect_timeout_s,
        limits.first_byte_timeout_s,
        limits.buffered_total_timeout_s,
        limits.max_stream_duration_s,
        limits.pg_max_session_s,
        limits.ssh_max_session_s,
        limits.ftps_max_session_s,
    ];
    require(
        limits.buffer_cap_bytes != Some(0) && !timeouts.contains(&Some(0)),
        "a limit is zero",
    )
}

fn part(part: &Part) -> Result<(), FormatError> {
    match part {
        Part::Field(_) => Ok(()),
        Part::Literal(value) => require(
            !value.is_empty() && !has_control_character(value),
            "a literal value is empty or has control characters",
        ),
    }
}

/// A part that holds PEM, whose literal has lines: the only control characters it may
/// have are the ones that end them.
fn pem_part(part: &Part) -> Result<(), FormatError> {
    match part {
        Part::Field(_) => Ok(()),
        Part::Literal(value) => require(
            !value.is_empty()
                && !value
                    .chars()
                    .any(|c| c.is_control() && !matches!(c, '\r' | '\n')),
            "a certificate literal is empty or has control characters",
        ),
    }
}

/// An RFC 7230 token, which is not a header a rule may not inject into.
fn header_name(name: &str) -> Result<(), FormatError> {
    let is_token = !name.is_empty()
        && name.len() <= MAX_NAME_BYTES
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte));
    require(is_token, "header name is not valid")?;
    let lower = name.to_ascii_lowercase();
    require(
        !FORBIDDEN_HEADERS.contains(&lower.as_str()) && !lower.starts_with("proxy-"),
        "header cannot be injected into",
    )
}

fn parameter_name(name: &str) -> Result<(), FormatError> {
    require(
        !name.is_empty() && name.len() <= MAX_NAME_BYTES && !has_control_character(name),
        "a field or parameter name is not valid",
    )
}

/// A non-empty RFC 6901 pointer, so that it never means the whole document.
pub(super) fn json_pointer(pointer: &str) -> Result<(), FormatError> {
    require(
        pointer.starts_with('/') && pointer.len() <= MAX_NAME_BYTES,
        "JSON pointer must start with /",
    )?;
    let mut rest = pointer;
    while let Some(index) = rest.find('~') {
        rest = &rest[index + 1..];
        require(
            rest.starts_with('0') || rest.starts_with('1'),
            "JSON pointer has a bad ~ escape",
        )?;
    }
    require(
        !has_control_character(pointer),
        "JSON pointer has a control character",
    )
}

fn xml_path(path: &str) -> Result<(), FormatError> {
    require(
        path.len() <= MAX_NAME_BYTES
            && path.split('/').all(|segment| {
                !segment.is_empty()
                    && segment.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.' | b':')
                    })
            }),
        "XML path is not valid",
    )
}

fn aws_scope(scope: &AwsScope) -> Result<(), FormatError> {
    match scope {
        AwsScope::Fixed(value) => aws_scope_value(value),
        AwsScope::Named(named) => {
            require(
                named.allowed.len() <= MAX_ALLOWED_VALUES,
                "too many allowed regions or services",
            )?;
            for (index, value) in named.allowed.iter().enumerate() {
                aws_scope_value(value)?;
                require(
                    !named.allowed[..index].contains(value),
                    "an allowed region or service repeats",
                )?;
            }
            Ok(())
        }
    }
}

/// The plain fields a SigV4 rule's region and service are named by.
fn named_scope_fields(inject: &Inject) -> Vec<&FieldName> {
    let Inject::AwsSigv4 {
        region, service, ..
    } = inject
    else {
        return Vec::new();
    };
    [region, service]
        .into_iter()
        .filter_map(|scope| match scope {
            AwsScope::Named(named) => Some(&named.field),
            AwsScope::Fixed(_) => None,
        })
        .collect()
}

fn aws_scope_value(value: &str) -> Result<(), FormatError> {
    require(is_aws_scope(value), "AWS region or service is not valid")
}

/// Whether a value is written as AWS writes regions and services.
pub(super) fn is_aws_scope(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_NAME_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn pem(value: &str) -> Result<(), FormatError> {
    require(value.starts_with("-----BEGIN "), "PEM value is not valid")
}

fn audience(audience: &JwtAudience) -> Result<(), FormatError> {
    match audience {
        JwtAudience::TokenEndpoint => Ok(()),
        JwtAudience::Value(value) => {
            require(
                !value.is_empty()
                    && value.len() <= MAX_AUDIENCE_BYTES
                    && !has_control_character(value),
                "JWT audience is not valid",
            )?;
            // RFC 7519: a StringOrURI with a colon must be a URI.
            // The whitespace check is needed because the parser would accept
            // and percent-encode it, and the value is sent byte for byte.
            require(
                !value.contains(':')
                    || (!value.chars().any(char::is_whitespace) && url::Url::parse(value).is_ok()),
                "JWT audience contains a colon but is not a URI",
            )
        }
    }
}

fn jwt_claims(claims: &JwtClaims) -> Result<(), FormatError> {
    let mut values = vec![claims.iss.as_str()];
    values.extend(claims.sub.as_deref());
    values.extend(claims.scope.as_deref());
    for (name, value) in &claims.extra {
        parameter_name(name)?;
        require(
            !RESERVED_CLAIMS.contains(&name.as_str()),
            "an extra JWT claim has a reserved name",
        )?;
        values.push(value);
    }
    require(
        values
            .iter()
            .all(|value| !value.is_empty() && !has_control_character(value)),
        "a JWT claim is empty or has control characters",
    )
}

fn jwt_header(header: &JwtHeader) -> Result<(), FormatError> {
    require(
        [&header.typ, &header.kid, &header.x5t_s256]
            .into_iter()
            .flatten()
            .all(|value| !value.is_empty() && !has_control_character(value)),
        "a JWT header parameter is empty or has control characters",
    )
}
