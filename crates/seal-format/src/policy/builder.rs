//! Helpers that produce correct policies for the common cases.
//!
//! Every builder validates what it returns, and accepts `https` endpoints only.
//! A rule that needs plain HTTP or a private address has to be written out, so
//! that the weakening flag is visible where it is used. A builder sets another
//! weakening option only where it is named for it or takes it as an argument.
//!
//! An endpoint's host may be a pattern for the names under a domain, such as
//! `https://*.example.com/`, wherever a rule's host may be one.

use std::collections::BTreeMap;

use super::{
    AwsScope, AzureService, Definition, Destination, EncryptKeyId, EncryptRecipient, EncryptSource,
    EncryptTarget, FtpsTls, HmacHash, Host, Inject, JwtAlg, JwtAudience, JwtClaims, JwtHeader,
    KeyIdEncoding, KeyUsageBit, Part, PayloadMode, PgTls, Policy, ResponseFormat, Rule, Scheme,
    SealResponse, SealedField, SshHostKey, Verify,
};
use crate::error::FormatError;
use crate::id::{FieldName, PolicyName};

const API_DEFINITION: &str = "api";
const REFRESH_DEFINITION: &str = "refresh";

/// Where one part of a composite credential comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PartSource {
    /// Fixed in the policy.
    Literal(String),
    /// A plain field the caller supplies, such as an access key id.
    Plain(FieldName),
    /// Another sealed field of the same record. It gets a policy of its own,
    /// which lets it be used here and nowhere else.
    Sealed(FieldName),
}

/// The policies of a composite credential.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CredentialPolicies {
    /// The policy of the credential's main secret.
    pub secret: Policy,
    /// The policy of each sealed companion, by field name.
    pub companions: BTreeMap<FieldName, Policy>,
}

/// How an OAuth client authenticates to the token endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OAuthClientAuth {
    /// The client secret goes in the form body.
    ClientSecretPost,
    /// The client secret is the password in basic auth.
    ClientSecretBasic {
        /// The client id, which is the username.
        client_id: String,
    },
    /// A private key signs a client assertion.
    PrivateKeyJwt(JwtOptions),
    /// A private key signs the JWT bearer grant, as for Google service accounts.
    JwtBearerGrant(JwtOptions),
}

/// The options of a JWT that seal signs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JwtOptions {
    /// The signing algorithm.
    pub alg: JwtAlg,
    /// The audience the provider expects.
    pub aud: JwtAudience,
    /// The claims.
    pub claims: JwtClaims,
    /// Optional header parameters.
    pub header: JwtHeader,
    /// The JWT's lifetime, at most 300 seconds.
    pub max_lifetime_s: u16,
}

/// What [`oauth_client`] needs to know.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuthConfig {
    /// The token endpoint.
    pub token_url: String,
    /// The revocation endpoint, if the provider has one.
    pub revoke_url: Option<String>,
    /// The API that access tokens may be sent to.
    pub api_base: String,
    /// How the client authenticates.
    pub auth: OAuthClientAuth,
    /// The format of token responses: JSON, or form for providers that use it.
    pub response_format: ResponseFormat,
    /// Whether the client's credential is the platform's, shared by every tenant who
    /// configures this app. It is then usable with any record, but only for the
    /// authorization code and refresh grants, so that no tenant can obtain a token that
    /// acts as the app itself.
    pub shared: bool,
    /// Claims of the access token to return in plaintext, if it is a JWT: such as
    /// `exp`, or the tenant it is for.
    pub access_token_claims: Vec<String>,
}

/// The grants a shared client secret may be used for: those that act for a user who
/// consented, never for the app.
pub const SHARED_GRANTS: &[&str] = &["authorization_code", "refresh_token"];

/// The policies of an OAuth client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuthPolicies {
    /// The policy of the client secret or signing key.
    pub client: Policy,
    /// The policy of a resource owner's password, for the password grant.
    pub password: Policy,
}

/// A bearer token sent to an API.
///
/// # Errors
///
/// Returns [`FormatError::InvalidPolicy`] if `api_base` is not a valid `https` URL.
pub fn bearer(api_base: &str) -> Result<Policy, FormatError> {
    finish(Policy::from_rule(bearer_rule(api_base)?))
}

/// The terms a certificate the caller sends is held to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertificateTerms {
    /// The certificates to chain to, one to eight, in PEM.
    pub anchors: Vec<String>,
    /// Subject attributes the certificate must carry, by dotted OID.
    pub subject: Vec<(String, String)>,
    /// The key usage bits the certificate must have.
    pub key_usage: Vec<KeyUsageBit>,
    /// Extended key usages, by dotted OID, at least one of which it must carry.
    pub eku: Vec<String>,
}

/// An `encrypt` rule whose key is a certificate the caller sends, which must chain to
/// one of `terms::anchors`.
///
/// The plaintext is `template`; `endpoint` is where the ciphertext may go, and must be
/// `https`. `from` is the pointer in the caller's JSON body that holds the certificate,
/// and `into` the pointer the ciphertext is written to.
///
/// # Errors
///
/// Returns [`FormatError::InvalidPolicy`] if the endpoint is not a valid `https` URL, or
/// any part of the rule is one validation refuses.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_certificate(
    endpoint: &str,
    template: &str,
    from: &str,
    into: &str,
    terms: &CertificateTerms,
    key_id_into: Option<(&str, KeyIdEncoding)>,
) -> Result<Policy, FormatError> {
    // Refused here, before the rule exists, so a caller sees the same message a
    // written policy gets.
    super::EncryptTemplate::parse(template)?;
    let recipient = EncryptRecipient::Certificate {
        from: EncryptSource::JsonField(from.to_owned()),
        intermediates_from: None,
        anchors: terms.anchors.clone(),
        subject: terms.subject.iter().cloned().collect(),
        key_usage: terms.key_usage.clone(),
        eku: terms.eku.clone(),
    };
    let key_id_into = key_id_into.map(|(pointer, encoding)| EncryptKeyId {
        target: EncryptTarget::JsonField(pointer.to_owned()),
        encoding,
    });
    let rule = Rule::new(
        exact_endpoint(endpoint)?,
        Inject::Encrypt {
            plaintext: template.to_owned(),
            scheme: super::EncryptScheme::RsaOaepSha256,
            recipient,
            into: EncryptTarget::JsonField(into.to_owned()),
            key_id_into,
        },
    );
    finish(Policy::from_rule(rule))
}

/// An `encrypt` rule whose key is pinned: `from` is the pointer in the caller's JSON
/// body that holds the key's DER `SubjectPublicKeyInfo`, or a certificate to take it
/// from, in base64 DER or PEM.
///
/// # Errors
///
/// Returns [`FormatError::InvalidPolicy`] if the endpoint is not a valid `https` URL, or
/// any part of the rule is one validation refuses.
#[allow(clippy::too_many_arguments)]
pub fn encrypt_pinned(
    endpoint: &str,
    template: &str,
    from: &str,
    into: &str,
    spki_sha256: &[&str],
    key_id_into: Option<(&str, KeyIdEncoding)>,
) -> Result<Policy, FormatError> {
    super::EncryptTemplate::parse(template)?;
    let pins = spki_sha256
        .iter()
        .map(|pin| super::SpkiPin::new(*pin))
        .collect::<Result<Vec<_>, _>>()?;
    let key_id_into = key_id_into.map(|(pointer, encoding)| EncryptKeyId {
        target: EncryptTarget::JsonField(pointer.to_owned()),
        encoding,
    });
    let rule = Rule::new(
        exact_endpoint(endpoint)?,
        Inject::Encrypt {
            plaintext: template.to_owned(),
            scheme: super::EncryptScheme::RsaOaepSha256,
            recipient: EncryptRecipient::Pinned {
                spki_sha256: pins,
                from: EncryptSource::JsonField(from.to_owned()),
            },
            into: EncryptTarget::JsonField(into.to_owned()),
            key_id_into,
        },
    );
    finish(Policy::from_rule(rule))
}

/// An API key sent in a header.
///
/// # Errors
///
/// Returns [`FormatError::InvalidPolicy`] if `api_base` is not a valid `https`
/// URL, or a rule cannot inject into that header.
pub fn api_key_header(api_base: &str, name: &str) -> Result<Policy, FormatError> {
    finish(Policy::from_rule(Rule::new(
        endpoint(api_base)?,
        Inject::Header {
            name: name.to_owned(),
            format: "{}".to_owned(),
        },
    )))
}

/// A secret sent in the URL's path, before the caller's path: `prefix` is a template
/// such as `/bot{}`.
///
/// # Errors
///
/// Returns [`FormatError::InvalidPolicy`] if `api_base` is not a valid `https` URL, or
/// `prefix` is not whole path segments with one `{}`.
pub fn path_secret(api_base: &str, prefix: &str) -> Result<Policy, FormatError> {
    finish(Policy::from_rule(Rule::new(
        endpoint(api_base)?,
        Inject::Path {
            prefix: prefix.to_owned(),
        },
    )))
}

/// A secret that only checks messages: a webhook's signing secret. It can be sent
/// nowhere, and a caller learns only whether a message's HMAC is right.
///
/// # Errors
///
/// Returns [`FormatError::InvalidPolicy`] if the policy cannot be serialised.
pub fn webhook_hmac(hash: HmacHash) -> Result<Policy, FormatError> {
    finish(Policy {
        rules: Vec::new(),
        definitions: BTreeMap::new(),
        shared: false,
        verify: Some(Verify::Hmac { hash }),
        intake: None,
    })
}

/// A token that only checks messages: one a provider sends back as it is with each
/// webhook, such as Telegram's `secret_token`. It can be sent nowhere, and a caller
/// learns only whether a token is this one.
///
/// # Errors
///
/// Returns [`FormatError::InvalidPolicy`] if the policy cannot be serialised.
pub fn webhook_token() -> Result<Policy, FormatError> {
    finish(Policy {
        rules: Vec::new(),
        definitions: BTreeMap::new(),
        shared: false,
        verify: Some(Verify::Equals),
        intake: None,
    })
}

/// A webhook token that is also sent to the provider when the webhook is registered,
/// by an API that takes its own credential in the URL's path: Telegram's `setWebhook`
/// takes the bot token as `/bot<token>` and the webhook's `secret_token` in the form.
///
/// The value verifies as [`webhook_token`]'s does. It may also be sent, by `POST`, in
/// the form field `token_field` of `register_url`, with a value whose rule injects
/// `path_prefix`, and only where the form's `url_field` is `webhook_url`: the provider
/// sends the token to whatever URL is registered, so the rule holds it to this one.
/// `register_url` is the URL the caller names, without the injected prefix.
///
/// # Errors
///
/// Returns [`FormatError::InvalidPolicy`] if `register_url` is not a valid `https`
/// URL, `path_prefix` is not whole path segments with one `{}`, or a field's name or
/// the webhook's URL cannot be required of a form.
pub fn registered_webhook_token(
    register_url: &str,
    path_prefix: &str,
    token_field: &str,
    url_field: &str,
    webhook_url: &str,
) -> Result<Policy, FormatError> {
    let mut rule = Rule::new(
        exact_endpoint(register_url)?,
        Inject::FormField {
            name: token_field.to_owned(),
        },
    );
    rule.allow_injected_path = Some(path_prefix.to_owned());
    rule.require_form = BTreeMap::from([(url_field.to_owned(), vec![webhook_url.to_owned()])]);
    finish(Policy {
        rules: vec![rule],
        definitions: BTreeMap::new(),
        shared: false,
        verify: Some(Verify::Equals),
        intake: None,
    })
}

/// A password sent with basic auth.
///
/// # Errors
///
/// Returns [`FormatError::InvalidPolicy`] if `api_base` is not a valid `https` URL.
pub fn basic(api_base: &str, username: PartSource) -> Result<CredentialPolicies, FormatError> {
    let destination = endpoint(api_base)?;
    let mut parts = Parts::new(&destination);
    let username = parts.add(username);
    parts.finish(Inject::Basic { username })
}

/// The policies of an OAuth client, and the tokens it obtains.
///
/// The access token may go only to the API, and the refresh token only to the
/// token endpoint. The refresh token's definition names itself, so a provider
/// that rotates refresh tokens can do so indefinitely. Both revoke at the
/// revocation endpoint, if there is one.
///
/// # Errors
///
/// Returns [`FormatError::InvalidPolicy`] if a URL is not a valid `https` URL,
/// the format is not one a token response uses, or a JWT option is not valid.
pub fn oauth_client(config: &OAuthConfig) -> Result<OAuthPolicies, FormatError> {
    if config.shared && matches!(config.auth, OAuthClientAuth::JwtBearerGrant(_)) {
        // The grant acts as the key's owner: shared, it would make every tenant the
        // platform.
        return Err(FormatError::InvalidPolicy(
            "a JWT bearer grant key acts as the platform, so it cannot be shared",
        ));
    }
    // Each is one endpoint, so no path below it matches: a rule for one could
    // otherwise be reached by a path that the provider reads as the other's.
    let token = exact_endpoint(&config.token_url)?;
    let revoke = config
        .revoke_url
        .as_deref()
        .map(exact_endpoint)
        .transpose()?;
    let sealing = token_response_sealing(config.response_format, &config.access_token_claims)?;

    let revoke_with = |name: &str| {
        revoke.as_ref().map(|destination| {
            Rule::new(
                destination.clone(),
                Inject::FormField {
                    name: name.to_owned(),
                },
            )
        })
    };

    let mut access_rules = vec![bearer_rule(&config.api_base)?];
    access_rules.extend(revoke_with("token"));

    let mut refresh_at_token = Rule::new(
        token.clone(),
        Inject::FormField {
            name: "refresh_token".to_owned(),
        },
    );
    refresh_at_token.seal_response = Some(sealing.clone());
    let mut refresh_rules = vec![refresh_at_token];
    refresh_rules.extend(revoke_with("token"));

    let definitions = BTreeMap::from([
        (
            PolicyName::new(API_DEFINITION)?,
            Definition {
                rules: access_rules,
            },
        ),
        (
            PolicyName::new(REFRESH_DEFINITION)?,
            Definition {
                rules: refresh_rules,
            },
        ),
    ]);

    let mut at_token = Rule::new(token.clone(), client_injection(&config.auth));
    at_token.seal_response = Some(sealing.clone());
    if config.shared {
        at_token.require_form = BTreeMap::from([(
            "grant_type".to_owned(),
            SHARED_GRANTS
                .iter()
                .map(|grant| (*grant).to_owned())
                .collect(),
        )]);
    }
    let mut client_rules = vec![at_token];
    // The JWT bearer grant has no client authentication to revoke with.
    if !matches!(config.auth, OAuthClientAuth::JwtBearerGrant(_))
        && let Some(destination) = &revoke
    {
        client_rules.push(Rule::new(
            destination.clone(),
            client_injection(&config.auth),
        ));
    }

    let mut password_rule = Rule::new(
        token,
        Inject::FormField {
            name: "password".to_owned(),
        },
    );
    password_rule.seal_response = Some(sealing);

    Ok(OAuthPolicies {
        client: finish(Policy {
            rules: client_rules,
            definitions: definitions.clone(),
            shared: config.shared,
            verify: None,
            intake: None,
        })?,
        // A resource owner's password is theirs, never shared.
        password: finish(Policy {
            rules: vec![password_rule],
            definitions,
            shared: false,
            verify: None,
            intake: None,
        })?,
    })
}

/// A secret access key used with AWS Signature Version 4.
///
/// # Errors
///
/// Returns [`FormatError::InvalidPolicy`] if `endpoint_url` is not a valid
/// `https` URL, or the region, service or payload modes are not valid.
pub fn aws(
    region: &str,
    service: &str,
    endpoint_url: &str,
    access_key_id: PartSource,
    session_token: Option<PartSource>,
    payload: Vec<PayloadMode>,
) -> Result<CredentialPolicies, FormatError> {
    aws_scoped(
        region.into(),
        service.into(),
        endpoint_url,
        access_key_id,
        session_token,
        payload,
    )
}

/// A secret access key used with AWS Signature Version 4, whose region or service may
/// be named by the caller with each request: for one credential used with whatever
/// service a request is for. A [`AwsScope::Named`] one is a plain field, which the rule
/// then lists; with no values `allowed`, the credential's own permissions are all that
/// bound the services it is used for.
///
/// # Errors
///
/// Returns [`FormatError::InvalidPolicy`] if `endpoint_url` is not a valid `https`
/// URL, or the region, service or payload modes are not valid.
pub fn aws_scoped(
    region: AwsScope,
    service: AwsScope,
    endpoint_url: &str,
    access_key_id: PartSource,
    session_token: Option<PartSource>,
    payload: Vec<PayloadMode>,
) -> Result<CredentialPolicies, FormatError> {
    let destination = endpoint(endpoint_url)?;
    let mut parts = Parts::new(&destination);
    let access_key_id = parts.add(access_key_id);
    let session_token = session_token.map(|source| parts.add(source));
    for scope in [&region, &service] {
        if let AwsScope::Named(named) = scope {
            parts.plain.push(named.field.clone());
        }
    }
    parts.finish(Inject::AwsSigv4 {
        region,
        service,
        access_key_id,
        session_token,
        payload,
        allow_unsigned_payload: false,
        allow_headers: Vec::new(),
        allow_copy_from_any_bucket: false,
        allow_presign: None,
    })
}

/// An account key used with Azure Shared Key.
///
/// # Errors
///
/// Returns [`FormatError::InvalidPolicy`] if `endpoint_url` is not a valid `https` URL.
pub fn azure(
    account: PartSource,
    service: AzureService,
    endpoint_url: &str,
) -> Result<CredentialPolicies, FormatError> {
    let destination = endpoint(endpoint_url)?;
    let mut parts = Parts::new(&destination);
    let account = parts.add(account);
    parts.finish(Inject::AzureSharedKey {
        account,
        service,
        allow_presign: None,
    })
}

/// A TLS client certificate's private key.
///
/// # Errors
///
/// Returns [`FormatError::InvalidPolicy`] if `api_base` is not a valid `https` URL.
pub fn client_cert(
    api_base: &str,
    cert: PartSource,
    chain: Option<PartSource>,
) -> Result<CredentialPolicies, FormatError> {
    let destination = endpoint(api_base)?;
    let mut parts = Parts::new(&destination);
    let cert = parts.add(cert);
    let chain = chain.map(|source| parts.add(source));
    parts.finish(Inject::ClientCert {
        cert,
        chain,
        ca: None,
        server_name: None,
    })
}

/// A Postgres password, with the server verified and only SCRAM allowed.
///
/// # Errors
///
/// Returns [`FormatError::InvalidPolicy`] if the host or port is not valid.
pub fn postgres(host: &str, port: u16, user: &str) -> Result<Policy, FormatError> {
    postgres_with_tls(host, port, user, PgTls::VerifyFull)
}

/// A Postgres password with only SCRAM allowed, for a server reached as `tls` says:
/// verified against a CA of its own with [`PgTls::Ca`], or, where it cannot be
/// verified, with [`PgTls::Unverified`] or [`PgTls::Plaintext`]. Those two give up the
/// session to anyone on the path, though not the password, and plaintext also needs
/// the deployment to allow it.
///
/// # Errors
///
/// Returns [`FormatError::InvalidPolicy`] if the host, port or CA is not valid.
pub fn postgres_with_tls(
    host: &str,
    port: u16,
    user: &str,
    tls: PgTls,
) -> Result<Policy, FormatError> {
    finish(Policy::from_rule(Rule::new(
        Destination::Postgres {
            host: Host::new(host)?,
            port,
            databases: Vec::new(),
            user: Part::Literal(user.to_owned()),
            tls,
            allow_replication: false,
        },
        Inject::PgPassword {
            allow_md5: false,
            allow_cleartext_password: false,
            require_channel_binding: false,
        },
    )))
}

/// An SSH private key, for a server that proves it holds one of `host_keys`, each
/// written as in `known_hosts`: `ssh-ed25519 AAAA…`.
///
/// # Errors
///
/// Returns [`FormatError::InvalidPolicy`] if the host, port, user or host keys are not
/// valid.
pub fn ssh_key(
    host: &str,
    port: u16,
    user: &str,
    host_keys: &[&str],
) -> Result<Policy, FormatError> {
    ssh(host, port, user, host_keys, Inject::SshKey {})
}

/// An SSH password, for a server that proves it holds one of `host_keys`. The server
/// receives the password itself, so prefer [`ssh_key`] where the server allows it.
///
/// # Errors
///
/// Returns [`FormatError::InvalidPolicy`] if the host, port, user or host keys are not
/// valid.
pub fn ssh_password(
    host: &str,
    port: u16,
    user: &str,
    host_keys: &[&str],
) -> Result<Policy, FormatError> {
    ssh(host, port, user, host_keys, Inject::SshPassword {})
}

fn ssh(
    host: &str,
    port: u16,
    user: &str,
    host_keys: &[&str],
    inject: Inject,
) -> Result<Policy, FormatError> {
    finish(Policy::from_rule(Rule::new(
        Destination::Ssh {
            host: Host::new(host)?,
            port,
            user: Part::Literal(user.to_owned()),
            host_keys: host_keys
                .iter()
                .map(|key| SshHostKey::new(*key))
                .collect::<Result<_, _>>()?,
        },
        inject,
    )))
}

/// An FTP password, for an FTPS server whose certificate `tls` verifies: against the
/// configured roots, a CA of its own, or pinned public keys for a self-signed
/// certificate. TLS starts with `AUTH TLS`, unless `implicit_tls`, where it starts as
/// the connection opens, as on port 990.
///
/// # Errors
///
/// Returns [`FormatError::InvalidPolicy`] if the host, port, user or TLS options are
/// not valid.
pub fn ftp_password(
    host: &str,
    port: u16,
    user: &str,
    implicit_tls: bool,
    tls: FtpsTls,
) -> Result<Policy, FormatError> {
    finish(Policy::from_rule(Rule::new(
        Destination::Ftps {
            host: Host::new(host)?,
            port,
            user: Part::Literal(user.to_owned()),
            implicit_tls,
            tls,
        },
        Inject::FtpPassword {},
    )))
}

impl Policy {
    fn from_rule(rule: Rule) -> Self {
        Self {
            rules: vec![rule],
            definitions: BTreeMap::new(),
            shared: false,
            verify: None,
            intake: None,
        }
    }
}

/// Collects a composite credential's parts as its rule is built.
struct Parts<'a> {
    destination: &'a Destination,
    plain: Vec<FieldName>,
    companions: BTreeMap<FieldName, Policy>,
}

impl<'a> Parts<'a> {
    fn new(destination: &'a Destination) -> Self {
        Self {
            destination,
            plain: Vec::new(),
            companions: BTreeMap::new(),
        }
    }

    fn add(&mut self, source: PartSource) -> Part {
        match source {
            PartSource::Literal(value) => Part::Literal(value),
            PartSource::Plain(field) => {
                self.plain.push(field.clone());
                Part::Field(field)
            }
            PartSource::Sealed(field) => {
                self.companions.insert(
                    field.clone(),
                    Policy::from_rule(Rule::new(
                        self.destination.clone(),
                        Inject::Companion {
                            allow_presign: false,
                        },
                    )),
                );
                Part::Field(field)
            }
        }
    }

    fn finish(self, inject: Inject) -> Result<CredentialPolicies, FormatError> {
        let mut rule = Rule::new(self.destination.clone(), inject);
        rule.plain = self.plain;
        for companion in self.companions.values() {
            companion.validate()?;
        }
        Ok(CredentialPolicies {
            secret: finish(Policy::from_rule(rule))?,
            companions: self.companions,
        })
    }
}

fn finish(policy: Policy) -> Result<Policy, FormatError> {
    policy.validate()?;
    Ok(policy)
}

fn bearer_rule(api_base: &str) -> Result<Rule, FormatError> {
    Ok(Rule::new(
        endpoint(api_base)?,
        Inject::Header {
            name: "Authorization".to_owned(),
            format: "Bearer {}".to_owned(),
        },
    ))
}

fn client_injection(auth: &OAuthClientAuth) -> Inject {
    match auth {
        OAuthClientAuth::ClientSecretPost => Inject::FormField {
            name: "client_secret".to_owned(),
        },
        OAuthClientAuth::ClientSecretBasic { client_id } => Inject::Basic {
            username: Part::Literal(client_id.clone()),
        },
        OAuthClientAuth::PrivateKeyJwt(options) => jwt_injection(options, "client_assertion"),
        OAuthClientAuth::JwtBearerGrant(options) => jwt_injection(options, "assertion"),
    }
}

fn jwt_injection(options: &JwtOptions, form_field: &str) -> Inject {
    Inject::JwtAssertion {
        alg: options.alg,
        aud: options.aud.clone(),
        claims: options.claims.clone(),
        header: options.header.clone(),
        form_field: form_field.to_owned(),
        max_lifetime_s: options.max_lifetime_s,
    }
}

fn token_response_sealing(
    format: ResponseFormat,
    access_token_claims: &[String],
) -> Result<SealResponse, FormatError> {
    let location = |name: &str| match format {
        ResponseFormat::Json => Ok(format!("/{name}")),
        ResponseFormat::Form => Ok(name.to_owned()),
        ResponseFormat::Xml => Err(FormatError::InvalidPolicy(
            "a token response is JSON or form-encoded",
        )),
    };
    Ok(SealResponse {
        format,
        fields: vec![
            SealedField {
                at: location("access_token")?,
                as_field: FieldName::new("access_token")?,
                policy: PolicyName::new(API_DEFINITION)?,
                expose_claims: access_token_claims.to_vec(),
            },
            SealedField {
                at: location("refresh_token")?,
                as_field: FieldName::new("refresh_token")?,
                policy: PolicyName::new(REFRESH_DEFINITION)?,
                expose_claims: Vec::new(),
            },
        ],
    })
}

/// Parses an `https` URL into a destination for that one path and nothing below it.
fn exact_endpoint(url: &str) -> Result<Destination, FormatError> {
    let exact = url::Url::parse(url)
        .map_err(|_| FormatError::InvalidPolicy("endpoint is not a URL"))?
        .path()
        .to_owned();
    match endpoint(url)? {
        Destination::Http {
            scheme, host, port, ..
        } => Ok(Destination::Http {
            scheme,
            host,
            port,
            path_prefix: None,
            path: Some(exact),
        }),
        other @ (Destination::Postgres { .. }
        | Destination::Ssh { .. }
        | Destination::Ftps { .. }) => Ok(other),
    }
}

/// Parses an `https` URL into a destination. Anything a destination cannot
/// express, such as credentials or a query, is refused rather than dropped.
fn endpoint(url: &str) -> Result<Destination, FormatError> {
    let parsed =
        url::Url::parse(url).map_err(|_| FormatError::InvalidPolicy("endpoint is not a URL"))?;
    if parsed.scheme() != "https" {
        return Err(FormatError::InvalidPolicy("a builder accepts https only"));
    }
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(FormatError::InvalidPolicy(
            "endpoint has credentials, a query or a fragment",
        ));
    }
    let host = parsed
        .host_str()
        .ok_or(FormatError::InvalidPolicy("endpoint has no host"))?;
    let path = parsed.path();
    Ok(Destination::Http {
        scheme: Scheme::Https,
        host: Host::new(host)?,
        port: parsed.port(),
        path_prefix: (path != "/").then(|| path.to_owned()),
        path: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const API: &str = "https://api.example.com/v2/";
    const TOKEN: &str = "https://auth.example.com/oauth/token";
    const REVOKE: &str = "https://auth.example.com/oauth/revoke";

    fn name(value: &str) -> FieldName {
        FieldName::new(value).unwrap()
    }

    fn definition(value: &str) -> PolicyName {
        PolicyName::new(value).unwrap()
    }

    fn host_and_prefix(rule: &Rule) -> (String, Option<String>) {
        match &rule.destination {
            Destination::Http {
                host, path_prefix, ..
            } => (host.as_str().to_owned(), path_prefix.clone()),
            Destination::Postgres { .. } | Destination::Ssh { .. } | Destination::Ftps { .. } => {
                panic!("not HTTP")
            }
        }
    }

    /// The one path a rule is for, if it is for one.
    fn exact_path(rule: &Rule) -> Option<String> {
        match &rule.destination {
            Destination::Http {
                path,
                path_prefix: None,
                ..
            } => path.clone(),
            _ => None,
        }
    }

    fn jwt_options() -> JwtOptions {
        JwtOptions {
            alg: JwtAlg::RS256,
            aud: JwtAudience::TokenEndpoint,
            claims: JwtClaims {
                iss: "client".to_owned(),
                sub: None,
                scope: None,
                extra: BTreeMap::new(),
            },
            header: JwtHeader::default(),
            max_lifetime_s: 300,
        }
    }

    fn oauth(auth: OAuthClientAuth) -> OAuthConfig {
        OAuthConfig {
            token_url: TOKEN.to_owned(),
            revoke_url: Some(REVOKE.to_owned()),
            api_base: API.to_owned(),
            auth,
            response_format: ResponseFormat::Json,
            shared: false,
            access_token_claims: Vec::new(),
        }
    }

    #[test]
    fn bearer_attaches_an_authorization_header() {
        let policy = bearer(API).unwrap();
        let rule = &policy.rules[0];
        assert_eq!(
            host_and_prefix(rule),
            ("api.example.com".to_owned(), Some("/v2/".to_owned()))
        );
        assert_eq!(
            rule.inject,
            Inject::Header {
                name: "Authorization".to_owned(),
                format: "Bearer {}".to_owned()
            }
        );
    }

    #[test]
    fn api_key_header_uses_the_named_header() {
        let policy = api_key_header(API, "X-Api-Key").unwrap();
        assert!(matches!(
            &policy.rules[0].inject,
            Inject::Header { name, format } if name == "X-Api-Key" && format == "{}"
        ));
        api_key_header(API, "Host").unwrap_err();
    }

    #[test]
    fn oauth_exposes_the_named_claims_of_access_tokens_on_every_grant() {
        let mut config = oauth(OAuthClientAuth::ClientSecretPost);
        config.access_token_claims = vec!["exp".to_owned()];
        let policies = oauth_client(&config).unwrap();
        let exposed = |rule: &Rule| -> Vec<Vec<String>> {
            let sealing = rule.seal_response.as_ref().unwrap();
            sealing
                .fields
                .iter()
                .map(|field| field.expose_claims.clone())
                .collect()
        };
        let refresh = &policies.client.definitions[&PolicyName::new(REFRESH_DEFINITION).unwrap()];
        for rule in [&policies.client.rules[0], &refresh.rules[0]] {
            assert_eq!(exposed(rule), [vec!["exp".to_owned()], Vec::new()]);
        }
    }

    #[test]
    fn a_webhook_secret_has_no_rules_and_only_verifies() {
        let policy = webhook_hmac(HmacHash::Sha256).unwrap();
        assert!(policy.rules.is_empty() && !policy.shared);
        assert_eq!(
            String::from_utf8(policy.canonical_json().unwrap()).unwrap(),
            r#"{"verify":{"hmac":{"hash":"sha256"}}}"#
        );
    }

    #[test]
    fn a_webhook_token_has_no_rules_and_only_verifies() {
        let policy = webhook_token().unwrap();
        assert!(policy.rules.is_empty() && !policy.shared);
        assert_eq!(policy.canonical_json().unwrap(), br#"{"verify":"equals"}"#);
    }

    #[test]
    fn an_endpoint_may_name_a_host_pattern() {
        let policy = bearer("https://*.smba.trafficmanager.net/v3/").unwrap();
        assert_eq!(
            host_and_prefix(&policy.rules[0]),
            (
                "*.smba.trafficmanager.net".to_owned(),
                Some("/v3/".to_owned())
            )
        );
        for url in [
            "https://*.com/",
            "https://*/",
            "https://api.*.example.com/",
            "https://*api.example.com/",
        ] {
            assert!(bearer(url).is_err(), "{url}");
        }
        // Where one host is meant, a pattern is still refused.
        let mut config = oauth(OAuthClientAuth::PrivateKeyJwt(jwt_options()));
        config.token_url = "https://*.example.com/oauth/token".to_owned();
        assert!(oauth_client(&config).is_err());
    }

    #[test]
    fn a_registered_webhook_token_verifies_and_is_sent_only_to_register_its_own_webhook() {
        let policy = registered_webhook_token(
            "https://api.telegram.org/setWebhook",
            "/bot{}",
            "secret_token",
            "url",
            "https://app.example.com/telegram",
        )
        .unwrap();
        assert_eq!(
            String::from_utf8(policy.canonical_json().unwrap()).unwrap(),
            r#"{"rules":[{"destination":{"scheme":"https","host":"api.telegram.org","path":"/setWebhook"},"inject":{"form_field":{"name":"secret_token"}},"require_form":{"url":["https://app.example.com/telegram"]},"allow_injected_path":"/bot{}"}],"verify":"equals"}"#
        );
        assert!(!policy.shared);
        // It goes with the value `path_secret` makes for the same prefix.
        let bot = path_secret("https://api.telegram.org", "/bot{}").unwrap();
        assert_eq!(
            bot.rules[0].inject,
            Inject::Path {
                prefix: policy.rules[0].allow_injected_path.clone().unwrap()
            }
        );

        let with = |register: &str, prefix: &str, field: &str, webhook: &str| {
            registered_webhook_token(register, prefix, field, "url", webhook)
        };
        let (register, webhook) = (
            "https://api.telegram.org/setWebhook",
            "https://app.example.com/telegram",
        );
        with(
            "http://api.telegram.org/setWebhook",
            "/bot{}",
            "secret_token",
            webhook,
        )
        .unwrap_err();
        with(register, "/bot", "secret_token", webhook).unwrap_err();
        with(register, "/bot{}/", "secret_token", webhook).unwrap_err();
        with(register, "/bot{}", "", webhook).unwrap_err();
        with(register, "/bot{}", "secret_token", "").unwrap_err();
        // The field that names the webhook cannot be the one the token goes in.
        registered_webhook_token(register, "/bot{}", "url", "url", webhook).unwrap_err();
    }

    #[test]
    fn aws_scoped_lists_the_fields_the_caller_names_the_scope_in() {
        let named = |field: &str, allowed: &[&str]| {
            AwsScope::Named(crate::policy::NamedScope {
                field: name(field),
                allowed: allowed.iter().map(|value| (*value).to_owned()).collect(),
            })
        };
        let policies = aws_scoped(
            named("aws_region", &["eu-west-1", "us-east-1"]),
            named("aws_service", &[]),
            "https://*.amazonaws.com",
            PartSource::Plain(name("access_key_id")),
            Some(PartSource::Sealed(name("session_token"))),
            vec![PayloadMode::Computed],
        )
        .unwrap();
        let rule = &policies.secret.rules[0];
        assert_eq!(
            rule.plain,
            [
                name("access_key_id"),
                name("aws_region"),
                name("aws_service")
            ]
        );
        assert_eq!(host_and_prefix(rule).0, "*.amazonaws.com");
        assert!(policies.companions.contains_key(&name("session_token")));
        let canonical = String::from_utf8(policies.secret.canonical_json().unwrap()).unwrap();
        assert!(canonical.contains(
            r#""region":{"field":"aws_region","allowed":["eu-west-1","us-east-1"]},"service":{"field":"aws_service"}"#
        ));

        // Only the service named: the region stays fixed, and one plain field is added.
        let policies = aws_scoped(
            "eu-west-1".into(),
            named("aws_service", &["sqs", "sns"]),
            "https://storage.example.com",
            PartSource::Literal("AKIA".to_owned()),
            None,
            vec![PayloadMode::Computed],
        )
        .unwrap();
        assert_eq!(policies.secret.rules[0].plain, [name("aws_service")]);

        // Fixed, it is what `aws` makes.
        let fixed = |make: fn() -> Result<CredentialPolicies, FormatError>| make().unwrap();
        assert_eq!(
            fixed(|| aws_scoped(
                "eu-west-1".into(),
                "s3".into(),
                "https://s3.eu-west-1.amazonaws.com",
                PartSource::Literal("AKIA".to_owned()),
                None,
                vec![PayloadMode::Computed],
            )),
            fixed(|| aws(
                "eu-west-1",
                "s3",
                "https://s3.eu-west-1.amazonaws.com",
                PartSource::Literal("AKIA".to_owned()),
                None,
                vec![PayloadMode::Computed],
            ))
        );

        // What may be named is held to what a fixed one is, and to two fields.
        for (region, service) in [
            ("eu-west-1".into(), named("aws_service", &["S3"])),
            (named("scope", &[]), named("scope", &[])),
            ("EU".into(), named("aws_service", &[])),
        ] {
            aws_scoped(
                region,
                service,
                "https://storage.example.com",
                PartSource::Literal("AKIA".to_owned()),
                None,
                vec![PayloadMode::Computed],
            )
            .unwrap_err();
        }
    }

    #[test]
    fn postgres_with_tls_says_how_the_server_is_reached_and_keeps_scram_only() {
        let with = |tls: PgTls| postgres_with_tls("db.example.com", 5432, "app_user", tls);
        assert_eq!(
            with(PgTls::VerifyFull).unwrap(),
            postgres("db.example.com", 5432, "app_user").unwrap()
        );
        for (tls, written) in [
            (PgTls::Unverified, r#""tls":"unverified""#),
            (PgTls::Plaintext, r#""tls":"plaintext""#),
            (
                PgTls::Ca("-----BEGIN CERTIFICATE-----".to_owned()),
                r#""tls":{"ca":"-----BEGIN CERTIFICATE-----"}"#,
            ),
        ] {
            let policy = with(tls).unwrap();
            let canonical = String::from_utf8(policy.canonical_json().unwrap()).unwrap();
            assert!(canonical.contains(written), "{canonical}");
            assert_eq!(
                policy.rules[0].inject,
                Inject::PgPassword {
                    allow_md5: false,
                    allow_cleartext_password: false,
                    require_channel_binding: false,
                }
            );
        }
        with(PgTls::Ca("not pem".to_owned())).unwrap_err();
        postgres_with_tls("*.example.com", 5432, "u", PgTls::Unverified).unwrap_err();
    }

    #[test]
    fn path_secret_puts_the_template_before_the_path() {
        let policy = path_secret("https://api.telegram.org", "/bot{}").unwrap();
        assert!(matches!(
            &policy.rules[0].inject,
            Inject::Path { prefix } if prefix == "/bot{}"
        ));
        path_secret("https://api.telegram.org", "/bot{}/").unwrap_err();
    }

    #[test]
    fn endpoints_must_be_exact_https_urls() {
        for url in [
            "http://api.example.com/",
            "ftp://api.example.com/",
            "not a url",
            "https://user:pass@api.example.com/",
            "https://api.example.com/?a=1",
            "https://api.example.com/#a",
            "https://api.example.com/../admin/%2e%2e/%2f",
        ] {
            assert!(bearer(url).is_err(), "{url}");
        }
    }

    #[test]
    fn endpoints_keep_a_non_default_port_and_drop_a_root_path() {
        let policy = bearer("https://api.example.com:8443").unwrap();
        assert_eq!(policy.rules[0].destination.effective_port(), 8443);
        assert_eq!(host_and_prefix(&policy.rules[0]).1, None);
    }

    #[test]
    fn a_literal_username_adds_nothing_else() {
        let policies = basic(API, PartSource::Literal("user".to_owned())).unwrap();
        assert!(policies.companions.is_empty());
        assert!(policies.secret.rules[0].plain.is_empty());
    }

    #[test]
    fn a_plain_part_is_listed_in_the_rule() {
        let policies = basic(API, PartSource::Plain(name("username"))).unwrap();
        assert_eq!(policies.secret.rules[0].plain, [name("username")]);
        assert!(policies.companions.is_empty());
    }

    #[test]
    fn a_sealed_part_gets_a_companion_rule_for_the_same_destination() {
        let policies = basic(API, PartSource::Sealed(name("username"))).unwrap();
        assert!(policies.secret.rules[0].plain.is_empty());
        let companion = &policies.companions[&name("username")].rules[0];
        assert_eq!(
            companion.inject,
            Inject::Companion {
                allow_presign: false
            }
        );
        assert_eq!(companion.destination, policies.secret.rules[0].destination);
    }

    #[test]
    fn aws_names_its_parts_and_refuses_unsigned_payloads() {
        let policies = aws(
            "eu-west-1",
            "s3",
            "https://s3.eu-west-1.amazonaws.com",
            PartSource::Plain(name("access_key_id")),
            Some(PartSource::Sealed(name("session_token"))),
            vec![PayloadMode::Computed, PayloadMode::CallerHash],
        )
        .unwrap();
        assert!(matches!(
            policies.secret.rules[0].inject,
            Inject::AwsSigv4 {
                allow_unsigned_payload: false,
                ..
            }
        ));
        assert_eq!(policies.secret.rules[0].plain, [name("access_key_id")]);
        assert!(policies.companions.contains_key(&name("session_token")));
        aws(
            "eu-west-1",
            "s3",
            API,
            PartSource::Plain(name("access_key_id")),
            None,
            vec![],
        )
        .unwrap_err();
    }

    #[test]
    fn azure_names_the_account() {
        let policies = azure(
            PartSource::Literal("acct".to_owned()),
            AzureService::Table,
            "https://acct.table.core.windows.net",
        )
        .unwrap();
        assert!(matches!(
            policies.secret.rules[0].inject,
            Inject::AzureSharedKey {
                service: AzureService::Table,
                ..
            }
        ));
    }

    #[test]
    fn client_cert_seals_the_chain_when_asked() {
        let policies = client_cert(
            API,
            PartSource::Plain(name("cert")),
            Some(PartSource::Sealed(name("chain"))),
        )
        .unwrap();
        assert_eq!(policies.secret.rules[0].plain, [name("cert")]);
        assert!(policies.companions.contains_key(&name("chain")));
    }

    #[test]
    fn postgres_allows_only_scram_on_a_verified_connection() {
        let policy = postgres("db.example.com", 5432, "app_user").unwrap();
        assert_eq!(
            policy.rules[0].inject,
            Inject::PgPassword {
                allow_md5: false,
                allow_cleartext_password: false,
                require_channel_binding: false,
            }
        );
        assert!(matches!(
            policy.rules[0].destination,
            Destination::Postgres {
                tls: PgTls::VerifyFull,
                allow_replication: false,
                ..
            }
        ));
        postgres("DB.example.com", 5432, "u").unwrap_err();
    }

    #[test]
    fn tokens_are_limited_to_where_they_belong() {
        let policies = oauth_client(&oauth(OAuthClientAuth::ClientSecretPost)).unwrap();
        let client = &policies.client;
        assert!(client.rules[0].seal_response.is_some());
        assert_eq!(
            client.rules[0].inject,
            Inject::FormField {
                name: "client_secret".to_owned()
            }
        );

        let access = client.for_response_field(&definition("api")).unwrap();
        assert_eq!(access.rules.len(), 2);
        assert_eq!(host_and_prefix(&access.rules[0]).0, "api.example.com");
        assert!(access.rules.iter().all(|rule| rule.seal_response.is_none()));

        let refresh = client.for_response_field(&definition("refresh")).unwrap();
        assert_eq!(host_and_prefix(&refresh.rules[0]).0, "auth.example.com");
        assert_eq!(
            exact_path(&refresh.rules[0]).as_deref(),
            Some("/oauth/token")
        );
        assert!(refresh.rules[0].seal_response.is_some());
        assert_eq!(
            exact_path(&refresh.rules[1]).as_deref(),
            Some("/oauth/revoke")
        );
    }

    #[test]
    fn the_token_and_revocation_endpoints_are_one_path_each() {
        // A rule for a prefix also matches below it, and a path below the revocation
        // endpoint that the provider reads as the token endpoint would be sent with
        // the client's credential and neither the checks nor the sealing of the
        // token rule.
        let mut config = oauth(OAuthClientAuth::ClientSecretPost);
        config.shared = true;
        let policies = oauth_client(&config).unwrap();
        let refresh = policies
            .client
            .for_response_field(&definition("refresh"))
            .unwrap();
        for rule in policies
            .client
            .rules
            .iter()
            .chain(&policies.password.rules)
            .chain(&refresh.rules)
        {
            let path = exact_path(rule).unwrap();
            assert!(["/oauth/token", "/oauth/revoke"].contains(&path.as_str()));
        }
    }

    #[test]
    fn a_rotating_refresh_token_keeps_the_same_policy() {
        let policies = oauth_client(&oauth(OAuthClientAuth::ClientSecretPost)).unwrap();
        let name = definition("refresh");
        let first = policies.client.for_response_field(&name).unwrap();
        let fields = &first.rules[0].seal_response.as_ref().unwrap().fields;
        assert!(fields.iter().any(|field| field.policy == name));

        let mut current = first.clone();
        for _ in 0..10 {
            current = current.for_response_field(&name).unwrap();
            current.validate().unwrap();
            assert_eq!(
                current.canonical_json().unwrap(),
                first.canonical_json().unwrap()
            );
        }
    }

    #[test]
    fn a_refresh_token_and_client_secret_agree_on_response_sealing() {
        let policies = oauth_client(&oauth(OAuthClientAuth::ClientSecretPost)).unwrap();
        let refresh = policies
            .client
            .for_response_field(&definition("refresh"))
            .unwrap();
        assert_eq!(
            refresh.rules[0].seal_response,
            policies.client.rules[0].seal_response
        );
        assert_eq!(refresh.definitions, policies.client.definitions);
        assert_eq!(
            policies.password.rules[0].seal_response,
            policies.client.rules[0].seal_response
        );
    }

    #[test]
    fn each_client_authentication_method_injects_its_own_way() {
        let basic = oauth_client(&oauth(OAuthClientAuth::ClientSecretBasic {
            client_id: "client".to_owned(),
        }))
        .unwrap();
        assert!(matches!(basic.client.rules[0].inject, Inject::Basic { .. }));

        let key_jwt = oauth_client(&oauth(OAuthClientAuth::PrivateKeyJwt(jwt_options()))).unwrap();
        assert!(matches!(
            &key_jwt.client.rules[0].inject,
            Inject::JwtAssertion { form_field, .. } if form_field == "client_assertion"
        ));
        assert_eq!(
            key_jwt.client.rules.len(),
            2,
            "also at the revocation endpoint"
        );

        let grant = oauth_client(&oauth(OAuthClientAuth::JwtBearerGrant(jwt_options()))).unwrap();
        assert!(matches!(
            &grant.client.rules[0].inject,
            Inject::JwtAssertion { form_field, .. } if form_field == "assertion"
        ));
        assert_eq!(grant.client.rules.len(), 1, "nothing to revoke with");
    }

    #[test]
    fn revocation_is_optional() {
        let mut config = oauth(OAuthClientAuth::ClientSecretPost);
        config.revoke_url = None;
        let policies = oauth_client(&config).unwrap();
        assert_eq!(policies.client.rules.len(), 1);
        let access = policies
            .client
            .for_response_field(&definition("api"))
            .unwrap();
        assert_eq!(access.rules.len(), 1);
    }

    #[test]
    fn form_encoded_token_responses_locate_fields_by_key() {
        let mut config = oauth(OAuthClientAuth::ClientSecretPost);
        config.response_format = ResponseFormat::Form;
        let policies = oauth_client(&config).unwrap();
        let sealing = policies.client.rules[0].seal_response.as_ref().unwrap();
        assert_eq!(sealing.fields[0].at, "access_token");

        config.response_format = ResponseFormat::Xml;
        oauth_client(&config).unwrap_err();
    }

    #[test]
    fn an_invalid_jwt_option_is_refused() {
        let mut options = jwt_options();
        options.max_lifetime_s = 301;
        oauth_client(&oauth(OAuthClientAuth::PrivateKeyJwt(options))).unwrap_err();
        let mut trailing = oauth(OAuthClientAuth::PrivateKeyJwt(jwt_options()));
        trailing.token_url = "https://auth.example.com/oauth/".to_owned();
        oauth_client(&trailing).unwrap_err();
    }

    #[test]
    fn a_shared_app_is_limited_to_grants_that_act_for_a_user() {
        let mut config = oauth(OAuthClientAuth::ClientSecretPost);
        config.shared = true;
        let policies = oauth_client(&config).unwrap();
        assert!(policies.client.shared);
        assert!(!policies.password.shared, "a password belongs to its owner");
        let at_token = &policies.client.rules[0];
        assert_eq!(
            at_token.require_form["grant_type"],
            ["authorization_code", "refresh_token"]
        );
        // Tokens sealed from its responses are the tenant's, never shared.
        for name in ["api", "refresh"] {
            assert!(
                !policies
                    .client
                    .for_response_field(&definition(name))
                    .unwrap()
                    .shared
            );
        }
        assert!(at_token.seal_response.is_some());
    }

    #[test]
    fn a_jwt_bearer_grant_key_cannot_be_shared() {
        let mut config = oauth(OAuthClientAuth::JwtBearerGrant(jwt_options()));
        config.shared = true;
        oauth_client(&config).unwrap_err();
        let mut config = oauth(OAuthClientAuth::PrivateKeyJwt(jwt_options()));
        config.shared = true;
        assert!(oauth_client(&config).unwrap().client.shared);
    }

    #[test]
    fn an_unshared_app_requires_nothing_of_the_body() {
        let policies = oauth_client(&oauth(OAuthClientAuth::ClientSecretPost)).unwrap();
        assert!(!policies.client.shared);
        assert!(policies.client.rules[0].require_form.is_empty());
    }

    #[test]
    fn the_ftps_builder_verifies_the_server_and_refuses_invalid_inputs() {
        use crate::policy::SpkiPin;
        let pin = SpkiPin::of_public_key(b"key");

        let policy =
            ftp_password("ftp.example.com", 21, "ingest", false, FtpsTls::VerifyFull).unwrap();
        assert_eq!(policy.rules[0].inject, Inject::FtpPassword {});
        assert!(matches!(
            &policy.rules[0].destination,
            Destination::Ftps {
                host,
                port: 21,
                user: Part::Literal(user),
                implicit_tls: false,
                tls: FtpsTls::VerifyFull,
            } if host.as_str() == "ftp.example.com" && user == "ingest"
        ));
        let pinned = ftp_password(
            "ftp.example.com",
            990,
            "ingest",
            true,
            FtpsTls::Pin(vec![pin.clone()]),
        )
        .unwrap();
        let canonical = pinned.canonical_json().unwrap();
        assert_eq!(Policy::from_json(&canonical).unwrap(), pinned);

        let tls = || FtpsTls::Pin(vec![pin.clone()]);
        ftp_password("*.example.com", 21, "u", false, tls()).unwrap_err();
        ftp_password("ftp.example.com", 0, "u", false, tls()).unwrap_err();
        ftp_password("ftp.example.com", 21, "", false, tls()).unwrap_err();
        ftp_password("ftp.example.com", 21, "u\r\nQUIT", false, tls()).unwrap_err();
        ftp_password("ftp.example.com", 21, "u", false, FtpsTls::Pin(vec![])).unwrap_err();
        ftp_password(
            "ftp.example.com",
            21,
            "u",
            false,
            FtpsTls::Ca("x".to_owned()),
        )
        .unwrap_err();
    }

    #[test]
    fn ssh_builders_pin_host_keys_and_refuse_invalid_inputs() {
        use crate::policy::ssh::tests::{ED25519, P256};

        let key_policy = ssh_key("sftp.example.com", 22, "ingest", &[ED25519, P256]).unwrap();
        assert_eq!(key_policy.rules[0].inject, Inject::SshKey {});
        assert!(matches!(
            &key_policy.rules[0].destination,
            Destination::Ssh {
                host,
                port: 22,
                user: Part::Literal(user),
                host_keys,
            } if host.as_str() == "sftp.example.com" && user == "ingest" && host_keys.len() == 2
        ));
        let canonical = key_policy.canonical_json().unwrap();
        assert_eq!(Policy::from_json(&canonical).unwrap(), key_policy);

        let password_policy = ssh_password("sftp.example.com", 2222, "ingest", &[ED25519]).unwrap();
        assert_eq!(password_policy.rules[0].inject, Inject::SshPassword {});
        assert_eq!(password_policy.rules[0].destination.effective_port(), 2222);

        for builder in [ssh_key, ssh_password] {
            builder("*.example.com", 22, "u", &[ED25519]).unwrap_err();
            builder("SFTP.example.com", 22, "u", &[ED25519]).unwrap_err();
            builder("sftp.example.com", 0, "u", &[ED25519]).unwrap_err();
            builder("sftp.example.com", 22, "", &[ED25519]).unwrap_err();
            builder("sftp.example.com", 22, "a\nb", &[ED25519]).unwrap_err();
            builder("sftp.example.com", 22, "u", &[]).unwrap_err();
            builder("sftp.example.com", 22, "u", &[ED25519, ED25519]).unwrap_err();
            builder("sftp.example.com", 22, "u", &["ssh-ed25519 AAAA"]).unwrap_err();
        }
    }

    #[test]
    fn built_policies_round_trip_through_their_canonical_form() {
        let policies = oauth_client(&oauth(OAuthClientAuth::PrivateKeyJwt(jwt_options()))).unwrap();
        let canonical = policies.client.canonical_json().unwrap();
        assert_eq!(Policy::from_json(&canonical).unwrap(), policies.client);
    }
}
