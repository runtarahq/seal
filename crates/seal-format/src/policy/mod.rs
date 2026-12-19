//! Policies: the rules for where and how a secret may be used.
//!
//! A policy is sealed inside the value it governs, so neither seal nor the
//! caller needs a registry, and a compromised caller cannot change where an
//! existing secret goes. `docs/policy.md` describes the schema.

pub mod builder;
mod encrypt;
mod ftps;
mod ssh;
#[cfg(test)]
mod tests;
mod validate;

pub use encrypt::{
    MAX_ANCHORS, MAX_BODY_VALUES, MAX_CERTIFICATE_BYTES, MAX_EKU, MAX_INTERMEDIATES,
    MAX_SUBJECT_ATTRIBUTES, Piece as EncryptPiece, Template as EncryptTemplate,
};
pub use ftps::{FtpsTls, SpkiPin};
pub use ssh::SshHostKey;

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::FormatError;
use crate::id::{FieldName, PolicyName};

/// The largest serialised policy, including its definitions.
pub const MAX_POLICY_BYTES: usize = 16 * 1024;

fn is_false(value: &bool) -> bool {
    !value
}

/// The most fields an intake policy may name.
pub const MAX_INTAKE_OUTPUTS: usize = 16;

/// The rules for using one secret. A request must match one of `rules`; checking a
/// message against the secret needs `verify`; a policy with `intake` allows neither,
/// and names the policies its secrets may be sealed under instead.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    /// Up to 16 rules, and at least one unless the policy has `verify`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rules: Vec<Rule>,
    /// The policies that values sealed from a response get, named so that a
    /// policy can refer to itself. See [`Policy::for_response_field`].
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub definitions: BTreeMap<PolicyName, Definition>,
    /// Whether the value may be presented with requests for other records: a
    /// platform's shared credential, such as an OAuth app's client secret. Only the
    /// sealer decides this, and values sealed from responses are never shared.
    #[serde(default, skip_serializing_if = "is_false")]
    pub shared: bool,
    /// Lets a caller ask whether a message's authentication code was made with this
    /// secret, such as a webhook's signature, or whether a token is this secret. The
    /// answer is only yes or no.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify: Option<Verify>,
    /// Makes this the policy of an intake envelope: secrets sealed where they were
    /// entered, which seal alone turns into values under the policies named here. Such
    /// a policy has nothing else, and its value serves no request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub intake: Option<Intake>,
}

/// What an intake envelope's secrets may become.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Intake {
    /// Each field that may be sealed from the envelope, and the digest of the only
    /// policy it may be sealed under. Up to [`MAX_INTAKE_OUTPUTS`].
    pub outputs: BTreeMap<FieldName, PolicyDigest>,
    /// Seconds since the Unix epoch after which the envelope is refused.
    pub not_after: u64,
}

/// The SHA-256 of a policy's canonical JSON, written in base64url.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct PolicyDigest([u8; 32]);

impl PolicyDigest {
    /// Parses a digest from base64url.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidPolicy`] if it is not 32 bytes in base64url with
    /// no padding.
    pub fn from_base64url(encoded: &str) -> Result<Self, FormatError> {
        let mut bytes = [0_u8; 32];
        // 32 bytes are 43 characters, which decode to at most 33.
        let mut decoded = [0_u8; 33];
        let length = URL_SAFE_NO_PAD
            .decode_slice(encoded, &mut decoded)
            .map_err(|_| FormatError::InvalidPolicy("a policy digest is malformed"))?;
        if length != bytes.len() {
            return Err(FormatError::InvalidPolicy("a policy digest is malformed"));
        }
        bytes.copy_from_slice(&decoded[..length]);
        Ok(Self(bytes))
    }

    /// The digest in base64url.
    #[must_use]
    pub fn to_base64url(&self) -> String {
        URL_SAFE_NO_PAD.encode(self.0)
    }

    /// The digest's bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl TryFrom<String> for PolicyDigest {
    type Error = FormatError;

    fn try_from(value: String) -> Result<Self, FormatError> {
        Self::from_base64url(&value)
    }
}

impl From<PolicyDigest> for String {
    fn from(value: PolicyDigest) -> Self {
        value.to_base64url()
    }
}

impl std::fmt::Display for PolicyDigest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.to_base64url())
    }
}

impl Policy {
    /// Parses and validates a policy.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidPolicy`] if the JSON does not match the
    /// schema or the policy breaks a validation rule. The error never includes
    /// any of the input.
    pub fn from_json(json: &[u8]) -> Result<Self, FormatError> {
        let policy: Self = serde_json::from_slice(json)
            .map_err(|_| FormatError::InvalidPolicy("does not match the schema"))?;
        policy.validate()?;
        Ok(policy)
    }

    /// The canonical form: no whitespace, fields in schema order, definitions
    /// sorted by name. Two equal policies have the same canonical form.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidPolicy`] if serialisation fails.
    pub fn canonical_json(&self) -> Result<Vec<u8>, FormatError> {
        serde_json::to_vec(self).map_err(|_| FormatError::InvalidPolicy("cannot be serialised"))
    }

    /// Checks every validation rule. Runs before sealing and after opening.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidPolicy`] naming the rule that is broken.
    pub fn validate(&self) -> Result<(), FormatError> {
        validate::policy(self)
    }

    /// The policy for a value sealed from a response field that names
    /// `definition`: that definition's rules, with the same `definitions`.
    ///
    /// A definition that names itself therefore produces a byte-identical
    /// policy on every rotation, so rotations are unlimited and do not grow.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidPolicy`] if no definition has that name.
    pub fn for_response_field(&self, definition: &PolicyName) -> Result<Self, FormatError> {
        let named = self
            .definitions
            .get(definition)
            .ok_or(FormatError::InvalidPolicy("names an unknown definition"))?;
        Ok(Self {
            rules: named.rules.clone(),
            definitions: self.definitions.clone(),
            // A token belongs to the record it was sealed for.
            shared: false,
            verify: None,
            intake: None,
        })
    }

    /// The SHA-256 of the canonical form: what an intake policy names a policy by.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidPolicy`] if serialisation fails.
    pub fn digest(&self) -> Result<PolicyDigest, FormatError> {
        Ok(PolicyDigest(Sha256::digest(self.canonical_json()?).into()))
    }

    /// The policy of an intake envelope whose fields may be sealed under `outputs`,
    /// until `not_after` in seconds since the Unix epoch.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidPolicy`] if an output's policy is not valid or is
    /// itself an intake, or there are none or too many.
    pub fn for_intake(
        outputs: &BTreeMap<FieldName, Self>,
        not_after: u64,
    ) -> Result<Self, FormatError> {
        let mut digests = BTreeMap::new();
        for (field, policy) in outputs {
            policy.validate()?;
            if policy.intake.is_some() {
                return Err(FormatError::InvalidPolicy(
                    "an intake's output cannot be an intake",
                ));
            }
            digests.insert(field.clone(), policy.digest()?);
        }
        let policy = Self {
            rules: Vec::new(),
            definitions: BTreeMap::new(),
            shared: false,
            verify: None,
            intake: Some(Intake {
                outputs: digests,
                not_after,
            }),
        };
        policy.validate()?;
        Ok(policy)
    }
}

/// How a message may be checked against a secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Verify {
    /// The secret is an HMAC key, and the caller presents a message and its code.
    Hmac {
        /// The hash.
        hash: HmacHash,
    },
    /// The secret is a token the provider sends back as it is, and the caller presents
    /// the one that came with a message.
    Equals,
}

/// The hash of an HMAC.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HmacHash {
    /// SHA-1, which some providers still sign webhooks with.
    Sha1,
    /// SHA-256.
    Sha256,
    /// SHA-512.
    Sha512,
}

/// A named list of rules in a policy's `definitions`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Definition {
    /// Between 1 and 16 rules.
    pub rules: Vec<Rule>,
}

/// One way a secret may be used.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Where the secret may go.
    pub destination: Destination,
    /// The methods a presigned URL may be for, which a rule that allows presigning
    /// must list. Requests seal sends are not held to it: what a credential may do is
    /// for its own permissions. HTTP only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub methods: Option<Vec<Method>>,
    /// How the secret is attached. The caller never places it.
    pub inject: Inject,
    /// The plain fields the caller may supply as companions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub plain: Vec<FieldName>,
    /// Response fields that are always sealed. HTTP only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seal_response: Option<SealResponse>,
    /// Limits for this rule. These can only tighten global limits.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<RuleLimits>,
    /// Allows a private address, if the deployment's configuration permits it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_private_destination: bool,
    /// Allows plain HTTP. Required for, and only valid with, scheme `http`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_plain_http: bool,
    /// Form fields the caller's body must have, each exactly once with one of the
    /// listed values, such as `grant_type`. The body is then buffered and checked
    /// before anything is sent. HTTP only.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub require_form: BTreeMap<String, Vec<String>>,
    /// Lets this value go with one whose rule injects into the path with exactly this
    /// prefix, such as `/bot{}`. The request is then sent under that prefix, outside
    /// the path this rule matched: whoever holds a value for that prefix chooses what
    /// fills it. HTTP only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_injected_path: Option<String>,
}

impl Rule {
    /// A rule with the given destination and injection, and nothing else.
    #[must_use]
    pub fn new(destination: Destination, inject: Inject) -> Self {
        Self {
            destination,
            methods: None,
            inject,
            plain: Vec::new(),
            seal_response: None,
            limits: None,
            allow_private_destination: false,
            allow_plain_http: false,
            require_form: BTreeMap::new(),
            allow_injected_path: None,
        }
    }
}

/// An HTTP method. Others, including `CONNECT` and `TRACE`, cannot be allowed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Method {
    /// `GET`
    Get,
    /// `HEAD`
    Head,
    /// `POST`
    Post,
    /// `PUT`
    Put,
    /// `PATCH`
    Patch,
    /// `DELETE`
    Delete,
    /// `OPTIONS`
    Options,
}

/// The scheme of an HTTP destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scheme {
    /// `https`
    Https,
    /// `http`, which needs `allow_plain_http`.
    Http,
}

impl Scheme {
    fn default_port(self) -> u16 {
        match self {
            Self::Https => 443,
            Self::Http => 80,
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Http => "http",
        }
    }
}

/// Where a secret may go. Scheme, host and port are exact.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawDestination", into = "RawDestination")]
pub enum Destination {
    /// An HTTP endpoint.
    Http {
        /// The scheme.
        scheme: Scheme,
        /// The exact host.
        host: Host,
        /// The exact port; the scheme's default if absent.
        port: Option<u16>,
        /// A path prefix, matched on segment boundaries.
        path_prefix: Option<String>,
        /// The whole path, matched exactly: for a rule that is for one endpoint, such
        /// as a token endpoint. Not with `path_prefix`.
        path: Option<String>,
    },
    /// A Postgres server.
    Postgres {
        /// The exact host.
        host: Host,
        /// The exact port.
        port: u16,
        /// No longer used: which databases a role may connect to is for the server's
        /// own privileges. Accepted so that a value sealed with it still opens.
        databases: Vec<String>,
        /// The user a session logs in as.
        user: Part,
        /// How the server's certificate is verified.
        tls: PgTls,
        /// No longer used: whether a role may replicate is for the server's own
        /// privileges. Accepted so that a value sealed with it still opens.
        allow_replication: bool,
    },
    /// An SSH server.
    Ssh {
        /// The exact host.
        host: Host,
        /// The exact port.
        port: u16,
        /// The user a session logs in as.
        user: Part,
        /// The host keys the server may prove it holds: one or more, so that a server
        /// can change its key without the value being sealed again.
        host_keys: Vec<SshHostKey>,
    },
    /// An FTP server, over TLS.
    Ftps {
        /// The exact host.
        host: Host,
        /// The exact port.
        port: u16,
        /// The user a session logs in as.
        user: Part,
        /// Whether TLS starts as the connection opens (implicit FTPS, usually port 990),
        /// rather than with `AUTH TLS` (explicit FTPS, usually port 21).
        implicit_tls: bool,
        /// How the server's certificate is verified.
        tls: FtpsTls,
    },
}

impl Destination {
    /// The port requests go to, applying the scheme's default.
    #[must_use]
    pub fn effective_port(&self) -> u16 {
        match self {
            Self::Http { scheme, port, .. } => port.unwrap_or_else(|| scheme.default_port()),
            Self::Postgres { port, .. } | Self::Ssh { port, .. } | Self::Ftps { port, .. } => *port,
        }
    }
}

/// How the connection to a Postgres server is protected, and its certificate verified.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum PgTls {
    /// Against the configured roots, with the host name.
    #[default]
    VerifyFull,
    /// Against this CA, in PEM, with the host name.
    Ca(String),
    /// TLS with whatever certificate the server presents, as libpq's
    /// `sslmode=require`: anyone on the path can pass as the server. The login is then
    /// SCRAM only, so the password itself is never sent.
    Unverified,
    /// No TLS, as libpq's `sslmode=disable`: anyone on the path can read and change
    /// the session. SCRAM only, and only where the deployment allows it.
    Plaintext,
}

impl PgTls {
    /// Whether the server is who the policy names: its certificate is verified.
    #[must_use]
    pub fn verifies_the_server(&self) -> bool {
        matches!(self, Self::VerifyFull | Self::Ca(_))
    }
}

/// The destination's flat JSON form, where `scheme` selects the variant.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDestination {
    scheme: String,
    host: Host,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    path_prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    databases: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    user: Option<Part>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tls: Option<RawTls>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    allow_replication: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host_keys: Option<Vec<SshHostKey>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    implicit_tls: Option<bool>,
}

/// `tls` as written, for any scheme that has it: each takes the options it allows.
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum RawTls {
    VerifyFull,
    Ca(String),
    Unverified,
    Plaintext,
    Pin(Vec<SpkiPin>),
}

impl From<PgTls> for RawTls {
    fn from(tls: PgTls) -> Self {
        match tls {
            PgTls::VerifyFull => Self::VerifyFull,
            PgTls::Ca(ca) => Self::Ca(ca),
            PgTls::Unverified => Self::Unverified,
            PgTls::Plaintext => Self::Plaintext,
        }
    }
}

impl From<FtpsTls> for RawTls {
    fn from(tls: FtpsTls) -> Self {
        match tls {
            FtpsTls::VerifyFull => Self::VerifyFull,
            FtpsTls::Ca(ca) => Self::Ca(ca),
            FtpsTls::Pin(pins) => Self::Pin(pins),
        }
    }
}

impl RawTls {
    fn postgres(self) -> Result<PgTls, FormatError> {
        match self {
            Self::VerifyFull => Ok(PgTls::VerifyFull),
            Self::Ca(ca) => Ok(PgTls::Ca(ca)),
            Self::Unverified => Ok(PgTls::Unverified),
            Self::Plaintext => Ok(PgTls::Plaintext),
            Self::Pin(_) => Err(FormatError::InvalidPolicy(
                "a Postgres destination cannot pin a certificate",
            )),
        }
    }

    fn ftps(self) -> Result<FtpsTls, FormatError> {
        match self {
            Self::VerifyFull => Ok(FtpsTls::VerifyFull),
            Self::Ca(ca) => Ok(FtpsTls::Ca(ca)),
            Self::Pin(pins) => Ok(FtpsTls::Pin(pins)),
            Self::Unverified | Self::Plaintext => Err(FormatError::InvalidPolicy(
                "an FTPS destination always verifies the server",
            )),
        }
    }
}

impl TryFrom<RawDestination> for Destination {
    type Error = FormatError;

    fn try_from(raw: RawDestination) -> Result<Self, FormatError> {
        let scheme = match raw.scheme.as_str() {
            "https" => Scheme::Https,
            "http" => Scheme::Http,
            "postgres" => {
                if raw.path_prefix.is_some() || raw.path.is_some() {
                    return Err(FormatError::InvalidPolicy(
                        "a Postgres destination has no path prefix",
                    ));
                }
                if raw.host_keys.is_some() {
                    return Err(FormatError::InvalidPolicy(
                        "a Postgres destination has SSH options",
                    ));
                }
                if raw.implicit_tls.is_some() {
                    return Err(FormatError::InvalidPolicy(
                        "a Postgres destination has FTPS options",
                    ));
                }
                return Ok(Self::Postgres {
                    host: raw.host,
                    port: raw.port.ok_or(FormatError::InvalidPolicy(
                        "a Postgres destination needs a port",
                    ))?,
                    databases: raw.databases.unwrap_or_default(),
                    user: raw.user.ok_or(FormatError::InvalidPolicy(
                        "a Postgres destination needs a user",
                    ))?,
                    tls: raw.tls.map_or(Ok(PgTls::VerifyFull), RawTls::postgres)?,
                    allow_replication: raw.allow_replication.unwrap_or(false),
                });
            }
            "ssh" => {
                if raw.path_prefix.is_some() || raw.path.is_some() {
                    return Err(FormatError::InvalidPolicy(
                        "an SSH destination has no path prefix",
                    ));
                }
                if raw.databases.is_some() || raw.tls.is_some() || raw.allow_replication.is_some() {
                    return Err(FormatError::InvalidPolicy(
                        "an SSH destination has Postgres options",
                    ));
                }
                if raw.implicit_tls.is_some() {
                    return Err(FormatError::InvalidPolicy(
                        "an SSH destination has FTPS options",
                    ));
                }
                return Ok(Self::Ssh {
                    host: raw.host,
                    port: raw.port.ok_or(FormatError::InvalidPolicy(
                        "an SSH destination needs a port",
                    ))?,
                    user: raw.user.ok_or(FormatError::InvalidPolicy(
                        "an SSH destination needs a user",
                    ))?,
                    host_keys: raw.host_keys.ok_or(FormatError::InvalidPolicy(
                        "an SSH destination needs its host keys",
                    ))?,
                });
            }
            "ftps" => {
                if raw.path_prefix.is_some() || raw.path.is_some() {
                    return Err(FormatError::InvalidPolicy(
                        "an FTPS destination has no path prefix",
                    ));
                }
                if raw.databases.is_some() || raw.allow_replication.is_some() {
                    return Err(FormatError::InvalidPolicy(
                        "an FTPS destination has Postgres options",
                    ));
                }
                if raw.host_keys.is_some() {
                    return Err(FormatError::InvalidPolicy(
                        "an FTPS destination has SSH options",
                    ));
                }
                return Ok(Self::Ftps {
                    host: raw.host,
                    port: raw.port.ok_or(FormatError::InvalidPolicy(
                        "an FTPS destination needs a port",
                    ))?,
                    user: raw.user.ok_or(FormatError::InvalidPolicy(
                        "an FTPS destination needs a user",
                    ))?,
                    implicit_tls: raw.implicit_tls.unwrap_or(false),
                    tls: raw.tls.map_or(Ok(FtpsTls::VerifyFull), RawTls::ftps)?,
                });
            }
            _ => return Err(FormatError::InvalidPolicy("unknown scheme")),
        };
        if raw.databases.is_some()
            || raw.user.is_some()
            || raw.tls.is_some()
            || raw.allow_replication.is_some()
        {
            return Err(FormatError::InvalidPolicy(
                "an HTTP destination has Postgres options",
            ));
        }
        if raw.host_keys.is_some() {
            return Err(FormatError::InvalidPolicy(
                "an HTTP destination has SSH options",
            ));
        }
        if raw.implicit_tls.is_some() {
            return Err(FormatError::InvalidPolicy(
                "an HTTP destination has FTPS options",
            ));
        }
        Ok(Self::Http {
            scheme,
            host: raw.host,
            port: raw.port,
            path_prefix: raw.path_prefix,
            path: raw.path,
        })
    }
}

impl From<Destination> for RawDestination {
    fn from(destination: Destination) -> Self {
        match destination {
            Destination::Http {
                scheme,
                host,
                port,
                path_prefix,
                path,
            } => Self {
                scheme: scheme.as_str().to_owned(),
                host,
                port,
                path_prefix,
                path,
                databases: None,
                user: None,
                tls: None,
                allow_replication: None,
                host_keys: None,
                implicit_tls: None,
            },
            Destination::Postgres {
                host,
                port,
                databases,
                user,
                tls,
                allow_replication,
            } => Self {
                scheme: "postgres".to_owned(),
                host,
                port: Some(port),
                path_prefix: None,
                path: None,
                // Left out when empty, as every policy made now has it.
                databases: (!databases.is_empty()).then_some(databases),
                user: Some(user),
                // The default is left out, so a policy has one canonical form.
                tls: (tls != PgTls::VerifyFull).then(|| tls.into()),
                allow_replication: allow_replication.then_some(true),
                host_keys: None,
                implicit_tls: None,
            },
            Destination::Ssh {
                host,
                port,
                user,
                host_keys,
            } => Self {
                scheme: "ssh".to_owned(),
                host,
                port: Some(port),
                path_prefix: None,
                path: None,
                databases: None,
                user: Some(user),
                tls: None,
                allow_replication: None,
                host_keys: Some(host_keys),
                implicit_tls: None,
            },
            Destination::Ftps {
                host,
                port,
                user,
                implicit_tls,
                tls,
            } => Self {
                scheme: "ftps".to_owned(),
                host,
                port: Some(port),
                path_prefix: None,
                path: None,
                databases: None,
                user: Some(user),
                // The defaults are left out, so a policy has one canonical form.
                tls: (tls != FtpsTls::VerifyFull).then(|| tls.into()),
                allow_replication: None,
                host_keys: None,
                implicit_tls: implicit_tls.then_some(true),
            },
        }
    }
}

/// A host name or IP literal, already lowercase and IDNA-normalised, or a pattern for
/// the names under a domain, such as `*.example.com`. A host that would change when
/// normalised is refused, not rewritten.
///
/// A pattern is `*.` and a domain of at least two labels. It matches every name that
/// ends with that domain on a label boundary, however many labels come before, and not
/// the domain itself. A `*` anywhere else is refused.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Host(String);

impl Host {
    /// Validates a host or a pattern.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidPolicy`] if the host is not normalised, or the
    /// pattern is not `*.` and a domain of at least two labels.
    pub fn new(value: impl Into<String>) -> Result<Self, FormatError> {
        let value = value.into();
        // What must be a host as it stands: the whole value, or a pattern's domain.
        let name = value.strip_prefix("*.").unwrap_or(&value);
        let parsed =
            url::Host::parse(name).map_err(|_| FormatError::InvalidPolicy("host is not valid"))?;
        if parsed.to_string() != name {
            return Err(FormatError::InvalidPolicy("host is not normalised"));
        }
        if name.contains('*') || name.ends_with('.') {
            return Err(FormatError::InvalidPolicy(
                "host has a wildcard or trailing dot",
            ));
        }
        if name.len() != value.len() {
            // Names under an address mean nothing, and `*.com` would be everything.
            let labels_are_whole = name.split('.').all(|label| !label.is_empty());
            if !matches!(parsed, url::Host::Domain(_)) || !name.contains('.') || !labels_are_whole {
                return Err(FormatError::InvalidPolicy(
                    "a host pattern needs a domain of at least two labels",
                ));
            }
        }
        Ok(Self(value))
    }

    /// The host as a string. An IPv6 address keeps its brackets.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether this is a pattern for the names under a domain, not one host.
    #[must_use]
    pub fn is_pattern(&self) -> bool {
        self.0.starts_with("*.")
    }

    /// Whether a host, written as a request names it and already normalised, is this
    /// host or is matched by this pattern.
    #[must_use]
    pub fn matches(&self, host: &str) -> bool {
        match self.0.strip_prefix('*') {
            // What is left starts with the dot, so the match is on a label boundary.
            Some(domain) => host.strip_suffix(domain).is_some_and(|labels| {
                // A request names a host, never a pattern of its own.
                !labels.is_empty() && !labels.ends_with('.') && !labels.contains('*')
            }),
            None => self.0 == host,
        }
    }
}

impl TryFrom<String> for Host {
    type Error = FormatError;

    fn try_from(value: String) -> Result<Self, FormatError> {
        Self::new(value)
    }
}

impl From<Host> for String {
    fn from(host: Host) -> Self {
        host.0
    }
}

/// How a secret is attached to a request.
///
/// The value whose policy holds a rule is that rule's own secret, so an
/// injection names only the other parts of a credential.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Inject {
    /// In a header, through a template such as `Bearer {}`.
    Header {
        /// The header's name.
        name: String,
        /// The value, with exactly one `{}` for the secret.
        format: String,
    },
    /// As the password in basic auth.
    Basic {
        /// The username.
        username: Part,
    },
    /// In a query parameter.
    Query {
        /// The parameter's name.
        name: String,
    },
    /// In the URL's path, before the caller's path, through a template such as
    /// `/bot{}`. Another value may be presented with it only if its own rule allows
    /// this prefix with `allow_injected_path`.
    Path {
        /// What is put before the caller's path, with exactly one `{}` for the secret.
        prefix: String,
    },
    /// In a field of a form-encoded body.
    FormField {
        /// The field's name.
        name: String,
    },
    /// At a pointer in a JSON body, where nothing may already exist.
    JsonField {
        /// An RFC 6901 pointer.
        pointer: String,
    },
    /// As a TLS client certificate's private key.
    ClientCert {
        /// The certificate, in PEM.
        cert: Part,
        /// Any intermediate certificates, in PEM.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        chain: Option<Part>,
        /// A CA to verify the provider with, in PEM.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ca: Option<String>,
        /// The name to verify the provider's certificate against.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        server_name: Option<Host>,
    },
    /// As the secret access key in AWS Signature Version 4.
    AwsSigv4 {
        /// The AWS region.
        region: AwsScope,
        /// The AWS service.
        service: AwsScope,
        /// The access key id.
        access_key_id: Part,
        /// The session token of temporary credentials.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        session_token: Option<Part>,
        /// The ways of hashing the payload that are allowed.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        payload: Vec<PayloadMode>,
        /// Also allows `UNSIGNED-PAYLOAD`.
        #[serde(default, skip_serializing_if = "is_false")]
        allow_unsigned_payload: bool,
        /// No longer used: seal does not decide which `X-Amz-*` headers a credential
        /// may be used with. Accepted so that a value sealed with it still opens.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        allow_headers: Vec<String>,
        /// No longer used: a copy's source is for the credential's own permissions.
        /// Accepted so that a value sealed with it still opens.
        #[serde(default, skip_serializing_if = "is_false")]
        allow_copy_from_any_bucket: bool,
        /// Also lets the caller have a presigned URL, which it can copy and pass on.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        allow_presign: Option<Presign>,
    },
    /// As the account key in Azure Shared Key.
    AzureSharedKey {
        /// The storage account.
        account: Part,
        /// The Azure service.
        service: AzureService,
        /// Also lets the caller have a shared access signature for one blob, which it
        /// can copy and pass on.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        allow_presign: Option<Presign>,
    },
    /// As the key that signs a short-lived JWT.
    JwtAssertion {
        /// The signing algorithm.
        alg: JwtAlg,
        /// The audience. Required: providers expect different values.
        aud: JwtAudience,
        /// The claims.
        claims: JwtClaims,
        /// Optional header parameters.
        #[serde(default, skip_serializing_if = "JwtHeader::is_empty")]
        header: JwtHeader,
        /// The form field that receives the JWT.
        form_field: String,
        /// The JWT's lifetime, at most 300 seconds.
        max_lifetime_s: u16,
    },
    /// As a Postgres password.
    PgPassword {
        /// Also allows MD5 authentication, over TLS to a verified server.
        #[serde(default, skip_serializing_if = "is_false")]
        allow_md5: bool,
        /// Also allows cleartext passwords, over TLS to a verified server.
        #[serde(default, skip_serializing_if = "is_false")]
        allow_cleartext_password: bool,
        /// Refuses a login that is not bound to its TLS connection: only
        /// SCRAM-SHA-256-PLUS will do.
        #[serde(default, skip_serializing_if = "is_false")]
        require_channel_binding: bool,
    },
    /// As the private key of an SSH login, in OpenSSH's format or PEM, with no
    /// passphrase. seal signs the login with it; the server never sees the key.
    SshKey {},
    /// As the password of an SSH login. The server receives the password itself, so it
    /// goes only to a server holding one of the destination's host keys.
    SshPassword {},
    /// As the password of an FTP login. The server receives the password itself, so it
    /// goes only over TLS, to a server whose certificate the destination verifies.
    FtpPassword {},
    /// Encrypts a plaintext built from this secret and values the caller sends, and puts
    /// the ciphertext in the request's body. The key is one the policy vouches for, so
    /// the caller can neither choose it nor read what it encrypts.
    Encrypt {
        /// The plaintext: `{}` once for the secret, and `{body:<pointer>}` for a scalar
        /// the caller sends in its JSON body.
        plaintext: String,
        /// The encryption scheme.
        scheme: EncryptScheme,
        /// The key the plaintext is encrypted to.
        recipient: EncryptRecipient,
        /// Where the ciphertext goes.
        into: EncryptTarget,
        /// Where a fingerprint of the key goes, and how it is written.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        key_id_into: Option<EncryptKeyId>,
    },
    /// Not used directly: another field's rule uses this value at this
    /// destination, and it may go nowhere else.
    Companion {
        /// Lets a rule that presigns write this value into the URL it returns, as a
        /// session token is. Without it, a value is never part of a presigned URL.
        #[serde(default, skip_serializing_if = "is_false")]
        allow_presign: bool,
    },
}

/// The longest a presigned URL may last: seven days, which is S3's own limit.
pub const MAX_PRESIGN_EXPIRY_S: u32 = 7 * 24 * 3600;

/// How a plaintext is encrypted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EncryptScheme {
    /// RSAES-OAEP with SHA-256 for both the hash and MGF1, and an empty label.
    RsaOaepSha256,
}

impl EncryptScheme {
    /// The name a policy writes, and an audit record repeats.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::RsaOaepSha256 => "rsa_oaep_sha256",
        }
    }
}

/// The key a plaintext is encrypted to. The policy vouches for it; a caller never
/// chooses it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum EncryptRecipient {
    /// A key whose DER `SubjectPublicKeyInfo` hashes to one of these pins.
    Pinned {
        /// The pins that are accepted, one to eight.
        spki_sha256: Vec<SpkiPin>,
        /// Where the caller sends the key: its SPKI, or a certificate to take it from.
        from: EncryptSource,
    },
    /// A certificate the caller sends, which must chain to one of the anchors and carry
    /// the subject attributes and key usage the policy names.
    Certificate {
        /// Where the caller sends the end-entity certificate.
        from: EncryptSource,
        /// Where the caller sends intermediate certificates, as a JSON array.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        intermediates_from: Option<EncryptSource>,
        /// The certificates to chain to, one to eight, in PEM.
        anchors: Vec<String>,
        /// Subject attributes the certificate must carry, by dotted OID.
        subject: BTreeMap<String, String>,
        /// The key usage bits the certificate must have: all of them.
        key_usage: Vec<KeyUsageBit>,
        /// Extended key usages, by dotted OID, at least one of which the certificate
        /// must carry. None named: not checked.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        eku: Vec<String>,
    },
}

/// Where the caller sends the key material: a scalar in its JSON body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum EncryptSource {
    /// A string at an RFC 6901 pointer in the caller's JSON body: a certificate, or a
    /// public key, in PEM or base64 DER.
    JsonField(String),
}

/// Where an injection writes a value in the request.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum EncryptTarget {
    /// At an RFC 6901 pointer in the caller's JSON body, where nothing may already be.
    JsonField(String),
    /// In a field of a form-encoded body, which nothing may already have set.
    FormField(String),
}

/// A key id written into the request, and how it is written.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EncryptKeyId {
    /// Where the base64 fingerprint goes.
    pub target: EncryptTarget,
    /// What the fingerprint is over.
    pub encoding: KeyIdEncoding,
}

/// What a key id is the SHA-256 of, in padded standard base64.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyIdEncoding {
    /// The key's DER `SubjectPublicKeyInfo`.
    SpkiSha256Base64,
    /// The whole DER certificate the key came from.
    CertSha256Base64,
}

/// A bit of the X.509 `keyUsage` extension, named as the standard names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum KeyUsageBit {
    /// `digitalSignature`
    DigitalSignature,
    /// `nonRepudiation`
    NonRepudiation,
    /// `keyEncipherment`
    KeyEncipherment,
    /// `dataEncipherment`
    DataEncipherment,
    /// `keyAgreement`
    KeyAgreement,
}

/// The methods a URL can be presigned for.
pub const PRESIGN_METHODS: &[Method] = &[Method::Get, Method::Head, Method::Put, Method::Delete];

/// The terms on which a caller may have a presigned URL: a credential for one object
/// that works without seal until it expires.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Presign {
    /// The longest a URL may last, in seconds.
    pub max_expiry_s: u32,
}

/// `X-Amz-*` headers that say how a request is signed. seal sets them itself, so neither
/// a caller nor another value's injection may. Every other `X-Amz-*` header says what the
/// request does at its destination, which is for the credential's own permissions to
/// allow or refuse.
pub const SIGNING_AMZ_HEADERS: &[&str] = &[
    "x-amz-date",
    "x-amz-security-token",
    "x-amz-content-sha256",
    "x-amz-decoded-content-length",
    "x-amz-trailer",
];

/// Whether this lowercase header is one of [`SIGNING_AMZ_HEADERS`].
#[must_use]
pub fn amz_header_controls_signing(name: &str) -> bool {
    SIGNING_AMZ_HEADERS.contains(&name)
}

/// Another part of a credential.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Part {
    /// A field of the same record: sealed, or plain if the rule lists it.
    Field(FieldName),
    /// A value fixed in the policy.
    Literal(String),
}

/// A SigV4 region or service: fixed by the policy, or named by the caller with each
/// request. A fixed one is written as a string, as it always was.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AwsScope {
    /// Fixed by the policy.
    Fixed(String),
    /// Named by the caller, in a plain field.
    Named(NamedScope),
}

impl AwsScope {
    /// The value, if the policy fixes it.
    #[must_use]
    pub fn fixed(&self) -> Option<&str> {
        match self {
            Self::Fixed(value) => Some(value),
            Self::Named(_) => None,
        }
    }
}

impl From<&str> for AwsScope {
    fn from(value: &str) -> Self {
        Self::Fixed(value.to_owned())
    }
}

/// A SigV4 region or service the caller names with each request: for a credential used
/// with whatever service a request is for. The signature is then good for any region or
/// service named, so only the credential's own permissions bound its use.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamedScope {
    /// The plain field that names it, which the rule must list in `plain`.
    pub field: FieldName,
    /// No longer used: which regions and services a credential works with is for its
    /// own permissions. Accepted so that a value sealed with it still opens.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed: Vec<String>,
}

impl NamedScope {
    /// Whether the caller may name this value: any written as AWS writes regions and
    /// services.
    #[must_use]
    pub fn allows(&self, value: &str) -> bool {
        validate::is_aws_scope(value)
    }
}

/// A way of hashing a SigV4 payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PayloadMode {
    /// seal buffers the body up to the cap, and hashes it.
    Computed,
    /// The caller supplies the hash, and the provider verifies it.
    CallerHash,
    /// Chunked signing with `STREAMING-AWS4-HMAC-SHA256-PAYLOAD`.
    Streaming,
}

/// An Azure storage service.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AzureService {
    /// Blob storage.
    Blob,
    /// Queue storage.
    Queue,
    /// File storage.
    File,
    /// Table storage, which has its own string to sign.
    Table,
}

/// A JWT signing algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum JwtAlg {
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    RS256,
    /// RSASSA-PSS with SHA-256.
    PS256,
    /// ECDSA with P-256 and SHA-256.
    ES256,
}

/// A JWT's audience, sent as a single string.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum JwtAudience {
    /// The URL of the rule's destination.
    TokenEndpoint,
    /// Exactly this value, byte for byte.
    Value(String),
}

/// The claims a JWT's rule sets. seal adds `aud`, `iat`, `nbf`, `exp` and `jti`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwtClaims {
    /// The issuer.
    pub iss: String,
    /// The subject.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sub: Option<String>,
    /// The scope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// Other string claims.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub extra: BTreeMap<String, String>,
}

/// Optional JWT header parameters.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwtHeader {
    /// The type; `JWT` if absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    /// The signing key's id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    /// The base64url SHA-256 thumbprint of the certificate.
    #[serde(default, rename = "x5t#S256", skip_serializing_if = "Option::is_none")]
    pub x5t_s256: Option<String>,
}

impl JwtHeader {
    fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// Response fields that are always sealed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealResponse {
    /// The response's format. Any other content type is refused.
    pub format: ResponseFormat,
    /// Between 1 and 8 fields.
    pub fields: Vec<SealedField>,
}

/// The format of a sealed response.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseFormat {
    /// JSON, with fields located by RFC 6901 pointer.
    Json,
    /// Form-encoded, with fields located by key.
    Form,
    /// XML, with fields located by element path, such as `A/B/C`.
    Xml,
}

/// One response field to seal.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedField {
    /// Where the field is in the response.
    pub at: String,
    /// The field name of the new sealed value.
    #[serde(rename = "as")]
    pub as_field: FieldName,
    /// The definition that gives the new sealed value its policy.
    pub policy: PolicyName,
    /// Claims to return in plaintext beside the sealed value, if it is a JWT: such as
    /// `exp`, or the tenant a token is for. The token's signature is never returned.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub expose_claims: Vec<String>,
}

/// A rule's limits. Each can only tighten the global limit of the same name.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleLimits {
    /// The largest buffered body or response.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buffer_cap_bytes: Option<u64>,
    /// How long a transfer may make no progress.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_timeout_s: Option<u32>,
    /// How long a connection may take.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_timeout_s: Option<u32>,
    /// How long the first response byte may take.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_byte_timeout_s: Option<u32>,
    /// The total deadline for a request holding a capped buffer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub buffered_total_timeout_s: Option<u32>,
    /// The total deadline for a streamed request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_stream_duration_s: Option<u32>,
    /// The longest Postgres session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pg_max_session_s: Option<u32>,
    /// The longest SSH session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh_max_session_s: Option<u32>,
    /// The longest FTPS session: one operation, such as a transfer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ftps_max_session_s: Option<u32>,
}
