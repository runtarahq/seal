//! Wrapping with a symmetric key in Google Cloud KMS, so that the wrapping key never
//! leaves the KMS: seal sends each private key to be encrypted or decrypted, over HTTPS,
//! to `POST <endpoint>/v1/<key name>:{encrypt,decrypt}`.
//!
//! The keyset and kid go as `additionalAuthenticatedData`, so a wrapped key moved to
//! another keyset or kid does not unwrap. What is stored is the KMS's raw ciphertext
//! bytes, decoded from the response's base64 `ciphertext`.
//!
//! seal's credentials are either a Google Cloud service account JSON key file (read when
//! a token is refreshed, so rotated keys need no restart) or the GCE / GKE Workload
//! Identity metadata server.

use std::path::PathBuf;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{RSA_PKCS1_SHA256, RsaKeyPair};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use http::{HeaderValue, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use rustls::pki_types::PrivateKeyDer;
use rustls::pki_types::pem::PemObject;
use seal_format::id::KeyId;
use seal_format::{KeysetId, PrivateKey};
use serde::{Deserialize, Serialize};
use tokio::net::TcpStream;
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::KeyError;
use crate::https::{Https, Names, PREALLOCATED_BYTES, Roots};
use crate::kms::{KEY_BASE64_BYTES, Refusal, exchange, key_from_base64, push_key_base64};
use crate::source::MAX_WRAPPED_KEY_BYTES;
use crate::wrap::{KeyWrap, associated_data, check_private};

/// The default Google Cloud KMS API endpoint.
const DEFAULT_ENDPOINT: &str = "https://cloudkms.googleapis.com";
/// The default Google OAuth 2.0 token endpoint for service account JWT exchange.
const DEFAULT_TOKEN_URI: &str = "https://oauth2.googleapis.com/token";
/// The default GCE / GKE Workload Identity metadata server host.
const DEFAULT_METADATA_ENDPOINT: &str = "http://metadata.google.internal";
/// The OAuth scope required for Cloud KMS encrypt/decrypt.
const KMS_SCOPE: &str = "https://www.googleapis.com/auth/cloudkms";
/// Maximum response size accepted from a token endpoint or metadata server.
const MAX_TOKEN_RESPONSE_BYTES: usize = 16 * 1024;
/// How early before expiry to refresh a cached OAuth access token.
const REFRESH_MARGIN: Duration = Duration::from_secs(60);

/// Where seal's Google Cloud credentials come from.
#[derive(Clone, Debug)]
pub enum GcpCredentials {
    /// The GCE / GKE Workload Identity metadata server.
    Metadata {
        /// The metadata server URL, if not `http://metadata.google.internal` (or
        /// `GCE_METADATA_HOST`).
        endpoint: Option<String>,
        /// The metadata service account alias or email. `default` if not given.
        service_account: Option<String>,
    },
    /// A Google Cloud service account JSON key file, readable only by seal's user. It is
    /// read whenever a token is refreshed, so rotated keys need no restart.
    ServiceAccountFile(PathBuf),
    /// A file holding a Google OAuth 2.0 access token, readable only by seal's user
    /// (for example minted via service account impersonation or an external token
    /// broker when static service account keys are disabled). Read on demand so a
    /// refreshed file needs no restart.
    TokenFile(PathBuf),
}

/// How to reach a symmetric key in Google Cloud KMS.
#[derive(Clone, Debug)]
pub struct GcpKmsConfig {
    /// The full resource name of the CryptoKey:
    /// `projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>`.
    /// Must not name a specific `cryptoKeyVersions/<version>`.
    pub key_name: String,
    /// Where seal's credentials come from.
    pub credentials: GcpCredentials,
    /// The KMS API endpoint, if not `https://cloudkms.googleapis.com` (for example a
    /// Private Service Connect endpoint).
    pub endpoint: Option<String>,
    /// The CA that issued the endpoint's (and token endpoint's) certificate, in PEM,
    /// if it is not a public one.
    pub ca_pem: Option<String>,
    /// How long one request to the KMS or token endpoint may take.
    pub timeout: Duration,
}

/// A cached OAuth 2.0 bearer token.
struct CachedToken {
    token: Zeroizing<String>,
    refresh_at: Instant,
}

/// Wraps with a symmetric key in Google Cloud KMS.
pub struct GcpKmsWrap {
    https: Https,
    encrypt_path: String,
    decrypt_path: String,
    id: String,
    credentials: CredentialsSource,
    ca_pem: Option<String>,
    timeout: Duration,
    cache: Mutex<Option<CachedToken>>,
}

enum CredentialsSource {
    Metadata {
        endpoint: MetadataEndpoint,
        path: String,
    },
    ServiceAccountFile(PathBuf),
    TokenFile(PathBuf),
}

enum MetadataEndpoint {
    Http {
        host: String,
        port: u16,
        base_path: String,
    },
    Https(Https),
}

impl std::fmt::Debug for GcpKmsWrap {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GcpKmsWrap")
            .field("id", &self.id)
            .field("host", &self.https.host())
            .finish_non_exhaustive()
    }
}

const NAMES: Names = Names {
    url: "the KMS endpoint",
    not_https: "the KMS endpoint must be plain https",
    no_host: "the KMS endpoint has no host",
    ca: "the KMS CA",
};

const TOKEN_NAMES: Names = Names {
    url: "the token endpoint",
    not_https: "the token endpoint must be plain https",
    no_host: "the token endpoint has no host",
    ca: "the KMS CA",
};

/// Whether `name` is a valid Cloud KMS CryptoKey resource name:
/// `projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>`.
fn valid_key_name(name: &str) -> bool {
    let mut parts = name.split('/');
    let (
        Some("projects"),
        Some(project),
        Some("locations"),
        Some(location),
        Some("keyRings"),
        Some(ring),
        Some("cryptoKeys"),
        Some(key),
        None,
    ) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    )
    else {
        return false;
    };
    let project_ok = !project.is_empty()
        && project.len() <= 63
        && project
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    let segment_ok = |segment: &str| {
        !segment.is_empty()
            && segment.len() <= 63
            && segment
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    };
    project_ok && segment_ok(location) && segment_ok(ring) && segment_ok(key)
}

/// Whether `account` is a safe metadata service account path segment (`default` or an
/// email address with no path separators or control characters).
fn valid_service_account(account: &str) -> bool {
    !account.is_empty()
        && account.len() <= 256
        && account != "."
        && account != ".."
        && account
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'@'))
}

fn parse_metadata_endpoint(raw: &str, ca_pem: Option<&str>) -> Result<MetadataEndpoint, KeyError> {
    let normalized = if raw.contains("://") {
        raw.to_owned()
    } else {
        format!("http://{raw}")
    };
    let url =
        url::Url::parse(&normalized).map_err(|_| KeyError::Invalid("the metadata endpoint"))?;
    let has_credentials = !url.username().is_empty() || url.password().is_some();
    if url.query().is_some() || url.fragment().is_some() || has_credentials {
        return Err(KeyError::Invalid("the metadata endpoint"));
    }
    match url.scheme() {
        "http" => {
            let host = url
                .host_str()
                .ok_or(KeyError::Invalid("the metadata endpoint has no host"))?
                .to_owned();
            let port = url.port_or_known_default().unwrap_or(80);
            Ok(MetadataEndpoint::Http {
                host,
                port,
                base_path: url.path().trim_end_matches('/').to_owned(),
            })
        }
        "https" => {
            let roots = ca_pem.map_or(Roots::Public, Roots::Pem);
            Ok(MetadataEndpoint::Https(Https::new(
                &normalized,
                roots,
                None,
                TOKEN_NAMES,
            )?))
        }
        _ => Err(KeyError::Invalid(
            "the metadata endpoint must be http or https",
        )),
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct DecryptRequest<'a> {
    ciphertext: &'a str,
    additional_authenticated_data: &'a str,
}

#[derive(Deserialize)]
struct EncryptResponse {
    ciphertext: String,
}

#[derive(Deserialize)]
struct DecryptResponse {
    plaintext: String,
}

#[derive(Default, Deserialize)]
struct GoogleErrorEnvelope {
    error: Option<GoogleErrorBody>,
}

#[derive(Default, Deserialize)]
struct GoogleErrorBody {
    code: Option<i64>,
    status: Option<String>,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    #[serde(default)]
    expires_in: u64,
}

#[derive(Deserialize)]
struct ServiceAccountKey {
    client_email: String,
    private_key: String,
    #[serde(default)]
    private_key_id: Option<String>,
    #[serde(default)]
    token_uri: Option<String>,
}

#[derive(Serialize)]
struct JwtHeader<'a> {
    alg: &'static str,
    typ: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    kid: Option<&'a str>,
}

#[derive(Serialize)]
struct JwtClaims<'a> {
    iss: &'a str,
    scope: &'static str,
    aud: &'a str,
    iat: u64,
    exp: u64,
}

impl GcpKmsWrap {
    /// Configures the wrapper. Connects to nothing.
    ///
    /// # Errors
    ///
    /// Returns [`KeyError::Invalid`] if the key name, endpoint, CA or credential source
    /// is not valid.
    pub fn new(config: &GcpKmsConfig) -> Result<Self, KeyError> {
        if !valid_key_name(&config.key_name) {
            return Err(KeyError::Invalid(
                "the GCP KMS key name must be projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>",
            ));
        }
        let endpoint = config.endpoint.as_deref().unwrap_or(DEFAULT_ENDPOINT);
        let roots = config.ca_pem.as_deref().map_or(Roots::Public, Roots::Pem);
        let https = Https::new(endpoint, roots, None, NAMES)?;
        let credentials = match &config.credentials {
            GcpCredentials::Metadata {
                endpoint,
                service_account,
            } => {
                let account = service_account.as_deref().unwrap_or("default");
                if !valid_service_account(account) {
                    return Err(KeyError::Invalid("the GCP service account name"));
                }
                let raw = match endpoint {
                    Some(url) => url.clone(),
                    None => std::env::var("GCE_METADATA_HOST")
                        .ok()
                        .filter(|value| !value.trim().is_empty())
                        .unwrap_or_else(|| DEFAULT_METADATA_ENDPOINT.to_owned()),
                };
                let parsed = parse_metadata_endpoint(&raw, config.ca_pem.as_deref())?;
                let base_path = match &parsed {
                    MetadataEndpoint::Http { base_path, .. } => base_path.as_str(),
                    MetadataEndpoint::Https(https) => https.base_path(),
                };
                let path = format!(
                    "{base_path}/computeMetadata/v1/instance/service-accounts/{account}/token?scopes={KMS_SCOPE}"
                );
                CredentialsSource::Metadata {
                    endpoint: parsed,
                    path,
                }
            }
            GcpCredentials::ServiceAccountFile(path) => {
                if path.as_os_str().is_empty() {
                    return Err(KeyError::Invalid("the GCP credentials file path is empty"));
                }
                CredentialsSource::ServiceAccountFile(path.clone())
            }
            GcpCredentials::TokenFile(path) => {
                if path.as_os_str().is_empty() {
                    return Err(KeyError::Invalid("the GCP token file path is empty"));
                }
                CredentialsSource::TokenFile(path.clone())
            }
        };
        let key_path = format!("{}/v1/{}", https.base_path(), config.key_name);
        Ok(Self {
            https,
            encrypt_path: format!("{key_path}:encrypt"),
            decrypt_path: format!("{key_path}:decrypt"),
            id: format!("gcp-kms:{}", config.key_name),
            credentials,
            ca_pem: config.ca_pem.clone(),
            timeout: config.timeout,
            cache: Mutex::new(None),
        })
    }

    /// Returns a cached bearer token, or fetches a new one if expired or forced.
    async fn access_token(&self, force_refresh: bool) -> Result<Zeroizing<String>, KeyError> {
        let mut guard = self.cache.lock().await;
        if !force_refresh
            && let Some(cached) = guard.as_ref()
            && Instant::now() < cached.refresh_at
        {
            return Ok(cached.token.clone());
        }
        let fetched = self.fetch_token().await?;
        let token = fetched.token.clone();
        *guard = Some(fetched);
        Ok(token)
    }

    /// Fetches a fresh OAuth 2.0 access token from the configured credential source.
    async fn fetch_token(&self) -> Result<CachedToken, KeyError> {
        let raw = match &self.credentials {
            CredentialsSource::Metadata { endpoint, path } => {
                self.fetch_metadata_token(endpoint, path).await?
            }
            CredentialsSource::ServiceAccountFile(path) => {
                self.fetch_service_account_token(path).await?
            }
            CredentialsSource::TokenFile(path) => {
                check_private(path).map_err(|error| {
                    tracing::warn!(kms = "gcp", error = %error, "the GCP token file was refused");
                    KeyError::Unavailable
                })?;
                let raw = Zeroizing::new(std::fs::read_to_string(path).map_err(|_| {
                    tracing::warn!(kms = "gcp", "the GCP token file could not be read");
                    KeyError::Unavailable
                })?);
                let token = raw.trim().to_owned();
                if token.is_empty() || token.bytes().any(|byte| byte.is_ascii_control()) {
                    tracing::warn!(kms = "gcp", "the GCP token file held an invalid token");
                    return Err(KeyError::Unavailable);
                }
                return Ok(CachedToken {
                    token: Zeroizing::new(token),
                    // Re-read the file shortly so externally rotated tokens take effect promptly.
                    refresh_at: Instant::now() + REFRESH_MARGIN,
                });
            }
        };
        let parsed: TokenResponse = serde_json::from_slice(&raw).map_err(|_| {
            tracing::warn!(kms = "gcp", "the GCP token response could not be parsed");
            KeyError::Unavailable
        })?;
        let token = parsed.access_token.trim().to_owned();
        if token.is_empty() || token.bytes().any(|byte| byte.is_ascii_control()) {
            tracing::warn!(kms = "gcp", "the GCP token response held an invalid token");
            return Err(KeyError::Unavailable);
        }
        let ttl = Duration::from_secs(parsed.expires_in);
        let usable = if ttl > REFRESH_MARGIN {
            ttl.saturating_sub(REFRESH_MARGIN)
        } else {
            ttl / 2
        };
        Ok(CachedToken {
            token: Zeroizing::new(token),
            refresh_at: Instant::now() + usable,
        })
    }

    async fn fetch_metadata_token(
        &self,
        endpoint: &MetadataEndpoint,
        path: &str,
    ) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        let authority = match endpoint {
            MetadataEndpoint::Http { host, port, .. } => {
                if *port == 80 {
                    host.clone()
                } else {
                    format!("{host}:{port}")
                }
            }
            MetadataEndpoint::Https(https) => https.authority(),
        };
        let request = Request::get(path)
            .header(header::HOST, authority)
            .header("Metadata-Flavor", "Google")
            .header(header::ACCEPT, "application/json")
            .body(Full::new(Bytes::new()))
            .map_err(|_| KeyError::Invalid("the metadata request"))?;
        let result = tokio::time::timeout(self.timeout, async {
            match endpoint {
                MetadataEndpoint::Http { host, port, .. } => {
                    send_http(host, *port, request, MAX_TOKEN_RESPONSE_BYTES).await
                }
                MetadataEndpoint::Https(https) => {
                    https.send(request, MAX_TOKEN_RESPONSE_BYTES).await
                }
            }
        })
        .await;
        match result {
            Ok(Ok((StatusCode::OK, body))) => Ok(body),
            Ok(Ok((status, _))) => {
                tracing::warn!(
                    kms = "gcp",
                    status = status.as_u16(),
                    "the GCP metadata server refused a token request"
                );
                Err(KeyError::Unavailable)
            }
            Ok(Err(error)) => {
                tracing::warn!(kms = "gcp", "the GCP metadata server could not be reached");
                Err(error)
            }
            Err(_) => {
                tracing::warn!(
                    kms = "gcp",
                    "the GCP metadata server did not answer in time"
                );
                Err(KeyError::Unavailable)
            }
        }
    }

    async fn fetch_service_account_token(
        &self,
        path: &PathBuf,
    ) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        check_private(path).map_err(|error| {
            tracing::warn!(kms = "gcp", error = %error, "the GCP credentials file was refused");
            KeyError::Unavailable
        })?;
        let raw = Zeroizing::new(std::fs::read_to_string(path).map_err(|_| {
            tracing::warn!(kms = "gcp", "the GCP credentials file could not be read");
            KeyError::Unavailable
        })?);
        let key: ServiceAccountKey = serde_json::from_str(&raw).map_err(|_| {
            tracing::warn!(kms = "gcp", "the GCP credentials file is not valid JSON");
            KeyError::Unavailable
        })?;
        let token_uri = key.token_uri.as_deref().unwrap_or(DEFAULT_TOKEN_URI);
        let assertion = sign_jwt(&key, token_uri).map_err(|_| {
            tracing::warn!(
                kms = "gcp",
                "the GCP service account key could not sign a token"
            );
            KeyError::Unavailable
        })?;
        let roots = self.ca_pem.as_deref().map_or(Roots::Public, Roots::Pem);
        let https = Https::new(token_uri, roots, None, TOKEN_NAMES).map_err(|_| {
            tracing::warn!(kms = "gcp", "the GCP token_uri is not valid");
            KeyError::Unavailable
        })?;
        let form = Zeroizing::new(
            form_urlencoded::Serializer::new(String::new())
                .append_pair("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer")
                .append_pair("assertion", &assertion)
                .finish(),
        );
        let token_path = if https.base_path().is_empty() {
            "/"
        } else {
            https.base_path()
        };
        let request = Request::post(token_path)
            .header(header::HOST, https.authority())
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::ACCEPT, "application/json")
            .body(Full::new(Bytes::copy_from_slice(form.as_bytes())))
            .map_err(|_| KeyError::Unavailable)?;
        let sent =
            tokio::time::timeout(self.timeout, https.send(request, MAX_TOKEN_RESPONSE_BYTES)).await;
        match sent {
            Ok(Ok((StatusCode::OK, body))) => Ok(body),
            Ok(Ok((status, _))) => {
                tracing::warn!(
                    kms = "gcp",
                    status = status.as_u16(),
                    "the GCP token endpoint refused a request"
                );
                Err(KeyError::Unavailable)
            }
            Ok(Err(error)) => {
                tracing::warn!(kms = "gcp", "the GCP token endpoint could not be reached");
                Err(error)
            }
            Err(_) => {
                tracing::warn!(kms = "gcp", "the GCP token endpoint did not answer in time");
                Err(KeyError::Unavailable)
            }
        }
    }

    /// Posts a JSON body to Cloud KMS and returns the 200 body. On 401 with a cached
    /// token, refreshes the token once and retries.
    async fn post(
        &self,
        operation: &'static str,
        path: &str,
        body: Bytes,
    ) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        let mut force_refresh = false;
        loop {
            let token = self.access_token(force_refresh).await?;
            let mut auth = HeaderValue::from_str(&format!("Bearer {}", token.as_str()))
                .map_err(|_| KeyError::Unavailable)?;
            auth.set_sensitive(true);
            let request = Request::post(path)
                .header(header::HOST, self.https.authority())
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::ACCEPT, "application/json")
                .header(header::AUTHORIZATION, auth)
                .body(Full::new(body.clone()))
                .map_err(|_| KeyError::Invalid("the KMS path"))?;
            match exchange(&self.https, request, self.timeout, "gcp", operation).await? {
                Ok(response) => return Ok(response),
                Err(Refusal {
                    status,
                    body: err_body,
                }) => {
                    if status == StatusCode::UNAUTHORIZED && !force_refresh {
                        force_refresh = true;
                        continue;
                    }
                    let parsed: GoogleErrorEnvelope =
                        serde_json::from_slice(&err_body).unwrap_or_default();
                    let error = parsed.error.unwrap_or_default();
                    tracing::warn!(
                        kms = "gcp",
                        operation,
                        status = status.as_u16(),
                        error_code = error.code,
                        error_status = error.status.as_deref(),
                        "the KMS refused a request"
                    );
                    return Err(KeyError::Unavailable);
                }
            }
        }
    }
}

/// Sends a plain HTTP/1.1 request (used only for the GCE / GKE metadata server) and
/// reads up to `limit` bytes into a zeroized buffer.
async fn send_http(
    host: &str,
    port: u16,
    request: Request<Full<Bytes>>,
    limit: usize,
) -> Result<(StatusCode, Zeroizing<Vec<u8>>), KeyError> {
    let stream = TcpStream::connect((host, port))
        .await
        .map_err(|_| KeyError::Unavailable)?;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_| KeyError::Unavailable)?;
    tokio::spawn(connection);
    let response = sender
        .send_request(request)
        .await
        .map_err(|_| KeyError::Unavailable)?;
    let status = response.status();
    let mut received = Zeroizing::new(Vec::with_capacity(limit.min(PREALLOCATED_BYTES)));
    let mut body = response.into_body();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| KeyError::Unavailable)?;
        if let Some(data) = frame.data_ref() {
            if data.len() > limit.saturating_sub(received.len()) {
                return Err(KeyError::Unavailable);
            }
            received.extend_from_slice(data);
        }
    }
    Ok((status, received))
}

/// Signs an RS256 JWT assertion for Google's OAuth 2.0 service account token exchange.
fn sign_jwt(key: &ServiceAccountKey, token_uri: &str) -> Result<Zeroizing<String>, KeyError> {
    let private_key = PrivateKeyDer::from_pem_slice(key.private_key.as_bytes())
        .map_err(|_| KeyError::Invalid("the service account private key"))?;
    let PrivateKeyDer::Pkcs8(pkcs8) = private_key else {
        return Err(KeyError::Invalid(
            "the service account private key must be PKCS#8",
        ));
    };
    let pair = RsaKeyPair::from_pkcs8(pkcs8.secret_pkcs8_der())
        .map_err(|_| KeyError::Invalid("the service account RSA key"))?;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| KeyError::Unavailable)?
        .as_secs();
    let header_json = serde_json::to_vec(&JwtHeader {
        alg: "RS256",
        typ: "JWT",
        kid: key.private_key_id.as_deref().filter(|kid| !kid.is_empty()),
    })
    .map_err(|_| KeyError::Unavailable)?;
    let claims_json = serde_json::to_vec(&JwtClaims {
        iss: &key.client_email,
        scope: KMS_SCOPE,
        aud: token_uri,
        iat: now,
        exp: now.saturating_add(3600),
    })
    .map_err(|_| KeyError::Unavailable)?;

    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header_json),
        URL_SAFE_NO_PAD.encode(claims_json)
    );
    let mut signature = vec![0_u8; pair.public_modulus_len()];
    pair.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        signing_input.as_bytes(),
        &mut signature,
    )
    .map_err(|_| KeyError::Unavailable)?;
    Ok(Zeroizing::new(format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(signature)
    )))
}

#[async_trait]
impl KeyWrap for GcpKmsWrap {
    fn id(&self) -> &str {
        &self.id
    }

    async fn wrap(
        &self,
        keyset: &KeysetId,
        kid: &KeyId,
        key: &PrivateKey,
    ) -> Result<Vec<u8>, KeyError> {
        let aad = STANDARD.encode(associated_data(keyset, kid));
        // Written by hand into a buffer of its final size, so the key is never in an
        // allocation that is not wiped. Neither value needs escaping: both are base64.
        let mut body = Zeroizing::new(Vec::with_capacity(KEY_BASE64_BYTES + aad.len() + 96));
        body.extend_from_slice(br#"{"plaintext":""#);
        push_key_base64(key, &mut body)?;
        body.extend_from_slice(br#"","additionalAuthenticatedData":""#);
        body.extend_from_slice(aad.as_bytes());
        body.extend_from_slice(br#""}"#);

        let response = self
            .post("encrypt", &self.encrypt_path, Bytes::copy_from_slice(&body))
            .await?;
        let EncryptResponse { ciphertext } =
            serde_json::from_slice(&response).map_err(|_| KeyError::Unavailable)?;
        let decoded = STANDARD
            .decode(ciphertext.as_bytes())
            .map_err(|_| KeyError::Unavailable)?;
        if decoded.is_empty() || decoded.len() > MAX_WRAPPED_KEY_BYTES / 2 {
            return Err(KeyError::Unavailable);
        }
        Ok(decoded)
    }

    async fn unwrap(
        &self,
        keyset: &KeysetId,
        kid: &KeyId,
        wrapped: &[u8],
    ) -> Result<PrivateKey, KeyError> {
        if wrapped.is_empty() || wrapped.len() > MAX_WRAPPED_KEY_BYTES / 2 {
            return Err(KeyError::Unavailable);
        }
        let ciphertext = STANDARD.encode(wrapped);
        let aad = STANDARD.encode(associated_data(keyset, kid));
        let body = serde_json::to_vec(&DecryptRequest {
            ciphertext: &ciphertext,
            additional_authenticated_data: &aad,
        })
        .map_err(|_| KeyError::Unavailable)?;
        let response = self
            .post("decrypt", &self.decrypt_path, Bytes::from(body))
            .await?;
        let plaintext = serde_json::from_slice::<DecryptResponse>(&response)
            .map(|response| Zeroizing::new(response.plaintext))
            .map_err(|_| KeyError::Unavailable)?;
        key_from_base64(&plaintext)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY_NAME: &str =
        "projects/my-project-123/locations/europe-west1/keyRings/seal-ring/cryptoKeys/wrapping_key";

    fn config() -> GcpKmsConfig {
        GcpKmsConfig {
            key_name: KEY_NAME.to_owned(),
            credentials: GcpCredentials::Metadata {
                endpoint: Some("http://127.0.0.1:8080".to_owned()),
                service_account: None,
            },
            endpoint: None,
            ca_pem: None,
            timeout: Duration::from_secs(5),
        }
    }

    #[test]
    fn the_id_names_the_key_and_the_paths_follow() {
        let wrap = GcpKmsWrap::new(&config()).unwrap();
        assert_eq!(wrap.id(), format!("gcp-kms:{KEY_NAME}"));
        assert_eq!(wrap.encrypt_path, format!("/v1/{KEY_NAME}:encrypt"));
        assert_eq!(wrap.decrypt_path, format!("/v1/{KEY_NAME}:decrypt"));
        assert_eq!(wrap.https.host(), "cloudkms.googleapis.com");
    }

    #[test]
    fn malformed_key_names_endpoints_and_service_accounts_are_refused() {
        for bad_name in [
            "",
            "projects/MyUpper/locations/global/keyRings/r/cryptoKeys/k",
            "projects/p/locations/global/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
            "projects/p/locations/global/keyRings/r",
            "projects/../locations/global/keyRings/r/cryptoKeys/k",
            "projects/p/locations/global/keyRings/r/cryptoKeys/k?foo=bar",
            "cryptoKeys/k",
        ] {
            let mut cfg = config();
            cfg.key_name = bad_name.to_owned();
            assert!(GcpKmsWrap::new(&cfg).is_err(), "key_name {bad_name:?}");
        }

        for bad_endpoint in [
            "http://cloudkms.googleapis.com",
            "https://user:pass@cloudkms.googleapis.com",
            "https://cloudkms.googleapis.com/?a=b",
            "not a url",
        ] {
            let mut cfg = config();
            cfg.endpoint = Some(bad_endpoint.to_owned());
            assert!(GcpKmsWrap::new(&cfg).is_err(), "endpoint {bad_endpoint:?}");
        }

        for bad_sa in ["", ".", "..", "a/b", "a?b", "a b"] {
            let mut cfg = config();
            cfg.credentials = GcpCredentials::Metadata {
                endpoint: Some("http://127.0.0.1:8080".to_owned()),
                service_account: Some(bad_sa.to_owned()),
            };
            assert!(GcpKmsWrap::new(&cfg).is_err(), "sa {bad_sa:?}");
        }

        let mut cfg = config();
        cfg.credentials = GcpCredentials::ServiceAccountFile(PathBuf::new());
        assert!(GcpKmsWrap::new(&cfg).is_err());

        let mut cfg = config();
        cfg.ca_pem = Some("not a certificate".to_owned());
        assert!(GcpKmsWrap::new(&cfg).is_err());
    }

    #[test]
    fn custom_endpoint_and_email_service_account_are_accepted() {
        let mut cfg = config();
        cfg.endpoint = Some("https://cloudkms-psc.internal:8443/prefix".to_owned());
        cfg.credentials = GcpCredentials::Metadata {
            endpoint: Some("http://metadata.google.internal".to_owned()),
            service_account: Some("seal@my-project-123.iam.gserviceaccount.com".to_owned()),
        };
        let wrap = GcpKmsWrap::new(&cfg).unwrap();
        assert_eq!(wrap.https.host(), "cloudkms-psc.internal");
        assert_eq!(wrap.encrypt_path, format!("/prefix/v1/{KEY_NAME}:encrypt"));
    }
}
