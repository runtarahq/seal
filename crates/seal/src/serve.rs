//! Assembles the service from its configuration.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use seal_broker::address::NetworkPolicy;
use seal_broker::audit::AuditSink;
use seal_broker::client::ClientConfig;
use seal_broker::{Broker, BrokerConfig, Environment, Limits};
#[cfg(feature = "aws-kms")]
use seal_keys::{AwsCredentials, AwsKmsConfig, AwsKmsWrap};
use seal_keys::{
    DirKeySource, FileKeyWrap, GcpCredentials, GcpKmsConfig, GcpKmsWrap, KeySource, KeyWrap,
    KeyWraps, Keyring, OvhKmsAuth, OvhKmsConfig, OvhKmsWrap, S3KeySource, S3KeySourceConfig,
};
use seal_proto::MAX_BODY_CHUNK;
use seal_proto::v1::seal_server::SealServer;
use zeroize::Zeroizing;

use crate::callers::CallerMap;
use crate::config::{AuditSinkConfig, Config, SourceConfig, WrapConfig};
use crate::limits;
use crate::listen;
use crate::service::{Service, ServiceInfo, ServiceLimits};
use crate::sinks;

/// Where the service ended up listening.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Listening {
    /// A Unix socket.
    Unix(PathBuf),
    /// A TCP address.
    Tcp(SocketAddr),
}

/// How long one request to a key source in a bucket may take.
const KEY_SOURCE_TIMEOUT: Duration = Duration::from_secs(10);

/// A key source and the wrapping keys.
pub type KeyParts = (Arc<dyn KeySource>, KeyWraps);

/// Builds the key source and the wrapping keys.
///
/// # Errors
///
/// Returns a message naming what could not be loaded.
pub fn key_parts(config: &Config) -> Result<KeyParts, String> {
    // Twice what `rotate` allows, as the keyring reads: see `KeyringConfig::max_keys_read`.
    let max_keys = config.keys.max_keys_per_keyset.saturating_mul(2);
    let source: Arc<dyn KeySource> = match &config.keys.source {
        SourceConfig::Dir(path) => Arc::new(DirKeySource::new(path, max_keys)),
        SourceConfig::S3(s3) => {
            let ca_pem = match &s3.ca {
                Some(path) => Some(
                    std::fs::read_to_string(path)
                        .map_err(|_| format!("cannot read {}", path.display()))?,
                ),
                None => None,
            };
            Arc::new(
                S3KeySource::new(&S3KeySourceConfig {
                    endpoint: s3.endpoint.clone(),
                    region: s3.region.clone(),
                    bucket: s3.bucket.clone(),
                    prefix: s3.prefix.clone(),
                    credentials_file: s3.credentials_file.clone(),
                    profile: s3.profile.clone().unwrap_or_else(|| "default".to_owned()),
                    ca_pem,
                    timeout: KEY_SOURCE_TIMEOUT,
                    max_keys,
                })
                .map_err(|error| error.to_string())?,
            )
        }
    };
    Ok((source, key_wraps(config)?))
}

/// Builds the wrapping keys: the current one, and the older ones that only unwrap.
/// Connects to nothing.
///
/// # Errors
///
/// Returns a message naming what could not be loaded, or that a wrapping key is named
/// twice.
pub fn key_wraps(config: &Config) -> Result<KeyWraps, String> {
    let older = config
        .keys
        .unwrap_also
        .iter()
        .map(key_wrap)
        .collect::<Result<Vec<_>, _>>()?;
    KeyWraps::new(key_wrap(&config.keys.wrap)?, older)
        .map_err(|_| "keys.unwrap_also names a wrapping key twice, or names keys.wrap".to_owned())
}

/// How long one request to a KMS may take.
const KMS_TIMEOUT: Duration = Duration::from_secs(10);

/// Builds a wrapping key. Connects to nothing.
///
/// # Errors
///
/// Returns a message naming what could not be loaded.
pub fn key_wrap(config: &WrapConfig) -> Result<Arc<dyn KeyWrap>, String> {
    let read = |path: &PathBuf| {
        std::fs::read_to_string(path).map_err(|_| format!("cannot read {}", path.display()))
    };
    // A credential is read only from a file that no one else can.
    let read_private = |path: &PathBuf| {
        seal_keys::wrap::check_private(path)
            .map_err(|error| format!("{}: {error}", path.display()))?;
        read(path).map(Zeroizing::new)
    };
    Ok(match config {
        WrapConfig::File(path) => {
            Arc::new(FileKeyWrap::from_file(path).map_err(|error| error.to_string())?)
        }
        #[cfg(feature = "aws-kms")]
        WrapConfig::AwsKms(kms) => Arc::new(
            AwsKmsWrap::new(&AwsKmsConfig {
                key_arn: kms.key_arn.clone(),
                credentials: match &kms.credentials_file {
                    Some(path) => AwsCredentials::File {
                        path: path.clone(),
                        profile: kms.profile.clone(),
                    },
                    None => AwsCredentials::Found {
                        profile: kms.profile.clone(),
                    },
                },
                endpoint: kms.endpoint.clone(),
                ca_pem: kms.ca.as_ref().map(read).transpose()?,
                timeout: KMS_TIMEOUT,
            })
            .map_err(|error| error.to_string())?,
        ),
        #[cfg(not(feature = "aws-kms"))]
        WrapConfig::AwsKms(_) => {
            return Err("keys.wrap.aws_kms needs a seal built with the aws-kms feature".to_owned());
        }
        WrapConfig::GcpKms(kms) => Arc::new(
            GcpKmsWrap::new(&GcpKmsConfig {
                key_name: kms.key_name.clone(),
                credentials: match (&kms.credentials_file, &kms.token_file) {
                    (Some(path), None) => GcpCredentials::ServiceAccountFile(path.clone()),
                    (None, Some(path)) => GcpCredentials::TokenFile(path.clone()),
                    (None, None) => GcpCredentials::Metadata {
                        endpoint: None,
                        service_account: kms.service_account.clone(),
                    },
                    (Some(_), Some(_)) => {
                        return Err(
                            "keys.wrap.gcp_kms accepts at most one of credentials_file or token_file"
                                .to_owned(),
                        );
                    }
                },
                endpoint: kms.endpoint.clone(),
                ca_pem: kms.ca.as_ref().map(read).transpose()?,
                timeout: KMS_TIMEOUT,
            })
            .map_err(|error| error.to_string())?,
        ),
        WrapConfig::OvhKms(kms) => {
            let auth = match (&kms.cert, &kms.key, &kms.token_file) {
                (Some(cert), Some(key), None) => OvhKmsAuth::Certificate {
                    cert_pem: read(cert)?,
                    key_pem: read_private(key)?,
                },
                (None, None, Some(token)) => OvhKmsAuth::Token(read_private(token)?),
                _ => {
                    return Err(
                        "keys.wrap.ovh_kms needs either cert and key, or token_file".to_owned()
                    );
                }
            };
            Arc::new(
                OvhKmsWrap::new(&OvhKmsConfig {
                    endpoint: kms.endpoint.clone(),
                    okms_id: kms.okms_id.clone(),
                    key_id: kms.key_id.clone(),
                    auth,
                    ca_pem: kms.ca.as_ref().map(read).transpose()?,
                    timeout: KMS_TIMEOUT,
                })
                .map_err(|error| error.to_string())?,
            )
        }
    })
}

/// The broker's settings.
///
/// # Errors
///
/// Returns a message if a CA file cannot be read.
pub fn broker_config(config: &Config) -> Result<BrokerConfig, String> {
    let parse = |cidrs: &[String]| {
        cidrs
            .iter()
            .map(|cidr| cidr.parse().map_err(|_| format!("address range {cidr:?}")))
            .collect::<Result<Vec<_>, String>>()
    };
    let mut extra_roots = Vec::new();
    for path in &config.network.extra_ca_files {
        for certificate in CertificateDer::pem_file_iter(path)
            .map_err(|_| format!("cannot read {}", path.display()))?
        {
            extra_roots.push(certificate.map_err(|_| format!("{} is not PEM", path.display()))?);
        }
    }
    let limits = &config.limits;
    Ok(BrokerConfig {
        network: NetworkPolicy {
            deny_cidrs: parse(&config.network.deny_cidrs)?,
            allow_private_cidrs: parse(&config.network.allow_private_cidrs)?,
            private_rule_cidrs: parse(&config.network.private_rule_cidrs)?,
            honour_plaintext_postgres_rules: config.network.honour_plaintext_postgres_rules,
        },
        client: ClientConfig {
            max_upstream_connections: config.pools.max_upstream_connections,
            max_idle_per_host: config.pools.max_idle_per_host,
            idle_timeout: config.pools.idle_timeout.0,
            per_stream_buffer: u32::try_from(limits.per_stream_buffer.0).unwrap_or(u32::MAX),
            extra_roots,
            max_client_cert_identities: config.pools.max_client_cert_identities,
        },
        limits: Limits {
            max_concurrent_buffered: limits.max_concurrent_buffered,
            buffer_cap: limits.buffer_cap.0,
            idle_timeout: limits.idle_timeout.0,
            connect_timeout: limits.connect_timeout.0,
            first_byte_timeout: limits.first_byte_timeout.0,
            buffered_total_timeout: limits.buffered_total_timeout.0,
            max_stream_duration: limits.max_stream_duration.map(|interval| interval.0),
            pg_max_session: limits.pg_max_session.0,
            ssh_max_session: limits.ssh_max_session.0,
            ftps_max_session: limits.ftps_max_session.0,
            max_intake_lifetime: limits.max_intake_lifetime.0,
        },
    })
}

fn audit_sink(config: &Config) -> Result<Arc<dyn AuditSink>, String> {
    Ok(match &config.audit.sink {
        AuditSinkConfig::Stdout => Arc::new(sinks::Policy::new(
            sinks::StdoutSink,
            config.audit.on_failure,
        )),
        AuditSinkConfig::File(path) => Arc::new(sinks::Policy::new(
            sinks::FileSink::open(path)
                .map_err(|error| format!("cannot open {}: {error}", path.display()))?,
            config.audit.on_failure,
        )),
    })
}

/// Runs the service until `shutdown` completes. Calls `listening` once it accepts.
///
/// # Errors
///
/// Returns a message if anything cannot be set up, including a memory ceiling over
/// the budget.
pub async fn run(
    config: Config,
    listening: impl FnOnce(&Listening),
    shutdown: impl std::future::Future<Output = ()> + Send,
) -> Result<(), String> {
    let (ceiling, _) = limits::ceiling(&config);
    if ceiling > config.limits.memory_budget.0 {
        return Err(format!(
            "the memory ceiling, {ceiling} bytes, is over limits.memory_budget; run check-config"
        ));
    }
    let (source, wrap) = key_parts(&config)?;
    let keyring = Keyring::new(Arc::clone(&source), wrap, config.keyring())
        .map_err(|error| error.to_string())?;
    let audit = audit_sink(&config)?;
    let broker = Broker::new(
        broker_config(&config)?,
        Arc::new(keyring.clone()),
        Environment::production(Arc::clone(&audit)).map_err(|error| error.to_string())?,
    )
    .map_err(|error| error.to_string())?;
    let callers = Arc::new(CallerMap::new(&config.callers));
    let limits = &config.limits;
    let mode = if config.listen.unix.is_some() {
        "unix"
    } else {
        "mtls"
    };
    let service = Service::new(
        Arc::new(broker),
        keyring,
        Arc::clone(&callers),
        audit,
        ServiceLimits {
            max_concurrent_streams: limits.max_concurrent_streams,
            rate_per_caller: limits.rate_per_caller,
            rate_per_keyset: limits.rate_per_keyset,
            max_tracked_keysets: config.keys.max_tracked_keysets,
            head_timeout: limits.idle_timeout.0,
        },
        ServiceInfo {
            mode,
            buffer_cap: limits.buffer_cap.0,
        },
    );
    let max_message = usize::try_from(limits.max_head.0)
        .unwrap_or(usize::MAX)
        .max(2 * MAX_BODY_CHUNK);
    let server = SealServer::new(service)
        .max_decoding_message_size(max_message)
        .max_encoding_message_size(2 * MAX_BODY_CHUNK);
    let window = u32::try_from(limits.per_stream_buffer.0).unwrap_or(u32::MAX);
    let builder = tonic::transport::Server::builder()
        .initial_stream_window_size(window)
        .initial_connection_window_size(window.saturating_mul(4))
        .http2_keepalive_interval(Some(Duration::from_secs(30)));

    if let Some(address) = config.metrics.listen {
        let token = config
            .metrics
            .token_file
            .as_deref()
            .map(crate::health::read_token)
            .transpose()?;
        let local = crate::health::serve(address, Arc::clone(&source), token)
            .await
            .map_err(|_| format!("cannot listen for metrics on {address}"))?;
        tracing::info!(address = %local, "serving metrics and health");
    }

    // Once told to stop, seal takes no more requests and lets those under way finish,
    // but not for ever: a Postgres session may last hours, and a supervisor that
    // tires of waiting kills the process, which writes no audit record for anything
    // still running. Returning ends them instead, and each writes its record.
    let (stopping, mut stopped) = tokio::sync::watch::channel(false);
    let shutdown = async move {
        shutdown.await;
        let _ = stopping.send(true);
    };
    let grace = limits.shutdown_grace.0;
    let out_of_grace = async move {
        while !*stopped.borrow_and_update() {
            if stopped.changed().await.is_err() {
                return std::future::pending().await;
            }
        }
        tokio::time::sleep(grace).await;
        tracing::warn!("ending the requests still under way");
    };

    match (&config.listen.unix, config.listen.tcp, &config.listen.tls) {
        (Some(path), _, _) => {
            let incoming = listen::unix(path, callers, limits.max_caller_connections)
                .map_err(|error| format!("cannot listen on {}: {error}", path.display()))?;
            listening(&Listening::Unix(path.clone()));
            tracing::info!(mode, "seal is listening");
            let serving = builder
                .clone()
                .add_service(server)
                .serve_with_incoming_shutdown(incoming, shutdown);
            tokio::select! {
                served = serving => served.map_err(|_| "the server failed".to_owned()),
                () = out_of_grace => Ok(()),
            }
        }
        (None, Some(address), Some(files)) => {
            let tls = listen::ReloadingTls::load(&files.cert, &files.key, &files.client_ca)?;
            listen::spawn_reloader(&tls, config.listen.reload_interval.0);
            let (incoming, local) = listen::tcp(
                address,
                tls,
                callers,
                limits.max_caller_connections,
                limits.connect_timeout.0,
            )
            .await
            .map_err(|_| format!("cannot listen on {address}"))?;
            listening(&Listening::Tcp(local));
            tracing::info!(mode, "seal is listening");
            // A certificate is checked when a connection opens. Ending connections at
            // an age makes a caller show one again; requests under way finish first.
            let serving = builder
                .clone()
                .max_connection_age(config.listen.max_connection_age.0)
                .add_service(server)
                .serve_with_incoming_shutdown(incoming, shutdown);
            tokio::select! {
                served = serving => served.map_err(|_| "the server failed".to_owned()),
                () = out_of_grace => Ok(()),
            }
        }
        _ => Err("no listener is configured".to_owned()),
    }
}
