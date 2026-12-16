//! seal as a library, in this process. The application can read every credential;
//! the only gain is that plaintext stays inside seal's code, so it does not leak into
//! logs, errors or responses by accident.

use std::collections::BTreeMap;
use std::sync::Once;
use zeroize::Zeroizing;

use async_trait::async_trait;
use http_body_util::BodyExt;
use seal_broker::{Broker, BrokerError};
use seal_format::{Envelope, FieldName, KeysetId};
use seal_keys::Keyring;

use crate::AdmitRequest;
use crate::{
    ConnectRequest, ErrorCode, FtpDone, FtpEntry, FtpEntryKind, FtpOperation, FtpReply, FtpRequest,
    FtpStream, FtpTransfer, Info, Mode, PgStream, PresignRequest, PublicKeyInfo, SealClient,
    SealError, SendRequest, SendResponse, SshChannel, SshConnectRequest, SshExec, SshExecRequest,
    SshExit, SshExitFuture, SshStream, StopGuard, VerifyRequest, WrappedKey,
};

/// seal in this process.
pub struct InProcessClient {
    broker: Broker,
    keyring: Option<Keyring>,
    buffer_cap: u64,
}

/// Wraps a broker. Logs once, at `warn`, that credentials are readable by this process.
#[must_use]
pub fn in_process(broker: Broker, keyring: Option<Keyring>, buffer_cap: u64) -> InProcessClient {
    static WARNED: Once = Once::new();
    WARNED.call_once(|| {
        tracing::warn!("credentials are readable by this process (seal in-process mode)");
    });
    InProcessClient {
        broker,
        keyring,
        buffer_cap,
    }
}

fn from_broker(error: &BrokerError) -> SealError {
    SealError::new(
        ErrorCode::from_name(error.code().as_str()).unwrap_or(ErrorCode::Internal),
        error.detail(),
    )
}

fn from_keys(error: seal_keys::KeyError) -> SealError {
    let code = match error {
        seal_keys::KeyError::UnknownKeyset => ErrorCode::KeysetUnknown,
        seal_keys::KeyError::AlreadyExists
        | seal_keys::KeyError::TooManyKeys
        | seal_keys::KeyError::Unsupported => ErrorCode::Conflict,
        seal_keys::KeyError::Invalid(_) => ErrorCode::BadRequest,
        _ => ErrorCode::KeysUnavailable,
    };
    SealError::new(code, error.to_string())
}

impl InProcessClient {
    fn keyring(&self) -> Result<&Keyring, SealError> {
        self.keyring
            .as_ref()
            .ok_or_else(|| SealError::new(ErrorCode::CallerDenied, "this client has no keyring"))
    }
}

#[async_trait]
impl SealClient for InProcessClient {
    fn mode(&self) -> Mode {
        Mode::InProcess
    }

    async fn send(&self, request: SendRequest) -> Result<SendResponse, SealError> {
        let SendRequest {
            keyset,
            item,
            sealed,
            plain,
            request,
        } = request;
        let (parts, body) = request.into_parts();
        let response = self
            .broker
            .send(seal_broker::SendRequest {
                caller: "in-process".to_owned(),
                keyset,
                item,
                sealed: sealed
                    .into_iter()
                    .map(|(name, value)| {
                        let presented = seal_broker::Presented {
                            envelope: value.envelope,
                            item: value.item,
                        };
                        (name, presented)
                    })
                    .collect(),
                plain,
                method: parts.method,
                url: parts.uri.to_string(),
                headers: parts.headers,
                body: body
                    .map_err(|_| {
                        BrokerError::new(
                            seal_broker::ErrorCode::BadRequest,
                            "the caller's body failed",
                        )
                    })
                    .boxed_unsync(),
            })
            .await
            .map_err(|error| from_broker(&error))?;
        let mut builder = http::Response::builder().status(response.status);
        if let Some(headers) = builder.headers_mut() {
            *headers = response.headers;
        }
        let body = response
            .body
            .map_err(|error| from_broker(&error))
            .boxed_unsync();
        Ok(SendResponse {
            response: builder.body(body).map_err(|_| {
                SealError::new(ErrorCode::Internal, "the response could not be formed")
            })?,
            sealed_fields: response.sealed_fields,
            claims: response.claims,
        })
    }

    async fn presign(&self, request: PresignRequest) -> Result<Zeroizing<String>, SealError> {
        self.broker
            .presign(seal_broker::PresignRequest {
                caller: "in-process".to_owned(),
                keyset: request.keyset,
                item: request.item,
                sealed: request
                    .sealed
                    .into_iter()
                    .map(|(name, value)| {
                        let presented = seal_broker::Presented {
                            envelope: value.envelope,
                            item: value.item,
                        };
                        (name, presented)
                    })
                    .collect(),
                plain: request.plain,
                method: request.method,
                url: request.url,
                expires_s: request.expires_s,
            })
            .await
            .map_err(|error| from_broker(&error))
    }

    async fn admit(
        &self,
        request: AdmitRequest,
    ) -> Result<BTreeMap<FieldName, Envelope>, SealError> {
        self.broker
            .admit(seal_broker::AdmitRequest {
                caller: "in-process".to_owned(),
                keyset: request.keyset,
                item: request.item,
                envelope: request.envelope,
                outputs: request
                    .outputs
                    .into_iter()
                    .map(|(field, output)| {
                        let output = seal_broker::AdmitOutput {
                            policy: output.policy,
                            optional: output.optional,
                        };
                        (field, output)
                    })
                    .collect(),
            })
            .await
            .map_err(|error| from_broker(&error))
    }

    async fn verify(&self, request: VerifyRequest) -> Result<bool, SealError> {
        self.broker
            .verify(seal_broker::VerifyRequest {
                caller: "in-process".to_owned(),
                keyset: request.keyset,
                item: request.item,
                field: request.field,
                value: seal_broker::Presented {
                    envelope: request.value.envelope,
                    item: request.value.item,
                },
                message: seal_broker::body::full_body(request.message),
                mac: request.mac,
            })
            .await
            .map_err(|error| from_broker(&error))
    }

    async fn connect_pg(&self, request: ConnectRequest) -> Result<PgStream, SealError> {
        let session = self
            .broker
            .open_session(seal_broker::ConnectRequest {
                caller: "in-process".to_owned(),
                keyset: request.keyset,
                item: request.item,
                sealed: presented(request.sealed),
                plain: request.plain,
                host: request.host,
                port: request.port,
            })
            .await
            .map_err(|error| from_broker(&error))?;
        let (application, seal_end) = tokio::io::duplex(crate::SESSION_BUFFER);
        tokio::spawn(async move {
            // A failure has been told to the application as a Postgres error, and
            // audited.
            let _ = session.run(seal_end).await;
        });
        Ok(PgStream::new(application))
    }

    async fn connect_ssh(&self, request: SshConnectRequest) -> Result<SshStream, SealError> {
        let channel = match request.channel {
            SshChannel::Sftp => seal_broker::ssh::session::SshChannel::Sftp,
        };
        let mut session = self
            .broker
            .open_ssh_session(seal_broker::SshConnectRequest {
                caller: "in-process".to_owned(),
                keyset: request.keyset,
                item: request.item,
                sealed: presented(request.sealed),
                plain: request.plain,
                host: request.host,
                port: request.port,
                channel,
            })
            .await
            .map_err(|error| from_broker(&error))?;
        // As over gRPC, the stream is handed on only once the channel is open, so that
        // a refusal comes back with its code.
        let opened = session.opened();
        let (failed, early) = tokio::sync::oneshot::channel::<BrokerError>();
        let (application, seal_end) = tokio::io::duplex(crate::SESSION_BUFFER);
        tokio::spawn(async move {
            // Audited, however it ends.
            if let Err(error) = session.run(seal_end).await {
                let _ = failed.send(error);
            }
        });
        if opened.await.is_ok() {
            return Ok(SshStream::new(application));
        }
        Err(match early.await {
            Ok(error) => from_broker(&error),
            Err(_) => SealError::new(ErrorCode::Internal, "the session ended before it opened"),
        })
    }

    async fn ssh_exec(&self, request: SshExecRequest) -> Result<SshExec, SealError> {
        let mut session = self
            .broker
            .open_ssh_session(seal_broker::SshConnectRequest {
                caller: "in-process".to_owned(),
                keyset: request.keyset,
                item: request.item,
                sealed: presented(request.sealed),
                plain: request.plain,
                host: request.host,
                port: request.port,
                channel: seal_broker::ssh::session::SshChannel::Exec(request.command),
            })
            .await
            .map_err(|error| from_broker(&error))?;
        let opened = session.opened();
        let (application, seal_end) = tokio::io::duplex(crate::SESSION_BUFFER);
        let (stderr, seal_stderr) = tokio::io::duplex(crate::SESSION_BUFFER);
        // Dropped with the last part of the SshExec: the command is then stopped.
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let (exited, exit) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let ended = session
                .run_exec(seal_end, seal_stderr, async move {
                    let _ = stopped.await;
                })
                .await
                .map(|exit| match exit {
                    seal_broker::ssh::session::SshExit::Status(status) => SshExit::Status(status),
                    seal_broker::ssh::session::SshExit::Signal(signal) => SshExit::Signal(signal),
                })
                .map_err(|error| from_broker(&error));
            let _ = exited.send(ended);
        });
        let guard = StopGuard::new(move || drop(stop));
        let mut exit = SshExitFuture::new(exit, std::sync::Arc::clone(&guard));
        // As over gRPC, the command is handed on only once the server has taken it.
        if opened.await.is_ok() {
            return Ok(SshExec {
                stdout: SshStream::guarded(application, std::sync::Arc::clone(&guard)),
                stderr: SshStream::guarded(stderr, guard),
                exit,
            });
        }
        match (&mut exit).await {
            Err(error) => Err(error),
            Ok(_) => Err(SealError::new(
                ErrorCode::Internal,
                "the command ended before it started",
            )),
        }
    }

    async fn ftp(&self, request: FtpRequest) -> Result<FtpReply, SealError> {
        let operation = broker_operation(request.operation);
        let transfer = operation.transfers();
        let upload = matches!(operation, seal_broker::ftps::session::FtpOperation::Put(_));
        let mut session = self
            .broker
            .open_ftp_session(seal_broker::FtpRequest {
                caller: "in-process".to_owned(),
                keyset: request.keyset,
                item: request.item,
                sealed: presented(request.sealed),
                plain: request.plain,
                host: request.host,
                port: request.port,
                operation,
            })
            .await
            .map_err(|error| from_broker(&error))?;
        let opened = session.opened();
        let (application, seal_end) = tokio::io::duplex(crate::SESSION_BUFFER);
        // Taken by whichever comes first: the stream dropped unfinished, or everything
        // dropped. Either stops the session.
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let stop = std::sync::Arc::new(std::sync::Mutex::new(Some(stop)));
        let (ended, end) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let outcome = session
                .run(seal_end, async move {
                    let _ = stopped.await;
                })
                .await
                .map_err(|error| from_broker(&error));
            let _ = ended.send(outcome);
        });
        let stopper = move || {
            if let Some(stop) = stop.lock().ok().and_then(|mut stop| stop.take()) {
                let _ = stop.send(());
            }
        };
        if !transfer {
            // The application has nothing to drop until this returns.
            let outcome = end.await.unwrap_or_else(|_| {
                Err(SealError::new(
                    ErrorCode::Internal,
                    "the session ended unanswered",
                ))
            })?;
            drop(application);
            drop(stopper);
            return Ok(match outcome {
                seal_broker::ftps::session::FtpOutcome::Done => FtpReply::Done,
                seal_broker::ftps::session::FtpOutcome::Listing(entries) => {
                    FtpReply::Listing(entries.into_iter().map(client_entry).collect())
                }
            });
        }
        let (completed, done) = tokio::sync::oneshot::channel();
        let guard = StopGuard::new(stopper.clone());
        let mut done = FtpDone::new(done, std::sync::Arc::clone(&guard));
        tokio::spawn(async move {
            let outcome = end.await.unwrap_or_else(|_| {
                Err(SealError::new(
                    ErrorCode::Internal,
                    "the session ended unanswered",
                ))
            });
            let _ = completed.send(outcome.map(|_| ()));
        });
        // As over gRPC, a transfer is handed on only once the server has taken it.
        if opened.await.is_ok() {
            let abandon: Option<Box<dyn FnOnce() + Send + Sync>> = if upload {
                Some(Box::new(stopper))
            } else {
                None
            };
            return Ok(FtpReply::Transfer(FtpTransfer {
                stream: FtpStream::new(application, abandon, guard),
                done,
            }));
        }
        match (&mut done).await {
            Err(error) => Err(error),
            Ok(()) => Err(SealError::new(
                ErrorCode::Internal,
                "the transfer ended before it started",
            )),
        }
    }

    async fn info(&self) -> Result<Info, SealError> {
        Ok(Info {
            mode: Mode::InProcess.as_str().to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            buffer_cap: self.buffer_cap,
        })
    }

    async fn generate_keyset(&self, keyset: &KeysetId) -> Result<WrappedKey, SealError> {
        self.keyring()?
            .generate(keyset)
            .await
            .map(convert)
            .map_err(from_keys)
    }

    async fn rotate(&self, keyset: &KeysetId) -> Result<WrappedKey, SealError> {
        self.keyring()?
            .rotate(keyset)
            .await
            .map(convert)
            .map_err(from_keys)
    }

    async fn public_keys(&self, keyset: &KeysetId) -> Result<Vec<PublicKeyInfo>, SealError> {
        let keys = self
            .keyring()?
            .public_keys(keyset)
            .await
            .map_err(from_keys)?;
        Ok(keys
            .into_iter()
            .map(|key| PublicKeyInfo {
                kid: key.kid.to_string(),
                public: key.public.to_base64url(),
                created: key.created,
            })
            .collect())
    }

    async fn destroy_keyset(&self, keyset: &KeysetId) -> Result<(), SealError> {
        self.keyring()?.destroy(keyset).await.map_err(from_keys)
    }
}

fn convert(key: seal_keys::WrappedKey) -> WrappedKey {
    WrappedKey {
        keyset: key.keyset.to_string(),
        kid: key.kid.to_string(),
        public: key.public,
        created: key.created,
        wrap_id: key.wrap_id,
        wrapped: key.wrapped,
    }
}

/// The values of a request, as the broker takes them.
fn presented(
    sealed: BTreeMap<FieldName, crate::SealedValue>,
) -> BTreeMap<FieldName, seal_broker::Presented> {
    sealed
        .into_iter()
        .map(|(name, value)| {
            let presented = seal_broker::Presented {
                envelope: value.envelope,
                item: value.item,
            };
            (name, presented)
        })
        .collect()
}

fn broker_operation(operation: FtpOperation) -> seal_broker::ftps::session::FtpOperation {
    use seal_broker::ftps::session::FtpOperation as Broker;
    match operation {
        FtpOperation::List(path) => Broker::List(path),
        FtpOperation::Get(path) => Broker::Get(path),
        FtpOperation::Put(path) => Broker::Put(path),
        FtpOperation::Delete(path) => Broker::Delete(path),
        FtpOperation::Rename { from, to } => Broker::Rename { from, to },
        FtpOperation::Mkdir(path) => Broker::Mkdir(path),
        FtpOperation::Rmdir(path) => Broker::Rmdir(path),
    }
}

fn client_entry(entry: seal_broker::ftps::listing::FtpEntry) -> FtpEntry {
    use seal_broker::ftps::listing::FtpEntryKind as Broker;
    FtpEntry {
        name: entry.name,
        kind: match entry.kind {
            Broker::File => FtpEntryKind::File,
            Broker::Directory => FtpEntryKind::Directory,
            Broker::Link => FtpEntryKind::Link,
            Broker::Other => FtpEntryKind::Other,
        },
        size: entry.size,
        modified: entry.modified,
    }
}
