//! The gRPC service. Bodies are passed on chunk by chunk, and the response is read from
//! the broker only as the caller reads it, so backpressure carries end to end.

use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_util::{Stream, stream};
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use http_body::Frame;
use http_body_util::{BodyExt, StreamBody};
use seal_broker::audit::{AuditRecord, AuditSink, Outcome};
use seal_broker::client::RequestBody;
use seal_broker::ftps::listing::{FtpEntry, FtpEntryKind};
use seal_broker::ftps::session::{FtpOperation, FtpOutcome, FtpSession};
use seal_broker::ssh::session::{SshChannel, SshExit, SshSession};
use seal_broker::{
    AdmitOutput, Broker, BrokerError, ConnectRequest, ErrorCode, FtpRequest, Presented,
    SendRequest, SshConnectRequest, VerifyRequest,
};
use seal_format::{Envelope, FieldName, ItemId, KeysetId, Policy};
use seal_keys::{KeyError, Keyring};
use seal_proto::v1::seal_server::Seal;
use seal_proto::v1::{AdmitReply, AdmitRequest, PresignReply, PresignRequest};
use seal_proto::v1::{
    ConnectIn, ConnectOut, ConnectSshIn, ConnectSshOut, Empty, Header, InfoReply, KeysetRequest,
    PublicKey, PublicKeysReply, ResponseHead, SendHead, SendIn, SendOut, Trailer, VerifyIn,
    VerifyReply, WrappedKeyReply, connect_in, connect_out, connect_ssh_in, connect_ssh_out,
    send_in, send_out, ssh_exit, verify_in,
};
use seal_proto::v1::{FtpDone, FtpEntries, FtpIn, FtpOut, ftp_in, ftp_out};
use seal_proto::{ERROR_CODE_METADATA, MAX_BODY_CHUNK};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tonic::{Request, Response, Status, Streaming};

use crate::callers::{Caller, CallerMap, Identity};
use crate::config::{Operation, Rate};
use crate::limits::RateLimiter;

/// What the service reports in `Info`.
#[derive(Clone, Debug)]
pub struct ServiceInfo {
    /// `unix` or `mtls`.
    pub mode: &'static str,
    /// The largest capped buffer.
    pub buffer_cap: u64,
}

/// The service's parts.
pub struct Service {
    broker: Arc<Broker>,
    keyring: Keyring,
    callers: Arc<CallerMap>,
    audit: Arc<dyn AuditSink>,
    streams: Arc<Semaphore>,
    per_caller: RateLimiter<String>,
    per_keyset: RateLimiter<KeysetId>,
    head_timeout: Duration,
    info: ServiceInfo,
}

/// The rates and concurrency the service enforces.
#[derive(Clone, Copy, Debug)]
pub struct ServiceLimits {
    /// The most `send` streams at once.
    pub max_concurrent_streams: usize,
    /// Requests per caller.
    pub rate_per_caller: Rate,
    /// Requests per keyset.
    pub rate_per_keyset: Rate,
    /// How many keysets' rate buckets to keep.
    pub max_tracked_keysets: usize,
    /// How long a stream may take to send its first message, and how long a caller
    /// may leave a piece of a response untaken.
    pub head_timeout: Duration,
}

impl Service {
    /// Assembles the service.
    #[must_use]
    pub fn new(
        broker: Arc<Broker>,
        keyring: Keyring,
        callers: Arc<CallerMap>,
        audit: Arc<dyn AuditSink>,
        limits: ServiceLimits,
        info: ServiceInfo,
    ) -> Self {
        Self {
            broker,
            keyring,
            callers: Arc::clone(&callers),
            audit,
            streams: Arc::new(Semaphore::new(limits.max_concurrent_streams)),
            per_caller: RateLimiter::new(limits.rate_per_caller, 4096),
            per_keyset: RateLimiter::new(limits.rate_per_keyset, limits.max_tracked_keysets),
            head_timeout: limits.head_timeout,
            info,
        }
    }

    /// A stream's first message, which must come within the idle timeout. A stream
    /// holds one of the service's places from when it opens, so one that sends nothing
    /// would otherwise keep it for as long as its connection lasts.
    async fn first<T>(&self, inbound: &mut Streaming<T>) -> Result<Option<T>, Status> {
        tokio::time::timeout(self.head_timeout, inbound.message())
            .await
            .map_err(|_| {
                refusal(
                    ErrorCode::UpstreamTimeout,
                    "the stream's first message did not arrive in time",
                )
            })?
    }

    fn caller<T>(&self, request: &Request<T>) -> Result<Caller, Status> {
        request
            .extensions()
            .get::<Identity>()
            .and_then(|identity| self.callers.get(identity))
            .cloned()
            .ok_or_else(|| refusal(ErrorCode::CallerDenied, "the caller is not known"))
    }

    /// Refuses a caller an operation its configuration does not list, whatever the
    /// keyset, with an audit record.
    fn allowed(
        &self,
        operation: Operation,
        caller: &Caller,
        keyset: &KeysetId,
    ) -> Result<(), Status> {
        if caller.may(operation) {
            return Ok(());
        }
        Err(self.denied(
            operation.as_str(),
            caller,
            keyset.as_str(),
            "the caller may not make this call",
        ))
    }

    /// A value counts against the rate of the keyset it was sealed to, as well as the
    /// request's. A caller names the request's keyset, and for a shared value could name
    /// a new one each time, so that alone would bound nothing: guesses at a token that
    /// is checked with `verify` least of all.
    fn charge_value_keysets<'a>(
        &self,
        keyset: &KeysetId,
        values: impl Iterator<Item = &'a KeysetId>,
    ) -> Result<(), Status> {
        let mut charged = std::collections::BTreeSet::new();
        for value in values {
            if value != keyset && charged.insert(value) && !self.per_keyset.allow(value) {
                return Err(refusal(ErrorCode::LimitExceeded, "over the keyset's rate"));
            }
        }
        Ok(())
    }

    /// The caller, if it may make administrative calls. One that may not is refused
    /// with an audit record, within its rate, so that it cannot fill the log.
    fn admin(&self, op: &'static str, request: &Request<KeysetRequest>) -> Result<Caller, Status> {
        let caller = self.caller(request)?;
        // Within its rate whether or not it may: an administrative call costs the key
        // source and the KMS a request each.
        if !self.per_caller.allow(&caller.name) {
            return Err(refusal(ErrorCode::LimitExceeded, "over the caller's rate"));
        }
        self.audit_ready()?;
        let keyset = KeysetId::new(request.get_ref().keyset.clone()).ok();
        // A name that is no keyset's is refused as malformed by the call itself.
        let allowed = keyset
            .as_ref()
            .map_or(caller.admin, |keyset| caller.may_administer(keyset));
        if allowed {
            return Ok(caller);
        }
        // Only a keyset that is an identifier goes in the record.
        let keyset = keyset.map(|keyset| keyset.to_string()).unwrap_or_default();
        let reason = if caller.admin {
            "this caller does not administer this keyset"
        } else {
            "administrative calls need an admin caller"
        };
        Err(self.denied(op, &caller, &keyset, reason))
    }

    /// The caller, if it may read a keyset's public keys: one that may use the keyset,
    /// which needs them to have a secret sealed to it, or that administers it. A public
    /// key is not secret, but which keysets exist is not for every caller to learn.
    fn reader(&self, request: &Request<KeysetRequest>) -> Result<Caller, Status> {
        let caller = self.caller(request)?;
        if !self.per_caller.allow(&caller.name) {
            return Err(refusal(ErrorCode::LimitExceeded, "over the caller's rate"));
        }
        self.audit_ready()?;
        let keyset = KeysetId::new(request.get_ref().keyset.clone()).ok();
        // A name that is no keyset's is refused as malformed by the call itself.
        let allowed = keyset.as_ref().map_or(caller.admin, |keyset| {
            caller.may_use(keyset) || caller.may_administer(keyset)
        });
        if allowed {
            return Ok(caller);
        }
        let keyset = keyset.map(|keyset| keyset.to_string()).unwrap_or_default();
        Err(self.denied(
            "public_keys",
            &caller,
            &keyset,
            "the caller may neither use nor administer this keyset",
        ))
    }

    /// Refuses while the audit sink cannot write, before a key is made or destroyed:
    /// an administrative call is recorded once it is done, and destroying a keyset
    /// cannot be undone for want of its record.
    fn audit_ready(&self) -> Result<(), Status> {
        self.audit
            .ready()
            .map_err(|_| refusal(ErrorCode::Internal, "the audit log cannot be written"))
    }

    /// Refuses a caller something it is not allowed, and leaves an audit record: what
    /// a compromised application tried is what an operator looks for afterwards.
    /// Rate limits are not recorded, and they bound how many of these there can be.
    fn denied(
        &self,
        op: &'static str,
        caller: &Caller,
        keyset: &str,
        detail: &'static str,
    ) -> Status {
        match self.audit_admin(op, caller, keyset, Some(ErrorCode::CallerDenied)) {
            Ok(()) => refusal(ErrorCode::CallerDenied, detail),
            Err(status) => status,
        }
    }

    fn audit_admin(
        &self,
        op: &'static str,
        caller: &Caller,
        keyset: &str,
        error: Option<ErrorCode>,
    ) -> Result<(), Status> {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        let record = AuditRecord {
            ts,
            op,
            caller: caller.name.clone(),
            keyset: keyset.to_owned(),
            item: String::new(),
            fields: Vec::new(),
            shared: Vec::new(),
            rules: Vec::new(),
            method: String::new(),
            host: None,
            path: None,
            status: None,
            bytes_in: 0,
            bytes_out: 0,
            ms: 0,
            outcome: if error.is_some() {
                Outcome::Refused
            } else {
                Outcome::Ok
            },
            code: error.map(ErrorCode::as_str),
            pg_auth: None,
            verified: None,
            expires_s: None,
            policies: Vec::new(),
            command: None,
            exit_status: None,
            exit_signal: None,
            to: None,
            encrypt_scheme: None,
            key_id: None,
        };
        self.audit
            .record(&record)
            .map_err(|_| refusal(ErrorCode::Internal, "could not write the audit record"))
    }

    /// Deletes a keyset's keys, for a caller that may destroy keysets and may use this
    /// one. Every attempt leaves an audit record.
    async fn destroy(&self, request: Request<KeysetRequest>) -> Result<Response<Empty>, Status> {
        let caller = self.caller(&request)?;
        // Within its rate whether or not it may: destroying a keyset costs the key
        // source a request and writes an audit record.
        if !self.per_caller.allow(&caller.name) {
            return Err(refusal(ErrorCode::LimitExceeded, "over the caller's rate"));
        }
        self.audit_ready()?;
        let name = request.into_inner().keyset;
        let keyset = KeysetId::new(name.clone()).ok();
        let allowed =
            caller.destroy_keysets && keyset.as_ref().is_none_or(|keyset| caller.may_use(keyset));
        if !allowed {
            // Only a keyset that is an identifier goes in the record.
            let recorded = keyset.map(|keyset| keyset.to_string()).unwrap_or_default();
            return Err(self.denied(
                "destroy_keyset",
                &caller,
                &recorded,
                "the caller may not destroy this keyset",
            ));
        }
        let keyset = keyset.ok_or_else(|| bad("the keyset is not valid"))?;
        let result = self.keyring.destroy(&keyset).await;
        self.audit_admin(
            "destroy_keyset",
            &caller,
            &name,
            result.as_ref().err().map(|error| key_code(*error)),
        )?;
        result.map_err(key_status)?;
        Ok(Response::new(Empty {}))
    }

    async fn keyset_operation(
        &self,
        op: &'static str,
        request: Request<KeysetRequest>,
    ) -> Result<Response<WrappedKeyReply>, Status> {
        let caller = self.admin(op, &request)?;
        let name = request.into_inner().keyset;
        let keyset = KeysetId::new(name.clone())
            .map_err(|_| refusal(ErrorCode::BadRequest, "the keyset is not valid"))?;
        let result = match op {
            "generate" => self.keyring.generate(&keyset).await,
            _ => self.keyring.rotate(&keyset).await,
        };
        self.audit_admin(
            op,
            &caller,
            &name,
            result.as_ref().err().map(|error| key_code(*error)),
        )?;
        let key = result.map_err(key_status)?;
        Ok(Response::new(WrappedKeyReply {
            keyset: key.keyset.to_string(),
            kid: key.kid.to_string(),
            public: key.public,
            created: key.created,
            wrap_id: key.wrap_id,
            wrapped: key.wrapped,
        }))
    }
}

/// A refusal before a response head: a gRPC status, with the code in metadata.
#[must_use]
pub fn refusal(code: ErrorCode, detail: &str) -> Status {
    let grpc = match code {
        ErrorCode::CallerDenied => tonic::Code::PermissionDenied,
        ErrorCode::BadRequest => tonic::Code::InvalidArgument,
        ErrorCode::KeysetUnknown => tonic::Code::NotFound,
        ErrorCode::KeysUnavailable
        | ErrorCode::UpstreamConnect
        | ErrorCode::UpstreamTls
        | ErrorCode::UpstreamReset => tonic::Code::Unavailable,
        ErrorCode::UpstreamTimeout => tonic::Code::DeadlineExceeded,
        ErrorCode::BodyTooLarge | ErrorCode::ResponseTooLarge | ErrorCode::LimitExceeded => {
            tonic::Code::ResourceExhausted
        }
        ErrorCode::Internal => tonic::Code::Internal,
        _ => tonic::Code::FailedPrecondition,
    };
    let mut status = Status::new(grpc, detail.to_owned());
    if let Ok(value) = code.as_str().parse() {
        status.metadata_mut().insert(ERROR_CODE_METADATA, value);
    }
    status
}

fn broker_status(error: &BrokerError) -> Status {
    refusal(error.code(), error.detail())
}

fn key_code(error: KeyError) -> ErrorCode {
    match error {
        KeyError::UnknownKeyset => ErrorCode::KeysetUnknown,
        // A key source that cannot delete: the deployment's, not the moment's.
        KeyError::AlreadyExists | KeyError::TooManyKeys | KeyError::Unsupported => {
            ErrorCode::Conflict
        }
        KeyError::Invalid(_) => ErrorCode::BadRequest,
        _ => ErrorCode::KeysUnavailable,
    }
}

fn key_status(error: KeyError) -> Status {
    refusal(key_code(error), &error.to_string())
}

fn bad(detail: &'static str) -> Status {
    refusal(ErrorCode::BadRequest, detail)
}

/// What a message after the head is, in a stream that carries a body.
enum Part {
    Chunk(Vec<u8>),
    End,
    Other,
}

/// The caller's body, from the messages that follow the head.
fn request_body(inbound: Streaming<SendIn>) -> RequestBody {
    body_of(inbound, |message| match message.f {
        Some(send_in::F::Body(chunk)) => Part::Chunk(chunk),
        Some(send_in::F::End(_)) => Part::End,
        _ => Part::Other,
    })
}

/// The message to verify, from the messages that follow the head.
fn message_body(inbound: Streaming<VerifyIn>) -> RequestBody {
    body_of(inbound, |message| match message.f {
        Some(verify_in::F::Message(chunk)) => Part::Chunk(chunk),
        Some(verify_in::F::End(_)) => Part::End,
        _ => Part::Other,
    })
}

fn body_of<M: Send + 'static>(inbound: Streaming<M>, part: fn(M) -> Part) -> RequestBody {
    let frames = stream::unfold((inbound, false), move |(mut inbound, done)| async move {
        if done {
            return None;
        }
        let item = match inbound.message().await.map(|message| message.map(part)) {
            Ok(Some(Part::Chunk(chunk))) => {
                if chunk.len() > MAX_BODY_CHUNK {
                    Err(BrokerError::new(
                        ErrorCode::BadRequest,
                        "a body chunk is too large",
                    ))
                } else {
                    Ok(Frame::data(Bytes::from(chunk)))
                }
            }
            Ok(Some(Part::End)) => return None,
            Ok(Some(Part::Other)) => Err(BrokerError::new(
                ErrorCode::BadRequest,
                "a head after the body started",
            )),
            // A stream that stops without `end` was cut off, so the body is incomplete.
            Ok(None) | Err(_) => Err(BrokerError::new(
                ErrorCode::BadRequest,
                "the caller's body ended early",
            )),
        };
        let stop = item.is_err();
        Some((item, (inbound, stop)))
    });
    StreamBody::new(frames).boxed_unsync()
}

fn header_map(headers: Vec<Header>) -> Result<HeaderMap, Status> {
    let mut map = HeaderMap::with_capacity(headers.len());
    for header in headers {
        let name = HeaderName::from_bytes(header.name.as_bytes())
            .map_err(|_| bad("a header name is not valid"))?;
        let value = HeaderValue::from_bytes(&header.value)
            .map_err(|_| bad("a header value is not valid"))?;
        map.append(name, value);
    }
    Ok(map)
}

fn named<T>(
    entries: std::collections::HashMap<String, String>,
    convert: impl Fn(String) -> Result<T, Status>,
) -> Result<BTreeMap<FieldName, T>, Status> {
    entries
        .into_iter()
        .map(|(name, value)| {
            let name = FieldName::new(name).map_err(|_| bad("a field name is not valid"))?;
            Ok((name, convert(value)?))
        })
        .collect()
}

/// A `SendHead`, checked: everything a request needs but its body.
#[derive(Debug)]
pub struct ParsedHead {
    /// The keyset.
    pub keyset: KeysetId,
    /// The item.
    pub item: ItemId,
    /// The sealed values.
    pub sealed: BTreeMap<FieldName, Presented>,
    /// The plain fields.
    pub plain: BTreeMap<FieldName, String>,
    /// The method.
    pub method: Method,
    /// The URL, as sent; the broker parses it.
    pub url: String,
    /// The headers.
    pub headers: HeaderMap,
}

/// Checks a `SendHead` from a caller, who may send anything.
///
/// # Errors
///
/// A `BAD_REQUEST` status for anything malformed.
pub fn parse_send_head(head: SendHead) -> Result<ParsedHead, Status> {
    Ok(ParsedHead {
        keyset: KeysetId::new(head.keyset).map_err(|_| bad("the keyset is not valid"))?,
        item: ItemId::new(head.item).map_err(|_| bad("the item is not valid"))?,
        sealed: presented(head.sealed, head.items)?,
        plain: named(head.plain, Ok)?,
        method: Method::from_bytes(head.method.as_bytes())
            .map_err(|_| bad("the method is not valid"))?,
        url: head.url,
        headers: header_map(head.headers)?,
    })
}

/// The sealed values, each with its own item if the head names one.
fn presented(
    sealed: std::collections::HashMap<String, String>,
    mut items: std::collections::HashMap<String, String>,
) -> Result<BTreeMap<FieldName, Presented>, Status> {
    let values = named(sealed, |json| {
        Envelope::from_json(json.as_bytes()).map_err(|_| bad("an envelope is not valid"))
    })?;
    let presented = values
        .into_iter()
        .map(|(name, envelope)| {
            let item = items
                .remove(name.as_str())
                .map(|item| ItemId::new(item).map_err(|_| bad("an item is not valid")))
                .transpose()?;
            Ok((name, Presented { envelope, item }))
        })
        .collect::<Result<_, Status>>()?;
    if !items.is_empty() {
        return Err(bad("an item names no sealed value"));
    }
    Ok(presented)
}

type SendStream = Pin<Box<dyn Stream<Item = Result<SendOut, Status>> + Send>>;
type ConnectStream = Pin<Box<dyn Stream<Item = Result<ConnectOut, Status>> + Send>>;
type ConnectSshStream = Pin<Box<dyn Stream<Item = Result<ConnectSshOut, Status>> + Send>>;
type FtpStream = Pin<Box<dyn Stream<Item = Result<FtpOut, Status>> + Send>>;

/// The most entries one `FtpEntries` message carries.
const ENTRIES_PER_MESSAGE: usize = 1000;

/// A response as the stream's messages: the head, the body in pieces, and a trailer if
/// the body fails.
///
/// The body is read by a task of its own, not when the caller takes a message. Its
/// deadlines are checked only as it is read, and its audit record is written only
/// when it ends, so a caller that stopped taking messages would otherwise hold the
/// stream, and keep the record of a request the provider has already had from being
/// written, for as long as it liked. A message the caller does not take within
/// `stall` ends the stream, and the record with it.
fn response_stream(
    response: seal_broker::SendResponse,
    permit: OwnedSemaphorePermit,
    stall: Duration,
) -> SendStream {
    let head = SendOut {
        f: Some(send_out::F::Head(ResponseHead {
            status: u32::from(response.status.as_u16()),
            headers: response
                .headers
                .iter()
                .map(|(name, value)| Header {
                    name: name.as_str().to_owned(),
                    value: value.as_bytes().to_vec(),
                })
                .collect(),
            sealed_fields: response
                .sealed_fields
                .iter()
                .filter_map(|(name, envelope)| Some((name.to_string(), envelope.to_json().ok()?)))
                .collect(),
            claims: response
                .claims
                .iter()
                .map(|(name, claims)| (name.to_string(), claims.clone()))
                .collect(),
        })),
    };
    let (sender, receiver) = tokio::sync::mpsc::channel::<Result<SendOut, Status>>(1);
    let stalled = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let gave_up = Arc::clone(&stalled);
    let mut body = response.body;
    tokio::spawn(async move {
        let _permit = permit;
        // Whether the caller took the message in time. If not, or if it has gone, the
        // body is dropped here, which ends the request and writes its record.
        let offer = |message: SendOut| {
            let sender = sender.clone();
            let gave_up = Arc::clone(&gave_up);
            async move {
                match tokio::time::timeout(stall, sender.send(Ok(message))).await {
                    Ok(sent) => sent.is_ok(),
                    Err(_) => {
                        gave_up.store(true, std::sync::atomic::Ordering::Release);
                        false
                    }
                }
            }
        };
        if !offer(head).await {
            return;
        }
        loop {
            let frame = tokio::select! {
                frame = body.frame() => frame,
                () = sender.closed() => return,
            };
            match frame {
                Some(Ok(frame)) => {
                    let Ok(mut pending) = frame.into_data() else {
                        continue;
                    };
                    while !pending.is_empty() {
                        let chunk = pending.split_to(pending.len().min(MAX_BODY_CHUNK));
                        let out = SendOut {
                            f: Some(send_out::F::Body(chunk.to_vec())),
                        };
                        if !offer(out).await {
                            return;
                        }
                    }
                }
                Some(Err(error)) => {
                    let trailer = SendOut {
                        f: Some(send_out::F::Trailer(Trailer {
                            code: seal_proto::v1::ErrorCode::from_str_name(error.code().as_str())
                                .map_or(0, |code| code as i32),
                            detail: error.detail().to_owned(),
                        })),
                    };
                    offer(trailer).await;
                    return;
                }
                None => return,
            }
        }
    });
    Box::pin(stream::unfold(
        (receiver, stalled),
        |(mut receiver, stalled)| async move {
            match receiver.recv().await {
                Some(item) => Some((item, (receiver, stalled))),
                // The stream was ended on the caller, not by the response: say so,
                // so that what it has is not taken for the whole of it.
                None if stalled.swap(false, std::sync::atomic::Ordering::AcqRel) => Some((
                    Err(refusal(
                        ErrorCode::UpstreamTimeout,
                        "the caller did not take the response in time",
                    )),
                    (receiver, stalled),
                )),
                None => None,
            }
        },
    ))
}

/// Runs a session, with the caller's messages as its input and its output as
/// messages. A failure after the session started ends the stream with a trailer.
///
/// `run` is the session, given its end of the bridge, and `data` takes the bytes out
/// of one of the caller's messages: a head after the first is ignored.
fn session_stream<In, Run, Session>(
    run: Run,
    mut inbound: Streaming<In>,
    data: fn(In) -> Option<Vec<u8>>,
    permit: OwnedSemaphorePermit,
) -> ConnectStream
where
    In: Send + 'static,
    Run: FnOnce(tokio::io::DuplexStream) -> Session + Send + 'static,
    Session: std::future::Future<Output = Result<(), BrokerError>> + Send,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const CHUNK: usize = 64 * 1024;
    let (seal_end, bridge) = tokio::io::duplex(CHUNK);
    let (mut from_session, mut to_session) = tokio::io::split(bridge);
    let (sender, receiver) = tokio::sync::mpsc::channel::<Result<ConnectOut, Status>>(4);
    tokio::spawn(async move {
        let _permit = permit;
        let pump_in = tokio::spawn(async move {
            while let Ok(Some(message)) = inbound.message().await {
                if let Some(data) = data(message)
                    && to_session.write_all(&data).await.is_err()
                {
                    break;
                }
            }
            // The caller is done: the session sees the end of its input.
            let _ = to_session.shutdown().await;
        });
        let output = sender.clone();
        let pump_out = async move {
            let mut buffer = vec![0; CHUNK];
            loop {
                match from_session.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(read) => {
                        let out = ConnectOut {
                            f: Some(connect_out::F::Data(buffer[..read].to_vec())),
                        };
                        if output.send(Ok(out)).await.is_err() {
                            break;
                        }
                    }
                }
            }
        };
        let (result, ()) = tokio::join!(run(seal_end), pump_out);
        pump_in.abort();
        if let Err(error) = result {
            let trailer = ConnectOut {
                f: Some(connect_out::F::Trailer(Trailer {
                    code: seal_proto::v1::ErrorCode::from_str_name(error.code().as_str())
                        .map_or(0, |code| code as i32),
                    detail: error.detail().to_owned(),
                })),
            };
            let _ = sender.send(Ok(trailer)).await;
        }
    });
    Box::pin(stream::unfold(receiver, |mut receiver| async move {
        receiver.recv().await.map(|item| (item, receiver))
    }))
}

/// Runs an SSH session with the caller's messages as its input and its output as
/// messages: for a command, its error output too, and how it exited last. A failure
/// after the channel opened ends the stream with a trailer, and is also sent on
/// `failed`, for a caller still waiting for the channel to open.
///
/// A caller that ends its stream has ended the session's input, as end of file. One
/// that goes away, whose stream fails or who stops taking the reply, stops a command,
/// which is then sent `TERM`.
fn ssh_stream(
    session: SshSession,
    command: bool,
    mut inbound: Streaming<ConnectSshIn>,
    permit: OwnedSemaphorePermit,
    failed: tokio::sync::oneshot::Sender<BrokerError>,
) -> ConnectSshStream {
    use tokio::io::AsyncWriteExt;
    const CHUNK: usize = 64 * 1024;
    let (seal_end, bridge) = tokio::io::duplex(CHUNK);
    let (from_session, mut to_session) = tokio::io::split(bridge);
    let (seal_stderr, from_stderr) = tokio::io::duplex(CHUNK);
    let (sender, receiver) = tokio::sync::mpsc::channel::<Result<ConnectSshOut, Status>>(4);
    let gone = Arc::new(tokio::sync::Notify::new());
    tokio::spawn(async move {
        let _permit = permit;
        let caller_gone = Arc::clone(&gone);
        let pump_in = tokio::spawn(async move {
            loop {
                match inbound.message().await {
                    Ok(Some(ConnectSshIn {
                        f: Some(connect_ssh_in::F::Data(data)),
                    })) => {
                        if to_session.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                    // A head after the first is ignored.
                    Ok(Some(_)) => {}
                    // The caller ended its side: the end of the session's input.
                    Ok(None) => break,
                    Err(_) => {
                        caller_gone.notify_one();
                        break;
                    }
                }
            }
            let _ = to_session.shutdown().await;
        });
        let stopped = {
            let sender = sender.clone();
            async move {
                tokio::select! {
                    () = gone.notified() => {}
                    () = sender.closed() => {}
                }
            }
        };
        let run = async move {
            if command {
                session
                    .run_exec(seal_end, seal_stderr, stopped)
                    .await
                    .map(Some)
            } else {
                drop(seal_stderr);
                session.run(seal_end).await.map(|()| None)
            }
        };
        let data = |bytes| ConnectSshOut {
            f: Some(connect_ssh_out::F::Data(bytes)),
        };
        let stderr = |bytes| ConnectSshOut {
            f: Some(connect_ssh_out::F::Stderr(bytes)),
        };
        let (result, (), ()) = tokio::join!(
            run,
            pump_out(from_session, sender.clone(), data),
            pump_out(from_stderr, sender.clone(), stderr)
        );
        pump_in.abort();
        let last = match result {
            Ok(None) => return,
            Ok(Some(exit)) => ConnectSshOut {
                f: Some(connect_ssh_out::F::Exit(seal_proto::v1::SshExit {
                    f: Some(match exit {
                        SshExit::Status(status) => ssh_exit::F::Status(status),
                        SshExit::Signal(signal) => ssh_exit::F::Signal(signal),
                    }),
                })),
            },
            Err(error) => {
                let trailer = Trailer {
                    code: seal_proto::v1::ErrorCode::from_str_name(error.code().as_str())
                        .map_or(0, |code| code as i32),
                    detail: error.detail().to_owned(),
                };
                let _ = failed.send(error);
                ConnectSshOut {
                    f: Some(connect_ssh_out::F::Trailer(trailer)),
                }
            }
        };
        let _ = sender.send(Ok(last)).await;
    });
    Box::pin(stream::unfold(receiver, |mut receiver| async move {
        receiver.recv().await.map(|item| (item, receiver))
    }))
}

/// Runs an FTPS session with the caller's messages as an upload's file and a
/// download's file as messages, then a listing's entries and `done`. A failure after
/// the server took the operation ends the stream with a trailer, and is also sent on
/// `failed`, for a caller still waiting for it to be taken.
///
/// An upload's file ends with an `end` message. A caller whose stream ends without one,
/// fails, or who stops taking the reply, has gone away, and abandons a transfer: an
/// upload is cut off, and not completed.
fn ftp_stream(
    session: FtpSession,
    upload: bool,
    mut inbound: Streaming<FtpIn>,
    permit: OwnedSemaphorePermit,
    failed: tokio::sync::oneshot::Sender<BrokerError>,
) -> FtpStream {
    use tokio::io::AsyncWriteExt;
    const CHUNK: usize = 64 * 1024;
    let (seal_end, bridge) = tokio::io::duplex(CHUNK);
    let (from_session, mut to_session) = tokio::io::split(bridge);
    let (sender, receiver) = tokio::sync::mpsc::channel::<Result<FtpOut, Status>>(4);
    let gone = Arc::new(tokio::sync::Notify::new());
    tokio::spawn(async move {
        let _permit = permit;
        let caller_gone = Arc::clone(&gone);
        let pump_in = tokio::spawn(async move {
            loop {
                match inbound.message().await {
                    Ok(Some(FtpIn {
                        f: Some(ftp_in::F::Data(data)),
                    })) => {
                        if to_session.write_all(&data).await.is_err() {
                            break;
                        }
                    }
                    // The end of an upload's file.
                    Ok(Some(FtpIn {
                        f: Some(ftp_in::F::End(_)),
                    })) => break,
                    // A head after the first is ignored.
                    Ok(Some(_)) => {}
                    // Only a download, a listing or a change has nothing more to say.
                    Ok(None) if !upload => break,
                    // Said before the end of the file, so that the session takes the
                    // end for the caller going away.
                    Ok(None) | Err(_) => {
                        caller_gone.notify_one();
                        break;
                    }
                }
            }
            let _ = to_session.shutdown().await;
        });
        let stopped = {
            let sender = sender.clone();
            async move {
                tokio::select! {
                    () = gone.notified() => {}
                    () = sender.closed() => {}
                }
            }
        };
        let data = |bytes| FtpOut {
            f: Some(ftp_out::F::Data(bytes)),
        };
        let (result, ()) = tokio::join!(
            session.run(seal_end, stopped),
            pump_out(from_session, sender.clone(), data)
        );
        pump_in.abort();
        let entries = match result {
            Ok(FtpOutcome::Done) => Vec::new(),
            Ok(FtpOutcome::Listing(entries)) => entries,
            Err(error) => {
                let trailer = Trailer {
                    code: seal_proto::v1::ErrorCode::from_str_name(error.code().as_str())
                        .map_or(0, |code| code as i32),
                    detail: error.detail().to_owned(),
                };
                let _ = failed.send(error);
                let _ = sender
                    .send(Ok(FtpOut {
                        f: Some(ftp_out::F::Trailer(trailer)),
                    }))
                    .await;
                return;
            }
        };
        for chunk in entry_batches(&entries) {
            let message = FtpOut {
                f: Some(ftp_out::F::Entries(FtpEntries {
                    entries: chunk.iter().map(wire_entry).collect(),
                })),
            };
            if sender.send(Ok(message)).await.is_err() {
                return;
            }
        }
        let _ = sender
            .send(Ok(FtpOut {
                f: Some(ftp_out::F::Done(FtpDone {})),
            }))
            .await;
    });
    Box::pin(stream::unfold(receiver, |mut receiver| async move {
        receiver.recv().await.map(|item| (item, receiver))
    }))
}

/// Upper bound on protobuf framing per `FtpEntry` (tags, varints, kind, size, modified).
const ENTRY_WIRE_OVERHEAD: usize = 32;

/// Splits listing entries so each `FtpEntries` message stays within `MAX_BODY_CHUNK`
/// (well below the server's `2 * MAX_BODY_CHUNK` encoding limit) and `ENTRIES_PER_MESSAGE`.
fn entry_batches(entries: &[FtpEntry]) -> Vec<&[FtpEntry]> {
    let mut batches = Vec::new();
    let mut start = 0;
    let mut bytes = 0_usize;
    for (index, entry) in entries.iter().enumerate() {
        let size = entry.name.len().saturating_add(ENTRY_WIRE_OVERHEAD);
        let count = index - start;
        if count > 0
            && (count >= ENTRIES_PER_MESSAGE || bytes.saturating_add(size) > MAX_BODY_CHUNK)
        {
            batches.push(&entries[start..index]);
            start = index;
            bytes = 0;
        }
        bytes = bytes.saturating_add(size);
    }
    if start < entries.len() {
        batches.push(&entries[start..]);
    }
    batches
}

fn wire_entry(entry: &FtpEntry) -> seal_proto::v1::FtpEntry {
    let kind = match entry.kind {
        FtpEntryKind::File => seal_proto::v1::FtpEntryKind::File,
        FtpEntryKind::Directory => seal_proto::v1::FtpEntryKind::Directory,
        FtpEntryKind::Link => seal_proto::v1::FtpEntryKind::Link,
        FtpEntryKind::Other => seal_proto::v1::FtpEntryKind::Other,
    };
    seal_proto::v1::FtpEntry {
        name: entry.name.clone(),
        kind: kind as i32,
        size: entry.size,
        modified: entry.modified,
    }
}

/// The operation a head names.
fn ftp_operation(head: &seal_proto::v1::FtpHead) -> Result<FtpOperation, Status> {
    use seal_proto::v1::FtpOperation as Wire;
    let path = head.path.clone();
    let operation = match Wire::try_from(head.operation) {
        Ok(Wire::List) => FtpOperation::List(path),
        Ok(Wire::Get) => FtpOperation::Get(path),
        Ok(Wire::Put) => FtpOperation::Put(path),
        Ok(Wire::Delete) => FtpOperation::Delete(path),
        Ok(Wire::Mkdir) => FtpOperation::Mkdir(path),
        Ok(Wire::Rmdir) => FtpOperation::Rmdir(path),
        Ok(Wire::Rename) => {
            return Ok(FtpOperation::Rename {
                from: path,
                to: head.to.clone(),
            });
        }
        _ => return Err(bad("the operation is not one seal does")),
    };
    if head.to.is_empty() {
        Ok(operation)
    } else {
        Err(bad("only a rename has a new path"))
    }
}

/// Sends what a session writes as messages, until it ends or the caller goes.
async fn pump_out<R, Out>(
    mut reader: R,
    sender: tokio::sync::mpsc::Sender<Result<Out, Status>>,
    wrap: impl Fn(Vec<u8>) -> Out,
) where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut buffer = vec![0; 64 * 1024];
    loop {
        match reader.read(&mut buffer).await {
            Ok(0) | Err(_) => break,
            Ok(read) => {
                if sender
                    .send(Ok(wrap(buffer[..read].to_vec())))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    }
}

#[tonic::async_trait]
impl Seal for Service {
    type SendStream = SendStream;
    type ConnectStream = ConnectStream;
    type ConnectSshStream = ConnectSshStream;
    type FtpStream = FtpStream;

    async fn send(
        &self,
        request: Request<Streaming<SendIn>>,
    ) -> Result<Response<SendStream>, Status> {
        let caller = self.caller(&request)?;
        let permit = Arc::clone(&self.streams)
            .try_acquire_owned()
            .map_err(|_| refusal(ErrorCode::LimitExceeded, "too many streams"))?;
        if !self.per_caller.allow(&caller.name) {
            return Err(refusal(ErrorCode::LimitExceeded, "over the caller's rate"));
        }
        let mut inbound = request.into_inner();
        let head = match self.first(&mut inbound).await? {
            Some(SendIn {
                f: Some(send_in::F::Head(head)),
            }) => head,
            _ => return Err(bad("the first message must be the head")),
        };
        let ParsedHead {
            keyset,
            item,
            sealed,
            plain,
            method,
            url,
            headers,
        } = parse_send_head(head)?;
        self.allowed(Operation::Send, &caller, &keyset)?;
        if !caller.may_use(&keyset) {
            return Err(self.denied(
                "send",
                &caller,
                keyset.as_str(),
                "the caller may not use this keyset",
            ));
        }
        if !self.per_keyset.allow(&keyset) {
            return Err(refusal(ErrorCode::LimitExceeded, "over the keyset's rate"));
        }
        // A shared value comes from another keyset, which the caller must be allowed too.
        if sealed
            .values()
            .any(|value| !caller.may_use(value.envelope.keyset()))
        {
            return Err(self.denied(
                "send",
                &caller,
                keyset.as_str(),
                "the caller may not use a value's keyset",
            ));
        }
        self.charge_value_keysets(
            &keyset,
            sealed.values().map(|value| value.envelope.keyset()),
        )?;
        let send = SendRequest {
            caller: caller.name,
            keyset,
            item,
            sealed,
            plain,
            method,
            url,
            headers,
            body: request_body(inbound),
        };
        let response = self
            .broker
            .send(send)
            .await
            .map_err(|error| broker_status(&error))?;
        Ok(Response::new(response_stream(
            response,
            permit,
            self.head_timeout,
        )))
    }

    async fn connect(
        &self,
        request: Request<Streaming<ConnectIn>>,
    ) -> Result<Response<ConnectStream>, Status> {
        let caller = self.caller(&request)?;
        let permit = Arc::clone(&self.streams)
            .try_acquire_owned()
            .map_err(|_| refusal(ErrorCode::LimitExceeded, "too many streams"))?;
        if !self.per_caller.allow(&caller.name) {
            return Err(refusal(ErrorCode::LimitExceeded, "over the caller's rate"));
        }
        let mut inbound = request.into_inner();
        let head = match self.first(&mut inbound).await? {
            Some(ConnectIn {
                f: Some(connect_in::F::Head(head)),
            }) => head,
            _ => return Err(bad("the first message must be the head")),
        };
        let keyset = KeysetId::new(head.keyset).map_err(|_| bad("the keyset is not valid"))?;
        self.allowed(Operation::Connect, &caller, &keyset)?;
        if !caller.may_use(&keyset) {
            return Err(self.denied(
                "connect",
                &caller,
                keyset.as_str(),
                "the caller may not use this keyset",
            ));
        }
        if !self.per_keyset.allow(&keyset) {
            return Err(refusal(ErrorCode::LimitExceeded, "over the keyset's rate"));
        }
        let sealed = presented(head.sealed, head.items)?;
        if sealed
            .values()
            .any(|value| !caller.may_use(value.envelope.keyset()))
        {
            return Err(self.denied(
                "connect",
                &caller,
                keyset.as_str(),
                "the caller may not use a value's keyset",
            ));
        }
        self.charge_value_keysets(
            &keyset,
            sealed.values().map(|value| value.envelope.keyset()),
        )?;
        let request = ConnectRequest {
            caller: caller.name,
            keyset,
            item: ItemId::new(head.item).map_err(|_| bad("the item is not valid"))?,
            sealed,
            plain: named(head.plain, Ok)?,
            host: head.host,
            port: u16::try_from(head.port).map_err(|_| bad("the port is not valid"))?,
        };
        // Refusals that need no network come back as a status, before any bytes.
        let session = self
            .broker
            .open_session(request)
            .await
            .map_err(|error| broker_status(&error))?;
        Ok(Response::new(session_stream(
            move |bridge| session.run(bridge),
            inbound,
            |message: ConnectIn| match message.f {
                Some(connect_in::F::Data(data)) => Some(data),
                _ => None,
            },
            permit,
        )))
    }

    async fn connect_ssh(
        &self,
        request: Request<Streaming<ConnectSshIn>>,
    ) -> Result<Response<ConnectSshStream>, Status> {
        let caller = self.caller(&request)?;
        let permit = Arc::clone(&self.streams)
            .try_acquire_owned()
            .map_err(|_| refusal(ErrorCode::LimitExceeded, "too many streams"))?;
        if !self.per_caller.allow(&caller.name) {
            return Err(refusal(ErrorCode::LimitExceeded, "over the caller's rate"));
        }
        let mut inbound = request.into_inner();
        let head = match self.first(&mut inbound).await? {
            Some(ConnectSshIn {
                f: Some(connect_ssh_in::F::Head(head)),
            }) => head,
            _ => return Err(bad("the first message must be the head")),
        };
        let channel = match seal_proto::v1::SshChannel::try_from(head.channel) {
            Ok(seal_proto::v1::SshChannel::Sftp) if head.command.is_empty() => SshChannel::Sftp,
            Ok(seal_proto::v1::SshChannel::Sftp) => {
                return Err(bad("an SFTP session takes no command"));
            }
            Ok(seal_proto::v1::SshChannel::Exec) => SshChannel::Exec(head.command),
            _ => return Err(bad("the channel is not one seal opens")),
        };
        let command = matches!(channel, SshChannel::Exec(_));
        let keyset = KeysetId::new(head.keyset).map_err(|_| bad("the keyset is not valid"))?;
        // An SSH session is a connection, as a Postgres session is.
        self.allowed(Operation::Connect, &caller, &keyset)?;
        if !caller.may_use(&keyset) {
            return Err(self.denied(
                "connect",
                &caller,
                keyset.as_str(),
                "the caller may not use this keyset",
            ));
        }
        if !self.per_keyset.allow(&keyset) {
            return Err(refusal(ErrorCode::LimitExceeded, "over the keyset's rate"));
        }
        let sealed = presented(head.sealed, head.items)?;
        if sealed
            .values()
            .any(|value| !caller.may_use(value.envelope.keyset()))
        {
            return Err(self.denied(
                "connect",
                &caller,
                keyset.as_str(),
                "the caller may not use a value's keyset",
            ));
        }
        self.charge_value_keysets(
            &keyset,
            sealed.values().map(|value| value.envelope.keyset()),
        )?;
        let request = SshConnectRequest {
            caller: caller.name,
            keyset,
            item: ItemId::new(head.item).map_err(|_| bad("the item is not valid"))?,
            sealed,
            plain: named(head.plain, Ok)?,
            host: head.host,
            port: u16::try_from(head.port).map_err(|_| bad("the port is not valid"))?,
            channel,
        };
        // Refusals that need no network come back as a status, before any bytes.
        let mut session = self
            .broker
            .open_ssh_session(request)
            .await
            .map_err(|error| broker_status(&error))?;
        // The reply starts only once the channel is open, so that a host key that does
        // not match or a login the server refuses is a status with its code: an SFTP
        // client would see only a stream that closed. The session's connect timeout
        // bounds the wait.
        let opened = session.opened();
        let (failed, early) = tokio::sync::oneshot::channel::<BrokerError>();
        let stream = ssh_stream(session, command, inbound, permit, failed);
        if opened.await.is_ok() {
            return Ok(Response::new(stream));
        }
        Err(match early.await {
            Ok(error) => broker_status(&error),
            Err(_) => refusal(ErrorCode::Internal, "the session ended before it opened"),
        })
    }

    async fn ftp(&self, request: Request<Streaming<FtpIn>>) -> Result<Response<FtpStream>, Status> {
        let caller = self.caller(&request)?;
        let permit = Arc::clone(&self.streams)
            .try_acquire_owned()
            .map_err(|_| refusal(ErrorCode::LimitExceeded, "too many streams"))?;
        if !self.per_caller.allow(&caller.name) {
            return Err(refusal(ErrorCode::LimitExceeded, "over the caller's rate"));
        }
        let mut inbound = request.into_inner();
        let head = match self.first(&mut inbound).await? {
            Some(FtpIn {
                f: Some(ftp_in::F::Head(head)),
            }) => head,
            _ => return Err(bad("the first message must be the head")),
        };
        let operation = ftp_operation(&head)?;
        let upload = matches!(operation, FtpOperation::Put(_));
        let keyset = KeysetId::new(head.keyset).map_err(|_| bad("the keyset is not valid"))?;
        // An FTPS session is a connection, as an SSH session is.
        self.allowed(Operation::Connect, &caller, &keyset)?;
        if !caller.may_use(&keyset) {
            return Err(self.denied(
                "ftp",
                &caller,
                keyset.as_str(),
                "the caller may not use this keyset",
            ));
        }
        if !self.per_keyset.allow(&keyset) {
            return Err(refusal(ErrorCode::LimitExceeded, "over the keyset's rate"));
        }
        let sealed = presented(head.sealed, head.items)?;
        if sealed
            .values()
            .any(|value| !caller.may_use(value.envelope.keyset()))
        {
            return Err(self.denied(
                "ftp",
                &caller,
                keyset.as_str(),
                "the caller may not use a value's keyset",
            ));
        }
        self.charge_value_keysets(
            &keyset,
            sealed.values().map(|value| value.envelope.keyset()),
        )?;
        let request = FtpRequest {
            caller: caller.name,
            keyset,
            item: ItemId::new(head.item).map_err(|_| bad("the item is not valid"))?,
            sealed,
            plain: named(head.plain, Ok)?,
            host: head.host,
            port: u16::try_from(head.port).map_err(|_| bad("the port is not valid"))?,
            operation,
        };
        // Refusals that need no network come back as a status, before any message.
        let mut session = self
            .broker
            .open_ftp_session(request)
            .await
            .map_err(|error| broker_status(&error))?;
        // The reply starts only once the server has taken the operation, so that a
        // certificate that does not match, a login it refuses, or a file it does not
        // have is a status with its code. The session's timeouts bound the wait.
        let opened = session.opened();
        let (failed, early) = tokio::sync::oneshot::channel::<BrokerError>();
        let stream = ftp_stream(session, upload, inbound, permit, failed);
        if opened.await.is_ok() {
            return Ok(Response::new(stream));
        }
        Err(match early.await {
            Ok(error) => broker_status(&error),
            Err(_) => refusal(ErrorCode::Internal, "the session ended before it opened"),
        })
    }

    async fn verify(
        &self,
        request: Request<Streaming<VerifyIn>>,
    ) -> Result<Response<VerifyReply>, Status> {
        let caller = self.caller(&request)?;
        // Held to the end: the message is buffered while this call lasts.
        let _permit = Arc::clone(&self.streams)
            .try_acquire_owned()
            .map_err(|_| refusal(ErrorCode::LimitExceeded, "too many streams"))?;
        if !self.per_caller.allow(&caller.name) {
            return Err(refusal(ErrorCode::LimitExceeded, "over the caller's rate"));
        }
        let mut inbound = request.into_inner();
        let head = match self.first(&mut inbound).await? {
            Some(VerifyIn {
                f: Some(verify_in::F::Head(head)),
            }) => head,
            _ => return Err(bad("the first message must be the head")),
        };
        let keyset = KeysetId::new(head.keyset).map_err(|_| bad("the keyset is not valid"))?;
        self.allowed(Operation::Verify, &caller, &keyset)?;
        if !caller.may_use(&keyset) {
            return Err(self.denied(
                "verify",
                &caller,
                keyset.as_str(),
                "the caller may not use this keyset",
            ));
        }
        if !self.per_keyset.allow(&keyset) {
            return Err(refusal(ErrorCode::LimitExceeded, "over the keyset's rate"));
        }
        let envelope = Envelope::from_json(head.sealed.as_bytes())
            .map_err(|_| bad("an envelope is not valid"))?;
        // A shared value comes from another keyset, which the caller must be allowed too.
        if !caller.may_use(envelope.keyset()) {
            return Err(self.denied(
                "verify",
                &caller,
                keyset.as_str(),
                "the caller may not use a value's keyset",
            ));
        }
        self.charge_value_keysets(&keyset, std::iter::once(envelope.keyset()))?;
        let value_item = (!head.value_item.is_empty())
            .then(|| ItemId::new(head.value_item).map_err(|_| bad("an item is not valid")))
            .transpose()?;
        let valid = self
            .broker
            .verify(VerifyRequest {
                caller: caller.name,
                keyset,
                item: ItemId::new(head.item).map_err(|_| bad("the item is not valid"))?,
                field: FieldName::new(head.field).map_err(|_| bad("a field name is not valid"))?,
                value: Presented {
                    envelope,
                    item: value_item,
                },
                message: message_body(inbound),
                mac: head.mac,
            })
            .await
            .map_err(|error| broker_status(&error))?;
        Ok(Response::new(VerifyReply { valid }))
    }

    async fn presign(
        &self,
        request: Request<PresignRequest>,
    ) -> Result<Response<PresignReply>, Status> {
        let caller = self.caller(&request)?;
        if !self.per_caller.allow(&caller.name) {
            return Err(refusal(ErrorCode::LimitExceeded, "over the caller's rate"));
        }
        let request = request.into_inner();
        let keyset = KeysetId::new(request.keyset).map_err(|_| bad("the keyset is not valid"))?;
        self.allowed(Operation::Presign, &caller, &keyset)?;
        if !caller.may_use(&keyset) {
            return Err(self.denied(
                "presign",
                &caller,
                keyset.as_str(),
                "the caller may not use this keyset",
            ));
        }
        if !self.per_keyset.allow(&keyset) {
            return Err(refusal(ErrorCode::LimitExceeded, "over the keyset's rate"));
        }
        let sealed = presented(request.sealed, request.items)?;
        // A shared value comes from another keyset, which the caller must be allowed too.
        if sealed
            .values()
            .any(|value| !caller.may_use(value.envelope.keyset()))
        {
            return Err(self.denied(
                "presign",
                &caller,
                keyset.as_str(),
                "the caller may not use a value's keyset",
            ));
        }
        self.charge_value_keysets(
            &keyset,
            sealed.values().map(|value| value.envelope.keyset()),
        )?;
        let mut url = self
            .broker
            .presign(seal_broker::PresignRequest {
                caller: caller.name,
                keyset,
                item: ItemId::new(request.item).map_err(|_| bad("the item is not valid"))?,
                sealed,
                plain: named(request.plain, Ok)?,
                method: Method::from_bytes(request.method.as_bytes())
                    .map_err(|_| bad("the method is not valid"))?,
                url: request.url,
                expires_s: request.expires_s,
            })
            .await
            .map_err(|error| broker_status(&error))?;
        // Moved into the reply, not copied: the transport's own copy is the only other.
        Ok(Response::new(PresignReply {
            url: std::mem::take(&mut *url),
        }))
    }

    async fn admit(&self, request: Request<AdmitRequest>) -> Result<Response<AdmitReply>, Status> {
        let caller = self.caller(&request)?;
        if !self.per_caller.allow(&caller.name) {
            return Err(refusal(ErrorCode::LimitExceeded, "over the caller's rate"));
        }
        let request = request.into_inner();
        let keyset = KeysetId::new(request.keyset).map_err(|_| bad("the keyset is not valid"))?;
        self.allowed(Operation::Admit, &caller, &keyset)?;
        if !caller.may_use(&keyset) {
            return Err(self.denied(
                "admit",
                &caller,
                keyset.as_str(),
                "the caller may not use this keyset",
            ));
        }
        if !self.per_keyset.allow(&keyset) {
            return Err(refusal(ErrorCode::LimitExceeded, "over the keyset's rate"));
        }
        let envelope = Envelope::from_json(request.sealed.as_bytes())
            .map_err(|_| bad("the envelope is not valid"))?;
        let mut outputs = BTreeMap::new();
        for output in request.outputs {
            let field =
                FieldName::new(output.field).map_err(|_| bad("a field name is not valid"))?;
            let policy = Policy::from_json(output.policy.as_bytes())
                .map_err(|_| bad("a policy is not valid"))?;
            let output = AdmitOutput {
                policy,
                optional: output.optional,
            };
            if outputs.insert(field, output).is_some() {
                return Err(bad("a field is named twice"));
            }
        }
        let sealed = self
            .broker
            .admit(seal_broker::AdmitRequest {
                caller: caller.name,
                keyset,
                item: ItemId::new(request.item).map_err(|_| bad("the item is not valid"))?,
                envelope,
                outputs,
            })
            .await
            .map_err(|error| broker_status(&error))?;
        let sealed = sealed
            .into_iter()
            .map(|(field, envelope)| {
                let json = envelope
                    .to_json()
                    .map_err(|_| refusal(ErrorCode::Internal, "could not write an envelope"))?;
                Ok((field.to_string(), json))
            })
            .collect::<Result<_, Status>>()?;
        Ok(Response::new(AdmitReply { sealed }))
    }

    async fn generate_keyset(
        &self,
        request: Request<KeysetRequest>,
    ) -> Result<Response<WrappedKeyReply>, Status> {
        self.keyset_operation("generate", request).await
    }

    async fn rotate(
        &self,
        request: Request<KeysetRequest>,
    ) -> Result<Response<WrappedKeyReply>, Status> {
        self.keyset_operation("rotate", request).await
    }

    async fn public_keys(
        &self,
        request: Request<KeysetRequest>,
    ) -> Result<Response<PublicKeysReply>, Status> {
        let caller = self.reader(&request)?;
        let name = request.into_inner().keyset;
        let keyset = KeysetId::new(name.clone()).map_err(|_| bad("the keyset is not valid"))?;
        let result = self.keyring.public_keys(&keyset).await;
        self.audit_admin(
            "public_keys",
            &caller,
            &name,
            result.as_ref().err().map(|error| key_code(*error)),
        )?;
        let keys = result.map_err(key_status)?;
        Ok(Response::new(PublicKeysReply {
            keys: keys
                .into_iter()
                .map(|key| PublicKey {
                    kid: key.kid.to_string(),
                    public: key.public.to_base64url(),
                    created: key.created,
                })
                .collect(),
        }))
    }

    async fn destroy_keyset(
        &self,
        request: Request<KeysetRequest>,
    ) -> Result<Response<Empty>, Status> {
        self.destroy(request).await
    }

    async fn info(&self, request: Request<Empty>) -> Result<Response<InfoReply>, Status> {
        self.caller(&request)?;
        Ok(Response::new(InfoReply {
            mode: self.info.mode.to_owned(),
            version: env!("CARGO_PKG_VERSION").to_owned(),
            buffer_cap: self.info.buffer_cap,
            max_body_chunk: MAX_BODY_CHUNK as u64,
        }))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use std::collections::HashMap;

    use seal_format::{Binding, KeyId, PrivateKey};

    use super::*;

    fn envelope_json() -> String {
        let (_, public) = PrivateKey::generate();
        let (keyset, item, field) = (
            KeysetId::new("platform").unwrap(),
            ItemId::new("oauth-app").unwrap(),
            FieldName::new("client_secret").unwrap(),
        );
        let binding = Binding {
            keyset: &keyset,
            item: &item,
            field: &field,
        };
        let policy = seal_format::policy::builder::oauth_client(
            &seal_format::policy::builder::OAuthConfig {
                token_url: "https://auth.example.com/token".to_owned(),
                revoke_url: None,
                api_base: "https://api.example.com/".to_owned(),
                auth: seal_format::policy::builder::OAuthClientAuth::ClientSecretPost,
                response_format: seal_format::policy::ResponseFormat::Json,
                shared: true,
                access_token_claims: Vec::new(),
            },
        )
        .unwrap()
        .client;
        seal_format::seal(&public, &KeyId::new("k1").unwrap(), binding, b"s", &policy)
            .unwrap()
            .to_json()
            .unwrap()
    }

    #[test]
    fn each_value_gets_its_own_item_and_a_stray_item_is_refused() {
        let json = envelope_json();
        let sealed = HashMap::from([
            ("client_secret".to_owned(), json.clone()),
            ("refresh_token".to_owned(), json.clone()),
        ]);
        let items = HashMap::from([("client_secret".to_owned(), "oauth-app".to_owned())]);
        let values = presented(sealed.clone(), items).unwrap();
        let item = |name: &str| values[&FieldName::new(name).unwrap()].item.clone();
        assert_eq!(
            item("client_secret"),
            Some(ItemId::new("oauth-app").unwrap())
        );
        assert_eq!(item("refresh_token"), None);

        let stray = HashMap::from([("password".to_owned(), "oauth-app".to_owned())]);
        assert!(presented(sealed.clone(), stray).is_err());
        let bad_item = HashMap::from([("client_secret".to_owned(), String::new())]);
        assert!(presented(sealed, bad_item).is_err());
    }
    /// A sink that says it cannot write, as one does once it has missed a record.
    #[derive(Default)]
    struct NotReady {
        records: std::sync::Mutex<Vec<AuditRecord>>,
        not_ready: std::sync::atomic::AtomicBool,
    }

    impl AuditSink for NotReady {
        fn record(&self, record: &AuditRecord) -> Result<(), seal_broker::audit::AuditFailed> {
            self.records.lock().unwrap().push(record.clone());
            Ok(())
        }

        fn ready(&self) -> Result<(), seal_broker::audit::AuditFailed> {
            if self.not_ready.load(std::sync::atomic::Ordering::Acquire) {
                Err(seal_broker::audit::AuditFailed)
            } else {
                Ok(())
            }
        }
    }

    #[tokio::test]
    async fn no_key_is_made_or_destroyed_while_the_audit_log_cannot_be_written() {
        let directory = tempfile::tempdir().unwrap();
        let kek = directory.path().join("kek");
        crate::cli::create_wrapping_key(&kek).unwrap();
        let config = crate::config::Config::parse(&format!(
            r#"
            [listen]
            unix = "/unused"

            [[callers]]
            name = "ops"
            unix_uid = 990
            keysets = ["*"]
            admin = true
            destroy_keysets = true

            [keys]
            source = {{ dir = {keys:?} }}
            wrap = {{ file = {kek:?} }}
            lock_memory = "off"
            "#,
            keys = directory.path().join("keys"),
        ))
        .unwrap();
        let (source, wrap) = crate::serve::key_parts(&config).unwrap();
        let keyring = Keyring::new(source, wrap, config.keyring()).unwrap();
        let audit = Arc::new(NotReady::default());
        let sink: Arc<dyn AuditSink> = Arc::clone(&audit) as Arc<dyn AuditSink>;
        let broker = Broker::new(
            crate::serve::broker_config(&config).unwrap(),
            Arc::new(keyring.clone()),
            seal_broker::Environment::production(Arc::clone(&sink)).unwrap(),
        )
        .unwrap();
        let service = Service::new(
            Arc::new(broker),
            keyring.clone(),
            Arc::new(CallerMap::new(&config.callers)),
            sink,
            ServiceLimits {
                max_concurrent_streams: 8,
                rate_per_caller: config.limits.rate_per_caller,
                rate_per_keyset: config.limits.rate_per_keyset,
                max_tracked_keysets: 16,
                head_timeout: Duration::from_secs(1),
            },
            ServiceInfo {
                mode: "unix",
                buffer_cap: 1 << 20,
            },
        );
        let request = |keyset: &str| {
            let mut request = Request::new(KeysetRequest {
                keyset: keyset.to_owned(),
            });
            request.extensions_mut().insert(Identity::Uid(990));
            request
        };
        let acme = KeysetId::new("acme").unwrap();
        service.generate_keyset(request("acme")).await.unwrap();

        audit
            .not_ready
            .store(true, std::sync::atomic::Ordering::Release);
        let written = audit.records.lock().unwrap().len();
        for refused in [
            service.generate_keyset(request("other")).await.err(),
            service.rotate(request("acme")).await.err(),
            service.destroy_keyset(request("acme")).await.err(),
        ] {
            assert_eq!(refused.unwrap().code(), tonic::Code::Internal);
        }
        // Nothing was done, so there is nothing that went unrecorded.
        assert_eq!(audit.records.lock().unwrap().len(), written);
        assert_eq!(keyring.public_keys(&acme).await.unwrap().len(), 1);
        assert!(
            keyring
                .public_keys(&KeysetId::new("other").unwrap())
                .await
                .is_err()
        );

        audit
            .not_ready
            .store(false, std::sync::atomic::Ordering::Release);
        service.destroy_keyset(request("acme")).await.unwrap();
        assert!(keyring.public_keys(&acme).await.is_err());
    }

    #[tokio::test]
    async fn allowed_and_refused_destroy_keyset_calls_are_rate_limited() {
        let directory = tempfile::tempdir().unwrap();
        let kek = directory.path().join("kek");
        crate::cli::create_wrapping_key(&kek).unwrap();
        let config = crate::config::Config::parse(&format!(
            r#"
            [listen]
            unix = "/unused"

            [[callers]]
            name = "offboarding"
            unix_uid = 990
            keysets = ["*"]
            destroy_keysets = true

            [[callers]]
            name = "app"
            unix_uid = 991
            keysets = ["*"]

            [keys]
            source = {{ dir = {keys:?} }}
            wrap = {{ file = {kek:?} }}
            lock_memory = "off"

            [limits]
            rate_per_caller = "1/m"
            "#,
            keys = directory.path().join("keys"),
        ))
        .unwrap();
        let (source, wrap) = crate::serve::key_parts(&config).unwrap();
        let keyring = Keyring::new(source, wrap, config.keyring()).unwrap();
        let first = KeysetId::new("first").unwrap();
        let second = KeysetId::new("second").unwrap();
        keyring.generate(&first).await.unwrap();
        keyring.generate(&second).await.unwrap();

        let audit = Arc::new(NotReady::default());
        let sink: Arc<dyn AuditSink> = Arc::clone(&audit) as Arc<dyn AuditSink>;
        let broker = Broker::new(
            crate::serve::broker_config(&config).unwrap(),
            Arc::new(keyring.clone()),
            seal_broker::Environment::production(Arc::clone(&sink)).unwrap(),
        )
        .unwrap();
        let service = Service::new(
            Arc::new(broker),
            keyring.clone(),
            Arc::new(CallerMap::new(&config.callers)),
            sink,
            ServiceLimits {
                max_concurrent_streams: 8,
                rate_per_caller: config.limits.rate_per_caller,
                rate_per_keyset: config.limits.rate_per_keyset,
                max_tracked_keysets: 16,
                head_timeout: Duration::from_secs(1),
            },
            ServiceInfo {
                mode: "unix",
                buffer_cap: 1 << 20,
            },
        );
        let request = |uid: u32, keyset: &str| {
            let mut request = Request::new(KeysetRequest {
                keyset: keyset.to_owned(),
            });
            request.extensions_mut().insert(Identity::Uid(uid));
            request
        };

        // First allowed destroy succeeds; second exceeds the caller's rate without
        // touching the keyset or writing another audit record.
        service.destroy_keyset(request(990, "first")).await.unwrap();
        let written = audit.records.lock().unwrap().len();
        let limited = service
            .destroy_keyset(request(990, "second"))
            .await
            .unwrap_err();
        assert_eq!(limited.code(), tonic::Code::ResourceExhausted);
        assert_eq!(
            limited.metadata().get(ERROR_CODE_METADATA).unwrap(),
            ErrorCode::LimitExceeded.as_str()
        );
        assert_eq!(audit.records.lock().unwrap().len(), written);
        assert_eq!(keyring.public_keys(&second).await.unwrap().len(), 1);

        // Refused destroy calls remain bounded by the caller's rate too.
        let denied = service
            .destroy_keyset(request(991, "second"))
            .await
            .unwrap_err();
        assert_eq!(denied.code(), tonic::Code::PermissionDenied);
        let limited = service
            .destroy_keyset(request(991, "second"))
            .await
            .unwrap_err();
        assert_eq!(limited.code(), tonic::Code::ResourceExhausted);
    }
}
