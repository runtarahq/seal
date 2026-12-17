//! Policy matching, injection, signing, the HTTP client and the Postgres relay.

#![forbid(unsafe_code)]

pub mod address;
pub mod audit;
pub mod body;
pub mod broker;
pub mod claims;
pub mod client;
pub mod error;
pub mod ftps;
pub mod identity;
pub mod inject;
pub mod intake;
mod json;
pub mod matcher;
pub mod net;
pub mod pg;
mod presign;
pub mod relay;
pub mod response_seal;
pub mod ssh;
pub mod target;
pub mod verify;

pub use broker::{
    AdmitOutput, AdmitRequest, Broker, BrokerConfig, ConnectRequest, Environment, FtpRequest,
    Limits, Presented, PresignRequest, SendRequest, SendResponse, SshConnectRequest, VerifyRequest,
};
pub use error::{BrokerError, ErrorCode};
