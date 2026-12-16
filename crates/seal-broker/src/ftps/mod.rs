//! FTPS sessions: seal logs in to the server with the sealed password, over TLS it has
//! verified, and does one operation the caller asks for: a listing, a transfer, or a
//! change such as a rename.

pub mod listing;
mod reply;
pub mod session;
mod tls;
