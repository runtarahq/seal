//! How an FTPS server's certificate is checked, as a rule says.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};

use crate::error::FormatError;

/// What a pin starts with: the hash, as curl's `--pinnedpubkey` writes it.
const PIN_PREFIX: &str = "sha256//";

/// How an FTPS server's certificate is verified. There is no option without
/// verification: FTP sends the password itself, so it goes only to a server that has
/// proved it is the one the policy names.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum FtpsTls {
    /// Against the configured roots, with the host name.
    #[default]
    VerifyFull,
    /// Against this CA, in PEM, with the host name.
    Ca(String),
    /// The certificate's public key is one of these, and nothing else about the
    /// certificate is checked: not its issuer, its names or its dates. For a server
    /// with a self-signed certificate, as an SSH host key is pinned.
    Pin(Vec<SpkiPin>),
}

/// The SHA-256 of a certificate's public key, its DER `SubjectPublicKeyInfo`, written
/// as curl's `--pinnedpubkey` takes it: `sha256//` and the hash in base64, such as
/// `sha256//47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=`. A pin that would change
/// when normalised is refused, not rewritten.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct SpkiPin {
    written: String,
    hash: [u8; 32],
}

impl SpkiPin {
    /// Validates a pin.
    ///
    /// # Errors
    ///
    /// Returns [`FormatError::InvalidPolicy`] if it is not `sha256//` and 32 bytes in
    /// padded standard base64.
    pub fn new(value: impl Into<String>) -> Result<Self, FormatError> {
        let written = value.into();
        let invalid = || FormatError::InvalidPolicy("a certificate pin is not valid");
        let encoded = written.strip_prefix(PIN_PREFIX).ok_or_else(invalid)?;
        // 32 bytes are 44 characters; checked before decoding untrusted input.
        if encoded.len() != 44 {
            return Err(invalid());
        }
        let decoded = STANDARD.decode(encoded).map_err(|_| invalid())?;
        let hash: [u8; 32] = decoded.try_into().map_err(|_| invalid())?;
        if STANDARD.encode(hash) != encoded {
            return Err(invalid());
        }
        Ok(Self { written, hash })
    }

    /// The pin for a public key: the SHA-256 of its DER `SubjectPublicKeyInfo`.
    #[must_use]
    pub fn of_public_key(spki_der: &[u8]) -> Self {
        use sha2::{Digest, Sha256};
        let hash: [u8; 32] = Sha256::digest(spki_der).into();
        Self {
            written: format!("{PIN_PREFIX}{}", STANDARD.encode(hash)),
            hash,
        }
    }

    /// The hash.
    #[must_use]
    pub fn hash(&self) -> &[u8; 32] {
        &self.hash
    }

    /// The pin as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.written
    }
}

impl TryFrom<String> for SpkiPin {
    type Error = FormatError;

    fn try_from(value: String) -> Result<Self, FormatError> {
        Self::new(value)
    }
}

impl From<SpkiPin> for String {
    fn from(pin: SpkiPin) -> Self {
        pin.written
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    /// The SHA-256 of the empty string, which curl's documentation uses.
    const EMPTY: &str = "sha256//47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";

    #[test]
    fn a_pin_is_a_sha256_in_curls_form() {
        let pin = SpkiPin::new(EMPTY).unwrap();
        assert_eq!(pin.as_str(), EMPTY);
        assert_eq!(pin, SpkiPin::of_public_key(b""));
        assert_eq!(pin.hash()[..4], [0xe3, 0xb0, 0xc4, 0x42]);
    }

    #[test]
    fn anything_else_is_refused() {
        let body = EMPTY.strip_prefix(PIN_PREFIX).unwrap();
        for written in [
            String::new(),
            body.to_owned(),
            format!("sha256/{body}"),
            format!("SHA256//{body}"),
            format!("sha1//{body}"),
            format!("sha256//{}", body.trim_end_matches('=')),
            format!("sha256//{body} "),
            format!("sha256//{}", body.replace('+', "-")),
            // 33 bytes, and 31.
            format!("sha256//{}", STANDARD.encode([0_u8; 33])),
            format!("sha256//{}", STANDARD.encode([0_u8; 31])),
            // Not canonical: the last character's low bits are set.
            format!("sha256//{}F=", &body[..42]),
            format!("sha256//{EMPTY}"),
        ] {
            SpkiPin::new(written.clone()).expect_err(&written);
        }
    }

    #[test]
    fn the_tls_options_read_as_documented() {
        let tls: FtpsTls = serde_json::from_str(r#""verify_full""#).unwrap();
        assert_eq!(tls, FtpsTls::VerifyFull);
        let tls: FtpsTls = serde_json::from_str(&format!(r#"{{"pin":["{EMPTY}"]}}"#)).unwrap();
        assert_eq!(tls, FtpsTls::Pin(vec![SpkiPin::new(EMPTY).unwrap()]));
        serde_json::from_str::<FtpsTls>(r#""unverified""#).unwrap_err();
        serde_json::from_str::<FtpsTls>(r#"{"pin":["sha256//x"]}"#).unwrap_err();
    }
}
