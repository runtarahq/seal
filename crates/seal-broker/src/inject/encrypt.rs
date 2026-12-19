//! The `encrypt` injection: a plaintext built from the secret and the caller's values,
//! encrypted to a key the policy vouches for.
//!
//! Everything the caller sends is read first, and the certificate it names is checked
//! before the secret is opened, so a caller can never learn anything about the plaintext
//! by choosing the key.

mod cert;

use std::time::SystemTime;

use aws_lc_rs::rsa::{OAEP_SHA256_MGF1SHA256, OaepPublicEncryptingKey, PublicEncryptingKey};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use seal_format::policy::Inject;
use seal_format::policy::{
    EncryptKeyId, EncryptPiece, EncryptRecipient, EncryptScheme, EncryptSource, EncryptTarget,
    EncryptTemplate, KeyIdEncoding,
};
use seal_format::{FieldName, Secret};
use zeroize::Zeroizing;

use crate::error::{BrokerError, ErrorCode};
use crate::json::Node;

/// The most a caller value may be, before it is refused.
pub(crate) const MAX_CALLER_VALUE_BYTES: usize = 256;

/// What an `encrypt` rule is held to, read from its policy.
#[derive(Clone, Debug)]
pub(crate) struct Plan {
    pub(crate) template: EncryptTemplate,
    pub(crate) scheme: EncryptScheme,
    pub(crate) recipient: EncryptRecipient,
    pub(crate) into: EncryptTarget,
    pub(crate) key_id_into: Option<EncryptKeyId>,
}

/// What an `encrypt` rule writes into the request, built before the secret is dropped.
pub struct Encrypted {
    /// The name of the scheme it was encrypted with, for the audit record.
    pub(crate) scheme: &'static str,
    // A ciphertext is public, but it is kept in a wiped buffer anyway.
    /// The ciphertext, in padded standard base64.
    pub(crate) ciphertext: Zeroizing<String>,
    /// The key's fingerprint, when the policy asks for one.
    pub(crate) key_id: Option<Zeroizing<String>>,
    /// The pointer the ciphertext goes to.
    pub(crate) into: String,
    /// The pointer the fingerprint goes to.
    pub(crate) key_id_into: Option<String>,
    /// The pointers the caller's key material is read from, which are then removed.
    pub(crate) removes: Vec<String>,
}

impl Plan {
    /// The plan of a rule's injection, if it encrypts.
    pub(crate) fn of(inject: &Inject) -> Option<Self> {
        let Inject::Encrypt {
            plaintext,
            scheme,
            recipient,
            into,
            key_id_into,
        } = inject
        else {
            return None;
        };
        Some(Self {
            template: EncryptTemplate::parse(plaintext).ok()?,
            scheme: *scheme,
            recipient: recipient.clone(),
            into: into.clone(),
            key_id_into: key_id_into.clone(),
        })
    }

    /// Reads the caller's key material, checks it as the policy says, and encrypts the
    /// plaintext to it. The secret is opened for the encryption alone.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::BadRequest`] if the body is not an object, a caller value is
    /// missing, is not a scalar or is too long, and [`ErrorCode::PolicyDenied`] if the
    /// key, the certificate or the plaintext's length is not one the policy allows.
    pub(crate) fn encrypt(
        &self,
        secret: &Secret,
        body: &[u8],
        now: SystemTime,
        field: &FieldName,
    ) -> Result<Encrypted, BrokerError> {
        let mut document =
            Node::parse(body).ok_or_else(|| bad_request("body is not valid JSON", field))?;
        if !document.is_object() {
            return Err(bad_request(
                "an encrypted field needs a JSON body that is an object",
                field,
            ));
        }

        let mut removes = Vec::new();
        let key = match &self.recipient {
            EncryptRecipient::Pinned { spki_sha256, from } => {
                let material = self.source(&mut document, from, field)?;
                removes.push(pointer_of(from).to_owned());
                cert::pinned_key(&material, spki_sha256, field)?
            }
            EncryptRecipient::Certificate {
                from,
                intermediates_from,
                anchors,
                subject,
                key_usage,
                eku,
            } => {
                let material = self.source(&mut document, from, field)?;
                removes.push(pointer_of(from).to_owned());
                let intermediates = match intermediates_from {
                    Some(source) => {
                        removes.push(pointer_of(source).to_owned());
                        self.intermediates(&mut document, source, field)?
                    }
                    None => Vec::new(),
                };
                let subject: Vec<(String, String)> = subject
                    .iter()
                    .map(|(oid, value)| (oid.clone(), value.clone()))
                    .collect();
                cert::certificate_key(
                    &material,
                    &intermediates,
                    &cert::Terms {
                        anchors,
                        subject: &subject,
                        key_usage,
                        eku,
                    },
                    now,
                    field,
                )?
            }
        };

        // The caller's values, read before the secret is opened.
        let mut values: Vec<Zeroizing<Vec<u8>>> = Vec::new();
        for pointer in self.template.pointers() {
            let value = document
                .scalar_mut(pointer)
                .map_err(|_| bad_request("the body cannot be read", field))?
                .ok_or_else(|| {
                    BrokerError::for_field(
                        ErrorCode::BadRequest,
                        "a value the plaintext needs is missing or is not a scalar",
                        field,
                    )
                })?;
            if value.len() > MAX_CALLER_VALUE_BYTES {
                return Err(bad_request(
                    "a caller value in the plaintext is too long",
                    field,
                ));
            }
            values.push(value);
        }

        let public = PublicEncryptingKey::from_der(&key.spki).map_err(|_| {
            BrokerError::for_field(
                ErrorCode::PolicyDenied,
                "the key is not an RSA key that can encrypt",
                field,
            )
        })?;
        let public = OaepPublicEncryptingKey::new(public).map_err(|_| {
            BrokerError::for_field(
                ErrorCode::PolicyDenied,
                "the key is not an RSA key that can encrypt",
                field,
            )
        })?;
        let longest = public.max_plaintext_size(&OAEP_SHA256_MGF1SHA256);

        // What the caller controls is refused before the secret is opened, so its own
        // over-length values cost nothing and say nothing about the secret.
        let carried = self
            .template
            .pieces()
            .iter()
            .map(|piece| match piece {
                EncryptPiece::Text(text) => text.len(),
                // One byte is the shortest a secret can be.
                EncryptPiece::Secret => 1,
                EncryptPiece::Body(_) => 0,
            })
            .sum::<usize>()
            + values.iter().map(|value| value.len()).sum::<usize>();
        if carried > longest {
            return Err(bad_request(
                "the plaintext is longer than the key can encrypt",
                field,
            ));
        }

        let ciphertext = secret.expose(|bytes| {
            let mut plaintext = Zeroizing::new(Vec::with_capacity(
                bytes.len() + values.iter().map(|value| value.len()).sum::<usize>() + 64,
            ));
            let mut next = values.iter();
            for piece in self.template.pieces() {
                match piece {
                    EncryptPiece::Text(text) => plaintext.extend_from_slice(text.as_bytes()),
                    EncryptPiece::Secret => plaintext.extend_from_slice(bytes),
                    EncryptPiece::Body(_) => {
                        if let Some(value) = next.next() {
                            plaintext.extend_from_slice(value);
                        }
                    }
                }
            }
            if plaintext.len() > longest {
                // The same message whatever made it too long, so the error says only
                // that it is. A caller that grows its own value until this appears can
                // still bound the secret's length by the difference: see the threat
                // model, where that is accepted. Padding would close it and break every
                // provider that reads an exact plaintext.
                return Err(bad_request(
                    "the plaintext is longer than the key can encrypt",
                    field,
                ));
            }
            let mut out = Zeroizing::new(vec![0_u8; public.ciphertext_size()]);
            let written = public
                .encrypt(&OAEP_SHA256_MGF1SHA256, &plaintext, &mut out, None)
                .map_err(|_| {
                    BrokerError::for_field(
                        ErrorCode::PolicyDenied,
                        "the plaintext could not be encrypted to the key",
                        field,
                    )
                })?;
            Ok(Zeroizing::new(STANDARD.encode(written)))
        })?;

        let key_id = match &self.key_id_into {
            Some(target) => {
                let hash = match target.encoding {
                    KeyIdEncoding::SpkiSha256Base64 => Some(&key.spki_sha256),
                    KeyIdEncoding::CertSha256Base64 => key.cert_sha256.as_ref(),
                };
                let hash = hash.ok_or_else(|| {
                    BrokerError::for_field(
                        ErrorCode::PolicyDenied,
                        "the key is not a certificate, so it has no certificate id",
                        field,
                    )
                })?;
                Some(cert::base64_of(hash))
            }
            None => None,
        };

        Ok(Encrypted {
            scheme: self.scheme.as_str(),
            ciphertext,
            key_id,
            into: pointer_of_target(&self.into, field)?.to_owned(),
            key_id_into: self
                .key_id_into
                .as_ref()
                .map(|target| pointer_of_target(&target.target, field))
                .transpose()?
                .map(str::to_owned),
            removes,
        })
    }

    /// One scalar the caller sent, for the key material.
    fn source(
        &self,
        document: &mut Node<'_>,
        source: &EncryptSource,
        field: &FieldName,
    ) -> Result<Zeroizing<Vec<u8>>, BrokerError> {
        let pointer = pointer_of(source);
        let value = document
            .scalar_mut(pointer)
            .map_err(|_| bad_request("the body cannot be read", field))?
            .ok_or_else(|| {
                BrokerError::for_field(
                    ErrorCode::BadRequest,
                    "the key material the policy names is missing",
                    field,
                )
            })?;
        if value.len() > seal_format::policy::MAX_CERTIFICATE_BYTES {
            return Err(bad_request("the key material is too large", field));
        }
        Ok(value)
    }

    /// The intermediate certificates the caller sent, as a JSON array of strings.
    fn intermediates(
        &self,
        document: &mut Node<'_>,
        source: &EncryptSource,
        field: &FieldName,
    ) -> Result<Vec<Vec<u8>>, BrokerError> {
        let pointer = pointer_of(source);
        let node = document
            .pointer_mut(pointer)
            .map_err(|_| bad_request("the body cannot be read", field))?
            .ok_or_else(|| bad_request("the intermediate certificates are missing", field))?;
        if !node.is_array() {
            return Err(bad_request(
                "the intermediate certificates are not an array",
                field,
            ));
        }
        let mut out = Vec::new();
        for index in 0..=seal_format::policy::MAX_INTERMEDIATES {
            let item = format!("{pointer}/{index}");
            let Some(value) = document
                .scalar_mut(&item)
                .map_err(|_| bad_request("the body cannot be read", field))?
            else {
                break;
            };
            if index == seal_format::policy::MAX_INTERMEDIATES {
                return Err(bad_request(
                    "the caller sent too many intermediate certificates",
                    field,
                ));
            }
            if value.len() > seal_format::policy::MAX_CERTIFICATE_BYTES {
                return Err(bad_request(
                    "an intermediate certificate is too large",
                    field,
                ));
            }
            out.push(value.to_vec());
        }
        Ok(out)
    }
}

/// The pointer an encryption writes to. A form field cannot hold it: the key material
/// comes from the JSON body, so the body is JSON.
fn pointer_of_target<'a>(
    target: &'a EncryptTarget,
    field: &FieldName,
) -> Result<&'a str, BrokerError> {
    match target {
        EncryptTarget::JsonField(pointer) => Ok(pointer),
        EncryptTarget::FormField(_) => Err(BrokerError::for_field(
            ErrorCode::PolicyDenied,
            "an encryption writes into a JSON body",
            field,
        )),
    }
}

fn pointer_of(source: &EncryptSource) -> &str {
    match source {
        EncryptSource::JsonField(pointer) => pointer,
    }
}

fn bad_request(reason: &'static str, field: &FieldName) -> BrokerError {
    BrokerError::for_field(ErrorCode::BadRequest, reason, field)
}
