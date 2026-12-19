//! The caller's key material for an `encrypt` injection: a chain, a subject and the
//! key usage the policy names.
//!
//! `rustls-webpki` checks the chain, the dates and the signature algorithms. It does not
//! look at the end-entity `keyUsage` extension, nor compare anything in the subject, so
//! both are read here, from the DER, with the same rules a parser would apply.

use std::time::{Duration, SystemTime};

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, TrustAnchor, UnixTime};
use seal_format::policy::{KeyUsageBit, SpkiPin};
use zeroize::Zeroizing;

use crate::error::{BrokerError, ErrorCode};
use seal_format::FieldName;

/// The most a certificate, an intermediate or a key may be.
use seal_format::policy::MAX_CERTIFICATE_BYTES;

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const OID: u8 = 0x06;
const BIT_STRING: u8 = 0x03;
const OCTET_STRING: u8 = 0x04;
const EXTENSIONS: u8 = 0xA3;

/// `keyUsage`, in the X.509 module `2.5.29.15`.
const KEY_USAGE_OID: &[u8] = &[0x55, 0x1D, 0x0F];
/// `extKeyUsage`, in the X.509 module `2.5.29.37`.
const EXT_KEY_USAGE_OID: &[u8] = &[0x55, 0x1D, 0x25];

/// A key the plaintext may be encrypted to.
pub(crate) struct RecipientKey {
    /// The DER `SubjectPublicKeyInfo`, which OAEP encrypts to.
    pub spki: Vec<u8>,
    /// Its SHA-256, which a pin names.
    pub spki_sha256: [u8; 32],
    /// The SHA-256 of the whole certificate, when the key came from one.
    pub cert_sha256: Option<[u8; 32]>,
}

/// Reads the key material a caller sent for a `pinned` recipient, and refuses anything
/// the policy does not pin.
pub(crate) fn pinned_key(
    material: &[u8],
    pins: &[SpkiPin],
    field: &FieldName,
) -> Result<RecipientKey, BrokerError> {
    deny_if(
        !material.is_empty() && material.len() <= MAX_CERTIFICATE_BYTES,
        field,
    )?;
    let (spki, cert_sha256) = key_material(material, field)?;
    let spki_sha256 = sha256(&spki);
    if !pins.iter().any(|pin| pin.hash() == &spki_sha256) {
        return Err(BrokerError::for_field(
            ErrorCode::PolicyDenied,
            "the key is not one the policy pins",
            field,
        ));
    }
    Ok(RecipientKey {
        spki,
        spki_sha256,
        cert_sha256,
    })
}

/// What the policy holds a certificate to.
pub(crate) struct Terms<'a> {
    /// The certificates to chain to, in PEM.
    pub anchors: &'a [String],
    /// Subject attributes the certificate must carry, by dotted OID.
    pub subject: &'a [(String, String)],
    /// Key usage bits it must have.
    pub key_usage: &'a [KeyUsageBit],
    /// Extended key usages, at least one of which it must carry.
    pub eku: &'a [String],
}

/// Verifies the certificate a caller sent for a `certificate` recipient: it must chain
/// to one of the anchors, be valid now, and carry the subject attributes, the key usage
/// bits and the extended key usage the policy names.
pub(crate) fn certificate_key(
    material: &[u8],
    intermediates: &[Vec<u8>],
    terms: &Terms<'_>,
    now: SystemTime,
    field: &FieldName,
) -> Result<RecipientKey, BrokerError> {
    let Terms {
        anchors,
        subject,
        key_usage,
        eku,
    } = *terms;
    deny_if(
        !material.is_empty() && material.len() <= MAX_CERTIFICATE_BYTES,
        field,
    )?;
    deny_if(
        intermediates.len() <= seal_format::policy::MAX_INTERMEDIATES,
        field,
    )?;
    deny_if(
        subject.len() <= seal_format::policy::MAX_SUBJECT_ATTRIBUTES,
        field,
    )?;
    deny_if(eku.len() <= seal_format::policy::MAX_EKU, field)?;
    deny_if(anchors.len() <= seal_format::policy::MAX_ANCHORS, field)?;

    let cert = certificate_of(material).ok_or_else(|| denied(field))?;
    let mut chain = Vec::with_capacity(intermediates.len());
    for intermediate in intermediates {
        deny_if(intermediate.len() <= MAX_CERTIFICATE_BYTES, field)?;
        chain.push(certificate_of(intermediate).ok_or_else(|| denied(field))?);
    }
    let anchor_certs: Vec<CertificateDer<'static>> = anchors
        .iter()
        .map(|anchor| certificate_of(anchor.as_bytes()).ok_or_else(|| denied(field)))
        .collect::<Result<_, _>>()?;
    // An anchor must be a certificate a trusted anchor can be made from: a self-signed
    // end-entity, without the CA bit, cannot stand in for one.
    let roots: Vec<TrustAnchor<'_>> = anchor_certs
        .iter()
        .map(|der| anchor_of(der).ok_or_else(|| denied(field)))
        .collect::<Result<_, _>>()?;

    verify_chain(&cert, &chain, &roots, now).map_err(|_| {
        BrokerError::for_field(
            ErrorCode::PolicyDenied,
            "the certificate does not chain to an anchor the policy names",
            field,
        )
    })?;

    let attributes = subject_attributes(&cert).ok_or_else(|| denied(field))?;
    for (oid, value) in subject {
        let found = attributes
            .iter()
            .any(|(written, present)| written == oid && present == value);
        if !found {
            return Err(BrokerError::for_field(
                ErrorCode::PolicyDenied,
                "the certificate's subject is not the one the policy names",
                field,
            ));
        }
    }

    if !key_usage.is_empty() {
        let usage = key_usage_bits(&cert).ok_or_else(|| {
            BrokerError::for_field(
                ErrorCode::PolicyDenied,
                "the certificate has no key usage the policy names",
                field,
            )
        })?;
        for bit in key_usage {
            let index = bit_index(*bit);
            if usage & (1 << index) == 0 {
                return Err(BrokerError::for_field(
                    ErrorCode::PolicyDenied,
                    "the certificate's key usage is not the one the policy names",
                    field,
                ));
            }
        }
    }

    if !eku.is_empty() {
        let present = extended_key_usages(&cert).ok_or_else(|| {
            BrokerError::for_field(
                ErrorCode::PolicyDenied,
                "the certificate has no extended key usage the policy names",
                field,
            )
        })?;
        if !eku.iter().any(|oid| present.contains(oid)) {
            return Err(BrokerError::for_field(
                ErrorCode::PolicyDenied,
                "the certificate has no extended key usage the policy names",
                field,
            ));
        }
    }

    let spki = spki_of_certificate(&cert)
        .ok_or_else(|| denied(field))?
        .to_vec();
    Ok(RecipientKey {
        spki_sha256: sha256(&spki),
        spki,
        cert_sha256: Some(sha256(&cert)),
    })
}

fn denied(field: &FieldName) -> BrokerError {
    BrokerError::for_field(
        ErrorCode::PolicyDenied,
        "the certificate the caller sent is not one the policy allows",
        field,
    )
}

fn deny_if(condition: bool, field: &FieldName) -> Result<(), BrokerError> {
    if condition {
        Ok(())
    } else {
        Err(BrokerError::for_field(
            ErrorCode::BadRequest,
            "the key material is too large or malformed",
            field,
        ))
    }
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    use aws_lc_rs::digest;
    digest::digest(&digest::SHA256, bytes)
        .as_ref()
        .try_into()
        .unwrap_or([0; 32])
}

/// The SPKI and certificate hash of what the caller sent: a certificate, or a bare
/// `SubjectPublicKeyInfo`.
fn key_material(
    material: &[u8],
    field: &FieldName,
) -> Result<(Vec<u8>, Option<[u8; 32]>), BrokerError> {
    if let Some(cert) = certificate_of(material) {
        let spki = spki_of_certificate(&cert)
            .ok_or_else(|| denied(field))?
            .to_vec();
        let hash = sha256(&cert);
        return Ok((spki, Some(hash)));
    }
    let der = base64_or_pem_bytes(material).ok_or_else(|| denied(field))?;
    if let Some(spki) = spki_of_certificate(&der) {
        let spki = spki.to_vec();
        let hash = sha256(&der);
        return Ok((spki, Some(hash)));
    }
    Ok((der, None))
}

/// One certificate, from PEM or base64 DER.
fn certificate_of(material: &[u8]) -> Option<CertificateDer<'static>> {
    if material.starts_with(b"-----BEGIN ") {
        return CertificateDer::pem_slice_iter(material).next()?.ok();
    }
    let der = base64_or_pem_bytes(material)?;
    // Only a certificate parses as one; a bare SPKI does not.
    spki_of_certificate(&der)?;
    Some(CertificateDer::from(der))
}

/// DER bytes from base64, as a caller may send them on one line.
fn base64_or_pem_bytes(material: &[u8]) -> Option<Vec<u8>> {
    let compact: Vec<u8> = material
        .iter()
        .copied()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    STANDARD.decode(compact).ok()
}

fn anchor_of<'a>(der: &'a CertificateDer<'a>) -> Option<TrustAnchor<'a>> {
    webpki::anchor_from_trusted_cert(der).ok()
}

/// Accepts any extended key usage: what the certificate carries is checked in this
/// module, so that a policy may name none.
struct AnyUsage;

impl webpki::ExtendedKeyUsageValidator for AnyUsage {
    fn validate(&self, _usage: webpki::KeyPurposeIdIter<'_, '_>) -> Result<(), webpki::Error> {
        Ok(())
    }
}

fn verify_chain(
    cert: &CertificateDer<'_>,
    intermediates: &[CertificateDer<'_>],
    anchors: &[TrustAnchor<'_>],
    now: SystemTime,
) -> Result<(), webpki::Error> {
    let end_entity = webpki::EndEntityCert::try_from(cert)?;
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let since_epoch = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap_or(Duration::ZERO);
    end_entity.verify_for_usage(
        provider.signature_verification_algorithms.all,
        anchors,
        intermediates,
        UnixTime::since_unix_epoch(since_epoch),
        AnyUsage,
        None,
        None,
    )?;
    Ok(())
}

/// The bit a policy's key usage names, as X.509 numbers them.
fn bit_index(bit: KeyUsageBit) -> u16 {
    match bit {
        KeyUsageBit::DigitalSignature => 0,
        KeyUsageBit::NonRepudiation => 1,
        KeyUsageBit::KeyEncipherment => 2,
        KeyUsageBit::DataEncipherment => 3,
        KeyUsageBit::KeyAgreement => 4,
    }
}

// DER, read only as far as a certificate's subject, key usage and public key.

/// One DER value.
#[derive(Clone, Copy)]
struct Value<'a> {
    tag: u8,
    contents: &'a [u8],
    /// The whole value as written, tag and length included: what a pin hashes.
    written: &'a [u8],
}

fn value(input: &[u8]) -> Option<(Value<'_>, &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7F);
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let (written, rest) = rest.split_at(count);
        let mut length = 0_usize;
        for byte in written {
            length = (length << 8) | usize::from(*byte);
        }
        (length, rest)
    };
    if rest.len() < length {
        return None;
    }
    let (contents, rest) = rest.split_at(length);
    let written = &input[..input.len() - rest.len()];
    Some((
        Value {
            tag,
            contents,
            written,
        },
        rest,
    ))
}

fn values(mut input: &[u8]) -> Option<Vec<Value<'_>>> {
    let mut out = Vec::new();
    while !input.is_empty() {
        let (item, rest) = value(input)?;
        out.push(item);
        input = rest;
    }
    Some(out)
}

/// The three fields of a certificate, or `None` if what was sent is not one.
fn certificate_fields(der: &[u8]) -> Option<(Value<'_>, Value<'_>)> {
    let (certificate, rest) = value(der)?;
    if certificate.tag != SEQUENCE || !rest.is_empty() {
        return None;
    }
    let fields = values(certificate.contents)?;
    if fields.len() != 3 || fields[1].tag != SEQUENCE || fields[2].tag != BIT_STRING {
        return None;
    }
    Some((certificate, fields[0]))
}

fn tbs_fields(tbs: Value<'_>) -> Option<Vec<Value<'_>>> {
    if tbs.tag != SEQUENCE {
        return None;
    }
    let mut fields = values(tbs.contents)?;
    if fields.first()?.tag == 0xA0 {
        fields.remove(0);
    }
    // serialNumber, signature, issuer, validity, subject, subjectPublicKeyInfo
    if fields.len() < 6 {
        return None;
    }
    Some(fields)
}

/// The DER `SubjectPublicKeyInfo` of a certificate, as written.
fn spki_of_certificate(der: &[u8]) -> Option<&[u8]> {
    let (_, tbs) = certificate_fields(der)?;
    let fields = tbs_fields(tbs)?;
    let spki = fields.get(5)?;
    (spki.tag == SEQUENCE).then_some(spki.written)
}

/// The subject's attributes, each with the dotted OID it is named by and its text.
fn subject_attributes(der: &[u8]) -> Option<Vec<(String, String)>> {
    let (_, tbs) = certificate_fields(der)?;
    let fields = tbs_fields(tbs)?;
    let subject = fields.get(4)?;
    if subject.tag != SEQUENCE {
        return None;
    }
    let mut out = Vec::new();
    for rdn in values(subject.contents)? {
        if rdn.tag != SET {
            return None;
        }
        for attribute in values(rdn.contents)? {
            if attribute.tag != SEQUENCE {
                return None;
            }
            let parts = values(attribute.contents)?;
            let name = parts.first()?;
            let text = parts.get(1)?;
            if name.tag != OID {
                return None;
            }
            out.push((dotted_oid(name.contents)?, string_of(*text)?));
        }
    }
    Some(out)
}

/// The `keyUsage` extension's bits, as a mask; `None` when the certificate has none.
fn key_usage_bits(der: &[u8]) -> Option<u16> {
    let extension = extension(der, KEY_USAGE_OID)?;
    let (bits, rest) = value(extension)?;
    if bits.tag != BIT_STRING || !rest.is_empty() || bits.contents.is_empty() {
        return None;
    }
    let unused = usize::from(bits.contents[0]);
    let bytes = &bits.contents[1..];
    if bytes.is_empty() || unused > 7 {
        return None;
    }
    let mut mask = 0_u16;
    for (index, byte) in bytes.iter().take(2).enumerate() {
        for bit in 0..8 {
            if byte & (0x80 >> bit) != 0 {
                mask |= 1 << (index * 8 + bit);
            }
        }
    }
    Some(mask)
}

/// The `extKeyUsage` extension's OIDs, dotted.
fn extended_key_usages(der: &[u8]) -> Option<Vec<String>> {
    let extension = extension(der, EXT_KEY_USAGE_OID)?;
    let (list, rest) = value(extension)?;
    if list.tag != SEQUENCE || !rest.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    for oid in values(list.contents)? {
        if oid.tag != OID {
            return None;
        }
        out.push(dotted_oid(oid.contents)?);
    }
    Some(out)
}

/// The contents of one extension, by OID.
fn extension<'a>(der: &'a [u8], oid: &[u8]) -> Option<&'a [u8]> {
    let (_, tbs) = certificate_fields(der)?;
    let fields = tbs_fields(tbs)?;
    let extensions = fields.iter().find(|field| field.tag == EXTENSIONS)?;
    let (list, rest) = value(extensions.contents)?;
    if list.tag != SEQUENCE || !rest.is_empty() {
        return None;
    }
    for extension in values(list.contents)? {
        if extension.tag != SEQUENCE {
            return None;
        }
        let parts = values(extension.contents)?;
        let name = parts.first()?;
        let body = parts.last()?;
        if name.tag != OID || body.tag != OCTET_STRING {
            return None;
        }
        if name.contents == oid {
            return Some(body.contents);
        }
    }
    None
}

fn dotted_oid(bytes: &[u8]) -> Option<String> {
    let mut arcs: Vec<u128> = Vec::new();
    let mut arc = 0_u128;
    let mut started = false;
    for &byte in bytes {
        // Canonical DER forbids a leading 0x80 padding byte in base-128 arcs.
        if !started && byte == 0x80 {
            return None;
        }
        started = true;
        arc = arc.checked_shl(7)?.checked_add(u128::from(byte & 0x7F))?;
        if byte & 0x80 == 0 {
            arcs.push(arc);
            arc = 0;
            started = false;
        }
    }
    if started {
        return None;
    }
    let first = *arcs.first()?;
    let (one, two) = if first < 40 {
        (0, first)
    } else if first < 80 {
        (1, first - 40)
    } else {
        (2, first - 80)
    };
    let mut written = format!("{one}.{two}");
    for arc in &arcs[1..] {
        written.push('.');
        written.push_str(&arc.to_string());
    }
    Some(written)
}

/// A string value of an attribute, which is one of the types X.520 names.
fn string_of(value: Value<'_>) -> Option<String> {
    if value.contents.len() > MAX_CERTIFICATE_BYTES {
        return None;
    }
    match value.tag {
        0x0C => std::str::from_utf8(value.contents).ok().map(str::to_owned),
        0x12 | 0x13 | 0x14 | 0x16 => std::str::from_utf8(value.contents).ok().map(str::to_owned),
        0x1E => {
            let (pairs, remainder) = value.contents.as_chunks::<2>();
            if !remainder.is_empty() {
                return None;
            }
            char::decode_utf16(pairs.iter().map(|pair| u16::from_be_bytes(*pair)))
                .collect::<Result<String, _>>()
                .ok()
        }
        0x1C => {
            let (quads, remainder) = value.contents.as_chunks::<4>();
            if !remainder.is_empty() {
                return None;
            }
            quads
                .iter()
                .map(|quad| char::from_u32(u32::from_be_bytes(*quad)))
                .collect()
        }
        _ => None,
    }
}

/// The base64 of a hash, as a key id is written.
pub(crate) fn base64_of(hash: &[u8; 32]) -> Zeroizing<String> {
    Zeroizing::new(STANDARD.encode(hash))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attribute(tag: u8, contents: &'static [u8]) -> Value<'static> {
        Value {
            tag,
            contents,
            written: contents,
        }
    }

    #[test]
    fn an_object_identifier_is_written_as_its_arcs() {
        assert_eq!(dotted_oid(&[0x55, 0x04, 0x03]).as_deref(), Some("2.5.4.3"));
        assert_eq!(dotted_oid(&[0x55, 0x04, 0x61]).as_deref(), Some("2.5.4.97"));
        assert_eq!(
            dotted_oid(&[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02]).as_deref(),
            Some("1.3.6.1.5.5.7.3.2")
        );
        // 2.9 is one byte: 40 * 2 + 9.
        assert_eq!(dotted_oid(&[0x59, 0x10]).as_deref(), Some("2.9.16"));
        // A leading 0x80 padding byte is not canonical DER, and an empty OID is nothing.
        assert_eq!(dotted_oid(&[0x80, 0x01]), None);
        assert_eq!(dotted_oid(&[]), None);
    }

    #[test]
    fn an_attribute_value_is_decoded_from_the_string_types_x520_names() {
        assert_eq!(
            string_of(attribute(0x0C, b"caf\xc3\xa9")).as_deref(),
            Some("café")
        );
        assert_eq!(
            string_of(attribute(0x13, b"VATXX-0000000000")).as_deref(),
            Some("VATXX-0000000000")
        );
        assert_eq!(
            string_of(attribute(0x16, b"a@example.com")).as_deref(),
            Some("a@example.com")
        );
        assert_eq!(
            string_of(attribute(0x12, b"12345")).as_deref(),
            Some("12345")
        );
        assert_eq!(
            string_of(attribute(0x14, b"plain")).as_deref(),
            Some("plain")
        );
        // BMPString and UniversalString are UTF-16 and UTF-32, which is how a name with
        // an accent may arrive.
        assert_eq!(
            string_of(attribute(0x1E, &[0x00, 0x41])).as_deref(),
            Some("A")
        );
        assert_eq!(
            string_of(attribute(0x1E, &[0x03, 0xA9])).as_deref(),
            Some("Ω")
        );
        assert_eq!(
            string_of(attribute(0x1C, &[0x00, 0x00, 0x00, 0x41])).as_deref(),
            Some("A")
        );
        // A type X.520 does not name, and a BMPString with half a character, are both
        // nothing: the attribute is then missing, and a policy that names it refuses.
        assert_eq!(string_of(attribute(0x17, b"2026")), None);
        assert_eq!(string_of(attribute(0x1E, &[0x00])), None);
        assert_eq!(string_of(attribute(0x0C, b"\xff")), None);
    }
}
