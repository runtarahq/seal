//! Who may call, and which keysets each may use.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use seal_format::KeysetId;

use crate::config::{CallerConfig, Operation};

/// How a connection's caller was identified.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Identity {
    /// A Unix socket peer's uid.
    Uid(u32),
    /// A TLS client certificate's subject, normalised.
    Subject(String),
    /// A subject alternative name of a TLS client certificate: `uri:` and the URI as
    /// written, or `dns:` and the name in lower case.
    San(String),
}

impl Identity {
    /// The identity a configured `cert_san` names. One with a colon is a URI, since a
    /// DNS name has none.
    #[must_use]
    pub fn san(configured: &str) -> Self {
        if configured.contains(':') {
            Self::San(format!("uri:{configured}"))
        } else {
            Self::San(format!("dns:{}", configured.to_ascii_lowercase()))
        }
    }
}

/// A known caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caller {
    /// The name in audit records.
    pub name: String,
    all_keysets: bool,
    keysets: Vec<KeysetId>,
    /// What it may do with a value, if the configuration says: `None` for everything.
    operations: Option<Vec<Operation>>,
    /// Whether it may make and rotate keys.
    pub admin: bool,
    /// The keysets its administrative calls are held to, if the configuration names
    /// any: `None` for every keyset, and `Some` with whether `*` was among them.
    admin_keysets: Option<(bool, Vec<KeysetId>)>,
    /// Whether it may destroy the keysets it may use.
    pub destroy_keysets: bool,
}

impl Caller {
    /// Whether it may use a keyset.
    #[must_use]
    pub fn may_use(&self, keyset: &KeysetId) -> bool {
        self.all_keysets || self.keysets.contains(keyset)
    }

    /// Whether it may do this with the values of the keysets it may use.
    #[must_use]
    pub fn may(&self, operation: Operation) -> bool {
        self.operations
            .as_ref()
            .is_none_or(|listed| listed.contains(&operation))
    }

    /// Whether it may make, rotate or list the keys of a keyset: an admin caller, for
    /// every keyset unless its configuration names the ones it administers.
    #[must_use]
    pub fn may_administer(&self, keyset: &KeysetId) -> bool {
        self.admin
            && self
                .admin_keysets
                .as_ref()
                .is_none_or(|(all, listed)| *all || listed.contains(keyset))
    }
}

/// Every known caller, by identity.
#[derive(Clone, Debug, Default)]
pub struct CallerMap {
    callers: BTreeMap<Identity, Caller>,
}

impl CallerMap {
    /// Builds the map. The configuration has been checked, so identifiers are valid.
    #[must_use]
    pub fn new(configs: &[CallerConfig]) -> Self {
        let callers = configs
            .iter()
            .filter_map(|config| {
                let identity = match (&config.unix_uid, &config.cert_subject, &config.cert_san) {
                    (Some(uid), None, None) => Identity::Uid(*uid),
                    (None, Some(subject), None) => Identity::Subject(normalise_subject(subject)),
                    (None, None, Some(name)) => Identity::san(name),
                    _ => return None,
                };
                let caller = Caller {
                    name: config.name.clone(),
                    all_keysets: config.keysets.iter().any(|keyset| keyset == "*"),
                    keysets: config
                        .keysets
                        .iter()
                        .filter_map(|keyset| KeysetId::new(keyset.clone()).ok())
                        .collect(),
                    operations: config.operations.clone(),
                    admin: config.admin,
                    admin_keysets: config.admin_keysets.as_ref().map(|listed| {
                        (
                            listed.iter().any(|keyset| keyset == "*"),
                            listed
                                .iter()
                                .filter_map(|keyset| KeysetId::new(keyset.clone()).ok())
                                .collect(),
                        )
                    }),
                    destroy_keysets: config.destroy_keysets,
                };
                Some((identity, caller))
            })
            .collect();
        Self { callers }
    }

    /// The caller with this identity, if it is known.
    #[must_use]
    pub fn get(&self, identity: &Identity) -> Option<&Caller> {
        self.callers.get(identity)
    }

    /// The one identity among a certificate's that is a known caller. `None` if none
    /// is, or if the certificate is two callers at once, which is then neither.
    #[must_use]
    pub fn identify(&self, identities: Vec<Identity>) -> Option<Identity> {
        let mut known = identities
            .into_iter()
            .filter(|identity| self.callers.contains_key(identity));
        match (known.next(), known.next()) {
            (Some(identity), None) => Some(identity),
            _ => None,
        }
    }
}

/// Puts a subject in one form: no spaces around separators, attribute names in upper
/// case. `CN=app, O=Example` and `cn=app,O=Example` become `CN=app,O=Example`.
#[must_use]
pub fn normalise_subject(subject: &str) -> String {
    subject
        .split(',')
        .map(|part| {
            let part = part.trim();
            match part.split_once('=') {
                Some((name, value)) => {
                    format!("{}={}", name.trim().to_ascii_uppercase(), value.trim())
                }
                None => part.to_owned(),
            }
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// A verified DER-encoded certificate's subject in the form [`normalise_subject`] gives
/// a configured one, built from its attributes rather than from text, so that a value
/// cannot pass for an attribute boundary.
///
/// `None` if the certificate cannot be parsed, or for a subject that has no such form,
/// which no caller can then be: one with no attributes or a multi-valued one, or with a
/// value that is not text, is empty, holds a comma, or starts or ends with whitespace.
#[must_use]
pub fn certificate_subject(cert_der: &[u8]) -> Option<String> {
    let (subject_der, _) = parse_tbs_subject_and_extensions(cert_der)?;
    parse_subject_name(subject_der)
}

/// Every identity a verified DER-encoded client certificate has: its subject, if that
/// has a form a caller can be configured with, and each URI and DNS name among its
/// subject alternative names.
#[must_use]
pub fn certificate_identities(cert_der: &[u8]) -> Vec<Identity> {
    let Some((subject_der, extensions_der)) = parse_tbs_subject_and_extensions(cert_der) else {
        return Vec::new();
    };
    let mut identities: Vec<Identity> = parse_subject_name(subject_der)
        .map(Identity::Subject)
        .into_iter()
        .collect();
    if let Some(extensions_der) = extensions_der
        && let Some(sans) = parse_san_identities(extensions_der)
    {
        for identity in sans {
            if !identities.contains(&identity) {
                identities.push(identity);
            }
        }
    }
    identities
}

// --- Minimal strict DER X.509 parser (RFC 5280) for already-verified certificates ---

const TAG_BOOLEAN: u8 = 0x01;
const TAG_INTEGER: u8 = 0x02;
const TAG_BIT_STRING: u8 = 0x03;
const TAG_OCTET_STRING: u8 = 0x04;
const TAG_OID: u8 = 0x06;
const TAG_UTF8_STRING: u8 = 0x0c;
const TAG_NUMERIC_STRING: u8 = 0x12;
const TAG_PRINTABLE_STRING: u8 = 0x13;
const TAG_IA5_STRING: u8 = 0x16;
const TAG_UNIVERSAL_STRING: u8 = 0x1c;
const TAG_BMP_STRING: u8 = 0x1e;
const TAG_SEQUENCE: u8 = 0x30;
const TAG_SET: u8 = 0x31;

/// `id-ce-subjectAltName` (`2.5.29.17`).
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];

/// Reads one canonical DER tag-length-value element, returning `(tag, value, rest)`.
fn read_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    // Reject high-tag-number form (unused in X.509 structure fields we read).
    if tag & 0x1f == 0x1f {
        return None;
    }
    let (&first_len, rest) = rest.split_first()?;
    let (len, rest) = if first_len < 0x80 {
        (usize::from(first_len), rest)
    } else {
        let count = usize::from(first_len & 0x7f);
        // Reject indefinite length (0) and lengths > 4 bytes.
        if count == 0 || count > 4 {
            return None;
        }
        let (len_bytes, rest) = rest.split_at_checked(count)?;
        // Canonical DER: no leading zero byte and value must be >= 0x80.
        if len_bytes.first() == Some(&0) {
            return None;
        }
        let mut len: usize = 0;
        for &b in len_bytes {
            len = len.checked_shl(8)?.checked_add(usize::from(b))?;
        }
        if len < 0x80 {
            return None;
        }
        (len, rest)
    };
    let (value, rest) = rest.split_at_checked(len)?;
    Some((tag, value, rest))
}

fn expect_tag(input: &[u8], expected: u8) -> Option<(&[u8], &[u8])> {
    let (tag, value, rest) = read_tlv(input)?;
    (tag == expected).then_some((value, rest))
}

/// Extracts `(subject_contents, optional_extensions_sequence_contents)` from a DER X.509
/// certificate.
fn parse_tbs_subject_and_extensions(cert_der: &[u8]) -> Option<(&[u8], Option<&[u8]>)> {
    let (cert_seq, trailing) = expect_tag(cert_der, TAG_SEQUENCE)?;
    if !trailing.is_empty() {
        return None;
    }
    let (tbs, rest) = expect_tag(cert_seq, TAG_SEQUENCE)?;
    // signatureAlgorithm SEQUENCE + signatureValue BIT STRING must follow cleanly.
    let (_, rest) = expect_tag(rest, TAG_SEQUENCE)?;
    let (_, rest) = expect_tag(rest, TAG_BIT_STRING)?;
    if !rest.is_empty() {
        return None;
    }

    // TBSCertificate:
    //   version [0] EXPLICIT OPTIONAL
    //   serialNumber INTEGER
    //   signature SEQUENCE
    //   issuer SEQUENCE
    //   validity SEQUENCE
    //   subject SEQUENCE
    //   subjectPublicKeyInfo SEQUENCE
    //   issuerUniqueID [1] IMPLICIT OPTIONAL
    //   subjectUniqueID [2] IMPLICIT OPTIONAL
    //   extensions [3] EXPLICIT OPTIONAL
    let mut cursor = tbs;
    if cursor.first() == Some(&0xa0) {
        let (_, _, next) = read_tlv(cursor)?;
        cursor = next;
    }
    let (_, cursor) = expect_tag(cursor, TAG_INTEGER)?; // serialNumber
    let (_, cursor) = expect_tag(cursor, TAG_SEQUENCE)?; // signature
    let (_, cursor) = expect_tag(cursor, TAG_SEQUENCE)?; // issuer
    let (_, cursor) = expect_tag(cursor, TAG_SEQUENCE)?; // validity
    let (subject, cursor) = expect_tag(cursor, TAG_SEQUENCE)?; // subject
    let (_, mut cursor) = expect_tag(cursor, TAG_SEQUENCE)?; // subjectPublicKeyInfo

    // Optional issuerUniqueID [1] (0x81) and subjectUniqueID [2] (0x82).
    if cursor.first() == Some(&0x81) {
        let (_, _, next) = read_tlv(cursor)?;
        cursor = next;
    }
    if cursor.first() == Some(&0x82) {
        let (_, _, next) = read_tlv(cursor)?;
        cursor = next;
    }

    let extensions = if cursor.first() == Some(&0xa3) {
        let (_, explicit, rest) = read_tlv(cursor)?;
        if !rest.is_empty() {
            return None;
        }
        let (exts, trailing) = expect_tag(explicit, TAG_SEQUENCE)?;
        if !trailing.is_empty() {
            return None;
        }
        Some(exts)
    } else if cursor.is_empty() {
        None
    } else {
        return None;
    };

    Some((subject, extensions))
}

fn parse_subject_name(mut subject_der: &[u8]) -> Option<String> {
    let mut parts = Vec::new();
    while !subject_der.is_empty() {
        let (rdn, rest) = expect_tag(subject_der, TAG_SET)?;
        subject_der = rest;
        // Multi-valued RDNs have no single attribute form.
        let (atv, rdn_rest) = expect_tag(rdn, TAG_SEQUENCE)?;
        if !rdn_rest.is_empty() {
            return None;
        }
        let (oid_bytes, atv_rest) = expect_tag(atv, TAG_OID)?;
        let (val_tag, val_bytes, trailing) = read_tlv(atv_rest)?;
        if !trailing.is_empty() {
            return None;
        }
        let name = oid_name(oid_bytes)?;
        let value = decode_der_string(val_tag, val_bytes)?;
        if value.is_empty() || value.contains(',') || value.trim() != value {
            return None;
        }
        parts.push(format!("{}={value}", name.to_ascii_uppercase()));
    }
    (!parts.is_empty()).then(|| parts.join(","))
}

fn parse_san_identities(mut extensions_der: &[u8]) -> Option<Vec<Identity>> {
    let mut found: Option<&[u8]> = None;
    while !extensions_der.is_empty() {
        let (ext, rest) = expect_tag(extensions_der, TAG_SEQUENCE)?;
        extensions_der = rest;
        let (oid, mut ext_rest) = expect_tag(ext, TAG_OID)?;
        if ext_rest.first() == Some(&TAG_BOOLEAN) {
            let (_, _, next) = read_tlv(ext_rest)?;
            ext_rest = next;
        }
        let (extn_value, trailing) = expect_tag(ext_rest, TAG_OCTET_STRING)?;
        if !trailing.is_empty() {
            return None;
        }
        if oid == OID_SUBJECT_ALT_NAME {
            // A certificate with two SAN extensions is malformed.
            if found.is_some() {
                return None;
            }
            found = Some(extn_value);
        }
    }
    let Some(san_bytes) = found else {
        return Some(Vec::new());
    };
    let (mut general_names, trailing) = expect_tag(san_bytes, TAG_SEQUENCE)?;
    if !trailing.is_empty() {
        return None;
    }
    let mut identities = Vec::new();
    while !general_names.is_empty() {
        let (tag, value, rest) = read_tlv(general_names)?;
        general_names = rest;
        match tag {
            // [2] IMPLICIT IA5String (dNSName)
            0x82 => {
                let dns = decode_ia5(value)?;
                identities.push(Identity::San(format!("dns:{}", dns.to_ascii_lowercase())));
            }
            // [6] IMPLICIT IA5String (uniformResourceIdentifier)
            0x86 => {
                let uri = decode_ia5(value)?;
                identities.push(Identity::San(format!("uri:{uri}")));
            }
            _ => {}
        }
    }
    Some(identities)
}

fn decode_ia5(bytes: &[u8]) -> Option<&str> {
    bytes.is_ascii().then(|| std::str::from_utf8(bytes).ok())?
}

fn decode_der_string(tag: u8, bytes: &[u8]) -> Option<String> {
    match tag {
        TAG_UTF8_STRING => std::str::from_utf8(bytes).ok().map(str::to_owned),
        TAG_NUMERIC_STRING | TAG_PRINTABLE_STRING | TAG_IA5_STRING => {
            decode_ia5(bytes).map(str::to_owned)
        }
        TAG_BMP_STRING => {
            let (pairs, rem) = bytes.as_chunks::<2>();
            if !rem.is_empty() {
                return None;
            }
            let units = pairs.iter().map(|&pair| u16::from_be_bytes(pair));
            char::decode_utf16(units)
                .collect::<Result<String, _>>()
                .ok()
        }
        TAG_UNIVERSAL_STRING => {
            let (quads, rem) = bytes.as_chunks::<4>();
            if !rem.is_empty() {
                return None;
            }
            quads
                .iter()
                .map(|&quad| char::from_u32(u32::from_be_bytes(quad)))
                .collect()
        }
        _ => None,
    }
}

/// Maps X.500 / RFC 4514 / PKCS#9 attribute OIDs to the exact uppercase short names
/// produced by `x509-parser`'s `oid2abbrev`, falling back to dotted decimal form for
/// any other valid OID.
fn oid_name(der: &[u8]) -> Option<String> {
    let known = match der {
        [0x55, 0x04, 0x00] => Some("OBJECTCLASS"),
        [0x55, 0x04, 0x01] => Some("ALIASEDENTRYNAME"),
        [0x55, 0x04, 0x02] => Some("KNOWLEDGEINFORMATION"),
        [0x55, 0x04, 0x03] => Some("CN"),
        [0x55, 0x04, 0x04] => Some("SURNAME"),
        [0x55, 0x04, 0x05] => Some("SERIALNUMBER"),
        [0x55, 0x04, 0x06] => Some("C"),
        [0x55, 0x04, 0x07] => Some("L"),
        [0x55, 0x04, 0x08] => Some("ST"),
        [0x55, 0x04, 0x09] => Some("STREETADDRESS"),
        [0x55, 0x04, 0x0a] => Some("O"),
        [0x55, 0x04, 0x0b] => Some("OU"),
        [0x55, 0x04, 0x0c] => Some("TITLE"),
        [0x55, 0x04, 0x0d] => Some("DESCRIPTION"),
        [0x55, 0x04, 0x0e] => Some("SEARCHGUIDE"),
        [0x55, 0x04, 0x0f] => Some("BUSINESSCATEGORY"),
        [0x55, 0x04, 0x10] => Some("POSTALADDRESS"),
        [0x55, 0x04, 0x11] => Some("POSTALCODE"),
        [0x55, 0x04, 0x29] => Some("NAME"),
        [0x55, 0x04, 0x2a] => Some("GIVENNAME"),
        [0x55, 0x04, 0x2b] => Some("INITIALS"),
        [0x55, 0x04, 0x2c] => Some("GENERATIONQUALIFIER"),
        [0x55, 0x04, 0x2d] => Some("UNIQUEIDENTIFIER"),
        [0x55, 0x04, 0x2e] => Some("DNQUALIFIER"),
        // 0.9.2342.19200300.100.1.1 (uid)
        [0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x01] => Some("UID"),
        // 0.9.2342.19200300.100.1.25 (domainComponent -> DC)
        [0x09, 0x92, 0x26, 0x89, 0x93, 0xf2, 0x2c, 0x64, 0x01, 0x19] => Some("DC"),
        // 1.2.840.113549.1.9.1 (emailAddress -> Email -> EMAIL)
        [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01] => Some("EMAIL"),
        _ => None,
    };
    if let Some(abbrev) = known {
        return Some(abbrev.to_owned());
    }
    decode_oid_dotted(der)
}

fn read_oid_arc(input: &[u8]) -> Option<(u128, &[u8])> {
    let mut rest = input;
    let mut arc: u128 = 0;
    let mut first_byte = true;
    loop {
        let (&b, next) = rest.split_first()?;
        rest = next;
        // Canonical DER forbids a leading 0x80 padding byte in base-128 arcs.
        if first_byte && b == 0x80 {
            return None;
        }
        first_byte = false;
        arc = arc.checked_shl(7)?.checked_add(u128::from(b & 0x7f))?;
        if b & 0x80 == 0 {
            return Some((arc, rest));
        }
    }
}

fn decode_oid_dotted(der: &[u8]) -> Option<String> {
    let (first, mut rest) = read_oid_arc(der)?;
    let (arc0, arc1) = if first < 40 {
        (0_u8, first)
    } else if first < 80 {
        (1_u8, first - 40)
    } else {
        (2_u8, first - 80)
    };
    let mut out = format!("{arc0}.{arc1}");
    while !rest.is_empty() {
        let (arc, next) = read_oid_arc(rest)?;
        rest = next;
        let _ = write!(out, ".{arc}");
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use seal_testkit::pki::{DnType, TestPki};

    use super::*;

    fn subject_of(attributes: &[(DnType, &str)]) -> Option<String> {
        let issued = TestPki::new("client CA").client_with_subject(attributes);
        certificate_subject(issued.cert_der.as_ref())
    }

    #[test]
    fn a_certificate_subject_is_compared_by_attribute() {
        let honest = [
            (DnType::CommonName, "app"),
            (DnType::OrganizationName, "Example"),
        ];
        assert_eq!(subject_of(&honest).as_deref(), Some("CN=app,O=Example"));
        assert_eq!(
            subject_of(&honest),
            Some(normalise_subject("cn=app, O=Example"))
        );
        // One attribute whose value reads like two is no subject at all.
        assert_eq!(subject_of(&[(DnType::CommonName, "app,O=Example")]), None);
        assert_eq!(subject_of(&[(DnType::CommonName, "app, O=Example")]), None);
        // Nor is a value that trimming would turn into a configured one.
        assert_eq!(subject_of(&[(DnType::CommonName, " app")]), None);
        assert_eq!(subject_of(&[(DnType::CommonName, "")]), None);
        assert_eq!(subject_of(&[]), None);
        // A value may hold `=`, since a name never does.
        assert_eq!(
            subject_of(&[(DnType::CommonName, "a=b")]).as_deref(),
            Some("CN=a=b")
        );
    }

    fn config(
        name: &str,
        uid: Option<u32>,
        subject: Option<&str>,
        keysets: &[&str],
        admin: bool,
    ) -> CallerConfig {
        CallerConfig {
            name: name.to_owned(),
            unix_uid: uid,
            cert_subject: subject.map(str::to_owned),
            cert_san: None,
            keysets: keysets.iter().map(|keyset| (*keyset).to_owned()).collect(),
            operations: None,
            admin,
            admin_keysets: None,
            destroy_keysets: false,
        }
    }

    #[test]
    fn an_admin_caller_administers_every_keyset_unless_it_names_them() {
        let keyset = |name: &str| KeysetId::new(name).unwrap();
        let mut operator = config("operator", Some(0), None, &[], true);
        let mut app = config("app", Some(1), None, &["acme"], false);
        let map = CallerMap::new(&[operator.clone(), app.clone()]);
        // Every keyset, though it may use none: a platform makes ones that are new.
        assert!(
            map.get(&Identity::Uid(0))
                .unwrap()
                .may_administer(&keyset("new-tenant"))
        );
        assert!(
            !map.get(&Identity::Uid(1))
                .unwrap()
                .may_administer(&keyset("acme"))
        );

        operator.admin_keysets = Some(vec!["acme".to_owned()]);
        app.admin = true;
        app.admin_keysets = Some(vec!["*".to_owned()]);
        let map = CallerMap::new(&[operator, app]);
        let operator = map.get(&Identity::Uid(0)).unwrap();
        assert!(operator.may_administer(&keyset("acme")));
        assert!(!operator.may_administer(&keyset("other")));
        assert!(
            map.get(&Identity::Uid(1))
                .unwrap()
                .may_administer(&keyset("other"))
        );
    }

    #[test]
    fn a_caller_may_do_everything_unless_it_names_its_operations() {
        let app = config("app", Some(1), None, &["acme"], false);
        let mut intake = config("intake", Some(2), None, &["acme"], false);
        intake.operations = Some(vec![Operation::Verify]);
        let mut ops = config("ops", Some(3), None, &[], true);
        ops.operations = Some(Vec::new());
        let map = CallerMap::new(&[app, intake, ops]);
        let all = [
            Operation::Send,
            Operation::Connect,
            Operation::Verify,
            Operation::Presign,
            Operation::Admit,
        ];
        let app = map.get(&Identity::Uid(1)).unwrap();
        assert!(all.iter().all(|operation| app.may(*operation)));
        let intake = map.get(&Identity::Uid(2)).unwrap();
        assert_eq!(
            all.map(|operation| intake.may(operation)),
            [false, false, true, false, false]
        );
        // The keyset is still its own question.
        assert!(intake.may_use(&KeysetId::new("acme").unwrap()));
        let ops = map.get(&Identity::Uid(3)).unwrap();
        assert!(all.iter().all(|operation| !ops.may(*operation)));
        assert!(ops.admin);
    }

    #[test]
    fn callers_are_found_by_identity_and_limited_to_their_keysets() {
        let map = CallerMap::new(&[
            config("app", Some(990), None, &["acme", "beta"], false),
            config("ops", Some(0), None, &[], true),
            config("all", Some(5), None, &["*"], false),
        ]);
        let app = map.get(&Identity::Uid(990)).unwrap();
        assert_eq!(app.name, "app");
        assert!(app.may_use(&KeysetId::new("acme").unwrap()));
        assert!(!app.may_use(&KeysetId::new("other").unwrap()));
        assert!(!app.admin);

        let ops = map.get(&Identity::Uid(0)).unwrap();
        assert!(ops.admin);
        assert!(!ops.may_use(&KeysetId::new("acme").unwrap()));

        assert!(
            map.get(&Identity::Uid(5))
                .unwrap()
                .may_use(&KeysetId::new("anything").unwrap())
        );
        assert!(map.get(&Identity::Uid(1)).is_none());
    }

    #[test]
    fn a_caller_can_be_a_subject_alternative_name() {
        let mut by_uri = config("app", None, None, &["acme"], false);
        by_uri.cert_san = Some("spiffe://example.org/app".to_owned());
        let mut by_dns = config("batch", None, None, &["beta"], false);
        by_dns.cert_san = Some("Batch.Example.org".to_owned());
        let by_subject = config("ops", None, Some("CN=ops"), &[], true);
        let map = CallerMap::new(&[by_uri, by_dns, by_subject]);
        let pki = TestPki::new("client CA");
        let caller = |issued: &seal_testkit::pki::Issued| {
            map.identify(certificate_identities(issued.cert_der.as_ref()))
                .and_then(|identity| map.get(&identity).map(|caller| caller.name.clone()))
        };

        // Whatever the common name says, the name the certificate was issued for decides.
        let app = pki.client_with_names("anything", &[], &["spiffe://example.org/app"]);
        assert_eq!(caller(&app).as_deref(), Some("app"));
        let batch = pki.client_with_names("anything", &["batch.example.org"], &[]);
        assert_eq!(caller(&batch).as_deref(), Some("batch"));
        assert_eq!(caller(&pki.client("ops")).as_deref(), Some("ops"));

        // A URI is compared as written, and a DNS name is not a URI.
        let other = pki.client_with_names("app", &["app"], &["spiffe://example.org/APP"]);
        assert_eq!(caller(&other), None);
        // A common name that spells a configured name is not that name.
        assert_eq!(caller(&pki.client("spiffe://example.org/app")), None);
        assert_eq!(caller(&pki.client("batch.example.org")), None);
        // A certificate that is two callers at once is neither.
        let both = pki.client_with_names("ops", &[], &["spiffe://example.org/app"]);
        assert_eq!(caller(&both), None);
    }

    #[test]
    fn subjects_compare_in_one_form() {
        let map = CallerMap::new(&[config(
            "app",
            None,
            Some("CN=app, O=Example"),
            &["*"],
            false,
        )]);
        for written in [
            "CN=app,O=Example",
            "cn=app, o=Example",
            " CN = app ,O=Example",
        ] {
            assert!(
                map.get(&Identity::Subject(normalise_subject(written)))
                    .is_some(),
                "{written}"
            );
        }
        assert!(
            map.get(&Identity::Subject(normalise_subject("CN=App,O=Example")))
                .is_none(),
            "values keep their case"
        );
        assert!(
            map.get(&Identity::Subject(normalise_subject("CN=app")))
                .is_none()
        );
    }

    #[test]
    fn der_parser_rejects_malformed_encodings_and_decodes_oids() {
        // Indefinite length (0x80) and overlong length (0x81 0x05) are rejected.
        assert!(read_tlv(&[0x30, 0x80, 0x00, 0x00]).is_none());
        assert!(read_tlv(&[0x04, 0x81, 0x05, 1, 2, 3, 4, 5]).is_none());
        assert!(read_tlv(&[0x04, 0x82, 0x00, 0x80]).is_none());
        // Valid 2.999.3 OID (80 + 999 = 1079 = 0x08 0x37 -> [0x88, 0x37], followed by 0x03).
        assert_eq!(
            decode_oid_dotted(&[0x88, 0x37, 0x03]).as_deref(),
            Some("2.999.3")
        );
        // Leading 0x80 padding byte in OID arc is rejected.
        assert!(decode_oid_dotted(&[0x55, 0x80, 0x04]).is_none());
        // Trailing bytes after a valid certificate are rejected.
        let issued = TestPki::new("client CA").client("ops");
        let mut with_trailing = issued.cert_der.as_ref().to_vec();
        with_trailing.push(0x00);
        assert!(certificate_subject(&with_trailing).is_none());
        assert!(certificate_identities(&with_trailing).is_empty());

        // Truncation at every byte offset never panics and fails closed.
        let valid = issued.cert_der.as_ref();
        for len in 0..valid.len() {
            assert!(certificate_subject(&valid[..len]).is_none());
            assert!(certificate_identities(&valid[..len]).is_empty());
        }
    }

    fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if value.len() < 0x80 {
            out.push(value.len() as u8);
        } else {
            let len_bytes = (value.len() as u32).to_be_bytes();
            let start = len_bytes.iter().position(|&b| b != 0).unwrap();
            let significant = &len_bytes[start..];
            out.push(0x80 | (significant.len() as u8));
            out.extend_from_slice(significant);
        }
        out.extend_from_slice(value);
        out
    }

    #[test]
    fn der_subject_and_san_match_x509_parser_parity() {
        // Every standard RDN OID abbreviation matches `x509-parser`'s `oid2abbrev`.
        assert_eq!(
            subject_of(&[
                (DnType::CountryName, "US"),
                (DnType::StateOrProvinceName, "CA"),
                (DnType::LocalityName, "SF"),
                (DnType::OrganizationName, "Example"),
                (DnType::OrganizationalUnitName, "Eng"),
                (DnType::CommonName, "app"),
            ])
            .as_deref(),
            Some("C=US,ST=CA,L=SF,O=Example,OU=Eng,CN=app")
        );

        // Email OID (`1.2.840.113549.1.9.1`) maps to `EMAIL` (matching `x509-parser`'s `"Email"`).
        assert_eq!(
            oid_name(&[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x01]).as_deref(),
            Some("EMAIL")
        );
        // `NumericString`, `PrintableString`, `IA5String`, `UTF8String`, `BMPString` decode cleanly.
        assert_eq!(
            decode_der_string(TAG_NUMERIC_STRING, b"12345").as_deref(),
            Some("12345")
        );
        assert_eq!(
            decode_der_string(TAG_BMP_STRING, &[0x00, b'o', 0x00, b'k']).as_deref(),
            Some("ok")
        );
        // T61String (0x14) is rejected, matching `x509-parser::as_str()`.
        assert!(decode_der_string(0x14, b"abc").is_none());

        // Multi-valued RDN (two AttributeTypeAndValue in one SET) is refused.
        let atv = tlv(
            TAG_SEQUENCE,
            &[
                tlv(TAG_OID, &[0x55, 0x04, 0x03]),
                tlv(TAG_UTF8_STRING, b"app"),
            ]
            .concat(),
        );
        let multi_rdn = tlv(TAG_SET, &[atv.clone(), atv].concat());
        assert!(parse_subject_name(&multi_rdn).is_none());

        // Duplicate SAN extensions are refused.
        let san_ext = tlv(
            TAG_SEQUENCE,
            &[
                tlv(TAG_OID, OID_SUBJECT_ALT_NAME),
                tlv(
                    TAG_OCTET_STRING,
                    &tlv(TAG_SEQUENCE, &tlv(0x82, b"a.example.com")),
                ),
            ]
            .concat(),
        );
        assert_eq!(
            parse_san_identities(&san_ext),
            Some(vec![Identity::San("dns:a.example.com".to_owned())])
        );
        assert!(parse_san_identities(&[san_ext.clone(), san_ext].concat()).is_none());
    }

    #[test]
    fn parses_real_openssl_generated_der_certificates() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let full = std::fs::read(root.join("fuzz/seeds/cert_identities/full.der")).unwrap();
        assert_eq!(
            certificate_subject(&full).as_deref(),
            Some("C=US,ST=CA,L=SF,O=Example,OU=Eng,CN=app,EMAIL=app@example.com")
        );
        assert_eq!(
            certificate_identities(&full),
            vec![
                Identity::Subject(
                    "C=US,ST=CA,L=SF,O=Example,OU=Eng,CN=app,EMAIL=app@example.com".to_owned()
                ),
                Identity::San("dns:app.example.com".to_owned()),
                Identity::San("uri:spiffe://example.org/app".to_owned()),
            ]
        );

        let minimal = std::fs::read(root.join("fuzz/seeds/cert_identities/minimal.der")).unwrap();
        assert_eq!(
            certificate_identities(&minimal),
            vec![Identity::Subject("CN=minimal".to_owned())]
        );
    }
}
