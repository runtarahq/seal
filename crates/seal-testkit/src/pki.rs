//! A throwaway certificate authority for tests.

pub use rcgen::{DnType, ExtendedKeyUsagePurpose, KeyUsagePurpose, date_time_ymd};

use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, PublicKeyData};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};

/// A certificate and its key.
#[derive(Clone, Debug)]
pub struct Issued {
    /// The certificate, in PEM.
    pub cert_pem: String,
    /// The private key, in PEM.
    pub key_pem: String,
    /// The certificate, in DER.
    pub cert_der: CertificateDer<'static>,
    /// Its public key, as a DER `SubjectPublicKeyInfo`: what a pin hashes.
    pub spki_der: Vec<u8>,
    /// The certificates above this one, in PEM, nearest first: what a caller sends as
    /// intermediates.
    pub chain_pem: Vec<String>,
    key_der: Vec<u8>,
}

/// How a certificate's key is made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    /// ECDSA P-256, which is what a certificate gets by default.
    Ec,
    /// RSA, which is what a key a plaintext is encrypted to must be.
    Rsa,
}

impl KeyKind {
    fn generate(self) -> KeyPair {
        match self {
            Self::Ec => KeyPair::generate(),
            Self::Rsa => KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256),
        }
        .unwrap_or_else(|_| unreachable!("key generation"))
    }
}

/// Parameters for a certificate a test then changes: its subject, key usage and
/// extended key usage, as the `keyUsage` and `extKeyUsage` extensions.
///
/// # Panics
///
/// Panics if the parameters cannot be made, which only a broken build causes.
#[must_use]
pub fn parameters(
    subject: &[(DnType, &str)],
    key_usages: &[KeyUsagePurpose],
    extended_key_usages: &[ExtendedKeyUsagePurpose],
) -> CertificateParams {
    let mut params =
        CertificateParams::new(Vec::<String>::new()).unwrap_or_else(|_| unreachable!("parameters"));
    for (kind, value) in subject {
        params.distinguished_name.push(kind.clone(), *value);
    }
    params.key_usages = key_usages.to_vec();
    params.extended_key_usages = extended_key_usages.to_vec();
    params
}

impl Issued {
    /// The private key, as PKCS#8 DER.
    #[must_use]
    pub fn key_pkcs8(&self) -> &[u8] {
        &self.key_der
    }

    /// The private key, for rustls.
    ///
    /// # Panics
    ///
    /// Never, since the key was generated here.
    #[must_use]
    pub fn key_der(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::try_from(self.key_der.clone())
            .unwrap_or_else(|_| unreachable!("a generated key"))
    }
}

/// A CA that issues server and client certificates.
pub struct TestPki {
    ca_params: CertificateParams,
    ca_key: KeyPair,
    /// The CA's certificate, in PEM.
    pub ca_pem: String,
    /// The CA's certificate, in DER.
    pub ca_der: CertificateDer<'static>,
}

impl TestPki {
    /// A new CA.
    ///
    /// # Panics
    ///
    /// Panics if certificates cannot be made, which only a broken build causes.
    #[must_use]
    pub fn new(name: &str) -> Self {
        let ca_key = KeyPair::generate().unwrap_or_else(|_| unreachable!("key generation"));
        let mut ca_params = CertificateParams::new(Vec::<String>::new())
            .unwrap_or_else(|_| unreachable!("parameters"));
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        ca_params.distinguished_name.push(DnType::CommonName, name);
        let ca = ca_params
            .self_signed(&ca_key)
            .unwrap_or_else(|_| unreachable!("self-signing"));
        Self {
            ca_pem: ca.pem(),
            ca_der: ca.der().clone(),
            ca_params,
            ca_key,
        }
    }

    /// A self-signed certificate for these names that says it is a CA, as `openssl req
    /// -x509` makes one by default: what a server with a certificate of its own often
    /// presents, and what no CA can verify.
    ///
    /// # Panics
    ///
    /// Panics if certificates cannot be made, which only a broken build causes.
    #[must_use]
    pub fn self_signed(names: &[&str]) -> Issued {
        let key = KeyPair::generate().unwrap_or_else(|_| unreachable!("key generation"));
        let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
        let mut params =
            CertificateParams::new(names).unwrap_or_else(|_| unreachable!("parameters"));
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "self-signed");
        let cert = params
            .self_signed(&key)
            .unwrap_or_else(|_| unreachable!("self-signing"));
        Issued {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
            cert_der: cert.der().clone(),
            spki_der: key.subject_public_key_info(),
            chain_pem: Vec::new(),
            key_der: key.serialize_der(),
        }
    }

    /// A certificate for `params`, signed by this CA, with a key of `kind`.
    #[must_use]
    pub fn certificate(&self, kind: KeyKind, params: CertificateParams) -> Issued {
        self.issue_for(params, &kind.generate())
    }

    /// A CA under this one, which issues end-entity certificates and whose own
    /// certificate a caller sends as an intermediate.
    #[must_use]
    pub fn intermediate(&self, name: &str) -> Intermediate {
        let key = KeyKind::Ec.generate();
        let mut params = CertificateParams::new(Vec::<String>::new())
            .unwrap_or_else(|_| unreachable!("parameters"));
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.distinguished_name.push(DnType::CommonName, name);
        let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
        let cert = params
            .signed_by(&key, &issuer)
            .unwrap_or_else(|_| unreachable!("signing"));
        Intermediate {
            ca_pem: cert.pem(),
            params,
            key,
        }
    }

    fn issue(&self, params: CertificateParams) -> Issued {
        let key = KeyPair::generate().unwrap_or_else(|_| unreachable!("key generation"));
        self.issue_for(params, &key)
    }

    fn issue_for(&self, params: CertificateParams, key: &KeyPair) -> Issued {
        let issuer = Issuer::from_params(&self.ca_params, &self.ca_key);
        let cert = params
            .signed_by(key, &issuer)
            .unwrap_or_else(|_| unreachable!("signing"));
        Issued {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
            cert_der: cert.der().clone(),
            spki_der: key.subject_public_key_info(),
            chain_pem: Vec::new(),
            key_der: key.serialize_der(),
        }
    }

    /// A server certificate for these names.
    #[must_use]
    pub fn server(&self, names: &[&str]) -> Issued {
        let names: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
        let mut params =
            CertificateParams::new(names).unwrap_or_else(|_| unreachable!("parameters"));
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        self.issue(params)
    }

    fn client_params(common_name: &str) -> CertificateParams {
        let mut params = CertificateParams::new(Vec::<String>::new())
            .unwrap_or_else(|_| unreachable!("parameters"));
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        params
    }

    /// A client certificate whose subject is `CN=<common_name>`.
    #[must_use]
    pub fn client(&self, common_name: &str) -> Issued {
        self.issue(Self::client_params(common_name))
    }

    /// A client certificate whose subject is these attributes, in this order.
    #[must_use]
    pub fn client_with_subject(&self, attributes: &[(DnType, &str)]) -> Issued {
        let mut params = CertificateParams::new(Vec::<String>::new())
            .unwrap_or_else(|_| unreachable!("parameters"));
        params.distinguished_name = rcgen::DistinguishedName::new();
        for (kind, value) in attributes {
            params.distinguished_name.push(kind.clone(), *value);
        }
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        self.issue(params)
    }

    /// A client certificate whose subject is `CN=<common_name>`, with these DNS names
    /// and URIs as subject alternative names.
    ///
    /// # Panics
    ///
    /// Panics if a name cannot be in a certificate.
    #[must_use]
    pub fn client_with_names(&self, common_name: &str, dns: &[&str], uris: &[&str]) -> Issued {
        let mut params = Self::client_params(common_name);
        let name = |name: &str| {
            rcgen::string::Ia5String::try_from(name)
                .unwrap_or_else(|_| unreachable!("a name for a certificate"))
        };
        params.subject_alt_names = dns
            .iter()
            .map(|dns| rcgen::SanType::DnsName(name(dns)))
            .chain(uris.iter().map(|uri| rcgen::SanType::URI(name(uri))))
            .collect();
        self.issue(params)
    }

    /// A client certificate for an existing key, given as PKCS#8 PEM: RSA, ECDSA or
    /// Ed25519. `None` if the key cannot be read.
    #[must_use]
    pub fn client_for_key(&self, common_name: &str, pkcs8_pem: &str) -> Option<Issued> {
        let key = KeyPair::from_pem(pkcs8_pem).ok()?;
        let mut issued = self.issue_for(Self::client_params(common_name), &key);
        issued.key_pem = pkcs8_pem.to_owned();
        Some(issued)
    }
}

/// A CA under a [`TestPki`]: a chain of more than one certificate.
pub struct Intermediate {
    params: CertificateParams,
    key: KeyPair,
    /// This CA's certificate, in PEM.
    pub ca_pem: String,
}

impl Intermediate {
    /// A certificate for `params`, signed by this CA.
    #[must_use]
    pub fn certificate(&self, kind: KeyKind, params: CertificateParams) -> Issued {
        let key = kind.generate();
        let issuer = Issuer::from_params(&self.params, &self.key);
        let cert = params
            .signed_by(&key, &issuer)
            .unwrap_or_else(|_| unreachable!("signing"));
        Issued {
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
            cert_der: cert.der().clone(),
            spki_der: key.subject_public_key_info(),
            chain_pem: vec![self.ca_pem.clone()],
            key_der: key.serialize_der(),
        }
    }
}
