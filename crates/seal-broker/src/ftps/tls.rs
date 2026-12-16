//! TLS for an FTPS session: how the server's certificate is verified, and session
//! resumption, which most servers require of data connections.
//!
//! A server such as vsftpd (`require_ssl_reuse`) or ProFTPD refuses a data connection
//! whose TLS session does not resume the control connection's, so that whoever opens
//! the data connection is shown to be whoever logged in. Every connection of one FTPS
//! session uses one configuration, and so one resumption store, kept to that session:
//! nothing resumes across sessions.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ClientSessionMemoryCache, Resumption};
use rustls::crypto::{CryptoProvider, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use seal_format::policy::{FtpsTls, SpkiPin};
use tokio_rustls::TlsConnector;

use crate::error::{BrokerError, ErrorCode};

/// Sessions the store keeps: the control connection's tickets and those that data
/// connections bring, of which a session uses few.
const RESUMPTION_ENTRIES: usize = 32;

/// The connector for one FTPS session, and the name its server is verified as.
///
/// # Errors
///
/// [`ErrorCode::BadRequest`] if the rule's CA or the host cannot be used.
pub(crate) fn connector(
    tls: &FtpsTls,
    host: &str,
    roots: &Arc<RootCertStore>,
) -> Result<(TlsConnector, ServerName<'static>), BrokerError> {
    let failed = |detail| BrokerError::new(ErrorCode::BadRequest, detail);
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|_| BrokerError::new(ErrorCode::Internal, "could not configure TLS"))?;
    let mut config = match tls {
        FtpsTls::VerifyFull => builder
            .with_root_certificates(Arc::clone(roots))
            .with_no_client_auth(),
        FtpsTls::Ca(pem) => {
            let mut roots = RootCertStore::empty();
            for certificate in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                let certificate =
                    certificate.map_err(|_| failed("the rule's CA is not valid PEM"))?;
                roots
                    .add(certificate)
                    .map_err(|_| failed("the rule's CA is not valid"))?;
            }
            builder.with_root_certificates(roots).with_no_client_auth()
        }
        FtpsTls::Pin(pins) => builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinnedKey {
                pins: pins.clone(),
                provider,
            }))
            .with_no_client_auth(),
    };
    config.resumption =
        Resumption::store(Arc::new(ClientSessionMemoryCache::new(RESUMPTION_ENTRIES)));
    let name = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let name =
        ServerName::try_from(name).map_err(|_| failed("the host is not a valid server name"))?;
    Ok((TlsConnector::from(Arc::new(config)), name))
}

/// Accepts a certificate whose public key is pinned, and nothing else about it is
/// checked: its issuer, names and dates are the self-signed certificate's own to say.
/// The handshake's signature is still checked against that key, so the server holds it.
#[derive(Debug)]
struct PinnedKey {
    pins: Vec<SpkiPin>,
    provider: Arc<CryptoProvider>,
}

impl ServerCertVerifier for PinnedKey {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        let certificate = webpki::EndEntityCert::try_from(end_entity).map_err(|_| {
            rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding)
        })?;
        let presented = SpkiPin::of_public_key(certificate.subject_public_key_info().as_ref());
        if self.pins.iter().any(|pin| pin.hash() == presented.hash()) {
            Ok(ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ))
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(
            message,
            certificate,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        certificate: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(
            message,
            certificate,
            signature,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}
