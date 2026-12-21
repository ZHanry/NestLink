//! A Windows RDP listener normally uses a self-signed certificate. The exact
//! certificate is identified by the authenticated NestLink peer. Keep rustls
//! signature verification and the validity interval, even for a matching pin.
use std::sync::Arc;

use futures_rustls::TlsConnector;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{WebPkiSupportedAlgorithms, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, Error, SignatureScheme};
use x509_cert::{Certificate, der::Decode};

#[derive(Debug)]
struct Listener {
    pin: [u8; 32],
    algorithms: WebPkiSupportedAlgorithms,
}

impl ServerCertVerifier for Listener {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let hash = ring::digest::digest(&ring::digest::SHA256, leaf.as_ref());
        if hash.as_ref() != self.pin {
            return Err(CertificateError::ApplicationVerificationFailure.into());
        }
        let cert =
            Certificate::from_der(leaf.as_ref()).map_err(|_| CertificateError::BadEncoding)?;
        let validity = cert.tbs_certificate().validity();
        if now.as_secs() < validity.not_before.to_unix_duration().as_secs() {
            return Err(CertificateError::NotValidYet.into());
        }
        if now.as_secs() > validity.not_after.to_unix_duration().as_secs() {
            return Err(CertificateError::Expired.into());
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(message, cert, sig, &self.algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(message, cert, sig, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

pub fn connector(fingerprint: &str) -> Result<TlsConnector, &'static str> {
    if fingerprint.len() != 64 || !fingerprint.is_ascii() {
        return Err("certificate");
    }
    let mut pin = [0u8; 32];
    for (i, byte) in pin.iter_mut().enumerate() {
        *byte =
            u8::from_str_radix(&fingerprint[2 * i..2 * i + 2], 16).map_err(|_| "certificate")?;
    }
    // ring is the rustls provider available on wasm32-unknown-unknown.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let algorithms = provider.signature_verification_algorithms;
    let config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(|_| "tls")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Listener { pin, algorithms }))
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

pub fn public_key(cert: &CertificateDer<'_>) -> Result<Vec<u8>, &'static str> {
    let cert = Certificate::from_der(cert.as_ref()).map_err(|_| "certificate")?;
    cert.tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .as_bytes()
        .map(<[u8]>::to_vec)
        .ok_or("certificate")
}
