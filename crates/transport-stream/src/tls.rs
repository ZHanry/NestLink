//! Pinned installation Ed25519 keys plus rustls TLS transcript signature checks.
use nestlink_identity::{InstallationIdentity, digest};
use nestlink_protocol::ALPN;
use rustls::{
    ClientConfig, DigitallySignedStruct, DistinguishedName, Error, ServerConfig, SignatureScheme,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    crypto::{ring, verify_tls12_signature, verify_tls13_signature},
    pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
    server::danger::{ClientCertVerified, ClientCertVerifier},
};
use std::sync::Arc;

/// Public HTTPS/WSS authority verification, separate from installation-key
/// pinning inside a relay. Keep the bundled roots on the patched 1.x line.
pub fn public_client_config() -> Result<ClientConfig, Error> {
    public_client_config_with_roots(std::iter::empty())
}

/// Extend the public trust store with administrator-installed certificate authorities.
pub fn public_client_config_with_roots(
    additional: impl IntoIterator<Item = CertificateDer<'static>>,
) -> Result<ClientConfig, Error> {
    let mut roots =
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for certificate in additional {
        roots.add(certificate)?;
    }
    Ok(
        ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// Service carriers reuse the installation-key pin and TLS transcript verifier,
/// while negotiating a distinct application protocol and service-only proofs.
pub fn service_client_config(
    identity: &InstallationIdentity,
    edge_fingerprint: [u8; 32],
) -> Result<ClientConfig, Box<dyn std::error::Error + Send + Sync>> {
    let mut config = client_config(identity, edge_fingerprint)?;
    config.alpn_protocols =
        vec![nestlink_protocol::service_plane::publication::SERVICE_ALPN.to_vec()];
    Ok(config)
}
pub fn service_node_server_config(
    identity: &nestlink_identity::nodes::NodeIdentity,
) -> Result<ServerConfig, Box<dyn std::error::Error + Send + Sync>> {
    let mut config = node_server_config(identity)?;
    config.alpn_protocols =
        vec![nestlink_protocol::service_plane::publication::SERVICE_ALPN.to_vec()];
    Ok(config)
}
/// The host is pinned by its installation key. Every accepted service stream
/// additionally requires fresh consumer possession and current business ACLs.
pub fn private_service_server_config(
    identity: &InstallationIdentity,
) -> Result<ServerConfig, Box<dyn std::error::Error + Send + Sync>> {
    let (cert, key) = certificate(identity)?;
    let mut config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())?;
    config.alpn_protocols =
        vec![nestlink_protocol::service_plane::publication::SERVICE_ALPN.to_vec()];
    config.max_early_data_size = 0;
    config.send_tls13_tickets = 0;
    Ok(config)
}
use x509_parser::prelude::FromDer;

#[derive(Debug)]
struct ExpectedPeer {
    fingerprint: [u8; 32],
    hints: Vec<DistinguishedName>,
}
impl ExpectedPeer {
    fn check(&self, certificate: &CertificateDer<'_>) -> Result<(), Error> {
        if certificate_fingerprint(certificate)? != self.fingerprint {
            return Err(Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(())
    }
}

/// Strict Ed25519 leaf parsing shared by fixed pins and current node pins.
pub fn certificate_fingerprint(certificate: &CertificateDer<'_>) -> Result<[u8; 32], Error> {
    let (rest, certificate) =
        x509_parser::certificate::X509Certificate::from_der(certificate.as_ref())
            .map_err(|_| Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
    let spki = certificate.public_key();
    if !rest.is_empty()
        || spki.algorithm.algorithm.to_id_string() != "1.3.101.112"
        || spki.subject_public_key.unused_bits != 0
        || spki.subject_public_key.data.len() != 32
    {
        return Err(Error::InvalidCertificate(
            rustls::CertificateError::ApplicationVerificationFailure,
        ));
    }
    Ok(digest(&spki.subject_public_key.data))
}

/// Extract a single authenticated leaf from the rustls peer-identity object.
/// The caller supplies only identity returned after the transport handshake.
pub fn peer_identity_fingerprint(identity: &dyn std::any::Any) -> Result<[u8; 32], Error> {
    let certificates = identity
        .downcast_ref::<Vec<CertificateDer<'static>>>()
        .filter(|certificates| certificates.len() == 1)
        .ok_or(Error::InvalidCertificate(
            rustls::CertificateError::ApplicationVerificationFailure,
        ))?;
    certificate_fingerprint(&certificates[0])
}

/// A TLS pin is accepted only from the node's current signed resource snapshot.
/// This callback grants no allocation slot or application forwarding authority.
pub trait CurrentClientPins: std::fmt::Debug + Send + Sync {
    fn contains(&self, fingerprint: &[u8; 32]) -> bool;
}
#[derive(Debug)]
struct CurrentClients {
    pins: Arc<dyn CurrentClientPins>,
    hints: Vec<DistinguishedName>,
}
impl ClientCertVerifier for CurrentClients {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.hints
    }
    fn verify_client_cert(
        &self,
        leaf: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        if !intermediates.is_empty() || !self.pins.contains(&certificate_fingerprint(leaf)?) {
            return Err(Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            ));
        }
        Ok(ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &ring::default_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &ring::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}

pub fn network_node_server_config(
    identity: &nestlink_identity::nodes::NodeIdentity,
    pins: Arc<dyn CurrentClientPins>,
) -> Result<ServerConfig, Box<dyn std::error::Error + Send + Sync>> {
    let (cert, key) = encoded_certificate(&identity.tls_pkcs8()?)?;
    let mut config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(CurrentClients {
            pins,
            hints: Vec::new(),
        }))
        .with_single_cert(vec![cert], key.into())?;
    config.alpn_protocols = vec![
        nestlink_protocol::network_datagram::ALPN.to_vec(),
        nestlink_protocol::network_datagram_v2::ALPN.to_vec(),
        nestlink_protocol::network_topology::PROBE_ALPN.to_vec(),
    ];
    config.max_early_data_size = 0;
    config.send_tls13_tickets = 0;
    Ok(config)
}
/// The registered node key supplies TLS client possession for its fixed NRD2
/// neighbor. The same leaf parser and TLS signature verifier enforce the pin.
pub fn network_node_client_config(
    identity: &nestlink_identity::nodes::NodeIdentity,
    expected_peer_fingerprint: [u8; 32],
) -> Result<ClientConfig, Box<dyn std::error::Error + Send + Sync>> {
    node_client_config(
        identity,
        expected_peer_fingerprint,
        nestlink_protocol::network_datagram_v2::ALPN,
    )
}

/// A fixed topology neighbor proves its registered key on a separate protocol.
/// This client has no datagram or business admission authority.
pub fn topology_node_client_config(
    identity: &nestlink_identity::nodes::NodeIdentity,
    expected_peer_fingerprint: [u8; 32],
) -> Result<ClientConfig, Box<dyn std::error::Error + Send + Sync>> {
    node_client_config(
        identity,
        expected_peer_fingerprint,
        nestlink_protocol::network_topology::PROBE_ALPN,
    )
}

fn node_client_config(
    identity: &nestlink_identity::nodes::NodeIdentity,
    expected_peer_fingerprint: [u8; 32],
    alpn: &[u8],
) -> Result<ClientConfig, Box<dyn std::error::Error + Send + Sync>> {
    let (cert, key) = encoded_certificate(&identity.tls_pkcs8()?)?;
    let mut config = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ExpectedPeer {
            fingerprint: expected_peer_fingerprint,
            hints: vec![],
        }))
        .with_client_auth_cert(vec![cert], key.into())?;
    config.alpn_protocols = vec![alpn.to_vec()];
    config.enable_early_data = false;
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}
impl ServerCertVerifier for ExpectedPeer {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        if !intermediates.is_empty() {
            return Err(Error::General("unexpected peer certificate chain".into()));
        }
        self.check(end_entity)?;
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &ring::default_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &ring::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}
impl ClientCertVerifier for ExpectedPeer {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.hints
    }
    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> Result<ClientCertVerified, Error> {
        if !intermediates.is_empty() {
            return Err(Error::General("unexpected peer certificate chain".into()));
        }
        self.check(end_entity)?;
        Ok(ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls12_signature(
            message,
            cert,
            dss,
            &ring::default_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &ring::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }
}
fn certificate(
    identity: &InstallationIdentity,
) -> Result<
    (CertificateDer<'static>, PrivatePkcs8KeyDer<'static>),
    Box<dyn std::error::Error + Send + Sync>,
> {
    encoded_certificate(&identity.tls_pkcs8()?)
}
fn encoded_certificate(
    encoded: &[u8],
) -> Result<
    (CertificateDer<'static>, PrivatePkcs8KeyDer<'static>),
    Box<dyn std::error::Error + Send + Sync>,
> {
    let pair = rcgen::KeyPair::from_pkcs8_der_and_sign_algo(
        &PrivatePkcs8KeyDer::from(encoded.to_vec()),
        &rcgen::PKCS_ED25519,
    )?;
    let mut params = rcgen::CertificateParams::new(vec!["peer.nestlink.invalid".into()])?;
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![
        rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        rcgen::ExtendedKeyUsagePurpose::ClientAuth,
    ];
    let cert = params.self_signed(&pair)?.der().clone();
    Ok((cert, PrivatePkcs8KeyDer::from(encoded.to_vec())))
}
/// A node authenticates endpoints by signed allocation/socket proofs after TLS.
/// Its certificate key is pinned by the control-signed allocation.
pub fn node_server_config(
    identity: &nestlink_identity::nodes::NodeIdentity,
) -> Result<ServerConfig, Box<dyn std::error::Error + Send + Sync>> {
    let (cert, key) = encoded_certificate(&identity.tls_pkcs8()?)?;
    let mut config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())?;
    config.alpn_protocols = vec![nestlink_protocol::relay_datagram::ALPN.to_vec()];
    config.max_early_data_size = 0;
    config.send_tls13_tickets = 0;
    Ok(config)
}
pub fn client_config(
    identity: &InstallationIdentity,
    expected_peer_fingerprint: [u8; 32],
) -> Result<ClientConfig, Box<dyn std::error::Error + Send + Sync>> {
    let (cert, key) = certificate(identity)?;
    let mut config = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(ExpectedPeer {
            fingerprint: expected_peer_fingerprint,
            hints: vec![],
        }))
        .with_client_auth_cert(vec![cert], key.into())?;
    config.alpn_protocols = vec![ALPN.as_bytes().to_vec()];
    config.enable_early_data = false;
    config.resumption = rustls::client::Resumption::disabled();
    Ok(config)
}
pub fn server_config(
    identity: &InstallationIdentity,
    expected_peer_fingerprint: [u8; 32],
) -> Result<ServerConfig, Box<dyn std::error::Error + Send + Sync>> {
    let (cert, key) = certificate(identity)?;
    let mut config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(ExpectedPeer {
            fingerprint: expected_peer_fingerprint,
            hints: vec![],
        }))
        .with_single_cert(vec![cert], key.into())?;
    config.alpn_protocols = vec![ALPN.as_bytes().to_vec()];
    config.max_early_data_size = 0;
    config.send_tls13_tickets = 0;
    Ok(config)
}
