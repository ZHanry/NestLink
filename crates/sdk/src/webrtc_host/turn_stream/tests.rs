use super::*;
use nestlink_platform_network::path::RoutePolicy;
use nestlink_traversal::turn::{TurnAllocationGrant, TurnAuthorization, TurnPurpose};
use nestlink_turn_service::{RelayPortPool, TurnService, TurnServiceConfig};
use std::{net::Ipv4Addr, time::Instant};
use tokio::sync::mpsc;
use webrtc::ice::{
    agent::{Agent, agent_config::AgentConfig},
    candidate::CandidateType,
    mdns::MulticastDnsMode,
    network_type::NetworkType,
    udp_network::{EphemeralUDP, UDPNetwork},
    url::{ProtoType, SchemeType, Url},
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
const USER: &str = "owned-turn-host";
const REALM: &str = "deployment.test";
const PASSWORD: &str = "owned-turn-lease";

fn tls_configs() -> TestResult<(Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>)> {
    let certified = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
    let cert = certified.cert.der().clone();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(certified.signing_key.serialize_der());
    let server = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(vec![cert.clone()], key.into())?;
    let client = nestlink_transport_stream::tls::public_client_config_with_roots([cert])?;
    Ok((Arc::new(server), Arc::new(client)))
}

async fn gather(config: AgentConfig) -> TestResult<Agent> {
    let agent = Agent::new(config).await?;
    let (tx, mut rx) = mpsc::channel(1);
    agent.on_candidate(Box::new(move |candidate| {
        let tx = tx.clone();
        Box::pin(async move {
            if candidate.is_none() {
                let _ = tx.send(()).await;
            }
        })
    }));
    agent.gather_candidates()?;
    timeout(Duration::from_secs(7), rx.recv())
        .await?
        .ok_or("ICE gathering stopped")?;
    Ok(agent)
}

fn grant(peer: SocketAddr) -> TestResult<TurnAllocationGrant> {
    let auth_key = webrtc::turn::auth::generate_auth_key(USER, REALM, PASSWORD)
        .try_into()
        .map_err(|_| "unexpected long-term key length")?;
    Ok(TurnAllocationGrant {
        deployment_id: "deployment-1".into(),
        node_id: "node-1".into(),
        runtime_id: "runtime-1".into(),
        allocation_id: "allocation-1".into(),
        session_id: "session-1".into(),
        temporary_identity: "host-1".into(),
        purpose: TurnPurpose::BrowserWebRtc,
        generation: 1,
        connection_generation: 1,
        grant_sequence: 1,
        lease_sequence: 1,
        node_key_sha256: [1; 32],
        device_id: "host-1".into(),
        controller_device_id: "browser-1".into(),
        host_device_id: "host-1".into(),
        controller_key_sha256: [2; 32],
        host_key_sha256: [3; 32],
        permit_sha256: [4; 32],
        session_binding_sha256: [5; 32],
        policy_revision: 1,
        quota_revision: 1,
        endpoint_revision: 1,
        username: USER.into(),
        realm: REALM.into(),
        auth_key,
        peer_allowlist: vec![peer],
        max_peers: 1,
        expires_at_unix_ms: 1_900_000_000_000,
        deadline: Instant::now() + Duration::from_secs(40),
        max_total_bytes: 1024 * 1024,
        max_bytes_per_second: 1024 * 1024,
    })
}

async fn real_relay(secure: bool) -> TestResult {
    let direct = gather(AgentConfig {
        candidate_types: vec![CandidateType::Host],
        network_types: vec![NetworkType::Udp4],
        include_loopback: true,
        multicast_dns_mode: MulticastDnsMode::Disabled,
        ip_filter: Arc::new(Some(Box::new(|ip| ip.is_loopback()))),
        ..Default::default()
    })
    .await?;
    let direct_candidates = direct.get_local_candidates().await?;
    assert_eq!(direct_candidates.len(), 1);
    let auth = Arc::new(TurnAuthorization::new(1)?);
    auth.install_grant(grant(direct_candidates[0].addr())?)?;
    let (_online, live) = watch::channel(true);
    let (server_tls, client_tls) = tls_configs()?;
    let bind = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let (service, control) = TurnService::bind(
        TurnServiceConfig {
            realm: REALM.into(),
            udp_bind: None,
            tcp_bind: (!secure).then_some(bind),
            tls_bind: secure.then_some(bind),
            tls_server_config: secure.then_some(server_tls),
            relay_port_pools: vec![RelayPortPool {
                bind_ip: bind.ip(),
                public_ip: bind.ip(),
                min_port: 31120,
                max_port: 31320,
            }],
            max_connections: 8,
        },
        Arc::clone(&auth),
        live,
    )
    .await?;
    let listeners = service.listen_addresses();
    let port = listeners
        .tls
        .or(listeners.tcp)
        .ok_or("missing stream listener")?
        .port();
    assert!(listeners.udp.is_none());
    let paths = Arc::new(NetworkPathManager::new(RoutePolicy::System)?);
    if secure {
        let untrusted = Arc::new(nestlink_transport_stream::tls::public_client_config()?);
        assert!(
            factory_with_tls(Arc::clone(&paths), Some(untrusted))("localhost".into(), port, true)
                .await
                .is_err()
        );
        assert!(
            factory_with_tls(Arc::clone(&paths), Some(Arc::clone(&client_tls)))(
                "127.0.0.1".into(),
                port,
                true
            )
            .await
            .is_err()
        );
        assert_eq!(auth.active_allocations(), 0);
    }
    let mut network = EphemeralUDP::default();
    network.set_socket_factory(Arc::new(|_| Err(io::ErrorKind::PermissionDenied.into())));
    network.set_turn_stream_factory(factory_with_tls(paths, Some(client_tls)));
    let relay = gather(AgentConfig {
        urls: vec![Url {
            scheme: if secure {
                SchemeType::Turns
            } else {
                SchemeType::Turn
            },
            proto: ProtoType::Tcp,
            host: "localhost".into(),
            port,
            username: USER.into(),
            password: PASSWORD.into(),
        }],
        candidate_types: vec![CandidateType::Relay],
        network_types: vec![NetworkType::Udp4],
        udp_network: UDPNetwork::Ephemeral(network),
        include_loopback: true,
        multicast_dns_mode: MulticastDnsMode::Disabled,
        ..Default::default()
    })
    .await?;
    let candidates = relay.get_local_candidates().await?;
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].candidate_type(), CandidateType::Relay);
    assert_eq!(auth.active_allocations(), 1);
    direct.add_remote_candidate(&candidates[0])?;
    relay.add_remote_candidate(&direct_candidates[0])?;
    let (ru, rp) = relay.get_local_user_credentials().await;
    let (du, dp) = direct.get_local_user_credentials().await;
    let (_rc, rx) = mpsc::channel(1);
    let (_dc, dx) = mpsc::channel(1);
    let (rc, dc) = timeout(Duration::from_secs(10), async {
        tokio::try_join!(relay.accept(rx, du, dp), direct.dial(dx, ru, rp))
    })
    .await??;
    let selected = relay
        .get_selected_candidate_pair()
        .ok_or("no selected pair")?;
    assert_eq!(selected.local.candidate_type(), CandidateType::Relay);
    timeout(Duration::from_secs(5), async {
        let mut bytes = [0; 1200];
        for payload in [vec![17; 3], vec![83; 1101], vec![24; 37]] {
            assert_eq!(rc.send(&payload).await?, payload.len());
            let n = dc.recv(&mut bytes).await?;
            assert_eq!(&bytes[..n], payload);
            assert_eq!(dc.send(&payload).await?, payload.len());
            let n = rc.recv(&mut bytes).await?;
            assert_eq!(&bytes[..n], payload);
        }
        Ok::<(), webrtc::util::Error>(())
    })
    .await??;
    control.revoke("allocation-1").await?;
    timeout(Duration::from_secs(3), async {
        while auth.active_allocations() != 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    let mut bytes = [0; 64];
    let sent = dc.send(b"after revoke").await;
    if sent.is_ok() {
        let read = timeout(Duration::from_millis(350), rc.recv(&mut bytes)).await;
        assert!(!matches!(read, Ok(Ok(n)) if n > 0));
    }
    relay.close().await?;
    direct.close().await?;
    service.shutdown().await?;
    Ok(())
}

#[tokio::test]
async fn managed_tcp_ice_moves_data_with_host_udp_blocked_and_stops_on_revoke() -> TestResult {
    real_relay(false).await
}

#[tokio::test]
async fn managed_tls_ice_verifies_certificates_moves_data_and_stops_on_revoke() -> TestResult {
    real_relay(true).await
}
