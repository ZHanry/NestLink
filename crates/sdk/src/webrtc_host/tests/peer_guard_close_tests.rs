//! The peer guard closes the peer when it stops. webrtc's close returns at once
//! to a second caller, so closing or dropping the host while the guard is part
//! way through its close must wait for or detach the guard, never abort it:
//! an aborted guard leaves the ICE agent, and every socket it bound, open.

use super::*;
use std::net::{IpAddr, SocketAddr};
use webrtc::interceptor::{
    Interceptor, InterceptorBuilder, RTCPReader, RTCPWriter, RTPReader, RTPWriter,
    stream_info::StreamInfo,
};

/// Holds `RTCPeerConnection::close` at its interceptor step, which webrtc runs
/// after marking the peer closed and before it stops the transports and ICE.
#[derive(Clone)]
struct CloseGate {
    entered: watch::Sender<bool>,
    released: watch::Sender<bool>,
}

impl CloseGate {
    fn new() -> Self {
        Self {
            entered: watch::channel(false).0,
            released: watch::channel(false).0,
        }
    }

    fn release(&self) {
        self.released.send_replace(true);
    }
}

impl InterceptorBuilder for CloseGate {
    fn build(
        &self,
        _id: &str,
    ) -> Result<Arc<dyn Interceptor + Send + Sync>, webrtc::interceptor::Error> {
        Ok(Arc::new(self.clone()))
    }
}

#[async_trait::async_trait]
impl Interceptor for CloseGate {
    async fn bind_rtcp_reader(
        &self,
        reader: Arc<dyn RTCPReader + Send + Sync>,
    ) -> Arc<dyn RTCPReader + Send + Sync> {
        reader
    }

    async fn bind_rtcp_writer(
        &self,
        writer: Arc<dyn RTCPWriter + Send + Sync>,
    ) -> Arc<dyn RTCPWriter + Send + Sync> {
        writer
    }

    async fn bind_local_stream(
        &self,
        _info: &StreamInfo,
        writer: Arc<dyn RTPWriter + Send + Sync>,
    ) -> Arc<dyn RTPWriter + Send + Sync> {
        writer
    }

    async fn unbind_local_stream(&self, _info: &StreamInfo) {}

    async fn bind_remote_stream(
        &self,
        _info: &StreamInfo,
        reader: Arc<dyn RTPReader + Send + Sync>,
    ) -> Arc<dyn RTPReader + Send + Sync> {
        reader
    }

    async fn unbind_remote_stream(&self, _info: &StreamInfo) {}

    async fn close(&self) -> Result<(), webrtc::interceptor::Error> {
        self.entered.send_replace(true);
        let mut released = self.released.subscribe();
        let _ = released.wait_for(|released| *released).await;
        Ok(())
    }
}

async fn gated_host_peer(gate: &CloseGate) -> TestResult<Arc<RTCPeerConnection>> {
    let mut media = MediaEngine::default();
    media.register_default_codecs()?;
    let mut registry = register_default_interceptors(Registry::new(), &mut media)?;
    registry.add(Box::new(gate.clone()));
    let mut settings = SettingEngine::default();
    settings.set_ice_multicast_dns_mode(MulticastDnsMode::Disabled);
    settings.set_ip_filter(Box::new(nestlink_protocol::signaling::safe_peer_address));
    let api = APIBuilder::new()
        .with_media_engine(media)
        .with_interceptor_registry(registry)
        .with_setting_engine(settings)
        .build();
    Ok(Arc::new(
        api.new_peer_connection(RTCConfiguration::default()).await?,
    ))
}

fn host_candidate_addresses(sdp: &str) -> Vec<SocketAddr> {
    sdp.lines()
        .filter_map(|line| line.strip_prefix("a=candidate:"))
        .filter_map(|candidate| {
            let fields: Vec<_> = candidate.split_ascii_whitespace().collect();
            if fields.get(2)?.eq_ignore_ascii_case("udp") && fields.get(7) == Some(&"host") {
                let ip: IpAddr = fields.get(4)?.parse().ok()?;
                Some(SocketAddr::new(ip, fields.get(5)?.parse().ok()?))
            } else {
                None
            }
        })
        .collect()
}

async fn wait_until_released(sockets: &[SocketAddr]) -> TestResult {
    let deadline = Instant::now() + Duration::from_secs(5);
    for &address in sockets {
        loop {
            match std::net::UdpSocket::bind(address) {
                Ok(_) => break,
                Err(error) if Instant::now() >= deadline => {
                    return Err(format!(
                        "closed host peer still owns ICE socket {address}: {error}"
                    )
                    .into());
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    }
    Ok(())
}

struct GuardMidClose {
    host: WebRtcHostPeer,
    gate: CloseGate,
    ice_sockets: Vec<SocketAddr>,
    lease_stop: Option<watch::Sender<Option<StopReason>>>,
    silent_peer: tokio::net::UdpSocket,
}

/// A host whose production peer guard has stopped for a session-stop reason
/// and is held inside `peer.close()`, with ICE candidates gathered and paired
/// against a peer that never answers, as across networks.
async fn host_with_guard_mid_close(with_lease: bool) -> TestResult<GuardMidClose> {
    let controller = DeviceIdentity::generate();
    let host_identity = DeviceIdentity::generate();
    let permit = test_permit(&controller, &host_identity)?;
    let gate = CloseGate::new();
    let peer = gated_host_peer(&gate).await?;
    let video_track = Arc::new(TrackLocalStaticRTP::new(
        RTCRtpCodecCapability {
            mime_type: MIME_TYPE_VP8.into(),
            clock_rate: 90_000,
            ..Default::default()
        },
        "video".into(),
        "nestlink-test".into(),
    ));
    let mut host = test_host_peer_with(
        peer.clone(),
        video_track,
        None,
        &permit,
        &host_identity,
        controller.identity.public_key(),
    )?;
    let lease_stop = if with_lease {
        let (lease, stop_owner) = test_proved_lease(&permit, &controller, &host_identity)?;
        host.lease = Some(lease);
        Some(stop_owner)
    } else {
        None
    };
    let (_state, state) = watch::channel(peer.connection_state());
    let (stop, stop_rx) = watch::channel(None);
    host.stop_monitor = Some(spawn_peer_guard(PeerGuardWorker {
        peer: peer.clone(),
        permit: host.permit_rx.clone(),
        cancel: host.cancel_tx.subscribe(),
        cancel_tx: host.cancel_tx.clone(),
        state,
        selected_path: host.selected_path_tx.subscribe(),
        stop: Some(stop_rx),
        diagnostics: host.diagnostics.clone(),
    }));

    let browser = make_browser_peer().await?;
    let offer = browser.create_offer(None).await?;
    browser.close().await?;
    let mut gathered = peer.gathering_complete_promise().await;
    peer.set_remote_description(offer).await?;
    peer.set_local_description(peer.create_answer(None).await?)
        .await?;
    tokio::time::timeout(Duration::from_secs(5), gathered.recv()).await?;
    let sdp = peer
        .local_description()
        .await
        .ok_or("missing local SDP")?
        .sdp;
    let ice_sockets = host_candidate_addresses(&sdp);
    let target = ice_sockets
        .iter()
        .find(|address| address.is_ipv4())
        .ok_or("no IPv4 host candidate to pair")?;
    let silent_peer = tokio::net::UdpSocket::bind(SocketAddr::new(target.ip(), 0)).await?;
    let silent = silent_peer.local_addr()?;
    peer.add_ice_candidate(RTCIceCandidateInit {
        candidate: format!(
            "candidate:1 1 udp 2130706431 {} {} typ host",
            silent.ip(),
            silent.port()
        ),
        sdp_mid: Some("0".into()),
        sdp_mline_index: Some(0),
        username_fragment: None,
    })
    .await?;
    drop(peer);

    stop.send_replace(Some(StopReason::Expired));
    let mut entered = gate.entered.subscribe();
    tokio::time::timeout(Duration::from_secs(5), async move {
        entered.wait_for(|entered| *entered).await.map(|_| ())
    })
    .await??;
    assert_eq!(
        host.diagnostics.get().map(|diagnostic| diagnostic.reason),
        Some(WebRtcHostDiagnosticReason::PeerGuardSessionStopped)
    );
    Ok(GuardMidClose {
        host,
        gate,
        ice_sockets,
        lease_stop,
        silent_peer,
    })
}

/// The owner's own `peer.close()` returns at once because the guard started
/// closing first. The report must still wait for the guard's close to end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn close_report_waits_for_a_peer_close_the_guard_started() -> TestResult {
    let GuardMidClose {
        mut host,
        gate,
        ice_sockets,
        lease_stop: _lease_stop,
        silent_peer: _silent_peer,
    } = host_with_guard_mid_close(true).await?;

    let mut close = Box::pin(host.close_with_reason_report(StopReason::ExplicitExit));
    if tokio::time::timeout(Duration::from_millis(300), &mut close)
        .await
        .is_ok()
    {
        return Err("close returned while the peer guard was still closing the peer".into());
    }
    gate.release();
    let report = tokio::time::timeout(Duration::from_secs(10), close).await?;
    assert!(!report.lease_stop_failed);
    assert!(!report.peer_close_failed);
    assert!(!report.cleanup_failed());
    assert!(host.stop_monitor.is_none());
    drop(host);
    wait_until_released(&ice_sockets).await
}

async fn drop_host_while_guard_closes(with_lease: bool) -> TestResult {
    let GuardMidClose {
        host,
        gate,
        ice_sockets,
        lease_stop: _lease_stop,
        silent_peer: _silent_peer,
    } = host_with_guard_mid_close(with_lease).await?;
    drop(host);
    gate.release();
    wait_until_released(&ice_sockets).await
}

/// With a lease, Drop hands cleanup to the input cleanup owner, which must
/// join the guard rather than let it be cut short.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropped_host_with_cleanup_owner_lets_the_guard_finish_closing() -> TestResult {
    drop_host_while_guard_closes(true).await
}

/// With nothing else to clean up, Drop must leave the guard to finish alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dropped_host_without_cleanup_work_lets_the_guard_finish_closing() -> TestResult {
    drop_host_while_guard_closes(false).await
}
