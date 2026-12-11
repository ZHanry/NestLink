use super::*;
use std::net::{IpAddr, SocketAddr};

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

/// A browser on another network signals `.local` host names that this host
/// can never resolve. The pending mDNS lookup must not keep the closed ICE
/// agent, and with it every socket that sent connectivity checks, alive.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn closed_peer_releases_checked_ice_sockets_despite_unresolved_mdns() -> TestResult {
    let controller = DeviceIdentity::generate();
    let host = DeviceIdentity::generate();
    let permit = test_permit(&controller, &host)?;
    let recorder = Arc::new(ingress::IngressRecorder::default());
    // Production settings: query-only mDNS and the NestLink socket factory.
    let (peer, _, _, _) = make_peer(&permit, false, None, &[], Some(recorder.observer())).await?;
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
    let locals = host_candidate_addresses(&sdp);
    let target = locals
        .iter()
        .find(|address| address.is_ipv4())
        .ok_or("no IPv4 host candidate to check from")?;
    // A silent peer, as across networks: checks are sent and never answered.
    let silent_peer = tokio::net::UdpSocket::bind(SocketAddr::new(target.ip(), 0)).await?;
    let silent = silent_peer.local_addr()?;
    for candidate in [
        format!(
            "candidate:1 1 udp 2130706431 {} {} typ host",
            silent.ip(),
            silent.port()
        ),
        // Browsers hide host addresses behind names like this one.
        "candidate:2 1 udp 2113937151 7f3c1d2e-58a4-4c0b-9d6e-2b1f0a9c8e47.local 54321 typ host"
            .to_owned(),
    ] {
        peer.add_ice_candidate(RTCIceCandidateInit {
            candidate,
            sdp_mid: Some("0".into()),
            sdp_mline_index: Some(0),
            username_fragment: None,
        })
        .await?;
    }

    let checked = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let checked: Vec<SocketAddr> = recorder
                .snapshot()
                .map(|snapshot| snapshot.sockets.candidates)
                .unwrap_or_default()
                .iter()
                .flatten()
                .filter(|socket| socket.kind == CandidateType::Host && socket.sends_accepted > 0)
                .filter_map(|socket| {
                    locals.iter().copied().find(|address| {
                        address.port() == socket.port && address.is_ipv6() == socket.ipv6
                    })
                })
                .collect();
            if !checked.is_empty() {
                return checked;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await?;

    peer.close().await?;
    drop(peer);
    let deadline = Instant::now() + Duration::from_secs(5);
    for address in checked {
        loop {
            match std::net::UdpSocket::bind(address) {
                Ok(_) => break,
                Err(error) if Instant::now() >= deadline => {
                    return Err(format!(
                        "closed peer still owns ICE socket {address} that sent checks: {error}"
                    )
                    .into());
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            }
        }
    }
    Ok(())
}
