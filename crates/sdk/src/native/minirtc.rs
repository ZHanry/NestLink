//! Native Windows path for the ordinary, mutually proved NestLink session.
//! The encrypted reliable stream has a fixed peer, a pinned DTLS fingerprint
//! and a pinned selected ICE pair. The existing native proof is its first frame.
use super::*;
use nestlink_media_codec::minirtc::{Event, Transport as Link};
use nestlink_protocol::api::WebRtcDescription;
use nestlink_transport_stream::owner::TaskOwner;
use serde_json::{Value, json};
use std::{collections::BTreeSet, io};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use zeroize::Zeroizing;

const LABEL: &str = "nestlink-control-v1";
const CHUNK: usize = 16 * 1024;
const TICK: Duration = Duration::from_millis(3);

pub struct Carrier {
    stream: DuplexStream,
    owner: Owner,
    failure: watch::Receiver<Option<io::ErrorKind>>,
}

pub(super) struct Owner(TaskOwner);
impl TransportOwner for Owner {
    fn request_close(&self) {
        self.0.request_close();
    }
    fn close_and_wait(
        &mut self,
        deadline: tokio::time::Instant,
    ) -> Pin<Box<dyn Future<Output = io::Result<()>> + Send + '_>> {
        Box::pin(self.0.close_and_wait(deadline))
    }
}
impl Drop for Owner {
    fn drop(&mut self) {
        self.0.request_close();
    }
}
impl Carrier {
    pub(super) fn into_parts(
        self,
    ) -> (DuplexStream, Owner, watch::Receiver<Option<io::ErrorKind>>) {
        (self.stream, self.owner, self.failure)
    }

    fn new(link: Link, initial: Vec<u8>) -> Self {
        let (stream, mut network) = tokio::io::duplex(2 * CHUNK);
        let (failed, failure) = watch::channel(None);
        let task = tokio::spawn(async move {
            let run = async {
                network.write_all(&initial).await?;
                let mut upstream = vec![0; CHUNK];
                loop {
                    // Bound each batch so incoming transfers cannot starve local writes.
                    for _ in 0..16 {
                        match link.poll()? {
                            None => break,
                            Some(Event::Data { label, payload })
                                if label == LABEL && payload.len() <= CHUNK =>
                            {
                                network.write_all(&payload).await?;
                            }
                            Some(Event::Stats(_) | Event::Signal(_) | Event::State(1)) => (),
                            _ => return Err(io::Error::other("native MiniRTC path closed")),
                        }
                    }
                    tokio::select! {
                        read = network.read(&mut upstream) => {
                            let read = read?;
                            if read == 0 { return Ok(()); }
                            link.send(LABEL, upstream[..read].to_vec())?;
                        }
                        _ = tokio::time::sleep(TICK) => (),
                    }
                }
            }
            .await;
            failed.send_replace(Some(
                run.err().map_or(io::ErrorKind::UnexpectedEof, |e| e.kind()),
            ));
        });
        Self {
            stream,
            owner: Owner(TaskOwner::new(task)),
            failure,
        }
    }
}

fn wire_error(error: impl std::fmt::Display) -> SessionEstablishError {
    nestlink_remote::RemoteError::Io(io::Error::other(error.to_string())).into()
}

/// The selected address must be explicitly permitted by local network policy.
/// libnice repeats the same component candidates in its video/data sections.
/// Keep exactly one copy of each permitted address line after the stream metadata.
fn admitted_sdp(
    sdp: &str,
    allows: impl Fn(IpAddr) -> bool,
) -> Result<(String, BTreeSet<SocketAddr>), SessionEstablishError> {
    let mut attributes = Vec::new();
    let mut candidates = Vec::new();
    let mut addresses = BTreeSet::new();
    for original in sdp.lines() {
        let line = original.trim_end_matches('\r');
        if let Some(text) = line.strip_prefix("a=candidate:") {
            let fields: Vec<_> = text.split_ascii_whitespace().collect();
            if fields.len() < 8
                || fields[1] != "1"
                || !matches!(fields[7], "host" | "srflx")
                || fields[6] != "typ"
            {
                continue;
            }
            let Some(ip) = fields[4].parse::<IpAddr>().ok().filter(|ip| allows(*ip)) else {
                continue;
            };
            let Some(port) = fields[5].parse::<u16>().ok().filter(|port| *port != 0) else {
                continue;
            };
            if !candidates.contains(&line) && candidates.len() < CANDIDATE_COUNT as usize {
                candidates.push(line);
                addresses.insert(SocketAddr::new(ip, port));
            }
        } else if let Some(address) = line.strip_prefix("c=IN IP4 ") {
            attributes.push(if address.parse().is_ok_and(&allows) {
                line
            } else {
                "c=IN IP4 0.0.0.0"
            });
        } else if let Some(address) = line.strip_prefix("c=IN IP6 ") {
            attributes.push(if address.parse().is_ok_and(&allows) {
                line
            } else {
                "c=IN IP6 ::"
            });
        } else if line.starts_with("a=remote-candidates:")
            || line.starts_with("a=rtcp:")
            || line.starts_with("c=")
        {
            return Err(SessionEstablishError::Binding);
        } else {
            attributes.push(line);
        }
    }
    if addresses.is_empty() {
        return Ok((String::new(), addresses));
    }
    attributes.extend(candidates);
    Ok((attributes.join("\r\n") + "\r\n", addresses))
}

pub(super) async fn connect(
    endpoint: &NativeEndpoint,
    sdk: &Sdk,
    identity: &DeviceIdentity,
    stun: &[SocketAddr],
) -> Result<Option<NativeConnection>, SessionEstablishError> {
    let claims = endpoint.permit.claims();
    let offerer = endpoint.role == EndpointRole::Controller;
    let remote = if offerer {
        &claims.host_device_id
    } else {
        &claims.controller_device_id
    };
    let servers: Vec<_> = stun
        .iter()
        .take(8)
        .map(|address| json!({"urls":[format!("stun:{address}")]}))
        .collect();
    let configuration = Zeroizing::new(
        serde_json::to_vec(&json!({
            "endpoint":"native","offerer":offerer,"session_id":claims.session_id,
            "local_id":identity.device_id,"remote_id":remote,"trickle":false,
            "send_video":false,"send_audio":false,"receive_video":false,"receive_audio":false,
            "channels":[LABEL],"fps":30,"turn_mode":0,
            "ice":{"version":1,"id":format!("{:x}",claims.connection_generation),
                   "expires_at":claims.expires_at_unix_ms/1000,"servers":servers}
        }))
        .map_err(wire_error)?,
    );
    let Ok(link) = Link::open(configuration) else {
        return Ok(None);
    };
    let mut cursor = SignalCursor::new(&endpoint.permit, identity)?;
    let mut local_sequence = None;
    let mut peer_sequence = None;
    let mut peer_generation = None;
    let mut peer_candidates = BTreeSet::new();
    let mut connected = false;
    let mut pair = None;
    let mut initial = Vec::new();
    let mut next_poll = Instant::now();
    loop {
        endpoint.check()?;
        for _ in 0..32 {
            let event = match link.poll() {
                Ok(Some(event)) => event,
                Ok(None) => break,
                Err(_) => return Ok(None),
            };
            match event {
                Event::Signal(bytes) => {
                    let value: Value = serde_json::from_slice(&bytes).map_err(wire_error)?;
                    let kind = value["type"]
                        .as_str()
                        .ok_or(SessionEstablishError::Binding)?;
                    if kind == "native_pair" {
                        if value["relay"].as_bool() != Some(false) {
                            return Err(SessionEstablishError::Binding);
                        }
                        let address = |key: &str| -> Result<SocketAddr, SessionEstablishError> {
                            value[key]
                                .as_str()
                                .and_then(|v| v.parse::<SocketAddr>().ok())
                                .filter(|v| v.port() != 0)
                                .ok_or(SessionEstablishError::Binding)
                        };
                        pair = Some((address("local")?, address("remote")?));
                    } else if kind == if offerer { "offer" } else { "answer" } {
                        if local_sequence.is_some() {
                            return Err(SessionEstablishError::Binding);
                        }
                        let raw = value["sdp"]
                            .as_str()
                            .ok_or(SessionEstablishError::Binding)?;
                        let (sdp, allowed) = admitted_sdp(raw, safe_peer_address)?;
                        if allowed.is_empty() {
                            return Ok(None);
                        }
                        let sequence = endpoint.next_signal_sequence()?;
                        let description = WebRtcDescription {
                            kind: kind.into(),
                            dtls_sha256: crate::webrtc_host::dtls_fingerprint(&sdp)
                                .map_err(wire_error)?,
                            sdp,
                            in_reply_to_sequence: if offerer { None } else { peer_sequence },
                        };
                        sdk.publish_signal(
                            identity,
                            &endpoint.permit,
                            SignalPayload {
                                connection_generation: claims.connection_generation,
                                lease_sequence: claims.lease_sequence,
                                network_generation: endpoint.local_generation,
                                sequence,
                                candidates: vec![],
                                description: Some(description),
                                ice: None,
                                rendezvous: None,
                                native_ice: None,
                            },
                        )
                        .await?;
                        local_sequence = Some(sequence);
                    } else {
                        return Err(SessionEstablishError::Binding);
                    }
                }
                Event::State(1) => connected = true,
                Event::State(0 | 2) | Event::Stats(_) => (),
                Event::State(_) => return Ok(None),
                Event::Data { label, payload }
                    if label == LABEL && initial.len() + payload.len() <= CHUNK =>
                {
                    initial.extend(payload)
                }
                _ => return Err(SessionEstablishError::Binding),
            }
        }
        if peer_sequence.is_none() && Instant::now() >= next_poll {
            next_poll = Instant::now() + SIGNAL_POLL_INTERVAL;
            for signal in sdk
                .peer_signals(identity, &endpoint.permit, &mut cursor)
                .await?
            {
                signal.validate(claims)?;
                let Some(description) = signal.description else {
                    return Ok(None);
                };
                if description.kind != if offerer { "answer" } else { "offer" }
                    || description.in_reply_to_sequence
                        != if offerer { local_sequence } else { None }
                {
                    return Err(SessionEstablishError::Binding);
                }
                let (sdp, admitted) =
                    admitted_sdp(&description.sdp, |ip| endpoint.address_policy.allows(ip))?;
                if admitted.is_empty() {
                    return Ok(None);
                }
                let fingerprint = description
                    .dtls_sha256
                    .iter()
                    .map(|v| format!("{v:02X}"))
                    .collect::<Vec<_>>()
                    .join(":");
                let desc = serde_json::to_vec(
                    &json!({"type":description.kind,"sdp":sdp,"fingerprint":fingerprint}),
                )
                .map_err(wire_error)?;
                link.accept_verified_signal(desc).map_err(wire_error)?;
                peer_sequence = Some(signal.sequence);
                peer_generation = Some(signal.network_generation);
                peer_candidates = admitted;
            }
        }
        if connected
            && local_sequence.is_some()
            && let (Some((here, there)), Some(generation)) = (pair, peer_generation)
        {
            if !safe_peer_address(here.ip()) || !endpoint.address_policy.allows(there.ip()) {
                return Err(SessionEstablishError::Binding);
            }
            // A peer-reflexive port can differ behind a NAT. This ABI supplies
            // no signed binding for that extra port; use the other authenticated
            // ICE carrier instead of opening application traffic on it.
            if !peer_candidates.contains(&there) {
                return Ok(None);
            }
            let authorization = serde_json::to_vec(&json!({"type":"authorize_pair","local":here.to_string(),"remote":there.to_string()})).map_err(wire_error)?;
            link.accept_verified_signal(authorization)
                .map_err(wire_error)?;
            let candidate = Candidate {
                address: there,
                kind: match there.ip() {
                    IpAddr::V4(ip) if ip.is_private() => CandidateKind::Lan,
                    IpAddr::V6(_) => CandidateKind::Ipv6,
                    _ => CandidateKind::Reflexive,
                },
                transport: Transport::WebRtc,
                generation,
            };
            candidate.validate()?;
            return Ok(Some(NativeConnection {
                candidate,
                network: endpoint.network_binding()?,
                authorization_deadline: endpoint.authorization_deadline,
                failures: vec![],
                transport: NativeTransport::MiniRtc(Carrier::new(link, initial)),
            }));
        }
        tokio::time::sleep(TICK).await;
    }
}
