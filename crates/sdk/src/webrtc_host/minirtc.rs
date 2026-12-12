//! Host-offer signaling and event delivery for the application-owned MiniRTC DLL.
use super::*;
use nestlink_media_codec::minirtc::{Event, Transport};
use nestlink_protocol::api::WebRtcIceCandidate;
use nestlink_protocol::webrtc::quality::{
    self, Message as QualityMessage, Operation as QualityOperation, VideoQuality,
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

#[derive(Clone, PartialEq)]
struct Pair {
    path: Path,
    local: String,
    remote: String,
}

pub(super) struct MiniHost {
    pub(super) link: Arc<Transport>,
    events: mpsc::Receiver<Value>,
    pair: watch::Receiver<Option<Pair>>,
    quality: Option<std::sync::mpsc::Receiver<QualityMessage>>,
    open: Arc<AtomicBool>,
    pump: JoinHandle<()>,
}

impl Drop for MiniHost {
    fn drop(&mut self) {
        self.pump.abort();
    }
}
fn invalid() -> WebRtcHostError {
    WebRtcHostError::InvalidOffer
}
fn field<'a>(object: &'a Value, name: &str) -> Result<&'a str, WebRtcHostError> {
    object.get(name).and_then(Value::as_str).ok_or_else(invalid)
}
fn socket_candidate(candidate: &str) -> Result<String, WebRtcHostError> {
    let fields: Vec<_> = candidate.split_ascii_whitespace().collect();
    let ip = fields
        .get(4)
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())?;
    let port = fields
        .get(5)
        .ok_or_else(invalid)?
        .parse()
        .map_err(|_| invalid())?;
    if !nestlink_protocol::signaling::safe_peer_address(ip) || port == 0 {
        return Err(invalid());
    }
    Ok(std::net::SocketAddr::new(ip, port).to_string())
}

impl MiniHost {
    pub(super) fn selected(&self) -> Result<(Path, String, String), WebRtcHostError> {
        let value = self.pair.borrow();
        let pair = value.as_ref().ok_or(WebRtcHostError::PathConnectTimeout)?;
        Ok((
            pair.path,
            socket_candidate(&pair.local)?,
            socket_candidate(&pair.remote)?,
        ))
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn open(
        permit: &VerifiedPermit,
        stun: &[String],
        turn: Option<&TurnCredentials>,
        handlers: PeerHandlerMessages,
        control: &Arc<Mutex<Option<HostChannel>>>,
        pending: &Arc<Mutex<HashMap<WebRtcDataChannel, PendingDataChannel>>>,
        state: &watch::Sender<RTCPeerConnectionState>,
        cancel: &watch::Sender<bool>,
        expected: &watch::Receiver<Option<Path>>,
        path_authority: watch::Receiver<bool>,
        permits: watch::Receiver<VerifiedPermit>,
        diagnostics: PeerDiagnosticRecorder,
    ) -> Result<Self, WebRtcHostError> {
        let p = permit.claims();
        let direct = p.paths.contains(&(Path::Direct as i32));
        let mut servers = Vec::new();
        for url in stun.iter().take(8) {
            servers.push(json!({"urls":[url]}));
        }
        let mut turn_mode = 0;
        if let Some(grant) = turn {
            grant.authorize(permit, unix_ms()?)?;
            let c = grant.claims();
            let mut urls = c
                .endpoints
                .iter()
                .filter(|v| v.starts_with("turn:"))
                .collect::<Vec<_>>();
            if !direct {
                let tcp = urls.iter().any(|v| v.ends_with("?transport=tcp"));
                urls.retain(|v| v.ends_with("?transport=tcp") == tcp);
                turn_mode = if tcp { 3 } else { 2 };
            } else if !urls.is_empty() {
                turn_mode = 1;
            }
            if !urls.is_empty() {
                servers.push(
                    json!({"urls":urls, "username": c.username, "credential": c.password,
                                    "expires_at": c.expires_at_unix_ms / 1000}),
                );
            } else if !direct {
                return Err(WebRtcHostError::RelayUnavailable);
            }
        } else if !direct {
            return Err(WebRtcHostError::RelayUnavailable);
        }
        let mut labels = vec![WEBRTC_CONTROL_LABEL];
        let kinds = data::authorized_channels(permit);
        labels.extend(kinds.iter().copied().map(WebRtcDataChannel::label));
        let ice_id = p.connection_generation;
        let config = Zeroizing::new(serde_json::to_vec(&json!({
            "local_id":p.host_device_id, "remote_id":p.controller_device_id, "session_id":p.session_id,
            "endpoint":"browser", "offerer":true, "prefer_av1":true, "fps":30, "turn_mode":turn_mode,
            "send_video":p.permissions.contains(&(Permission::View as i32)),
            "send_audio":p.permissions.contains(&(Permission::Audio as i32)),
            "receive_video":false, "receive_audio":false, "channels":labels,
            "ice":{"version":1,"id":format!("{ice_id:x}"),"expires_at":p.expires_at_unix_ms/1000,"servers":servers}
        })).map_err(io::Error::other)?);
        let link = Arc::new(Transport::open(config)?);
        let open = Arc::new(AtomicBool::new(false));
        let channel = |label| HostChannel::MiniRtc {
            link: link.clone(),
            label,
            connected: open.clone(),
            path_authority: path_authority.clone(),
            permits: permits.clone(),
            cancelled: cancel.subscribe(),
        };
        *control.lock().await = Some(channel(WEBRTC_CONTROL_LABEL));
        let mut data_queues = HashMap::new();
        for kind in kinds {
            let (tx, rx) = mpsc::channel(12);
            pending.lock().await.insert(
                kind,
                PendingDataChannel {
                    channel: channel(kind.label()),
                    messages: rx,
                },
            );
            data_queues.insert(kind, tx);
        }
        let (out, events) = mpsc::channel(128);
        let (quality_tx, quality_rx) = std::sync::mpsc::sync_channel(2);
        let (selected, pair) = watch::channel(None);
        let cancel = cancel.clone();
        let mut stopped = cancel.subscribe();
        let expected = expected.clone();
        let state = state.clone();
        let transport = link.clone();
        let live = open.clone();
        let pump = tokio::spawn(async move {
            let run = async {
                while !*stopped.borrow() {
                    let Some(event) = transport.poll()? else {
                        tokio::select! {
                            _ = stopped.changed() => break,
                            _ = tokio::time::sleep(Duration::from_millis(4)) => (),
                        }
                        continue;
                    };
                    match event {
                        Event::Signal(bytes) => {
                            let message: Value =
                                serde_json::from_slice(&bytes).map_err(io::Error::other)?;
                            if field(&message, "type")? == "selected_pair" {
                                let path = if message["relay"].as_bool().ok_or_else(invalid)? {
                                    Path::Relay
                                } else {
                                    Path::Direct
                                };
                                let observed = Pair {
                                    path,
                                    local: field(&message, "local")?.into(),
                                    remote: field(&message, "remote")?.into(),
                                };
                                if expected.borrow().is_some()
                                    && selected.borrow().as_ref() != Some(&observed)
                                {
                                    return Err(WebRtcHostError::TurnBinding);
                                }
                                selected.send_replace(Some(observed));
                            } else {
                                out.try_send(message).map_err(|_| invalid())?;
                            }
                        }
                        Event::State(1) => {
                            live.store(true, Ordering::Release);
                            state.send_replace(RTCPeerConnectionState::Connected);
                        }
                        Event::State(0 | 2) | Event::Stats(_) => {}
                        Event::State(_) => return Err(WebRtcHostError::Closed),
                        Event::Data { label, payload } if label == WEBRTC_CONTROL_LABEL => {
                            ensure_live(&permits.borrow())?;
                            if !*path_authority.borrow() {
                                return Err(WebRtcHostError::TurnBinding);
                            }
                            if payload.len() > MAX_WEBRTC_CONTROL_BYTES {
                                return Err(invalid());
                            }
                            if payload.starts_with(quality::MAGIC) {
                                if !handlers.proof_complete.load(Ordering::Acquire)
                                    || !quality::supported(permits.borrow().claims())
                                {
                                    return Err(WebRtcHostError::Permit);
                                }
                                let request = QualityMessage::decode(&payload)?;
                                if !matches!(
                                    request.operation,
                                    QualityOperation::Query
                                        | QualityOperation::Set { .. }
                                        | QualityOperation::SetResolution { .. }
                                ) {
                                    return Err(invalid());
                                }
                                if request.valid_for(permits.borrow().claims()) {
                                    quality_tx.try_send(request).map_err(|_| invalid())?;
                                }
                                continue;
                            }
                            let target = if !handlers.proof_complete.load(Ordering::Acquire) {
                                &handlers.proof_messages
                            } else if payload.starts_with(b"NLDB")
                                && handlers.display_authorized.load(Ordering::Acquire)
                            {
                                &handlers.display_messages
                            } else if handlers.input_authorized && !payload.starts_with(b"NLDB") {
                                &handlers.input_messages
                            } else {
                                return Err(WebRtcHostError::Permit);
                            };
                            target
                                .try_send(Bytes::from(payload))
                                .map_err(|_| invalid())?;
                        }
                        Event::Data { label, payload } => {
                            ensure_live(&permits.borrow())?;
                            if !*path_authority.borrow() {
                                return Err(WebRtcHostError::TurnBinding);
                            }
                            if !handlers
                                .business_data_proof_complete
                                .load(Ordering::Acquire)
                                || payload.len()
                                    > nestlink_protocol::webrtc_data::MAX_WEBRTC_DATA_FRAGMENT_BYTES
                            {
                                return Err(WebRtcHostError::BusinessDataChannel);
                            }
                            let kind = WebRtcDataChannel::from_label(&label)?;
                            data_queues
                                .get(&kind)
                                .ok_or(WebRtcHostError::BusinessDataChannel)?
                                .try_send(payload)
                                .map_err(|_| WebRtcHostError::BusinessDataChannel)?;
                        }
                        Event::Video { .. } | Event::Audio(_) => {
                            return Err(WebRtcHostError::Permit);
                        }
                    }
                }
                Ok::<(), WebRtcHostError>(())
            }
            .await;
            live.store(false, Ordering::Release);
            if let Err(error) = run {
                use WebRtcHostDiagnosticReason as Reason;
                let (reason, kind) = match error {
                    WebRtcHostError::Io(error)
                        if error.kind() == io::ErrorKind::PermissionDenied =>
                    {
                        (Reason::MiniRtcPathRejected, Some(error.kind()))
                    }
                    WebRtcHostError::Io(error) => (Reason::MiniRtcIoFailed, Some(error.kind())),
                    WebRtcHostError::TurnBinding => (Reason::MiniRtcPathRejected, None),
                    WebRtcHostError::Closed => (Reason::MiniRtcStateClosed, None),
                    WebRtcHostError::Permit => (Reason::MiniRtcPermitRejected, None),
                    WebRtcHostError::BusinessDataChannel => (Reason::MiniRtcDataRejected, None),
                    _ => (Reason::MiniRtcEventRejected, None),
                };
                diagnostics.record(reason, kind);
                state.send_replace(RTCPeerConnectionState::Failed);
                cancel.send_replace(true);
            }
        });
        Ok(Self {
            link,
            events,
            pair,
            open,
            pump,
            quality: Some(quality_rx),
        })
    }
}

impl WebRtcHostPeer {
    pub(super) fn start_minirtc_media(
        &mut self,
        video: HostVideoSource,
        audio: Option<HostAudioSource>,
        input: Option<HostInputSource>,
    ) -> Result<(), WebRtcHostError> {
        let mini = self.mini.as_mut().ok_or(WebRtcHostError::Closed)?;
        let transport = mini.link.clone();
        let quality_requests = mini.quality.take().ok_or(WebRtcHostError::Closed)?;
        let gate = Arc::new(Mutex::new(()));
        let keyframe = Arc::new(AtomicBool::new(true));
        let (prepare, commands) = std::sync::mpsc::sync_channel(1);
        let source = video.clone();
        let link = transport.clone();
        let video_gate = gate.clone();
        let force = keyframe.clone();
        let permit = self.permit_rx.clone();
        let cancel = self.cancel_tx.subscribe();
        let authority = self.path_authority_tx.subscribe();
        self.media_workers.push(spawn_media_worker(
            WebRtcHostDiagnosticReason::VideoWorkerFailed,
            self.diagnostics.clone(),
            self.peer.clone(),
            self.cancel_tx.clone(),
            async move {
                tokio::task::spawn_blocking(move || {
                    let mut next_frame = Instant::now();
                    let mut quality = 1;
                    let mut resolution = nestlink_protocol::resolution::Resolution::Host;
                    let mut fps_limit = source.selection().codec.fps.clamp(1, 60) as u8;
                    let mut last_request = 0;
                    loop {
                        if *cancel.borrow() {
                            return Ok(());
                        }
                        if !*authority.borrow() {
                            std::thread::sleep(POLL_INTERVAL);
                            continue;
                        }
                        ensure_media_permit(&permit, Permission::View)?;
                        if let Ok(message) = quality_requests.try_recv() {
                            let current = permit.borrow().clone();
                            if !message.valid_for(current.claims())
                                || message.request_id <= last_request
                            {
                                continue;
                            }
                            last_request = message.request_id;
                            let maximum_fps = source.selection().codec.fps.clamp(1, 60) as u8;
                            let result = match message.operation {
                                QualityOperation::Query => QualityOperation::Available {
                                    maximum_fps,
                                    resolution: quality::supports_resolution(current.claims())
                                        .then_some(resolution),
                                },
                                QualityOperation::SetResolution {
                                    resolution: requested,
                                } => {
                                    // The next capture uses the new bound. Do not reset the
                                    // cadence, permissions, source, or the existing RTP track.
                                    resolution = requested;
                                    next_frame = Instant::now();
                                    force.store(true, Ordering::Release);
                                    QualityOperation::ResolutionApplied { resolution }
                                }
                                QualityOperation::Set { settings }
                                    if settings.fps <= maximum_fps =>
                                {
                                    let preset = match settings.quality {
                                        VideoQuality::Low => 0,
                                        VideoQuality::Balanced => 1,
                                        VideoQuality::High => 2,
                                    };
                                    // MiniRTC supports encoder cadence 30/60. Lower requested caps
                                    // are enforced by the source scheduler as well as the codec preset.
                                    if link
                                        .video_settings(preset, i32::from(settings.fps.max(30)), 2)
                                        .is_ok()
                                    {
                                        quality = preset;
                                        fps_limit = settings.fps;
                                        next_frame = Instant::now();
                                        QualityOperation::Applied { settings }
                                    } else {
                                        QualityOperation::Rejected
                                    }
                                }
                                _ => QualityOperation::Rejected,
                            };
                            ensure_media_permit(&permit, Permission::View)?;
                            let current = permit.borrow().clone();
                            if !*cancel.borrow()
                                && *authority.borrow()
                                && message.valid_for(current.claims())
                            {
                                let response = QualityMessage::new(
                                    current.claims(),
                                    message.request_id,
                                    result,
                                );
                                link.send(
                                    WEBRTC_CONTROL_LABEL,
                                    response
                                        .encode(current.claims())
                                        .map_err(io::Error::other)?,
                                )?;
                            }
                        }
                        if let Ok(video::PrepareVideo {
                            source: next_source,
                            config,
                            done,
                        }) = commands.try_recv()
                        {
                            let result = if source.descriptor(next_source).is_some() {
                                capture_size(config).and_then(|_| {
                                    // The engine queues this operation behind earlier video frames.
                                    // Completion establishes the encoder boundary for display selection.
                                    link.video_settings(quality, i32::from(fps_limit.max(30)), 2)
                                })
                            } else {
                                Err(io::Error::other("unknown MiniRTC capture source"))
                            };
                            let _ = done.send(result);
                            continue;
                        }
                        if Instant::now() < next_frame {
                            std::thread::sleep(POLL_INTERVAL);
                            continue;
                        }
                        let Ok(_capture_guard) = video_gate.try_lock() else {
                            std::thread::sleep(POLL_INTERVAL);
                            continue;
                        };
                        let selected = source.selection();
                        let Some(captured) = source.source.poll().map_err(io::Error::other)? else {
                            drop(_capture_guard);
                            std::thread::sleep(POLL_INTERVAL);
                            continue;
                        };
                        let frame = video::HostFrame::Cpu(captured);
                        frame.validate(selected)?;
                        let video::HostFrame::Cpu(mut captured) = frame else {
                            unreachable!()
                        };
                        let (width, height) = resolution.even_size(capture_size(selected.codec)?);
                        let frame = &mut captured.frame;
                        let pixels = if (width, height) == (frame.width, frame.height) {
                            Zeroizing::new(std::mem::take(&mut frame.pixels))
                        } else {
                            nestlink_media_codec::scale_bgra(
                                &frame.pixels,
                                (frame.width, frame.height),
                                (width, height),
                            )?
                        };
                        ensure_media_permit(&permit, Permission::View)?;
                        if *cancel.borrow() || !*authority.borrow() {
                            continue;
                        }
                        if force.swap(false, Ordering::AcqRel) {
                            link.keyframe()?;
                        }
                        link.video_bgra(width, height, pixels)?;
                        next_frame = Instant::now()
                            + Duration::from_micros(
                                1_000_000
                                    / u64::from(selected.codec.fps.clamp(1, u32::from(fps_limit))),
                            );
                    }
                })
                .await
                .map_err(io::Error::other)?
            },
        ));
        if let Some(catalog) = video.catalog.clone() {
            self.display_worker = Some(spawn_display_selection(DisplaySelectionWorker {
                peer: self.peer.clone(),
                cancel_tx: self.cancel_tx.clone(),
                lease: self.lease.clone().ok_or(WebRtcHostError::Closed)?,
                channel: self.control.clone(),
                permits: self.permit_rx.clone(),
                messages: self
                    .display_messages
                    .take()
                    .ok_or(WebRtcHostError::EndpointProof)?,
                catalog,
                video,
                input,
                video_gate: gate,
                authority_gate: self.display_transaction_gate.clone(),
                force_keyframe: keyframe,
                prepare,
                last_sequence: self
                    .display_selection_sequence
                    .ok_or(WebRtcHostError::EndpointProof)?,
            }));
        }
        if let Some(mut source) = audio {
            let permit = self.permit_rx.clone();
            let cancel = self.cancel_tx.subscribe();
            let authority = self.path_authority_tx.subscribe();
            self.media_workers.push(spawn_media_worker(
                WebRtcHostDiagnosticReason::AudioWorkerFailed,
                self.diagnostics.clone(),
                self.peer.clone(),
                self.cancel_tx.clone(),
                async move {
                    tokio::task::spawn_blocking(move || {
                        loop {
                            if *cancel.borrow() {
                                return Ok(());
                            }
                            if !*authority.borrow() {
                                std::thread::sleep(POLL_INTERVAL);
                                continue;
                            }
                            ensure_media_permit(&permit, Permission::Audio)?;
                            let Some(captured) = source.source.poll().map_err(io::Error::other)?
                            else {
                                std::thread::sleep(POLL_INTERVAL);
                                continue;
                            };
                            captured.chunk.validate(source.binding)?;
                            if Instant::now()
                                .checked_duration_since(captured.captured_at)
                                .is_none_or(|age| age > nestlink_remote::audio::CAPTURE_AGE)
                            {
                                continue;
                            }
                            let channels = usize::from(source.binding.channels);
                            for part in captured.chunk.samples.chunks_exact(480 * channels) {
                                ensure_media_permit(&permit, Permission::Audio)?;
                                if *cancel.borrow() || !*authority.borrow() {
                                    break;
                                }
                                let pcm = part
                                    .chunks_exact(channels)
                                    .flat_map(|sample| {
                                        let sum: i32 = sample.iter().map(|&v| i32::from(v)).sum();
                                        ((sum / channels as i32) as i16).to_le_bytes()
                                    })
                                    .collect();
                                transport.audio(pcm)?;
                            }
                        }
                    })
                    .await
                    .map_err(io::Error::other)?
                },
            ));
        }
        Ok(())
    }
    // Calls originate from the same signed, SDK-owned host loop as the legacy answerer.
    pub(super) async fn advance_minirtc(
        &mut self,
        sdk: &Sdk,
        installation: &DeviceIdentity,
    ) -> Result<bool, WebRtcHostError> {
        let permit = self.current_permit();
        let m = self.mini.as_mut().ok_or_else(invalid)?;
        let mut outgoing = self.local_ice_signal.clone();
        while let Ok(value) = m.events.try_recv() {
            match field(&value, "type")? {
                "offer" => {
                    if outgoing.is_some() {
                        return Err(invalid());
                    }
                    let sdp = field(&value, "sdp")?;
                    nestlink_protocol::webrtc::validate_permitted_sdp(sdp, permit.claims())?;
                    validate_track_counts(sdp, permit.claims())?;
                    let description = WebRtcDescription {
                        kind: "offer".into(),
                        sdp: nestlink_protocol::ice::without_candidates(sdp),
                        dtls_sha256: dtls_fingerprint(sdp)?,
                        in_reply_to_sequence: None,
                    };
                    outgoing = Some(SignalPayload {
                        connection_generation: permit.claims().connection_generation,
                        lease_sequence: permit.claims().lease_sequence,
                        network_generation: self.network_generation,
                        sequence: 1,
                        candidates: vec![],
                        description: Some(description),
                        ice: Some(nestlink_protocol::ice::snapshot(sdp, 1, false)?),
                        rendezvous: None,
                        native_ice: None,
                    });
                }
                "new_candidate_mid" => {
                    let signal = outgoing.as_mut().ok_or_else(invalid)?;
                    let description = signal.description.as_ref().ok_or_else(invalid)?;
                    let mid = field(&value, "mid")?;
                    let candidate = field(&value, "candidate")?.trim().trim_start_matches("a=");
                    if candidate.is_empty() || candidate == "end-of-candidates" {
                        continue;
                    }
                    let sections = nestlink_protocol::ice::media_sections(&description.sdp);
                    let (index, (_, ufrag)) = sections
                        .iter()
                        .enumerate()
                        .find(|(_, (m, _))| m.as_deref() == Some(mid))
                        .ok_or_else(invalid)?;
                    let item = WebRtcIceCandidate {
                        candidate: candidate.into(),
                        sdp_mid: Some(mid.into()),
                        sdp_m_line_index: u16::try_from(index).map_err(|_| invalid())?,
                        username_fragment: ufrag.clone(),
                    };
                    let mut checked = description.clone();
                    checked.sdp.push_str(&format!("a={candidate}\r\n"));
                    if checked.validate(permit.claims()).is_err() {
                        continue;
                    }
                    let ice = signal.ice.as_mut().ok_or_else(invalid)?;
                    if ice.end_of_candidates {
                        return Err(invalid());
                    }
                    if ice.candidates.len() < nestlink_protocol::CANDIDATE_COUNT as usize
                        && !ice.candidates.contains(&item)
                    {
                        ice.candidates.push(item);
                    }
                }
                "gather_complete" => {
                    outgoing
                        .as_mut()
                        .and_then(|s| s.ice.as_mut())
                        .ok_or_else(invalid)?
                        .end_of_candidates = true;
                }
                _ => return Err(invalid()),
            }
        }
        if outgoing != self.local_ice_signal
            && let Some(mut signal) = outgoing
        {
            self.signal_sequence = self.signal_sequence.checked_add(1).ok_or_else(invalid)?;
            signal.sequence = self.signal_sequence;
            signal.lease_sequence = permit.claims().lease_sequence;
            sdk.publish_signal(installation, &permit, signal.clone())
                .await?;
            self.diagnostics.signal(
                true,
                nestlink_protocol::diagnostics::SignalSummary::from_payload(&signal),
            );
            if let Some(ice) = &signal.ice {
                self.diagnostics
                    .candidates(true, ice.candidates.len(), ice.end_of_candidates);
            }
            self.local_ice_signal = Some(signal);
        }
        for signal in sdk
            .peer_signals(installation, &permit, &mut self.cursor)
            .await?
        {
            signal.validate(permit.claims())?;
            require_no_trickle(&signal)?;
            if signal.ice.is_none() {
                return Err(invalid());
            }
            self.diagnostics.signal(
                false,
                nestlink_protocol::diagnostics::SignalSummary::from_payload(&signal),
            );
            let desc = signal.description.as_ref().ok_or_else(invalid)?;
            let local_seq = self
                .local_ice_signal
                .as_ref()
                .ok_or_else(invalid)?
                .description_sequence();
            if desc.kind != "answer" || desc.in_reply_to_sequence != Some(local_seq) {
                return Err(invalid());
            }
            nestlink_protocol::webrtc::validate_permitted_sdp(&desc.sdp, permit.claims())?;
            if permit
                .claims()
                .permissions
                .contains(&(Permission::View as i32))
            {
                let offer = self
                    .local_ice_signal
                    .as_ref()
                    .and_then(|signal| signal.description.as_ref())
                    .ok_or_else(invalid)?;
                nestlink_protocol::webrtc::video::validate_minirtc_answer(&offer.sdp, &desc.sdp)?;
            }
            validate_track_counts(&desc.sdp, permit.claims())?;
            data::validate_sctp_message_size(&desc.sdp)?;
            // This endpoint sends all media. Its answerer may only receive it.
            validate_offer_directions(&desc.sdp)?;
            if let Some(previous) = &self.remote_ice_signal {
                if previous.description != signal.description
                    || previous.description_sequence() != signal.description_sequence()
                {
                    return Err(invalid());
                }
            } else {
                let fp = desc
                    .dtls_sha256
                    .iter()
                    .map(|v| format!("{v:02X}"))
                    .collect::<Vec<_>>()
                    .join(":");
                m.link.accept_verified_signal(
                    serde_json::to_vec(&json!({
                        "type":"answer","sdp":desc.sdp,"fingerprint":fp
                    }))
                    .map_err(io::Error::other)?,
                )?;
            }
            if let Some(ice) = &signal.ice {
                self.diagnostics
                    .candidates(false, ice.candidates.len(), ice.end_of_candidates);
                for entry in self.remote_ice.apply(ice)? {
                    m.link.accept_verified_signal(
                        serde_json::to_vec(&json!({"type":"candidate",
                        "candidate":entry.candidate, "mid":entry.sdp_mid.unwrap_or_default(),
                        "ufrag":entry.username_fragment}))
                        .map_err(io::Error::other)?,
                    )?;
                }
            }
            self.remote_ice_signal = Some(signal);
        }
        let actual_pair = m.pair.borrow().clone();
        let connected = m.open.load(Ordering::Acquire);
        self.prepare_completed_ice_turn_binding(sdk, installation)
            .await?;
        if self.media_started || !connected {
            return Ok(false);
        }
        let Some(Pair {
            path,
            local,
            remote,
        }) = actual_pair
        else {
            return Ok(false);
        };
        if path == Path::Relay {
            let permit = self.current_permit();
            let Some(binding) = self.turn_binding_claims.clone() else {
                return Ok(false);
            };
            self.wait_for_signed_turn_binding(sdk, installation, &permit, &binding)
                .await?;
        }
        self.validate_selected_pair(
            path,
            &socket_candidate(&local)?,
            &socket_candidate(&remote)?,
        )?;
        self.mini
            .as_ref()
            .ok_or_else(invalid)?
            .link
            .accept_verified_signal(
                serde_json::to_vec(&json!({"type":"authorize_pair","local":local,"remote":remote}))
                    .map_err(io::Error::other)?,
            )?;
        if path == Path::Direct && self.turn_credentials.is_some() {
            self.disable_optional_turn().await?;
        }
        let setup = self.setup.as_mut().ok_or(WebRtcHostError::EndpointProof)?;
        setup
            .session
            .select_path_before_proof(path, setup.clock.sample()?)?;
        setup.path = path;
        self.selected_path = path;
        self.selected_path_tx.send_replace(Some(path));
        self.path_authority_tx.send_replace(true);
        self.diagnostics.mark(|v| &mut v.selected_pair_ms);
        self.diagnostics
            .timeline
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .selected_path = Some(path as i32);
        self.complete_endpoint_proof(Some(sdk), installation)
            .await?;
        self.start_media()?;
        self.media_started = true;
        Ok(true)
    }
}

fn capture_size(config: VideoConfig) -> io::Result<(u32, u32)> {
    let (mut width, mut height) = (config.width, config.height);
    while width.max(height) > 4096 && width.is_multiple_of(2) && height.is_multiple_of(2) {
        width /= 2;
        height /= 2;
    }
    if width == 0
        || height == 0
        || width.max(height) > 4096
        || !width.is_multiple_of(2)
        || !height.is_multiple_of(2)
    {
        return Err(io::Error::other("unsupported MiniRTC NV12 geometry"));
    }
    Ok((width, height))
}
