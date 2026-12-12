use super::*;
use nestlink_protocol::{
    native_quality::{Action, Adjustment, CAPABILITY, Frame, NativeVideoSettingsState, Status},
    resolution::{self, Resolution},
    webrtc::quality::VideoSettings,
};

#[derive(Default)]
pub(super) struct Transaction {
    last_id: u64,
    pending: Option<(u64, Adjustment, Instant)>,
    taken: bool,
}

impl State {
    pub(super) fn expire_quality(&mut self) {
        let Some(view) = &mut self.view.video_settings else {
            return;
        };
        if self.view.selected.as_ref() != Some(&view.selection) || self.view.pending.is_some() {
            self.quality.pending = None;
            self.view.video_settings = None;
        } else if self
            .quality
            .pending
            .is_some_and(|(_, _, until)| Instant::now() >= until)
        {
            if let Some((_, Adjustment::Preset(_), _)) = self.quality.pending.take() {
                view.confirmed = None;
            }
            view.status = Status::Unconfirmed;
        }
    }
}

impl NativeDisplayRoute {
    fn quality_capability(&self) -> io::Result<bool> {
        self.check()?;
        self.lease
            .media_capability(CAPABILITY)
            .map_err(io::Error::other)
    }

    async fn send_quality(&self, msg: &Frame) -> io::Result<()> {
        if !self.quality_capability()? {
            return Err(denied("native video settings unavailable"));
        }
        let bytes = msg.encode()?;
        tokio::time::timeout(
            DISPLAY_SEND_BUDGET,
            self.sender.send(Channel::VideoFeedback, &bytes),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "video settings delivery timed out"))?
        .map_err(io::Error::other)?;
        self.check()
    }

    pub(super) fn receive_quality(&self, bytes: &[u8]) -> io::Result<()> {
        if !self.quality_capability()? {
            return Err(denied("video settings were not negotiated"));
        }
        let frame = Frame::decode(bytes)?;
        if matches!(
            frame.action,
            Action::Available { viewport: true, .. }
                | Action::Set(Adjustment::Resolution(_))
                | Action::Applied(Adjustment::Resolution(_))
        ) && !self
            .lease
            .media_capability(resolution::CAPABILITY)
            .map_err(io::Error::other)?
        {
            return Err(denied("viewport was not negotiated"));
        }
        let mut state = self
            .state
            .lock()
            .map_err(|_| invalid("display state poisoned"))?;
        state.expire_quality();
        let Some(selection) = state.view.selected.clone() else {
            return Ok(());
        };
        if state.view.pending.is_some() || Frame::selection_key(&selection)? != frame.selection {
            return Ok(());
        }
        match (state.view.is_host, frame.action) {
            (false, Action::Available { options, viewport }) => {
                state.quality.pending = None;
                state.view.video_settings = Some(NativeVideoSettingsState {
                    selection,
                    options,
                    resolution: viewport.then_some(Resolution::Host),
                    status: Status::Ready,
                    confirmed: None,
                });
            }
            (true, Action::Set(settings)) => {
                if frame.sequence <= state.quality.last_id || state.quality.pending.is_some() {
                    return Ok(());
                }
                if !state
                    .view
                    .video_settings
                    .as_ref()
                    .is_some_and(|view| view.allows(settings))
                {
                    return Ok(());
                }
                state.quality.last_id = frame.sequence;
                state.quality.pending = Some((
                    frame.sequence,
                    settings,
                    Instant::now() + DISPLAY_HANDSHAKE_BUDGET,
                ));
                state.quality.taken = false;
            }
            (false, action @ (Action::Applied(_) | Action::Rejected)) => {
                let Some((id, expected, _)) = state.quality.pending else {
                    return Ok(());
                };
                if id != frame.sequence {
                    return Ok(());
                }
                let Some(view) = state.view.video_settings.as_mut() else {
                    return Ok(());
                };
                match action {
                    Action::Applied(value) if value == expected => {
                        match value {
                            Adjustment::Preset(preset) => view.confirmed = Some(preset),
                            Adjustment::Resolution(resolution) => {
                                view.resolution = Some(resolution)
                            }
                        }
                        view.status = Status::Applied;
                    }
                    Action::Rejected => {
                        view.status = Status::Rejected;
                    }
                    _ => return Ok(()),
                }
                state.quality.pending = None;
            }
            _ => return Err(invalid("wrong direction for native video settings")),
        }
        Ok(())
    }
}

impl CoreHandle {
    pub async fn set_native_video_settings(
        &self,
        binding: &NativeSessionBinding,
        selection: &DisplaySelection,
        settings: impl Into<Adjustment>,
    ) -> io::Result<NativeDisplayState> {
        let settings = settings.into();
        let route = self.display_route(binding)?;
        let _order = route.order.lock().await;
        if !route.quality_capability()? {
            return Err(denied("native video settings unavailable"));
        }
        let id = {
            let mut state = route
                .state
                .lock()
                .map_err(|_| invalid("display state poisoned"))?;
            state.expire_quality();
            if state.view.is_host
                || state.view.pending.is_some()
                || state.view.selected.as_ref() != Some(selection)
                || state.quality.pending.is_some()
                || !state
                    .view
                    .video_settings
                    .as_ref()
                    .is_some_and(|v| v.allows(settings))
            {
                return Err(denied("video settings unavailable for this selection"));
            }
            let id = state
                .quality
                .last_id
                .checked_add(1)
                .ok_or_else(|| invalid("video settings sequence exhausted"))?;
            state.quality.last_id = id;
            state.quality.pending = Some((id, settings, Instant::now() + DISPLAY_HANDSHAKE_BUDGET));
            if let Some(view) = state.view.video_settings.as_mut() {
                view.status = Status::Waiting;
            }
            id
        };
        route
            .send_quality(&Frame {
                selection: Frame::selection_key(selection)?,
                sequence: id,
                action: Action::Set(settings),
            })
            .await?;
        self.native_displays(binding)
    }

    /// Only the capture/encoder owner advertises a combination it can execute.
    pub async fn advertise_native_video_settings(
        &self,
        binding: &NativeSessionBinding,
        selection: &DisplaySelection,
        options: Vec<VideoSettings>,
        can_resize: bool,
    ) -> io::Result<()> {
        let route = self.display_route(binding)?;
        let _order = route.order.lock().await;
        if !route.quality_capability()? {
            return Ok(());
        }
        let viewport = can_resize
            && route
                .lease
                .media_capability(resolution::CAPABILITY)
                .map_err(io::Error::other)?;
        {
            let mut state = route
                .state
                .lock()
                .map_err(|_| invalid("display state poisoned"))?;
            state.expire_quality();
            if !state.view.is_host
                || state.view.pending.is_some()
                || state.view.selected.as_ref() != Some(selection)
            {
                return Ok(());
            }
            state.quality.pending = None;
            state.view.video_settings = Some(NativeVideoSettingsState {
                selection: selection.clone(),
                options: options.clone(),
                resolution: viewport.then_some(Resolution::Host),
                confirmed: None,
                status: Status::Ready,
            });
        }
        route
            .send_quality(&Frame {
                selection: Frame::selection_key(selection)?,
                sequence: 0,
                action: Action::Available { options, viewport },
            })
            .await
    }

    pub fn take_native_video_settings(
        &self,
        binding: &NativeSessionBinding,
        selection: &DisplaySelection,
    ) -> io::Result<Option<(u64, Adjustment)>> {
        let route = self.display_route(binding)?;
        let mut state = route
            .state
            .lock()
            .map_err(|_| invalid("display state poisoned"))?;
        state.expire_quality();
        if state.view.is_host
            && state.view.selected.as_ref() == Some(selection)
            && !state.quality.taken
            && let Some((id, settings, _)) = state.quality.pending
        {
            state.quality.taken = true;
            return Ok(Some((id, settings)));
        }
        Ok(None)
    }

    pub async fn finish_native_video_settings(
        &self,
        binding: &NativeSessionBinding,
        selection: &DisplaySelection,
        id: u64,
        applied: bool,
    ) -> io::Result<()> {
        let route = self.display_route(binding)?;
        let _order = route.order.lock().await;
        let action = {
            let mut state = route
                .state
                .lock()
                .map_err(|_| invalid("display state poisoned"))?;
            state.expire_quality();
            if !state.view.is_host
                || state.view.selected.as_ref() != Some(selection)
                || !state.quality.taken
            {
                return Ok(());
            }
            let Some((pending, settings, _)) = state.quality.pending else {
                return Ok(());
            };
            if pending != id {
                return Ok(());
            }
            state.quality.pending = None;
            if applied {
                Action::Applied(settings)
            } else {
                Action::Rejected
            }
        };
        route
            .send_quality(&Frame {
                selection: Frame::selection_key(selection)?,
                sequence: id,
                action,
            })
            .await
    }
}
