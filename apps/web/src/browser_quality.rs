use nestlink_protocol::{
    PermitClaims,
    resolution::Resolution,
    webrtc::quality::{Message, Operation, VideoSettings},
};

#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
pub enum QualityStatus {
    #[default]
    Unavailable,
    Waiting,
    Ready,
    Applied,
    Rejected,
    Unconfirmed,
}

#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
pub struct QualitySnapshot {
    pub maximum_fps: Option<u8>,
    pub confirmed: Option<VideoSettings>,
    pub resolution: Option<Resolution>,
    pub resolution_failed: bool,
    pub status: QualityStatus,
}

#[derive(Default)]
pub(super) struct QualityControl {
    snapshot: QualitySnapshot,
    last_id: u64,
    pending: Option<(Message, f64)>,
}

impl QualityControl {
    pub fn snapshot(&self) -> QualitySnapshot {
        self.snapshot
    }

    pub fn reset(&mut self) {
        self.pending = None;
        self.snapshot = QualitySnapshot::default();
    }

    pub fn unconfirmed(&mut self) {
        if self.pending.take().is_some_and(|(request, _)| {
            matches!(request.operation, Operation::SetResolution { .. })
        }) {
            self.snapshot.resolution_failed = true;
        } else {
            self.snapshot.confirmed = None;
        }
        self.snapshot.status = QualityStatus::Unconfirmed;
    }

    pub fn expire(&mut self, now: f64) {
        if self
            .pending
            .as_ref()
            .is_some_and(|(_, deadline)| now >= *deadline)
        {
            self.unconfirmed();
        }
    }

    pub fn begin(
        &mut self,
        permit: &PermitClaims,
        operation: Operation,
        now: f64,
    ) -> Option<Message> {
        self.expire(now);
        if self.pending.is_some() {
            return None;
        }
        match operation {
            Operation::Set { settings }
                if self
                    .snapshot
                    .maximum_fps
                    .is_some_and(|max| settings.fps <= max) => {}
            Operation::SetResolution { .. } if self.snapshot.resolution.is_some() => {
                self.snapshot.resolution_failed = false;
            }
            Operation::Query => {}
            _ => return None,
        }
        let message = Message::new(permit, self.last_id.checked_add(1)?, operation);
        if !message.valid_for(permit) {
            return None;
        }
        self.last_id = message.request_id;
        self.pending = Some((message.clone(), now + 5_000.0));
        self.snapshot.status = QualityStatus::Waiting;
        Some(message)
    }

    pub fn receive(&mut self, reply: &Message, now: f64) {
        self.expire(now);
        let Some((request, _)) = &self.pending else {
            return;
        };
        if reply.request_id != request.request_id
            || reply.session_id != request.session_id
            || reply.lease_sequence != request.lease_sequence
            || reply.connection_generation != request.connection_generation
        {
            return;
        }
        match (request.operation, reply.operation) {
            (
                Operation::SetResolution { resolution },
                Operation::ResolutionApplied {
                    resolution: applied,
                },
            ) if applied == resolution => {
                self.snapshot.resolution = Some(applied);
                self.snapshot.status = if self.snapshot.confirmed.is_some() {
                    QualityStatus::Applied
                } else {
                    QualityStatus::Ready
                };
            }
            (
                Operation::Query,
                Operation::Available {
                    maximum_fps,
                    resolution,
                },
            ) => {
                self.snapshot.resolution = resolution;
                self.snapshot.resolution_failed = false;
                self.snapshot.maximum_fps = Some(maximum_fps);
                self.snapshot.status = QualityStatus::Ready;
            }
            (Operation::Set { settings }, Operation::Applied { settings: applied })
                if applied == settings =>
            {
                self.snapshot.confirmed = Some(applied);
                self.snapshot.status = QualityStatus::Applied;
            }
            (_, Operation::Rejected) => {
                self.snapshot.resolution_failed =
                    matches!(request.operation, Operation::SetResolution { .. });
                self.snapshot.status = QualityStatus::Rejected;
            }
            _ => return,
        }
        self.pending = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nestlink_protocol::{
        Permission,
        ice::HOST_OFFER_CAPABILITY,
        webrtc::quality::{CAPABILITY, VideoQuality},
    };

    #[test]
    fn viewport_requires_capability_and_exact_ack() -> Result<(), &'static str> {
        let permit = PermitClaims {
            session_id: "view".into(),
            permissions: vec![Permission::View as i32],
            required_capabilities: vec![
                HOST_OFFER_CAPABILITY.into(),
                CAPABILITY.into(),
                nestlink_protocol::resolution::CAPABILITY.into(),
            ],
            ..Default::default()
        };
        let mut control = QualityControl::default();
        let resolution = Resolution::Controller {
            width: 844,
            height: 346,
        };
        let change = Operation::SetResolution { resolution };
        assert!(control.begin(&permit, change, 0.).is_none());
        let request = control
            .begin(&permit, Operation::Query, 1.)
            .ok_or("query")?;
        control.receive(
            &Message {
                operation: Operation::Available {
                    maximum_fps: 30,
                    resolution: Some(Resolution::Host),
                },
                ..request
            },
            2.,
        );
        let update = control.begin(&permit, change, 3.).ok_or("viewport")?;
        control.receive(
            &Message {
                operation: Operation::ResolutionApplied {
                    resolution: Resolution::Host,
                },
                ..update.clone()
            },
            4.,
        );
        assert_eq!(control.snapshot().status, QualityStatus::Waiting);
        control.receive(
            &Message {
                operation: Operation::ResolutionApplied { resolution },
                ..update
            },
            5.,
        );
        assert_eq!(control.snapshot().resolution, Some(resolution));
        assert_eq!(control.snapshot().status, QualityStatus::Ready);
        Ok(())
    }
    #[test]
    fn host_selection_and_exact_timely_ack_gate_applied_state() -> Result<(), &'static str> {
        let permit = PermitClaims {
            session_id: "screen".into(),
            connection_generation: 2,
            lease_sequence: 9,
            required_capabilities: vec![CAPABILITY.into(), HOST_OFFER_CAPABILITY.into()],
            permissions: vec![Permission::View as i32],
            ..Default::default()
        };
        let mut control = QualityControl::default();
        let settings = VideoSettings {
            quality: VideoQuality::High,
            fps: 30,
        };
        let set = Operation::Set { settings };
        assert!(control.begin(&permit, set, 0.0).is_none());
        let query = control
            .begin(&permit, Operation::Query, 1.0)
            .ok_or("expected an accepted quality transaction")?;
        control.receive(
            &Message {
                operation: Operation::Available {
                    maximum_fps: 30,
                    resolution: None,
                },
                ..query
            },
            2.0,
        );
        assert!(
            control
                .begin(
                    &permit,
                    Operation::Set {
                        settings: VideoSettings {
                            fps: 60,
                            ..settings
                        }
                    },
                    3.0
                )
                .is_none()
        );
        let request = control
            .begin(&permit, set, 4.0)
            .ok_or("expected an accepted quality transaction")?;
        assert!(control.begin(&permit, set, 5.0).is_none());
        let reply = Message {
            operation: Operation::Applied { settings },
            ..request
        };
        control.receive(
            &Message {
                lease_sequence: 10,
                ..reply.clone()
            },
            10.0,
        );
        control.receive(
            &Message {
                operation: Operation::Applied {
                    settings: VideoSettings {
                        fps: 15,
                        ..settings
                    },
                },
                ..reply.clone()
            },
            11.0,
        );
        assert_eq!(control.snapshot().status, QualityStatus::Waiting);
        control.receive(&reply, 12.0);
        assert_eq!(control.snapshot().confirmed, Some(settings));
        let lost = control
            .begin(&permit, set, 15.0)
            .ok_or("expected an accepted quality transaction")?;
        control.receive(
            &Message {
                operation: Operation::Applied { settings },
                ..lost
            },
            5015.0,
        );
        assert_eq!(control.snapshot().status, QualityStatus::Unconfirmed);
        assert_eq!(control.snapshot().confirmed, None);
        control.reset();
        let retry = control
            .begin(&permit, Operation::Query, 5016.0)
            .ok_or("expected an accepted quality transaction")?;
        assert!(retry.request_id > reply.request_id);
        control.receive(&reply, 5017.0);
        assert_eq!(control.snapshot().status, QualityStatus::Waiting);
        Ok(())
    }
}
