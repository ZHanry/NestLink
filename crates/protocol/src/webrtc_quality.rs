//! Optional display-mode controls on the proved, ordered WebRTC control channel.
use crate::resolution::Resolution;
use crate::{ContractError, Permission, PermitClaims};
use serde::{Deserialize, Serialize};

pub const CAPABILITY: &str = "webrtc-video-settings-v1";
pub const MAGIC: &[u8; 4] = b"NLQ1";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VideoQuality {
    Low,
    Balanced,
    High,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VideoSettings {
    pub quality: VideoQuality,
    pub fps: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Operation {
    Query,
    Available {
        maximum_fps: u8,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        resolution: Option<Resolution>,
    },
    SetResolution {
        resolution: Resolution,
    },
    ResolutionApplied {
        resolution: Resolution,
    },
    Set {
        settings: VideoSettings,
    },
    Applied {
        settings: VideoSettings,
    },
    Rejected,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Message {
    pub session_id: String,
    pub connection_generation: u64,
    pub lease_sequence: u64,
    pub request_id: u64,
    pub operation: Operation,
}

pub fn supported(permit: &PermitClaims) -> bool {
    permit.permissions.contains(&(Permission::View as i32))
        && permit
            .required_capabilities
            .iter()
            .any(|feature| feature == CAPABILITY)
        && crate::ice::host_offers(permit)
}

pub fn supports_resolution(permit: &PermitClaims) -> bool {
    supported(permit)
        && permit
            .required_capabilities
            .iter()
            .any(|v| v == crate::resolution::CAPABILITY)
}

impl Message {
    pub fn new(permit: &PermitClaims, request_id: u64, operation: Operation) -> Self {
        Self {
            session_id: permit.session_id.clone(),
            connection_generation: permit.connection_generation,
            lease_sequence: permit.lease_sequence,
            request_id,
            operation,
        }
    }
    pub fn valid_for(&self, permit: &PermitClaims) -> bool {
        supported(permit)
            && self.session_id == permit.session_id
            && self.connection_generation == permit.connection_generation
            && self.lease_sequence == permit.lease_sequence
            && self.request_id > 0
            && match self.operation {
                Operation::Set { settings } | Operation::Applied { settings } => {
                    matches!(settings.fps, 15 | 30 | 60)
                }
                Operation::Available {
                    maximum_fps,
                    resolution,
                } => {
                    (1..=60).contains(&maximum_fps)
                        && resolution
                            .is_none_or(|value| supports_resolution(permit) && value.valid())
                }
                Operation::SetResolution { resolution }
                | Operation::ResolutionApplied { resolution } => {
                    supports_resolution(permit) && resolution.valid()
                }
                _ => true,
            }
    }
    pub fn encode(&self, permit: &PermitClaims) -> Result<Vec<u8>, ContractError> {
        if !self.valid_for(permit) {
            return Err(super::invalid("invalid video settings binding"));
        }
        let mut out = MAGIC.to_vec();
        serde_json::to_writer(&mut out, self)
            .map_err(|_| super::invalid("invalid video settings"))?;
        if out.len() > 512 {
            return Err(super::invalid("oversized video settings"));
        }
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self, ContractError> {
        if bytes.len() > 512 || !bytes.starts_with(MAGIC) {
            return Err(super::invalid("invalid video settings frame"));
        }
        serde_json::from_slice(&bytes[MAGIC.len()..])
            .map_err(|_| super::invalid("invalid video settings"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_permit_binding_and_bounded_presets() -> Result<(), ContractError> {
        let permit = PermitClaims {
            session_id: "interactive".into(),
            connection_generation: 3,
            lease_sequence: 6,
            permissions: vec![Permission::View as i32],
            required_capabilities: vec![
                crate::ice::HOST_OFFER_CAPABILITY.into(),
                CAPABILITY.into(),
            ],
            ..Default::default()
        };
        let mut extended = permit.clone();
        extended
            .required_capabilities
            .push(crate::resolution::CAPABILITY.into());
        for resolution in [
            Resolution::Host,
            Resolution::Controller {
                width: 1080,
                height: 1920,
            },
        ] {
            let request = Message::new(&extended, 1, Operation::SetResolution { resolution });
            assert!(request.encode(&permit).is_err());
            assert_eq!(Message::decode(&request.encode(&extended)?)?, request);
        }
        let oversized = Resolution::Controller {
            width: 440,
            height: 16385,
        };
        assert!(
            Message::new(
                &extended,
                1,
                Operation::SetResolution {
                    resolution: oversized
                }
            )
            .encode(&extended)
            .is_err()
        );
        for fps in [15, 30, 60] {
            let settings = VideoSettings {
                quality: VideoQuality::Balanced,
                fps,
            };
            let message = Message::new(&permit, 3, Operation::Set { settings });
            assert_eq!(Message::decode(&message.encode(&permit)?)?, message);
            for wrong in [
                PermitClaims {
                    connection_generation: 4,
                    ..permit.clone()
                },
                PermitClaims {
                    lease_sequence: 7,
                    ..permit.clone()
                },
                PermitClaims {
                    session_id: "other".into(),
                    ..permit.clone()
                },
                PermitClaims {
                    permissions: vec![Permission::FileRead as i32],
                    ..permit.clone()
                },
                PermitClaims {
                    required_capabilities: vec![CAPABILITY.into()],
                    ..permit.clone()
                },
                PermitClaims {
                    required_capabilities: vec![crate::ice::HOST_OFFER_CAPABILITY.into()],
                    ..permit.clone()
                },
            ] {
                assert!(!message.valid_for(&wrong));
            }
        }
        assert!(
            Message::new(
                &permit,
                1,
                Operation::Set {
                    settings: VideoSettings {
                        quality: VideoQuality::Low,
                        fps: 255
                    }
                }
            )
            .encode(&permit)
            .is_err()
        );
        assert!(
            Message::new(&permit, 0, Operation::Query)
                .encode(&permit)
                .is_err()
        );
        assert!(Message::decode(&[0; 513]).is_err());
        Ok(())
    }
}
