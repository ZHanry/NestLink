//! Video presets on the authenticated native VideoFeedback channel.
use crate::{
    native_displays::DisplaySelection,
    resolution::Resolution,
    webrtc::quality::{VideoQuality, VideoSettings},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io;

pub const CAPABILITY: &str = "native-video-settings-v1";
pub const MAGIC: &[u8; 5] = b"NLVQ\x01";
pub const RATES: [u8; 3] = [15, 30, 60];
pub const TIERS: [VideoQuality; 3] = [
    VideoQuality::Low,
    VideoQuality::Balanced,
    VideoQuality::High,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Status {
    Ready,
    Waiting,
    Applied,
    Rejected,
    Unconfirmed,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NativeVideoSettingsState {
    pub selection: DisplaySelection,
    pub options: Vec<VideoSettings>,
    pub confirmed: Option<VideoSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolution: Option<Resolution>,
    pub status: Status,
}

/// Keep the original preset IPC representation; a resize never changes quality.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Adjustment {
    Preset(VideoSettings),
    Resolution(Resolution),
}
impl From<VideoSettings> for Adjustment {
    fn from(value: VideoSettings) -> Self {
        Self::Preset(value)
    }
}
impl NativeVideoSettingsState {
    pub fn allows(&self, adjustment: Adjustment) -> bool {
        match adjustment {
            Adjustment::Preset(settings) => self.options.contains(&settings),
            Adjustment::Resolution(resolution) => self.resolution.is_some() && resolution.valid(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Available {
        options: Vec<VideoSettings>,
        viewport: bool,
    },
    Set(Adjustment),
    Applied(Adjustment),
    Rejected,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub selection: [u8; 32],
    pub sequence: u64,
    pub action: Action,
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid native video settings")
}

impl Frame {
    pub fn selection_key(selection: &DisplaySelection) -> io::Result<[u8; 32]> {
        selection.validate().map_err(io::Error::other)?;
        Ok(Sha256::digest(serde_json::to_vec(selection)?).into())
    }
    fn options() -> impl Iterator<Item = VideoSettings> {
        TIERS.into_iter().flat_map(|quality| {
            RATES
                .into_iter()
                .map(move |fps| VideoSettings { quality, fps })
        })
    }
    fn bit(settings: VideoSettings) -> io::Result<u16> {
        Self::options()
            .position(|item| item == settings)
            .map(|index| 1 << index)
            .ok_or_else(invalid)
    }
    pub fn encode(&self) -> io::Result<Vec<u8>> {
        let (operation, mask) = match &self.action {
            Action::Available {
                options: list,
                viewport,
            } if self.sequence == 0 && list.len() <= 9 => {
                let mut mask = 0;
                for &item in list {
                    let bit = Self::bit(item)?;
                    if mask & bit != 0 {
                        return Err(invalid());
                    }
                    mask |= bit;
                }
                (if *viewport { 4 } else { 0 }, mask)
            }
            Action::Set(Adjustment::Preset(value)) if self.sequence > 0 => (1, Self::bit(*value)?),
            Action::Applied(Adjustment::Preset(value)) if self.sequence > 0 => {
                (2, Self::bit(*value)?)
            }
            Action::Set(Adjustment::Resolution(mode))
            | Action::Applied(Adjustment::Resolution(mode))
                if self.sequence > 0 && mode.valid() =>
            {
                (
                    if matches!(self.action, Action::Set(_)) {
                        5
                    } else {
                        6
                    },
                    0,
                )
            }
            Action::Rejected if self.sequence > 0 => (3, 0),
            _ => return Err(invalid()),
        };
        let mut bytes = MAGIC.to_vec();
        bytes.extend(self.selection);
        bytes.extend(self.sequence.to_le_bytes());
        bytes.push(operation);
        bytes.extend(mask.to_le_bytes());
        if let Action::Set(Adjustment::Resolution(mode))
        | Action::Applied(Adjustment::Resolution(mode)) = self.action
        {
            let (w, h) = match mode {
                Resolution::Host => (0, 0),
                Resolution::Controller { width, height } => (width, height),
            };
            bytes.extend(w.to_le_bytes());
            bytes.extend(h.to_le_bytes());
        }
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if !bytes.starts_with(MAGIC)
            || bytes.len()
                != if matches!(bytes.get(45), Some(5 | 6)) {
                    56
                } else {
                    48
                }
        {
            return Err(invalid());
        }
        let selection = bytes[5..37].try_into().map_err(|_| invalid())?;
        let sequence = u64::from_le_bytes(bytes[37..45].try_into().map_err(|_| invalid())?);
        let mask = u16::from_le_bytes([bytes[46], bytes[47]]);
        if mask >> 9 != 0 {
            return Err(invalid());
        }
        let mut options = Self::options()
            .enumerate()
            .filter_map(|(i, s)| (mask & (1 << i) != 0).then_some(s));
        let action = match (bytes[45], sequence, mask.count_ones()) {
            (0 | 4, 0, _) => Action::Available {
                options: options.collect(),
                viewport: bytes[45] == 4,
            },
            (1, 1.., 1) => Action::Set(options.next().ok_or_else(invalid)?.into()),
            (2, 1.., 1) => Action::Applied(options.next().ok_or_else(invalid)?.into()),
            (5 | 6, 1.., 0) => {
                let width = u32::from_le_bytes(bytes[48..52].try_into().map_err(|_| invalid())?);
                let height = u32::from_le_bytes(bytes[52..56].try_into().map_err(|_| invalid())?);
                let mode = if (width, height) == (0, 0) {
                    Resolution::Host
                } else {
                    Resolution::Controller { width, height }
                };
                if !mode.valid() {
                    return Err(invalid());
                }
                if bytes[45] == 5 {
                    Action::Set(Adjustment::Resolution(mode))
                } else {
                    Action::Applied(Adjustment::Resolution(mode))
                }
            }
            (3, 1.., 0) => Action::Rejected,
            _ => return Err(invalid()),
        };
        Ok(Self {
            selection,
            sequence,
            action,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_budget_and_directional_operations() -> io::Result<()> {
        let all: Vec<_> = Frame::options().collect();
        let frame = Frame {
            selection: [3; 32],
            sequence: 0,
            action: Action::Available {
                options: all.clone(),
                viewport: false,
            },
        };
        let bytes = frame.encode()?;
        assert!(bytes.len() as u64 <= crate::VIDEO_FEEDBACK_BYTES);
        assert_eq!(Frame::decode(&bytes)?, frame);
        assert!(Frame::decode(&bytes[..47]).is_err());
        let mut unknown = bytes.clone();
        unknown[47] = 0x80;
        assert!(Frame::decode(&unknown).is_err());
        for resolution in [
            Resolution::Host,
            Resolution::Controller {
                width: 1366,
                height: 768,
            },
        ] {
            for action in [
                Action::Set(Adjustment::Resolution(resolution)),
                Action::Applied(Adjustment::Resolution(resolution)),
            ] {
                let frame = Frame {
                    sequence: 4,
                    selection: [2; 32],
                    action,
                };
                let mut bytes = frame.encode()?;
                assert!(bytes.len() as u64 <= crate::VIDEO_FEEDBACK_BYTES);
                assert_eq!(Frame::decode(&bytes)?, frame);
                for end in 0..bytes.len() {
                    assert!(Frame::decode(&bytes[..end]).is_err());
                }
                bytes[51] = 1;
                assert!(Frame::decode(&bytes).is_err());
            }
        }
        for settings in all {
            let mut command = Frame {
                selection: [3; 32],
                sequence: 1,
                action: Action::Set(settings.into()),
            };
            assert_eq!(Frame::decode(&command.encode()?)?, command);
            command.sequence = 0;
            assert!(command.encode().is_err());
        }
        Ok(())
    }
}
