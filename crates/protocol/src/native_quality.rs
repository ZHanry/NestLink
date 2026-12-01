//! Video presets on the authenticated native VideoFeedback channel.
use crate::{
    native_displays::DisplaySelection,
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
    pub status: Status,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Available(Vec<VideoSettings>),
    Set(VideoSettings),
    Applied(VideoSettings),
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
            Action::Available(list) if self.sequence == 0 && list.len() <= 9 => {
                let mut mask = 0;
                for &item in list {
                    let bit = Self::bit(item)?;
                    if mask & bit != 0 {
                        return Err(invalid());
                    }
                    mask |= bit;
                }
                (0, mask)
            }
            Action::Set(value) if self.sequence > 0 => (1, Self::bit(*value)?),
            Action::Applied(value) if self.sequence > 0 => (2, Self::bit(*value)?),
            Action::Rejected if self.sequence > 0 => (3, 0),
            _ => return Err(invalid()),
        };
        let mut bytes = MAGIC.to_vec();
        bytes.extend(self.selection);
        bytes.extend(self.sequence.to_le_bytes());
        bytes.push(operation);
        bytes.extend(mask.to_le_bytes());
        Ok(bytes)
    }
    pub fn decode(bytes: &[u8]) -> io::Result<Self> {
        if bytes.len() != 48 || !bytes.starts_with(MAGIC) {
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
            (0, 0, _) => Action::Available(options.collect()),
            (1, 1.., 1) => Action::Set(options.next().ok_or_else(invalid)?),
            (2, 1.., 1) => Action::Applied(options.next().ok_or_else(invalid)?),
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
            action: Action::Available(all.clone()),
        };
        let bytes = frame.encode()?;
        assert!(bytes.len() as u64 <= crate::VIDEO_FEEDBACK_BYTES);
        assert_eq!(Frame::decode(&bytes)?, frame);
        assert!(Frame::decode(&bytes[..47]).is_err());
        let mut unknown = bytes.clone();
        unknown[47] = 0x80;
        assert!(Frame::decode(&unknown).is_err());
        for settings in all {
            let mut command = Frame {
                selection: [3; 32],
                sequence: 1,
                action: Action::Set(settings),
            };
            assert_eq!(Frame::decode(&command.encode()?)?, command);
            command.sequence = 0;
            assert!(command.encode().is_err());
        }
        Ok(())
    }
}
