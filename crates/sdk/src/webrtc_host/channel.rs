//! The proof, display, file and clipboard workers share one signed channel
//! contract across the two RTC implementations.
use super::{Bytes, RTCDataChannel, RTCDataChannelState, WebRtcHostError};
use std::sync::Arc;

#[derive(Clone)]
pub(super) enum HostChannel {
    WebRtc(Arc<RTCDataChannel>),
    #[cfg(windows)]
    MiniRtc {
        link: Arc<nestlink_media_codec::minirtc::Transport>,
        label: &'static str,
        connected: Arc<std::sync::atomic::AtomicBool>,
        path_authority: tokio::sync::watch::Receiver<bool>,
        cancelled: tokio::sync::watch::Receiver<bool>,
        permits: tokio::sync::watch::Receiver<nestlink_identity::VerifiedPermit>,
    },
}

impl From<Arc<RTCDataChannel>> for HostChannel {
    fn from(value: Arc<RTCDataChannel>) -> Self {
        Self::WebRtc(value)
    }
}

impl HostChannel {
    pub(super) fn ready_state(&self) -> RTCDataChannelState {
        match self {
            Self::WebRtc(channel) => channel.ready_state(),
            #[cfg(windows)]
            Self::MiniRtc { connected, .. } => {
                if connected.load(std::sync::atomic::Ordering::Acquire) {
                    RTCDataChannelState::Open
                } else {
                    RTCDataChannelState::Connecting
                }
            }
        }
    }
    pub(super) fn is_reliable_control(&self) -> bool {
        match self {
            Self::WebRtc(channel) => {
                channel.label() == super::WEBRTC_CONTROL_LABEL
                    && channel.ordered()
                    && channel.max_retransmits().is_none()
                    && channel.max_packet_lifetime().is_none()
            }
            #[cfg(windows)]
            Self::MiniRtc { label, .. } => *label == super::WEBRTC_CONTROL_LABEL,
        }
    }
    pub(super) async fn send(&self, payload: &Bytes) -> Result<usize, WebRtcHostError> {
        match self {
            Self::WebRtc(channel) => Ok(channel.send(payload).await?),
            #[cfg(windows)]
            Self::MiniRtc {
                link,
                label,
                path_authority,
                cancelled,
                permits,
                ..
            } => {
                super::ensure_live(&permits.borrow())?;
                if *cancelled.borrow() || !*path_authority.borrow() {
                    return Err(WebRtcHostError::Closed);
                }
                link.send(label, payload.to_vec())?;
                Ok(payload.len())
            }
        }
    }
}
