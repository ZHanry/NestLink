use crate::Problem;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostPermission {
    Screen,
    Input,
    Audio,
    ReadFiles,
    WriteFiles,
    ReadClipboard,
    WriteClipboard,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct HostRequestView {
    pub ticket: u32,
    pub peer: String,
    #[serde(default)]
    pub peer_code: Option<u32>,
    pub permissions: Vec<HostPermission>,
    pub media_formats: Vec<String>,
    pub expires_at_ms: u64,
    pub review_ready: bool,
    pub busy: bool,
    pub problem: Option<Problem>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostSessionPhase {
    Preparing,
    Sharing,
    Ending,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct HostSessionView {
    pub ticket: u32,
    pub peer: String,
    pub permissions: Vec<HostPermission>,
    pub phase: HostSessionPhase,
    pub started_at_ms: Option<u64>,
    pub busy: bool,
    pub problem: Option<Problem>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", content = "view", rename_all = "snake_case")]
pub enum HostNotice {
    Request(HostRequestView),
    Session(HostSessionView),
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostSessionPermission {
    Input,
    Clipboard,
    Files,
}

impl HostSessionPermission {
    pub fn granted(self, permissions: &[HostPermission]) -> bool {
        permissions.iter().any(|permission| match self {
            Self::Input => *permission == HostPermission::Input,
            Self::Clipboard => matches!(
                permission,
                HostPermission::ReadClipboard | HostPermission::WriteClipboard
            ),
            Self::Files => matches!(
                permission,
                HostPermission::ReadFiles | HostPermission::WriteFiles
            ),
        })
    }
}

/// An incoming connection is one-time unless the host chooses a duration.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HostTrust {
    OneHour,
    TwelveHours,
}

impl HostTrust {
    pub fn duration_ms(self) -> u64 {
        match self {
            Self::OneHour => 3_600_000,
            Self::TwelveHours => 12 * 3_600_000,
        }
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum HostAction {
    Accept {
        ticket: u32,
        permissions: Vec<HostPermission>,
        trust: Option<HostTrust>,
    },
    Reject {
        ticket: u32,
    },
    End {
        ticket: u32,
    },
    Revoke {
        ticket: u32,
        permission: HostSessionPermission,
    },
}
