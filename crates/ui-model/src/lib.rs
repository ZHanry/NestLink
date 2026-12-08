//! Session and device information shared by the Windows shell and its UI.
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;
mod pages;
pub use pages::*;
mod host;
pub use host::*;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionStatus {
    Connecting,
    Unavailable,
    ChooseServer,
    VerifyingServer,
    SignInRequired,
    SigningIn,
    SignedIn,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Problem {
    DaemonUnavailable,
    ServerNotVerified,
    InvalidOrigin,
    PleaseSignIn,
    SignInRejected,
    Busy,
    StaleView,
    LocalPreferencesUnavailable,
    DevicesUnavailable,
    InvalidTunnel,
    InvalidNetwork,
    InvalidDeviceName,
    RegisterDeviceFirst,
    DeviceUnavailable,
    ViewerUnavailable,
    AccessDenied,
    OperationFailed,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Device {
    pub id: String,
    pub name: String,
    pub platform: String,
    pub online: bool,
    pub file_access: bool,
    pub last_seen_unix_ms: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Workspace {
    pub generation: u64,
    pub status: SessionStatus,
    pub origin: Option<String>,
    pub account_name: Option<String>,
    pub local_id: Option<String>,
    pub local_device: LocalDevice,
    pub devices: Vec<Device>,
    pub viewer_available: bool,
    pub connection: Option<ConnectionView>,
    pub reading_devices: bool,
    pub problem: Option<Problem>,
    pub is_admin: bool,
    pub autostart: Option<bool>,
    pub page: PageView,
    pub activity: Option<Activity>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct ConnectionView {
    pub device_name: String,
    pub stage: ConnectionStage,
    pub can_cancel: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionStage {
    Requesting,
    Approval,
    Connecting,
    OpeningViewer,
    InViewer,
    Finished,
    AccessEnded,
    TimedOut,
    ViewerFailed,
    Failed,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct LocalDevice {
    pub name: String,
    pub state: LocalDeviceState,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LocalDeviceState {
    #[default]
    Unavailable,
    Unregistered,
    Registered,
    Revoked,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DesktopAction {
    ChooseServer {
        origin: String,
    },
    SignIn {
        username: String,
        #[serde(
            serialize_with = "serialize_password",
            deserialize_with = "deserialize_password"
        )]
        password: Zeroizing<String>,
        remember: bool,
    },
    SignOut,
    RefreshDevices,
    Reconnect,
    OpenPage {
        page: WorkspacePage,
    },
    SaveTunnel {
        attempt: u32,
        draft: TunnelDraft,
    },
    RevokeTunnel {
        attempt: u32,
        record: TunnelRecordKey,
    },
    NextTunnelPage,
    EarlierAudit,
    RevokeLogin {
        attempt: u32,
        session_id: String,
    },
    SaveLocalNetwork {
        attempt: u32,
        settings: LocalNetwork,
    },
    SetAutostart {
        enabled: bool,
    },
    RegisterLocalDevice {
        attempt: u32,
        name: String,
    },
    ConnectDevice {
        device_id: String,
        files: bool,
    },
    DismissConnection,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowControl {
    Drag,
    Minimize,
    ToggleMaximize,
    Close,
}

fn serialize_password<S: serde::Serializer>(
    password: &str,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(password)
}

fn deserialize_password<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Zeroizing<String>, D::Error> {
    String::deserialize(deserializer).map(Zeroizing::new)
}
