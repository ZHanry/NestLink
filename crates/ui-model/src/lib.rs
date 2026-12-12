//! Session and device information shared by the Windows shell and its UI.
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;
mod pages;
pub use pages::*;
mod host;
pub use host::*;
mod device_lookup;
pub use device_lookup::{DeviceMatch, resolve_device};
mod device_preferences;
pub use device_preferences::*;
mod session_history;
pub use session_history::*;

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
    InvalidTunnelTarget,
    InvalidTunnelCertificate,
    TunnelReviewExpired,
    InvalidNetwork,
    InvalidDeviceName,
    RegisterDeviceFirst,
    DeviceUnavailable,
    ViewerUnavailable,
    ConnectionPasswordRejected,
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
    pub connection_code: Option<u32>,
    #[serde(default)]
    pub thumbnail_unix_ms: Option<u64>,
    #[serde(default)]
    pub preferences: DevicePreferences,
}

/// A short alias for looking up a device in the current account's directory.
/// Requests still use the full device ID. Callers must reject ambiguous aliases.
pub fn device_code(id: &str) -> Option<u32> {
    if id.len() != 36 || id.as_bytes().get(23) != Some(&b'-') {
        return None;
    }
    let tail = u64::from_str_radix(id.get(24..)?, 16).ok()?;
    Some(100_000_000 + (tail % 900_000_000) as u32)
}

pub fn format_device_code(code: u32) -> String {
    format!(
        "{:03} {:03} {:03}",
        code / 1_000_000,
        code / 1_000 % 1_000,
        code % 1_000
    )
}

pub fn parse_device_code(input: &str) -> Option<u32> {
    let digits: String = input
        .chars()
        .filter(|value| !value.is_ascii_whitespace())
        .collect();
    if digits.len() != 9 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits
        .parse::<u32>()
        .ok()
        .filter(|code| *code >= 100_000_000)
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreenChoice {
    #[default]
    Standard,
    Virtual,
    Private,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct HostScreenView {
    /// None indicates an unreadable preference, never an implicit fallback.
    pub selected: Option<ScreenChoice>,
    pub virtual_size: Option<[u32; 2]>,
    pub can_cover: bool,
    pub busy: bool,
    pub scanned: bool,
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
    #[serde(default)]
    pub share_device_thumbnail: bool,
    #[serde(default)]
    pub host_screen: HostScreenView,
    #[serde(default)]
    pub remote_control_paused: bool,
    pub viewer_available: bool,
    pub connection: Option<ConnectionView>,
    pub tunnel_setup: Option<TunnelSetup>,
    #[serde(default)]
    pub tunnel_access: Option<TunnelAccessView>,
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
    pub elapsed_seconds: u64,
    pub files: bool,
    pub stage: ConnectionStage,
    pub can_cancel: bool,
    #[serde(default)]
    pub relay: bool,
    #[serde(default)]
    pub can_switch: bool,
    #[serde(default)]
    pub route_failed: bool,
    /// A failed attempt to a directory device can be started again as is.
    #[serde(default)]
    pub can_retry: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConnectionStage {
    Requesting,
    Approval,
    Connecting,
    OpeningViewer,
    Switching,
    PasswordRequired,
    CleanupFailed,
    InViewer,
    Finished,
    AccessEnded,
    TimedOut,
    ViewerFailed,
    CodePasswordRejected,
    Failed,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Eq, Serialize)]
pub struct LocalDevice {
    pub name: String,
    pub state: LocalDeviceState,
    pub online: bool,
    pub password: Option<LocalPassword>,
    pub connection_code: Option<u32>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct LocalPassword {
    pub active: bool,
    pub expires_at_unix_ms: u64,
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
    CreateSpace {
        name: String,
        attempt: u32,
    },
    ReadSpace {
        id: String,
        attempt: u32,
    },
    JoinLocalSpace {
        id: String,
        revision: u64,
        attempt: u32,
    },
    OpenNetworkConsole,
    InspectHostScreen,
    OpenDisplaySettings,
    SetHostScreen {
        choice: ScreenChoice,
    },
    OpenWindowsDesktop {
        address: String,
        #[serde(default)]
        full_screen: bool,
    },
    RevokeController {
        id: String,
        revision: u64,
        attempt: u32,
    },
    RefreshDevices,
    OpenDownloads,
    OpenTunnelAccess {
        record: TunnelRecordKey,
    },
    LoadPrivateTunnels {
        next: bool,
    },
    LoadPrivateTunnelRoutes {
        key: PrivateTunnelKey,
    },
    StartTunnelProxy {
        attempt: u32,
        key: PrivateTunnelKey,
        #[serde(default)]
        relay_nodes: Vec<String>,
    },
    StopTunnelProxy {
        attempt: u32,
        owner_id: String,
    },
    CloseTunnelAccess,
    LoadTunnelRecipients {
        first: bool,
    },
    GrantTunnelAccess {
        attempt: u32,
        recipient: Option<TunnelRecipientKey>,
        hours: u8,
    },
    RevokeTunnelAccess {
        attempt: u32,
        grant_id: String,
    },
    Reconnect,
    OpenPage {
        page: WorkspacePage,
    },
    SaveTunnel {
        attempt: u32,
        draft: TunnelDraft,
    },
    OpenTunnelSetup {
        record: TunnelRecordKey,
        address: Option<String>,
        #[serde(default)]
        selected_members: bool,
    },
    SaveTunnelForThisDevice {
        setup: u32,
    },
    ChooseTunnelCertificate {
        setup: u32,
    },
    PreviewTunnelTarget {
        setup: u32,
        target: TunnelTarget,
    },
    EditTunnelTarget {
        setup: u32,
    },
    StartTunnel {
        setup: u32,
        review: u32,
    },
    CloseTunnelSetup {
        setup: u32,
    },
    StopTunnel {
        attempt: u32,
        record: TunnelRecordKey,
    },
    OpenTunnelAddress {
        record: TunnelRecordKey,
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
    ShareDeviceThumbnail {
        enabled: bool,
    },
    AllowRemoteControl {
        enabled: bool,
    },
    RegisterLocalDevice {
        attempt: u32,
        name: String,
    },
    ConfigureLocalPassword {
        attempt: u32,
        days: u8,
        #[serde(
            serialize_with = "serialize_password",
            deserialize_with = "deserialize_password"
        )]
        password: Zeroizing<String>,
    },
    RevokeLocalPassword {
        attempt: u32,
    },
    ConnectDevice {
        #[serde(default)]
        options: Option<DeviceConnectionOptions>,
        device_id: String,
        files: bool,
    },
    PinDevice {
        device_id: String,
        pinned: bool,
    },
    SaveDeviceConnectionOptions {
        device_id: String,
        options: DeviceConnectionOptions,
    },
    ConnectDeviceCode {
        code: u32,
        files: bool,
    },
    RequestCodeConfirmation,
    SwitchConnection {
        relay: bool,
    },
    ReconnectByCode {
        #[serde(
            serialize_with = "serialize_password",
            deserialize_with = "deserialize_password"
        )]
        password: Zeroizing<String>,
    },
    DismissConnection,
    /// Start the failed connection again with the same device and mode.
    RetryConnection,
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
