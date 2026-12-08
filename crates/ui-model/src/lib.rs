//! Session and device information shared by the Windows shell and its UI.
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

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
    OperationFailed,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Device {
    pub id: String,
    pub name: String,
    pub platform: String,
    pub online: bool,
    pub last_seen_unix_ms: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Workspace {
    pub generation: u64,
    pub status: SessionStatus,
    pub origin: Option<String>,
    pub account_name: Option<String>,
    pub local_id: Option<String>,
    pub devices: Vec<Device>,
    pub reading_devices: bool,
    pub problem: Option<Problem>,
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
