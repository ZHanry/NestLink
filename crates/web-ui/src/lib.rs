//! Shared presentation for the browser and the Windows shell.

mod administration;
mod command_menu;
mod device_card;
mod host_notice;
mod reference;
mod session_history;
mod settings;
mod sign_in;
mod tunnel_card;
mod tunnel_traffic;
pub use administration::AdminTable;
pub use command_menu::{CommandItem, CommandMenu};
pub use device_card::DeviceCard;
pub use host_notice::{HostRequestCard, HostSessionBar};
pub use nestlink_ui_model::TunnelTraffic;
pub use nestlink_ui_model::{
    ConnectionPath, DeviceFilter, DevicePreferences, SESSION_HISTORY_LIMIT, SessionRecord,
    SessionRoute, format_device_code, parse_device_code,
};
pub use reference::{Glyph, Icon, ScreenArt};
pub use session_history::SessionHistoryRow;
pub use settings::{AboutSettings, SettingsGroup, SettingsNav, SettingsRow};
pub use sign_in::{SignInPage, SignInState};
pub use tunnel_card::TunnelCard;
pub use tunnel_traffic::TunnelTrafficView;

pub type Translate = fn(&'static str, &'static str) -> &'static str;

/// User-level workspace requests. Implementations own the platform transport.
pub trait WorkspaceBackend {
    fn snapshot(
        &self,
    ) -> impl std::future::Future<
        Output = Result<nestlink_ui_model::Workspace, nestlink_ui_model::Problem>,
    >;
    fn submit(
        &self,
        generation: u64,
        action: nestlink_ui_model::DesktopAction,
    ) -> impl std::future::Future<Output = Result<(), nestlink_ui_model::Problem>>;
}
