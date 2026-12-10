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

/// Show a server-recorded sign-in client label in the current language.
/// Servers before 2.0.0 stored the native client label only in Chinese.
pub fn login_client_label(client: &str, translate: Translate) -> String {
    match client {
        "桌面 / SDK" | "Desktop / SDK" => translate("桌面 / SDK", "Desktop / SDK").to_owned(),
        other => other.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::login_client_label;

    fn chinese(chinese: &'static str, _: &'static str) -> &'static str {
        chinese
    }

    fn english(_: &'static str, english: &'static str) -> &'static str {
        english
    }

    #[test]
    fn native_client_labels_follow_the_interface_language() {
        for stored in ["桌面 / SDK", "Desktop / SDK"] {
            assert_eq!(login_client_label(stored, english), "Desktop / SDK");
            assert_eq!(login_client_label(stored, chinese), "桌面 / SDK");
        }
        assert_eq!(
            login_client_label("Web · Firefox", english),
            "Web · Firefox"
        );
    }
}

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
