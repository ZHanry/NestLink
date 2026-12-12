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
pub use device_card::{DeviceCard, jpeg_data_url};
pub use host_notice::{HostRequestCard, HostSessionBar};
pub use nestlink_ui_model::TunnelTraffic;
pub use nestlink_ui_model::{
    ConnectionPath, DeviceFilter, DeviceMatch, DevicePreferences, SESSION_HISTORY_LIMIT,
    SessionRecord, SessionRoute, format_device_code, parse_device_code, resolve_device,
};
pub use reference::{Glyph, Icon, LinkedScreens, ScreenArt};
pub use session_history::SessionHistoryRow;
pub use settings::{AboutSettings, SettingsGroup, SettingsNav, SettingsRow};
pub use sign_in::{SignInPage, SignInState};
pub use tunnel_card::{TunnelCard, TunnelSearch};
pub use tunnel_traffic::TunnelTrafficView;

pub type Translate = fn(&'static str, &'static str) -> &'static str;

pub fn lookup_hint(result: DeviceMatch, t: Translate) -> &'static str {
    match result {
        DeviceMatch::ThisDevice => t(
            "这是本机识别码，请输入另一台电脑的识别码。",
            "This is your own code. Enter the other computer’s code.",
        ),
        DeviceMatch::Unavailable => t(
            "该设备不能被远控，请检查主机权限。",
            "This device cannot be controlled. Check host access.",
        ),
        DeviceMatch::Missing => t(
            "没有匹配设备，请核对名称或输入完整的 9 位识别码。",
            "No match. Check the name or enter the full 9-digit code.",
        ),
        DeviceMatch::Ambiguous => t(
            "找到多台设备，请在列表中确认目标。",
            "Multiple matches. Choose a device from the directory.",
        ),
        DeviceMatch::External(_) => t(
            "不在设备列表中，下一步需要对方的临时密码。",
            "Not in your directory. You’ll need a temporary password next.",
        ),
        DeviceMatch::Empty | DeviceMatch::Directory(_) => t(
            "输入对方的 9 位识别码，或在下方选择已登记的设备。",
            "Enter a 9-digit code or choose a registered device below.",
        ),
    }
}

/// Show a server-recorded sign-in client label in the current language.
/// Servers before 2.0.0 stored the native client label only in Chinese.
pub fn login_client_label(client: &str, translate: Translate) -> String {
    match client {
        "桌面 / SDK" | "Desktop / SDK" => translate("桌面 / SDK", "Desktop / SDK").to_owned(),
        other => other.to_owned(),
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
