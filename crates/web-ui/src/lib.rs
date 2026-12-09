//! Shared presentation for the browser and the Windows shell.

mod device_card;
mod host_notice;
mod reference;
mod sign_in;
mod tunnel_card;
pub use device_card::DeviceCard;
pub use host_notice::{HostRequestCard, HostSessionBar};
pub use nestlink_ui_model::{
    ConnectionPath, DeviceFilter, DevicePreferences, format_device_code, parse_device_code,
};
pub use reference::{Glyph, Icon, ScreenArt};
pub use sign_in::{SignInPage, SignInState};
pub use tunnel_card::TunnelCard;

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
