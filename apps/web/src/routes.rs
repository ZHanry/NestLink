use super::Section;

impl Section {
    #[cfg(target_arch = "wasm32")]
    pub(super) fn path(self) -> &'static str {
        match self {
            Self::Desktop => "/",
            Self::Services => "/tunnels",
            Self::Spaces => "/spaces",
            Self::Requests => "/history",
            Self::General => "/settings/general",
            Self::Security => "/settings",
            Self::About => "/settings/about",
            Self::Devices => "/settings/devices",
            Self::Hosts => "/settings/hosts",
            Self::Diagnostics => "/settings/diagnostics",
            Self::Accounts => "/settings/admin/users",
            Self::Network => "/settings/admin/network",
            Self::Nodes => "/settings/admin/relays",
            Self::Quotas => "/settings/admin/quotas",
            Self::Audit => "/settings/admin/audit",
        }
    }

    pub(super) fn admin_only(self) -> bool {
        matches!(
            self,
            Self::Accounts | Self::Network | Self::Nodes | Self::Quotas | Self::Audit
        )
    }
}

pub(super) fn current_section() -> Section {
    if super::spaces_panel::invitation_pending() {
        return Section::Spaces;
    }
    #[cfg(target_arch = "wasm32")]
    if let Some(path) = web_sys::window().and_then(|window| window.location().pathname().ok()) {
        return match path.trim_end_matches('/') {
            "/tunnels" => Section::Services,
            "/spaces" | "/tunnels/sharing" => Section::Spaces,
            "/history" => Section::Requests,
            "/settings" => Section::Security,
            "/settings/general" => Section::General,
            "/settings/about" => Section::About,
            "/settings/devices" => Section::Devices,
            "/settings/hosts" => Section::Hosts,
            "/settings/diagnostics" => Section::Diagnostics,
            "/settings/admin/users" => Section::Accounts,
            "/settings/admin/network" => Section::Network,
            "/settings/admin/relays" => Section::Nodes,
            "/settings/admin/quotas" => Section::Quotas,
            "/settings/admin/audit" => Section::Audit,
            _ => Section::Desktop,
        };
    }
    Section::Desktop
}

#[cfg(target_arch = "wasm32")]
pub(super) fn update_url(section: Section, replace: bool) {
    let Some(window) = web_sys::window() else {
        return;
    };
    let location = window.location();
    if location.pathname().ok().as_deref() == Some(section.path()) {
        return;
    }
    let Ok(history) = window.history() else {
        return;
    };
    let hash = location.hash().unwrap_or_default();
    let search = location.search().unwrap_or_default();
    let destination = format!("{}{search}{hash}", section.path());
    let state = wasm_bindgen::JsValue::NULL;
    if replace {
        let _ = history.replace_state_with_url(&state, "", Some(&destination));
    } else {
        let _ = history.push_state_with_url(&state, "", Some(&destination));
    }
}
