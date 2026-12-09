use crate::{Glyph, Icon, Translate};
use leptos::prelude::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsGroup {
    General,
    LocalSecurity,
    Account,
    Devices,
    Administration,
    About,
}

impl SettingsGroup {
    pub fn label(self, translate: Translate) -> &'static str {
        match self {
            Self::General => translate("一般", "General"),
            Self::LocalSecurity => translate("本机与安全", "This device and security"),
            Self::Account => translate("账号", "Account"),
            Self::Devices => translate("设备管理", "Device management"),
            Self::Administration => translate("管理", "Administration"),
            Self::About => translate("关于", "About"),
        }
    }

    fn icon(self) -> Icon {
        match self {
            Self::General => Icon::Settings,
            Self::LocalSecurity => Icon::Shield,
            Self::Account => Icon::Lock,
            Self::Devices => Icon::Monitor,
            Self::Administration => Icon::Grid,
            Self::About => Icon::List,
        }
    }

    fn key(self) -> &'static str {
        match self {
            Self::General => "general",
            Self::LocalSecurity => "local-security",
            Self::Account => "account",
            Self::Devices => "devices",
            Self::Administration => "administration",
            Self::About => "about",
        }
    }
}

#[component]
pub fn SettingsNav(
    active: Signal<SettingsGroup>,
    admin: Signal<bool>,
    translate: Translate,
    choose: UnsyncCallback<SettingsGroup>,
) -> impl IntoView {
    let entry = move |group: SettingsGroup| {
        view! {
            <button class="nav-item" class:active=move || active.get() == group
                data-settings-group=group.key() type="button"
                aria-current=move || (active.get() == group).then_some("page")
                on:click=move |_| choose.run(group)>
                <Glyph icon=group.icon() /><span>{move || group.label(translate)}</span>
            </button>
        }
    };
    view! {
        <nav class="settings-nav" aria-label=move || translate("设置分类", "Settings sections")>
            {entry(SettingsGroup::General)}
            {entry(SettingsGroup::LocalSecurity)}
            {entry(SettingsGroup::Account)}
            {entry(SettingsGroup::Devices)}
            <Show when=move || admin.get()>{move || entry(SettingsGroup::Administration)}</Show>
            {entry(SettingsGroup::About)}
        </nav>
    }
}

#[component]
pub fn SettingsRow(
    #[prop(into)] title: Signal<&'static str>,
    #[prop(optional, into)] description: Signal<&'static str>,
    children: Children,
) -> impl IntoView {
    view! {
        <div class="settings-row">
            <div>
                <strong>{move || title.get()}</strong>
                <Show when=move || !description.get().is_empty()>
                    <p class="muted">{move || description.get()}</p>
                </Show>
            </div>
            <div class="settings-control">{children()}</div>
        </div>
    }
}

#[component]
pub fn AboutSettings(version: &'static str, translate: Translate) -> impl IntoView {
    view! {
        <section class="detail-pane settings-card" aria-labelledby="about-settings-title">
            <h2 id="about-settings-title">{move || translate("关于 NestLink", "About NestLink")}</h2>
            <SettingsRow title=Signal::derive(move || translate("版本", "Version"))>
                <span class="settings-version">{version}</span>
            </SettingsRow>
        </section>
    }
}
