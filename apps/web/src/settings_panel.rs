use super::{Section, i18n, t};
use leptos::prelude::*;
use nestlink_web_ui::{SettingsGroup, SettingsNav, SettingsRow};

#[component]
pub(super) fn SettingsSections(
    section: RwSignal<Section>,
    is_admin: bool,
    load: Callback<String>,
) -> impl IntoView {
    let active = Signal::derive(move || {
        section
            .get()
            .settings_group()
            .unwrap_or(SettingsGroup::General)
    });
    let choose = UnsyncCallback::new(move |group| {
        if active.get_untracked() == group {
            return;
        }
        let page = match group {
            SettingsGroup::General => Section::General,
            SettingsGroup::LocalSecurity => Section::Hosts,
            SettingsGroup::Account => Section::Security,
            SettingsGroup::Devices => Section::Devices,
            SettingsGroup::Administration => Section::Accounts,
            SettingsGroup::About => Section::About,
        };
        load.run(page.key().to_owned());
    });
    view! { <SettingsNav active admin=Signal::derive(move || is_admin) translate=t choose /> }
}

#[component]
pub(super) fn SettingsSubnav(section: RwSignal<Section>, load: Callback<String>) -> impl IntoView {
    let navigate = move |page: Section| load.run(page.key().to_owned());
    let tab = move |page: Section, zh, en| {
        view! {
            <button type="button" class="nav-item" class:active=move || section.get() == page
                data-section=page.key()
                aria-current=move || (section.get() == page).then_some("page")
                on:click=move |_| navigate(page)>{move || t(zh, en)}</button>
        }
    };
    let network = move || section.get().network_settings();
    view! {
        <Show when=move || section.get().settings_group() == Some(SettingsGroup::LocalSecurity)>
            <nav class="settings-subnav" aria-label=move || t("本机与安全页面", "Device and security pages")>
                {tab(Section::Hosts, "主机与授权", "Hosts and access")}
                {tab(Section::Diagnostics, "连接诊断", "Connection diagnostics")}
            </nav>
        </Show>
        <Show when=move || section.get().admin_only()>
            <nav class="settings-subnav" aria-label=move || t("管理页面", "Administration pages")>
                {tab(Section::Accounts, "用户", "Users")}
                <button type="button" class="nav-item" class:active=network
                    data-action="open-network-settings"
                    aria-current=move || network().then_some("location")
                    on:click=move |_| {
                        if !network() {
                            navigate(Section::Network);
                        }
                    }>{move || t("网络策略与中继", "Network policy and relays")}</button>
                {tab(Section::Audit, "审计", "Audit")}
            </nav>
            <Show when=network>
                <nav class="settings-subnav" aria-label=move || t("网络管理页面", "Network administration pages")>
                    {tab(Section::Network, "网络策略", "Network policy")}
                    {tab(Section::Nodes, "中继节点", "Relay nodes")}
                    {tab(Section::Quotas, "服务配额", "Service quotas")}
                </nav>
            </Show>
        </Show>
    }
}

#[component]
pub(super) fn GeneralSettings() -> impl IntoView {
    view! {
        <section class="detail-pane settings-card" aria-labelledby="web-settings-language-title">
            <h2 id="web-settings-language-title">{move || t("界面", "Appearance")}</h2>
            <SettingsRow title=Signal::derive(move || t("语言", "Language"))
                description=Signal::derive(move || t("设置此浏览器中的显示语言。", "Set the display language in this browser."))>
                <select id="web-settings-language" aria-label=move || t("显示语言", "Display language")
                    prop:value=move || if i18n::english() { "en" } else { "zh-CN" }
                    on:change=move |event| i18n::set_english(event_target_value(&event) == "en")>
                    <option value="zh-CN" lang="zh-CN">"简体中文"</option>
                    <option value="en" lang="en">"English"</option>
                </select>
            </SettingsRow>
        </section>
    }
}
