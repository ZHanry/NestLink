use super::{Context, load_notice, next_attempt};
use crate::t;
use leptos::prelude::*;
use nestlink_ui_model::{DesktopAction, PageView, WorkspacePage};
use nestlink_web_ui::{Glyph, Icon};

#[component]
pub(super) fn Spaces(context: Context) -> impl IntoView {
    let page = Memo::new(move |_| {
        context
            .model
            .with(|value| value.as_ref().map(|v| v.page.clone()))
    });
    let name = RwSignal::new(String::new());
    let creation = RwSignal::new(None);
    Effect::new(move |_| {
        if context.finished(creation.get()) {
            name.set(String::new());
            creation.set(None);
        }
    });
    let open_web = move |_| context.submit.run(DesktopAction::OpenNetworkConsole);
    view! {
        <header class="shell-page-heading">
            <div><h1>{t("私有组网", "Network spaces")}</h1>
                <p class="muted">{t("创建或选择空间，加入本机，再按需共享服务。加入不会自动开放端口或建立路由。", "Choose or create a space, join this PC, then share a service. Joining does not open ports or install routes.")}</p>
            </div>
            <button type="button" class="secondary" disabled=move || context.pending() on:click=move |_| context.go(WorkspacePage::Spaces)>{t("刷新", "Refresh")}</button>
        </header>
        <div class="network-grid">
            <section class="detail-pane network-panel">
                <h2>{t("我的空间", "My spaces")}</h2>
                <form class="inline-action" on:submit=move |event: leptos::ev::SubmitEvent| {
                    event.prevent_default();
                    let value = name.get_untracked();
                    if context.pending() || value.trim().is_empty() || value.len() > 128 { return; }
                    let attempt = next_attempt();
                    creation.set(Some(attempt));
                    context.submit.run(DesktopAction::CreateSpace { name: value, attempt });
                }>
                    <input required maxlength="128" aria-label=t("空间名称", "Space name") placeholder=t("例如：家庭网络", "e.g. Home network")
                        prop:value=move || name.get() on:input=move |ev| name.set(event_target_value(&ev)) />
                    <button type="submit" class="primary" disabled=move || context.pending() || name.with(|v| v.trim().is_empty() || v.len() > 128)>{t("创建", "Create")}</button>
                </form>
                {move || if let Some(PageView::Spaces { state, spaces, selected }) = page.get() {
                    let current = selected.map(|row| row.id);
                    view! {
                        <p role="status" class="muted">{load_notice(state)}</p>
                        {spaces.into_iter().map(|row| {
                            let active = current.as_ref() == Some(&row.id);
                            view! { <button class="nav-item" class:active=active aria-pressed=active.to_string() disabled=move || context.pending()
                                on:click=move |_| context.submit.run(DesktopAction::ReadSpace { id: row.id.clone(), attempt: next_attempt() })>
                                <Glyph icon=Icon::Network />{row.name}
                            </button> }
                        }).collect_view()}
                    }.into_any()
                } else { ().into_any() }}
            </section>
            <section class="detail-pane network-panel">
                {move || match page.get() {
                    Some(PageView::Spaces { selected: Some(space), .. }) => view! {
                        <h2>{space.name}</h2>
                        <div class="inline-action">
                            {if space.local_joined { view! { <strong>{t("本机已加入", "This PC is a member")}</strong> }.into_any() } else {
                                view! { <button class="primary" disabled=move || context.pending() || !space.can_join on:click=move |_| context.submit.run(DesktopAction::JoinLocalSpace { id: space.id.clone(), revision: space.revision, attempt: next_attempt() })>{t("将本机加入空间", "Join with this PC")}</button> }.into_any()
                            }}
                            <button class="secondary" on:click=move |_| context.go(WorkspacePage::Tunnels)>{t("配置服务共享", "Share a service")}</button>
                        </div>
                        <h3>{t("空间设备", "Member devices")}</h3>
                        {space.devices.into_iter().map(|row| view! { <div class="space-row"><Glyph icon=Icon::Monitor /><strong>{row.name}</strong><code>{row.id}</code></div> }).collect_view()}
                        {space.more_devices.then_some(t("仅显示前 32 条记录，完整列表请到网页管理。", "First 32 entries. Open the web console for all devices."))}
                    }.into_any(),
                    _ => view! { <h2>{t("从一个空间开始", "Start with a space")}</h2>
                        <p class="muted">{t("在左侧创建或选择空间。如果有人邀请你，打开网页管理并使用邀请链接。", "Create or choose a space on the left. If invited, use your invitation in the web console.")}</p> }.into_any(),
                }}
                <button type="button" class="text-button" on:click=open_web>{t("网页管理 · 邀请成员与配置网络", "Web console · Invitations and networking")}<Glyph icon=Icon::External /></button>
            </section>
        </div>
    }
}
