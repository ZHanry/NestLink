use super::t;
use leptos::{html, prelude::*};
use nestlink_ui_model::{DesktopAction, Workspace, WorkspacePage, parse_device_code};
use nestlink_web_ui::{Glyph, Icon};

#[component]
pub(super) fn CommandPalette(
    model: RwSignal<Option<Workspace>>,
    submit: UnsyncCallback<DesktopAction>,
    open: RwSignal<bool>,
    search_request: RwSignal<Option<String>>,
    tunnel_query: RwSignal<String>,
) -> impl IntoView {
    let dialog = NodeRef::<html::Dialog>::new();
    let input = NodeRef::<html::Input>::new();
    let query = RwSignal::new(String::new());
    Effect::new(move |_| {
        let shown = open.get();
        if let Some(dialog) = dialog.get() {
            if shown && !dialog.open() {
                query.set(String::new());
                if dialog.show_modal().is_ok()
                    && let Some(input) = input.get_untracked()
                {
                    let _ = input.focus();
                }
            } else if !shown && dialog.open() {
                dialog.close();
            }
        }
    });
    let go = move |page| {
        if let Some(dialog) = dialog.get_untracked() {
            dialog.close();
        }
        open.set(false);
        if model.with_untracked(|view| view.as_ref().is_some_and(|view| view.page.page() != page)) {
            submit.run(DesktopAction::OpenPage { page });
        }
    };
    view! {
        <dialog class="task-dialog shell-command-palette" node_ref=dialog
            aria-label=t("搜索设备、隧道或操作", "Search devices, tunnels or actions")
            on:cancel=move |_: leptos::ev::Event| open.set(false)
            on:close=move |_: leptos::ev::Event| open.set(false)>
            <label class="shell-palette-search">
                <Glyph icon=Icon::Search />
                <input type="search" maxlength="128" node_ref=input
                    aria-label=t("搜索设备、隧道或操作", "Search devices, tunnels or actions")
                    placeholder=t("搜索设备、隧道或操作", "Search devices, tunnels or actions")
                    prop:value=move || query.get()
                    on:input=move |event| query.set(event_target_value(&event)) />
            </label>
            <div class="shell-palette-results">
                {move || {
                    let text = query.get().trim().to_owned();
                    let term = text.to_lowercase();
                    let code = parse_device_code(&text);
                    let devices = model.with(|view| view.as_ref().map(|view| {
                        view.devices.iter().filter(|device| !term.is_empty()
                            && (device.name.to_lowercase().contains(&term)
                                || code.is_some_and(|code| device.connection_code == Some(code))))
                            .take(12).map(|device| (device.id.clone(), device.name.clone())).collect::<Vec<_>>()
                    }).unwrap_or_default());
                    view! {
                        {devices.into_iter().map(|(id, name)| view! {
                            <button type="button" class="text-button" on:click=move |_| {
                                go(WorkspacePage::Devices);
                                search_request.set(Some(id.clone()));
                            }><Glyph icon=Icon::Monitor />{name}</button>
                        }).collect_view()}
                        {(!text.is_empty()).then(|| view! {
                            <button type="button" class="text-button" on:click=move |_| {
                                tunnel_query.set(text.clone());
                                go(WorkspacePage::Tunnels);
                            }><Glyph icon=Icon::Link />{t("搜索隧道", "Search tunnels")}</button>
                        })}
                        {[
                            (WorkspacePage::Devices, Icon::Monitor, "远程控制", "Remote control"),
                            (WorkspacePage::Tunnels, Icon::Link, "内网穿透", "Tunnels"),
                            (WorkspacePage::History, Icon::History, "连接记录", "Connection history"),
                            (WorkspacePage::Settings, Icon::Settings, "打开设置", "Open settings"),
                        ].into_iter().filter(|(_, _, zh, en)| zh.contains(&term) || en.to_lowercase().contains(&term))
                            .map(|(page, icon, zh, en)| view! {
                                <button type="button" class="text-button" on:click=move |_| {
                                    if page == WorkspacePage::Tunnels {
                                        tunnel_query.set(String::new());
                                    }
                                    go(page);
                                }><Glyph icon />{t(zh, en)}</button>
                            }).collect_view()}
                    }
                }}
            </div>
        </dialog>
    }
}
