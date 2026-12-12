use super::t;
use leptos::prelude::*;
use nestlink_ui_model::{DesktopAction, PageView, Workspace, WorkspacePage, parse_device_code};
use nestlink_web_ui::{CommandItem, CommandMenu, Icon};

#[component]
pub(super) fn CommandPalette(
    model: RwSignal<Option<Workspace>>,
    submit: UnsyncCallback<DesktopAction>,
    open: RwSignal<bool>,
    search_request: RwSignal<Option<String>>,
    tunnel_query: RwSignal<String>,
) -> impl IntoView {
    let query = RwSignal::new(String::new());
    let go = move |page| {
        if model.with_untracked(|view| view.as_ref().is_some_and(|view| view.page.page() != page)) {
            submit.run(DesktopAction::OpenPage { page });
        }
    };
    let items = Signal::derive_local(move || {
        let search = query.get();
        let text = search.trim();
        let term = text.to_lowercase();
        let code = parse_device_code(text);
        let mut items = Vec::new();
        if !term.is_empty() {
            model.with(|view| {
                let Some(view) = view.as_ref() else { return };
                items.extend(
                    view.devices
                        .iter()
                        .filter(|device| {
                            device.name.to_lowercase().contains(&term)
                                || code.is_some_and(|value| device.connection_code == Some(value))
                        })
                        .take(8)
                        .map(|device| {
                            let id = device.id.clone();
                            CommandItem {
                                icon: Icon::Monitor,
                                title: device.name.clone(),
                                detail: t("设备", "Device"),
                                choose: UnsyncCallback::new(move |()| {
                                    go(WorkspacePage::Devices);
                                    search_request.set(Some(id.clone()));
                                }),
                            }
                        }),
                );
                if let PageView::Tunnels { rows, .. } = &view.page {
                    items.extend(
                        rows.iter()
                            .filter(|row| row.draft.name.to_lowercase().contains(&term))
                            .take(8)
                            .map(|row| {
                                let name = row.draft.name.clone();
                                CommandItem {
                                    icon: Icon::Link,
                                    title: name.clone(),
                                    detail: t("隧道", "Tunnel"),
                                    choose: UnsyncCallback::new(move |()| {
                                        tunnel_query.set(name.clone());
                                        go(WorkspacePage::Tunnels);
                                    }),
                                }
                            }),
                    );
                }
            });
            if !items.iter().any(|item| matches!(item.icon, Icon::Link)) {
                let text = text.to_owned();
                items.push(CommandItem {
                    icon: Icon::Link,
                    title: t("搜索隧道", "Search tunnels").into(),
                    detail: "",
                    choose: UnsyncCallback::new(move |()| {
                        tunnel_query.set(text.clone());
                        go(WorkspacePage::Tunnels);
                    }),
                });
            }
        }
        items.extend(
            [
                (
                    WorkspacePage::Devices,
                    Icon::Monitor,
                    "远程控制",
                    "Remote control",
                ),
                (WorkspacePage::Tunnels, Icon::Link, "内网穿透", "Tunnels"),
                (
                    WorkspacePage::Spaces,
                    Icon::Network,
                    "私有组网 · 网络空间",
                    "Network spaces",
                ),
                (
                    WorkspacePage::History,
                    Icon::History,
                    "连接记录",
                    "Connection history",
                ),
                (
                    WorkspacePage::Settings,
                    Icon::Settings,
                    "打开设置",
                    "Open settings",
                ),
            ]
            .into_iter()
            .filter(|(_, _, zh, en)| zh.contains(&term) || en.to_lowercase().contains(&term))
            .map(|(page, icon, zh, en)| CommandItem {
                icon,
                title: t(zh, en).into(),
                detail: "",
                choose: UnsyncCallback::new(move |()| {
                    if page == WorkspacePage::Tunnels {
                        tunnel_query.set(String::new());
                    }
                    go(page);
                }),
            }),
        );
        items
    });
    view! { <CommandMenu open query items loading=Signal::derive(|| false) unavailable=Signal::derive(|| false) translate=t /> }
}
