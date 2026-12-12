use super::{Api, SdkHandle, Section, load_records, services_panel::TUNNEL_PAGE_SIZE, t};
use leptos::{prelude::*, task::spawn_local};
use nestlink_protocol::api::ServiceApprovalState;
use nestlink_sdk::SdkError;
use nestlink_web_ui::{CommandItem, CommandMenu, Icon, parse_device_code};

#[derive(Clone)]
pub(super) struct TunnelSearch {
    pub id: String,
    pub after: Option<String>,
}

#[derive(Clone)]
pub(super) enum SearchTarget {
    Device(String),
    Tunnel(TunnelSearch),
    Page(Section),
}

async fn tunnel_names(sdk: &SdkHandle) -> Result<Vec<(String, TunnelSearch)>, SdkError> {
    let sdk = sdk.lock().await;
    let mut after = None;
    let mut results = Vec::new();
    // Each account has at most 128 tunnels. Use the preceding ID as the
    // cursor so the chosen tunnel opens at the top of its list.
    for _ in 0..3 {
        let page = sdk.services(after.as_deref(), TUNNEL_PAGE_SIZE).await?;
        for service in page.services {
            if service.approval != ServiceApprovalState::Revoked {
                results.push((
                    service.definition.name,
                    TunnelSearch {
                        id: service.id.clone(),
                        after: after.clone(),
                    },
                ));
            }
            after = Some(service.id);
        }
        if !page.more {
            break;
        }
    }
    Ok(results)
}

#[component]
pub(super) fn SearchMenu(
    api: Api,
    session_revision: RwSignal<u64>,
    open: RwSignal<bool>,
    is_admin: bool,
    choose: UnsyncCallback<SearchTarget>,
    auth_failure: Callback<SdkHandle>,
) -> impl IntoView {
    let query = RwSignal::new(String::new());
    let devices = RwSignal::new(Vec::<(String, String, Option<u32>)>::new());
    let tunnels = RwSignal::new(Vec::<(String, TunnelSearch)>::new());
    let loading = RwSignal::new(false);
    let unavailable = RwSignal::new(false);
    let lookup = RwSignal::new(0u64);

    Effect::new(move |_| {
        let showing = open.get();
        let session = session_revision.get();
        let revision = lookup.get_untracked().wrapping_add(1);
        lookup.set(revision);
        devices.update(Vec::clear);
        tunnels.update(Vec::clear);
        loading.set(showing);
        unavailable.set(false);
        let Some(sdk) = api.get_value().filter(|_| showing) else {
            loading.set(false);
            return;
        };

        spawn_local(async move {
            let current = || {
                open.try_get_untracked() == Some(true)
                    && lookup.try_get_untracked() == Some(revision)
                    && session_revision.try_get_untracked() == Some(session)
            };
            let found = load_records(sdk.clone(), Section::Desktop, 0).await;
            if !current() {
                return;
            }
            match found {
                Ok((data, _, _)) => devices.set(
                    data.rows
                        .into_iter()
                        .filter(|device| device.connectable)
                        .map(|device| (device.id, device.title, device.connection_code))
                        .collect(),
                ),
                Err(problem) if problem.requires_sign_in => {
                    auth_failure.run(sdk);
                    return;
                }
                Err(_) => unavailable.set(true),
            }
            let found = tunnel_names(&sdk).await;
            if !current() {
                return;
            }
            match found {
                Ok(names) => tunnels.set(names),
                Err(SdkError::SignIn) => auth_failure.run(sdk),
                Err(SdkError::Api(status, _)) if status.as_u16() == 401 => auth_failure.run(sdk),
                Err(_) => unavailable.set(true),
            }
            let _ = loading.try_set(false);
        });
    });

    let items = Signal::derive_local(move || {
        let search = query.get();
        let text = search.trim();
        let term = text.to_lowercase();
        let code = parse_device_code(text);
        let mut items = Vec::new();
        let item = |icon, title, detail, target: SearchTarget| CommandItem {
            icon,
            title,
            detail,
            choose: UnsyncCallback::new(move |()| choose.run(target.clone())),
        };
        if !term.is_empty() {
            devices.with(|devices| {
                items.extend(
                    devices
                        .iter()
                        .filter(|(_, name, connection_code)| {
                            name.to_lowercase().contains(&term)
                                || code.is_some_and(|requested| Some(requested) == *connection_code)
                        })
                        .take(8)
                        .map(|(id, name, _)| {
                            item(
                                Icon::Monitor,
                                name.clone(),
                                t("设备", "Device"),
                                SearchTarget::Device(id.clone()),
                            )
                        }),
                );
            });
            tunnels.with(|tunnels| {
                items.extend(
                    tunnels
                        .iter()
                        .filter(|(name, _)| name.to_lowercase().contains(&term))
                        .take(8)
                        .map(|(name, found)| {
                            item(
                                Icon::Link,
                                name.clone(),
                                t("隧道", "Tunnel"),
                                SearchTarget::Tunnel(found.clone()),
                            )
                        }),
                );
            });
        }
        items.extend(
            [
                (
                    Section::Desktop,
                    Icon::Monitor,
                    "远程控制",
                    "Remote control",
                ),
                (Section::Services, Icon::Link, "内网穿透", "Tunnels"),
                (
                    Section::Spaces,
                    Icon::Network,
                    "私有组网 · 网络空间",
                    "Network spaces",
                ),
                (Section::Hosts, Icon::Lock, "主机与授权", "Hosts and access"),
                (
                    Section::Diagnostics,
                    Icon::Monitor,
                    "连接诊断",
                    "Diagnostics",
                ),
                (
                    Section::Network,
                    Icon::Network,
                    "网络策略与配额",
                    "Network policy and quotas",
                ),
                (
                    Section::Requests,
                    Icon::History,
                    "连接记录",
                    "Connection history",
                ),
                (
                    Section::General,
                    Icon::Settings,
                    "打开设置",
                    "Open settings",
                ),
                (
                    Section::Accounts,
                    Icon::Shield,
                    "打开管理",
                    "Open administration",
                ),
            ]
            .into_iter()
            .filter(|(page, _, zh, en)| {
                (!page.admin_only() || is_admin)
                    && (zh.contains(&term) || en.to_lowercase().contains(&term))
            })
            .map(|(page, icon, zh, en)| item(icon, t(zh, en).into(), "", SearchTarget::Page(page))),
        );
        items
    });
    view! { <CommandMenu open query items loading=Signal::derive(move || loading.get()) unavailable=Signal::derive(move || unavailable.get()) translate=t /> }
}
