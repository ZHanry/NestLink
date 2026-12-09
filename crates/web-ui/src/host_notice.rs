use crate::{Glyph, Icon, Translate};
use leptos::prelude::*;
use nestlink_ui_model::{
    HostAction, HostPermission, HostRequestView, HostSessionPermission, HostSessionPhase,
    HostSessionView, Problem, format_device_code,
};

#[component]
pub fn HostRequestCard(
    view: Signal<HostRequestView>,
    clock: Signal<u64>,
    busy: Signal<bool>,
    submit: Callback<HostAction>,
    translate: Translate,
    message: fn(Problem) -> &'static str,
) -> impl IntoView {
    let initial = view.with_untracked(|request| {
        if request.permissions.contains(&HostPermission::Screen) {
            vec![HostPermission::Screen]
        } else if request.permissions.contains(&HostPermission::ReadFiles) {
            vec![HostPermission::ReadFiles]
        } else {
            Vec::new()
        }
    });
    let permissions = RwSignal::new(initial);
    let trust = RwSignal::new(false);
    let remaining = move || {
        view.with(|request| {
            request
                .expires_at_ms
                .saturating_sub(clock.get())
                .div_ceil(1000)
        })
    };
    let blocked = move || {
        busy.get() || remaining() == 0 || view.with(|request| request.busy || !request.review_ready)
    };
    let peer = move || view.with(|request| peer_name(&request.peer, translate));
    let requested = view.with_untracked(|request| request.permissions.clone());
    view! {
        <article class="host-request-card" aria-labelledby="host-request-title">
            <div class="host-request-main">
                <header class="host-request-header">
                    <span class="host-request-avatar" aria-hidden="true">{move || peer().chars().next().unwrap_or('N').to_string()}</span>
                    <div>
                        <h1 id="host-request-title">{move || {
                            let from = peer();
                            if translate("zh", "en") == "zh" {
                                format!("{from} 请求远程控制")
                            } else {
                                format!("{from} requests remote access")
                            }
                        }}</h1>
                        <p>{move || {
                            let from = peer();
                            let source = if translate("zh", "en") == "zh" {
                                format!("来自 {from}")
                            } else {
                                format!("From {from}")
                            };
                            view.with(|request| request.peer_code).map_or(source.clone(), |code| {
                                let label = translate("识别码", "Device ID");
                                format!("{source} · {label} {}", format_device_code(code))
                            })
                        }}</p>
                    </div>
                </header>
                <div class="host-permissions" role="group"
                    aria-label=translate("请求权限", "Requested permissions")>
                    {requested.into_iter().map(|permission| {
                        let (icon, label) = permission_display(permission, translate);
                        view! {
                            <button type="button" class="host-permission-chip"
                                aria-pressed=move || permissions.with(|set| set.contains(&permission)).to_string()
                                disabled=move || busy.get() || remaining() == 0 || view.with(|request| request.busy)
                                    || permission == HostPermission::Screen
                                on:click=move |_| permissions.update(|set| {
                                    if set.contains(&permission) { set.retain(|option| *option != permission); }
                                    else { set.push(permission); }
                                })>
                                <Glyph icon />{label}
                            </button>
                        }
                    }).collect_view()}
                </div>
                {move || view.with(|request| {
                    (!request.media_formats.is_empty()).then(|| view! {
                        <details class="host-review-formats">
                            <summary>{translate("视频格式", "Video formats")}</summary>
                            <ul>{request.media_formats.iter().map(|format| view! { <li>{format.clone()}</li> }).collect_view()}</ul>
                        </details>
                    })
                })}
                <label class="host-trust">
                    <input type="checkbox" prop:checked=move || trust.get()
                        disabled=move || busy.get() || view.with(|request| request.busy)
                        on:change=move |event| trust.set(event_target_checked(&event)) />
                    {translate("在 1 小时内信任此设备", "Trust this device for one hour")}
                </label>
            </div>
            <p class="host-notice-status" role="status">
                {move || view.with(|request| {
                    if let Some(problem) = request.problem { message(problem) }
                    else if request.busy || busy.get() { translate("正在提交…", "Sending…") }
                    else if !request.review_ready { translate("正在核对请求…", "Checking the request…") }
                    else { "" }
                })}
            </p>
            <footer class="host-request-actions">
                <button class="host-notice-button" type="button" disabled=blocked
                    on:click=move |_| submit.run(HostAction::Reject { ticket: view.with_untracked(|request| request.ticket) })>
                    {translate("拒绝", "Decline")}
                </button>
                <button class="host-notice-button host-accept" type="button"
                    disabled=move || blocked() || permissions.with(Vec::is_empty)
                    on:click=move |_| submit.run(HostAction::Accept {
                        ticket: view.with_untracked(|request| request.ticket),
                        permissions: permissions.get_untracked(),
                        trust: trust.get_untracked(),
                    })>
                    {translate("接受", "Accept")}
                    <span class="host-countdown">{move || format!("({})", remaining())}</span>
                </button>
            </footer>
        </article>
    }
}

#[component]
pub fn HostSessionBar(
    view: Signal<HostSessionView>,
    clock: Signal<u64>,
    busy: Signal<bool>,
    submit: Callback<HostAction>,
    drag: Callback<()>,
    translate: Translate,
    message: fn(Problem) -> &'static str,
) -> impl IntoView {
    let phase = move || view.with(|session| session.phase);
    let label = move || {
        view.with(|session| match session.phase {
            HostSessionPhase::Preparing => {
                translate("正在准备远程连接", "Preparing remote access").into()
            }
            HostSessionPhase::Ending => {
                translate("正在结束远程控制", "Ending remote access").into()
            }
            HostSessionPhase::Sharing => {
                let from = peer_name(&session.peer, translate);
                if translate("zh", "en") == "zh" {
                    format!("{from} 正在控制此电脑")
                } else {
                    format!("{from} is controlling this PC")
                }
            }
        })
    };
    view! {
        <aside class="host-session-bar" aria-label=translate("远程控制提示", "Remote access indicator")>
            <div class="host-session-drag"
                on:pointerdown=move |event| if event.button() == 0 { drag.run(()); }>
                <span class="host-session-dot" class:sharing=move || phase() == HostSessionPhase::Sharing aria-hidden="true"></span>
                <strong title=label>{label}</strong>
            </div>
            <time class="host-elapsed">
                {move || view.with(|session| session.started_at_ms.map(|start| {
                    let seconds = clock.get().saturating_sub(start) / 1000;
                    format!("{:02}:{:02}:{:02}", seconds / 3600, (seconds / 60) % 60, seconds % 60)
                }).unwrap_or_default())}
            </time>
            <div class="host-session-permissions" aria-label=translate("本次会话权限", "Current session permissions")>
                {[
                    (Icon::Mouse, HostSessionPermission::Input, "键鼠控制", "Keyboard and mouse"),
                    (Icon::Clipboard, HostSessionPermission::Clipboard, "剪贴板", "Clipboard"),
                    (Icon::Folder, HostSessionPermission::Files, "文件传输", "File transfer"),
                ].into_iter().map(|(icon, permission, zh, en)| {
                    let enabled = move || view.with(|session| permission.granted(&session.permissions));
                    let tooltip = move || format!("{} · {}", translate(zh, en), if enabled() {
                        translate("点击收回", "Click to revoke")
                    } else { translate("已关闭", "Off") });
                    view! {
                        <button type="button" class="host-session-permission" class:granted=enabled
                            title=tooltip aria-label=tooltip
                            disabled=move || !enabled() || busy.get() || phase() != HostSessionPhase::Sharing
                                || view.with(|session| session.busy)
                            on:click=move |_| submit.run(HostAction::Revoke {
                                ticket: view.with_untracked(|session| session.ticket),
                                permission,
                            })>
                            <Glyph icon />
                        </button>
                    }
                }).collect_view()}
            </div>
            <button class="host-notice-button host-end" type="button"
                disabled=move || busy.get() || phase() == HostSessionPhase::Ending || view.with(|session| session.busy)
                on:click=move |_| submit.run(HostAction::End { ticket: view.with_untracked(|session| session.ticket) })>
                {translate("结束", "End")}
            </button>
            <span class="host-session-error" role="status">
                {move || view.with(|session| session.problem.map(message))}
            </span>
        </aside>
    }
}

fn peer_name(peer: &str, translate: Translate) -> String {
    if peer.trim().is_empty() {
        translate("远端设备", "Remote device").into()
    } else {
        peer.into()
    }
}

fn permission_display(permission: HostPermission, translate: Translate) -> (Icon, &'static str) {
    match permission {
        HostPermission::Screen => (Icon::Monitor, translate("查看屏幕", "View screen")),
        HostPermission::Input => (Icon::Mouse, translate("键鼠控制", "Keyboard and mouse")),
        HostPermission::Audio => (Icon::Volume, translate("声音", "Audio")),
        HostPermission::ReadFiles => (Icon::Folder, translate("读取文件", "Read files")),
        HostPermission::WriteFiles => (Icon::Folder, translate("写入文件", "Write files")),
        HostPermission::ReadClipboard => {
            (Icon::Clipboard, translate("读取剪贴板", "Read clipboard"))
        }
        HostPermission::WriteClipboard => {
            (Icon::Clipboard, translate("写入剪贴板", "Write clipboard"))
        }
    }
}
