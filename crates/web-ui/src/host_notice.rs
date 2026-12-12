use crate::{Glyph, Icon, Translate};
use leptos::prelude::*;
use nestlink_ui_model::{
    HostAction, HostPermission, HostRequestView, HostSessionPermission, HostSessionPhase,
    HostSessionView, HostTrust, Problem, format_device_code,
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
    let initial = view.with_untracked(|request| initial_grant(&request.permissions));
    let permissions = RwSignal::new(initial);
    let trust = RwSignal::new(None::<HostTrust>);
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
    let requested = view.with_untracked(|request| permission_groups(&request.permissions));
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
                        {move || view.with(|request| request.peer_code).map(|code| view! {
                            <p>{translate("识别码", "Device ID")}" "{format_device_code(code)}</p>
                        })}
                    </div>
                </header>
                <div class="host-permissions" role="group"
                    aria-label=translate("请求权限", "Requested permissions")>
                    {requested.into_iter().map(|(permission, paired)| {
                        let (icon, label) = permission_display(permission, translate);
                        view! {
                            <button type="button" class="host-permission-chip"
                                title=move || if permission == HostPermission::Screen {
                                    translate("远程控制始终包含查看屏幕", "Remote access always includes the screen")
                                } else if permissions.with(|set| set.contains(&permission)) {
                                    translate("已允许 · 点击取消", "Allowed · click to withhold")
                                } else {
                                    translate("未允许 · 点击允许", "Not allowed · click to allow")
                                }
                                aria-pressed=move || permissions.with(|set| set.contains(&permission)).to_string()
                                disabled=move || busy.get() || remaining() == 0 || view.with(|request| request.busy)
                                    || permission == HostPermission::Screen
                                on:click=move |_| permissions.update(|set| {
                                    toggle_permission(set, permission, paired);

                                })>
                                <Glyph icon />{label}
                            </button>
                        }
                    }).collect_view()}
                </div>
                {move || view.with(|request| {
                    (!request.media_formats.is_empty()).then(|| view! {
                        <p class="host-review-formats">{translate("视频格式：", "Video: ")}{request.media_formats.join(", ")}</p>
                    })
                })}
                <label class="host-trust">
                    {translate("此设备的访问权限", "Access for this device")}
                    <select disabled=move || busy.get() || view.with(|request| request.busy)
                        on:change=move |event| trust.set(match event_target_value(&event).as_str() {
                            "hour" => Some(HostTrust::OneHour),
                            "twelve" => Some(HostTrust::TwelveHours),
                            _ => None,
                        })>
                        <option value="once">{translate("仅本次", "Once only")}</option>
                        <option value="hour">{translate("信任 1 小时", "Trust for 1 hour")}</option>
                        <option value="twelve">{translate("信任 12 小时，允许自动重连", "Trust for 12 hours, allow reconnect")}</option>
                    </select>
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
                    (Icon::Clipboard, HostSessionPermission::Clipboard, "剪贴板共享", "Clipboard sharing"),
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

/// What Accept grants before the host changes anything: everything a remote
/// desktop request asked for, so one click gives working control rather than
/// a view-only session. File access reaches beyond the shared screen, so it
/// stays opt-in unless the request is a file transfer.
fn initial_grant(requested: &[HostPermission]) -> Vec<HostPermission> {
    let files = |permission: &HostPermission| {
        matches!(
            permission,
            HostPermission::ReadFiles | HostPermission::WriteFiles
        )
    };
    if requested.contains(&HostPermission::Screen) {
        requested
            .iter()
            .filter(|permission| !files(permission))
            .copied()
            .collect()
    } else {
        requested
            .iter()
            .filter(|permission| files(permission))
            .copied()
            .collect()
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
        HostPermission::ReadFiles | HostPermission::WriteFiles => {
            (Icon::Folder, translate("文件传输", "File transfer"))
        }
        HostPermission::ReadClipboard | HostPermission::WriteClipboard => (
            Icon::Clipboard,
            translate("剪贴板共享", "Clipboard sharing"),
        ),
    }
}

// A group contains only directions the controller actually requested. Legacy
// one-way requests must never turn into a two-way grant on the accepting host.
fn permission_groups(
    requested: &[HostPermission],
) -> Vec<(HostPermission, Option<HostPermission>)> {
    use HostPermission::*;
    let mut groups = Vec::new();
    for &permission in requested {
        let pair = match permission {
            ReadFiles => Some(WriteFiles),
            WriteFiles => Some(ReadFiles),
            ReadClipboard => Some(WriteClipboard),
            WriteClipboard => Some(ReadClipboard),
            _ => None,
        };
        if !groups
            .iter()
            .any(|&(first, second)| first == permission || second == Some(permission))
        {
            groups.push((permission, pair.filter(|item| requested.contains(item))));
        }
    }
    groups
}

fn toggle_permission(
    granted: &mut Vec<HostPermission>,
    first: HostPermission,
    second: Option<HostPermission>,
) {
    let was_allowed = granted.contains(&first);
    granted.retain(|permission| *permission != first && Some(*permission) != second);
    if !was_allowed {
        granted.push(first);
        granted.extend(second);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use HostPermission::*;

    #[test]
    fn paired_controls_do_not_grant_the_missing_direction() {
        let groups = permission_groups(&[Screen, WriteFiles, WriteClipboard, ReadClipboard]);
        assert_eq!(
            groups,
            [
                (Screen, None),
                (WriteFiles, None),
                (WriteClipboard, Some(ReadClipboard))
            ]
        );
        let mut grant = vec![Screen];
        for &(first, second) in &groups[1..] {
            toggle_permission(&mut grant, first, second);
        }
        assert_eq!(grant, [Screen, WriteFiles, WriteClipboard, ReadClipboard]);
        toggle_permission(&mut grant, groups[2].0, groups[2].1);
        assert_eq!(grant, [Screen, WriteFiles]);
    }

    #[test]
    fn accept_grants_the_requested_desktop_controls_but_not_files() {
        assert_eq!(
            initial_grant(&[
                Screen,
                Input,
                Audio,
                ReadClipboard,
                WriteClipboard,
                ReadFiles,
                WriteFiles
            ]),
            [Screen, Input, Audio, ReadClipboard, WriteClipboard]
        );
        assert_eq!(initial_grant(&[Screen]), [Screen]);
    }

    #[test]
    fn file_transfer_requests_grant_only_the_requested_file_access() {
        assert_eq!(
            initial_grant(&[ReadFiles, WriteFiles]),
            [ReadFiles, WriteFiles]
        );
        assert_eq!(initial_grant(&[ReadFiles]), [ReadFiles]);
        assert!(initial_grant(&[]).is_empty());
    }
}
