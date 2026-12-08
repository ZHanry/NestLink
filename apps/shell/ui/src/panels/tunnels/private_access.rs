use crate::panels::{Context, Modal, local_time, next_attempt};
use crate::{message, t};
use leptos::prelude::*;
use nestlink_ui_model::{DesktopAction, TunnelGrant, TunnelRecipient, TunnelRecipientKey};

#[component]
pub(super) fn TunnelAccessPanel(context: Context) -> impl IntoView {
    let access = Memo::new(move |_| {
        context
            .model
            .with(|model| model.as_ref().and_then(|model| model.tunnel_access.clone()))
    });
    let selected = RwSignal::new(String::new());
    let hours = RwSignal::new(1u8);
    let close = UnsyncCallback::new(move |()| {
        if !context.pending() && !access.with(|view| view.as_ref().is_some_and(|view| view.loading))
        {
            selected.set(String::new());
            hours.set(1);
            context.submit.run(DesktopAction::CloseTunnelAccess);
        }
    });
    let page = UnsyncCallback::new(move |first: bool| {
        selected.set(String::new());
        context
            .submit
            .run(DesktopAction::LoadTunnelRecipients { first });
    });
    view! {
        <Modal open=Signal::derive(move || access.with(Option::is_some))
            label=t("访问授权", "Manage access") close drawer=true>
            <div class="service-editor">
                <header class="dialog-head">
                    <h2>{t("访问授权", "Manage access")}</h2>
                    <p>{move || access.with(|view| view.as_ref().map(|view| view.service_name.clone()))}</p>
                </header>
                <div class="service-editor-body">
                    {move || access.get().map(|view| {
                        if view.loading {
                            return view! { <p role="status">{t("正在读取访问授权…", "Loading access grants…")}</p> }.into_any();
                        }
                        if view.unavailable {
                            return view! {
                                <section class="form-section">
                                    <p role="status">{t("无法读取当前授权，请重新读取。", "Couldn't load the current grants. Try loading them again.")}</p>
                                    <button class="secondary" type="button" on:click=move |_| page.run(true)>{t("重新读取", "Try again")}</button>
                                </section>
                            }.into_any();
                        }
                        let Some(details) = view.details else {
                            return view! {
                                <p>{t("在运行设备上批准内网目标并配置私有访问后，即可在这里授权账号或设备。", "Approve the local target and configure private access on the host to grant access here.")}</p>
                            }.into_any();
                        };
                        let choices = details.recipients.clone();
                        let own = details.can_grant_own_account;
                        let has_choices = details.recipients.iter().any(|entry| !entry.already_granted) || own;
                        view! {
                            <form class="form-section service-fields" on:submit=move |event: leptos::ev::SubmitEvent| {
                                event.prevent_default();
                                if context.pending() {
                                    return;
                                }
                                let value = selected.get_untracked();
                                let recipient = if value == "own" && own {
                                    None
                                } else if let Some(entry) = value.parse::<usize>().ok()
                                    .and_then(|index| choices.get(index)).filter(|entry| !entry.already_granted)
                                {
                                    Some(entry.key.clone())
                                } else {
                                    return;
                                };
                                selected.set(String::new());
                                context.submit.run(DesktopAction::GrantTunnelAccess { attempt: next_attempt(), recipient, hours: hours.get_untracked() });
                            }>
                                <h3>{t("授权访问", "Grant access")}</h3>
                                <p class="muted">{details.space_name}</p>
                                {if has_choices {
                                    view! {
                                        <label>{t("账号或设备", "Account or device")}
                                            <select id="shell-tunnel-recipient" required prop:value=move || selected.get()
                                                on:change=move |event| selected.set(event_target_value(&event))>
                                                <option value="">{t("选择访问对象", "Choose a recipient")}</option>
                                                {own.then(|| view! { <option value="own">{t("我的账号", "My account")}</option> })}
                                                {details.recipients.iter().enumerate().map(|(index, entry)| view! {
                                                    <option value=index.to_string() disabled=entry.already_granted>{recipient_name(entry)}</option>
                                                }).collect_view()}
                                            </select>
                                        </label>
                                        <label>{t("有效期", "Expires in")}
                                            <select prop:value=move || hours.get().to_string() on:change=move |event| {
                                                hours.set(if event_target_value(&event) == "24" { 24 } else { 1 });
                                            }>
                                                <option value="1">{t("1 小时", "1 hour")}</option>
                                                <option value="24">{t("24 小时", "24 hours")}</option>
                                            </select>
                                        </label>
                                        <button class="primary" type="submit" disabled=move || selected.with(String::is_empty) || context.pending()>
                                            {t("授予访问权限", "Grant access")}
                                        </button>
                                    }.into_any()
                                } else {
                                    view! { <p>{t("此页没有尚未获得授权的账号或设备。", "Everyone listed on this page already has access.")}</p> }.into_any()
                                }}
                                {(details.paged || details.more_recipients).then(|| view! {
                                    <div class="form-columns">
                                        {details.paged.then(|| view! {
                                            <button class="secondary" type="button" on:click=move |_| page.run(true)>{t("回到第一页", "First page")}</button>
                                        })}
                                        {details.more_recipients.then(|| view! {
                                            <button class="secondary" type="button" on:click=move |_| page.run(false)>{t("更多成员和设备", "More members and devices")}</button>
                                        })}
                                    </div>
                                })}
                            </form>
                            <section class="form-section">
                                <h3>{t("已获授权", "Current grants")}</h3>
                                {details.grants.is_empty().then(|| view! { <p>{t("还没有访问授权。", "No access grants yet.")}</p> })}
                                {details.grants.into_iter().map(|grant| {
                                    let title = grant_name(&grant);
                                    let expiry = local_time(context, grant.expires_at_unix_ms);
                                    view! {
                                        <div class="shell-setting-row">
                                            <div><strong>{title}</strong><p>{expiry}</p></div>
                                            <button class="secondary" type="button" disabled=move || context.pending()
                                                on:click=move |_| context.submit.run(DesktopAction::RevokeTunnelAccess {
                                                    attempt: next_attempt(),
                                                    grant_id: grant.id.clone()
                                                })>{t("撤销授权", "Revoke grant")}</button>
                                        </div>
                                    }
                                }).collect_view()}
                            </section>
                        }.into_any()
                    })}
                </div>
                <footer class="dialog-actions">
                    <p class="form-error" role="status">{move || context.problem.get().map(message)}</p>
                    <div><button class="secondary" type="button" on:click=move |_| close.run(())>{t("完成", "Done")}</button></div>
                </footer>
            </div>
        </Modal>
    }
}

fn recipient_name(entry: &TunnelRecipient) -> String {
    let device = matches!(entry.key, TunnelRecipientKey::Device(_));
    let name = entry
        .name
        .as_deref()
        .unwrap_or_else(|| unknown_recipient(device));
    let kind = if device {
        t("设备", "Device")
    } else {
        t("账号", "Account")
    };
    format!("{name} · {kind}")
}

fn grant_name(grant: &TunnelGrant) -> String {
    if grant.own_account {
        return t("我的账号", "My account").into();
    }
    grant
        .name
        .clone()
        .unwrap_or_else(|| unknown_recipient(grant.device).into())
}

fn unknown_recipient(device: bool) -> &'static str {
    if device {
        t("设备名称不可用", "Device name unavailable")
    } else {
        t("账号名称不可用", "Account name unavailable")
    }
}
