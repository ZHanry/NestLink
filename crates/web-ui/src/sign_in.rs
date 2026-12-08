use crate::{Glyph, Icon, ScreenArt, Translate};
use leptos::prelude::*;

#[derive(Clone, Copy)]
pub struct SignInState {
    pub username: RwSignal<String>,
    pub password: RwSignal<String>,
    pub remember: RwSignal<bool>,
    pub busy: RwSignal<bool>,
    pub server_ready: RwSignal<bool>,
    pub origin: Signal<String>,
}

#[component]
pub fn SignInPage(
    state: SignInState,
    translate: Translate,
    submit: UnsyncCallback<leptos::ev::SubmitEvent>,
    retry: UnsyncCallback<()>,
    #[prop(optional)] desktop: bool,
    children: Children,
) -> impl IntoView {
    let reveal = RwSignal::new(false);
    let confirmed = move || state.server_ready.get();
    let working = move || state.busy.get();
    let set_password = move |event| state.password.set(event_target_value(&event));
    view! {
        <main class="entry-shell">
            <aside class="entry-brand" aria-label="NestLink">
                <div class="entry-brand-name">
                    <span class="entry-mark" aria-hidden="true" inner_html=include_str!("../../../brand/icon.svg")></span>
                    <strong>"NestLink"</strong>
                </div>
                <div class="entry-preview"><ScreenArt /></div>
                <div class="entry-brand-content">
                    <p class="entry-tagline">{move || translate("随时随地，连回你的电脑", "Your computers, wherever you are")}</p>
                    <p>{move || translate("自托管的远程桌面与内网穿透。", "Self-hosted remote desktop and tunnels.")}</p>
                    <ul>
                        <li><span><Glyph icon=Icon::Monitor /></span>{move || if desktop {
                            translate("随时连接你的 Windows 电脑", "Connect to your Windows computers")
                        } else { translate("浏览器即可远程控制 Windows 电脑", "Control a Windows computer from your browser") }}</li>
                        <li><span><Glyph icon=Icon::Link /></span>{move || translate("发布内网服务，随取随用", "Publish a local service and access it anywhere")}</li>
                        <li><span><Glyph icon=Icon::Shield /></span>{move || translate("端到端加密，优先点对点直连", "End-to-end encryption with direct connections when available")}</li>
                    </ul>
                </div>
            </aside>
            <section class="entry-panel" aria-labelledby="signin-title">
                <h1 id="signin-title">{move || translate("账号登录", "Sign in")}</h1>
                <p class="entry-subtitle">{move || translate("使用你的 NestLink 账号继续", "Continue with your NestLink account")}</p>
                <form class="form-stack" on:submit=move |event| submit.run(event)>
                    <div class="entry-field">
                        <label for="username">{move || translate("账号", "Account")}</label>
                        <input id="username" required maxlength="128" disabled=working autocomplete="username" autocapitalize="off" spellcheck="false" prop:value=move || state.username.get() on:input=move |event| state.username.set(event_target_value(&event)) />
                    </div>
                    <div class="entry-field">
                        <label for="password">{move || translate("密码", "Password")}</label>
                        <div class="entry-password">
                            <input id="password" required maxlength="1024" disabled=working type=move || if reveal.get() { "text" } else { "password" } autocomplete="current-password" prop:value=move || state.password.get() on:input=set_password />
                            <button class="reference-icon-button" type="button" aria-controls="password"
                                aria-label=move || if reveal.get() { translate("隐藏密码", "Hide password") } else { translate("显示密码", "Show password") }
                                aria-pressed=move || reveal.get().to_string() on:click=move |_| reveal.update(|value| *value = !*value)>
                                <Glyph icon=Icon::Eye />
                            </button>
                        </div>
                    </div>
                    <label class="checkbox-row"><input type="checkbox" prop:checked=move || state.remember.get() on:change=move |event| state.remember.set(event_target_checked(&event)) />{move || if desktop {
                        translate("在此设备保持登录", "Keep me signed in on this device")
                    } else { translate("在此浏览器保持登录", "Keep me signed in on this browser") }}</label>
                    <button class="primary" type="submit" disabled=move || working() || !confirmed()>
                        {move || if working() && confirmed() { translate("请稍候…", "Please wait…") } else { translate("登录", "Sign in") }}
                    </button>
                </form>
                <div class="entry-server" aria-live="polite">
                    <span class="entry-server-label" class:verified=confirmed>
                        {move || if confirmed() && desktop && state.origin.with(|origin| origin.starts_with("http://")) {
                            translate("本机测试服务器", "Local test server")
                        } else if confirmed() { translate("已安全连接到", "Securely connected to") } else { translate("当前服务器", "Current server") }}
                    </span>
                    <code>{move || state.origin.get()}</code>
                    <Show when=move || !confirmed()>
                        <button class="text-button" type="button" disabled=working on:click=move |_| retry.run(())>
                            {move || if working() { translate("正在验证…", "Verifying…") } else { translate("重试", "Retry") }}
                        </button>
                    </Show>
                </div>
                {children()}
            </section>
        </main>
    }
}
