//! Host-only policy picker. The checked row is always the value read back from
//! the desktop, not an optimistic claim that a curtain is currently active.
use crate::{message, panels, t};
use leptos::prelude::*;
use nestlink_ui_model::{DesktopAction, Problem, ScreenChoice, Workspace};
use nestlink_web_ui::{Glyph, Icon};

#[component]
pub(super) fn ScreenDialog(
    model: RwSignal<Option<Workspace>>,
    open: RwSignal<bool>,
    problem: Signal<Option<Problem>>,
    submit: UnsyncCallback<DesktopAction>,
) -> impl IntoView {
    let screen =
        Memo::new(move |_| model.with(|v| v.as_ref().map(|v| v.host_screen).unwrap_or_default()));
    let thumbnail = move || model.with(|v| v.as_ref().is_some_and(|v| v.share_device_thumbnail));
    let choice = move |mode: ScreenChoice, icon: Icon, name: &'static str, detail: &'static str| {
        let disabled = move || {
            let info = screen.get();
            info.busy
                || !info.scanned
                || (mode != ScreenChoice::Standard && (info.virtual_size.is_none() || thumbnail()))
                || (mode == ScreenChoice::Private && !info.can_cover)
        };
        view! {
            <button type="button" class="share-choice" aria-pressed=move ||(screen.get().selected==Some(mode)).to_string()
                disabled=disabled on:click=move |_|submit.run(DesktopAction::SetHostScreen{choice:mode})>
                <Glyph icon=icon/><span><strong>{name}</strong><small>{detail}</small></span><i aria-hidden="true"></i>
            </button>
        }
    };
    view! {
        <panels::Modal open=Signal::derive(move ||open.get()) label=t("共享屏幕","Shared screen") close=UnsyncCallback::new(move |()|open.set(false))>
            <div class="screen-sheet">
                <h2>{t("共享屏幕","Shared screen")}</h2>
                <p>{t("选择后自动保存，下次有人连接本机时生效。","Saved on selection. Applies the next time someone connects to this PC.")}</p>
                <div class="share-choices" role="group" aria-label=t("共享方式","Share mode")>
                    {choice(ScreenChoice::Standard, Icon::Monitor,t("常规共享","Standard"),t("共享本机允许查看的显示器。","Share displays approved on this PC."))}
                    {choice(ScreenChoice::Virtual, Icon::Grid,t("虚拟屏","Virtual screen"),t("只共享独立的扩展屏，不传输实体屏画面。","Share only the extended virtual display, not the physical screens."))}
                    {choice(ScreenChoice::Private, Icon::Lock,t("隐私屏","Privacy screen"),t("只共享虚拟屏，并在其他屏幕上显示黑色遮罩。","Share the virtual display and cover the other screens with a black curtain."))}
                </div>
                <div class="screen-readiness" role="status" aria-live="polite">
                    {move ||{
                        let info=screen.get();
                        if info.busy{return t("请先结束当前请求或会话。","End the current request or session first.").to_string();}
                        if !info.scanned{return t("正在检测显示器…","Checking displays…").to_string();}
                        if info.selected.is_none(){return t("无法读取共享设置。请重新选择，未恢复前不会共享。","Cannot read the setting. Select a mode again before sharing.").to_string();}
                        if let Some([width,height])=info.virtual_size{
                            let title=t("已检测到虚拟屏","Virtual screen detected");
                            let tip=if info.can_cover{t("点击遮罩或按 Ctrl + Shift + F11 结束共享。","Click the curtain or press Ctrl + Shift + F11 to end sharing.")}else{t("隐私屏还需要一块可遮挡的屏幕。","Privacy mode needs another screen to cover.")};
                            return format!("{title} · {width} × {height}  ·  {tip}");
                        }
                        t("未找到唯一的独立虚拟屏。请先安装受信任的签名虚拟显示驱动，在 Windows 中只启用一块虚拟屏，选择“扩展”后重新检测。","No unique virtual display. Use a trusted signed display driver, enable one virtual screen in Windows, select Extend and check again.").to_string()
                    }}
                    <Show when=thumbnail>
                        <button class="text-button" type="button" disabled=move ||screen.get().busy on:click=move |_| submit.run(DesktopAction::ShareDeviceThumbnail{enabled:false})>{t("关闭设备缩略图以使用虚拟屏","Turn off device thumbnails to use a virtual screen")}</button>
                    </Show>
                </div>
                <Show when=move ||screen.get().selected==Some(ScreenChoice::Private)>
                    <p>{t("遮罩不锁定本机键鼠，系统弹窗可能出现在最上层。","Local input stays available. System windows may appear above the curtain.")}</p>
                </Show>
                {move || problem.get().map(|e|view!{<p role="alert">{message(e)}</p>})}
                <footer>
                    <button type="button" class="text-button" disabled=move ||screen.get().busy on:click=move |_|submit.run(DesktopAction::OpenDisplaySettings)>{t("显示设置","Display settings")}<Glyph icon=Icon::External/></button>
                    <button type="button" class="secondary" on:click=move |_|submit.run(DesktopAction::InspectHostScreen)>{t("重新检测","Check again")}</button>
                    <button type="button" class="primary" on:click=move |_|open.set(false)>{t("完成","Done")}</button>
                </footer>
            </div>
        </panels::Modal>
    }
}
