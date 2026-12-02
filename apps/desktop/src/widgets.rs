use eframe::egui;
use nestlink_app_core::{
    Failure, FailureKind, OperationResult, OperationStatus, RemoteEffect, Section,
};
use nestlink_app_ipc::wire::Rejection;
use nestlink_auth::Secret;
use std::ops::Range;
use zeroize::{Zeroize, Zeroizing};

pub use crate::icons::Icon as NavIcon;

/// Give a live section an immutable layout budget. Child text may scroll or
/// clip, but its measured minimum size cannot move neighbouring controls.
pub fn fixed_region<R>(
    ui: &mut egui::Ui,
    id: impl std::hash::Hash,
    size: egui::Vec2,
    contents: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    let rect = egui::Rect::from_min_size(
        ui.available_rect_before_wrap().min,
        size.max(egui::Vec2::ZERO),
    );
    let mut child = ui.new_child(
        egui::UiBuilder::new()
            .id_salt(id)
            .max_rect(rect)
            .layout(egui::Layout::top_down(egui::Align::Min)),
    );
    child.set_clip_rect(rect.intersect(ui.clip_rect()));
    let result = contents(&mut child);
    ui.advance_cursor_after_rect(rect);
    result
}

pub fn nav_button(ui: &mut egui::Ui, icon: NavIcon, text: &str, selected: bool) -> egui::Response {
    let compact = ui.available_width() < 110.;
    let (rect, response) = ui.allocate_exact_size(
        egui::vec2(
            ui.available_width(),
            if ui.ctx().content_rect().height() < 700. {
                32.
            } else {
                42.
            },
        ),
        egui::Sense::click(),
    );
    response.widget_info(|| {
        egui::WidgetInfo::selected(
            egui::WidgetType::SelectableLabel,
            ui.is_enabled(),
            selected,
            text,
        )
    });
    let visuals = ui.style().interact_selectable(&response, selected);
    if selected || response.hovered() || response.has_focus() {
        let fill = if selected {
            ui.visuals().window_fill
        } else {
            visuals.weak_bg_fill
        };
        ui.painter().rect_filled(rect, 8., fill);
    }
    if selected {
        let marker = egui::Rect::from_center_size(
            rect.left_center() + egui::vec2(2., 0.),
            egui::vec2(3., 16.),
        );
        ui.painter()
            .rect_filled(marker, 2., ui.visuals().selection.bg_fill);
    }
    if response.has_focus() {
        ui.painter().rect_stroke(
            rect.shrink(1.),
            7.,
            egui::Stroke::new(1.5, ui.visuals().selection.bg_fill),
            egui::StrokeKind::Inside,
        );
    }
    let color = if selected {
        ui.visuals().hyperlink_color
    } else {
        ui.visuals().weak_text_color()
    };
    crate::icons::paint(
        ui,
        icon,
        if compact {
            rect.center()
        } else {
            rect.left_center() + egui::vec2(23., 0.)
        },
        20.,
        color,
    );
    if !compact {
        ui.painter().with_clip_rect(rect).text(
            rect.left_center() + egui::vec2(44., 0.),
            egui::Align2::LEFT_CENTER,
            text,
            if selected {
                crate::theme::heading_font(13.)
            } else {
                egui::FontId::proportional(13.)
            },
            color,
        );
    }
    response.on_hover_text(text)
}

pub fn primary_button(ui: &mut egui::Ui, text: &str, enabled: bool) -> egui::Response {
    ui.add_enabled(
        enabled,
        egui::Button::new((
            egui::Atom::grow(),
            egui::RichText::new(text).color(ui.visuals().selection.stroke.color),
            egui::Atom::grow(),
        ))
        .fill(ui.visuals().selection.bg_fill)
        .min_size(egui::vec2(ui.available_width(), 42.)),
    )
}

pub fn field(ui: &mut egui::Ui, label: &str, value: &mut String, limit: usize) {
    let label_response = ui.label(label);
    ui.add(
        egui::TextEdit::singleline(value)
            .desired_width(ui.available_width().min(540.))
            .margin(egui::vec2(12., 10.))
            .char_limit(limit),
    )
    .labelled_by(label_response.id);
}
const SECRET_FIELDS: &[&str] = &[
    "password",
    "new-password",
    "account-password",
    "remote-password",
    "remote-password-host",
    "remote-password-host-confirm",
    "remote-password-attempt",
    "space-invitation",
];
pub fn secret_field(
    ui: &mut egui::Ui,
    label: &str,
    value: &mut Zeroizing<String>,
    name: &str,
    generation: u64,
    limit: usize,
) {
    let label_response = ui.label(label);
    let id = egui::Id::new(("secret", generation, name));
    let mut buffer = MaskedSecret::new(value, limit);
    let mut output = egui::TextEdit::singleline(&mut buffer)
        .password(true)
        .id(id)
        .desired_width(ui.available_width().min(540.))
        .margin(egui::vec2(12., 10.))
        .char_limit(limit)
        .show(ui);
    // egui's normal TextEdit undoer copies TextBuffer::as_str even for password
    // fields. Our buffer exposes only masks, and undo cannot replace the secret.
    egui::Response::clone(&output.response).labelled_by(label_response.id);
    output.state.clear_undoer();
    output.state.store(ui.ctx(), id);
}
struct MaskedSecret<'a> {
    secret: &'a mut Zeroizing<String>,
    mask: String,
    bytes: usize,
}
impl<'a> MaskedSecret<'a> {
    fn new(secret: &'a mut Zeroizing<String>, bytes: usize) -> Self {
        Self {
            mask: "*".repeat(secret.chars().count()),
            secret,
            bytes,
        }
    }
    fn byte_at(&self, index: usize) -> usize {
        self.secret
            .char_indices()
            .nth(index)
            .map_or(self.secret.len(), |(byte, _)| byte)
    }
    fn replace_range(&mut self, range: Range<usize>, text: &str) {
        let mut next = Zeroizing::new(String::with_capacity(self.bytes));
        next.push_str(&self.secret[..range.start]);
        next.push_str(text);
        next.push_str(&self.secret[range.end..]);
        std::mem::swap(self.secret, &mut next);
        self.mask = "*".repeat(self.secret.chars().count());
    }
}
impl egui::TextBuffer for MaskedSecret<'_> {
    fn is_mutable(&self) -> bool {
        true
    }
    fn as_str(&self) -> &str {
        &self.mask
    }
    fn insert_text(&mut self, text: &str, char_index: usize) -> usize {
        let available = self.bytes.saturating_sub(self.secret.len());
        let end = text
            .char_indices()
            .find_map(|(byte, ch)| (byte + ch.len_utf8() > available).then_some(byte))
            .unwrap_or(text.len());
        let text = &text[..end];
        let byte = self.byte_at(char_index);
        self.replace_range(byte..byte, text);
        text.chars().count()
    }
    fn delete_char_range(&mut self, range: Range<usize>) {
        if range.start <= range.end {
            let start = self.byte_at(range.start);
            let end = self.byte_at(range.end);
            self.replace_range(start..end, "");
        }
    }
    fn clear(&mut self) {
        self.secret.zeroize();
        self.mask.clear();
    }
    // Undo text is deliberately a mask. It cannot reconstruct a password.
    fn replace_with(&mut self, _text: &str) {}
    fn type_id(&self) -> std::any::TypeId {
        std::any::TypeId::of::<MaskedSecret<'static>>()
    }
}
pub fn clear_secret_widgets(context: &egui::Context, generation: u64) {
    context.data_mut(|data| {
        for name in SECRET_FIELDS {
            data.remove::<egui::text_edit::TextEditState>(egui::Id::new((
                "secret", generation, *name,
            )));
        }
    });
}
pub fn take_secret(value: &mut Zeroizing<String>) -> Secret {
    Secret::from_text(std::mem::take(&mut **value))
}
pub fn failure(error: &Failure, english: bool) -> String {
    if let Some(code) = error.code {
        let message = match code {
            nestlink_protocol::ErrorCode::SetupBudgetExhausted => Some((
                "授权剩余时间不足以完成连接准备，请重新申请访问。",
                "Too little authorization time remains to prepare the connection. Request access again.",
            )),
            nestlink_protocol::ErrorCode::CodecUnsupported => Some((
                "两端没有共同且可用的视频编码，请检查客户端版本和媒体后端。",
                "The endpoints have no common available video codec. Check client versions and media backends.",
            )),
            nestlink_protocol::ErrorCode::DirectUnavailable => Some((
                "直连未成功。跨网络连接请让管理员启用服务器转发，并为双方设备和本次授权允许中继。",
                "Direct connection failed. For cross-network access, enable server forwarding and allow relay for both devices and this session.",
            )),
            nestlink_protocol::ErrorCode::RelayUnavailable => Some((
                "中继连接未成功。请检查服务器转发策略、HTTPS 反向代理的 WebSocket 转发和中继服务可达性。",
                "Relay connection failed. Check server forwarding policy, WebSocket support on the HTTPS proxy, and relay reachability.",
            )),
            _ => None,
        };
        if let Some((zh, en)) = message {
            return if english { en } else { zh }.into();
        }
    }
    let (zh, en) = match error.kind {
        FailureKind::IceConnection => (
            "未能建立浏览器远控连接。请检查部署的 STUN 服务和 UDP 可达性；复杂网络需启用并配置 TURN 中继，再重新连接。",
            "The browser remote connection could not be established. Check deployment STUN and UDP reachability; restrictive networks need an authorized TURN relay. Then reconnect.",
        ),
        FailureKind::Transport => (
            "网络请求失败，请刷新查看状态。",
            "The network request failed; refresh to check its state.",
        ),
        FailureKind::Timeout => (
            "请求超时，请刷新查看状态。",
            "The request timed out; refresh to check its state.",
        ),
        FailureKind::Rejected => (
            "服务器拒绝了操作。请检查权限、密码或当前版本。",
            "The server rejected the operation. Check permissions, credentials or the current revision.",
        ),
        FailureKind::SignInRequired => (
            "登录已失效，请重新登录。",
            "Sign in again; the session is no longer valid.",
        ),
        FailureKind::Trust => (
            "服务器身份核验失败，请向管理员核对地址和公钥。",
            "Server identity verification failed. Check the origin and key with your administrator.",
        ),
        FailureKind::Invalid => ("输入无效。", "The input is invalid."),
        FailureKind::Capacity => (
            "操作已达到容量上限，请稍后重试。",
            "The operation budget is full. Try again later.",
        ),
        FailureKind::NativeSessionUnavailable => (
            "没有可用的会话连接路径。请确认双方客户端与服务器均已升级，并检查网络和中继授权。",
            "No usable session path is available. Update both clients and the server, then check networking and relay authorization.",
        ),
        FailureKind::NativeSessionCancelled => (
            "原生会话连接已取消。",
            "The native session connection was cancelled.",
        ),
        FailureKind::NetworkChanged => (
            "网络已变化，原生会话已停止。",
            "The network changed and the native session stopped.",
        ),
        FailureKind::PermitExpired => ("会话许可已到期。", "The session permit expired."),
        FailureKind::LocalIdentityRequired => (
            "此操作需要本机安装身份。",
            "This operation requires a local installation identity.",
        ),
        FailureKind::CoreStopped => ("本用户内核已停止。", "The user core has stopped."),
        FailureKind::StaleGeneration | FailureKind::Superseded => (
            "账号或服务器已变化，此旧操作已失效。",
            "The account or server changed; this old operation is no longer valid.",
        ),
    };
    let mut message = if english { en } else { zh }.to_owned();
    if let Some(status) = error.status {
        message.push_str(&format!(" (HTTP {status})"));
    }
    message
}
pub fn rejection(reason: Rejection, english: bool) -> &'static str {
    let pair = match reason {
        Rejection::StaleGeneration => (
            "操作未送出：账号或服务器已变化，请查看当前页面后重试。",
            "Not sent: the account or server changed. Review the current page first.",
        ),
        Rejection::Capacity => (
            "操作未送出：正在处理的请求过多。",
            "Not sent: too many requests are pending.",
        ),
        Rejection::Invalid => ("操作未送出：输入无效。", "Not sent: invalid input."),
        Rejection::Stopped => ("内核已停止。", "The core has stopped."),
        Rejection::UnknownOperation => (
            "此连接已无法读取该操作。请刷新实际状态。",
            "This connection cannot retrieve the operation. Refresh its actual state.",
        ),
    };
    if english { pair.1 } else { pair.0 }
}
pub fn operation_message(result: &OperationResult, english: bool) -> String {
    let pair = match result.status {
        OperationStatus::Succeeded => ("操作完成。", "Operation completed."),
        OperationStatus::Cancelled => ("操作已取消。", "Operation cancelled."),
        OperationStatus::Superseded => (
            "账号或服务器已变化，旧操作已结束。",
            "The account or server changed; the old operation ended.",
        ),
        OperationStatus::Failed => ("操作失败。", "Operation failed."),
        _ => ("操作正在处理中。", "Operation is pending."),
    };
    let mut message = if english { pair.1 } else { pair.0 }.to_owned();
    if let Some(failure) = &result.failure {
        message.push(' ');
        message.push_str(&self::failure(failure, english));
    }
    if result.status != OperationStatus::Succeeded {
        match result.remote_effect {
            RemoteEffect::Committed => message.push_str(if english {
                " The server committed the change; refresh its state."
            } else {
                " 服务器已提交变更，请刷新查看。"
            }),
            RemoteEffect::Unknown => message.push_str(if english {
                " The server result is unknown. Refresh before repeating a write."
            } else {
                " 服务器结果尚不确定。重复写入前请先刷新。"
            }),
            RemoteEffect::None => {}
        }
    }
    message
}
pub fn section<T>(ui: &mut egui::Ui, section: &Section<T>, english: bool) {
    ui.allocate_ui_with_layout(
        egui::vec2(ui.available_width(), 28.),
        egui::Layout::left_to_right(egui::Align::Center),
        |ui| {
            // allocate_ui's requested size is a budget, not a reserved minimum.
            // Keep refresh polling from inserting/removing an entire control row.
            ui.set_min_height(28.);
            if section.loading.is_some() {
                ui.add(egui::Spinner::new().size(18.));
                ui.label(if english {
                    "Loading…"
                } else {
                    "正在加载…"
                });
            }
        },
    );
    if let Some(error) = &section.error {
        ui.colored_label(ui.visuals().error_fg_color, failure(error, english));
    }
    if section.data.is_none() && section.loading.is_none() && section.error.is_none() {
        ui.label(if english {
            "Load this page to see actual records."
        } else {
            "请加载页面以查看实际记录。"
        });
    }
}
pub fn permissions(values: &[i32], english: bool) -> String {
    values
        .iter()
        .map(|value| match (value, english) {
            (1, false) => "画面",
            (1, true) => "View",
            (2, false) => "输入",
            (2, true) => "Input",
            (3, false) => "音频",
            (3, true) => "Audio",
            (4, false) => "读取文件",
            (4, true) => "Read files",
            (5, false) => "写入文件",
            (5, true) => "Write files",
            (6, false) => "读取剪贴板",
            (6, true) => "Read clipboard",
            (7, false) => "写入剪贴板",
            (7, true) => "Write clipboard",
            _ => "?",
        })
        .collect::<Vec<_>>()
        .join(" · ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::TextBuffer;
    #[test]
    fn masked_buffer_exposes_only_masked_text_and_ignores_undo_replacements() {
        let mut secret = Zeroizing::new("中文🔐".to_owned());
        let mut buffer = MaskedSecret::new(&mut secret, 32);
        assert_eq!(buffer.as_str(), "***");
        assert_eq!(buffer.insert_text("pass", 2), 4);
        assert_eq!(buffer.as_str(), "*******");
        buffer.delete_char_range(1..3);
        assert_eq!(&**buffer.secret, "中ass🔐");
        buffer.replace_with("*****");
        assert_eq!(&**buffer.secret, "中ass🔐");
        buffer.clear();
        assert!(buffer.secret.is_empty());
        assert!(buffer.as_str().is_empty());
    }
    #[test]
    fn password_limits_count_utf8_bytes_and_keep_char_boundaries() {
        let mut secret = Zeroizing::new(String::new());
        let mut buffer = MaskedSecret::new(&mut secret, 8);
        assert_eq!(buffer.insert_text("中文🔐", 0), 2);
        assert_eq!(&**buffer.secret, "中文");
        assert_eq!(buffer.insert_text("🔐", 2), 0);
        assert_eq!(buffer.insert_text("ab", 2), 2);
        assert_eq!(&**buffer.secret, "中文ab");
        buffer.delete_char_range(0..1);
        assert_eq!(&**buffer.secret, "文ab");
    }
    #[test]
    fn real_egui_password_edit_masks_accessibility_and_clears_undo_history() -> std::io::Result<()>
    {
        let context = egui::Context::default();
        context.enable_accesskit();
        crate::theme::fonts(&context)?;
        let id = egui::Id::new(("secret", 9_u64, "password"));
        let mut value = Zeroizing::new(String::new());
        context.memory_mut(|memory| memory.request_focus(id));
        let output = context.run_ui(
            egui::RawInput {
                events: vec![egui::Event::Text("中文-test-secret".into())],
                ..Default::default()
            },
            |parent| {
                egui::CentralPanel::default().show_inside(parent, |ui| {
                    secret_field(ui, "Password", &mut value, "password", 9, 1024);
                });
            },
        );
        assert_eq!(&**value, "中文-test-secret");
        let Some(accessible) = output.platform_output.accesskit_update else {
            panic!("accessibility tree was not produced")
        };
        let values: Vec<_> = accessible
            .nodes
            .iter()
            .filter_map(|(_, node)| node.value())
            .collect();
        assert!(
            !values.is_empty(),
            "password edit has no accessible value to inspect"
        );
        assert!(
            values
                .iter()
                .all(|value| !value.contains("中文-test-secret"))
        );
        assert!(
            values
                .iter()
                .any(|value| !value.is_empty() && value.chars().all(|character| character == '•')),
            "the accessible password value should contain only password mask characters"
        );
        if let Some(state) = egui::text_edit::TextEditState::load(&context, id) {
            assert!(
                !state
                    .undoer()
                    .has_undo(&(egui::text::CCursorRange::default(), String::new()))
            );
        } else {
            panic!("password widget state was not stored");
        }
        clear_secret_widgets(&context, 9);
        assert!(egui::text_edit::TextEditState::load(&context, id).is_none());
        Ok(())
    }
}

/// White or deep-purple surface shared by pages and forms.
pub fn surface(ui: &egui::Ui) -> egui::Frame {
    egui::Frame::new()
        .fill(ui.visuals().window_fill)
        .stroke(ui.visuals().widgets.noninteractive.bg_stroke)
        .corner_radius(ui.visuals().widgets.noninteractive.corner_radius)
        .inner_margin(20)
}
pub fn modal_frame(context: &egui::Context) -> egui::Frame {
    egui::Frame::popup(&context.global_style())
        .inner_margin(24)
        .corner_radius(17)
}
/// Match the prototype title row and dismiss through the caller's cancel path.
pub fn modal_heading(ui: &mut egui::Ui, title: &str, english: bool) -> bool {
    let close = ui
        .horizontal_top(|ui| {
            let width = (ui.available_width() - 48.).max(100.);
            ui.allocate_ui_with_layout(
                egui::vec2(width, 32.),
                egui::Layout::top_down(egui::Align::Min),
                |ui| {
                    ui.add(
                        egui::Label::new(
                            egui::RichText::new(title).font(crate::theme::heading_font(20.)),
                        )
                        .wrap(),
                    );
                },
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Min), |ui| {
                crate::icons::tool_button(
                    ui,
                    NavIcon::Close,
                    if english {
                        "Close dialog"
                    } else {
                        "关闭弹窗"
                    },
                )
            })
            .inner
        })
        .inner;
    if close.clicked() {
        ui.close();
    }
    ui.add_space(8.);
    close.clicked()
}
/// Dialog actions keep the prototype's compact widths and right alignment.
pub fn dialog_actions(
    ui: &mut egui::Ui,
    cancel: &str,
    confirm: &str,
    enabled: bool,
) -> (bool, bool) {
    ui.add_space(12.);
    ui.separator();
    ui.add_space(6.);
    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
        let confirm_clicked = ui
            .add_enabled(
                enabled,
                egui::Button::new(
                    egui::RichText::new(confirm).color(ui.visuals().selection.stroke.color),
                )
                .fill(ui.visuals().selection.bg_fill)
                .min_size(egui::vec2(104., 34.)),
            )
            .clicked();
        let cancel_clicked = ui
            .add(egui::Button::new(cancel).min_size(egui::vec2(64., 34.)))
            .clicked();
        (cancel_clicked, confirm_clicked)
    })
    .inner
}
pub fn capability_option(
    ui: &mut egui::Ui,
    icon: NavIcon,
    label: &str,
    selected: bool,
    caption: &str,
) -> egui::Response {
    let (rect, response) =
        ui.allocate_exact_size(egui::vec2(ui.available_width(), 48.), egui::Sense::click());
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::WidgetType::Checkbox, ui.is_enabled(), selected, label)
    });
    let border = if response.has_focus() {
        egui::Stroke::new(1.5, ui.visuals().hyperlink_color)
    } else {
        egui::Stroke::NONE
    };
    let fill = if selected {
        ui.visuals().selection.bg_fill.gamma_multiply(0.08)
    } else if response.hovered() {
        ui.visuals().widgets.hovered.weak_bg_fill
    } else {
        egui::Color32::TRANSPARENT
    };
    ui.painter()
        .rect(rect, 6., fill, border, egui::StrokeKind::Inside);
    crate::icons::paint(
        ui,
        icon,
        rect.left_center() + egui::vec2(20., 0.),
        18.,
        if selected {
            ui.visuals().hyperlink_color
        } else {
            ui.visuals().weak_text_color()
        },
    );
    let text_rect = egui::Rect::from_min_max(
        rect.min + egui::vec2(36., 3.),
        rect.max - egui::vec2(26., 3.),
    );
    let painter = ui.painter().with_clip_rect(text_rect);
    painter.text(
        text_rect.left_center() - egui::vec2(0., 8.),
        egui::Align2::LEFT_CENTER,
        label,
        crate::theme::heading_font(14.),
        ui.visuals().text_color(),
    );
    painter.text(
        text_rect.left_center() + egui::vec2(0., 9.),
        egui::Align2::LEFT_CENTER,
        caption,
        egui::FontId::proportional(12.),
        ui.visuals().weak_text_color(),
    );
    let center = rect.right_center() - egui::vec2(14., 0.);
    let check = egui::Rect::from_center_size(center, egui::vec2(15., 15.));
    if selected {
        ui.painter()
            .rect_filled(check, 4., ui.visuals().selection.bg_fill);
        let ink = egui::Stroke::new(1.4, ui.visuals().selection.stroke.color);
        ui.painter().line_segment(
            [center + egui::vec2(-3.5, 0.), center + egui::vec2(-1., 2.5)],
            ink,
        );
        ui.painter().line_segment(
            [
                center + egui::vec2(-1., 2.5),
                center + egui::vec2(3.5, -2.5),
            ],
            ink,
        );
    } else {
        ui.painter().rect_stroke(
            check,
            4.,
            egui::Stroke::new(1., ui.visuals().weak_text_color()),
            egui::StrokeKind::Inside,
        );
    }
    response.on_hover_text(format!("{label} · {caption}"))
}
pub fn theme_choice(
    ui: &mut egui::Ui,
    tokens: &crate::theme::Tokens,
    label: &str,
    mode: usize,
    selected: bool,
) -> egui::Response {
    let (rect, response) = ui.allocate_exact_size(egui::vec2(138., 116.), egui::Sense::click());
    response.widget_info(|| {
        egui::WidgetInfo::selected(
            egui::WidgetType::SelectableLabel,
            ui.is_enabled(),
            selected,
            label,
        )
    });
    let border = if selected || response.has_focus() {
        egui::Stroke::new(2., ui.visuals().hyperlink_color)
    } else {
        ui.visuals().widgets.noninteractive.bg_stroke
    };
    ui.painter().rect(
        rect,
        9.,
        ui.visuals().window_fill,
        border,
        egui::StrokeKind::Inside,
    );
    let preview = egui::Rect::from_min_max(
        rect.min + egui::vec2(5., 5.),
        rect.max - egui::vec2(5., 34.),
    );
    let palette = if mode == 1 {
        &tokens.dark
    } else {
        &tokens.light
    };
    ui.painter()
        .rect_filled(preview, 6., crate::theme::color(&palette.canvas));
    if mode == 2 {
        ui.painter().rect_filled(
            egui::Rect::from_min_max(preview.center_top(), preview.right_bottom()),
            0.,
            crate::theme::color(&tokens.dark.canvas),
        );
    }
    ui.painter().rect_filled(
        egui::Rect::from_min_size(preview.min, egui::vec2(34., preview.height())),
        5.,
        crate::theme::color(&palette.rail),
    );
    ui.painter().rect_filled(
        egui::Rect::from_min_size(preview.min + egui::vec2(45., 15.), egui::vec2(62., 44.)),
        4.,
        crate::theme::color(&palette.surface),
    );
    ui.painter().text(
        rect.left_bottom() + egui::vec2(12., -15.),
        egui::Align2::LEFT_CENTER,
        label,
        egui::FontId::proportional(12.),
        ui.visuals().text_color(),
    );
    if selected {
        ui.painter().circle_filled(
            rect.right_bottom() + egui::vec2(-16., -15.),
            4.,
            ui.visuals().hyperlink_color,
        );
    }
    response
}

pub fn toggle(ui: &mut egui::Ui, value: &mut bool, label: &str) -> egui::Response {
    let (rect, mut response) = ui.allocate_exact_size(egui::vec2(34., 20.), egui::Sense::click());
    if response.clicked() {
        *value = !*value;
        response.mark_changed();
    }
    response.widget_info(|| {
        egui::WidgetInfo::selected(egui::WidgetType::Checkbox, ui.is_enabled(), *value, label)
    });
    let fill = ui
        .visuals()
        .selection
        .bg_fill
        .gamma_multiply(if *value { 1. } else { 0.28 });
    ui.painter().rect_filled(rect, 10., fill);
    ui.painter().circle_filled(
        egui::pos2(
            if *value {
                rect.right() - 10.
            } else {
                rect.left() + 10.
            },
            rect.center().y,
        ),
        7.,
        egui::Color32::WHITE,
    );
    if response.has_focus() {
        ui.painter().rect_stroke(
            rect.expand(3.),
            12.,
            egui::Stroke::new(1., ui.visuals().hyperlink_color),
            egui::StrokeKind::Outside,
        );
    }
    response.on_hover_text(label)
}
pub fn page_heading(ui: &mut egui::Ui, title: &str, description: &str) {
    if ui.ctx().content_rect().height() < 700. {
        ui.label(egui::RichText::new(title).font(crate::theme::heading_font(22.)));
        ui.add_space(6.);
        return;
    }
    let title_size = egui::TextStyle::Heading.resolve(ui.style()).size;
    ui.label(egui::RichText::new(title).font(crate::theme::heading_font(title_size)));
    ui.label(
        egui::RichText::new(description)
            .size(12.)
            .color(ui.visuals().weak_text_color()),
    );
    ui.add_space(18.);
}
pub fn page_header<R>(
    ui: &mut egui::Ui,
    title: &str,
    description: &str,
    actions_width: f32,
    actions: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    ui.horizontal_top(|ui| {
        let heading_width = (ui.available_width() - actions_width - 12.).max(160.);
        ui.allocate_ui_with_layout(
            egui::vec2(heading_width, 1.),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                ui.set_min_width(heading_width);
                page_heading(ui, title, description);
            },
        );
        ui.allocate_ui_with_layout(
            egui::vec2(actions_width, 40.),
            egui::Layout::right_to_left(egui::Align::Center),
            actions,
        )
        .inner
    })
    .inner
}

pub fn action_button(ui: &mut egui::Ui, text: &str, enabled: bool) -> egui::Response {
    ui.add_enabled(
        enabled,
        egui::Button::new(egui::RichText::new(text).color(ui.visuals().selection.stroke.color))
            .fill(ui.visuals().selection.bg_fill)
            .min_size(egui::vec2(96., 34.)),
    )
}
pub fn settings_row<R>(
    ui: &mut egui::Ui,
    title: &str,
    description: &str,
    actions_width: f32,
    actions: impl FnOnce(&mut egui::Ui) -> R,
) -> R {
    ui.horizontal(|ui| {
        let text_width = (ui.available_width() - actions_width - 12.).max(140.);
        ui.allocate_ui_with_layout(
            egui::vec2(text_width, 60.),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                ui.set_min_size(egui::vec2(text_width, 60.));
                ui.spacing_mut().item_spacing.y = 5.;
                ui.strong(title);
                ui.small(description);
            },
        );
        ui.allocate_ui_with_layout(
            egui::vec2(actions_width, 60.),
            egui::Layout::right_to_left(egui::Align::Center),
            actions,
        )
        .inner
    })
    .inner
}
pub fn notice(ui: &mut egui::Ui, text: &str) {
    egui::Frame::new()
        .fill(ui.visuals().selection.bg_fill.gamma_multiply(0.08))
        .stroke(egui::Stroke::new(
            1.,
            ui.visuals().selection.bg_fill.gamma_multiply(0.2),
        ))
        .corner_radius(8)
        .inner_margin(14)
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.label(
                egui::RichText::new(text)
                    .small()
                    .color(ui.visuals().hyperlink_color),
            );
        });
}
pub fn tab(ui: &mut egui::Ui, selected: bool, text: &str) -> egui::Response {
    let color = if selected {
        ui.visuals().hyperlink_color
    } else {
        ui.visuals().weak_text_color()
    };
    let label = if selected {
        egui::RichText::new(text).font(crate::theme::heading_font(13.))
    } else {
        egui::RichText::new(text)
    };
    let response = ui.add(
        egui::Button::new(label.color(color))
            .selected(selected)
            .frame(false)
            .min_size(egui::vec2(76., 34.)),
    );
    if selected {
        let indicator = egui::Rect::from_center_size(
            response.rect.center_bottom() - egui::vec2(0., 2.),
            egui::vec2(22., 3.),
        );
        ui.painter()
            .rect_filled(indicator, 2., ui.visuals().hyperlink_color);
    }
    response
}

/// A measured value from a live snapshot, with a separate descriptive label.
pub fn metric(ui: &mut egui::Ui, title: &str, value: &str, caption: &str) {
    surface(ui).show(ui, |ui| {
        ui.set_min_width(ui.available_width());
        ui.small(title);
        ui.add_space(10.);
        ui.add(egui::Label::new(egui::RichText::new(value).size(23.).strong()).truncate())
            .on_hover_text(value);
        ui.add_space(6.);
        ui.small(caption);
    });
}

/// UTC civil time without adding another runtime dependency.
pub fn utc_time(seconds: u64) -> String {
    if seconds > 253_402_300_799 {
        return "—".into();
    }
    let days = (seconds / 86400) as i64 + 719468;
    let era = days / 146097;
    let doe = days - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    let time = seconds % 86400;
    format!(
        "{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}",
        time / 3600,
        time / 60 % 60,
        time % 60
    )
}

#[cfg(test)]
mod utc_tests {
    use super::egui;

    #[test]
    fn modal_close_dismisses_without_submitting_in_both_themes_and_window_sizes() {
        for size in [egui::vec2(760., 560.), egui::vec2(1440., 960.)] {
            for dark in [false, true] {
                let context = egui::Context::default();
                crate::theme::fonts(&context)
                    .unwrap_or_else(|error| panic!("system UI fonts: {error}"));
                let tokens =
                    crate::theme::tokens().unwrap_or_else(|error| panic!("UI tokens: {error}"));
                crate::theme::apply(&context, &tokens, dark);
                let mut close_position = egui::Pos2::ZERO;
                let mut submitted = false;
                let mut closed = false;
                for frame in 0..6 {
                    let events = match frame {
                        3 => vec![
                            egui::Event::PointerMoved(close_position),
                            egui::Event::PointerButton {
                                pos: close_position,
                                button: egui::PointerButton::Primary,
                                pressed: true,
                                modifiers: egui::Modifiers::NONE,
                            },
                        ],
                        4 => vec![egui::Event::PointerButton {
                            pos: close_position,
                            button: egui::PointerButton::Primary,
                            pressed: false,
                            modifiers: egui::Modifiers::NONE,
                        }],
                        _ => vec![],
                    };
                    let _ = context.run_ui(
                        egui::RawInput {
                            screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                            time: Some(frame as f64 / 10.),
                            events,
                            ..Default::default()
                        },
                        |_| {
                            let response = egui::Modal::new(egui::Id::new("close-regression"))
                                .frame(super::modal_frame(&context))
                                .show(&context, |ui| {
                                    ui.set_width(440.);
                                    close_position = egui::pos2(
                                        ui.available_rect_before_wrap().right() - 17.,
                                        ui.cursor().min.y + 14.,
                                    );
                                    super::modal_heading(
                                        ui,
                                        "创建空间 / Create a network space",
                                        false,
                                    );
                                    ui.label("Unsaved form draft");
                                    let (_, save) =
                                        super::dialog_actions(ui, "Cancel", "Save", true);
                                    submitted |= save;
                                });
                            closed |= response.should_close();
                            assert!(
                                response.response.rect.height() < 240.,
                                "The title action must not consume the modal viewport"
                            );
                            assert!(response.response.rect.contains(close_position));
                        },
                    );
                }
                assert!(closed, "The visible close control must dismiss the modal");
                assert!(!submitted, "Closing must never submit the form");
            }
        }
    }

    #[test]
    fn page_and_settings_actions_do_not_consume_the_scroll_viewport() {
        for size in [egui::vec2(760., 560.), egui::vec2(1440., 960.)] {
            let context = egui::Context::default();
            crate::theme::fonts(&context)
                .unwrap_or_else(|error| panic!("system UI fonts: {error}"));
            for _ in 0..3 {
                let _ = context.run_ui(
                    egui::RawInput {
                        screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                        ..Default::default()
                    },
                    |ui| {
                        egui::ScrollArea::vertical().show(ui, |ui| {
                            let top = ui.cursor().min.y;
                            let right = ui.available_rect_before_wrap().right();
                            let action = super::page_header(
                                ui,
                                "Page title",
                                "Page description",
                                90.,
                                |ui| ui.button("Refresh"),
                            );
                            assert!(action.rect.bottom() < top + 80.);
                            assert!((right - action.rect.right()).abs() < 30.);
                            assert!(ui.cursor().min.y < top + 120.);
                            let top = ui.cursor().min.y;
                            let action = super::settings_row(
                                ui,
                                "Setting title",
                                "Setting description",
                                90.,
                                |ui| ui.button("Edit"),
                            );
                            assert!(action.rect.bottom() < top + 80.);
                            assert!((right - action.rect.right()).abs() < 30.);
                            assert!(ui.cursor().min.y < top + 100.);
                        });
                    },
                );
            }
        }
    }

    #[test]
    fn audit_times_cover_epoch_leap_day_and_out_of_range_values() {
        assert_eq!(super::utc_time(0), "1970-01-01 00:00:00");
        assert_eq!(super::utc_time(951_827_696), "2000-02-29 12:34:56");
        assert_eq!(super::utc_time(253_402_300_799), "9999-12-31 23:59:59");
        assert_eq!(super::utc_time(u64::MAX), "—");
    }
}
