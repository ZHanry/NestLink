//! The command strip lives outside the remote image; its controls never map to remote input.
use crate::{
    DesktopApp,
    icons::{self, Icon},
    theme,
};
use eframe::egui::{self, Align2, Color32, FontId, Rect, Vec2, vec2};

pub(super) const HEIGHT: f32 = 36.;
pub(super) struct Bar<'a> {
    pub name: &'a str,
    pub network: &'a str,
    pub fullscreen: bool,
    pub online: bool,
    pub input_ready: bool,
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Tool {
    Control,
    Dialog(usize),
    Fullscreen,
    Disconnect,
}

fn button(ui: &mut egui::Ui, rect: Rect, label: &str, enabled: bool) -> egui::Response {
    let response = ui.interact(
        rect,
        ui.id().with(label),
        if enabled {
            egui::Sense::click()
        } else {
            egui::Sense::hover()
        },
    );
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, enabled, label));
    if response.has_focus() {
        ui.painter().rect_stroke(
            rect,
            6,
            egui::Stroke::new(1.5, ui.visuals().hyperlink_color),
            egui::StrokeKind::Inside,
        );
    }
    response
}

impl DesktopApp {
    pub(super) fn draw_bar(&self, ui: &mut egui::Ui, bar: &Bar<'_>) -> Option<Tool> {
        let width = ui.available_width();
        let (bounds, _) = ui.allocate_exact_size(vec2(width, HEIGHT), egui::Sense::hover());
        let palette = if self.dark {
            &self.tokens.dark
        } else {
            &self.tokens.light
        };
        let ink = theme::color(&palette.text);
        let muted = theme::color(&palette.muted);
        let accent = theme::color(&palette.primary_text);
        let danger = theme::color(&palette.danger);
        let enabled = self.remote_window_cleanup.is_none();
        let mut action = None;
        let controls = [
            (
                Tool::Control,
                Icon::Cursor,
                if self.native_control_enabled {
                    self.t("控制中", "Active")
                } else {
                    self.t("控制", "Control")
                },
                if self.native_control_enabled {
                    self.t("停止控制", "Stop control")
                } else {
                    self.t("启用键鼠控制", "Enable keyboard and mouse")
                },
            ),
            (
                Tool::Dialog(3),
                Icon::Monitor,
                self.t("显示器", "Screen"),
                self.t("选择显示器", "Choose display"),
            ),
            (
                Tool::Dialog(6),
                Icon::Quality,
                self.t("画质", "Quality"),
                self.t("画质", "Quality"),
            ),
            (
                Tool::Dialog(4),
                Icon::Keyboard,
                self.t("快捷键", "Keys"),
                self.t("键盘快捷键", "Keyboard shortcuts"),
            ),
            (
                Tool::Dialog(2),
                Icon::Clipboard,
                self.t("剪贴板", "Clipboard"),
                self.t("会话剪贴板", "Session clipboard"),
            ),
            (
                Tool::Dialog(1),
                Icon::Files,
                self.t("文件", "Files"),
                self.t("会话文件", "Session files"),
            ),
            (
                Tool::Dialog(0),
                Icon::Settings,
                self.t("设置", "Settings"),
                self.t("会话设置", "Session settings"),
            ),
            (
                Tool::Fullscreen,
                Icon::Fullscreen,
                if bar.fullscreen {
                    self.t("退出全屏", "Exit full")
                } else {
                    self.t("全屏", "Full screen")
                },
                if bar.fullscreen {
                    self.t("退出全屏 (Esc)", "Exit fullscreen (Esc)")
                } else {
                    self.t("全屏 (F11)", "Fullscreen (F11)")
                },
            ),
        ];
        let end_width = if self.english { 98. } else { 64. };
        let end = Rect::from_center_size(
            bounds.right_center() - vec2(end_width / 2. + 10., 0.),
            vec2(end_width, 27.),
        );
        // Keep actions in a single row. Give up captions before sacrificing hit targets.
        let font = FontId::proportional(12.);
        let painter = ui.painter().clone();
        let measure = |s: &str| {
            painter
                .layout_no_wrap(s.to_owned(), font.clone(), ink)
                .size()
                .x
                .ceil()
        };
        let caption_widths = controls.map(|(_, _, caption, _)| 37. + measure(caption));
        let space = end.left() - bounds.left() - 20.;
        let captions = caption_widths.iter().sum::<f32>() + 210. <= space;
        let widths = if captions {
            caption_widths
        } else {
            [((space - 144.) / 8.).clamp(27., 40.); 8]
        };
        let start = end.left() - 16. - widths.iter().sum::<f32>();
        let identity = Rect::from_min_max(
            bounds.min + vec2(6., 4.),
            egui::pos2(start - 6., bounds.bottom() - 4.),
        );
        let details = self.t("连接详情", "Connection details");
        let response = button(ui, identity, details, enabled);
        let painter = ui.painter().clone();
        let logo = identity.left_center() + vec2(15., 0.);
        let origin = logo + vec2(17., 0.);
        let network = if measure(bar.network) + 164. <= identity.width() {
            bar.network
        } else {
            bar.network.split('·').next().unwrap_or_default().trim()
        };
        let name_width = (identity.right() - origin.x - 28. - measure(network)).max(0.);
        let mut job = egui::text::LayoutJob::simple_singleline(
            bar.name.to_owned(),
            theme::heading_font(13.),
            ink,
        );
        job.wrap = egui::text::TextWrapping::truncate_at_width(name_width);
        let name = painter.layout_job(job);
        let point = origin + vec2(name.size().x + 14., 0.);
        if response.hovered() {
            painter.rect_filled(identity, 6, accent.gamma_multiply(0.08));
        }
        icons::brand(ui, Rect::from_center_size(logo, Vec2::splat(20.)));
        let text = painter.with_clip_rect(identity);
        text.galley(origin - vec2(0., name.size().y / 2.), name, ink);
        let status = if bar.online {
            Color32::from_rgb(29, 172, 116)
        } else {
            muted
        };
        text.circle_filled(point, 3., status);
        text.text(
            point + vec2(8., 0.),
            Align2::LEFT_CENTER,
            network,
            font.clone(),
            muted,
        );
        if response
            .on_hover_text(format!("{} · {}\n{details}", bar.name, bar.network))
            .clicked()
            && enabled
        {
            action = Some(Tool::Dialog(7));
        }
        for x in [start - 4., end.left() - 9.] {
            let at = egui::pos2(x, bounds.center().y);
            ui.painter().line_segment(
                [at - vec2(0., 9.), at + vec2(0., 9.)],
                egui::Stroke::new(1., theme::color(&palette.border)),
            );
        }
        let mut x = start;
        for ((tool, icon, caption, tip), cell) in controls.into_iter().zip(widths) {
            let center = egui::pos2(x + cell / 2., bounds.center().y);
            x += cell;
            let rect = Rect::from_center_size(center, vec2(cell - 2., 28.));
            let available = enabled
                && (tool != Tool::Control || bar.input_ready || self.native_control_enabled);
            let selected = match tool {
                Tool::Control => self.native_control_enabled,
                Tool::Dialog(id) => {
                    self.remote_tools_open && self.workspace.remote_session_tool == id
                }
                _ => false,
            };
            let response = button(ui, rect, tip, available);
            let highlighted =
                selected || (available && (response.hovered() || response.has_focus()));
            let color = if highlighted {
                accent
            } else if available {
                ink
            } else {
                muted
            };
            if highlighted {
                ui.painter()
                    .rect_filled(rect, 6, accent.gamma_multiply(0.10));
            }
            if captions {
                icons::paint(ui, icon, rect.left_center() + vec2(15., 0.), 16., color);
                ui.painter().text(
                    rect.left_center() + vec2(28., 0.),
                    Align2::LEFT_CENTER,
                    caption,
                    font.clone(),
                    color,
                );
            } else {
                icons::paint(ui, icon, center, 16., color);
            }
            let hint = if !available && tool == Tool::Control {
                self.t(
                    "需要键鼠权限和就绪的远程画面",
                    "Requires keyboard and mouse access and live video",
                )
            } else {
                tip
            };
            if response.on_hover_text(hint).clicked() && available {
                action = Some(tool);
            }
        }
        let disconnect = self.t("断开", "Disconnect");
        let response = button(ui, end, disconnect, enabled);
        ui.painter().rect_filled(
            end,
            6,
            danger.gamma_multiply(if response.hovered() { 0.18 } else { 0.09 }),
        );
        icons::paint(
            ui,
            Icon::Power,
            end.left_center() + vec2(14., 0.),
            15.,
            danger,
        );
        ui.painter().text(
            end.center() + vec2(10., 0.),
            Align2::CENTER_CENTER,
            disconnect,
            font,
            danger,
        );
        if response.clicked() && enabled {
            action = Some(Tool::Disconnect);
        }
        action
    }
}
