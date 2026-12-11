use nestlink_platform_tray::Tray;
use nestlink_ui_model::HostNotice;
use std::{path::Path, sync::Mutex};
use tauri::{
    AppHandle, Emitter, Manager, PhysicalPosition, WebviewUrl, WebviewWindow, WebviewWindowBuilder,
    WindowEvent, webview::NewWindowResponse,
};

const REQUEST: &str = "host-request";
const SESSION: &str = "host-session";
const LABELS: [&str; 2] = [REQUEST, SESSION];
const ASSETS: [&str; 2] = ["host-request.html", "host-session.html"];

pub(super) fn index(label: &str) -> Option<usize> {
    match label {
        REQUEST => Some(0),
        SESSION => Some(1),
        _ => None,
    }
}

pub(super) fn install(app: &AppHandle, state_dir: &Path) -> tauri::Result<()> {
    for (i, label) in LABELS.into_iter().enumerate() {
        let asset = ASSETS[i];
        let (width, height, title) = if i == 0 {
            (392., 318., "NestLink · 远程控制请求")
        } else {
            (600., 64., "NestLink · 远程控制提示")
        };
        let window = WebviewWindowBuilder::new(app, label, WebviewUrl::App(asset.into()))
            .title(title)
            .inner_size(width, height)
            .data_directory(state_dir.join("webview"))
            .decorations(false)
            .resizable(false)
            .always_on_top(true)
            .skip_taskbar(true)
            .focused(false)
            .visible(false)
            .transparent(true)
            .shadow(false)
            .devtools(false)
            .on_navigation(move |url| bundled_host_page(url, asset))
            .on_new_window(|_, _| NewWindowResponse::Deny)
            .build()?;
        window.on_window_event(|event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
            }
        });
    }
    Ok(())
}

fn bundled_host_page(url: &tauri::Url, asset: &str) -> bool {
    url.scheme() == "http"
        && url.host_str() == Some("tauri.localhost")
        && url.port().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && url.path().strip_prefix('/') == Some(asset)
        && url.query().is_none()
        && url.fragment().is_none()
}

#[derive(Default)]
pub(super) struct Popups {
    previous: [Option<HostNotice>; 2],
    /// The request ticket already announced through the notification area.
    announced: Option<u32>,
}

impl Popups {
    pub(super) fn update(
        &mut self,
        app: &AppHandle,
        tray: &Mutex<Option<Tray>>,
        views: [Option<HostNotice>; 2],
    ) {
        for (i, notice) in views.into_iter().enumerate() {
            if notice == self.previous[i] {
                continue;
            }
            let Some(window) = app.get_webview_window(LABELS[i]) else {
                continue;
            };
            if let Some(view) = &notice {
                let fresh = self.previous[i].as_ref().map(ticket) != Some(ticket(view));
                if fresh && self.previous[i].is_none() {
                    place(app, &window, i == 0);
                }
                let shown = window.show().is_ok();
                if i == 0 && self.announced != Some(ticket(view)) {
                    self.announced = Some(ticket(view));
                    if let Ok(tray) = tray.lock()
                        && let Some(tray) = tray.as_ref()
                    {
                        // The request card is the notification. A Windows toast
                        // would open in the same corner at the same moment, so
                        // it is only the fallback when the card cannot appear.
                        if shown {
                            tray.remote_request_attention();
                        } else {
                            tray.remote_request_notification();
                        }
                    }
                }
                if !shown {
                    continue;
                }
            } else if window.hide().is_err() {
                continue;
            }
            let _ = app.emit_to(LABELS[i], "host-notice-changed", ());
            self.previous[i] = notice;
        }
    }
}

fn ticket(notice: &HostNotice) -> u32 {
    match notice {
        HostNotice::Request(view) => view.ticket,
        HostNotice::Session(view) => view.ticket,
    }
}

fn place(app: &AppHandle, window: &WebviewWindow, corner: bool) {
    let monitor = app
        .get_webview_window("main")
        .and_then(|window| window.current_monitor().ok().flatten())
        .or_else(|| window.primary_monitor().ok().flatten());
    let (Some(monitor), Ok(size)) = (monitor, window.outer_size()) else {
        return;
    };
    let area = monitor.work_area();
    let margin = (12.0 * monitor.scale_factor()).round() as i32;
    let dx = area.size.width.saturating_sub(size.width) as i32;
    let dy = area.size.height.saturating_sub(size.height) as i32;
    let x = if corner {
        dx.saturating_sub(margin).max(0)
    } else {
        dx / 2
    };
    let y = if corner {
        dy.saturating_sub(margin).max(0)
    } else {
        margin.min(dy)
    };
    let _ = window.set_position(PhysicalPosition::new(
        area.position.x.saturating_add(x),
        area.position.y.saturating_add(y),
    ));
}
