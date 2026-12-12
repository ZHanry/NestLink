//! Local screen policy is not an IPC or network grant. Do not change it in a
//! session, or expose real monitor identifiers in the webview.
use nestlink_app_core::host_screen::{HostScreen, virtual_display};
use nestlink_ui_model::{HostScreenView, Problem, ScreenChoice};
use std::path::Path;

pub(super) fn view(directory: &Path, scan: bool) -> HostScreenView {
    let selected = HostScreen::read(directory).ok().map(|value| match value {
        HostScreen::Standard => ScreenChoice::Standard,
        HostScreen::Virtual => ScreenChoice::Virtual,
        HostScreen::Private => ScreenChoice::Private,
    });
    let source = if scan { virtual_display().ok() } else { None };
    HostScreenView {
        selected,
        scanned: scan,
        busy: false,
        virtual_size: source.as_ref().map(|s| {
            let layout = s.display().logical;
            [layout.width, layout.height]
        }),
        can_cover: source.is_some_and(|s| s.supports_privacy()),
    }
}

pub(super) fn save(directory: &Path, choice: ScreenChoice, thumbnail: bool) -> Result<(), Problem> {
    if thumbnail && choice != ScreenChoice::Standard {
        return Err(Problem::Busy);
    }
    let mode = match choice {
        ScreenChoice::Standard => HostScreen::Standard,
        ScreenChoice::Virtual => HostScreen::Virtual,
        ScreenChoice::Private => HostScreen::Private,
    };
    mode.save(directory)
        .map_err(|_| Problem::LocalPreferencesUnavailable)
}
