use nestlink_platform_tray::{Action, DeviceShortcut, Icon, Labels, Tray};
use std::{
    io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use tauri::{Manager, WindowEvent};
use winreg::{
    RegKey,
    enums::{HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE},
};

const AUTOSTART_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const AUTOSTART_NAME: &str = "NestLink";

pub(super) fn open_downloads() -> io::Result<()> {
    open_browser("https://github.com/ZHanry/NestLink/releases")
}

pub(super) fn open_browser(url: &str) -> io::Result<()> {
    let windows = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| io::Error::other("Windows directory unavailable"))?;
    std::process::Command::new(windows.join("explorer.exe"))
        .arg(url)
        .spawn()?;
    Ok(())
}

// The OS owns authentication and the entire RDP session. Only an explicit
// private IPv4 literal is accepted, never a URL, executable, file or credential.
fn private_target(address: &str) -> io::Result<std::net::Ipv4Addr> {
    address
        .trim()
        .parse::<std::net::Ipv4Addr>()
        .ok()
        .filter(std::net::Ipv4Addr::is_private)
        .ok_or_else(|| io::Error::other("A private IPv4 address is required"))
}

pub(super) fn open_desktop(address: &str, full_screen: bool) -> io::Result<()> {
    let target = private_target(address)?;
    let root = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .filter(|root| root.is_absolute())
        .ok_or_else(|| io::Error::other("Windows directory unavailable"))?;
    let mut remote = std::process::Command::new(root.join("System32").join("mstsc.exe"));
    remote.arg(format!("/v:{target}")).arg("/prompt");
    if full_screen {
        remote.arg("/f");
    }
    remote.spawn()?;
    Ok(())
}

#[test]
fn rdp_handoff_accepts_only_explicit_private_addresses() {
    assert!(private_target("10.1.2.3").is_ok());
    for value in [
        "",
        "127.0.0.1",
        "1.2.3.4",
        "10.1.2.3 /admin",
        "192.168.0.1:3389",
        "host.example",
        "file.rdp",
    ] {
        assert!(private_target(value).is_err());
    }
}

pub(super) struct Autostart {
    directory: PathBuf,
    value: Option<bool>,
}

impl Autostart {
    pub(super) fn read(directory: PathBuf) -> Self {
        let value = Self::registered().ok().map(|value| value.is_some());
        Self { directory, value }
    }

    pub(super) fn enabled(&self) -> Option<bool> {
        self.value
    }

    pub(super) fn set(&mut self, enabled: bool) -> io::Result<()> {
        let registry = RegKey::predef(HKEY_CURRENT_USER);
        if enabled {
            let (key, _) = registry.create_subkey_with_flags(AUTOSTART_KEY, KEY_SET_VALUE)?;
            key.set_value(
                AUTOSTART_NAME,
                &autostart_command(&std::env::current_exe()?, &self.directory)?,
            )?;
        } else if let Ok(key) = registry.open_subkey_with_flags(AUTOSTART_KEY, KEY_SET_VALUE) {
            match key.delete_value(AUTOSTART_NAME) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
                _ => {}
            }
        }
        self.value = Some(Self::registered()?.is_some());
        if self.value != Some(enabled) {
            return Err(io::Error::other("NestLink startup setting did not change"));
        }
        Ok(())
    }

    fn registered() -> io::Result<Option<String>> {
        let registry = RegKey::predef(HKEY_CURRENT_USER);
        let value = registry
            .open_subkey_with_flags(AUTOSTART_KEY, KEY_QUERY_VALUE)
            .and_then(|key| key.get_value(AUTOSTART_NAME));
        match value {
            Ok(value) => Ok(Some(value)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(error),
        }
    }
}

fn autostart_command(executable: &Path, directory: &Path) -> io::Result<String> {
    let invalid = || io::Error::other("invalid Windows startup path");
    let executable = executable
        .to_str()
        .filter(|path| !path.contains('"'))
        .ok_or_else(invalid)?;
    let directory = directory
        .to_str()
        .filter(|path| !path.contains('"'))
        .ok_or_else(invalid)?;
    Ok(format!(
        "\"{executable}\" --state-dir \"{directory}\" --background"
    ))
}

pub(super) fn restore(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

pub(super) fn install_tray(
    app: &tauri::AppHandle,
    window: &tauri::WebviewWindow,
    close_requested: Arc<AtomicBool>,
) -> Arc<Mutex<Option<Tray>>> {
    let tray = app.default_window_icon().and_then(|image| {
        Tray::create(
            Icon {
                width: image.width(),
                height: image.height(),
                rgba: image.rgba().to_vec(),
            },
            Labels {
                open: "打开 NestLink".into(),
                exit: "退出 NestLink".into(),
            },
            Arc::new(|| {}),
        )
        .ok()
    });
    let tray = Arc::new(Mutex::new(tray));
    let close_tray = tray.clone();
    let close_window = window.clone();
    window.on_window_event(move |event| {
        if let WindowEvent::CloseRequested { api, .. } = event {
            api.prevent_close();
            if !available(&close_tray) || close_window.hide().is_err() {
                close_requested.store(true, Ordering::Release);
            }
        }
    });
    tray
}

pub(super) fn available(tray: &Mutex<Option<Tray>>) -> bool {
    tray.lock()
        .is_ok_and(|tray| tray.as_ref().is_some_and(Tray::available))
}

#[derive(Default)]
pub(super) struct TrayResult {
    pub(super) requested_exit: bool,
    pub(super) copy_failed: bool,
    pub(super) allow_remote_control: Option<bool>,
}

pub(super) fn process_tray(
    app: &tauri::AppHandle,
    tray: &Mutex<Option<Tray>>,
    device_code: Option<u32>,
    generation: u64,
    remote_control_paused: bool,
) -> TrayResult {
    let actions: Vec<_> = tray
        .lock()
        .ok()
        .and_then(|tray| {
            tray.as_ref().map(|tray| {
                tray.set_device_shortcut(device_code.map(|code| DeviceShortcut {
                    code,
                    label: "复制设备识别码",
                    generation,
                    remote_control_paused,
                }));
                tray.actions().collect()
            })
        })
        .unwrap_or_default();
    let mut result = TrayResult::default();
    for action in actions {
        match action {
            Action::Open => restore(app),
            Action::Exit => result.requested_exit = true,
            Action::CopyDeviceCode(code) if device_code == Some(code) => {
                let copied = tray.lock().is_ok_and(|tray| {
                    tray.as_ref()
                        .is_some_and(|tray| tray.copy_device_shortcut(code).is_ok())
                });
                if !copied {
                    result.copy_failed = true;
                    restore(app);
                }
            }
            Action::CopyDeviceCode(_) => (),
            Action::AllowRemoteControl {
                generation: clicked,
                enabled,
            } if clicked == generation && device_code.is_some() => {
                result.allow_remote_control = Some(enabled);
            }
            Action::AllowRemoteControl { .. } => (),
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn startup_quotes_paths_with_spaces() -> io::Result<()> {
        let executable = Path::new(r"C:\Program Files\NestLink\nestlink-shell.exe");
        let directory = Path::new(r"C:\Users\Test User\AppData\Local\NestLink");
        assert_eq!(
            autostart_command(executable, directory)?,
            r#""C:\Program Files\NestLink\nestlink-shell.exe" --state-dir "C:\Users\Test User\AppData\Local\NestLink" --background"#,
        );
        assert!(autostart_command(Path::new("x\" --state-dir ignored"), directory).is_err());
        Ok(())
    }
}
