use clap::Parser;
use nestlink_app_core::{Action, ApprovedServer, Authentication, OperationStatus, Page, Snapshot};
use nestlink_app_ipc::wire::Command;
use nestlink_desktop_bridge::{Bridge, Notice};
use nestlink_local_ipc::maintenance::{self, DesktopInstance, DesktopLease, InstallationStartup};
use nestlink_ui_model::{DesktopAction, Device, Problem, SessionStatus, Workspace};
use std::{
    io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::Duration,
};
use tauri::{Emitter, Manager, WebviewWindowBuilder, webview::NewWindowResponse};

#[derive(Parser)]
#[command(name = "nestlink-shell", version)]
struct Args {
    /// Use an explicit private NestLink state directory.
    #[arg(long)]
    state_dir: Option<PathBuf>,
}

struct Desktop {
    directory: PathBuf,
    bridge: Bridge,
    disconnected: bool,
    pending: Option<u64>,
    seen_devices: Option<(u64, u64)>,
    problem: Option<Problem>,
}

impl Desktop {
    fn new(directory: PathBuf) -> Self {
        let bridge = Bridge::start(directory.clone(), Arc::new(|| {}));
        Self {
            directory,
            bridge,
            disconnected: false,
            pending: None,
            seen_devices: None,
            problem: None,
        }
    }

    fn state(&self, snapshot: &Snapshot) -> SessionStatus {
        if self.disconnected {
            return SessionStatus::Unavailable;
        }
        if self.bridge.runtime_id().is_none() {
            return SessionStatus::Connecting;
        }
        match snapshot.authentication {
            Authentication::SignedIn if snapshot.principal.is_some() => SessionStatus::SignedIn,
            Authentication::SigningIn => SessionStatus::SigningIn,
            Authentication::VerifyingServer => SessionStatus::VerifyingServer,
            _ if snapshot
                .server
                .as_ref()
                .is_some_and(|server| server.verified_health.is_some()) =>
            {
                SessionStatus::SignInRequired
            }
            _ => SessionStatus::ChooseServer,
        }
    }

    fn view(&self) -> Workspace {
        let snapshot = self.bridge.snapshot();
        let status = self.state(&snapshot);
        let signed_in = status == SessionStatus::SignedIn;
        let account = snapshot.principal.as_ref().filter(|_| signed_in);
        let local = snapshot.installation.as_ref().filter(|_| signed_in);
        let mut devices: Vec<_> = snapshot
            .devices
            .data
            .as_deref()
            .into_iter()
            .flatten()
            .filter(|view| {
                signed_in
                    && !view.revoked
                    && Some(view.device.id.as_str()) != local.map(|local| local.device_id.as_str())
            })
            .filter(|view| {
                view.device
                    .capabilities
                    .iter()
                    .any(|capability| capability == "host")
            })
            .map(|view| Device {
                id: view.device.id.clone(),
                name: view.device.name.clone(),
                platform: view.device.platform.clone(),
                online: view.online,
                last_seen_unix_ms: view.last_seen_unix_ms,
            })
            .collect();
        devices.sort_by(|left, right| {
            right
                .online
                .cmp(&left.online)
                .then_with(|| left.name.cmp(&right.name))
                .then_with(|| left.id.cmp(&right.id))
        });
        let problem = self.problem.or_else(|| {
            if snapshot
                .server
                .as_ref()
                .is_some_and(|server| server.error.is_some())
            {
                Some(Problem::ServerNotVerified)
            } else if snapshot.authentication_error.is_some()
                && status == SessionStatus::SignInRequired
            {
                Some(Problem::SignInRejected)
            } else if signed_in && snapshot.devices.error.is_some() {
                Some(Problem::DevicesUnavailable)
            } else {
                None
            }
        });
        Workspace {
            generation: snapshot.generation,
            status,
            origin: snapshot.server.as_ref().map(|server| server.origin.clone()),
            account_name: account.map(|account| account.name.clone()),
            local_id: local.map(|local| local.device_id.clone()),
            devices,
            reading_devices: signed_in && snapshot.devices.loading.is_some(),
            problem,
        }
    }

    fn submit(&mut self, expected_generation: u64, action: DesktopAction) -> Result<(), Problem> {
        let snapshot = self.bridge.snapshot();
        let status = self.state(&snapshot);
        if expected_generation != snapshot.generation {
            return Err(Problem::StaleView);
        }
        if matches!(&action, DesktopAction::Reconnect) && status == SessionStatus::Unavailable {
            *self = Self::new(self.directory.clone());
            return Ok(());
        }
        if matches!(
            status,
            SessionStatus::Connecting | SessionStatus::Unavailable
        ) {
            return Err(Problem::DaemonUnavailable);
        }
        if self.pending.is_some() && !matches!(&action, DesktopAction::SignOut) {
            return Err(Problem::Busy);
        }
        let command = match action {
            DesktopAction::ChooseServer { origin }
                if status == SessionStatus::ChooseServer
                    || status == SessionStatus::SignInRequired =>
            {
                Command::Connect {
                    server: ApprovedServer::from_origin(server_origin(&origin)?, false),
                }
            }
            DesktopAction::SignIn {
                username,
                mut password,
                remember,
            } if status == SessionStatus::SignInRequired => {
                let username = username.trim();
                if username.is_empty()
                    || username.len() > 128
                    || password.is_empty()
                    || password.len() > 1024
                {
                    return Err(Problem::SignInRejected);
                }
                let preference = if remember {
                    b"true".as_slice()
                } else {
                    b"false".as_slice()
                };
                nestlink_platform_security::replace_private_metadata(
                    &self.directory.join("remember-login.json"),
                    preference,
                )
                .map_err(|_| Problem::LocalPreferencesUnavailable)?;
                Command::Submit {
                    action: Action::SignIn {
                        username: username.to_owned(),
                        password: nestlink_auth::Secret::from_text(std::mem::take(&mut *password)),
                        factor: None,
                    },
                }
            }
            DesktopAction::SignOut if status == SessionStatus::SignedIn => Command::Logout,
            DesktopAction::RefreshDevices if status == SessionStatus::SignedIn => Command::Submit {
                action: Action::Load {
                    page: Page::Devices,
                },
            },
            _ => return Err(Problem::PleaseSignIn),
        };
        self.pending = Some(
            self.bridge
                .submit_tracked(snapshot.generation, command)
                .ok_or(Problem::DaemonUnavailable)?,
        );
        self.problem = None;
        Ok(())
    }

    fn update(&mut self) {
        for notice in self.bridge.drain() {
            match notice {
                Notice::Connected => self.disconnected = false,
                Notice::Disconnected => {
                    self.disconnected = true;
                    self.pending = None;
                    self.seen_devices = None;
                    self.problem = Some(Problem::DaemonUnavailable);
                }
                Notice::Completed {
                    submission_id: Some(id),
                    result,
                    ..
                } if self.pending == Some(id) => {
                    self.pending = None;
                    if result.status != OperationStatus::Succeeded {
                        self.problem = Some(Problem::OperationFailed);
                    }
                }
                Notice::Rejected {
                    submission_id: Some(id),
                    ..
                } if self.pending == Some(id) => {
                    self.pending = None;
                    self.problem = Some(Problem::OperationFailed);
                }
                _ => {}
            }
        }
        let snapshot = self.bridge.snapshot();
        if self.state(&snapshot) != SessionStatus::SignedIn {
            self.seen_devices = None;
            return;
        }
        let stamp = (
            snapshot.generation,
            snapshot.management_updates.devices_changed,
        );
        if self.seen_devices != Some(stamp)
            && snapshot.devices.loading.is_none()
            && self.pending.is_none()
            && self.bridge.submit(
                snapshot.generation,
                Command::Submit {
                    action: Action::Load {
                        page: Page::Devices,
                    },
                },
            )
        {
            self.seen_devices = Some(stamp);
        }
    }
}

fn server_origin(value: &str) -> Result<String, Problem> {
    let url = tauri::Url::parse(value.trim()).map_err(|_| Problem::InvalidOrigin)?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || url.path() != "/"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(Problem::InvalidOrigin);
    }
    Ok(url.origin().ascii_serialization())
}

fn bundled_page(url: &tauri::Url) -> bool {
    url.scheme() == "http"
        && url.host_str() == Some("tauri.localhost")
        && url.port().is_none()
        && url.username().is_empty()
        && url.password().is_none()
        && matches!(url.path(), "/" | "/index.html")
        && url.query().is_none()
}

#[tauri::command]
fn snapshot(state: tauri::State<'_, Mutex<Desktop>>) -> Result<Workspace, Problem> {
    Ok(state.lock().map_err(|_| Problem::DaemonUnavailable)?.view())
}

#[tauri::command]
fn submit(
    state: tauri::State<'_, Mutex<Desktop>>,
    generation: u64,
    action: DesktopAction,
) -> Result<(), Problem> {
    state
        .lock()
        .map_err(|_| Problem::DaemonUnavailable)?
        .submit(generation, action)
}

async fn publish_updates(app: tauri::AppHandle, directory: PathBuf) {
    let mut ticks = tokio::time::interval(Duration::from_millis(100));
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last = None;
    let mut maintenance_ticks = 0;
    loop {
        ticks.tick().await;
        let view = {
            let state = app.state::<Mutex<Desktop>>();
            let Ok(mut desktop) = state.lock() else {
                return;
            };
            desktop.update();
            desktop.view()
        };
        if last.as_ref() != Some(&view) {
            let _ = app.emit_to("main", "snapshot-changed", ());
            last = Some(view);
        }
        maintenance_ticks += 1;
        if maintenance_ticks == 5 {
            maintenance_ticks = 0;
            if maintenance::requested(&directory).unwrap_or(true) {
                app.exit(0);
                return;
            }
            if DesktopInstance::take_activation(&directory)
                && let Some(window) = app.get_webview_window("main")
            {
                let _ = window.unminimize();
                let _ = window.show();
                let _ = window.set_focus();
            }
        }
    }
}

fn installation(
    path: &Path,
) -> Result<(PathBuf, DesktopLease, Option<DesktopInstance>), Box<dyn std::error::Error>> {
    if !path.is_absolute() {
        return Err(io::Error::other("state-dir must be absolute").into());
    }
    let startup = InstallationStartup::acquire(&std::env::current_exe()?)?;
    let directory = startup.state_directory(path)?;
    let lease = DesktopLease::acquire(&directory)?;
    drop(startup);
    let instance = DesktopInstance::acquire_or_activate(&directory)?;
    Ok((directory, lease, instance))
}

pub(super) fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args = Args::parse();
    let path = match args.state_dir {
        Some(path) => path,
        None => nestlink_desktop_bridge::default_state_directory()?,
    };
    let (directory, _lease, instance) = installation(&path)?;
    let Some(_instance) = instance else {
        return Ok(());
    };
    tauri::Builder::default()
        .manage(Mutex::new(Desktop::new(directory.clone())))
        .setup(move |app| {
            let window = app
                .config()
                .app
                .windows
                .first()
                .ok_or_else(|| io::Error::other("workspace window configuration missing"))?;
            WebviewWindowBuilder::from_config(app, window)?
                .data_directory(directory.join("webview"))
                .on_navigation(bundled_page)
                .on_new_window(|_, _| NewWindowResponse::Deny)
                .build()?;
            tauri::async_runtime::spawn(publish_updates(app.handle().clone(), directory));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![snapshot, submit])
        .run(tauri::generate_context!())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Problem, bundled_page, server_origin};

    #[test]
    fn shell_opens_only_the_packaged_workspace() {
        for url in [
            "http://tauri.localhost/",
            "http://tauri.localhost/index.html",
        ] {
            assert!(tauri::Url::parse(url).is_ok_and(|url| bundled_page(&url)));
        }
        for url in [
            "https://nestlink.example/",
            "http://tauri.localhost.example/",
            "http://tauri.localhost:8080/",
            "http://tauri.localhost/other.html",
            "http://tauri.localhost/?target=https://nestlink.example",
        ] {
            assert!(!tauri::Url::parse(url).is_ok_and(|url| bundled_page(&url)));
        }
    }

    #[test]
    fn user_server_selection_accepts_only_https_origins() {
        assert_eq!(
            server_origin(" https://nestlink.example:8443/ "),
            Ok("https://nestlink.example:8443".into())
        );
        for url in [
            "http://localhost/",
            "https://nestlink.example/path",
            "https://name:nothing@nestlink.example/",
            "https://nestlink.example/?query",
            "https://nestlink.example/#anchor",
        ] {
            assert_eq!(server_origin(url), Err(Problem::InvalidOrigin));
        }
    }
}
