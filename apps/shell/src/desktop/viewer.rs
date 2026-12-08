use super::pages;
use nestlink_app_core::{NativeSessionStatus, OperationResult, RemoteAccess, Snapshot};
use nestlink_desktop_bridge::{
    Bridge,
    connection::{ConnectionError, ConnectionFlow, ConnectionOptions, ReadySession, Stage},
};
use nestlink_protocol::{files::FILE_SESSION_CAPABILITY, permissions::PermissionSet};
use nestlink_ui_model::{ConnectionStage, ConnectionView, LocalDeviceState, Problem};
use std::{
    io::{self, BufRead, BufReader, Read},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver},
    time::{Duration, Instant},
};

pub(super) struct Viewer {
    executable: Option<PathBuf>,
    active: Option<Connection>,
}

struct Connection {
    runtime: String,
    generation: u64,
    name: String,
    started: Instant,
    files: bool,
    flow: ConnectionFlow,
    process: Option<ViewerProcess>,
    terminal: Option<ConnectionStage>,
}

struct ViewerProcess {
    child: Child,
    ready: Receiver<bool>,
    attached: bool,
    deadline: Instant,
}

impl Viewer {
    pub(super) fn new() -> Self {
        Self {
            executable: std::env::current_exe()
                .ok()
                .map(|path| path.with_file_name("nestlink-viewer.exe"))
                .filter(|path| path.is_file()),
            active: None,
        }
    }

    pub(super) fn available(&self) -> bool {
        self.executable.is_some()
    }

    pub(super) fn view(&self) -> Option<ConnectionView> {
        let connection = self.active.as_ref()?;
        let stage = if let Some(terminal) = connection.terminal {
            terminal
        } else if let Some(process) = &connection.process {
            if process.attached {
                ConnectionStage::InViewer
            } else {
                ConnectionStage::OpeningViewer
            }
        } else {
            match connection.flow.stage() {
                Stage::Requesting => ConnectionStage::Requesting,
                Stage::Approval => ConnectionStage::Approval,
                Stage::Permit | Stage::Connecting | Stage::Connected => ConnectionStage::Connecting,
                Stage::Ended => ConnectionStage::Finished,
                Stage::Failed => match connection.flow.error() {
                    Some(ConnectionError::AccessEnded) => ConnectionStage::AccessEnded,
                    Some(ConnectionError::TimedOut) => ConnectionStage::TimedOut,
                    _ => ConnectionStage::Failed,
                },
            }
        };
        Some(ConnectionView {
            device_name: connection.name.clone(),
            elapsed_seconds: if matches!(
                stage,
                ConnectionStage::Requesting
                    | ConnectionStage::Approval
                    | ConnectionStage::Connecting
                    | ConnectionStage::OpeningViewer
            ) {
                connection.started.elapsed().as_secs()
            } else {
                0
            },
            files: connection.files,
            can_cancel: connection.process.is_none()
                && connection.flow.is_busy()
                && connection.flow.request_id().is_some(),
            stage,
        })
    }

    pub(super) fn connect(
        &mut self,
        bridge: &Bridge,
        snapshot: &Snapshot,
        id: &str,
        files: bool,
    ) -> Result<(), Problem> {
        if self.active.is_some()
            || snapshot.native_session.loading.is_some()
            || snapshot
                .native_session
                .data
                .as_ref()
                .is_some_and(|session| {
                    matches!(
                        session.status,
                        NativeSessionStatus::Establishing
                            | NativeSessionStatus::Connected
                            | NativeSessionStatus::Stopping
                    )
                })
        {
            return Err(Problem::Busy);
        }
        if self.executable.as_ref().is_none_or(|path| !path.is_file()) {
            return Err(Problem::ViewerUnavailable);
        }
        let runtime = bridge.runtime_id().ok_or(Problem::DaemonUnavailable)?;
        if pages::local_device(snapshot).state != LocalDeviceState::Registered {
            return Err(Problem::RegisterDeviceFirst);
        }
        let local = snapshot
            .installation
            .as_ref()
            .ok_or(Problem::RegisterDeviceFirst)?;
        let host = snapshot
            .devices
            .data
            .as_deref()
            .and_then(|devices| {
                devices.iter().find(|host| {
                    host.device.id == id
                        && host.device.id != local.device_id
                        && host.online
                        && !host.revoked
                        && host
                            .device
                            .capabilities
                            .iter()
                            .any(|capability| capability == "host")
                        && (!files
                            || host
                                .device
                                .capabilities
                                .iter()
                                .any(|capability| capability == FILE_SESSION_CAPABILITY))
                })
            })
            .ok_or(Problem::DeviceUnavailable)?;
        let permissions = if files {
            PermissionSet {
                file_read: true,
                ..PermissionSet::default()
            }
        } else {
            PermissionSet::DESKTOP
        };
        let flow = ConnectionFlow::start(
            bridge,
            snapshot,
            ConnectionOptions {
                device_id: host.device.id.clone(),
                permissions: permissions.wire(),
                path_mode: "direct_preferred".into(),
                access: RemoteAccess::LocalApproval,
                relay_node_id: None,
            },
        );
        self.active = Some(Connection {
            runtime,
            generation: snapshot.generation,
            name: host.device.name.clone(),
            started: Instant::now(),
            files,
            flow,
            process: None,
            terminal: None,
        });
        Ok(())
    }

    pub(super) fn dismiss(&mut self, bridge: &Bridge, snapshot: &Snapshot) -> Result<(), Problem> {
        if let Some(connection) = &self.active
            && connection.terminal.is_none()
        {
            if connection.process.is_some() {
                return Err(Problem::Busy);
            }
            if (connection.flow.is_busy() || connection.flow.stage() == Stage::Connected)
                && !connection.flow.cancel(bridge, snapshot)
            {
                return Err(Problem::Busy);
            }
        }
        self.active = None;
        Ok(())
    }

    pub(super) fn completed(&mut self, id: u64, result: &OperationResult) {
        if let Some(connection) = &mut self.active
            && connection.generation == result.generation
        {
            connection.flow.complete(id, result);
        }
    }

    pub(super) fn rejected(&mut self, id: u64) {
        if let Some(connection) = &mut self.active {
            connection.flow.reject(id, None);
        }
    }

    pub(super) fn update(&mut self, bridge: &Bridge, snapshot: &Snapshot, directory: &Path) {
        let Some(connection) = &mut self.active else {
            return;
        };
        if snapshot.generation != connection.generation
            || bridge.runtime_id().as_deref() != Some(connection.runtime.as_str())
        {
            self.active = None;
            return;
        }
        if connection.terminal.is_some() {
            return;
        }
        if let Some(process) = &mut connection.process {
            if process.ready.try_recv() == Ok(true) {
                process.attached = true;
            }
            match process.child.try_wait() {
                Ok(Some(status)) if status.success() => {
                    self.active = None;
                }
                Ok(Some(_)) | Err(_) => {
                    connection.flow.cancel(bridge, snapshot);
                    connection.terminal = Some(ConnectionStage::ViewerFailed);
                }
                Ok(None) if !process.attached && Instant::now() >= process.deadline => {
                    let _ = process.child.kill();
                    let _ = process.child.try_wait();
                    connection.flow.cancel(bridge, snapshot);
                    connection.terminal = Some(ConnectionStage::ViewerFailed);
                }
                Ok(None) => {}
            }
            return;
        }
        if let Some(ready) = connection.flow.advance(bridge, snapshot) {
            let process = self.executable.as_deref().and_then(|executable| {
                launch(
                    executable,
                    directory,
                    &ready,
                    connection.generation,
                    &connection.runtime,
                )
                .ok()
            });
            if process.is_none() {
                connection.flow.cancel(bridge, snapshot);
                connection.terminal = Some(ConnectionStage::ViewerFailed);
            }
            connection.process = process;
        }
    }

    pub(super) fn clear(&mut self) {
        self.active = None;
    }
}

fn launch(
    executable: &Path,
    state: &Path,
    session: &ReadySession,
    generation: u64,
    runtime: &str,
) -> io::Result<ViewerProcess> {
    let mut child = Command::new(executable)
        .arg("--state-dir")
        .arg(state)
        .arg("--session")
        .arg(&session.request_id)
        .arg("--connection-generation")
        .arg(session.connection_generation.to_string())
        .arg("--ui-generation")
        .arg(generation.to_string())
        .arg("--runtime")
        .arg(runtime)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("viewer ready pipe unavailable"))?;
    let (sender, ready) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("nestlink-viewer-ready".into())
        .spawn(move || {
            let mut line = String::new();
            let valid = BufReader::new(stdout.take(7)).read_line(&mut line).is_ok()
                && matches!(line.as_str(), "ready\n" | "ready\r\n");
            let _ = sender.send(valid);
        })?;
    Ok(ViewerProcess {
        child,
        ready,
        attached: false,
        deadline: Instant::now() + Duration::from_secs(12),
    })
}
