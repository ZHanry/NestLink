use super::{
    pages,
    session_history::{ObservedSession, observed_route},
};
use nestlink_app_core::{Action, NativeSessionStatus, OperationResult, RemoteAccess, Snapshot};
use nestlink_desktop_bridge::{
    Bridge,
    connection::{ConnectionError, ConnectionFlow, ConnectionOptions, ReadySession, Stage},
};
use nestlink_protocol::{
    api::{RemotePasswordView, RemoteView},
    files::FILE_SESSION_CAPABILITY,
    permissions::PermissionSet,
};
use nestlink_ui_model::{
    ConnectionPasswordStatus, ConnectionStage, ConnectionView, DeviceConnectionOptions,
    LocalDeviceState, Problem, format_device_code,
};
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
    directory_device_id: Option<String>,
    started: Instant,
    files: bool,
    by_code: bool,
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

    pub(super) fn attached_session(&self, snapshot: &Snapshot) -> Option<ObservedSession<'_>> {
        let connection = self.active.as_ref()?;
        if connection.terminal.is_some() || !connection.process.as_ref()?.attached {
            return None;
        }
        let request_id = connection.flow.request_id()?;
        let route = snapshot
            .native_session
            .data
            .as_ref()
            .filter(|session| {
                session.request_id == request_id && session.status == NativeSessionStatus::Connected
            })
            .and_then(|session| observed_route(session.path));
        Some(ObservedSession {
            request_id,
            device_id: connection.directory_device_id.as_deref(),
            name: (!connection.by_code).then_some(connection.name.as_str()),
            files_only: connection.files,
            route,
        })
    }

    pub(super) fn view(&self, snapshot: &Snapshot) -> Option<ConnectionView> {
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
                    Some(ConnectionError::Operation(_))
                        if connection.by_code && connection.flow.request_id().is_none() =>
                    {
                        ConnectionStage::CodePasswordRejected
                    }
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
            password: self.pending_request(snapshot).map(|request| {
                if snapshot.remote_password_offer.loading.is_some() {
                    ConnectionPasswordStatus::Checking
                } else if password_offer(snapshot, request).is_some() {
                    ConnectionPasswordStatus::Available
                } else {
                    ConnectionPasswordStatus::Unavailable
                }
            }),
            can_retry: self.retry_target().is_some(),
            stage,
        })
    }

    /// The directory device and mode of a failed attempt that may be retried.
    /// Code-and-password attempts are not retried: the password must be
    /// entered again, and a rejected password would only be rejected again.
    pub(super) fn retry_target(&self) -> Option<(String, bool)> {
        let connection = self.active.as_ref()?;
        if connection.by_code || connection.process.is_some() {
            return None;
        }
        let failed = match connection.terminal {
            Some(stage) => stage == ConnectionStage::ViewerFailed,
            None => connection.flow.stage() == Stage::Failed,
        };
        failed
            .then(|| connection.directory_device_id.clone())
            .flatten()
            .map(|id| (id, connection.files))
    }

    fn pending_request<'a>(&self, snapshot: &'a Snapshot) -> Option<&'a RemoteView> {
        let connection = self.active.as_ref()?;
        if connection.terminal.is_some()
            || connection.flow.stage() != Stage::Approval
            || connection.generation != snapshot.generation
        {
            return None;
        }
        let id = connection.flow.request_id()?;
        let local = snapshot.installation.as_ref()?;
        snapshot.selected_request.data.as_deref().filter(|request| {
            request.id == id
                && request.controller_device_id == local.device_id
                && request.status == "pending"
                && request.expires_at_unix_ms > pages::now_ms()
        })
    }

    pub(super) fn load_password(&self, snapshot: &Snapshot) -> Result<Action, Problem> {
        let request = self.pending_request(snapshot).ok_or(Problem::StaleView)?;
        Ok(Action::LoadRemotePasswordOffer {
            request_id: request.id.clone(),
        })
    }

    pub(super) fn use_password(
        &self,
        snapshot: &Snapshot,
        password: nestlink_auth::Secret,
    ) -> Result<Action, Problem> {
        let request = self.pending_request(snapshot).ok_or(Problem::StaleView)?;
        let offer = password_offer(snapshot, request).ok_or(Problem::StaleView)?;
        Ok(Action::AuthorizeRemotePassword {
            request_id: request.id.clone(),
            expected_revision: offer.revision,
            password,
        })
    }

    pub(super) fn connect(
        &mut self,
        bridge: &Bridge,
        snapshot: &Snapshot,
        id: &str,
        files: bool,
        options: DeviceConnectionOptions,
    ) -> Result<(), Problem> {
        let runtime = self.connection_runtime(bridge, snapshot)?;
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
        let flow = ConnectionFlow::start(
            bridge,
            snapshot,
            ConnectionOptions {
                device_id: host.device.id.clone(),
                permissions: permissions(files, options),
                path_mode: options.path.as_str().into(),
                access: if options.use_trust {
                    RemoteAccess::TrustedDevice
                } else {
                    RemoteAccess::LocalApproval
                },
                relay_node_id: None,
            },
        );
        self.active = Some(Connection {
            runtime,
            generation: snapshot.generation,
            name: host.device.name.clone(),
            directory_device_id: Some(host.device.id.clone()),
            started: Instant::now(),
            files,
            by_code: false,
            flow,
            process: None,
            terminal: None,
        });
        Ok(())
    }

    pub(super) fn connect_by_code(
        &mut self,
        bridge: &Bridge,
        snapshot: &Snapshot,
        code: u32,
        files: bool,
        password: nestlink_auth::Secret,
    ) -> Result<(), Problem> {
        let runtime = self.connection_runtime(bridge, snapshot)?;
        if pages::local_device(snapshot).connection_code == Some(code) {
            return Err(Problem::DeviceUnavailable);
        }
        let flow = ConnectionFlow::start_request(
            bridge,
            snapshot,
            Action::RequestRemoteByCode {
                code,
                permissions: permissions(files, DeviceConnectionOptions::default()),
                path_mode: "direct_preferred".into(),
                password,
            },
            None,
        );
        self.active = Some(Connection {
            runtime,
            generation: snapshot.generation,
            name: format_device_code(code),
            directory_device_id: None,
            started: Instant::now(),
            files,
            by_code: true,
            flow,
            process: None,
            terminal: None,
        });
        Ok(())
    }

    fn connection_runtime(&self, bridge: &Bridge, snapshot: &Snapshot) -> Result<String, Problem> {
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
        Ok(runtime)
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

    pub(super) fn update(
        &mut self,
        bridge: &Bridge,
        snapshot: &Snapshot,
        directory: &Path,
    ) -> Option<String> {
        let connection = self.active.as_mut()?;
        if snapshot.generation != connection.generation
            || bridge.runtime_id().as_deref() != Some(connection.runtime.as_str())
        {
            self.active = None;
            return None;
        }
        if connection.terminal.is_some() {
            return None;
        }
        if let Some(process) = &mut connection.process {
            let mut attached = None;
            if process.ready.try_recv() == Ok(true) {
                process.attached = true;
                attached = connection.directory_device_id.clone();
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
            return attached;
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
        None
    }

    pub(super) fn clear(&mut self) {
        self.active = None;
    }
}

fn permissions(files: bool, options: DeviceConnectionOptions) -> Vec<i32> {
    if files {
        let scope = if options.valid() {
            options.files
        } else {
            Default::default()
        };
        PermissionSet {
            file_read: scope.read,
            file_write: scope.write,
            ..PermissionSet::default()
        }
        .wire()
    } else {
        let options = options.desktop;
        PermissionSet {
            view: true,
            input: options.input,
            audio: options.audio,
            file_read: options.file_read,
            file_write: options.file_write,
            clipboard_read: options.clipboard_read,
            clipboard_write: options.clipboard_write,
        }
        .wire()
    }
}

fn password_offer<'a>(
    snapshot: &'a Snapshot,
    request: &RemoteView,
) -> Option<&'a RemotePasswordView> {
    if snapshot.remote_password_offer.loading.is_some()
        || snapshot.remote_password_offer.error.is_some()
    {
        return None;
    }
    let offer = snapshot.remote_password_offer.data.as_deref()?;
    let settings = &offer.settings;
    (offer.request_id == request.id
        && settings.active
        && settings.expires_at_unix_ms > pages::now_ms()
        && request
            .permissions
            .iter()
            .all(|permission| settings.permissions.contains(permission))
        && request
            .paths
            .iter()
            .any(|path| settings.paths.contains(path)))
    .then_some(settings)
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

#[cfg(test)]
mod tests {
    use super::*;
    use nestlink_app_core::RemotePasswordOffer;
    use std::sync::Arc;

    #[test]
    fn saved_desktop_and_file_permissions_produce_separate_wire_scopes() {
        use nestlink_protocol::Permission;
        use nestlink_ui_model::FilePermissions;

        let mut options = DeviceConnectionOptions::default();
        assert_eq!(permissions(false, options), PermissionSet::DESKTOP.wire());
        options.desktop.input = false;
        options.desktop.clipboard_write = false;
        options.desktop.file_read = true;
        options.files = FilePermissions {
            read: false,
            write: true,
        };
        let desktop = permissions(false, options);
        assert!(desktop.contains(&(Permission::View as i32)));
        assert!(desktop.contains(&(Permission::Audio as i32)));
        assert!(desktop.contains(&(Permission::ClipboardRead as i32)));
        assert!(desktop.contains(&(Permission::FileRead as i32)));
        assert!(!desktop.contains(&(Permission::Input as i32)));
        assert!(!desktop.contains(&(Permission::ClipboardWrite as i32)));
        assert!(!desktop.contains(&(Permission::FileWrite as i32)));
        assert_eq!(permissions(true, options), [Permission::FileWrite as i32]);
    }

    #[test]
    fn password_offer_must_cover_the_current_request() {
        let expires = pages::now_ms() + 60_000;
        let mut request = RemoteView {
            id: "current".into(),
            controller_device_id: "this-device".into(),
            host_device_id: "other-device".into(),
            permissions: PermissionSet::DESKTOP.wire(),
            paths: vec![1, 2],
            nonce: String::new(),
            policy_revision: 1,
            expires_at_unix_ms: expires,
            status: "pending".into(),
            lease_sequence: 0,
            connection_generation: 1,
            trust_revision: None,
            password_revision: None,
        };
        let mut snapshot = Snapshot::default();
        snapshot.remote_password_offer.data = Some(Arc::new(RemotePasswordOffer {
            request_id: "current".into(),
            settings: RemotePasswordView {
                revision: 4,
                permissions: request.permissions.clone(),
                paths: vec![2],
                expires_at_unix_ms: expires,
                active: true,
            },
        }));
        assert_eq!(
            password_offer(&snapshot, &request).map(|offer| offer.revision),
            Some(4)
        );
        request.paths = vec![1];
        assert!(password_offer(&snapshot, &request).is_none());
        request.paths = vec![2];
        request.id = "another".into();
        assert!(password_offer(&snapshot, &request).is_none());
    }
}
