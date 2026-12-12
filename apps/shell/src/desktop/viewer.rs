use super::{
    pages,
    session_history::{ObservedSession, observed_route},
};
use nestlink_app_core::{
    Action, Authentication, NativeSessionStatus, OperationResult, RemoteAccess, Snapshot,
};
use nestlink_desktop_bridge::{
    Bridge,
    connection::{ConnectionError, ConnectionFlow, ConnectionOptions, ReadySession, Stage},
};
use nestlink_protocol::{
    api::CodeAccessKind, files::FILE_SESSION_CAPABILITY, permissions::PermissionSet,
};
use nestlink_ui_model::{
    ConnectionPath, ConnectionStage, ConnectionView, DeviceConnectionOptions, LocalDeviceState,
    Problem, format_device_code,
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
    // Never retain a credential. Every fresh connection starts with trust only.
    code: Option<(u32, CodeStep)>,
    options: DeviceConnectionOptions,
    restart_deadline: Option<Instant>,
    flow: ConnectionFlow,
    process: Option<ViewerProcess>,
    terminal: Option<ConnectionStage>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CodeStep {
    Trust,
    Password,
    Confirm,
}

impl CodeStep {
    fn after_failure(self, status: Option<u16>) -> Option<ConnectionStage> {
        match (self, status) {
            (Self::Trust, Some(403)) => Some(ConnectionStage::PasswordRequired),
            (Self::Password, Some(401 | 403)) => Some(ConnectionStage::CodePasswordRejected),
            _ => None,
        }
    }
}

enum CodeCredential {
    Password(nestlink_auth::Secret),
    Signed(CodeAccessKind),
}

struct ViewerProcess {
    child: Child,
    ready: Receiver<bool>,
    switch: Receiver<bool>,
    attached: bool,
    deadline: Instant,
}

impl Connection {
    fn password_stage(&self) -> Option<ConnectionStage> {
        let (_, step) = self.code?;
        let ConnectionError::Operation(result) = self.flow.error()? else {
            return None;
        };
        if self.flow.request_id().is_some()
            || result.kind != nestlink_app_core::OperationKind::RequestRemote
        {
            return None;
        }
        step.after_failure(result.failure.as_ref()?.status)
    }

    fn route_failed(&self) -> bool {
        self.terminal.is_none() && (self.flow.route_failed() || self.relay_request_denied())
    }

    fn relay_request_denied(&self) -> bool {
        self.code.is_none()
            && self.options.path == ConnectionPath::RelayOnly
            && matches!(self.flow.error(), Some(ConnectionError::Operation(result))
                if result.kind == nestlink_app_core::OperationKind::RequestRemote
                    && result.failure.as_ref().is_some_and(|f| f.status == Some(403)))
    }

    fn can_switch(&self) -> bool {
        self.process.is_none()
            && self.terminal.is_none()
            && (self.flow.request_id().is_some() || self.relay_request_denied())
            && (self.flow.is_busy() || self.flow.stage() == Stage::Connected || self.route_failed())
    }

    fn can_retry(&self) -> bool {
        self.process.is_none()
            && (self.terminal == Some(ConnectionStage::ViewerFailed)
                || (self.terminal.is_none()
                    && self.flow.stage() == Stage::Failed
                    && (self.code.is_none() || self.route_failed())))
    }

    fn queue_restart(&mut self, bridge: &Bridge, snapshot: &Snapshot, path: ConnectionPath) {
        self.options.path = path;
        self.flow.prepare_restart(bridge, snapshot);
        self.terminal = Some(ConnectionStage::Switching);
        self.restart_deadline = Some(Instant::now() + Duration::from_secs(30));
    }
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
            name: connection
                .code
                .is_none()
                .then_some(connection.name.as_str()),
            files_only: connection.files,
            route,
        })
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
                    Some(ConnectionError::Operation(_)) => connection
                        .password_stage()
                        .unwrap_or(ConnectionStage::Failed),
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
            can_cancel: connection.can_switch()
                || matches!(
                    stage,
                    ConnectionStage::Switching
                        | ConnectionStage::PasswordRequired
                        | ConnectionStage::CodePasswordRejected
                ),
            relay: connection.options.path == ConnectionPath::RelayOnly,
            route_failed: connection.route_failed(),
            can_switch: connection.can_switch(),
            can_retry: connection.can_retry(),
            stage,
        })
    }

    pub(super) fn restart(
        &mut self,
        bridge: &Bridge,
        snapshot: &Snapshot,
        relay: Option<bool>,
    ) -> Result<(), Problem> {
        let connection = self.active.as_mut().ok_or(Problem::StaleView)?;
        if connection.generation != snapshot.generation
            || bridge.runtime_id().as_deref() != Some(&connection.runtime)
        {
            return Err(Problem::StaleView);
        }
        let path = match relay {
            None if connection.can_retry() => connection.options.path,
            Some(true)
                if connection.can_switch()
                    && connection.options.path == ConnectionPath::DirectOnly =>
            {
                ConnectionPath::RelayOnly
            }
            Some(false)
                if connection.can_switch()
                    && connection.options.path == ConnectionPath::RelayOnly =>
            {
                ConnectionPath::DirectOnly
            }
            _ => return Err(Problem::StaleView),
        };
        connection.queue_restart(bridge, snapshot, path);
        Ok(())
    }

    pub(super) fn reconnect_by_code(
        &mut self,
        bridge: &Bridge,
        snapshot: &Snapshot,
        password: Option<nestlink_auth::Secret>,
    ) -> Result<(), Problem> {
        let current = self
            .active
            .as_ref()
            .filter(|c| {
                c.terminal.is_none()
                    && c.password_stage().is_some()
                    && c.generation == snapshot.generation
                    && bridge.runtime_id().as_deref() == Some(&c.runtime)
            })
            .ok_or(Problem::StaleView)?;
        let (code, _) = current.code.ok_or(Problem::StaleView)?;
        let (files, path) = (current.files, current.options.path);
        let previous = self.active.take();
        let result = self.start_code(
            bridge,
            snapshot,
            code,
            files,
            password.map_or(
                CodeCredential::Signed(CodeAccessKind::Confirm),
                CodeCredential::Password,
            ),
            path,
        );
        if result.is_err() {
            self.active = previous;
        }
        result
    }

    pub(super) fn connect(
        &mut self,
        bridge: &Bridge,
        snapshot: &Snapshot,
        id: &str,
        files: bool,
        options: DeviceConnectionOptions,
    ) -> Result<(), Problem> {
        // An older preference file (or a stale front end) cannot opt in to relay.
        self.start_device(
            bridge,
            snapshot,
            id,
            files,
            DeviceConnectionOptions {
                path: ConnectionPath::DirectOnly,
                ..options
            },
        )
    }

    fn start_device(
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
                // The directory is account-scoped. The host independently verifies ownership.
                access: RemoteAccess::LocalApproval,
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
            code: None,
            options,
            restart_deadline: None,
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
    ) -> Result<(), Problem> {
        self.start_code(
            bridge,
            snapshot,
            code,
            files,
            CodeCredential::Signed(CodeAccessKind::Trusted),
            ConnectionPath::DirectOnly,
        )
    }

    fn start_code(
        &mut self,
        bridge: &Bridge,
        snapshot: &Snapshot,
        code: u32,
        files: bool,
        credential: CodeCredential,
        path: ConnectionPath,
    ) -> Result<(), Problem> {
        let runtime = self.connection_runtime(bridge, snapshot)?;
        if pages::local_device(snapshot).connection_code == Some(code) {
            return Err(Problem::DeviceUnavailable);
        }
        let permissions = permissions(files, DeviceConnectionOptions::default());
        let path_mode = path.as_str().into();
        let (step, action) = match credential {
            CodeCredential::Password(password) => (
                CodeStep::Password,
                Action::RequestRemoteByCode {
                    code,
                    permissions,
                    path_mode,
                    password,
                },
            ),
            CodeCredential::Signed(kind) => (
                match kind {
                    CodeAccessKind::Trusted => CodeStep::Trust,
                    CodeAccessKind::Confirm => CodeStep::Confirm,
                },
                Action::RequestCodeAccess {
                    code,
                    permissions,
                    path_mode,
                    kind,
                },
            ),
        };
        let flow = ConnectionFlow::start_request(bridge, snapshot, action, None);
        self.active = Some(Connection {
            runtime,
            generation: snapshot.generation,
            name: format_device_code(code),
            directory_device_id: None,
            started: Instant::now(),
            files,
            code: Some((code, step)),
            options: DeviceConnectionOptions {
                path,
                ..Default::default()
            },
            restart_deadline: None,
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
            if (connection.flow.is_busy()
                || connection.flow.stage() == Stage::Connected
                || connection.route_failed())
                && connection.flow.request_id().is_some()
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
            || snapshot.authentication != Authentication::SignedIn
            || bridge.runtime_id().as_deref() != Some(connection.runtime.as_str())
        {
            self.active = None;
            return None;
        }
        if let Some(deadline) = connection.restart_deadline {
            match connection.flow.restart_ready(snapshot) {
                None if Instant::now() < deadline => return None,
                Some(true) => (),
                _ => {
                    connection.terminal = Some(ConnectionStage::CleanupFailed);
                    connection.restart_deadline = None;
                    return None;
                }
            }
            connection.restart_deadline = None;
            if let Some(id) = connection.directory_device_id.clone() {
                let (files, options) = (connection.files, connection.options);
                connection.terminal = Some(ConnectionStage::Failed);
                let previous = self.active.take();
                if self
                    .start_device(bridge, snapshot, &id, files, options)
                    .is_err()
                {
                    self.active = previous;
                }
            } else if let Some((code, _)) = connection.code {
                let (files, path) = (connection.files, connection.options.path);
                connection.terminal = Some(ConnectionStage::Failed);
                let previous = self.active.take();
                if self
                    .start_code(
                        bridge,
                        snapshot,
                        code,
                        files,
                        CodeCredential::Signed(CodeAccessKind::Trusted),
                        path,
                    )
                    .is_err()
                {
                    self.active = previous;
                }
            }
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
                    // A normal close, crash or maintenance shutdown is never a
                    // route change. The private pipe is bound to this child.
                    if process.attached
                        && process.switch.recv_timeout(Duration::from_millis(150)) == Ok(true)
                    {
                        connection.process = None;
                        let path = if connection.options.path == ConnectionPath::RelayOnly {
                            ConnectionPath::DirectOnly
                        } else {
                            ConnectionPath::RelayOnly
                        };
                        connection.queue_restart(bridge, snapshot, path);
                    } else {
                        self.active = None;
                    }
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
    let (finish, switch) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("nestlink-viewer-ready".into())
        .spawn(move || {
            let mut line = String::new();
            let mut pipe = BufReader::new(stdout.take(15));
            let valid = pipe.read_line(&mut line).is_ok()
                && matches!(line.as_str(), "ready\n" | "ready\r\n");
            let _ = sender.send(valid);
            line.clear();
            let switched = valid
                && pipe.read_line(&mut line).is_ok()
                && matches!(line.as_str(), "switch\n" | "switch\r\n");
            let _ = finish.send(switched);
        })?;
    Ok(ViewerProcess {
        child,
        ready,
        switch,
        attached: false,
        deadline: Instant::now() + Duration::from_secs(12),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn only_an_explicit_trust_miss_opens_the_password_dialog() {
        assert_eq!(
            CodeStep::Trust.after_failure(Some(403)),
            Some(ConnectionStage::PasswordRequired)
        );
        for status in [None, Some(401), Some(404), Some(429), Some(500)] {
            assert_eq!(CodeStep::Trust.after_failure(status), None);
        }
        assert_eq!(
            CodeStep::Password.after_failure(Some(401)),
            Some(ConnectionStage::CodePasswordRejected)
        );
        assert_eq!(CodeStep::Confirm.after_failure(Some(403)), None);
    }
}
