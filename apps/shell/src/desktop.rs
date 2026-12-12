mod deep_link;
mod device_preferences;
mod host;
mod host_windows;
mod pages;
mod private_access;
mod private_proxy;
mod publication;
mod screen;
mod session_history;
mod spaces;
mod viewer;
mod windows;

use clap::Parser;
use nestlink_app_core::{
    Action, ApprovedServer, Authentication, OperationStatus, Page, RemoteEffect, Snapshot,
};
use nestlink_app_ipc::{
    Client,
    wire::{Command, ExitResult, Reply},
};
use nestlink_desktop_bridge::{Bridge, Notice, picker};
use nestlink_local_ipc::maintenance::{self, DesktopInstance, DesktopLease, InstallationStartup};
use nestlink_protocol::{api::RemotePasswordSettings, permissions::PermissionSet};
use nestlink_ui_model::{
    Activity, ActivityState, DesktopAction, Device, HostAction, HostNotice, LocalDeviceState,
    Problem, SessionStatus, TunnelRecordKey, WindowControl, Workspace, WorkspacePage,
};
use std::{
    io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tauri::{Emitter, Manager, WebviewWindowBuilder, webview::NewWindowResponse};
use windows::Autostart;

#[derive(Parser)]
#[command(name = "nestlink-shell", version)]
struct Args {
    /// Use an explicit private NestLink state directory.
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Open in the notification area at Windows sign-in.
    #[arg(long)]
    background: bool,
    #[arg(long, hide = true, value_parser = ["file", "folder"])]
    native_file_selector: Option<String>,
    /// Open a NestLink connection link for a device in the signed-in directory.
    #[arg(value_parser = deep_link::Target::parse, conflicts_with = "native_file_selector")]
    connection_link: Option<deep_link::Target>,
}

struct Desktop {
    directory: PathBuf,
    host_screen: nestlink_ui_model::HostScreenView,
    bridge: Bridge,
    disconnected: bool,
    pending: Option<u64>,
    pending_tunnel_stop: Option<(u64, TunnelRecordKey)>,
    seen_devices: Option<(u64, u64)>,
    loaded_password_for: Option<u64>,
    problem: Option<Problem>,
    page: WorkspacePage,
    activity: Option<(WorkspacePage, Activity)>,
    requests_changed: Option<(u64, u64)>,
    next_requests_poll: Instant,
    next_tunnels_poll: Instant,
    autostart: Autostart,
    device_preferences: device_preferences::Preferences,
    session_history: session_history::History,
    viewer: viewer::Viewer,
    pending_link: Option<deep_link::Pending>,
    host: host::Host,
    publication: publication::Publication,
    private_access: Option<private_access::PrivateAccess>,
    exiting: Option<u64>,
    exit_result: Option<bool>,
}

impl Desktop {
    fn new(directory: PathBuf) -> Self {
        let bridge = Bridge::start(directory.clone(), Arc::new(|| {}));
        Self {
            autostart: Autostart::read(directory.clone()),
            host_screen: screen::view(&directory, false),
            device_preferences: device_preferences::Preferences::load(&directory),
            session_history: session_history::History::load(&directory),
            viewer: viewer::Viewer::new(),
            pending_link: None,
            directory,
            bridge,
            disconnected: false,
            pending: None,
            pending_tunnel_stop: None,
            seen_devices: None,
            loaded_password_for: None,
            problem: None,
            page: WorkspacePage::Devices,
            activity: None,
            requests_changed: None,
            next_requests_poll: Instant::now(),
            next_tunnels_poll: Instant::now(),
            host: host::Host::default(),
            publication: publication::Publication::default(),
            private_access: None,
            exiting: None,
            exit_result: None,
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
                file_access: view
                    .device
                    .capabilities
                    .iter()
                    .any(|value| value == nestlink_protocol::files::FILE_SESSION_CAPABILITY),
                last_seen_unix_ms: view.last_seen_unix_ms,
                connection_code: pages::connection_code(view),
                thumbnail_unix_ms: view.thumbnail_unix_ms,
                preferences: self
                    .device_preferences
                    .for_device(&snapshot, &view.device.id),
            })
            .collect();
        devices.sort_by(|left, right| {
            right
                .online
                .cmp(&left.online)
                .then_with(|| right.preferences.pinned.cmp(&left.preferences.pinned))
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
            local_device: if signed_in {
                pages::local_device(&snapshot)
            } else {
                Default::default()
            },
            devices,
            share_device_thumbnail: signed_in && snapshot.share_device_thumbnail,
            host_screen: if signed_in {
                nestlink_ui_model::HostScreenView {
                    busy: self.host.has_session(),
                    ..self.host_screen
                }
            } else {
                Default::default()
            },
            remote_control_paused: signed_in && snapshot.remote_control_paused,
            viewer_available: signed_in && self.viewer.available(),
            connection: if signed_in { self.viewer.view() } else { None },
            tunnel_setup: if signed_in && self.page == WorkspacePage::Tunnels {
                self.publication.view(&snapshot)
            } else {
                None
            },
            tunnel_access: if signed_in && self.page == WorkspacePage::Tunnels {
                self.private_access.as_ref().and_then(|access| {
                    access.view(&snapshot, self.pending.is_some(), self.problem.is_some())
                })
            } else {
                None
            },
            reading_devices: signed_in && snapshot.devices.loading.is_some(),
            problem,
            is_admin: account.is_some_and(|account| account.is_admin),
            autostart: if signed_in {
                self.autostart.enabled()
            } else {
                None
            },
            page: if signed_in {
                let mut view = pages::page_view(&snapshot, self.page);
                if let nestlink_ui_model::PageView::History { sessions, .. } = &mut view {
                    *sessions = self.session_history.for_account(&snapshot);
                }
                view
            } else {
                Default::default()
            },
            activity: self
                .activity
                .as_ref()
                .filter(|(page, _)| signed_in && *page == self.page)
                .map(|(_, activity)| activity.clone()),
        }
    }

    fn submit(&mut self, expected_generation: u64, action: DesktopAction) -> Result<(), Problem> {
        if self.exiting.is_some() {
            return Err(Problem::Busy);
        }
        let snapshot = self.bridge.snapshot();
        let status = self.state(&snapshot);
        if expected_generation != snapshot.generation {
            return Err(Problem::StaleView);
        }
        if matches!(&action, DesktopAction::Reconnect) && status == SessionStatus::Unavailable {
            let pending_link = self.pending_link.take();
            *self = Self::new(self.directory.clone());
            self.pending_link = pending_link;
            return Ok(());
        }
        if matches!(
            status,
            SessionStatus::Connecting | SessionStatus::Unavailable
        ) {
            return Err(Problem::DaemonUnavailable);
        }
        if let DesktopAction::OpenPage { page } = &action {
            if status != SessionStatus::SignedIn {
                return Err(Problem::PleaseSignIn);
            }
            if *page == WorkspacePage::Administration && !pages::is_admin(&snapshot) {
                return Err(Problem::AccessDenied);
            }
            self.open_page(&snapshot, *page)?;
            return Ok(());
        }
        if self.pending.is_some() && !matches!(&action, DesktopAction::SignOut) {
            return Err(Problem::Busy);
        }
        let mut attempt = None;
        let mut stop_tunnel = None;
        let mut next_access = None;
        let on_tunnels = status == SessionStatus::SignedIn && self.page == WorkspacePage::Tunnels;
        let command = match action {
            DesktopAction::OpenDownloads if status == SessionStatus::SignedIn => {
                windows::open_downloads().map_err(|_| Problem::OperationFailed)?;
                return Ok(());
            }
            DesktopAction::OpenNetworkConsole
                if status == SessionStatus::SignedIn && self.page == WorkspacePage::Spaces =>
            {
                let origin = server_origin(
                    &snapshot
                        .server
                        .as_ref()
                        .ok_or(Problem::InvalidOrigin)?
                        .origin,
                )?;
                windows::open_browser(&format!("{origin}/spaces"))
                    .map_err(|_| Problem::OperationFailed)?;
                return Ok(());
            }
            DesktopAction::InspectHostScreen
                if status == SessionStatus::SignedIn && self.page == WorkspacePage::Devices =>
            {
                self.host_screen = screen::view(&self.directory, true);
                return Ok(());
            }
            DesktopAction::OpenDisplaySettings
                if status == SessionStatus::SignedIn && self.page == WorkspacePage::Devices =>
            {
                if self.host.has_session() {
                    return Err(Problem::Busy);
                }
                windows::open_browser("ms-settings:display")
                    .map_err(|_| Problem::OperationFailed)?;
                return Ok(());
            }
            DesktopAction::SetHostScreen { choice }
                if status == SessionStatus::SignedIn && self.page == WorkspacePage::Devices =>
            {
                if self.host.has_session() {
                    return Err(Problem::Busy);
                }
                let result = screen::save(&self.directory, choice, snapshot.share_device_thumbnail);
                self.host_screen = screen::view(&self.directory, true);
                return result;
            }
            DesktopAction::OpenWindowsDesktop {
                address,
                full_screen,
            } if status == SessionStatus::SignedIn && self.page == WorkspacePage::Devices => {
                windows::open_desktop(&address, full_screen)
                    .map_err(|_| Problem::InvalidNetwork)?;
                return Ok(());
            }
            DesktopAction::RevokeController {
                id,
                revision,
                attempt: token,
            } if status == SessionStatus::SignedIn && self.page == WorkspacePage::Settings => {
                let host = &snapshot
                    .installation
                    .as_ref()
                    .ok_or(Problem::StaleView)?
                    .device_id;
                let grants = snapshot
                    .trusted_devices
                    .data
                    .as_ref()
                    .ok_or(Problem::StaleView)?;
                if grants.host_device_id != *host
                    || !grants.devices.iter().any(|grant| {
                        grant.active
                            && grant.controller_device_id == id
                            && grant.revision == revision
                    })
                {
                    return Err(Problem::StaleView);
                }
                attempt = Some(token);
                Command::Submit {
                    action: Action::RevokeDeviceTrust {
                        host_device_id: host.clone(),
                        controller_device_id: id,
                        expected_revision: revision,
                    },
                }
            }
            operation @ (DesktopAction::CreateSpace { .. }
            | DesktopAction::ReadSpace { .. }
            | DesktopAction::JoinLocalSpace { .. })
                if status == SessionStatus::SignedIn && self.page == WorkspacePage::Spaces =>
            {
                let (token, action) = spaces::command(&snapshot, operation)?;
                attempt = Some(token);
                Command::Submit { action }
            }
            DesktopAction::ConnectDevice {
                device_id,
                files,
                options,
            } if status == SessionStatus::SignedIn && self.page == WorkspacePage::Devices => {
                if let Some(options) = options {
                    if !options.valid() {
                        return Err(Problem::DeviceUnavailable);
                    }
                    self.viewer
                        .connect(&self.bridge, &snapshot, &device_id, files, options)?;
                } else {
                    self.connect_device(&snapshot, &device_id, files)?;
                }
                self.problem = None;
                return Ok(());
            }
            DesktopAction::PinDevice { device_id, pinned }
                if status == SessionStatus::SignedIn && self.page == WorkspacePage::Devices =>
            {
                self.check_directory_device(&snapshot, &device_id)?;
                self.device_preferences
                    .update(&snapshot, device_id, |value| value.pinned = pinned)?;
                self.problem = None;
                return Ok(());
            }
            DesktopAction::SaveDeviceConnectionOptions { device_id, options }
                if status == SessionStatus::SignedIn && self.page == WorkspacePage::Devices =>
            {
                self.check_directory_device(&snapshot, &device_id)?;
                if !options.valid() {
                    return Err(Problem::DeviceUnavailable);
                }
                self.device_preferences
                    .update(&snapshot, device_id, |value| value.connection = options)?;
                self.problem = None;
                return Ok(());
            }
            DesktopAction::ConnectDeviceCode { code, files }
                if status == SessionStatus::SignedIn && self.page == WorkspacePage::Devices =>
            {
                if !(100_000_000..=999_999_999).contains(&code) {
                    return Err(Problem::DeviceUnavailable);
                }
                self.viewer
                    .connect_by_code(&self.bridge, &snapshot, code, files)?;
                self.problem = None;
                return Ok(());
            }
            DesktopAction::RequestCodeConfirmation if status == SessionStatus::SignedIn => {
                self.viewer
                    .reconnect_by_code(&self.bridge, &snapshot, None)?;
                self.problem = None;
                return Ok(());
            }
            DesktopAction::DismissConnection if status == SessionStatus::SignedIn => {
                self.viewer.dismiss(&self.bridge, &snapshot)?;
                self.problem = None;
                return Ok(());
            }
            DesktopAction::RetryConnection if status == SessionStatus::SignedIn => {
                self.viewer.restart(&self.bridge, &snapshot, None)?;
                self.problem = None;
                return Ok(());
            }
            DesktopAction::SwitchConnection { relay } if status == SessionStatus::SignedIn => {
                self.viewer.restart(&self.bridge, &snapshot, Some(relay))?;
                self.problem = None;
                return Ok(());
            }
            DesktopAction::ReconnectByCode { mut password }
                if status == SessionStatus::SignedIn =>
            {
                if !(12..=1024).contains(&password.len()) {
                    return Err(Problem::ConnectionPasswordRejected);
                }
                let password = nestlink_auth::Secret::from_text(std::mem::take(&mut *password));
                self.viewer
                    .reconnect_by_code(&self.bridge, &snapshot, Some(password))?;
                self.problem = None;
                return Ok(());
            }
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
            DesktopAction::SaveTunnel {
                attempt: token,
                draft,
            } if status == SessionStatus::SignedIn && self.page == WorkspacePage::Tunnels => {
                attempt = Some(token);
                Command::Submit {
                    action: pages::save_tunnel(&snapshot, draft)?,
                }
            }
            DesktopAction::OpenTunnelSetup {
                record,
                address,
                selected_members,
            } if on_tunnels => {
                if self.private_access.is_some() {
                    return Err(Problem::Busy);
                }
                self.publication
                    .open(&snapshot, record, address, selected_members)?;
                self.problem = None;
                return Ok(());
            }
            DesktopAction::OpenTunnelAccess { record } if on_tunnels => {
                if self.publication.is_open() {
                    return Err(Problem::Busy);
                }
                let access = private_access::PrivateAccess::open(&snapshot, record)?;
                let command = access.read();
                next_access = Some(access);
                command
            }
            DesktopAction::LoadPrivateTunnels { next } if on_tunnels => Command::Submit {
                action: private_proxy::load(&snapshot, next)?,
            },
            DesktopAction::LoadPrivateTunnelRoutes { key } if on_tunnels => Command::Submit {
                action: private_proxy::load_routes(&snapshot, key)?,
            },
            DesktopAction::StartTunnelProxy {
                attempt: token,
                key,
                relay_nodes,
            } if on_tunnels => {
                attempt = Some(token);
                Command::Submit {
                    action: private_proxy::start(&snapshot, key, relay_nodes)?,
                }
            }
            DesktopAction::StopTunnelProxy {
                attempt: token,
                owner_id,
            } if on_tunnels => {
                let Some(proxy) = snapshot.private_service_proxy.as_ref().filter(|proxy| {
                    proxy.owner_id == owner_id
                        && proxy.state == nestlink_app_core::PrivateServiceProxyState::Running
                }) else {
                    return Err(Problem::StaleView);
                };
                attempt = Some(token);
                Command::Submit {
                    action: Action::StopPrivateServiceProxy {
                        owner_id: proxy.owner_id.clone(),
                    },
                }
            }
            DesktopAction::CloseTunnelAccess if on_tunnels => {
                self.private_access = None;
                self.problem = None;
                return Ok(());
            }
            DesktopAction::LoadTunnelRecipients { first } if on_tunnels => {
                let page = self
                    .private_access
                    .as_ref()
                    .ok_or(Problem::StaleView)?
                    .page(&snapshot, first)?;
                let command = page.read();
                next_access = Some(page);
                command
            }
            DesktopAction::GrantTunnelAccess {
                attempt: token,
                recipient,
                hours,
            } if on_tunnels => {
                attempt = Some(token);
                self.private_access
                    .as_ref()
                    .ok_or(Problem::StaleView)?
                    .grant(&snapshot, recipient, hours)?
            }
            DesktopAction::RevokeTunnelAccess {
                attempt: token,
                grant_id,
            } if on_tunnels => {
                attempt = Some(token);
                self.private_access
                    .as_ref()
                    .ok_or(Problem::StaleView)?
                    .revoke(&snapshot, grant_id)?
            }
            DesktopAction::SaveTunnelForThisDevice { setup } if on_tunnels => {
                self.publication
                    .save_for_this_device(&self.bridge, &snapshot, setup)?;
                self.problem = None;
                return Ok(());
            }
            DesktopAction::ChooseTunnelCertificate { setup } if on_tunnels => {
                self.publication.choose_certificate(&snapshot, setup)?;
                self.problem = None;
                return Ok(());
            }
            DesktopAction::PreviewTunnelTarget { setup, target } if on_tunnels => {
                self.publication
                    .preview(&self.bridge, &snapshot, setup, target)?;
                self.problem = None;
                return Ok(());
            }
            DesktopAction::EditTunnelTarget { setup } if on_tunnels => {
                self.publication.edit(&snapshot, setup)?;
                self.problem = None;
                return Ok(());
            }
            DesktopAction::StartTunnel { setup, review } if on_tunnels => {
                self.publication
                    .start(&self.bridge, &snapshot, setup, review)?;
                self.problem = None;
                return Ok(());
            }
            DesktopAction::CloseTunnelSetup { setup } if on_tunnels => {
                self.publication.close(&snapshot, setup)?;
                self.problem = None;
                return Ok(());
            }
            DesktopAction::StopTunnel {
                attempt: token,
                record,
            } if on_tunnels => {
                let service = pages::check_tunnel(&snapshot, &record)?;
                if !pages::can_stop_tunnel(&snapshot, service) {
                    return Err(Problem::StaleView);
                }
                attempt = Some(token);
                if pages::local_tunnel_stopped(&snapshot, &record.id) {
                    stop_edge_publication(record)
                } else {
                    if !service.definition.edge_node_id.is_empty() {
                        stop_tunnel = Some(record);
                    }
                    Command::StopLocalServiceHost
                }
            }
            DesktopAction::OpenTunnelAddress { record } if on_tunnels => {
                let service = pages::check_tunnel(&snapshot, &record)?;
                let url = pages::web_address(service).ok_or(Problem::StaleView)?;
                windows::open_browser(&url).map_err(|_| Problem::OperationFailed)?;
                self.problem = None;
                return Ok(());
            }
            DesktopAction::RevokeTunnel {
                attempt: token,
                record,
            } if status == SessionStatus::SignedIn && self.page == WorkspacePage::Tunnels => {
                pages::check_tunnel(&snapshot, &record)?;
                attempt = Some(token);
                Command::Submit {
                    action: Action::RevokeService {
                        service_id: record.id,
                        expected_revision: record.revision,
                    },
                }
            }
            DesktopAction::NextTunnelPage
                if status == SessionStatus::SignedIn && self.page == WorkspacePage::Tunnels =>
            {
                let page = snapshot
                    .services
                    .data
                    .as_deref()
                    .filter(|page| page.more)
                    .and_then(|page| page.next_id.clone())
                    .ok_or(Problem::StaleView)?;
                Command::Submit {
                    action: Action::LoadServicesPage {
                        after_id: Some(page),
                        limit: 50,
                    },
                }
            }
            DesktopAction::EarlierAudit
                if status == SessionStatus::SignedIn
                    && pages::is_admin(&snapshot)
                    && self.page == WorkspacePage::Administration =>
            {
                let page = snapshot
                    .audit
                    .data
                    .as_deref()
                    .filter(|page| page.more)
                    .ok_or(Problem::StaleView)?;
                Command::Submit {
                    action: Action::LoadRecentAudit {
                        before_sequence: page.next_sequence,
                        limit: 50,
                    },
                }
            }
            DesktopAction::RevokeLogin {
                attempt: token,
                session_id,
            } if status == SessionStatus::SignedIn && self.page == WorkspacePage::Settings => {
                pages::check_login(&snapshot, &session_id)?;
                attempt = Some(token);
                Command::Submit {
                    action: Action::RevokeLoginSession { session_id },
                }
            }
            DesktopAction::SaveLocalNetwork {
                attempt: token,
                settings,
            } if status == SessionStatus::SignedIn && self.page == WorkspacePage::Settings => {
                let expected_revision = settings.revision;
                attempt = Some(token);
                Command::ConfigureNativeNetwork {
                    expected_revision,
                    settings: pages::local_network(&snapshot, settings)?,
                }
            }
            DesktopAction::SetAutostart { enabled }
                if status == SessionStatus::SignedIn && self.page == WorkspacePage::Settings =>
            {
                self.autostart
                    .set(enabled)
                    .map_err(|_| Problem::LocalPreferencesUnavailable)?;
                self.problem = None;
                return Ok(());
            }
            DesktopAction::ConfigureLocalPassword {
                attempt: token,
                days,
                mut password,
            } if status == SessionStatus::SignedIn
                && matches!(self.page, WorkspacePage::Devices | WorkspacePage::Settings) =>
            {
                let expected_revision = local_password_revision(&snapshot)?;
                let now = pages::now_ms();
                if !matches!(days, 1 | 7) || !(12..=1024).contains(&password.len()) || now == 0 {
                    return Err(Problem::OperationFailed);
                }
                attempt = Some(token);
                Command::Submit {
                    action: Action::ConfigureRemotePassword {
                        settings: RemotePasswordSettings {
                            expected_revision,
                            permissions: PermissionSet::DESKTOP.wire(),
                            paths: vec![1, 2],
                            expires_at_unix_ms: now + u64::from(days) * 86_400_000,
                        },
                        password: nestlink_auth::Secret::from_text(std::mem::take(&mut *password)),
                    },
                }
            }
            DesktopAction::RevokeLocalPassword { attempt: token }
                if status == SessionStatus::SignedIn
                    && matches!(self.page, WorkspacePage::Devices | WorkspacePage::Settings) =>
            {
                attempt = Some(token);
                Command::Submit {
                    action: Action::RevokeRemotePassword {
                        expected_revision: local_password_revision(&snapshot)?,
                    },
                }
            }
            DesktopAction::RegisterLocalDevice {
                attempt: token,
                name,
            } if status == SessionStatus::SignedIn && self.page == WorkspacePage::Settings => {
                if pages::local_device(&snapshot).state != LocalDeviceState::Unregistered {
                    return Err(Problem::StaleView);
                }
                let name = name.trim();
                if name.is_empty() || name.len() > 128 || name.chars().any(char::is_control) {
                    return Err(Problem::InvalidDeviceName);
                }
                attempt = Some(token);
                Command::Submit {
                    action: Action::EnrollLocalDevice {
                        name: name.to_owned(),
                        platform: "windows".into(),
                        capabilities: nestlink_desktop_bridge::local_capabilities(),
                        path_mode: "direct_preferred".into(),
                    },
                }
            }
            _ => return Err(Problem::PleaseSignIn),
        };
        self.pending = Some(
            self.bridge
                .submit_tracked(snapshot.generation, command)
                .ok_or(Problem::DaemonUnavailable)?,
        );
        self.pending_tunnel_stop = stop_tunnel.map(|record| (snapshot.generation, record));
        if next_access.is_some() {
            self.private_access = next_access;
        }
        self.problem = None;
        self.activity = attempt.map(|attempt| {
            (
                self.page,
                Activity {
                    attempt,
                    state: ActivityState::Pending,
                },
            )
        });
        Ok(())
    }

    fn open_page(&mut self, snapshot: &Snapshot, page: WorkspacePage) -> Result<(), Problem> {
        for read in pages::page_reads(snapshot, page) {
            if !self
                .bridge
                .submit(snapshot.generation, Command::Submit { action: read })
            {
                return Err(Problem::Busy);
            }
        }
        if page != WorkspacePage::Tunnels {
            self.publication.clear();
            self.private_access = None;
        } else {
            self.next_tunnels_poll = Instant::now() + Duration::from_secs(3);
        }
        self.page = page;
        if page == WorkspacePage::History {
            self.requests_changed = Some((
                snapshot.generation,
                snapshot.management_updates.requests_changed,
            ));
            self.next_requests_poll = Instant::now() + Duration::from_secs(3);
        }
        self.problem = None;
        Ok(())
    }

    fn update(&mut self) {
        let notices: Vec<_> = self.bridge.drain().collect();
        let observed = self.bridge.snapshot();
        for notice in notices {
            match notice {
                Notice::Connected => self.disconnected = false,
                Notice::Disconnected => {
                    self.disconnected = true;
                    if self.exiting.take().is_some() {
                        self.exit_result = Some(false);
                    }
                    self.pending = None;
                    self.pending_tunnel_stop = None;
                    self.seen_devices = None;
                    self.loaded_password_for = None;
                    self.requests_changed = None;
                    self.activity = None;
                    self.publication.clear();
                    self.private_access = None;
                    self.page = WorkspacePage::Devices;
                    self.problem = Some(Problem::DaemonUnavailable);
                }
                Notice::Completed {
                    submission_id: Some(id),
                    result,
                    ..
                } if self.pending == Some(id) => {
                    self.pending = None;
                    self.pending_tunnel_stop = None;
                    let succeeded = result.status == OperationStatus::Succeeded
                        || result.remote_effect == RemoteEffect::Committed;
                    if succeeded && result.kind == nestlink_app_core::OperationKind::EnrollDevice {
                        self.seen_devices = None;
                    }
                    set_activity(&mut self.activity, succeeded);
                    if !succeeded {
                        self.problem = Some(
                            if result.kind
                                == nestlink_app_core::OperationKind::AuthorizeRemotePassword
                            {
                                Problem::ConnectionPasswordRejected
                            } else {
                                Problem::OperationFailed
                            },
                        );
                    }
                }
                Notice::Rejected {
                    submission_id: Some(id),
                    ..
                } if self.exiting == Some(id) => {
                    self.exiting = None;
                    self.exit_result = Some(false);
                    self.problem = Some(Problem::OperationFailed);
                }
                Notice::Rejected {
                    submission_id: Some(id),
                    ..
                } if self.pending == Some(id) => {
                    self.pending = None;
                    self.pending_tunnel_stop = None;
                    set_activity(&mut self.activity, false);
                    self.problem = Some(Problem::OperationFailed);
                }
                Notice::Completed {
                    submission_id: Some(id),
                    result,
                    ..
                } => {
                    if let Some(result) = self.publication.completed(id, &result) {
                        self.problem = result.err();
                        self.next_tunnels_poll = Instant::now();
                    }
                    self.viewer.completed(id, &result);
                    self.host.completed(id, &result, &observed);
                }
                Notice::Rejected {
                    submission_id: Some(id),
                    reason,
                } => {
                    self.publication.rejected(id, reason);
                    self.viewer.rejected(id);
                    self.host.rejected(id);
                }
                Notice::LocalServiceHostPreview {
                    submission_id,
                    preview,
                } => {
                    self.publication.prepared(submission_id, preview);
                }
                Notice::LocalServiceHostStopped {
                    submission_id,
                    accepted,
                } if self.pending == Some(submission_id) => {
                    self.pending = None;
                    self.next_tunnels_poll = Instant::now();
                    let succeeded =
                        if let Some((generation, record)) = self.pending_tunnel_stop.take() {
                            if accepted && generation == observed.generation {
                                self.pending = self
                                    .bridge
                                    .submit_tracked(generation, stop_edge_publication(record));
                            }
                            self.pending.is_some()
                        } else {
                            accepted
                        };
                    if self.pending.is_none() {
                        set_activity(&mut self.activity, succeeded);
                        self.problem = (!succeeded).then_some(Problem::OperationFailed);
                    }
                }
                Notice::Exited(result) if self.exiting.take().is_some() => {
                    let complete = result == ExitResult::Complete;
                    self.exit_result = Some(complete);
                    if !complete {
                        self.problem = Some(Problem::OperationFailed);
                    }
                }
                Notice::NativeNetworkConfigured {
                    submission_id: Some(id),
                    result,
                    ..
                } if self.pending == Some(id) => {
                    self.pending = None;
                    set_activity(&mut self.activity, result.is_ok());
                    self.problem = result.err().map(|error| match error {
                        nestlink_app_core::NativeNetworkError::Invalid => Problem::InvalidNetwork,
                        nestlink_app_core::NativeNetworkError::Busy => Problem::Busy,
                        nestlink_app_core::NativeNetworkError::StaleGeneration => {
                            Problem::StaleView
                        }
                        _ => Problem::OperationFailed,
                    });
                }
                _ => {}
            }
        }
        let snapshot = self.bridge.snapshot();
        if self
            .pending_link
            .as_ref()
            .is_some_and(deep_link::Pending::expired)
        {
            self.pending_link = None;
        }
        if self.exiting.is_some() || self.exit_result == Some(true) {
            return;
        }
        if self.state(&snapshot) != SessionStatus::SignedIn {
            self.session_history.observe(&snapshot, None, None);
            self.viewer.clear();
            self.host.clear();
            self.publication.clear();
            self.private_access = None;
            self.seen_devices = None;
            self.loaded_password_for = None;
            self.requests_changed = None;
            self.activity = None;
            self.page = WorkspacePage::Devices;
            return;
        }
        if let Some(id) = self.viewer.update(&self.bridge, &snapshot, &self.directory)
            && self.check_directory_device(&snapshot, &id).is_ok()
        {
            let now = pages::now_ms();
            if now > 0 {
                self.problem = self
                    .device_preferences
                    .update(&snapshot, id, |value| {
                        value.last_connected_unix_ms = Some(now);
                    })
                    .err();
            }
        }
        self.host.update(&self.bridge, &snapshot);
        self.session_history.observe(
            &snapshot,
            self.viewer.attached_session(&snapshot),
            self.host.sharing_session(&snapshot),
        );
        self.publication.update(&self.bridge, &snapshot);
        if self.page == WorkspacePage::Tunnels
            && !self.publication.is_open()
            && snapshot.selected_service.loading.is_none()
            && self.pending.is_none()
            && Instant::now() >= self.next_tunnels_poll
            && let Some(host) = &snapshot.local_service_host
            && (publication::occupied(&snapshot)
                || pages::find_service(&snapshot, &host.service_id).is_some_and(|service| {
                    service.publication
                        != nestlink_protocol::api::ServicePublicationStatus::NotPublished
                }))
            && self.bridge.submit(
                snapshot.generation,
                Command::Submit {
                    action: Action::InspectService {
                        service_id: host.service_id.clone(),
                    },
                },
            )
        {
            self.next_tunnels_poll = Instant::now() + Duration::from_secs(3);
        }
        let requests = (
            snapshot.generation,
            snapshot.management_updates.requests_changed,
        );
        if (self.requests_changed != Some(requests)
            || (!snapshot.management_updates.connected || snapshot.requests.error.is_some())
                && Instant::now() >= self.next_requests_poll)
            && snapshot.requests.loading.is_none()
            && self.bridge.submit(
                snapshot.generation,
                Command::Submit {
                    action: Action::Load {
                        page: Page::Requests,
                    },
                },
            )
        {
            self.requests_changed = Some(requests);
            self.next_requests_poll = Instant::now() + Duration::from_secs(3);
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
        if self.loaded_password_for != Some(snapshot.generation)
            && snapshot.remote_password.loading.is_none()
            && let Some(action) = pages::load_local_password(&snapshot)
            && self
                .bridge
                .submit(snapshot.generation, Command::Submit { action })
        {
            self.loaded_password_for = Some(snapshot.generation);
        }
        if self.pending.is_none()
            && snapshot.devices.loading.is_none()
            && (snapshot.devices.data.is_some() || snapshot.devices.error.is_some())
            && let Some(link) = self.pending_link.take()
        {
            self.problem = self.connect_link(&snapshot, &link.target).err();
        }
    }

    fn connect_link(
        &mut self,
        snapshot: &Snapshot,
        target: &deep_link::Target,
    ) -> Result<(), Problem> {
        if self.publication.is_open() || self.private_access.is_some() {
            return Err(Problem::Busy);
        }
        let device_id = target.resolve(snapshot)?;
        self.connect_device(snapshot, &device_id, false)?;
        self.page = WorkspacePage::Devices;
        Ok(())
    }

    fn connect_device(
        &mut self,
        snapshot: &Snapshot,
        id: &str,
        files: bool,
    ) -> Result<(), Problem> {
        let options = self.device_preferences.for_device(snapshot, id).connection;
        self.viewer
            .connect(&self.bridge, snapshot, id, files, options)
    }

    fn check_directory_device(&self, snapshot: &Snapshot, id: &str) -> Result<(), Problem> {
        let local = snapshot
            .installation
            .as_ref()
            .map(|install| install.device_id.as_str());
        if Some(id) != local
            && snapshot.devices.data.as_ref().is_some_and(|devices| {
                devices.iter().any(|view| {
                    view.device.id == id
                        && !view.revoked
                        && view.device.capabilities.iter().any(|value| value == "host")
                })
            })
        {
            Ok(())
        } else {
            Err(Problem::DeviceUnavailable)
        }
    }

    fn tray_device_code(&self) -> Option<u32> {
        let snapshot = self.bridge.snapshot();
        if self.state(&snapshot) == SessionStatus::SignedIn && self.exiting.is_none() {
            pages::local_device(&snapshot).connection_code
        } else {
            None
        }
    }

    fn request_exit(&mut self) {
        if self.exiting.is_some() {
            return;
        }
        self.session_history.finish();
        self.session_history.save();
        let snapshot = self.bridge.snapshot();
        if self.bridge.runtime_id().is_none() {
            self.exit_result = Some(true);
            return;
        }
        self.exiting = self
            .bridge
            .submit_tracked(snapshot.generation, Command::Exit);
        if self.exiting.is_none() {
            self.problem = Some(Problem::OperationFailed);
            self.exit_result = Some(false);
        }
    }
}

fn stop_edge_publication(record: TunnelRecordKey) -> Command {
    Command::Submit {
        action: Action::StopServicePublication {
            service_id: record.id,
            expected_revision: record.revision,
        },
    }
}

fn local_password_revision(snapshot: &Snapshot) -> Result<u64, Problem> {
    if snapshot.remote_password.loading.is_some() || snapshot.remote_password.error.is_some() {
        return Err(Problem::StaleView);
    }
    let Some(Action::LoadRemotePassword { host_device_id }) = pages::load_local_password(snapshot)
    else {
        return Err(Problem::RegisterDeviceFirst);
    };
    pages::password_for(snapshot, &host_device_id)
        .map(|settings| settings.revision)
        .ok_or(Problem::StaleView)
}

#[tauri::command]
fn host_notice(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Mutex<Desktop>>,
) -> Result<Option<HostNotice>, Problem> {
    let index = host_windows::index(window.label()).ok_or(Problem::AccessDenied)?;
    let desktop = state.lock().map_err(|_| Problem::DaemonUnavailable)?;
    let snapshot = desktop.bridge.snapshot();
    if desktop.state(&snapshot) != SessionStatus::SignedIn
        && !(index == 1 && desktop.exiting.is_some())
    {
        return Ok(None);
    }
    Ok(desktop.host.views(&snapshot)[index].take())
}

#[tauri::command]
fn host_action(
    window: tauri::WebviewWindow,
    state: tauri::State<'_, Mutex<Desktop>>,
    action: HostAction,
) -> Result<(), Problem> {
    let expected = match action {
        HostAction::Accept { .. } | HostAction::Reject { .. } => 0,
        HostAction::End { .. } | HostAction::Revoke { .. } => 1,
    };
    if host_windows::index(window.label()) != Some(expected) {
        return Err(Problem::AccessDenied);
    }
    let mut desktop = state.lock().map_err(|_| Problem::DaemonUnavailable)?;
    let snapshot = desktop.bridge.snapshot();
    if desktop.state(&snapshot) != SessionStatus::SignedIn {
        return Err(Problem::PleaseSignIn);
    }
    if desktop.exiting.is_some() {
        return Err(Problem::Busy);
    }
    let Desktop { bridge, host, .. } = &mut *desktop;
    host.submit(bridge, &snapshot, action)
}

#[tauri::command]
fn host_drag(window: tauri::WebviewWindow) -> Result<(), Problem> {
    if host_windows::index(window.label()) != Some(1) {
        return Err(Problem::AccessDenied);
    }
    window
        .start_dragging()
        .map_err(|_| Problem::OperationFailed)
}

fn set_activity(activity: &mut Option<(WorkspacePage, Activity)>, succeeded: bool) {
    if let Some((_, activity)) = activity {
        activity.state = if succeeded {
            ActivityState::Succeeded
        } else {
            ActivityState::Failed
        };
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
async fn submit(
    state: tauri::State<'_, Mutex<Desktop>>,
    generation: u64,
    action: DesktopAction,
) -> Result<(), Problem> {
    let command = match action {
        DesktopAction::ShareDeviceThumbnail { enabled } => {
            Command::ShareDeviceThumbnail { enabled }
        }
        DesktopAction::AllowRemoteControl { enabled } => Command::AllowRemoteControl { enabled },
        other => {
            return state
                .lock()
                .map_err(|_| Problem::DaemonUnavailable)?
                .submit(generation, other);
        }
    };
    match workspace_request(&state, generation, command).await? {
        Reply::DeviceThumbnailPreferenceSaved | Reply::RemoteControlPreferenceSaved => Ok(()),
        _ => Err(Problem::LocalPreferencesUnavailable),
    }
}

async fn workspace_request(
    state: &Mutex<Desktop>,
    generation: u64,
    command: Command,
) -> Result<Reply, Problem> {
    let (directory, runtime) = {
        let desktop = state.lock().map_err(|_| Problem::DaemonUnavailable)?;
        let snapshot = desktop.bridge.snapshot();
        if generation != snapshot.generation {
            return Err(Problem::StaleView);
        }
        if desktop.state(&snapshot) != SessionStatus::SignedIn || desktop.exiting.is_some() {
            return Err(Problem::PleaseSignIn);
        }
        (
            desktop.directory.clone(),
            desktop
                .bridge
                .runtime_id()
                .ok_or(Problem::DaemonUnavailable)?,
        )
    };
    let mut client = Client::connect(&directory)
        .await
        .map_err(|_| Problem::DaemonUnavailable)?;
    if client.runtime_id() != runtime {
        return Err(Problem::StaleView);
    }
    let reply = client
        .request(generation, command)
        .await
        .map_err(|_| Problem::OperationFailed)?;
    if reply.snapshot.generation != generation {
        return Err(Problem::StaleView);
    }
    Ok(reply.result)
}

#[tauri::command]
async fn device_thumbnail(
    state: tauri::State<'_, Mutex<Desktop>>,
    generation: u64,
    device_id: String,
    captured_at_unix_ms: u64,
) -> Result<Option<String>, Problem> {
    match workspace_request(
        &state,
        generation,
        Command::ReadDeviceThumbnail { device_id },
    )
    .await?
    {
        Reply::DeviceThumbnail { thumbnail } => Ok(thumbnail
            .filter(|image| image.captured_at_unix_ms == captured_at_unix_ms)
            .map(|image| image.jpeg_base64)),
        _ => Err(Problem::OperationFailed),
    }
}

#[tauri::command]
fn window_control(window: tauri::WebviewWindow, control: WindowControl) -> Result<(), Problem> {
    match control {
        WindowControl::Drag => window.start_dragging(),
        WindowControl::Minimize => window.minimize(),
        WindowControl::ToggleMaximize => match window.is_maximized() {
            Ok(true) => window.unmaximize(),
            Ok(false) => window.maximize(),
            Err(error) => Err(error),
        },
        WindowControl::Close => window.close(),
    }
    .map_err(|_| Problem::OperationFailed)
}

async fn publish_updates(
    app: tauri::AppHandle,
    directory: PathBuf,
    tray: Arc<Mutex<Option<nestlink_platform_tray::Tray>>>,
    close_requested: Arc<AtomicBool>,
) {
    let mut ticks = tokio::time::interval(Duration::from_millis(100));
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last = None;
    let mut host_popups = host_windows::Popups::default();
    let mut maintenance_ticks = 0;
    loop {
        ticks.tick().await;
        let requested_exit = close_requested.swap(false, Ordering::AcqRel);
        maintenance_ticks += 1;
        let mut link = None;
        if maintenance_ticks == 5 {
            maintenance_ticks = 0;
            if maintenance::requested(&directory).unwrap_or(true) {
                app.exit(0);
                return;
            }
            link = deep_link::Pending::take(&directory);
            if DesktopInstance::take_activation(&directory) || link.is_some() {
                windows::restore(&app);
            }
        }
        let (view, host_views, exit_result, remote_control) = {
            let state = app.state::<Mutex<Desktop>>();
            let Ok(mut desktop) = state.lock() else {
                return;
            };
            if let Some(link) = link {
                desktop.pending_link = Some(link);
            }
            let snapshot = desktop.bridge.snapshot();
            let tray_result = windows::process_tray(
                &app,
                &tray,
                desktop.tray_device_code(),
                snapshot.generation,
                snapshot.remote_control_paused,
            );
            if requested_exit || tray_result.requested_exit {
                desktop.request_exit();
            }
            desktop.update();
            if tray_result.copy_failed {
                desktop.problem = Some(Problem::OperationFailed);
            }
            let view = desktop.view();
            let host_views = if view.status == SessionStatus::SignedIn {
                desktop.host.views(&desktop.bridge.snapshot())
            } else if desktop.exiting.is_some() {
                [
                    None,
                    desktop.host.views(&desktop.bridge.snapshot())[1].take(),
                ]
            } else {
                [None, None]
            };
            let remote_control = tray_result
                .allow_remote_control
                .map(|enabled| (snapshot.generation, enabled));
            (view, host_views, desktop.exit_result.take(), remote_control)
        };
        if let Some((generation, enabled)) = remote_control {
            let app = app.clone();
            tauri::async_runtime::spawn(async move {
                let state = app.state::<Mutex<Desktop>>();
                let result =
                    workspace_request(&state, generation, Command::AllowRemoteControl { enabled })
                        .await;
                if !matches!(result, Ok(Reply::RemoteControlPreferenceSaved))
                    && let Ok(mut desktop) = state.lock()
                {
                    desktop.problem = Some(Problem::LocalPreferencesUnavailable);
                    windows::restore(&app);
                }
            });
        }
        if exit_result == Some(true) {
            app.exit(0);
            return;
        }
        if exit_result == Some(false) {
            windows::restore(&app);
        }
        host_popups.update(&app, &tray, host_views);
        if last.as_ref() != Some(&view) {
            let _ = app.emit_to("main", "snapshot-changed", ());
            last = Some(view);
        }
    }
}

fn installation(
    path: &Path,
    activate: bool,
) -> Result<(PathBuf, DesktopLease, Option<DesktopInstance>), Box<dyn std::error::Error>> {
    if !path.is_absolute() {
        return Err(io::Error::other("state-dir must be absolute").into());
    }
    let startup = InstallationStartup::acquire(&std::env::current_exe()?)?;
    let directory = startup.state_directory(path)?;
    let lease = DesktopLease::acquire(&directory)?;
    drop(startup);
    let instance = if activate {
        DesktopInstance::acquire_or_activate(&directory)?
    } else {
        None
    };
    Ok((directory, lease, instance))
}

pub(super) fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = Args::parse();
    let path = match args.state_dir {
        Some(path) => path,
        None => nestlink_desktop_bridge::default_state_directory()?,
    };
    let (directory, _lease, instance) = installation(&path, args.native_file_selector.is_none())?;
    picker::configure_maintenance_directory(&directory)?;
    if let Some(kind) = args.native_file_selector {
        std::process::exit(picker::run_selector(&kind));
    }
    let Some(_instance) = instance else {
        if let Some(link) = args.connection_link {
            link.post(&directory)?;
        }
        return Ok(());
    };
    let mut desktop = Desktop::new(directory.clone());
    if let Some(link) = args.connection_link.take() {
        desktop.pending_link = Some(deep_link::Pending::new(link));
        args.background = false;
    }
    tauri::Builder::default()
        .manage(Mutex::new(desktop))
        .setup(move |app| {
            let window = app
                .config()
                .app
                .windows
                .first()
                .ok_or_else(|| io::Error::other("workspace window configuration missing"))?;
            let window = WebviewWindowBuilder::from_config(app, window)?
                .data_directory(directory.join("webview"))
                .visible(!args.background)
                .on_navigation(bundled_page)
                .on_new_window(|_, _| NewWindowResponse::Deny)
                .build()?;
            let close_requested = Arc::new(AtomicBool::new(false));
            let tray = windows::install_tray(app.handle(), &window, close_requested.clone());
            host_windows::install(app.handle(), &directory)?;
            if args.background && !windows::available(&tray) {
                window.show()?;
            }
            tauri::async_runtime::spawn(publish_updates(
                app.handle().clone(),
                directory,
                tray,
                close_requested,
            ));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            snapshot,
            submit,
            device_thumbnail,
            window_control,
            host_notice,
            host_action,
            host_drag
        ])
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
