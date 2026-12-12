use super::session_history::{ObservedSession, observed_route};
use nestlink_app_core::{
    Action, BrowserHostStatus, NativeSessionStatus, OperationResult, OperationStatus, Page,
    RemoteEffect, Snapshot,
};
use nestlink_app_ipc::wire::Command;
use nestlink_desktop_bridge::Bridge;
use nestlink_protocol::{
    Permission,
    api::{ApprovalChoice, RemoteView, TrustChoice},
    media_authority::FrozenMediaScope,
    permissions::HostPermissionGroup,
};
use nestlink_ui_model::{
    HostAction, HostNotice, HostPermission, HostRequestView, HostSessionPermission,
    HostSessionPhase, HostSessionView, HostTrust, Problem,
};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const APPROVAL_TIME: Duration = Duration::from_secs(15);

#[derive(Default)]
pub(super) struct Host {
    next_ticket: u32,
    generation: Option<u64>,
    request: Option<Request>,
    session: Option<Session>,
    trust: Option<Trust>,
}

struct Request {
    ticket: u32,
    generation: u64,
    remote: RemoteView,
    deadline: Instant,
    expires_at_ms: u64,
    review: Option<Option<FrozenMediaScope>>,
    inspect: Option<u64>,
    decision: Option<(u64, Option<HostTrust>)>,
    decided: bool,
    retry_at: Instant,
    problem: Option<Problem>,
    automatic: Automatic,
}

/// Requests from the account's own devices can be accepted without a prompt.
/// Trusted-device requests already carry a server-checked trust revision.
#[derive(Debug, PartialEq, Eq)]
enum Automatic {
    /// Not evaluated yet; the card stays hidden while the request is reviewed.
    Unchecked,
    /// Refreshing the account's device list for this request.
    Loading(u64),
    /// The lookup succeeded and confirmed the controller's account.
    OwnDevice,
    /// The local user decides on the card.
    Manual,
    /// An automatic acceptance is in flight or done.
    Accepting,
}

#[derive(PartialEq, Eq)]
struct SessionKey {
    request_id: String,
    connection: u64,
    browser: bool,
}

struct Session {
    ticket: u32,
    generation: u64,
    key: SessionKey,
    phase: HostSessionPhase,
    started_at_ms: Option<u64>,
    pending: Option<u64>,
    problem: Option<Problem>,
}

struct Trust {
    duration: HostTrust,
    request: RemoteView,
    generation: u64,
    pending: Option<(u64, TrustStep)>,
    loaded: bool,
    refreshed_at: Option<Instant>,
    until: Instant,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TrustStep {
    /// Re-read the approved request: the decision's own view predates the
    /// controller's first lease, and the trust write needs that live permit.
    Refresh,
    Load,
    Write,
}

impl Host {
    fn ticket(&mut self) -> u32 {
        self.next_ticket = self.next_ticket.wrapping_add(1);
        self.next_ticket
    }

    pub(super) fn clear(&mut self) {
        self.generation = None;
        self.request = None;
        self.session = None;
        self.trust = None;
    }

    pub(super) fn has_session(&self) -> bool {
        self.session.is_some() || self.request.is_some()
    }

    pub(super) fn views(&self, snapshot: &Snapshot) -> [Option<HostNotice>; 2] {
        [
            self.request_view(snapshot).map(HostNotice::Request),
            self.session_view(snapshot).map(HostNotice::Session),
        ]
    }

    fn request_view(&self, snapshot: &Snapshot) -> Option<HostRequestView> {
        if snapshot.remote_control_paused {
            return None;
        }
        let request = self.request.as_ref()?;
        if request.decided || (Instant::now() >= request.deadline && request.decision.is_none()) {
            return None;
        }
        if request.automatic != Automatic::Manual && request.problem.is_none() {
            return None;
        }
        let media_formats = request
            .review
            .as_ref()
            .and_then(Option::as_ref)
            .and_then(|scope| scope.validate().ok())
            .map(|formats| {
                formats
                    .formats()
                    .iter()
                    .map(|format| {
                        format!(
                            "H.264 · {} × {} · {:.0} fps",
                            format.width,
                            format.height,
                            f64::from(format.frame_rate.numerator)
                                / f64::from(format.frame_rate.denominator)
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        let device = peer_device(snapshot, &request.remote.controller_device_id);
        Some(HostRequestView {
            ticket: request.ticket,
            peer: device
                .map(|device| device.device.name.clone())
                .unwrap_or_default(),
            peer_code: device.and_then(super::pages::connection_code),
            permissions: ui_permissions(&request.remote.permissions),
            media_formats,
            expires_at_ms: request.expires_at_ms,
            review_ready: request.review.is_some(),
            busy: request.decision.is_some(),
            problem: request.problem,
        })
    }

    fn session_view(&self, snapshot: &Snapshot) -> Option<HostSessionView> {
        let session = self.session.as_ref()?;
        let peer_id = session_peer_id(snapshot, &session.key);
        let permissions = session_permissions(snapshot, &session.key);
        Some(HostSessionView {
            ticket: session.ticket,
            peer: peer_id
                .and_then(|id| peer_device(snapshot, id))
                .map(|device| device.device.name.clone())
                .unwrap_or_default(),
            permissions: ui_permissions(permissions),
            phase: session.phase,
            started_at_ms: session.started_at_ms,
            busy: session.pending.is_some(),
            problem: session.problem,
        })
    }

    pub(super) fn sharing_session<'a>(
        &'a self,
        snapshot: &'a Snapshot,
    ) -> Option<ObservedSession<'a>> {
        let session = self
            .session
            .as_ref()
            .filter(|session| session.phase == HostSessionPhase::Sharing)?;
        let device =
            session_peer_id(snapshot, &session.key).and_then(|id| peer_device(snapshot, id));
        let route = if session.key.browser {
            snapshot
                .browser_host
                .data
                .as_ref()
                .and_then(|view| view.path)
        } else {
            snapshot
                .native_session
                .data
                .as_ref()
                .and_then(|view| view.path)
        };
        Some(ObservedSession {
            request_id: &session.key.request_id,
            device_id: device.map(|device| device.device.id.as_str()),
            name: device.map(|device| device.device.name.as_str()),
            files_only: nestlink_protocol::files::file_session_permission(session_permissions(
                snapshot,
                &session.key,
            ))
            .is_some(),
            route: observed_route(route),
        })
    }

    pub(super) fn update(&mut self, bridge: &Bridge, snapshot: &Snapshot) {
        if self.generation != Some(snapshot.generation) {
            self.clear();
            self.generation = Some(snapshot.generation);
        }
        let in_flight = self
            .request
            .as_ref()
            .is_some_and(|request| request.decision.is_some());
        let current = self
            .request
            .as_ref()
            .and_then(|saved| {
                incoming_requests(snapshot).find(|request| identical_offer(request, &saved.remote))
            })
            .or_else(|| {
                (!in_flight)
                    .then(|| incoming_requests(snapshot).next())
                    .flatten()
            });
        if let Some(remote) = current {
            if self
                .request
                .as_ref()
                .is_none_or(|request| !identical_offer(&request.remote, remote))
            {
                let ticket = self.ticket();
                self.request = Some(Request::new(ticket, snapshot.generation, remote.clone()));
            }
        } else if self
            .request
            .as_ref()
            .is_none_or(|request| request.decision.is_none())
        {
            // A successful decision can remove the row before its notice is delivered.
            self.request = None;
        }
        if let Some(request) = &mut self.request {
            request.advance(bridge, snapshot);
        }

        if let Some((key, phase)) =
            current_session(snapshot, self.session.as_ref().map(|session| &session.key))
        {
            if self
                .session
                .as_ref()
                .is_none_or(|session| session.key != key)
            {
                self.session = Some(Session {
                    ticket: self.ticket(),
                    generation: snapshot.generation,
                    key,
                    phase,
                    started_at_ms: None,
                    pending: None,
                    problem: None,
                });
            }
            if let Some(session) = &mut self.session {
                session.phase = phase;
                if phase == HostSessionPhase::Sharing && session.started_at_ms.is_none() {
                    session.started_at_ms = Some(unix_ms());
                }
            }
        } else {
            self.session = None;
        }
        if let Some(trust) = &mut self.trust {
            if trust.generation != snapshot.generation || Instant::now() >= trust.until {
                self.trust = None;
            } else if let Some(session) = &self.session
                && session.phase == HostSessionPhase::Sharing
                && session.key.request_id == trust.request.id
            {
                trust.advance(bridge, snapshot, &session.key);
            }
        }
    }

    pub(super) fn submit(
        &mut self,
        bridge: &Bridge,
        snapshot: &Snapshot,
        action: HostAction,
    ) -> Result<(), Problem> {
        match action {
            HostAction::Accept {
                ticket,
                permissions,
                trust,
            } => {
                if snapshot.remote_control_paused {
                    return Err(Problem::AccessDenied);
                }
                let request = self
                    .request
                    .as_mut()
                    .filter(|request| request.ticket == ticket)
                    .ok_or(Problem::StaleView)?;
                request.decide(bridge, snapshot, Some(permissions), trust, false)
            }
            HostAction::Reject { ticket } => {
                let request = self
                    .request
                    .as_mut()
                    .filter(|request| request.ticket == ticket)
                    .ok_or(Problem::StaleView)?;
                request.decide(bridge, snapshot, None, None, false)
            }
            HostAction::End { ticket } | HostAction::Revoke { ticket, .. } => {
                let session = self
                    .session
                    .as_mut()
                    .filter(|session| session.ticket == ticket)
                    .ok_or(Problem::StaleView)?;
                if session.generation != snapshot.generation
                    || current_session(snapshot, Some(&session.key))
                        .is_none_or(|(key, _)| key != session.key)
                {
                    return Err(Problem::StaleView);
                }
                if session.pending.is_some() || session.phase == HostSessionPhase::Ending {
                    return Err(Problem::Busy);
                }
                let action = if let HostAction::Revoke { permission, .. } = action {
                    if session.phase != HostSessionPhase::Sharing
                        || !permission
                            .granted(&ui_permissions(session_permissions(snapshot, &session.key)))
                    {
                        return Err(Problem::AccessDenied);
                    }
                    Action::RevokeHostPermission {
                        request_id: session.key.request_id.clone(),
                        connection_generation: session.key.connection,
                        browser: session.key.browser,
                        group: match permission {
                            HostSessionPermission::Input => HostPermissionGroup::Input,
                            HostSessionPermission::Clipboard => HostPermissionGroup::Clipboard,
                            HostSessionPermission::Files => HostPermissionGroup::Files,
                        },
                    }
                } else if session.key.browser {
                    Action::StopBrowserHost {
                        request_id: session.key.request_id.clone(),
                        connection_generation: session.key.connection,
                    }
                } else {
                    Action::StopNativeSession {
                        request_id: session.key.request_id.clone(),
                        connection_generation: session.key.connection,
                    }
                };
                session.pending = Some(queue(bridge, snapshot, action)?);
                session.problem = None;
                Ok(())
            }
        }
    }

    pub(super) fn completed(&mut self, id: u64, result: &OperationResult, snapshot: &Snapshot) {
        let succeeded = result.status == OperationStatus::Succeeded;
        if let Some(request) = &mut self.request
            && request.generation == result.generation
        {
            if request.automatic == Automatic::Loading(id) {
                request.automatic = automatic_after_lookup(snapshot, &request.remote, succeeded);
                return;
            }
            if request.inspect == Some(id) {
                request.inspect = None;
                if succeeded
                    && snapshot
                        .selected_request
                        .data
                        .as_ref()
                        .is_some_and(|selected| identical_offer(&request.remote, selected))
                {
                    request.review = snapshot.selected_media_scope.data.as_deref().cloned();
                    request.problem = None;
                } else {
                    request.problem = Some(Problem::OperationFailed);
                }
                return;
            }
            if let Some((decision, trust)) = request.decision
                && decision == id
            {
                request.decision = None;
                request.decided = succeeded || result.remote_effect == RemoteEffect::Committed;
                if request.decided
                    && let Some(duration) = trust
                {
                    self.trust = Some(Trust {
                        duration,
                        request: request.remote.clone(),
                        generation: request.generation,
                        pending: None,
                        loaded: false,
                        refreshed_at: None,
                        until: Instant::now() + Duration::from_secs(120),
                    });
                } else if !request.decided {
                    request.problem = Some(Problem::OperationFailed);
                    request.automatic = Automatic::Manual;
                }
                return;
            }
        }
        self.finish_other(
            id,
            succeeded || result.remote_effect == RemoteEffect::Committed,
        );
    }

    pub(super) fn rejected(&mut self, id: u64) {
        if let Some(request) = &mut self.request {
            if request.automatic == Automatic::Loading(id) {
                request.automatic = Automatic::Manual;
                return;
            }
            if request.inspect == Some(id) {
                request.inspect = None;
                request.problem = Some(Problem::OperationFailed);
                return;
            }
            if request.decision.is_some_and(|(decision, _)| decision == id) {
                request.decision = None;
                request.problem = Some(Problem::OperationFailed);
                request.automatic = Automatic::Manual;
                return;
            }
        }
        self.finish_other(id, false);
    }

    fn finish_other(&mut self, id: u64, succeeded: bool) {
        if let Some(session) = &mut self.session
            && session.pending == Some(id)
        {
            session.pending = None;
            if !succeeded {
                session.problem = Some(Problem::OperationFailed);
            }
        }
        if let Some(trust) = &mut self.trust
            && let Some((pending, step)) = trust.pending
            && pending == id
        {
            if succeeded && step == TrustStep::Refresh {
                trust.pending = None;
            } else if succeeded && step == TrustStep::Load {
                trust.pending = None;
                trust.loaded = true;
            } else {
                if !succeeded
                    && let Some(session) = &mut self.session
                    && session.key.request_id == trust.request.id
                {
                    session.problem = Some(Problem::OperationFailed);
                }
                self.trust = None;
            }
        }
    }
}

impl Request {
    fn new(ticket: u32, generation: u64, remote: RemoteView) -> Self {
        let now = Instant::now();
        let milliseconds = unix_ms();
        let lifetime = APPROVAL_TIME.min(Duration::from_millis(
            remote.expires_at_unix_ms.saturating_sub(milliseconds),
        ));
        Self {
            ticket,
            generation,
            remote,
            deadline: now + lifetime,
            expires_at_ms: milliseconds.saturating_add(lifetime.as_millis() as u64),
            review: None,
            inspect: None,
            decision: None,
            decided: false,
            retry_at: now,
            problem: None,
            automatic: Automatic::Unchecked,
        }
    }

    fn advance(&mut self, bridge: &Bridge, snapshot: &Snapshot) {
        let now = Instant::now();
        if self.generation != snapshot.generation
            || self.decided
            || self.decision.is_some()
            || self.inspect.is_some()
            || now < self.retry_at
        {
            return;
        }
        if self.review.is_none() {
            self.retry_at = now + Duration::from_secs(1);
            self.inspect = queue(
                bridge,
                snapshot,
                Action::InspectRemote {
                    request_id: self.remote.id.clone(),
                },
            )
            .ok();
        } else if now >= self.deadline {
            self.retry_at = now + Duration::from_secs(1);
            let _ = self.decide(bridge, snapshot, None, None, true);
        } else {
            self.automate(bridge, snapshot);
        }
    }

    /// Accept a freshly confirmed device in the signed-in account. Other
    /// pending requests need the card because they have no server trust revision.
    fn automate(&mut self, bridge: &Bridge, snapshot: &Snapshot) {
        self.automatic = match self.automatic {
            Automatic::Unchecked => queue(
                bridge,
                snapshot,
                Action::Load {
                    page: Page::Devices,
                },
            )
            .map_or(Automatic::Manual, Automatic::Loading),
            Automatic::OwnDevice => {
                let permissions = ui_permissions(&self.remote.permissions);
                match self.decide(bridge, snapshot, Some(permissions), None, false) {
                    Ok(()) => Automatic::Accepting,
                    Err(_) => Automatic::Manual,
                }
            }
            Automatic::Loading(_) | Automatic::Manual | Automatic::Accepting => return,
        };
    }

    fn decide(
        &mut self,
        bridge: &Bridge,
        snapshot: &Snapshot,
        selected: Option<Vec<HostPermission>>,
        trust: Option<HostTrust>,
        expired: bool,
    ) -> Result<(), Problem> {
        if self.generation != snapshot.generation
            || self.decided
            || !incoming_requests(snapshot).any(|request| identical_offer(&self.remote, request))
            || (!expired && Instant::now() >= self.deadline)
        {
            return Err(Problem::StaleView);
        }
        if self.decision.is_some() {
            return Err(Problem::Busy);
        }
        let review = self.review.as_ref().ok_or(Problem::Busy)?;
        let choice = match selected {
            Some(permissions) => {
                let permissions = approve_permissions(&self.remote.permissions, permissions)
                    .ok_or(Problem::AccessDenied)?;
                ApprovalChoice {
                    approved: true,
                    permissions,
                    paths: self.remote.paths.clone(),
                }
            }
            None => ApprovalChoice {
                approved: false,
                permissions: Vec::new(),
                paths: Vec::new(),
            },
        };
        let remember = trust.filter(|_| choice.approved);
        let action = if let Some(reviewed_scope) = review {
            Action::ApproveMediaRemote {
                request_id: self.remote.id.clone(),
                expected_nonce: self.remote.nonce.clone(),
                expected_policy_revision: self.remote.policy_revision,
                choice,
                reviewed_scope: reviewed_scope.clone(),
            }
        } else {
            Action::ApproveRemote {
                request_id: self.remote.id.clone(),
                expected_nonce: self.remote.nonce.clone(),
                expected_policy_revision: self.remote.policy_revision,
                choice,
            }
        };
        self.decision = Some((queue(bridge, snapshot, action)?, remember));
        self.problem = None;
        Ok(())
    }
}

impl Trust {
    fn advance(&mut self, bridge: &Bridge, snapshot: &Snapshot, key: &SessionKey) {
        if self.pending.is_some() {
            return;
        }
        let Some(approved) = selected_session(snapshot, key).filter(|request| {
            request.host_device_id == self.request.host_device_id
                && request.controller_device_id == self.request.controller_device_id
        }) else {
            return;
        };
        if approved.lease_sequence == 0 {
            // The view stored by the approval predates the first lease, and
            // nothing else re-reads it while the session runs.
            if self
                .refreshed_at
                .is_some_and(|at| at.elapsed() < Duration::from_secs(1))
            {
                return;
            }
            self.refreshed_at = Some(Instant::now());
            self.pending = queue(
                bridge,
                snapshot,
                Action::InspectRemote {
                    request_id: approved.id.clone(),
                },
            )
            .ok()
            .map(|id| (id, TrustStep::Refresh));
            return;
        }
        let step = if self.loaded {
            TrustStep::Write
        } else {
            TrustStep::Load
        };
        let action = if step == TrustStep::Write {
            let Some(devices) = snapshot
                .trusted_devices
                .data
                .as_ref()
                .filter(|devices| devices.host_device_id == approved.host_device_id)
            else {
                return;
            };
            let expected_revision = devices
                .devices
                .iter()
                .find(|device| device.controller_device_id == approved.controller_device_id)
                .map_or(0, |device| device.revision);
            Action::TrustRemote {
                request_id: approved.id.clone(),
                choice: TrustChoice {
                    expected_revision,
                    expires_at_unix_ms: unix_ms().saturating_add(self.duration.duration_ms()),
                },
            }
        } else {
            Action::LoadTrustedDevices {
                host_device_id: approved.host_device_id.clone(),
            }
        };
        self.pending = queue(bridge, snapshot, action).ok().map(|id| (id, step));
    }
}

fn incoming_requests(snapshot: &Snapshot) -> impl Iterator<Item = &RemoteView> {
    let local = snapshot
        .installation
        .as_ref()
        .map(|install| install.device_id.as_str());
    let now = unix_ms();
    snapshot
        .requests
        .data
        .as_deref()
        .into_iter()
        .flatten()
        .filter(move |request| {
            !snapshot.remote_control_paused
                && Some(request.host_device_id.as_str()) == local
                && Some(request.controller_device_id.as_str()) != local
                && request.status == "pending"
                && request.expires_at_unix_ms > now
        })
}

fn identical_offer(a: &RemoteView, b: &RemoteView) -> bool {
    a.id == b.id
        && a.nonce == b.nonce
        && a.policy_revision == b.policy_revision
        && a.host_device_id == b.host_device_id
        && a.controller_device_id == b.controller_device_id
        && a.connection_generation == b.connection_generation
        && a.permissions == b.permissions
        && a.paths == b.paths
        && a.expires_at_unix_ms == b.expires_at_unix_ms
        && b.status == "pending"
}

fn automatic_after_lookup(snapshot: &Snapshot, request: &RemoteView, succeeded: bool) -> Automatic {
    if succeeded
        && peer_device(snapshot, &request.controller_device_id)
            .is_some_and(|device| !device.revoked)
    {
        Automatic::OwnDevice
    } else {
        Automatic::Manual
    }
}

fn selected_session<'a>(snapshot: &'a Snapshot, key: &SessionKey) -> Option<&'a RemoteView> {
    snapshot.selected_request.data.as_deref().filter(|request| {
        request.id == key.request_id
            && request.connection_generation == key.connection
            && request.status == "approved"
            && snapshot
                .installation
                .as_ref()
                .is_some_and(|install| install.device_id == request.host_device_id)
    })
}

fn current_session(
    snapshot: &Snapshot,
    last: Option<&SessionKey>,
) -> Option<(SessionKey, HostSessionPhase)> {
    if let Some(host) = snapshot.browser_host.data.as_ref() {
        let phase = match host.status {
            BrowserHostStatus::Establishing => Some(HostSessionPhase::Preparing),
            BrowserHostStatus::Connected => Some(HostSessionPhase::Sharing),
            BrowserHostStatus::Stopping => Some(HostSessionPhase::Ending),
            _ => None,
        };
        if let Some(phase) = phase {
            return Some((
                SessionKey {
                    request_id: host.request_id.clone(),
                    connection: host.connection_generation,
                    browser: true,
                },
                phase,
            ));
        }
    }
    let session = snapshot.native_session.data.as_ref()?;
    let key = SessionKey {
        request_id: session.request_id.clone(),
        connection: session.connection_generation,
        browser: false,
    };
    let locally_hosted = last == Some(&key)
        || session.host_view_authorized
        || selected_session(snapshot, &key).is_some()
        || snapshot.native_offline.as_ref().is_some_and(|offline| {
            offline.is_host
                && offline.request_id == key.request_id
                && offline.connection_generation == key.connection
        });
    if !locally_hosted {
        return None;
    }
    let phase = match session.status {
        NativeSessionStatus::Establishing => HostSessionPhase::Preparing,
        NativeSessionStatus::Connected => HostSessionPhase::Sharing,
        NativeSessionStatus::Stopping => HostSessionPhase::Ending,
        _ => return None,
    };
    Some((key, phase))
}

fn peer_device<'a>(
    snapshot: &'a Snapshot,
    id: &str,
) -> Option<&'a nestlink_protocol::api::DeviceView> {
    snapshot
        .devices
        .data
        .as_deref()
        .into_iter()
        .flatten()
        .find(|device| device.device.id == id)
}

fn session_peer_id<'a>(snapshot: &'a Snapshot, key: &SessionKey) -> Option<&'a str> {
    if key.browser {
        snapshot
            .browser_host
            .data
            .as_ref()
            .and_then(|host| host.binding.as_ref())
            .map(|binding| binding.controller_device_id.as_str())
    } else {
        None
    }
    .or_else(|| {
        selected_session(snapshot, key).map(|request| request.controller_device_id.as_str())
    })
}

fn session_permissions<'a>(snapshot: &'a Snapshot, key: &SessionKey) -> &'a [i32] {
    if key.browser {
        snapshot
            .browser_host
            .data
            .as_ref()
            .filter(|host| {
                host.request_id == key.request_id && host.connection_generation == key.connection
            })
            .map(|host| host.host_permissions.as_slice())
    } else {
        snapshot
            .native_session
            .data
            .as_ref()
            .filter(|host| {
                host.request_id == key.request_id && host.connection_generation == key.connection
            })
            .map(|host| host.host_permissions.as_slice())
    }
    .unwrap_or_default()
}

fn queue(bridge: &Bridge, snapshot: &Snapshot, action: Action) -> Result<u64, Problem> {
    bridge
        .submit_tracked(snapshot.generation, Command::Submit { action })
        .ok_or(Problem::Busy)
}

pub(super) fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| u64::try_from(elapsed.as_millis()).ok())
        .unwrap_or(u64::MAX)
}

const PERMISSIONS: [(Permission, HostPermission); 7] = [
    (Permission::View, HostPermission::Screen),
    (Permission::Input, HostPermission::Input),
    (Permission::Audio, HostPermission::Audio),
    (Permission::FileRead, HostPermission::ReadFiles),
    (Permission::FileWrite, HostPermission::WriteFiles),
    (Permission::ClipboardRead, HostPermission::ReadClipboard),
    (Permission::ClipboardWrite, HostPermission::WriteClipboard),
];

fn ui_permissions(permissions: &[i32]) -> Vec<HostPermission> {
    PERMISSIONS
        .iter()
        .filter_map(|(wire, permission)| {
            permissions.contains(&(*wire as i32)).then_some(*permission)
        })
        .collect()
}

fn approve_permissions(requested: &[i32], selected: Vec<HostPermission>) -> Option<Vec<i32>> {
    let permissions: Vec<_> = PERMISSIONS
        .iter()
        .filter_map(|(wire, permission)| selected.contains(permission).then_some(*wire as i32))
        .collect();
    let files_only = nestlink_protocol::files::file_session_permission(requested).is_some();
    if permissions.len() != selected.len()
        || permissions.iter().any(|value| !requested.contains(value))
        || (files_only && nestlink_protocol::files::file_session_permission(&permissions).is_none())
        || (!files_only && !permissions.contains(&(Permission::View as i32)))
    {
        None
    } else {
        Some(permissions)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nestlink_protocol::api::{DeviceDescriptor, DeviceView, TrustedDeviceView};
    use std::sync::Arc;

    fn request(controller: &str) -> RemoteView {
        RemoteView {
            id: "request".into(),
            controller_device_id: controller.into(),
            host_device_id: "host".into(),
            permissions: vec![Permission::View as i32, Permission::Input as i32],
            paths: vec![nestlink_protocol::Path::Direct as i32],
            nonce: "nonce".into(),
            policy_revision: 1,
            expires_at_unix_ms: 2_000,
            status: "pending".into(),
            lease_sequence: 0,
            connection_generation: 1,
            trust_revision: None,
            password_revision: None,
        }
    }

    fn device(id: &str, revoked: bool) -> DeviceView {
        DeviceView {
            device: DeviceDescriptor {
                id: id.into(),
                name: id.into(),
                platform: "windows".into(),
                public_key: String::new(),
                capabilities: Vec::new(),
                path_mode: "auto".into(),
            },
            revoked,
            online: true,
            last_seen_unix_ms: None,
            connection_code: None,
            thumbnail_unix_ms: None,
        }
    }

    fn trusted(controller: &str, permissions: Vec<i32>, expires_at_unix_ms: u64) -> Snapshot {
        let mut snapshot = Snapshot::default();
        snapshot.trusted_devices.data = Some(Arc::new(nestlink_app_core::TrustedDevices {
            host_device_id: "host".into(),
            devices: vec![TrustedDeviceView {
                host_device_id: "host".into(),
                controller_device_id: controller.into(),
                host_key_sha256: String::new(),
                controller_key_sha256: String::new(),
                permissions,
                paths: vec![
                    nestlink_protocol::Path::Direct as i32,
                    nestlink_protocol::Path::Relay as i32,
                ],
                revision: 1,
                expires_at_unix_ms,
                active: true,
            }],
        }));
        snapshot
    }

    #[test]
    fn own_account_devices_are_accepted_without_a_prompt() {
        let mut snapshot = Snapshot::default();
        snapshot.devices.data = Some(Arc::new(vec![
            device("own", false),
            device("retired", true),
        ]));
        assert_eq!(
            automatic_after_lookup(&snapshot, &request("own"), true),
            Automatic::OwnDevice
        );
        for (controller, succeeded) in [("own", false), ("retired", true), ("other-account", true)]
        {
            assert_eq!(
                automatic_after_lookup(&snapshot, &request(controller), succeeded),
                Automatic::Manual
            );
        }
    }

    #[test]
    fn cached_trust_does_not_approve_an_ordinary_pending_request() {
        let permissions = vec![Permission::View as i32, Permission::Input as i32];
        let snapshot = trusted("peer", permissions, u64::MAX);
        assert_eq!(
            automatic_after_lookup(&snapshot, &request("peer"), true),
            Automatic::Manual
        );
    }

    #[test]
    fn card_selection_cannot_add_capabilities_or_remove_required_screen_permission() {
        let requested = [Permission::View as i32, Permission::Input as i32];
        assert_eq!(
            approve_permissions(
                &requested,
                vec![HostPermission::Screen, HostPermission::Input]
            ),
            Some(requested.to_vec()),
        );
        assert_eq!(
            approve_permissions(
                &requested,
                vec![HostPermission::Screen, HostPermission::Audio]
            ),
            None,
        );
        assert_eq!(
            approve_permissions(&requested, vec![HostPermission::Input]),
            None
        );
        assert_eq!(
            approve_permissions(&requested, vec![HostPermission::Screen; 2]),
            None
        );
    }

    #[test]
    fn file_only_selection_requires_an_offered_file_direction() {
        let requested = [Permission::FileRead as i32, Permission::FileWrite as i32];
        assert_eq!(
            approve_permissions(&requested, vec![HostPermission::ReadFiles]),
            Some(vec![Permission::FileRead as i32]),
        );
        assert_eq!(approve_permissions(&requested, Vec::new()), None);
        assert_eq!(
            approve_permissions(&requested, vec![HostPermission::Screen]),
            None
        );
    }
}
