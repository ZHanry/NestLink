//! Controller-side progression through the daemon's existing remote actions.
use crate::Bridge;
use nestlink_app_core::{
    Action, Failure, FailureKind, NativeSessionCleanup, NativeSessionStatus, OperationKind,
    OperationResult, OperationStatus, PublicOutput, RemoteAccess, Snapshot,
};
use nestlink_app_ipc::wire::Command;
use nestlink_protocol::ErrorCode;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    Requesting,
    Approval,
    Permit,
    Connecting,
    Connected,
    Ended,
    Failed,
}

pub enum ConnectionError {
    QueueUnavailable,
    ActionRejected(Option<String>),
    Operation(Box<OperationResult>),
    Session(Failure),
    MissingRequest,
    TimedOut,
    AccessEnded,
}

pub struct ConnectionOptions {
    pub device_id: String,
    pub permissions: Vec<i32>,
    pub path_mode: String,
    pub access: RemoteAccess,
    pub relay_node_id: Option<String>,
}

pub struct ReadySession {
    pub request_id: String,
    pub connection_generation: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Revocation {
    NotRequested,
    Pending(u64),
    Succeeded,
    Failed,
}

pub struct ConnectionFlow {
    route_timed_out: bool,
    revocation: Revocation,
    stage: Stage,
    request: Option<String>,
    submission: Option<u64>,
    deadline: Instant,
    next_poll: Instant,
    requests_read: u64,
    error: Option<ConnectionError>,
    opened: bool,
    relay_node_id: Option<String>,
}

impl ConnectionFlow {
    pub fn start(bridge: &Bridge, snapshot: &Snapshot, options: ConnectionOptions) -> Self {
        Self::start_request(
            bridge,
            snapshot,
            Action::RequestRemote {
                host_device_id: options.device_id,
                permissions: options.permissions,
                path_mode: options.path_mode,
                access: options.access,
            },
            options.relay_node_id,
        )
    }

    pub fn start_request(
        bridge: &Bridge,
        snapshot: &Snapshot,
        action: Action,
        relay_node_id: Option<String>,
    ) -> Self {
        let submission = bridge.submit_tracked(snapshot.generation, Command::Submit { action });
        let now = Instant::now();
        Self {
            route_timed_out: false,
            revocation: Revocation::NotRequested,
            stage: if submission.is_some() {
                Stage::Requesting
            } else {
                Stage::Failed
            },
            request: None,
            submission,
            deadline: now + Duration::from_secs(120),
            next_poll: now,
            requests_read: snapshot.management_updates.requests_changed,
            error: submission
                .is_none()
                .then_some(ConnectionError::QueueUnavailable),
            opened: false,
            relay_node_id,
        }
    }

    pub fn stage(&self) -> Stage {
        self.stage
    }

    pub fn request_id(&self) -> Option<&str> {
        self.request.as_deref()
    }

    pub fn error(&self) -> Option<&ConnectionError> {
        self.error.as_ref()
    }

    /// Do not send the user to a relay for rejected credentials, consent,
    /// expiration, codecs or an unavailable control service.
    pub fn route_failed(&self) -> bool {
        match self.error() {
            Some(ConnectionError::Session(error)) => route_failure(error),
            Some(ConnectionError::Operation(result)) => {
                result.kind == OperationKind::StartNativeSession
                    && result.failure.as_ref().is_some_and(route_failure)
            }
            Some(ConnectionError::TimedOut) => self.route_timed_out,
            _ => false,
        }
    }

    pub fn is_busy(&self) -> bool {
        !matches!(self.stage, Stage::Failed | Stage::Connected | Stage::Ended)
    }

    pub fn reject(&mut self, submission: u64, reason: Option<String>) -> bool {
        if self.revocation == Revocation::Pending(submission) {
            self.revocation = Revocation::Failed;
            return true;
        }
        if self.submission != Some(submission) {
            return false;
        }
        self.fail(ConnectionError::ActionRejected(reason));
        true
    }

    pub fn complete(&mut self, submission: u64, result: &OperationResult) -> bool {
        if self.revocation == Revocation::Pending(submission) {
            self.revocation = if result.kind == OperationKind::RevokeRemote
                && result.status == OperationStatus::Succeeded
            {
                Revocation::Succeeded
            } else {
                Revocation::Failed
            };
            return true;
        }
        if self.submission != Some(submission) {
            return false;
        }
        self.submission = None;
        if result.status != OperationStatus::Succeeded {
            self.fail(ConnectionError::Operation(Box::new(result.clone())));
            return true;
        }
        match result.kind {
            OperationKind::RequestRemote => {
                if let PublicOutput::Created { id } = &result.output {
                    self.request = Some(id.clone());
                    self.stage = Stage::Approval;
                } else {
                    self.fail(ConnectionError::MissingRequest);
                }
            }
            OperationKind::IssueRemotePermit => self.stage = Stage::Approval,
            OperationKind::StartNativeSession => self.stage = Stage::Connected,
            _ => {}
        }
        true
    }

    pub fn advance(&mut self, bridge: &Bridge, snapshot: &Snapshot) -> Option<ReadySession> {
        let now = Instant::now();
        if self.stage == Stage::Connected
            && let Some(session) = snapshot
                .native_session
                .data
                .as_ref()
                .filter(|session| Some(session.request_id.as_str()) == self.request.as_deref())
        {
            match session.status {
                NativeSessionStatus::Connected if !self.opened => {
                    self.opened = true;
                    return Some(ReadySession {
                        request_id: session.request_id.clone(),
                        connection_generation: session.connection_generation,
                    });
                }
                NativeSessionStatus::Stopped => self.stage = Stage::Ended,
                NativeSessionStatus::Failed => {
                    self.stage = Stage::Failed;
                    self.error = session.failure.clone().map(ConnectionError::Session);
                }
                _ => {}
            }
        }
        if now >= self.deadline
            && (self.is_busy() || (self.stage == Stage::Connected && !self.opened))
            && (self.request.is_some() || self.submission.is_none())
        {
            self.route_timed_out = matches!(self.stage, Stage::Connecting | Stage::Connected);
            self.prepare_restart(bridge, snapshot);
            self.fail(ConnectionError::TimedOut);
            return None;
        }
        if !self.is_busy() || self.submission.is_some() {
            return None;
        }
        let id = self.request.clone()?;
        let current = snapshot
            .selected_request
            .data
            .as_deref()
            .filter(|request| request.id == id);
        let updates = snapshot.management_updates;
        let action = match current {
            Some(request)
                if matches!(request.status.as_str(), "denied" | "revoked" | "expired") =>
            {
                self.fail(ConnectionError::AccessEnded);
                None
            }
            Some(request) if request.status == "approved" && request.lease_sequence == 0 => {
                self.stage = Stage::Permit;
                Some(Action::IssueRemotePermit { request_id: id })
            }
            Some(request) if request.status == "approved" && request.lease_sequence > 0 => {
                self.stage = Stage::Connecting;
                Some(Action::StartNativeSession {
                    request_id: id,
                    relay_node_id: self.relay_node_id.clone(),
                })
            }
            _ if snapshot.selected_request.loading.is_none()
                && (updates.requests_changed != self.requests_read
                    || now >= self.next_poll
                        && (!updates.connected
                            || current.is_none()
                            || self.stage != Stage::Approval)) =>
            {
                self.requests_read = updates.requests_changed;
                self.next_poll = now + Duration::from_secs(1);
                Some(Action::InspectRemote { request_id: id })
            }
            _ => None,
        };
        if let Some(action) = action {
            self.submission =
                bridge.submit_tracked(snapshot.generation, Command::Submit { action });
            if self.submission.is_none() {
                self.fail(ConnectionError::QueueUnavailable);
            }
        }
        None
    }

    pub fn cancel(&self, bridge: &Bridge, snapshot: &Snapshot) -> bool {
        self.cancel_tracked(bridge, snapshot).is_some()
    }

    /// A second request must not race the original permit, native owner or
    /// revocation. In particular, reuse the receipt of a timed-out attempt.
    pub fn prepare_restart(&mut self, bridge: &Bridge, snapshot: &Snapshot) {
        if self.revocation != Revocation::NotRequested {
            return;
        }
        if self
            .request
            .as_deref()
            .is_none_or(|id| remote_request_is_terminal(snapshot, id))
        {
            self.revocation = Revocation::Succeeded;
        } else {
            self.revocation = self
                .cancel_tracked(bridge, snapshot)
                .map_or(Revocation::Failed, Revocation::Pending);
        }
    }

    /// None while the daemon has not yet confirmed the previous request ended.
    pub fn restart_ready(&self, snapshot: &Snapshot) -> Option<bool> {
        match self.revocation {
            Revocation::Failed => return Some(false),
            Revocation::Succeeded => (),
            _ => return None,
        }
        let Some(id) = self.request_id() else {
            return Some(true);
        };
        if !remote_request_is_terminal(snapshot, id) || snapshot.native_session.loading.is_some() {
            return None;
        }
        let Some(session) = snapshot
            .native_session
            .data
            .as_deref()
            .filter(|s| s.request_id == id)
        else {
            return Some(!self.opened);
        };
        matches!(
            session.status,
            NativeSessionStatus::Failed | NativeSessionStatus::Stopped
        )
        .then(|| {
            // A failed/cancelled dial never installed a media owner. The
            // core retains the initial Establishing record with no cleanup
            // effects; an attached session always requires its full receipt.
            session_cleanup_succeeded(session)
                || (!self.opened
                    && session.path.is_none()
                    && session.cleanup.is_none()
                    && session.stop_effects.is_none()
                    && session.recovery_chain_origin_generation.is_none()
                    && session.failure.as_ref().is_some_and(|error| {
                        route_failure(error) || error.kind == FailureKind::NativeSessionCancelled
                    }))
        })
    }

    fn cancel_tracked(&self, bridge: &Bridge, snapshot: &Snapshot) -> Option<u64> {
        let request_id = self.request.as_ref()?;
        if self.stage == Stage::Connecting
            && let Some(operation) = snapshot.native_session.loading
        {
            bridge.submit(snapshot.generation, Command::Cancel { operation });
        }
        if let Some(session) = snapshot.native_session.data.as_ref().filter(|session| {
            session.request_id == *request_id
                && matches!(
                    session.status,
                    NativeSessionStatus::Establishing | NativeSessionStatus::Connected
                )
        }) {
            bridge.submit(
                snapshot.generation,
                Command::Submit {
                    action: Action::StopNativeSession {
                        request_id: request_id.clone(),
                        connection_generation: session.connection_generation,
                    },
                },
            );
        }
        bridge.submit_tracked(
            snapshot.generation,
            Command::Submit {
                action: Action::RevokeRemote {
                    request_id: request_id.clone(),
                },
            },
        )
    }

    fn fail(&mut self, error: ConnectionError) {
        self.submission = None;
        self.stage = Stage::Failed;
        self.error = Some(error);
    }
}

pub fn session_cleanup_succeeded(session: &nestlink_app_core::NativeSessionView) -> bool {
    if !matches!(
        session.status,
        NativeSessionStatus::Stopped | NativeSessionStatus::Failed
    ) {
        return false;
    }
    match session.cleanup {
        Some(NativeSessionCleanup::NotAttached) => true,
        Some(NativeSessionCleanup::Succeeded) => session.stop_effects.is_some_and(|effects| {
            effects.cancel_channels
                && effects.release_inputs
                && effects.discard_queues
                && effects.close_allocations
        }),
        Some(NativeSessionCleanup::Failed) | None => false,
    }
}

pub fn remote_request_is_terminal(snapshot: &Snapshot, request_id: &str) -> bool {
    snapshot
        .selected_request
        .data
        .as_ref()
        .filter(|request| request.id == request_id)
        .map(|request| request.status.as_str())
        .or_else(|| {
            snapshot
                .requests
                .data
                .as_deref()?
                .iter()
                .find(|request| request.id == request_id)
                .map(|request| request.status.as_str())
        })
        .is_some_and(|status| matches!(status, "revoked" | "denied" | "expired"))
}

fn route_failure(failure: &Failure) -> bool {
    failure.status.is_none()
        && matches!(
            (failure.kind, failure.code),
            (
                FailureKind::Transport,
                Some(
                    ErrorCode::DirectUnavailable
                        | ErrorCode::TurnUnreachable
                        | ErrorCode::RelayUnavailable
                )
            ) | (
                FailureKind::IceConnection | FailureKind::Timeout | FailureKind::NetworkChanged,
                None
            )
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn restart_waits_for_revocation_and_fails_closed_on_rejection() {
        let mut bridge = Bridge::for_layout(Snapshot::default());
        bridge.layout_enable_commands();
        let snapshot = Snapshot::default();
        let mut flow = ConnectionFlow::start(
            &bridge,
            &snapshot,
            ConnectionOptions {
                device_id: "host".into(),
                permissions: vec![1],
                path_mode: "direct_only".into(),
                access: RemoteAccess::LocalApproval,
                relay_node_id: None,
            },
        );
        assert!(
            matches!(bridge.layout_submission(), Some((_, Command::Submit {
            action: Action::RequestRemote { path_mode, .. }
        })) if path_mode == "direct_only")
        );
        flow.stage = Stage::Approval;
        flow.request = Some("old".into());
        flow.submission = None;
        flow.prepare_restart(&bridge, &snapshot);
        flow.prepare_restart(&bridge, &snapshot);
        let Some((
            receipt,
            Command::Submit {
                action: Action::RevokeRemote { request_id },
            },
        )) = bridge.layout_submission()
        else {
            panic!("expected a tracked revocation")
        };
        assert_eq!(request_id, "old");
        assert!(bridge.layout_submission().is_none());
        assert!(!flow.reject(receipt + 1, None));
        assert_eq!(flow.restart_ready(&snapshot), None);
        assert!(flow.reject(receipt, None));
        assert_eq!(flow.restart_ready(&snapshot), Some(false));
        assert!(bridge.layout_submission().is_none());
    }

    #[test]
    fn route_suggestions_are_limited_to_transport_errors() {
        let failure = |kind| Failure {
            kind,
            status: None,
            code: None,
        };
        assert!(route_failure(&failure(FailureKind::IceConnection)));
        assert!(route_failure(&failure(FailureKind::NetworkChanged)));
        assert!(route_failure(&Failure {
            code: Some(ErrorCode::DirectUnavailable),
            ..failure(FailureKind::Transport)
        }));
        assert!(!route_failure(&Failure {
            code: Some(ErrorCode::IdentityMismatch),
            ..failure(FailureKind::Transport)
        }));
        for kind in [
            FailureKind::Rejected,
            FailureKind::SignInRequired,
            FailureKind::PermitExpired,
            FailureKind::NativeSessionCancelled,
            FailureKind::Trust,
            FailureKind::Invalid,
        ] {
            assert!(!route_failure(&failure(kind)));
        }
        assert!(!route_failure(&Failure {
            status: Some(403),
            ..failure(FailureKind::Transport)
        }));
    }
}
