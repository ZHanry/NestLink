//! Controller-side progression through the daemon's existing remote actions.
use crate::Bridge;
use nestlink_app_core::{
    Action, Failure, NativeSessionStatus, OperationKind, OperationResult, OperationStatus,
    PublicOutput, RemoteAccess, Snapshot,
};
use nestlink_app_ipc::wire::Command;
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

pub struct ConnectionFlow {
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

    pub fn is_busy(&self) -> bool {
        !matches!(self.stage, Stage::Failed | Stage::Connected | Stage::Ended)
    }

    pub fn reject(&mut self, submission: u64, reason: Option<String>) -> bool {
        if self.submission != Some(submission) {
            return false;
        }
        self.fail(ConnectionError::ActionRejected(reason));
        true
    }

    pub fn complete(&mut self, submission: u64, result: &OperationResult) -> bool {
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
            self.cancel(bridge, snapshot);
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
        let Some(request_id) = &self.request else {
            return false;
        };
        if self.stage == Stage::Connecting
            && let Some(operation) = snapshot.native_session.loading
        {
            bridge.submit(snapshot.generation, Command::Cancel { operation });
        }
        if let Some(session) = snapshot.native_session.data.as_ref().filter(|session| {
            session.request_id == *request_id && session.status == NativeSessionStatus::Connected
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
        bridge.submit(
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
