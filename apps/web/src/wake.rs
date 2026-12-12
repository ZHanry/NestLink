//! A wake-up intent is not authorization. Only a previously displayed desktop
//! can create one. Every replacement obtains a new permit from the normal API.
use crate::{RemoteDestination, RemoteTarget, SessionOptions, remote_access::RequestedPermissions};
use nestlink_identity::BrowserResumeKey;
use nestlink_protocol::{Permission, diagnostics::ConnectionFailure, valid_id};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

const MAX_AGE: u64 = 12 * 60 * 60 * 1000;
const RETRY_MS: [u64; 8] = [0, 1000, 2000, 4000, 8000, 16000, 30000, 30000];

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Intent {
    pub device: String,
    pub controller: String,
    binding: [u8; 32],
    pub suspended: u64,
    seal: Vec<u8>,
    trusted: bool,
    path: String,
    input: bool,
    audio: bool,
}

pub(crate) fn binding(deployment: &str, account: &str, session: &str) -> [u8; 32] {
    Sha256::digest(format!("nestlink-wake-v1:{deployment}:{account}:{session}")).into()
}

impl Intent {
    pub fn desktop(
        host: &RemoteTarget,
        controller: &str,
        binding: [u8; 32],
        granted: &[i32],
    ) -> Option<Self> {
        let RemoteDestination::Device(device) = &host.destination else {
            return None;
        };
        let requested = host.options.permissions;
        if requested.files_only || !granted.contains(&(Permission::View as i32)) {
            return None;
        }
        let trusted = match host.options.access_method.as_str() {
            "trusted_device" => true,
            "local_approval" => false,
            _ => return None,
        };
        Some(Self {
            device: device.clone(),
            controller: controller.into(),
            binding,
            suspended: 0,
            seal: Vec::new(),
            trusted,
            path: host.options.path_mode.clone(),
            input: requested.input && granted.contains(&(Permission::Input as i32)),
            audio: requested.audio && granted.contains(&(Permission::Audio as i32)),
        })
    }

    fn digest(&self, activity: Option<&str>) -> Option<[u8; 32]> {
        // The task, route, clock and granted subset are all authenticated, not
        // just the account. These bytes are never accepted as a server permit.
        let fields = (
            activity,
            &self.device,
            &self.controller,
            self.binding,
            self.suspended,
            self.trusted,
            &self.path,
            self.input,
            self.audio,
        );
        Some(Sha256::digest(serde_json::to_vec(&fields).ok()?).into())
    }

    pub fn suspend(&mut self, now: u64, activity: Option<&str>, key: &BrowserResumeKey) -> bool {
        self.suspended = now;
        let Some(digest) = self.digest(activity) else {
            return false;
        };
        self.seal = key.seal(&digest);
        true
    }

    pub fn authentic(&self, activity: Option<&str>, key: &BrowserResumeKey) -> bool {
        self.digest(activity)
            .is_some_and(|digest| key.authentic(&digest, &self.seal))
    }

    pub fn valid(&self, now: u64, current: [u8; 32]) -> bool {
        self.binding == current
            && self.fresh(now)
            && valid_id(&self.device)
            && valid_id(&self.controller)
            && self.device != self.controller
            && matches!(self.path.as_str(), "direct_only" | "relay_only")
    }

    pub fn fresh(&self, now: u64) -> bool {
        self.suspended != 0
            && now
                .checked_sub(self.suspended)
                .is_some_and(|age| age < MAX_AGE)
    }

    pub fn target(&self, name: String) -> RemoteTarget {
        RemoteTarget {
            name,
            destination: RemoteDestination::Device(self.device.clone()),
            options: SessionOptions {
                permissions: RequestedPermissions {
                    files_only: false,
                    audio: self.audio,
                    input: self.input,
                    file_read: false,
                    file_write: false,
                    clipboard_read: false,
                    clipboard_write: false,
                },
                access_method: if self.trusted {
                    "trusted_device"
                } else {
                    "local_approval"
                }
                .into(),
                path_mode: self.path.clone(),
            },
        }
    }
}

#[derive(Clone)]
pub(crate) struct Plan {
    pub intent: Intent,
    attempts: usize,
    next: u64,
}

impl Plan {
    pub fn new(intent: Intent) -> Self {
        Self {
            intent,
            attempts: 0,
            next: 0,
        }
    }
    pub fn attempting(&self) -> bool {
        self.attempts != 0
    }
    pub fn exhausted(&self) -> bool {
        self.attempts >= RETRY_MS.len()
    }
    pub fn claim(&mut self, now: u64, foreground: bool, online: bool) -> bool {
        if !foreground || !online || !self.intent.fresh(now) || self.exhausted() || now < self.next
        {
            return false;
        }
        self.attempts += 1;
        self.next = now.saturating_add(RETRY_MS.get(self.attempts).copied().unwrap_or_default());
        true
    }
}

/// A rejected request, an unavailable codec, or a management timeout says
/// nothing about whether a peer-to-peer route can be established.
pub(crate) fn route_failure(failure: Option<ConnectionFailure>) -> bool {
    use ConnectionFailure::*;
    matches!(
        failure,
        Some(IceCheckTimeout | NoSelectedPair | RelayUnavailable)
    )
}

pub(crate) fn transient(failure: ConnectionFailure) -> bool {
    use ConnectionFailure::*;
    matches!(
        failure,
        ManagementTransport
            | OperationTimeout
            | IceCheckTimeout
            | RelayUnavailable
            | NoSelectedPair
            | FirstFrameTimeout
            | HostReadinessTimeout
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::expect_used)]
    use super::*;

    #[test]
    fn fresh_requests_and_restored_routes_never_use_automatic_fallback() {
        assert_eq!(host().options.path_mode, "direct_only");
        let mut intent = ticket();
        intent.path = "direct_preferred".into();
        assert!(!intent.valid(intent.suspended, intent.binding));
    }

    #[test]
    fn only_peer_route_failures_offer_an_alternate_path() {
        use ConnectionFailure::*;
        assert!(route_failure(Some(IceCheckTimeout)));
        assert!(route_failure(Some(NoSelectedPair)));
        for failure in [
            ApprovalRejected,
            ApprovalTimeout,
            AuthorizationRevoked,
            ManagementTransport,
            InvalidAuthorization,
            SignInRequired,
            CodecUnavailable,
            Cancelled,
            FirstFrameTimeout,
        ] {
            assert!(!route_failure(Some(failure)));
        }
        assert!(!route_failure(None));
    }
    const PC: &str = "11111111-1111-4111-8111-111111111111";
    const PHONE: &str = "22222222-2222-4222-8222-222222222222";
    fn host() -> RemoteTarget {
        RemoteTarget {
            name: "not stored".into(),
            destination: RemoteDestination::Device(PC.into()),
            options: SessionOptions::default(),
        }
    }
    fn ticket() -> Intent {
        let mut intent = Intent::desktop(
            &host(),
            PHONE,
            binding("svc", "a", "session-secret"),
            &[Permission::View as i32, Permission::Input as i32],
        )
        .expect("granted desktop");
        intent.suspended = 100;
        intent
    }
    #[test]
    fn sleeps_for_hours_without_spending_attempts_or_changing_identity() {
        let i = ticket();
        let now = 100 + 6 * 3_600_000;
        assert!(i.valid(now, binding("svc", "a", "session-secret")));
        for other in [
            binding("other", "a", "session-secret"),
            binding("svc", "b", "session-secret"),
            binding("svc", "a", "new"),
        ] {
            assert!(!i.valid(now, other));
        }
        assert!(!i.fresh(99));
        assert!(!i.fresh(100 + MAX_AGE));
        let mut p = Plan::new(i);
        for _ in 0..40 {
            assert!(!p.claim(now, false, true));
            assert!(!p.claim(now, true, false));
        }
        assert!(!p.attempting());
        assert!(p.claim(now, true, true));
        assert!(p.attempting());
        assert!(!p.claim(now, true, true));
        assert!(!p.claim(now + 999, true, true));
        assert!(p.claim(now + 1000, true, true));
        for step in 2..8 {
            assert!(p.claim(now + step * 30000, true, true));
        }
        assert!(p.exhausted());
        assert!(!p.claim(now + 900000, true, true));
    }
    #[test]
    fn no_secrets_replayed_keys_files_or_clipboard_in_a_replacement() {
        let mut i = ticket();
        let payload = serde_json::to_string(&i).expect("serialize wake intent");
        assert!(!payload.contains("session-secret") && !payload.contains("not stored"));
        assert_eq!(
            serde_json::from_str::<Intent>(&payload).expect("parse wake intent"),
            i
        );
        assert_eq!(
            i.target(String::new()).options.permissions.scope(),
            [Permission::View as i32, Permission::Input as i32]
        );
        i.path = "unrecognized".into();
        assert!(!i.valid(200, i.binding));
        let mut h = host();
        h.options.access_method = "trusted_device".into();
        h.options.path_mode = "relay_only".into();
        let restored = Intent::desktop(&h, PHONE, i.binding, &[Permission::View as i32])
            .expect("trusted desktop")
            .target(String::new());
        assert_eq!(restored.options.access_method, "trusted_device");
        assert_eq!(restored.options.path_mode, "relay_only");
        assert_eq!(
            restored.options.permissions.scope(),
            [Permission::View as i32]
        );
    }
    #[test]
    fn password_codes_and_file_sessions_never_schedule_recovery() {
        let mut h = host();
        let granted = [Permission::View as i32];
        assert!(Intent::desktop(&h, PHONE, [0; 32], &[]).is_none());
        h.options.permissions.files_only = true;
        assert!(Intent::desktop(&h, PHONE, [0; 32], &granted).is_none());
        h.options.permissions.files_only = false;
        h.options.access_method = "password".into();
        assert!(Intent::desktop(&h, PHONE, [0; 32], &granted).is_none());
        h.options.access_method = "local_approval".into();
        h.destination = RemoteDestination::Code(123456789);
        assert!(Intent::desktop(&h, PHONE, [0; 32], &granted).is_none());
    }
    #[test]
    fn saved_intents_reject_tampering_wrong_activity_and_replaced_controller() {
        let key = nestlink_identity::InstallationIdentity::from_seed([7; 32])
            .browser_resume_key()
            .expect("controller resume key");
        let other = nestlink_identity::InstallationIdentity::from_seed([8; 32])
            .browser_resume_key()
            .expect("alternate controller resume key");
        let mut saved = ticket();
        let task = Some("first-task");
        assert!(saved.suspend(100, task, &key));
        let bytes = serde_json::to_vec(&saved).expect("encode suspended desktop");
        let saved = serde_json::from_slice::<Intent>(&bytes).expect("decode suspended desktop");
        assert!(saved.authentic(task, &key));
        assert!(!saved.authentic(task, &other));
        assert!(!saved.authentic(Some("new-task"), &key));
        assert!(!saved.authentic(None, &key));
        let mutations: [fn(&mut Intent); 9] = [
            |v| v.suspended += 1,
            |v| v.path = "relay_only".into(),
            |v| v.audio = true,
            |v| v.trusted = true,
            |v| v.input = false,
            |v| v.binding[1] ^= 1,
            |v| v.device = PHONE.into(),
            |v| v.controller = PC.into(),
            |v| v.seal.clear(),
        ];
        for mutate in mutations {
            let mut modified = saved.clone();
            mutate(&mut modified);
            assert!(!modified.authentic(task, &key));
        }
    }

    #[test]
    fn rejection_is_not_a_transport_retry() {
        use ConnectionFailure::*;
        for error in [
            AuthorizationRevoked,
            ApprovalRejected,
            SignInRequired,
            InvalidAuthorization,
            InvalidResponse,
            EndpointMismatch,
            ApprovalTimeout,
            Cancelled,
            SignalingRejected,
        ] {
            assert!(!transient(error));
        }
        assert!(transient(ManagementTransport));
        assert!(transient(IceCheckTimeout));
    }
}
