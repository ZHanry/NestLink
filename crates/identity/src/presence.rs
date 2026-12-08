use crate::digest;
use nestlink_protocol::{DeviceAction, DeviceActionClaims, SCHEMA_VERSION, api::Principal};

pub const REPORT_LIFETIME_MS: u64 = 10_000;

/// Bind presence to this device and this particular authenticated login.
/// A presence report signs no remote-access operation or permission.
pub fn transcript(
    deployment_id: String,
    security_epoch: u64,
    principal: &Principal,
    device_id: &str,
    expires_at_unix_ms: u64,
) -> DeviceActionClaims {
    DeviceActionClaims {
        schema_version: SCHEMA_VERSION,
        action: DeviceAction::ReportDevicePresence as i32,
        deployment_id,
        security_epoch,
        account_id: principal.account_id.clone(),
        device_id: device_id.to_owned(),
        resource_id: principal.session_id.clone(),
        challenge: vec![0; 32],
        payload_sha256: digest(&[]).to_vec(),
        expires_at_unix_ms,
    }
}
