use nestlink_protocol::services::private::*;
#[cfg(not(target_arch = "wasm32"))]
use nestlink_protocol::valid_id;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum PrivateServiceAccessAction {
    Read,
    Grant {
        request: PrivateServiceAclUpdate,
    },
    Revoke {
        rule_id: String,
        expected_exposure_revision: u64,
    },
}

#[cfg(not(target_arch = "wasm32"))]
impl PrivateServiceAccessAction {
    pub(crate) fn valid(&self) -> bool {
        use nestlink_protocol::services::revision_valid;
        match self {
            Self::Read => true,
            Self::Grant { request } => {
                revision_valid(request.expected_exposure_revision)
                    && (1..=i64::MAX as u64).contains(&request.expires_at_unix_ms)
                    && valid_private_subject(&request.subject)
            }
            Self::Revoke {
                rule_id,
                expected_exposure_revision,
            } => valid_id(rule_id) && revision_valid(*expected_exposure_revision),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn valid_private_subject(subject: &PrivateServiceSubject) -> bool {
    valid_id(match subject {
        PrivateServiceSubject::Account { account_id } => account_id,
        PrivateServiceSubject::Installation { installation_id } => installation_id,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateServiceAccessView {
    pub service_id: String,
    #[serde(default)]
    pub after: Option<PrivateServiceSubject>,
    pub details: Option<PrivateServiceAccessDetails>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateServiceAccessDetails {
    pub exposure: ServiceExposureView,
    pub space_name: String,
    pub own_account: Option<PrivateServiceRecipient>,
    pub recipients: Vec<PrivateServiceRecipient>,
    pub next_recipient: Option<PrivateServiceSubject>,
    pub rules: Vec<PrivateServiceAccessRule>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateServiceRecipient {
    pub subject: PrivateServiceSubject,
    pub name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrivateServiceAccessRule {
    pub rule: PrivateServiceAclView,
    pub name: Option<String>,
}
