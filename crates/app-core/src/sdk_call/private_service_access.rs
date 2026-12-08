use super::{DispatchFence, Failure, FailureKind, RemoteEffect, Sdk, read, spaces::bounded, write};
use crate::{
    PrivateServiceAccessAction, PrivateServiceAccessDetails, PrivateServiceAccessRule,
    PrivateServiceAccessView, PrivateServiceRecipient,
};
use nestlink_protocol::{
    api::ServiceApprovalState,
    services::private::{PrivateServicePolicyView, PrivateServiceSubject},
    spaces::SpaceDetails,
};
use std::time::{SystemTime, UNIX_EPOCH};

const RECIPIENTS_PER_PAGE: usize = 50;

pub(super) async fn execute(
    sdk: &Sdk,
    service_id: String,
    after: Option<PrivateServiceSubject>,
    action: PrivateServiceAccessAction,
    effect: &mut RemoteEffect,
    fence: &DispatchFence,
) -> Result<PrivateServiceAccessView, Failure> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|elapsed| elapsed.as_millis().try_into().ok())
        .ok_or_else(|| Failure::local(FailureKind::Invalid))?;
    let owned = sdk
        .principal()
        .ok_or_else(|| Failure::local(FailureKind::SignInRequired))?;
    let own = PrivateServiceSubject::Account {
        account_id: owned.account_id.clone(),
    };
    let mut result = PrivateServiceAccessView {
        service_id,
        after: after.clone(),
        details: None,
    };
    let Some(exposure) = read(sdk.service_exposure(&result.service_id), fence)
        .await?
        .filter(|exposure| exposure.mode.private_enabled())
    else {
        return match action {
            PrivateServiceAccessAction::Read => Ok(result),
            _ => Err(Failure::local(FailureKind::Rejected)),
        };
    };
    let mut policy = read(sdk.private_service_policy(&result.service_id), fence).await?;
    let service = read(sdk.service(&result.service_id), fence).await?;
    if policy.exposure != exposure
        || service.revision != exposure.service_revision
        || service.approval != ServiceApprovalState::ApprovedTarget
        || service
            .approval_expires_at_unix_ms
            .is_none_or(|expires| expires <= now)
        || service
            .target_sha256
            .as_deref()
            .and_then(|digest| nestlink_identity::services::decode_digest(digest).ok())
            != Some(exposure.target_sha256)
    {
        return match action {
            PrivateServiceAccessAction::Read => Ok(result),
            _ => Err(Failure::local(FailureKind::Rejected)),
        };
    }
    let directory = read(sdk.space_details(&exposure.space_id), fence).await?;
    if directory.space.archived || directory.space.space_id != exposure.space_id {
        return Err(Failure::local(FailureKind::Trust));
    }
    let (space_name, recipients) = recipients(directory);
    match action {
        PrivateServiceAccessAction::Read => {}
        PrivateServiceAccessAction::Grant { request } => {
            if request.expected_exposure_revision != exposure.revision
                || !recipients
                    .iter()
                    .any(|entry| entry.subject == request.subject)
            {
                return Err(Failure::local(FailureKind::Rejected));
            }
            // An already active grant is enough. A repeated submission should
            // not create a second lease rule that would need separate revocation.
            if !policy.rules.iter().any(|rule| {
                !rule.revoked && rule.expires_at_unix_ms > now && rule.subject == request.subject
            }) {
                policy = write(
                    sdk.grant_private_service(&result.service_id, request),
                    effect,
                    fence,
                )
                .await?;
            }
        }
        PrivateServiceAccessAction::Revoke {
            rule_id,
            expected_exposure_revision,
        } => {
            if expected_exposure_revision != exposure.revision
                || !policy.rules.iter().any(|rule| rule.rule_id == rule_id)
            {
                return Err(Failure::local(FailureKind::Rejected));
            }
            if policy
                .rules
                .iter()
                .any(|rule| rule.rule_id == rule_id && !rule.revoked)
            {
                policy = write(
                    sdk.revoke_private_service(
                        &result.service_id,
                        &rule_id,
                        expected_exposure_revision,
                    ),
                    effect,
                    fence,
                )
                .await?;
            }
        }
    }
    result.details = Some(display_policy(
        policy,
        space_name,
        recipients,
        &own,
        after.as_ref(),
        now,
    ));
    bounded(result)
}

fn subject_key(subject: &PrivateServiceSubject) -> (bool, &str) {
    match subject {
        PrivateServiceSubject::Account { account_id } => (false, account_id),
        PrivateServiceSubject::Installation { installation_id } => (true, installation_id),
    }
}

fn recipients(directory: SpaceDetails) -> (String, Vec<PrivateServiceRecipient>) {
    let accounts = directory
        .members
        .into_iter()
        .filter(|member| member.active)
        .map(|member| PrivateServiceRecipient {
            subject: PrivateServiceSubject::Account {
                account_id: member.account_id,
            },
            name: member.name,
        });
    let installations = directory
        .devices
        .into_iter()
        .filter(|device| device.active)
        .map(|device| PrivateServiceRecipient {
            subject: PrivateServiceSubject::Installation {
                installation_id: device.installation_id,
            },
            name: device.name,
        });
    let mut entries: Vec<_> = accounts.chain(installations).collect();
    entries.sort_by(|left, right| subject_key(&left.subject).cmp(&subject_key(&right.subject)));
    (directory.space.name, entries)
}

fn display_policy(
    policy: PrivateServicePolicyView,
    space_name: String,
    recipients: Vec<PrivateServiceRecipient>,
    own: &PrivateServiceSubject,
    after: Option<&PrivateServiceSubject>,
    now: u64,
) -> PrivateServiceAccessDetails {
    let rules = policy
        .rules
        .into_iter()
        .filter(|rule| !rule.revoked && rule.expires_at_unix_ms > now)
        .map(|rule| {
            let name = recipients
                .binary_search_by(|entry| {
                    subject_key(&entry.subject).cmp(&subject_key(&rule.subject))
                })
                .ok()
                .map(|index| recipients[index].name.clone());
            PrivateServiceAccessRule { rule, name }
        })
        .collect();
    let own_account = recipients
        .iter()
        .find(|entry| &entry.subject == own)
        .cloned();
    let mut page: Vec<_> = recipients
        .into_iter()
        .filter(|entry| &entry.subject != own)
        .filter(|entry| after.is_none_or(|after| subject_key(&entry.subject) > subject_key(after)))
        .take(RECIPIENTS_PER_PAGE + 1)
        .collect();
    let more = page.len() > RECIPIENTS_PER_PAGE;
    page.truncate(RECIPIENTS_PER_PAGE);
    let next_recipient = page
        .last()
        .filter(|_| more)
        .map(|entry| entry.subject.clone());
    PrivateServiceAccessDetails {
        exposure: policy.exposure,
        space_name,
        own_account,
        recipients: page,
        next_recipient,
        rules,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nestlink_protocol::services::private::{
        PrivateServiceAclView, ServiceAccessMode, ServiceExposureView,
    };

    fn recipient(index: usize) -> PrivateServiceRecipient {
        PrivateServiceRecipient {
            subject: PrivateServiceSubject::Account {
                account_id: format!("8c26d647-d77c-4fbd-aa13-{index:012}"),
            },
            name: format!("Member {index}"),
        }
    }

    #[test]
    fn pagination_keeps_own_account_and_names_for_grants_outside_the_page() {
        let own = recipient(0).subject;
        let policy = PrivateServicePolicyView {
            exposure: ServiceExposureView {
                service_id: String::new(),
                revision: 1,
                service_revision: 2,
                target_sha256: [0; 32],
                space_id: String::new(),
                mode: ServiceAccessMode::Private,
                private_maximum_bytes: 100,
                public_maximum_bytes: 0,
            },
            rules: vec![PrivateServiceAclView {
                rule_id: String::new(),
                subject: recipient(55).subject,
                subject_epoch: 1,
                host_membership_epoch: 1,
                expires_at_unix_ms: 1000,
                revoked: false,
            }],
        };
        let members: Vec<_> = (0..=55).map(recipient).collect();
        let first = display_policy(
            policy.clone(),
            String::new(),
            members.clone(),
            &own,
            None,
            999,
        );
        assert_eq!(first.recipients.len(), RECIPIENTS_PER_PAGE);
        assert_eq!(first.own_account.map(|row| row.subject), Some(own.clone()));
        assert_eq!(first.next_recipient, Some(recipient(50).subject));
        assert_eq!(first.rules[0].name.as_deref(), Some("Member 55"));
        let next = display_policy(
            policy,
            String::new(),
            members,
            &own,
            first.next_recipient.as_ref(),
            1000,
        );
        assert_eq!(next.recipients.len(), 5);
        assert_eq!(next.recipients[0].subject, recipient(51).subject);
        assert_eq!(next.next_recipient, None);
        assert!(next.rules.is_empty(), "expired grants are excluded");
    }
}
