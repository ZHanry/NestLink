use super::pages;
use nestlink_app_core::{
    Action, PrivateServiceAccessAction, PrivateServiceAccessDetails, Snapshot,
};
use nestlink_app_ipc::wire::Command;
use nestlink_protocol::services::private::{PrivateServiceAclUpdate, PrivateServiceSubject};
use nestlink_ui_model::{
    Problem, TunnelAccessDetails, TunnelAccessView, TunnelGrant, TunnelRecipient,
    TunnelRecipientKey, TunnelRecordKey,
};

#[derive(Clone)]
pub(super) struct PrivateAccess {
    record: TunnelRecordKey,
    service_name: String,
    after: Option<PrivateServiceSubject>,
    generation: u64,
}

impl PrivateAccess {
    pub(super) fn open(snapshot: &Snapshot, record: TunnelRecordKey) -> Result<Self, Problem> {
        let service_name = pages::check_tunnel(snapshot, &record)?
            .definition
            .name
            .clone();
        Ok(Self {
            record,
            service_name,
            after: None,
            generation: snapshot.generation,
        })
    }

    pub(super) fn read(&self) -> Command {
        self.command(PrivateServiceAccessAction::Read)
    }

    pub(super) fn view(
        &self,
        snapshot: &Snapshot,
        pending: bool,
        failed: bool,
    ) -> Option<TunnelAccessView> {
        if self.generation != snapshot.generation {
            return None;
        }
        let section = &snapshot.private_service_access;
        let current = section
            .data
            .as_deref()
            .filter(|view| view.service_id == self.record.id && view.after == self.after);
        let details = self
            .details(snapshot)
            .ok()
            .map(|details| self.display(details));
        let loading = pending || section.loading.is_some();
        let unavailable = !loading
            && (failed
                || section.error.is_some()
                || current.is_none()
                || (current.is_some_and(|view| view.details.is_some()) && details.is_none())
                || pages::check_tunnel(snapshot, &self.record).is_err());
        Some(TunnelAccessView {
            service_name: self.service_name.clone(),
            loading,
            unavailable,
            details,
        })
    }

    pub(super) fn page(&self, snapshot: &Snapshot, first: bool) -> Result<Self, Problem> {
        let mut page = self.clone();
        if first {
            let service =
                pages::find_service(snapshot, &self.record.id).ok_or(Problem::StaleView)?;
            page.record.revision = service.revision;
            pages::check_tunnel(snapshot, &page.record)?;
            page.after = None;
        } else {
            let details = self.details(snapshot)?;
            page.after = Some(details.next_recipient.clone().ok_or(Problem::StaleView)?);
        }
        Ok(page)
    }

    pub(super) fn grant(
        &self,
        snapshot: &Snapshot,
        recipient: Option<TunnelRecipientKey>,
        hours: u8,
    ) -> Result<Command, Problem> {
        let details = self.details(snapshot)?;
        let recipient = match recipient {
            Some(key) => details
                .recipients
                .iter()
                .find(|entry| recipient_key(&entry.subject) == key),
            None => details.own_account.as_ref(),
        }
        .ok_or(Problem::StaleView)?;
        let now = pages::now_ms();
        if !matches!(hours, 1 | 24) || now == 0 {
            return Err(Problem::OperationFailed);
        }
        Ok(self.command(PrivateServiceAccessAction::Grant {
            request: PrivateServiceAclUpdate {
                subject: recipient.subject.clone(),
                expected_exposure_revision: details.exposure.revision,
                expires_at_unix_ms: now + u64::from(hours) * 3_600_000,
            },
        }))
    }

    pub(super) fn revoke(&self, snapshot: &Snapshot, grant_id: String) -> Result<Command, Problem> {
        let details = self.details(snapshot)?;
        if !details
            .rules
            .iter()
            .any(|entry| entry.rule.rule_id == grant_id)
        {
            return Err(Problem::StaleView);
        }
        Ok(self.command(PrivateServiceAccessAction::Revoke {
            rule_id: grant_id,
            expected_exposure_revision: details.exposure.revision,
        }))
    }

    fn command(&self, access: PrivateServiceAccessAction) -> Command {
        Command::Submit {
            action: Action::PrivateServiceAccess {
                service_id: self.record.id.clone(),
                after: self.after.clone(),
                access,
            },
        }
    }

    fn details<'a>(
        &self,
        snapshot: &'a Snapshot,
    ) -> Result<&'a PrivateServiceAccessDetails, Problem> {
        if self.generation != snapshot.generation
            || snapshot.private_service_access.loading.is_some()
            || snapshot.private_service_access.error.is_some()
        {
            return Err(Problem::StaleView);
        }
        pages::check_tunnel(snapshot, &self.record)?;
        snapshot
            .private_service_access
            .data
            .as_deref()
            .filter(|view| view.service_id == self.record.id && view.after == self.after)
            .and_then(|view| view.details.as_ref())
            .filter(|details| details.exposure.service_revision == self.record.revision)
            .ok_or(Problem::StaleView)
    }

    fn display(&self, details: &PrivateServiceAccessDetails) -> TunnelAccessDetails {
        let now = pages::now_ms();
        let grants: Vec<_> = details
            .rules
            .iter()
            .filter(|entry| entry.rule.expires_at_unix_ms > now)
            .collect();
        let granted = |subject: &PrivateServiceSubject| {
            grants.iter().any(|entry| &entry.rule.subject == subject)
        };
        TunnelAccessDetails {
            space_name: details.space_name.clone(),
            can_grant_own_account: details
                .own_account
                .as_ref()
                .is_some_and(|entry| !granted(&entry.subject)),
            recipients: details
                .recipients
                .iter()
                .map(|entry| TunnelRecipient {
                    key: recipient_key(&entry.subject),
                    name: subject_name(entry.name.as_str()),
                    already_granted: granted(&entry.subject),
                })
                .collect(),
            grants: grants
                .into_iter()
                .map(|entry| TunnelGrant {
                    id: entry.rule.rule_id.clone(),
                    name: entry.name.as_deref().and_then(subject_name),
                    own_account: details
                        .own_account
                        .as_ref()
                        .is_some_and(|own| own.subject == entry.rule.subject),
                    device: matches!(
                        entry.rule.subject,
                        PrivateServiceSubject::Installation { .. }
                    ),
                    expires_at_unix_ms: entry.rule.expires_at_unix_ms,
                })
                .collect(),
            paged: self.after.is_some(),
            more_recipients: details.next_recipient.is_some(),
        }
    }
}

fn subject_name(name: &str) -> Option<String> {
    (!name.trim().is_empty() && !nestlink_protocol::valid_id(name)).then(|| name.to_owned())
}

fn recipient_key(subject: &PrivateServiceSubject) -> TunnelRecipientKey {
    match subject {
        PrivateServiceSubject::Account { account_id } => {
            TunnelRecipientKey::Account(account_id.clone())
        }
        PrivateServiceSubject::Installation { installation_id } => {
            TunnelRecipientKey::Device(installation_id.clone())
        }
    }
}
