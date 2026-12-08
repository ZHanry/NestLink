use super::pages;
use nestlink_app_core::{
    Action, FailureKind, LocalHttpsBackendConfig, LocalPrivateServiceHostChoice,
    LocalServiceHostPreview, LocalServiceHostStatus, OperationResult, OperationStatus,
    PublicOutput, RemoteEffect, Snapshot,
};
use nestlink_app_ipc::wire::{Command, Rejection};
use nestlink_desktop_bridge::{Bridge, picker::Selector, service_certificate::read_ca_bundle};
use nestlink_platform_files::selection::SelectionKind;
use nestlink_protocol::{
    api::{
        ServiceDefinition, ServiceIngress, ServicePublicationStatus, ServiceUpdate, ServiceView,
    },
    service_plane::publication::service_socket,
};
use nestlink_ui_model::{
    Choice, Problem, TunnelPrivateOptions, TunnelPrivateReview, TunnelPrivateTarget,
    TunnelProtocol, TunnelRecordKey, TunnelSetup, TunnelTarget, TunnelTargetReview,
};
use std::time::{Duration, Instant};

#[derive(Default)]
pub(super) struct Publication {
    next_id: u32,
    setup: Option<Setup>,
}

struct Setup {
    id: u32,
    generation: u64,
    record: TunnelRecordKey,
    definition: ServiceDefinition,
    suggested_address: Option<String>,
    private_addresses: Option<Vec<Choice>>,
    selected_members: bool,
    save_needed: bool,
    phase: Phase,
    selector: Option<Selector>,
    certificate: Option<(String, Vec<Vec<u8>>)>,
    problem: Option<Problem>,
}

enum Phase {
    Target,
    Saving(u64),
    Inspecting(u64, TunnelTarget),
    Inspected {
        target: TunnelTarget,
        deadline: Instant,
        retry_at: Instant,
    },
    Previewing {
        job: u64,
        target: TunnelTarget,
        digest: String,
        requested: Instant,
        deadline: Instant,
    },
    Review {
        id: u32,
        preview: Box<LocalServiceHostPreview>,
        protocol: TunnelProtocol,
        expires: Instant,
    },
    Starting(ConfirmedStart),
}

struct ConfirmedStart {
    job: Option<u64>,
    nonce: String,
    deadline: Instant,
    retry_at: Instant,
}

impl ConfirmedStart {
    fn retry(&mut self, now: Instant) -> bool {
        if now >= self.deadline {
            return false;
        }
        self.job = None;
        self.retry_at = now + Duration::from_millis(200);
        true
    }
}

impl Phase {
    fn preview_retry(&self, job: u64, reason: Rejection, now: Instant) -> Option<Self> {
        let Self::Previewing {
            job: awaited,
            target,
            deadline,
            ..
        } = self
        else {
            return None;
        };
        if job != *awaited
            || now >= *deadline
            || !matches!(reason, Rejection::Capacity | Rejection::StaleGeneration)
        {
            return None;
        }
        // A concurrent daemon snapshot or background job may make the
        // preview stale. A retry still checks the inspected definition,
        // login and original generation.
        Some(Self::Inspected {
            target: target.clone(),
            deadline: *deadline,
            retry_at: now + Duration::from_millis(200),
        })
    }
}

impl Publication {
    pub(super) fn is_open(&self) -> bool {
        self.setup.is_some()
    }

    pub(super) fn view(&self, snapshot: &Snapshot) -> Option<TunnelSetup> {
        let setup = self
            .setup
            .as_ref()
            .filter(|setup| setup.generation == snapshot.generation)?;
        let (ingress_protocol, ingress) = ingress(&setup.definition.requested_ingress);
        let private = setup
            .private_addresses
            .as_ref()
            .map(|addresses| TunnelPrivateOptions {
                spaces: snapshot
                    .spaces
                    .data
                    .iter()
                    .flat_map(|spaces| spaces.iter())
                    .filter(|space| !space.archived)
                    .map(|space| Choice {
                        id: space.space_id.clone(),
                        name: space.name.clone(),
                    })
                    .collect(),
                addresses: addresses.clone(),
                selected_members: setup.selected_members,
            });
        let review = match &setup.phase {
            Phase::Review {
                id,
                preview,
                protocol,
                expires,
            } if Instant::now() < *expires => Some(TunnelTargetReview {
                id: *id,
                address: preview.address.clone(),
                protocol: *protocol,
                tls_name: preview.backend_tls_server_name.clone(),
                private: preview.private.as_ref().and_then(|choice| {
                    let space = private
                        .as_ref()?
                        .spaces
                        .iter()
                        .find(|space| space.id == choice.space_id)?;
                    Some(TunnelPrivateReview {
                        space_name: space.name.clone(),
                        listen_ip: choice.listen_ip.to_string(),
                        selected_members: !choice.grant_own_account,
                    })
                }),
            }),
            _ => None,
        };
        Some(TunnelSetup {
            id: setup.id,
            name: setup.definition.name.clone(),
            ingress_protocol,
            ingress,
            suggested_address: setup.suggested_address.clone(),
            private,
            edge_name: pages::edge_name(snapshot, &setup.definition.edge_node_id),
            source_networks: setup
                .definition
                .allowed_sources
                .iter()
                .map(|range| format!("{}/{}", range.address, range.prefix))
                .collect(),
            limits: pages::tunnel_limits(setup.definition.limits),
            certificate: setup.certificate.as_ref().map(|(name, _)| name.clone()),
            pending: setup.selector.is_some()
                || matches!(
                    setup.phase,
                    Phase::Saving(_)
                        | Phase::Inspecting(..)
                        | Phase::Inspected { .. }
                        | Phase::Previewing { .. }
                        | Phase::Starting(_)
                ),
            starting: matches!(setup.phase, Phase::Starting(_)),
            save_needed: setup.save_needed,
            review,
            problem: setup.problem,
        })
    }

    pub(super) fn open(
        &mut self,
        snapshot: &Snapshot,
        record: TunnelRecordKey,
        address: Option<String>,
        selected_members: bool,
    ) -> Result<(), Problem> {
        if self.setup.is_some() || occupied(snapshot) {
            return Err(Problem::Busy);
        }
        let service = pages::check_tunnel(snapshot, &record)?;
        if !can_start(snapshot, service) {
            return Err(Problem::InvalidTunnel);
        }
        let suggested_address = address.filter(|value| value.len() <= 64).or_else(|| {
            snapshot
                .local_service_host
                .as_ref()
                .filter(|host| host.service_id == service.id)
                .map(|host| host.address.clone())
        });
        self.next_id = self.next_id.wrapping_add(1);
        self.setup = Some(Setup {
            id: self.next_id,
            generation: snapshot.generation,
            record,
            definition: service.definition.clone(),
            suggested_address,
            private_addresses: service.definition.edge_node_id.is_empty().then(|| {
                LocalPrivateServiceHostChoice::local_listen_addresses()
                    .into_iter()
                    .map(|(ip, name)| Choice {
                        id: ip.to_string(),
                        name,
                    })
                    .collect()
            }),
            selected_members,
            save_needed: !same_login(snapshot, service),
            phase: Phase::Target,
            selector: None,
            certificate: None,
            problem: None,
        });
        Ok(())
    }

    pub(super) fn save_for_this_device(
        &mut self,
        bridge: &Bridge,
        snapshot: &Snapshot,
        id: u32,
    ) -> Result<(), Problem> {
        let setup = self.current(snapshot, id)?;
        let service = pages::check_tunnel(snapshot, &setup.record)?;
        if !can_start(snapshot, service)
            || same_login(snapshot, service)
            || service.definition != setup.definition
            || !matches!(setup.phase, Phase::Target)
            || setup.selector.is_some()
        {
            return Err(Problem::StaleView);
        }
        let job = submit(
            bridge,
            snapshot,
            Command::Submit {
                action: Action::UpdateService {
                    service_id: service.id.clone(),
                    update: ServiceUpdate {
                        expected_revision: service.revision,
                        definition: service.definition.clone(),
                    },
                },
            },
        )?;
        setup.problem = None;
        setup.phase = Phase::Saving(job);
        Ok(())
    }

    pub(super) fn choose_certificate(
        &mut self,
        snapshot: &Snapshot,
        id: u32,
    ) -> Result<(), Problem> {
        let setup = self.current(snapshot, id)?;
        if !matches!(setup.phase, Phase::Target)
            || setup.selector.is_some()
            || !ingress(&setup.definition.requested_ingress).0.is_web()
        {
            return Err(Problem::InvalidTunnelTarget);
        }
        setup.selector = Some(
            Selector::start(SelectionKind::File).map_err(|_| Problem::InvalidTunnelCertificate)?,
        );
        setup.problem = None;
        Ok(())
    }

    pub(super) fn preview(
        &mut self,
        bridge: &Bridge,
        snapshot: &Snapshot,
        id: u32,
        target: TunnelTarget,
    ) -> Result<(), Problem> {
        let setup = self.current(snapshot, id)?;
        if !matches!(setup.phase, Phase::Target)
            || setup.selector.is_some()
            || occupied(snapshot)
            || setup.save_needed
        {
            return Err(Problem::Busy);
        }
        if !valid_target(&setup.definition.requested_ingress, &target) {
            return Err(Problem::InvalidTunnelTarget);
        }
        match (&target.private, &setup.private_addresses) {
            (None, None) => (),
            (Some(choice), Some(addresses))
                if addresses.iter().any(|addr| addr.id == choice.listen_ip)
                    && snapshot.spaces.data.as_ref().is_some_and(|spaces| {
                        spaces
                            .iter()
                            .any(|space| !space.archived && space.space_id == choice.space_id)
                    }) => {}
            _ => return Err(Problem::InvalidTunnelTarget),
        }
        if target.protocol == TunnelProtocol::Https && setup.certificate.is_none() {
            return Err(Problem::InvalidTunnelCertificate);
        }
        let job = submit(
            bridge,
            snapshot,
            Command::Submit {
                action: Action::InspectService {
                    service_id: setup.record.id.clone(),
                },
            },
        )?;
        setup.problem = None;
        setup.phase = Phase::Inspecting(job, target);
        Ok(())
    }

    pub(super) fn edit(&mut self, snapshot: &Snapshot, id: u32) -> Result<(), Problem> {
        let setup = self.current(snapshot, id)?;
        if matches!(setup.phase, Phase::Review { .. }) {
            setup.phase = Phase::Target;
        }
        Ok(())
    }

    pub(super) fn start(
        &mut self,
        bridge: &Bridge,
        snapshot: &Snapshot,
        id: u32,
        review: u32,
    ) -> Result<(), Problem> {
        let setup = self.current(snapshot, id)?;
        let Phase::Review {
            id,
            preview,
            expires,
            ..
        } = &setup.phase
        else {
            return Err(Problem::TunnelReviewExpired);
        };
        let selected = selected_service(snapshot, &setup.record);
        if *id != review
            || Instant::now() >= *expires
            || occupied(snapshot)
            || !selected.is_some_and(|service| {
                service.definition_sha256 == preview.service.definition_sha256
                    && service.management_session_id == preview.service.management_session_id
            })
            || !review_space_available(snapshot, preview)
        {
            return Err(Problem::TunnelReviewExpired);
        }
        let job = submit(
            bridge,
            snapshot,
            Command::StartLocalServiceHost {
                preview_nonce: preview.nonce.clone(),
            },
        )?;
        setup.problem = None;
        let now = Instant::now();
        setup.phase = Phase::Starting(ConfirmedStart {
            job: Some(job),
            nonce: preview.nonce.clone(),
            deadline: (*expires).min(now + Duration::from_secs(3)),
            retry_at: now,
        });
        Ok(())
    }

    pub(super) fn close(&mut self, snapshot: &Snapshot, id: u32) -> Result<(), Problem> {
        if matches!(self.current(snapshot, id)?.phase, Phase::Starting(_)) {
            return Err(Problem::Busy);
        }
        self.clear();
        Ok(())
    }

    pub(super) fn clear(&mut self) {
        self.setup = None;
    }

    fn current(&mut self, snapshot: &Snapshot, id: u32) -> Result<&mut Setup, Problem> {
        self.setup
            .as_mut()
            .filter(|setup| setup.id == id && setup.generation == snapshot.generation)
            .ok_or(Problem::StaleView)
    }

    pub(super) fn update(&mut self, bridge: &Bridge, snapshot: &Snapshot) {
        let Some(setup) = &mut self.setup else { return };
        if snapshot.generation != setup.generation {
            self.clear();
            return;
        }
        if let Some(result) = setup.selector.as_mut().and_then(Selector::poll) {
            setup.selector = None;
            match result.and_then(|path| {
                path.map(|path| {
                    let name = path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .unwrap_or("CA")
                        .to_owned();
                    read_ca_bundle(&path).map(|certs| (name, certs))
                })
                .transpose()
            }) {
                Ok(Some(certificate)) => setup.certificate = Some(certificate),
                Ok(None) => (),
                Err(_) => {
                    setup.certificate = None;
                    setup.problem = Some(Problem::InvalidTunnelCertificate);
                }
            }
        }
        if let Phase::Starting(start) = &mut setup.phase
            && start.job.is_none()
        {
            let now = Instant::now();
            if now >= start.deadline
                || occupied(snapshot)
                || selected_service(snapshot, &setup.record).is_none()
            {
                setup.fail(Problem::TunnelReviewExpired);
            } else if now >= start.retry_at {
                match submit(
                    bridge,
                    snapshot,
                    Command::StartLocalServiceHost {
                        preview_nonce: start.nonce.clone(),
                    },
                ) {
                    Ok(job) => start.job = Some(job),
                    Err(problem) => setup.fail(problem),
                }
            }
            return;
        }
        match &setup.phase {
            Phase::Inspected {
                target,
                deadline,
                retry_at,
            } => {
                let now = Instant::now();
                if now >= *deadline {
                    setup.fail(Problem::StaleView);
                } else if now >= *retry_at
                    && let Some(selected) = selected_service(snapshot, &setup.record)
                {
                    let backend_tls = (target.protocol == TunnelProtocol::Https)
                        .then(|| {
                            setup
                                .certificate
                                .as_ref()
                                .map(|(_, certs)| LocalHttpsBackendConfig {
                                    server_name: target.tls_name.clone(),
                                    ca_certificates_der: certs.clone(),
                                })
                        })
                        .flatten();
                    let digest = selected.definition_sha256.clone();
                    match submit(
                        bridge,
                        snapshot,
                        Command::PreviewLocalServiceHost {
                            service_id: selected.id.clone(),
                            service_revision: selected.revision,
                            definition_sha256: digest.clone(),
                            expected_snapshot_revision: snapshot.revision,
                            protocol: target.protocol.label().to_ascii_lowercase(),
                            address: target.address.clone(),
                            backend_tls,
                            private: target.private.as_ref().and_then(private_choice),
                        },
                    ) {
                        Ok(job) => {
                            setup.phase = Phase::Previewing {
                                job,
                                target: target.clone(),
                                digest,
                                requested: Instant::now(),
                                deadline: *deadline,
                            }
                        }
                        Err(problem) => setup.fail(problem),
                    }
                }
            }
            Phase::Review {
                preview, expires, ..
            } if Instant::now() >= *expires
                || !review_space_available(snapshot, preview)
                || !selected_service(snapshot, &setup.record).is_some_and(|service| {
                    service.definition_sha256 == preview.service.definition_sha256
                        && service.management_session_id == preview.service.management_session_id
                }) =>
            {
                setup.fail(Problem::TunnelReviewExpired)
            }
            _ => (),
        }
    }

    pub(super) fn prepared(&mut self, job: u64, preview: LocalServiceHostPreview) {
        let Some(setup) = &mut self.setup else { return };
        let Phase::Previewing {
            job: awaited,
            target,
            digest,
            requested,
            ..
        } = &setup.phase
        else {
            return;
        };
        if job != *awaited {
            return;
        }
        let tls = (target.protocol == TunnelProtocol::Https).then_some(target.tls_name.as_str());
        let expires = *requested + Duration::from_millis(preview.lifetime_ms.min(45_000));
        if preview.service.id != setup.record.id
            || preview.service.revision != setup.record.revision
            || preview.service.definition_sha256 != *digest
            || preview.service.definition != setup.definition
            || !preview
                .protocol
                .eq_ignore_ascii_case(target.protocol.label())
            || preview.address != target.address
            || preview.backend_tls_server_name.as_deref() != tls
            || preview.backend_tls_sha256.is_some() != tls.is_some()
            || preview.private != target.private.as_ref().and_then(private_choice)
            || Instant::now() >= expires
        {
            setup.fail(Problem::TunnelReviewExpired);
            return;
        }
        self.next_id = self.next_id.wrapping_add(1);
        setup.phase = Phase::Review {
            id: self.next_id,
            preview: Box::new(preview),
            protocol: target.protocol,
            expires,
        };
    }

    pub(super) fn completed(
        &mut self,
        job: u64,
        result: &OperationResult,
    ) -> Option<Result<(), Problem>> {
        let setup = self.setup.as_mut()?;
        if setup.generation != result.generation {
            return None;
        }
        let success = result.status == OperationStatus::Succeeded;
        match std::mem::replace(&mut setup.phase, Phase::Target) {
            Phase::Saving(id) if id == job => {
                if success && let PublicOutput::Revision { revision } = &result.output {
                    setup.record.revision = *revision;
                    setup.save_needed = false;
                } else {
                    setup.fail(Problem::OperationFailed);
                }
            }
            Phase::Inspecting(id, target) if id == job => {
                if success {
                    let now = Instant::now();
                    setup.phase = Phase::Inspected {
                        target,
                        deadline: now + Duration::from_secs(8),
                        retry_at: now,
                    };
                } else {
                    setup.fail(Problem::OperationFailed);
                }
            }
            Phase::Starting(mut start) if start.job == Some(job) => {
                // Capacity here means the actor returned before consuming the
                // one-use nonce or dispatching any approval request.
                if result.status == OperationStatus::Failed
                    && result.remote_effect == RemoteEffect::None
                    && result
                        .failure
                        .as_ref()
                        .is_some_and(|failure| failure.kind == FailureKind::Capacity)
                    && start.retry(Instant::now())
                {
                    setup.phase = Phase::Starting(start);
                    return None;
                }
                self.clear();
                return Some(if success {
                    Ok(())
                } else {
                    Err(Problem::OperationFailed)
                });
            }
            phase => setup.phase = phase,
        }
        None
    }

    pub(super) fn rejected(&mut self, job: u64, reason: Rejection) {
        let Some(setup) = &mut self.setup else { return };
        if let Phase::Starting(start) = &mut setup.phase
            && start.job == Some(job)
        {
            if reason != Rejection::Capacity || !start.retry(Instant::now()) {
                setup.fail(Problem::OperationFailed);
            }
            return;
        }
        if let Some(retry) = setup.phase.preview_retry(job, reason, Instant::now()) {
            setup.phase = retry;
        } else if matches!(setup.phase, Phase::Saving(id) | Phase::Inspecting(id, _) | Phase::Previewing { job: id, .. } if id == job)
        {
            setup.fail(Problem::OperationFailed);
        }
    }
}

impl Setup {
    fn fail(&mut self, problem: Problem) {
        self.phase = Phase::Target;
        self.problem = Some(problem);
    }
}

fn submit(bridge: &Bridge, snapshot: &Snapshot, command: Command) -> Result<u64, Problem> {
    bridge
        .submit_tracked(snapshot.generation, command)
        .ok_or(Problem::DaemonUnavailable)
}

fn selected_service<'a>(
    snapshot: &'a Snapshot,
    record: &TunnelRecordKey,
) -> Option<&'a ServiceView> {
    snapshot
        .selected_service
        .data
        .as_deref()
        .filter(|service| service.id == record.id && service.revision == record.revision)
        .filter(|service| same_login(snapshot, service))
        .filter(|service| can_start(snapshot, service))
}

fn same_login(snapshot: &Snapshot, service: &ServiceView) -> bool {
    snapshot.principal.as_ref().is_some_and(|principal| {
        service.account_id == principal.account_id
            && service.management_session_id == principal.session_id
    })
}

fn valid_target(ingress_kind: &ServiceIngress, target: &TunnelTarget) -> bool {
    let (protocol, _) = ingress(ingress_kind);
    (target.protocol == protocol || (protocol.is_web() && target.protocol.is_web()))
        && service_socket(&target.address).is_ok()
        && if target.protocol == TunnelProtocol::Https {
            !target.tls_name.is_empty()
                && target.tls_name.len() <= 253
                && target.tls_name.trim() == target.tls_name
                && !target.tls_name.chars().any(char::is_control)
        } else {
            target.tls_name.is_empty()
        }
}

fn private_choice(target: &TunnelPrivateTarget) -> Option<LocalPrivateServiceHostChoice> {
    Some(LocalPrivateServiceHostChoice {
        space_id: target.space_id.clone(),
        listen_ip: target.listen_ip.parse().ok()?,
        grant_own_account: !target.selected_members,
    })
}

fn review_space_available(snapshot: &Snapshot, preview: &LocalServiceHostPreview) -> bool {
    preview.private.as_ref().is_none_or(|choice| {
        snapshot.spaces.data.as_ref().is_some_and(|spaces| {
            spaces
                .iter()
                .any(|space| !space.archived && space.space_id == choice.space_id)
        })
    })
}

pub(super) fn can_start(snapshot: &Snapshot, service: &ServiceView) -> bool {
    service.publication == ServicePublicationStatus::NotPublished
        && snapshot
            .installation
            .as_ref()
            .is_some_and(|installation| service.definition.host_device_id == installation.device_id)
        && service.approval != nestlink_protocol::api::ServiceApprovalState::Revoked
}

pub(super) fn occupied(snapshot: &Snapshot) -> bool {
    snapshot.local_service_host.as_ref().is_some_and(|host| {
        host.cleanup_failed
            || matches!(
                host.status,
                LocalServiceHostStatus::Starting
                    | LocalServiceHostStatus::Running
                    | LocalServiceHostStatus::Stopping
            )
    })
}

pub(super) fn ingress(ingress: &ServiceIngress) -> (TunnelProtocol, String) {
    match ingress {
        ServiceIngress::Http { hostname } => (TunnelProtocol::Http, hostname.clone()),
        ServiceIngress::Https { hostname } => (TunnelProtocol::Https, hostname.clone()),
        ServiceIngress::Tcp { port } => (TunnelProtocol::Tcp, port.to_string()),
        ServiceIngress::Udp { port } => (TunnelProtocol::Udp, port.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_retry_keeps_the_confirmed_nonce_and_original_deadline() {
        let now = Instant::now();
        let deadline = now + Duration::from_secs(3);
        let mut start = ConfirmedStart {
            job: Some(12),
            nonce: "original review".into(),
            deadline,
            retry_at: now,
        };
        assert!(start.retry(now));
        assert!(start.retry_at > now);
        assert_eq!(start.job, None);
        assert_eq!(start.nonce, "original review");
        assert_eq!(start.deadline, deadline);
        assert!(!start.retry(deadline));
    }

    #[test]
    fn transient_preview_rejection_retries_only_the_original_target_with_a_fixed_deadline() {
        let now = Instant::now();
        let deadline = now + Duration::from_secs(8);
        let original = TunnelTarget {
            protocol: TunnelProtocol::Tcp,
            address: "127.0.0.1:5000".into(),
            tls_name: String::new(),
            private: None,
        };
        let phase = Phase::Previewing {
            job: 12,
            target: original.clone(),
            digest: String::new(),
            requested: now,
            deadline,
        };
        let retry = phase.preview_retry(12, Rejection::StaleGeneration, now);
        assert!(
            matches!(retry, Some(Phase::Inspected { target, deadline: expires, retry_at })
            if target == original && expires == deadline && retry_at > now)
        );
        assert!(phase.preview_retry(13, Rejection::Capacity, now).is_none());
        assert!(phase.preview_retry(12, Rejection::Invalid, now).is_none());
        assert!(
            phase
                .preview_retry(12, Rejection::Capacity, deadline)
                .is_none()
        );
    }
}
