mod support;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use nestlink_app_core::*;
use nestlink_auth::random_id;
use nestlink_identity::nodes::NodeIdentity;
use nestlink_protocol::{NodeRole, api::*};
use nestlink_sdk::{DeploymentTrust, DeviceIdentity, NetworkMonitor, Sdk};
use std::sync::Arc;
use std::time::Duration;
use support::*;

async fn prepare(server: &Server) -> Result<(AppCore, CoreHandle, ServiceCreate)> {
    let identity = DeviceIdentity::generate();
    let host = identity.device_id.clone();
    let core = AppCore::with_identity(Limits::default(), identity)?;
    let handle = connect(&core, server).await?;
    success(handle.submit(Action::EnrollLocalDevice {
        name: "locally enrolled service host".into(),
        platform: "linux-x11".into(),
        capabilities: vec!["host".into(), "vp8".into()],
        path_mode: "direct_only".into(),
    })?)
    .await?;
    let edge = random_id();
    let node_identity = NodeIdentity::generate();
    success(handle.submit(Action::RegisterNode {
        node: NodeRegistration {
            id: edge.clone(),
            name: "service test edge".into(),
            public_key: URL_SAFE_NO_PAD.encode(node_identity.public_key()),
            roles: vec![NodeRole::NodeEdge as i32],
            max_connections: 8,
            bytes_per_second: 1_048_576,
        },
    })?)
    .await?;
    let create = ServiceCreate {
        id: random_id(),
        definition: ServiceDefinition {
            name: "Core configuration".into(),
            host_device_id: host,
            edge_node_id: edge,
            requested_ingress: ServiceIngress::Tcp { port: 29100 },
            allowed_sources: vec![],
            limits: ServiceLimits {
                maximum_connections: 8,
                bytes_per_second: 1_048_576,
                maximum_bytes: 1_073_741_824,
                idle_timeout_seconds: 60,
            },
        },
    };
    Ok((core, handle, create))
}

fn local_host_request(handle: &CoreHandle, runtime_id: &str) -> Result<LocalServiceHostRequest> {
    let snapshot = handle.snapshot();
    let service = snapshot
        .selected_service
        .data
        .as_ref()
        .ok_or("missing selected service")?;
    Ok(LocalServiceHostRequest {
        runtime_id: runtime_id.to_owned(),
        expected_generation: snapshot.generation,
        expected_snapshot_revision: snapshot.revision,
        service_id: service.id.clone(),
        service_revision: service.revision,
        definition_sha256: service.definition_sha256.clone(),
        protocol: "tcp".into(),
        address: "127.0.0.1:28080".into(),
        backend_tls: None,
        private: None,
    })
}

#[tokio::test]
async fn host_preview_is_local_one_use_and_cannot_outlive_its_reviewed_revision() -> Result {
    let server = Server::start(None).await?;
    let (mut core, handle, create) = prepare(&server).await?;
    success(handle.submit(Action::CreateService { create })?).await?;
    let runtime = random_id();
    let mut stale = local_host_request(&handle, &runtime)?;
    stale.expected_snapshot_revision = stale.expected_snapshot_revision.saturating_sub(1);
    assert!(matches!(
        handle.preview_local_service_host(stale).await,
        Err(SubmitError::StaleGeneration)
    ));

    let preview = handle
        .preview_local_service_host(local_host_request(&handle, &runtime)?)
        .await?;
    assert_eq!(preview.address, "127.0.0.1:28080");
    assert_eq!(preview.service.revision, 1);
    assert_eq!(preview.service.approval, ServiceApprovalState::Pending);
    assert!(handle.snapshot().local_service_host.is_none());

    let generation = handle.snapshot().generation;
    let other_runtime = done(handle.start_local_service_host_for_generation(
        random_id(),
        generation,
        preview.nonce.clone(),
    )?)
    .await?;
    assert_eq!(other_runtime.result.status, OperationStatus::Superseded);
    let replay = done(handle.start_local_service_host_for_generation(
        runtime.clone(),
        generation,
        preview.nonce,
    )?)
    .await?;
    assert_eq!(replay.result.status, OperationStatus::Failed);
    assert!(handle.snapshot().local_service_host.is_none());

    let preview = handle
        .preview_local_service_host(local_host_request(&handle, &runtime)?)
        .await?;
    let mut definition = preview.service.definition.clone();
    definition.name = "Changed after local review".into();
    success(handle.submit(Action::UpdateService {
        service_id: preview.service.id,
        update: ServiceUpdate {
            expected_revision: 1,
            definition,
        },
    })?)
    .await?;
    let changed =
        done(handle.start_local_service_host_for_generation(runtime, generation, preview.nonce)?)
            .await?;
    assert_eq!(changed.result.status, OperationStatus::Superseded);
    let snapshot = handle.snapshot();
    let current = snapshot
        .selected_service
        .data
        .as_ref()
        .ok_or("missing updated service")?;
    assert_eq!(current.revision, 2);
    assert_eq!(current.approval, ServiceApprovalState::Pending);
    assert!(snapshot.local_service_host.is_none());
    assert_eq!(
        core.shutdown(Duration::from_secs(5)).await,
        ShutdownState::Complete
    );
    Ok(())
}

#[tokio::test]
async fn private_host_serves_the_reviewed_target_and_withdraws_on_stop() -> Result {
    use nestlink_protocol::{
        services::private::{
            PrivateServiceAccessRequest, PrivateServiceAvailability, PrivateServiceSubject,
        },
        spaces::{SpaceCreateRequest, SpaceDeviceJoin},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let gate = Gate::new("/api/v3/devices", "GET");
    let server = Server::start(Some(gate.clone())).await?;
    let directory = std::env::temp_dir().join(format!("nestlink-private-{}", random_id()));
    nestlink_platform_security::new_private_directory(&directory)?;
    let mut native = NativeSessionConfig::new(Arc::new(NetworkMonitor::start()?));
    native.private_service_usage_directory = Some(directory.join("usage"));
    let host = DeviceIdentity::generate();
    let host_id = host.device_id.clone();
    let mut core = AppCore::with_identity_and_native_session(Limits::default(), host, native)?;
    let handle = connect(&core, &server).await?;
    success(handle.submit(Action::EnrollLocalDevice {
        name: "Private host".into(),
        platform: "linux-x11".into(),
        capabilities: vec!["host".into(), "vp8".into()],
        path_mode: "direct_only".into(),
    })?)
    .await?;

    let mut sdk = Sdk::connect(
        &server.config.origin,
        DeploymentTrust {
            deployment_id: server.config.deployment_id.clone(),
            permit_issuer: server.config.permit_issuer,
        },
        true,
    )
    .await?;
    sdk.login("admin".into(), password(), None).await?;
    let consumer = DeviceIdentity::generate();
    let consumer_id = consumer.device_id.clone();
    sdk.enroll(
        &consumer,
        "Private visitor".into(),
        "linux-x11".into(),
        vec!["host".into(), "vp8".into()],
        "direct_only".into(),
    )
    .await?;
    let mut space = sdk
        .create_space(SpaceCreateRequest {
            name: "Local test space".into(),
        })
        .await?;
    for installation_id in [host_id.clone(), consumer.device_id.clone()] {
        space = sdk
            .join_space_device(
                &space.space_id,
                SpaceDeviceJoin {
                    expected_revision: space.revision,
                    expected_membership_epoch: 0,
                    installation_id,
                },
            )
            .await?;
    }

    let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let backend_address = backend.local_addr()?;
    let id = random_id();
    success(handle.submit(Action::CreateService {
        create: ServiceCreate {
            id: id.clone(),
            definition: ServiceDefinition {
                name: "Private loopback tunnel".into(),
                host_device_id: host_id,
                edge_node_id: String::new(),
                requested_ingress: ServiceIngress::Tcp {
                    port: backend_address.port(),
                },
                allowed_sources: vec![],
                limits: ServiceLimits {
                    maximum_connections: 4,
                    bytes_per_second: 65_536,
                    maximum_bytes: 131_072,
                    idle_timeout_seconds: 30,
                },
            },
        },
    })?)
    .await?;
    let runtime = random_id();
    let mut request = local_host_request(&handle, &runtime)?;
    request.address = backend_address.to_string();
    request.private = Some(LocalPrivateServiceHostChoice {
        space_id: space.space_id,
        listen_ip: std::net::Ipv4Addr::LOCALHOST.into(),
        grant_own_account: true,
    });
    let choice = request.private.clone();
    let generation = request.expected_generation;
    let preview = handle.preview_local_service_host(request).await?;
    assert_eq!(preview.private, choice);
    assert_eq!(preview.address, backend_address.to_string());
    gate.arm();
    let read = handle.submit(Action::Load {
        page: Page::Devices,
    })?;
    gate.entered().await?;
    let busy = done(handle.start_local_service_host_for_generation(
        runtime.clone(),
        generation,
        preview.nonce.clone(),
    )?)
    .await?;
    assert_eq!(busy.result.status, OperationStatus::Failed);
    assert_eq!(busy.result.remote_effect, RemoteEffect::None);
    assert_eq!(
        busy.result.failure.map(|failure| failure.kind),
        Some(FailureKind::Capacity)
    );
    let unapproved = sdk.service(&id).await?;
    assert_eq!(unapproved.approval, ServiceApprovalState::Pending);
    gate.unblock();
    success(read).await?;
    success(handle.start_local_service_host_for_generation(
        runtime.clone(),
        generation,
        preview.nonce,
    )?)
    .await?;
    let policy = sdk.private_service_policy(&id).await?;
    assert_eq!(policy.exposure.public_maximum_bytes, 0);
    assert_eq!(policy.rules.len(), 1);
    assert_eq!(
        policy.rules[0].subject,
        PrivateServiceSubject::Account {
            account_id: sdk
                .principal()
                .ok_or("expected signed-in principal")?
                .account_id
                .clone(),
        }
    );
    let page = sdk.private_services(&consumer.device_id, None, 10).await?;
    assert_eq!(page.entries.len(), 1);
    assert_eq!(
        page.entries[0].availability,
        PrivateServiceAvailability::Ready
    );

    let lease = sdk
        .request_private_service(
            &id,
            PrivateServiceAccessRequest {
                request_id: random_id(),
                consumer_device_id: consumer.device_id.clone(),
                expected_service_revision: policy.exposure.service_revision,
                expected_exposure_revision: policy.exposure.revision,
                maximum_bytes: 32_768,
                route: Default::default(),
            },
        )
        .await?;
    let mut connection = sdk.connect_private_service(&consumer, lease).await?;
    let exchange = async {
        let (mut stream, _) = backend.accept().await?;
        let mut bytes = [0; 5];
        stream.read_exact(&mut bytes).await?;
        assert_eq!(&bytes, b"hello");
        stream.write_all(b"world").await?;
        stream.shutdown().await
    };
    let request = async {
        let stream = connection.stream()?;
        stream.write_all(b"hello").await?;
        stream.shutdown().await?;
        let mut bytes = Vec::new();
        stream.read_to_end(&mut bytes).await?;
        assert_eq!(bytes, b"world");
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    };
    let (served, received) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(exchange, request)
    })
    .await?;
    served?;
    received?;
    connection.close().await?;
    verify_private_service_proxy(&server, consumer, &directory, &id, &backend).await?;
    assert!(handle.stop_local_service_host(runtime, generation).await?);
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let snapshot = handle.snapshot();
            if snapshot
                .local_service_host
                .as_ref()
                .is_some_and(|host| host.status == LocalServiceHostStatus::Stopped)
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await?;
    let page = sdk.private_services(&consumer_id, None, 10).await?;
    assert_eq!(
        page.entries[0].availability,
        PrivateServiceAvailability::Offline
    );
    assert_eq!(
        page.entries[0].service.publication,
        ServicePublicationStatus::NotPublished
    );
    assert_eq!(
        core.shutdown(Duration::from_secs(5)).await,
        ShutdownState::Complete
    );
    std::fs::remove_dir_all(directory)?;
    Ok(())
}

async fn verify_private_service_proxy(
    server: &Server,
    identity: DeviceIdentity,
    directory: &std::path::Path,
    service_id: &str,
    backend: &tokio::net::TcpListener,
) -> Result {
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpStream,
    };

    let mut native = NativeSessionConfig::new(Arc::new(NetworkMonitor::start()?));
    native.private_service_proxy_directory = Some(directory.to_path_buf());
    let mut core = AppCore::with_identity_and_native_session(Limits::default(), identity, native)?;
    let handle = connect(&core, server).await?;
    success(handle.submit(Action::LoadPrivateServices { after_id: None })?).await?;
    let snapshot = handle.snapshot();
    let directory_view = snapshot
        .private_service_directory
        .data
        .as_ref()
        .ok_or("private directory missing")?;
    let entry = directory_view
        .entries
        .first()
        .ok_or("expected authorized private service")?;
    assert_eq!(entry.service_id, service_id);
    let selection = PrivateServiceProxySelection {
        service_id: service_id.into(),
        service_revision: entry.service_revision,
        exposure_revision: entry.exposure_revision,
        after_id: None,
        relay_nodes: vec![],
    };
    let wrong = PrivateServiceProxySelection {
        service_revision: selection.service_revision + 1,
        ..selection.clone()
    };
    let rejected =
        done(handle.submit(Action::StartPrivateServiceProxy { selection: wrong })?).await?;
    assert_eq!(rejected.result.status, OperationStatus::Failed);
    assert!(handle.snapshot().private_service_proxy.is_none());
    success(handle.submit(Action::StartPrivateServiceProxy {
        selection: selection.clone(),
    })?)
    .await?;
    let snapshot = handle.snapshot();
    let proxy = snapshot
        .private_service_proxy
        .as_ref()
        .ok_or("proxy view missing")?;
    let connection = proxy
        .connection
        .as_ref()
        .ok_or("proxy connection missing")?;
    assert!(connection.socks_address.ip().is_loopback());
    assert_eq!(connection.credentials_path.parent(), Some(directory));

    #[derive(serde::Deserialize)]
    struct Credentials {
        username: String,
        password: String,
    }
    let protected = nestlink_platform_security::read_private(&connection.credentials_path, 4096)?;
    let credentials: Credentials = serde_json::from_slice(&protected)?;
    let snapshot_json = serde_json::to_string(&*snapshot)?;
    assert!(!snapshot_json.contains(&credentials.username));
    assert!(!snapshot_json.contains(&credentials.password));
    tokio::time::timeout(Duration::from_secs(5), async {
        let mut socket = TcpStream::connect(connection.socks_address).await?;
        socket.write_all(&[5, 1, 2]).await?;
        let mut method = [0; 2];
        socket.read_exact(&mut method).await?;
        assert_eq!(method, [5, 2]);
        let mut auth = vec![1, u8::try_from(credentials.username.len())?];
        auth.extend_from_slice(credentials.username.as_bytes());
        auth.push(u8::try_from(credentials.password.len())?);
        auth.extend_from_slice(credentials.password.as_bytes());
        socket.write_all(&auth).await?;
        socket.read_exact(&mut method).await?;
        assert_eq!(method, [1, 0]);
        let host = connection.target_host.as_bytes();
        let mut connect = vec![5, 1, 0, 3, u8::try_from(host.len())?];
        connect.extend_from_slice(host);
        connect.extend_from_slice(&connection.target_port.to_be_bytes());
        socket.write_all(&connect).await?;
        let mut reply = [0; 10];
        socket.read_exact(&mut reply).await?;
        assert_eq!(&reply[..4], [5, 0, 0, 1]);
        let (mut backend, _) = backend.accept().await?;
        socket.write_all(b"ping").await?;
        let mut data = [0; 4];
        backend.read_exact(&mut data).await?;
        assert_eq!(&data, b"ping");
        backend.write_all(b"pong").await?;
        socket.read_exact(&mut data).await?;
        assert_eq!(&data, b"pong");
        success(handle.submit(Action::StopPrivateServiceProxy {
            owner_id: proxy.owner_id.clone(),
        })?)
        .await?;
        assert_eq!(socket.read(&mut data).await?, 0);
        Ok::<_, Box<dyn std::error::Error + Send + Sync>>(())
    })
    .await??;
    wait_view(&handle, |snapshot| snapshot.private_service_proxy.is_none()).await?;
    assert!(!connection.credentials_path.exists());
    assert!(TcpStream::connect(connection.socks_address).await.is_err());
    success(handle.submit(Action::StartPrivateServiceProxy { selection })?).await?;
    let second = handle.snapshot();
    let second = second
        .private_service_proxy
        .as_ref()
        .and_then(|proxy| proxy.connection.as_ref())
        .ok_or("second proxy was not opened")?;
    success(handle.logout()?).await?;
    assert!(handle.snapshot().private_service_directory.data.is_none());
    assert!(handle.snapshot().private_service_proxy.is_none());
    tokio::time::timeout(Duration::from_secs(5), async {
        while second.credentials_path.exists() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await?;
    assert!(TcpStream::connect(second.socks_address).await.is_err());
    assert_eq!(
        core.shutdown(Duration::from_secs(5)).await,
        ShutdownState::Complete
    );
    Ok(())
}

#[tokio::test]
async fn host_approval_reply_after_logout_is_consumed_without_starting_a_forwarder() -> Result {
    let service_id = random_id();
    // The server owns its real registry and gates only the response
    // after approval commits, so no SDK or authorization reply is fabricated.
    let gate = Gate::new(format!("/api/v3/services/{service_id}/approval"), "POST");
    let server = Server::start(Some(gate.clone())).await?;
    let (mut core, handle, mut create) = prepare(&server).await?;
    create.id = service_id;
    success(handle.submit(Action::CreateService { create })?).await?;
    // A fresh deployment denies public ingress. Enable it through the real
    // administrator API before gating a successfully committed approval.
    success(handle.submit(Action::Load { page: Page::Policy })?).await?;
    let policy_revision = handle
        .snapshot()
        .policy
        .data
        .as_ref()
        .ok_or("missing policy")?
        .revision;
    success(handle.submit(Action::SetPolicy {
        update: PolicyUpdate {
            expected_revision: policy_revision,
            policy: NetworkPolicy {
                server_forwarding: "allow".into(),
                peer_path_mode: "direct_only".into(),
                public_ingress: "enabled".into(),
            },
        },
    })?)
    .await?;
    let runtime = random_id();
    let preview = handle
        .preview_local_service_host(local_host_request(&handle, &runtime)?)
        .await?;
    let generation = handle.snapshot().generation;
    gate.arm();
    let starting =
        handle.start_local_service_host_for_generation(runtime, generation, preview.nonce)?;
    gate.entered().await.map_err(|error| {
        format!(
            "approval response did not reach the gate: {error}; operations: {:?}",
            handle.snapshot().operations
        )
    })?;
    let logout = handle.logout()?;
    wait_view(&handle, |view| view.generation > generation)
        .await
        .map_err(|error| format!("logout did not advance generation: {error}"))?;
    gate.unblock();
    let late = done(starting)
        .await
        .map_err(|error| format!("late approval was not consumed: {error}"))?;
    assert_eq!(late.result.status, OperationStatus::Superseded);
    assert_eq!(late.result.remote_effect, RemoteEffect::Committed);
    success(logout).await?;
    let snapshot = handle.snapshot();
    assert_eq!(snapshot.authentication, Authentication::SignedOut);
    assert!(snapshot.selected_service.data.is_none());
    assert!(snapshot.local_service_host.as_ref().is_none_or(|host| {
        host.status == LocalServiceHostStatus::Stopped && !host.cleanup_failed
    }));
    assert_eq!(
        core.shutdown(Duration::from_secs(5)).await,
        ShutdownState::Complete
    );
    Ok(())
}

#[tokio::test]
async fn core_uses_real_registry_revisions_and_clears_service_views_at_logout() -> Result {
    let server = Server::start(None).await?;
    let (mut core, handle, create) = prepare(&server).await?;
    success(handle.submit(Action::Load {
        page: Page::Services,
    })?)
    .await?;
    assert!(
        handle
            .snapshot()
            .services
            .data
            .as_ref()
            .ok_or("missing service page")?
            .services
            .is_empty()
    );
    let id = create.id.clone();
    let mut definition = create.definition.clone();
    success(handle.submit(Action::CreateService { create })?).await?;
    let created = handle.snapshot();
    let record = created
        .selected_service
        .data
        .as_ref()
        .ok_or("missing created service")?;
    assert_eq!(record.id, id);
    assert_eq!(record.revision, 1);
    assert_eq!(record.approval, ServiceApprovalState::Pending);
    assert_eq!(record.publication, ServicePublicationStatus::NotPublished);
    definition.name = "Updated Core configuration".into();
    success(handle.submit(Action::UpdateService {
        service_id: id.clone(),
        update: ServiceUpdate {
            expected_revision: 1,
            definition: definition.clone(),
        },
    })?)
    .await?;
    let rejected = done(handle.submit(Action::UpdateService {
        service_id: id.clone(),
        update: ServiceUpdate {
            expected_revision: 1,
            definition,
        },
    })?)
    .await?;
    assert_eq!(rejected.result.status, OperationStatus::Failed);
    assert_eq!(
        rejected.result.failure.ok_or("missing conflict")?.status,
        Some(409)
    );
    assert_eq!(handle.snapshot().authentication, Authentication::SignedIn);
    success(handle.submit(Action::LoadServicesPage {
        after_id: None,
        limit: 1,
    })?)
    .await?;
    let first = handle
        .snapshot()
        .services
        .data
        .clone()
        .ok_or("missing first service page")?;
    assert_eq!(first.services.len(), 1);
    success(handle.submit(Action::LoadServicesPage {
        after_id: first.next_id.clone(),
        limit: 1,
    })?)
    .await?;
    assert!(
        handle
            .snapshot()
            .services
            .data
            .as_ref()
            .ok_or("missing next service page")?
            .services
            .is_empty()
    );
    success(handle.submit(Action::RevokeService {
        service_id: id,
        expected_revision: 2,
    })?)
    .await?;
    assert_eq!(
        handle
            .snapshot()
            .selected_service
            .data
            .as_ref()
            .ok_or("missing revoked service")?
            .approval,
        ServiceApprovalState::Revoked
    );
    success(handle.logout()?).await?;
    assert!(handle.snapshot().services.data.is_none());
    assert!(handle.snapshot().selected_service.data.is_none());
    assert_eq!(
        core.shutdown(Duration::from_secs(5)).await,
        ShutdownState::Complete
    );
    Ok(())
}

#[tokio::test]
async fn committed_service_response_after_logout_cannot_repopulate_another_generation() -> Result {
    let gate = Gate::new("/api/v3/services", "POST");
    let server = Server::start(Some(gate.clone())).await?;
    let (mut core, handle, create) = prepare(&server).await?;
    gate.arm();
    let writing = handle.submit(Action::CreateService { create })?;
    gate.entered().await?;
    let previous_generation = handle.snapshot().generation;
    let logout = handle.logout()?;
    wait_view(&handle, |view| view.generation > previous_generation).await?;
    assert!(handle.snapshot().services.data.is_none());
    gate.unblock();
    let late = done(writing).await?;
    assert_eq!(late.result.status, OperationStatus::Superseded);
    assert_eq!(late.result.remote_effect, RemoteEffect::Committed);
    success(logout).await?;
    assert!(handle.snapshot().services.data.is_none());
    assert!(handle.snapshot().selected_service.data.is_none());
    assert_eq!(
        core.shutdown(Duration::from_secs(5)).await,
        ShutdownState::Complete
    );
    Ok(())
}

fn edge_namespace() -> nestlink_protocol::service_plane::publication::ServiceEdgeNamespace {
    nestlink_protocol::service_plane::publication::ServiceEdgeNamespace {
        service_suffix: "services.example.com".into(),
        management_hostname: "manage.example.com".into(),
        public_ports: vec![29100, 29101],
        quic_address: "127.0.0.1:29102".into(),
    }
}

#[tokio::test]
async fn namespace_real_http_requires_explicit_creation_and_preserves_cas() -> Result {
    use nestlink_protocol::service_plane::publication::ServiceEdgeNamespaceUpdate;
    let server = Server::namespace_entry(None).await?;
    let (mut core, handle, create) = prepare(&server).await?;
    let node_id = create.definition.edge_node_id;
    let missing = done(handle.submit(Action::LoadServiceEdgeNamespace {
        node_id: node_id.clone(),
    })?)
    .await?;
    assert_eq!(missing.result.status, OperationStatus::Failed);
    assert_eq!(
        missing.result.failure.ok_or("missing denial")?.status,
        Some(403)
    );
    assert!(handle.snapshot().service_edge_namespace.data.is_none());
    let created = success(handle.submit(Action::SetServiceEdgeNamespace {
        node_id: node_id.clone(),
        update: ServiceEdgeNamespaceUpdate {
            expected_revision: 0,
            config: edge_namespace(),
        },
    })?)
    .await?;
    assert!(matches!(
        created.result.output,
        PublicOutput::Revision { revision: 1 }
    ));
    success(handle.submit(Action::LoadServiceEdgeNamespace {
        node_id: node_id.clone(),
    })?)
    .await?;
    assert_eq!(
        handle
            .snapshot()
            .service_edge_namespace
            .data
            .as_ref()
            .ok_or("missing namespace")?
            .revision,
        1
    );
    let other_node = done(handle.submit(Action::LoadServiceEdgeNamespace {
        node_id: random_id(),
    })?)
    .await?;
    assert_eq!(
        other_node
            .result
            .failure
            .ok_or("missing other-node denial")?
            .status,
        Some(403)
    );
    assert!(handle.snapshot().service_edge_namespace.data.is_none());
    let conflict = done(handle.submit(Action::SetServiceEdgeNamespace {
        node_id: node_id.clone(),
        update: ServiceEdgeNamespaceUpdate {
            expected_revision: 0,
            config: edge_namespace(),
        },
    })?)
    .await?;
    assert_eq!(
        conflict.result.failure.ok_or("missing conflict")?.status,
        Some(409)
    );
    for expected_revision in [i64::MAX as u64, u64::MAX] {
        assert!(
            handle
                .submit(Action::SetServiceEdgeNamespace {
                    node_id: node_id.clone(),
                    update: ServiceEdgeNamespaceUpdate {
                        expected_revision,
                        config: edge_namespace()
                    },
                })
                .is_err()
        );
    }
    success(handle.submit(Action::CreateAccount {
        username: "namespace-member".into(),
        password: password(),
    })?)
    .await?;
    success(handle.logout()?).await?;
    assert!(handle.snapshot().service_edge_namespace.data.is_none());
    assert!(handle.snapshot().service_edge_namespace.error.is_none());
    success(handle.submit(Action::SignIn {
        username: "namespace-member".into(),
        password: password(),
        factor: None,
    })?)
    .await?;
    for action in [
        Action::LoadServiceEdgeNamespace {
            node_id: node_id.clone(),
        },
        Action::SetServiceEdgeNamespace {
            node_id,
            update: ServiceEdgeNamespaceUpdate {
                expected_revision: 1,
                config: edge_namespace(),
            },
        },
    ] {
        let denied = done(handle.submit(action)?).await?;
        assert_eq!(
            denied
                .result
                .failure
                .ok_or("missing permission denial")?
                .status,
            Some(403)
        );
        assert!(handle.snapshot().service_edge_namespace.data.is_none());
    }

    assert_eq!(
        core.shutdown(Duration::from_secs(5)).await,
        ShutdownState::Complete
    );
    Ok(())
}

#[tokio::test]
async fn committed_namespace_after_logout_cannot_repopulate_another_generation() -> Result {
    use nestlink_protocol::service_plane::publication::ServiceEdgeNamespaceUpdate;
    let gate = Gate::suffix("/service-namespace", "PUT");
    let server = Server::namespace_entry(Some(gate.clone())).await?;
    let (mut core, handle, create) = prepare(&server).await?;
    gate.arm();
    let writing = handle.submit(Action::SetServiceEdgeNamespace {
        node_id: create.definition.edge_node_id,
        update: ServiceEdgeNamespaceUpdate {
            expected_revision: 0,
            config: edge_namespace(),
        },
    })?;
    gate.entered().await?;
    let generation = handle.snapshot().generation;
    let logout = handle.logout()?;
    wait_view(&handle, |view| view.generation > generation).await?;
    gate.unblock();
    let late = done(writing).await?;
    assert_eq!(late.result.status, OperationStatus::Superseded);
    assert_eq!(late.result.remote_effect, RemoteEffect::Committed);
    success(logout).await?;
    assert!(handle.snapshot().service_edge_namespace.data.is_none());
    assert_eq!(
        core.shutdown(Duration::from_secs(5)).await,
        ShutdownState::Complete
    );
    Ok(())
}
