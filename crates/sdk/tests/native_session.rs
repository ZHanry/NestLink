use nestlink_auth::{Secret, VaultKey, random_id};
use nestlink_identity::PermitSigner;
use nestlink_policy::PathSet;
use nestlink_protocol::{
    Path, Permission,
    api::{ApprovalChoice, RemoteRequest},
};
use nestlink_sdk::{
    DeploymentTrust, DeviceIdentity, Sdk, SdkError,
    native::{
        AddressPolicy, NativeEndpoint, NativeMediaSessionOptions, NativeSessionOptions,
        SessionEstablishError,
    },
};
use nestlink_server::{AppState, router};
use nestlink_session::StopReason;
use nestlink_storage::Store;
use std::{
    net::IpAddr,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    time::Duration,
};
use tokio::sync::watch;

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

struct Running(tokio::task::JoinHandle<()>);
impl Drop for Running {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn password() -> Secret {
    Secret::from_text("native-session-coordinator-password".into())
}

fn trust(deployment_id: &str, issuer: [u8; 32]) -> DeploymentTrust {
    DeploymentTrust {
        deployment_id: deployment_id.into(),
        permit_issuer: issuer,
    }
}

fn interface_address() -> Result<IpAddr> {
    // Match the app-core fixtures on hosts with a VPN or a virtual default route.
    if let Some(value) = std::env::var_os("NESTLINK_TEST_PRIVATE_IPV4") {
        let address: std::net::Ipv4Addr = value.to_str().ok_or("Invalid IPv4 override")?.parse()?;
        if !address.is_private() {
            return Err("Test interface must be a private IPv4 address".into());
        }
        std::net::UdpSocket::bind((address, 0))?;
        return Ok(IpAddr::V4(address));
    }
    if_addrs::get_if_addrs()?
        .into_iter()
        .find(|interface| {
            interface.is_oper_up()
                && !interface.is_loopback()
                && interface.ip().is_ipv4()
                && !interface.ip().is_unspecified()
                && !interface.ip().is_multicast()
        })
        .map(|interface| interface.ip())
        .ok_or_else(|| "no active non-loopback IPv4 interface for the loopback-free test".into())
}

#[tokio::test]
async fn coordinator_exchanges_current_signed_candidates_proves_and_stops_on_network_change()
-> Result {
    exercise_coordinator(false, false).await
}

#[cfg(windows)]
#[tokio::test]
#[ignore = "requires the packaged MiniRTC DLLs beside the test executable"]
async fn packaged_minirtc_native_endpoints_prove_and_exchange_authorized_frames() -> Result {
    assert!(nestlink_sdk::webrtc_host::minirtc_host_available());
    exercise_coordinator(true, false).await?;
    exercise_coordinator(true, true).await
}

async fn exercise_coordinator(minirtc: bool, delay_host_proof: bool) -> Result {
    let deployment = random_id();
    let signer = PermitSigner::generate();
    let issuer = signer.public_key();
    let mut store = Store::in_memory(&deployment)?;
    store.bootstrap_admin("admin", password().expose())?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let origin = format!("http://{}", listener.local_addr()?);
    let app = router(AppState::new(
        store,
        VaultKey::from_bytes([51; 32]),
        signer,
        origin.clone(),
        false,
    )?);
    let delay_phase = Arc::new(AtomicU8::new(0));
    let app = if delay_host_proof {
        let phase = delay_phase.clone();
        app.layer(axum::middleware::from_fn(
            move |mut request: axum::extract::Request, next: axum::middleware::Next| {
                let phase = phase.clone();
                async move {
                    let path = request.uri().path();
                    let publish =
                        request.method() == axum::http::Method::POST && path.ends_with("/signals");
                    let host_lease =
                        request.method() == axum::http::Method::GET && path.ends_with("/permit");
                    if publish {
                        let (parts, body) = request.into_parts();
                        let bytes = axum::body::to_bytes(body, 128 * 1024)
                            .await
                            .unwrap_or_default();
                        let submitted = serde_json::from_slice::<
                            nestlink_protocol::api::SignalSubmission,
                        >(&bytes)
                        .ok();
                        request =
                            axum::http::Request::from_parts(parts, axum::body::Body::from(bytes));
                        let response = next.run(request).await;
                        if response.status().is_success()
                            && let Some(submitted) = submitted
                        {
                            let description = submitted
                                .payload
                                .description
                                .as_ref()
                                .map(|s| s.kind.as_str());
                            match description {
                                Some("answer") => {
                                    let _ = phase.compare_exchange(
                                        0,
                                        1,
                                        Ordering::SeqCst,
                                        Ordering::SeqCst,
                                    );
                                }
                                None => {
                                    // A legacy signal before the host reaches its path's
                                    // pre-proof lease check is not the fault under test.
                                    let _ = phase.compare_exchange(
                                        1,
                                        4,
                                        Ordering::SeqCst,
                                        Ordering::SeqCst,
                                    );
                                    let _ = phase.compare_exchange(
                                        2,
                                        3,
                                        Ordering::SeqCst,
                                        Ordering::SeqCst,
                                    );
                                }
                                _ => (),
                            }
                        }
                        return response;
                    }
                    let delay = host_lease
                        && phase
                            .compare_exchange(1, 2, Ordering::SeqCst, Ordering::SeqCst)
                            .is_ok();
                    let response = next.run(request).await;
                    if delay {
                        // The real pair is selected. Delay only this host's current
                        // lease read beyond the controller's three-second proof budget.
                        tokio::time::sleep(Duration::from_millis(4100)).await;
                    }
                    response
                }
            },
        ))
    } else {
        app
    };
    let _service = Running(tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    }));

    let mut controller_sdk = Sdk::connect(&origin, trust(&deployment, issuer), true).await?;
    controller_sdk
        .login("admin".into(), password(), None)
        .await?;
    controller_sdk
        .create_account("host-owner".into(), password())
        .await?;
    let mut host_sdk = Sdk::connect(&origin, trust(&deployment, issuer), true).await?;
    host_sdk
        .login("host-owner".into(), password(), None)
        .await?;

    let controller = DeviceIdentity::generate();
    let host = DeviceIdentity::generate();
    controller_sdk
        .enroll(
            &controller,
            "controller".into(),
            "windows".into(),
            vec!["controller".into(), "vp8".into()],
            "direct_only".into(),
        )
        .await?;
    host_sdk
        .enroll(
            &host,
            "host".into(),
            if minirtc { "windows" } else { "linux-x11" }.into(),
            vec!["host".into(), "vp8".into()],
            "direct_only".into(),
        )
        .await?;
    let request = controller_sdk
        .create_remote(RemoteRequest {
            id: random_id(),
            controller_device_id: controller.device_id.clone(),
            host_device_id: host.device_id.clone(),
            permissions: vec![Permission::View as i32, Permission::FileRead as i32],
            path_mode: "direct_only".into(),
        })
        .await?;
    host_sdk
        .approve(
            &host,
            &request,
            ApprovalChoice {
                approved: true,
                permissions: vec![Permission::View as i32, Permission::FileRead as i32],
                paths: vec![Path::Direct as i32],
            },
        )
        .await?;
    let permit = controller_sdk.permit(&request.id).await?;
    let engine = nestlink_protocol::native_ice::MINIRTC_CAPABILITY;
    assert_eq!(
        permit
            .claims()
            .required_capabilities
            .iter()
            .any(|cap| cap == engine),
        minirtc
    );
    assert!(
        !permit
            .claims()
            .required_capabilities
            .iter()
            .any(|cap| cap == nestlink_protocol::native_quality::CAPABILITY)
    );
    let capabilities = vec!["vp8".into()];
    let original_permit_digest = permit.digest();
    let original_business_generation = permit.claims().connection_generation;
    assert_eq!(
        host_sdk.host_permit(&host, &request.id).await?.digest(),
        permit.digest()
    );

    let address = interface_address()?;
    let prefix = format!("{address}/{}", if address.is_ipv4() { 32 } else { 128 });
    let policy = AddressPolicy::new(&[prefix])?;
    let controller_endpoint = NativeEndpoint::new(
        std::net::SocketAddr::new(address, 0),
        &controller,
        &host.identity.public_key(),
        permit.clone(),
        vec![],
        AddressPolicy::new(&[format!("{address}/32")])?,
    )?;
    let host_endpoint = NativeEndpoint::new(
        std::net::SocketAddr::new(address, 0),
        &host,
        &controller.identity.public_key(),
        permit,
        vec![],
        policy,
    )?;
    let legacy_addresses = [
        controller_endpoint.local_addr()?,
        host_endpoint.local_addr()?,
    ];

    // Explicit local consent cannot bypass the deployment's default-off
    // policy, including callers that use the SDK without app-core.
    let (_pcp_cancel_owner, pcp_cancel) = watch::channel(false);
    assert!(matches!(
        controller_endpoint
            .establish_with_media(
                &controller_sdk,
                &controller,
                NativeMediaSessionOptions {
                    session: NativeSessionOptions {
                        granted_permissions: vec![Permission::View, Permission::FileRead],
                        supported_capabilities: capabilities.clone(),
                        local_paths: PathSet::DIRECT,
                    },
                    media: None,
                    relay_node_id: None,
                    pcp_gateway: Some("10.32.0.1".parse()?),
                },
                &[],
                vec![],
                pcp_cancel,
            )
            .await,
        Err(SessionEstablishError::Sdk(SdkError::Api(
            reqwest::StatusCode::FORBIDDEN,
            nestlink_protocol::ErrorCode::PermissionRequired,
        )))
    ));

    let (cancel_owner, cancelled) = watch::channel(false);
    cancel_owner.send_replace(true);
    assert!(matches!(
        controller_endpoint
            .establish(
                &controller_sdk,
                &controller,
                NativeSessionOptions {
                    granted_permissions: vec![Permission::View, Permission::FileRead],
                    supported_capabilities: capabilities.clone(),
                    local_paths: PathSet::DIRECT,
                },
                &[],
                vec![],
                cancelled,
            )
            .await,
        Err(SessionEstablishError::Cancelled)
    ));

    let (_cancel_owner, cancel) = watch::channel(false);
    let (controller_session, host_session) = tokio::try_join!(
        controller_endpoint.establish(
            &controller_sdk,
            &controller,
            NativeSessionOptions {
                granted_permissions: vec![Permission::View, Permission::FileRead],
                supported_capabilities: capabilities.clone(),
                local_paths: PathSet::DIRECT,
            },
            &[],
            vec![],
            cancel.clone(),
        ),
        host_endpoint.establish(
            &host_sdk,
            &host,
            NativeSessionOptions {
                granted_permissions: vec![Permission::View, Permission::FileRead],
                supported_capabilities: capabilities,
                local_paths: PathSet::DIRECT,
            },
            &[],
            vec![],
            cancel,
        ),
    )?;
    assert_eq!(controller_session.candidate.path(), Path::Direct);
    assert_eq!(host_session.candidate.path(), Path::Direct);
    assert!(controller_session.uses_bilateral_ice());
    assert!(host_session.uses_bilateral_ice());
    if delay_host_proof {
        assert_eq!(
            delay_phase.load(Ordering::SeqCst),
            3,
            "expected signed answer, delayed host lease read, and signed fallback"
        );
    }
    let mut observations = Vec::new();
    for (session, observation) in [
        (&controller_session, controller_session.path_observation()),
        (&host_session, host_session.control.path_observation()),
    ] {
        if minirtc && !delay_host_proof {
            assert_eq!(
                session.candidate.transport,
                nestlink_protocol::api::Transport::WebRtc
            );
            assert!(observation.is_none());
            continue;
        }
        let observation = observation.ok_or("missing native QUIC path observer")?;
        assert_eq!(
            observation.binding().business_grant_digest,
            original_permit_digest
        );
        assert_eq!(
            observation.binding().business_generation,
            original_business_generation
        );
        assert_eq!(
            observation.binding().candidate.as_ref(),
            Some(&session.candidate)
        );
        assert_eq!(
            observation.binding().network_generation,
            Some(session.candidate.generation)
        );
        assert_eq!(observation.binding().path, Path::Direct);
        assert_eq!(observation.binding().path_grant_id, None);
        assert_eq!(observation.binding().transport_group, None);
        observations.push(observation);
    }
    let ice_addresses = [
        controller_session.candidate.address,
        host_session.candidate.address,
    ];
    let mut controller_session = controller_session;
    let host_session = host_session;
    let bytes = vec![47; 32_768];
    for index in 0..8 {
        host_session
            .channels
            .send(nestlink_transport_stream::Channel::FileRead, &bytes)
            .await?;
        let frame = tokio::time::timeout(
            Duration::from_secs(2),
            controller_session.channels.receive(),
        )
        .await
        .map_err(|error| format!("native ICE FileRead chunk {index} deadline: {error}"))??;
        assert_eq!(frame.channel, nestlink_transport_stream::Channel::FileRead);
        assert_eq!(frame.payload, bytes);
    }
    assert!(
        controller_session
            .channels
            .send(nestlink_transport_stream::Channel::Input, &[1])
            .await
            .is_err()
    );

    if minirtc && !delay_host_proof {
        controller_sdk.revoke_remote(&request.id).await?;
        assert!(host_sdk.host_permit(&host, &request.id).await.is_err());
        host_session.control.stop(StopReason::Revoked)?;
    }
    controller_endpoint.invalidate_network(2)?;
    let report = tokio::time::timeout(
        Duration::from_secs(2),
        controller_session.channels.wait_stopped(),
    )
    .await
    .map_err(|error| format!("native ICE controller network-change shutdown: {error}"))??;
    assert_eq!(report.reason, StopReason::NetworkChanged);
    let mut host_session = host_session;
    let host_report =
        tokio::time::timeout(Duration::from_secs(2), host_session.channels.wait_stopped())
            .await
            .map_err(|error| format!("native ICE peer close shutdown: {error}"))??;
    // A network-change close is explicitly retryable. The peer learns that
    // its transport was lost; it has not received an authority revocation.
    assert_eq!(
        host_report.reason,
        if minirtc && !delay_host_proof {
            StopReason::Revoked
        } else {
            StopReason::TransportLost
        }
    );
    assert!(
        host_session
            .channels
            .send(nestlink_transport_stream::Channel::FileRead, &bytes)
            .await
            .is_err()
    );
    for observation in &observations {
        assert!(observation.snapshot().stopped);
        assert_eq!(observation.snapshot().rtt, None);
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut controller_owner = nestlink_sdk::network::LegacyEndpoint::new(controller_endpoint);
    let mut host_owner = nestlink_sdk::network::LegacyEndpoint::new(host_endpoint);
    tokio::try_join!(
        controller_owner.close_and_wait(deadline),
        host_owner.close_and_wait(deadline)
    )?;
    for address in legacy_addresses.into_iter().chain(ice_addresses) {
        let _rebound = std::net::UdpSocket::bind(address)?;
    }
    drop(observations);
    Ok(())
}
