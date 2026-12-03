//! Reuse the original Windows TUN acceptance fixture's frozen cloudflared
//! public-PKI HTTPS origin. TLS terminates at Cloudflare; its upstream is the
//! disposable loopback HTTP application, not end-to-end peer encryption.
use super::{Result, Sdk};
use axum::{http::Method, response::IntoResponse};
use std::{
    io::{self, Read, Seek, SeekFrom, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    process::Stdio,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

// This is an external fixture preparation failure, before any SDK login or
// product assertion. Keep it distinct from registration, TLS and SDK failures.
#[derive(Debug)]
struct EdgeReadinessTimeout {
    windows: usize,
    observation: String,
}
impl std::fmt::Display for EdgeReadinessTimeout {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "temporary HTTPS fixture had no reachable public edge: {}",
            self.observation
        )
    }
}
impl std::error::Error for EdgeReadinessTimeout {}

#[derive(Debug)]
struct RegistrationRateLimited;

impl std::fmt::Display for RegistrationRateLimited {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("quick tunnel provisioning returned HTTP 429")
    }
}

impl std::error::Error for RegistrationRateLimited {}

fn reported_registration_limit(bytes: &[u8]) -> bool {
    String::from_utf8_lossy(bytes).lines().any(|line| {
        line.trim_start()
            .strip_prefix("quick tunnel provisioning failed with status ")
            .is_some_and(|status| status == "429" || status.starts_with("429:"))
    })
}

fn cooldown(attempt: usize) -> Duration {
    let seconds = if attempt == 1 { 30 } else { 60 };
    Duration::from_secs(seconds + u64::from(std::process::id() % 11))
}

const MAX_ATTEMPTS: usize = 3;

fn readiness_windows(attempt: usize) -> usize {
    (MAX_ATTEMPTS + 1 - attempt).min(2)
}

fn setup_diagnostic(message: std::fmt::Arguments<'_>) {
    // libtest hides eprintln! output for successful tests. Write the original
    // preparation failures directly so a recovered fixture still retains them.
    let _ = writeln!(std::io::stderr().lock(), "{message}");
}

async fn prepare_with_retry<T, F, Fut>(
    next_start: &mut Option<tokio::time::Instant>,
    mut prepare: F,
) -> Result<T>
where
    F: FnMut(usize) -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    let mut attempt = 1;
    loop {
        if let Some(when) = *next_start {
            tokio::time::sleep_until(when).await;
        }
        *next_start = Some(tokio::time::Instant::now() + Duration::from_secs(5));
        let result = prepare(attempt).await;
        let Err(error) = &result else { return result };
        let (category, windows) = if error.is::<RegistrationRateLimited>() {
            *next_start = Some(tokio::time::Instant::now() + cooldown(attempt));
            ("registration_http_429", 1)
        } else if let Some(edge) = error.downcast_ref::<EdgeReadinessTimeout>() {
            ("public_edge_before_product_setup", edge.windows)
        } else {
            return result;
        };
        let completed = attempt + windows - 1;
        if completed >= MAX_ATTEMPTS {
            return result;
        }
        setup_diagnostic(format_args!(
            "original_https_fixture_retry completed_attempt={completed} maximum_attempts={MAX_ATTEMPTS} category={category} reason={error}"
        ));
        attempt = completed + 1;
    }
}

fn log_tail(path: &Path) -> io::Result<Vec<u8>> {
    let mut file = std::fs::File::open(path)?;
    let start = file.metadata()?.len().saturating_sub(16_384);
    file.seek(SeekFrom::Start(start))?;
    let mut bytes = Vec::new();
    file.take(16_384).read_to_end(&mut bytes)?;
    Ok(bytes)
}

async fn first_reachable_address(addresses: &[SocketAddr]) -> io::Result<SocketAddr> {
    let mut connections = tokio::task::JoinSet::new();
    for &address in addresses {
        connections.spawn(async move {
            tokio::net::TcpStream::connect(address)
                .await
                .map(|_| address)
        });
    }
    let mut last_error = io::Error::new(io::ErrorKind::AddrNotAvailable, "no addresses");
    while let Some(result) = connections.join_next().await {
        match result? {
            Ok(address) => return Ok(address),
            Err(error) => last_error = error,
        }
    }
    Err(last_error)
}

// Keep a bounded copy in the original harness stderr before TempDir cleanup.
// This observes setup failure only: the original resolver, trust and deadlines
// below still decide whether the fixture can be used.
struct StartupDiagnostic {
    log: PathBuf,
    started: Instant,
    stage: &'static str,
    origin: Option<String>,
    complete: bool,
}
impl Drop for StartupDiagnostic {
    fn drop(&mut self) {
        if self.complete {
            return;
        }
        setup_diagnostic(format_args!(
            "original_https_fixture_failed stage={} elapsed_ms={} origin={:?}",
            self.stage,
            self.started.elapsed().as_millis(),
            self.origin
        ));
        match log_tail(&self.log) {
            Ok(bytes) => setup_diagnostic(format_args!(
                "original_https_fixture_tunnel_log_tail={}",
                String::from_utf8_lossy(&bytes)
            )),
            Err(error) => setup_diagnostic(format_args!(
                "original_https_fixture_tunnel_log_error={error}"
            )),
        }
        #[cfg(target_os = "linux")]
        if let Ok(file) = std::fs::File::open("/etc/resolv.conf") {
            let mut bytes = Vec::new();
            if file.take(4096).read_to_end(&mut bytes).is_ok() {
                setup_diagnostic(format_args!(
                    "original_https_fixture_system_resolver={}",
                    String::from_utf8_lossy(&bytes)
                ));
            }
        }
    }
}

#[derive(Clone)]
pub(super) struct Scope {
    pub space: Arc<OnceLock<String>>,
    pub sessions: [String; 2],
    pub setup: Arc<AtomicBool>,
}
impl Scope {
    pub async fn serve(
        self,
        request: axum::extract::Request,
        next: axum::middleware::Next,
    ) -> axum::response::Response {
        let path = request
            .uri()
            .path()
            .trim_start_matches('/')
            .split('/')
            .collect::<Vec<_>>();
        let method = request.method();
        let setup = self.setup.load(Ordering::Acquire);
        let own_space = self.space.get().map(String::as_str);
        let allowed = match (method, path.as_slice()) {
            (&Method::GET, ["api", "v3", "health"])
            | (&Method::POST, ["api", "v3", "health", "proof"])
            | (&Method::POST, ["api", "v3", "auth", "login" | "restore" | "refresh"])
            | (&Method::GET, ["api", "v3", "auth", "me"]) => true,
            (&Method::POST, ["api", "v3", "accounts" | "devices" | "remote"])
            | (&Method::POST, ["api", "v3", "devices", "challenge"])
            | (&Method::POST, ["api", "v3", "remote", "trusted"]) => setup,
            (&Method::POST, ["api", "v3", "network", "spaces"]) => setup && own_space.is_none(),
            (&Method::GET, ["api", "v3", "network", "spaces", space]) => Some(*space) == own_space,
            (
                &Method::POST,
                [
                    "api",
                    "v3",
                    "network",
                    "spaces",
                    space,
                    "devices" | "invitations",
                ],
            )
            | (
                &Method::POST,
                [
                    "api",
                    "v3",
                    "network",
                    "spaces",
                    space,
                    "invitations",
                    _,
                    "accept",
                ],
            ) => setup && Some(*space) == own_space,
            (&Method::POST, ["api", "v3", "remote", session, "approval" | "trust"]) => {
                setup && self.sessions.iter().any(|id| id.as_str() == *session)
            }
            (&Method::GET | &Method::POST, ["api", "v3", "remote", session, "permit"]) => {
                self.sessions.iter().any(|id| id.as_str() == *session)
            }
            (&Method::GET, ["api", "v3", "network", "spaces", space, "policy"]) => {
                Some(*space) == own_space
            }
            (&Method::GET | &Method::PUT, ["api", "v3", "network", "spaces", space, "offline"])
            | (
                &Method::POST,
                [
                    "api",
                    "v3",
                    "network",
                    "spaces",
                    space,
                    "offline",
                    "remote-drafts",
                ],
            ) => Some(*space) == own_space,
            (
                &Method::GET | &Method::DELETE,
                [
                    "api",
                    "v3",
                    "network",
                    "spaces",
                    space,
                    "offline",
                    "bundles",
                    bundle,
                ],
            )
            | (
                &Method::POST,
                [
                    "api",
                    "v3",
                    "network",
                    "spaces",
                    space,
                    "offline",
                    "bundles",
                    bundle,
                    "approval" | "consume",
                ],
            ) => Some(*space) == own_space && nestlink_protocol::valid_id(bundle),
            (
                &Method::POST,
                [
                    "api",
                    "v3",
                    "network",
                    "spaces",
                    space,
                    "offline",
                    "bundles",
                    bundle,
                    "consume-challenge",
                    "0" | "1",
                ],
            ) => Some(*space) == own_space && nestlink_protocol::valid_id(bundle),
            _ => false,
        };
        if allowed {
            next.run(request).await
        } else {
            axum::http::StatusCode::FORBIDDEN.into_response()
        }
    }
}

pub(super) async fn start(
    upstream: SocketAddr,
    area: &Path,
) -> Result<(tokio::process::Child, String)> {
    // The four resident cases own independent running tunnels. Coordinate only
    // their preparation and retain a provider cooldown across test boundaries.
    static NEXT_START: tokio::sync::Mutex<Option<tokio::time::Instant>> =
        tokio::sync::Mutex::const_new(None);
    let mut next = NEXT_START.lock().await;
    prepare_with_retry(&mut next, |attempt| start_once(upstream, area, attempt)).await
}

async fn start_once(
    upstream: SocketAddr,
    area: &Path,
    attempt: usize,
) -> Result<(tokio::process::Child, String)> {
    let tool = std::env::var_os("NESTLINK_OFFLINE_RESIDENT_CLOUDFLARED")
        .ok_or_else(|| io::Error::other("the hosted pinned HTTPS fixture tool is required"))?;
    let log = area.join(format!("https-tunnel-attempt-{attempt}.log"));
    let output = std::fs::File::create(&log)?;
    let mut child = tokio::process::Command::new(tool)
        .args([
            "--no-autoupdate",
            "tunnel",
            "--url",
            &format!("http://{upstream}"),
            "--protocol",
            "http2",
            "--loglevel",
            "info",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::from(output.try_clone()?))
        .stderr(Stdio::from(output))
        .kill_on_drop(true)
        .spawn()?;
    let mut diagnostic = StartupDiagnostic {
        log: log.clone(),
        started: Instant::now(),
        stage: "tunnel_registration",
        origin: None,
        complete: false,
    };
    #[cfg(windows)]
    {
        let identity = nestlink_privileged::windows::local_port_gate::ProcessIdentity::read(
            child
                .id()
                .ok_or_else(|| io::Error::other("HTTPS fixture child PID missing"))?,
        )?;
        assert!(
            !identity.elevated && (0x2000..0x3000).contains(&identity.integrity),
            "HTTPS test tool must retain the real medium user token"
        );
    }
    let origin = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            if let Some(status) = child.try_wait()? {
                // try_wait reaps an exited child. Use only the pinned helper's
                // provisioning diagnostic before any origin or SDK exists.
                if !status.success() && reported_registration_limit(&log_tail(&log)?) {
                    return Err(RegistrationRateLimited.into());
                }
                return Err(io::Error::other(
                    "temporary HTTPS fixture tool stopped before publishing its origin",
                )
                .into());
            }
            let text = std::fs::read_to_string(&log)?;
            for word in text.split_whitespace() {
                if let Some(name) = word
                    .strip_prefix("https://")
                    .and_then(|value| value.strip_suffix(".trycloudflare.com"))
                    && !name.is_empty()
                    && name.len() <= 63
                    && name.bytes().all(|value| {
                        value.is_ascii_lowercase() || value.is_ascii_digit() || value == b'-'
                    })
                    && text.contains("Registered tunnel connection")
                {
                    return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(format!(
                        "https://{name}.trycloudflare.com"
                    ));
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .unwrap_or_else(|timeout| Err(timeout.into()));
    let origin = match origin {
        Ok(origin) => origin,
        Err(error) => {
            if child.try_wait()?.is_none() {
                child.kill().await?;
            }
            return Err(error);
        }
    };
    diagnostic.stage = "public_edge_reachability";
    diagnostic.origin = Some(origin.clone());
    // An AAAA record can arrive before an A record on a runner without IPv6
    // egress. Require one reachable edge on port 443, in either family. The
    // SDK then connects by the original hostname and verifies TLS and proof.
    let hostname = origin
        .strip_prefix("https://")
        .ok_or_else(|| io::Error::other("temporary HTTPS origin is not HTTPS"))?;
    // A freshly registered name may still be propagating when the first minute
    // expires. Keep its actual connection alive for a second available window,
    // without spending another registration or extending the total DNS budget.
    let windows = readiness_windows(attempt);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60 * windows as u64);
    let mut lookups = 0_u32;
    let mut last = None;
    loop {
        if child.try_wait()?.is_some() {
            return Err(io::Error::other(
                "temporary HTTPS fixture tool stopped before public edge readiness",
            )
            .into());
        }
        if tokio::time::Instant::now() >= deadline {
            child.kill().await.map_err(|error| {
                io::Error::other(format!("unready HTTPS fixture cleanup failed: {error}"))
            })?;
            return Err(EdgeReadinessTimeout {
                windows,
                observation: format!(
                    "queries={lookups} windows={windows} last_completed={}",
                    last.as_deref().unwrap_or("none")
                ),
            }
            .into());
        }
        lookups += 1;
        match tokio::time::timeout_at(deadline, tokio::net::lookup_host((hostname, 443))).await {
            Ok(Ok(addresses)) => {
                let addresses: Vec<_> = addresses.collect();
                let ipv4 = addresses.iter().any(SocketAddr::is_ipv4);
                let ipv6 = addresses.iter().any(SocketAddr::is_ipv6);
                let connect_until =
                    deadline.min(tokio::time::Instant::now() + Duration::from_secs(3));
                let probe = first_reachable_address(&addresses);
                match tokio::time::timeout_at(connect_until, probe).await {
                    Ok(Ok(address)) => {
                        let family = if address.is_ipv4() { "ipv4" } else { "ipv6" };
                        setup_diagnostic(format_args!(
                            "original_https_fixture_resolved queries={lookups} ipv4={ipv4} ipv6={ipv6} connected={family}"
                        ));
                        break;
                    }
                    Ok(Err(error)) => {
                        last = Some(format!("ipv4={ipv4} ipv6={ipv6} tcp={:?}", error.kind()));
                    }
                    Err(_) => last = Some(format!("ipv4={ipv4} ipv6={ipv6} tcp=timeout")),
                }
            }
            Ok(Err(error)) => {
                last = Some(format!(
                    "kind={:?} os={:?} error={error}",
                    error.kind(),
                    error.raw_os_error()
                ));
            }
            Err(_) => {}
        }
        let interval = Duration::from_secs(u64::from(lookups.min(5)));
        tokio::time::sleep_until(deadline.min(tokio::time::Instant::now() + interval)).await;
    }
    diagnostic.complete = true;
    setup_diagnostic(format_args!(
        "original_https_fixture_ready attempt={attempt} origin={origin}"
    ));
    Ok((child, origin))
}

pub(super) async fn login(
    origin: &str,
    deployment: &str,
    issuer: [u8; 32],
    account: &str,
    password: &nestlink_auth::Secret,
) -> Result<Sdk> {
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut sdk = loop {
        match Sdk::connect(
            origin,
            nestlink_sdk::DeploymentTrust {
                deployment_id: deployment.into(),
                permit_issuer: issuer,
            },
            false,
        )
        .await
        {
            Ok(sdk) => break sdk,
            Err(error)
                if Instant::now() < deadline
                    && match &error {
                        nestlink_sdk::SdkError::Transport(_) | nestlink_sdk::SdkError::Timeout => {
                            true
                        }
                        nestlink_sdk::SdkError::Api(status, _) => status.is_server_error(),
                        _ => false,
                    } =>
            {
                tokio::time::sleep(Duration::from_millis(250)).await
            }
            Err(error) => return Err(error.into()),
        }
    };
    sdk.login(
        account.into(),
        nestlink_auth::Secret::from_text(password.expose().into()),
        None,
    )
    .await?;
    Ok(sdk)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn dns_preparation_stops_at_three_attempts() -> Result {
        let mut attempts = Vec::new();
        let result = prepare_with_retry(&mut None, |attempt| {
            attempts.push(attempt);
            std::future::ready(Err::<(), _>(
                EdgeReadinessTimeout {
                    windows: readiness_windows(attempt),
                    observation: "not ready".into(),
                }
                .into(),
            ))
        })
        .await;
        assert_eq!(attempts, [1, 3]);
        let Err(error) = result else {
            return Err(io::Error::other("unready edge preparation returned success").into());
        };
        assert!(error.is::<EdgeReadinessTimeout>());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn dns_preparation_returns_only_the_ready_origin() -> Result {
        use std::net::{Ipv4Addr, Ipv6Addr};
        use tokio::net::{TcpListener, TcpSocket};

        let reserved = TcpSocket::new_v6()?;
        reserved.bind((Ipv6Addr::LOCALHOST, 0).into())?;
        let refused = reserved.local_addr()?;
        assert!(first_reachable_address(&[refused]).await.is_err());

        let v4 = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let v4_address = v4.local_addr()?;
        assert_eq!(
            first_reachable_address(&[refused, v4_address]).await?,
            v4_address
        );
        let v6 = TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).await?;
        let v6_address = v6.local_addr()?;
        assert_eq!(first_reachable_address(&[v6_address]).await?, v6_address);

        let mut attempts = Vec::new();
        let result = prepare_with_retry(&mut None, |attempt| {
            attempts.push(attempt);
            std::future::ready(if attempt == 3 {
                Ok("prepared origin")
            } else {
                Err(EdgeReadinessTimeout {
                    windows: readiness_windows(attempt),
                    observation: "not ready".into(),
                }
                .into())
            })
        })
        .await;
        assert_eq!(attempts, [1, 3]);
        assert_eq!(result?, "prepared origin");
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn provisioning_429_backs_off_and_preserves_cooldown_for_the_next_case() -> Result {
        const LIMIT: &[u8] =
            b"quick tunnel provisioning failed with status 429: [10000] Tunnelstore request failed";
        assert!(reported_registration_limit(LIMIT));
        assert!(reported_registration_limit(
            b"requesting tunnel\r\nquick tunnel provisioning failed with status 429\r\n"
        ));
        assert!(!reported_registration_limit(b"SDK returned status 429"));
        assert!(!reported_registration_limit(
            b"SDK: quick tunnel provisioning failed with status 429"
        ));
        assert!(!reported_registration_limit(
            b"quick tunnel provisioning failed with status 4290: unexpected"
        ));
        assert!(!reported_registration_limit(
            b"quick tunnel provisioning failed with status 429 unrelated text"
        ));
        assert!(!reported_registration_limit(
            b"quick tunnel provisioning failed with status 403: denied"
        ));
        let mut next = None;
        let mut starts = Vec::new();
        let result = prepare_with_retry(&mut next, |_| {
            starts.push(tokio::time::Instant::now());
            std::future::ready(Err::<(), _>(RegistrationRateLimited.into()))
        })
        .await;
        assert!(result.is_err_and(|e| e.is::<RegistrationRateLimited>()));
        assert_eq!(starts.len(), 3);
        for (i, pair) in starts.windows(2).enumerate() {
            assert!(pair[1] - pair[0] >= cooldown(i + 1));
        }
        let ready = prepare_with_retry(&mut next, |_| {
            std::future::ready(Ok(tokio::time::Instant::now()))
        })
        .await?;
        assert!(ready - starts[2] >= cooldown(3));
        let mut mixed = Vec::new();
        let result = prepare_with_retry(&mut None, |attempt| {
            mixed.push(attempt);
            std::future::ready::<Result<()>>(if attempt == 1 {
                Err(RegistrationRateLimited.into())
            } else {
                Err(EdgeReadinessTimeout {
                    windows: readiness_windows(attempt),
                    observation: "not ready".into(),
                }
                .into())
            })
        })
        .await;
        assert!(result.is_err_and(|e| e.is::<EdgeReadinessTimeout>()));
        assert_eq!(mixed, [1, 2]);
        Ok(())
    }

    #[tokio::test]
    async fn registration_io_and_sdk_failures_are_never_retried() -> Result {
        let errors: Vec<Box<dyn std::error::Error + Send + Sync>> = vec![
            io::Error::new(io::ErrorKind::TimedOut, "registration timed out").into(),
            io::Error::other("fixture cleanup failed").into(),
            nestlink_sdk::SdkError::Timeout.into(),
        ];
        for error in errors {
            let expected = error.to_string();
            let mut error = Some(error);
            let mut attempts = Vec::new();
            let result = prepare_with_retry(&mut None, |attempt| {
                attempts.push(attempt);
                std::future::ready(Err::<(), _>(match error.take() {
                    Some(error) => error,
                    None => io::Error::other("unexpected setup retry").into(),
                }))
            })
            .await;
            assert_eq!(attempts, [1]);
            let Err(error) = result else {
                return Err(io::Error::other("failed preparation returned success").into());
            };
            assert_eq!(error.to_string(), expected);
        }
        Ok(())
    }
}
