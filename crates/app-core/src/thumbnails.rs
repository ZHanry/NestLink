use crate::Snapshot;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use nestlink_sdk::{DeviceIdentity, Sdk, SdkError};
use std::{
    io,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{task::JoinHandle, time::Instant};
use zeroize::Zeroizing;

const INTERVAL: Duration = Duration::from_secs(300);
const RETRY: Duration = Duration::from_secs(10);

pub(crate) fn preference(directory: &Path, snapshot: &Snapshot) -> Option<PathBuf> {
    let server = snapshot.server.as_ref()?;
    let principal = snapshot.principal.as_ref()?;
    let device = snapshot.installation.as_ref()?;
    let scope = serde_json::to_vec(&(
        &server.origin,
        &server.deployment_id,
        &server.approved_issuer,
        &principal.account_id,
        &device.device_id,
    ))
    .ok()?;
    let digest = URL_SAFE_NO_PAD.encode(nestlink_identity::digest(&scope));
    Some(directory.join(format!("share-device-thumbnail-{digest}.json")))
}

pub(crate) fn read(preference: &Path) -> bool {
    nestlink_platform_security::read_private(preference, 8)
        .is_ok_and(|bytes| bytes.as_slice() == b"true")
}

pub(crate) fn save(preference: &Path, enabled: bool) -> io::Result<()> {
    nestlink_platform_security::replace_private_metadata(
        preference,
        if enabled { b"true" } else { b"false" },
    )?;
    Ok(())
}

type Capture = io::Result<(u64, Zeroizing<Vec<u8>>)>;

pub(crate) struct Reporter {
    pub(crate) preference: Option<PathBuf>,
    pub(crate) enabled: bool,
    clear: bool,
    next: Instant,
    cancelled: Arc<AtomicBool>,
    capture: Option<JoinHandle<Capture>>,
    upload: Option<JoinHandle<Result<(), SdkError>>>,
    last_observation: u64,
}

impl Default for Reporter {
    fn default() -> Self {
        Self {
            enabled: false,
            preference: None,
            clear: false,
            next: Instant::now(),
            cancelled: Arc::new(AtomicBool::new(false)),
            capture: None,
            upload: None,
            last_observation: 0,
        }
    }
}

impl Reporter {
    // Only touch the private policy file when we could start or publish a capture.
    pub(crate) fn needs_screen_check(&self) -> bool {
        self.enabled
            && (Instant::now() >= self.next
                || self.capture.as_ref().is_some_and(JoinHandle::is_finished))
    }
    pub(crate) fn set(&mut self, enabled: bool) {
        self.stop_jobs();
        self.cancelled = Arc::new(AtomicBool::new(false));
        self.enabled = enabled;
        self.clear = !enabled;
        self.next = Instant::now();
    }

    pub(crate) async fn tick(&mut self, sdk: &Sdk, identity: &DeviceIdentity, registered: bool) {
        let now = Instant::now();
        if let Some(upload) = self.upload.as_ref() {
            if !upload.is_finished() {
                return;
            }
            if let Some(upload) = self.upload.take() {
                let sent = upload.await.is_ok_and(|result| result.is_ok());
                if sent && self.clear {
                    self.clear = false;
                }
                self.next = now + if sent { INTERVAL } else { RETRY };
            }
        }
        if self.clear {
            if now >= self.next
                && let Some(observed_at) = wall_millis()
            {
                let observed_at = observed_at.max(self.last_observation.saturating_add(1));
                self.send(sdk, identity, observed_at, None);
            }
            return;
        }
        if !self.enabled || !registered {
            return;
        }
        if let Some(capture) = self.capture.as_ref() {
            if !capture.is_finished() {
                return;
            }
            if let Some(capture) = self.capture.take() {
                if let Ok(Ok((observed_at, jpeg))) = capture.await
                    && nestlink_platform_session::WindowsSessionSnapshot::current().is_ok()
                {
                    self.send(sdk, identity, observed_at, Some(&jpeg));
                } else {
                    self.next = now + RETRY;
                }
            }
        } else if now >= self.next {
            let cancelled = self.cancelled.clone();
            self.capture = Some(tokio::task::spawn_blocking(move || {
                let observed_at =
                    wall_millis().ok_or_else(|| io::Error::other("clock unavailable"))?;
                nestlink_platform_capture::capture_device_thumbnail(&cancelled)
                    .map(|jpeg| (observed_at, jpeg))
            }));
        }
    }

    fn send(
        &mut self,
        sdk: &Sdk,
        identity: &DeviceIdentity,
        observed_at: u64,
        jpeg: Option<&[u8]>,
    ) {
        self.next = Instant::now() + RETRY;
        if let Ok(request) = sdk.update_device_thumbnail(identity, observed_at, jpeg) {
            self.last_observation = observed_at;
            self.upload = Some(tokio::spawn(async move {
                tokio::time::timeout(Duration::from_secs(4), request)
                    .await
                    .map_err(|_| SdkError::Timeout)?
            }));
        }
    }

    fn stop_jobs(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        if let Some(capture) = self.capture.take() {
            capture.abort();
        }
        if let Some(upload) = self.upload.take() {
            upload.abort();
        }
    }
}

impl Drop for Reporter {
    fn drop(&mut self) {
        self.stop_jobs();
    }
}

fn wall_millis() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()?
        .as_millis()
        .try_into()
        .ok()
}
