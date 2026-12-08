use nestlink_sdk::{DeviceIdentity, Sdk};
use std::time::Duration;
use tokio::{task::JoinSet, time::Instant};

#[derive(Default)]
pub(crate) struct PresenceReporter {
    task: JoinSet<()>,
    next: Option<Instant>,
}

impl PresenceReporter {
    pub(crate) fn update(&mut self, sdk: &Sdk, identity: &DeviceIdentity) {
        let _ = self.task.try_join_next();
        let now = Instant::now();
        if self.next.is_some_and(|next| now < next) || !self.task.is_empty() {
            return;
        }
        self.next = Some(now + Duration::from_secs(5));
        if let Ok(report) = sdk.device_presence_request(identity) {
            self.task.spawn(async move {
                let _ = tokio::time::timeout(Duration::from_secs(2), report).await;
            });
        }
    }
}
