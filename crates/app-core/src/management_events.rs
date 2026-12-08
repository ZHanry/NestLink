use crate::ManagementUpdates;
use nestlink_sdk::Sdk;
use std::time::Duration;
use tokio::{sync::watch, task::JoinSet, time::Instant};

pub(crate) struct LiveManagement {
    task: JoinSet<()>,
    sender: watch::Sender<ManagementUpdates>,
    next: Instant,
}

impl Default for LiveManagement {
    fn default() -> Self {
        let (sender, _) = watch::channel(ManagementUpdates::default());
        Self {
            task: JoinSet::new(),
            sender,
            next: Instant::now(),
        }
    }
}

impl LiveManagement {
    pub(crate) fn read(&self) -> ManagementUpdates {
        *self.sender.borrow()
    }

    pub(crate) fn update(&mut self, sdk: &Sdk) {
        if self.task.try_join_next().is_some() {
            self.sender.send_modify(|view| view.connected = false);
        }
        let now = Instant::now();
        if now < self.next || !self.task.is_empty() {
            return;
        }
        self.next = now + Duration::from_secs(3);
        let Ok(connect) = sdk.open_events() else {
            return;
        };
        let sender = self.sender.clone();
        self.task.spawn(async move {
            let Ok(mut connection) = connect.await else {
                return;
            };
            while let Some(event) = connection.next().await {
                sender.send_if_modified(|view| {
                    match event.kind.as_str() {
                        "ready" => {
                            view.connected = true;
                            view.devices_changed = view.devices_changed.saturating_add(1);
                            view.requests_changed = view.requests_changed.saturating_add(1);
                        }
                        "device_presence" | "device_registered" | "device_revoked"
                        | "device_thumbnail" => {
                            view.devices_changed = view.devices_changed.saturating_add(1);
                        }
                        "approval_requested" | "approval_changed" | "remote_revoked"
                        | "policy_revoked" => {
                            view.requests_changed = view.requests_changed.saturating_add(1);
                        }
                        _ => return false,
                    }
                    true
                });
            }
            sender.send_modify(|view| view.connected = false);
        });
    }
}
