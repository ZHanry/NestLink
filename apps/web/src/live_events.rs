use super::{Api, Screen, Section};
use leptos::prelude::*;

#[derive(Clone, Copy)]
pub(super) struct LiveSignals {
    pub(super) connected: RwSignal<bool>,
    pub(super) approval: RwSignal<u64>,
    pub(super) refresh: RwSignal<u64>,
}

impl LiveSignals {
    pub(super) fn new() -> Self {
        Self {
            connected: RwSignal::new(false),
            approval: RwSignal::new(0),
            refresh: RwSignal::new(0),
        }
    }

    pub(super) fn observe(
        self,
        api: Api,
        session: RwSignal<u64>,
        screen: RwSignal<Screen>,
        section: RwSignal<Section>,
    ) {
        #[cfg(not(target_arch = "wasm32"))]
        let _ = (self, api, session, screen, section);
        #[cfg(target_arch = "wasm32")]
        Effect::new(move |_| {
            use futures_util::future::{Either, select};
            use gloo_timers::future::TimeoutFuture;
            use leptos::task::spawn_local;

            let revision = session.get();
            self.connected.set(false);
            if screen.get() != Screen::Workspace {
                return;
            }
            let Some(sdk) = api.get_value() else {
                return;
            };
            spawn_local(async move {
                let current = || {
                    session.try_get_untracked() == Some(revision)
                        && screen.try_get_untracked() == Some(Screen::Workspace)
                };
                let mut retry = 0;
                let mut waited = 0;
                while current() {
                    let connection = sdk.lock().await.open_events();
                    if !current() {
                        break;
                    }
                    if let Ok(mut connection) = connection {
                        while current() {
                            let message =
                                select(Box::pin(connection.next()), TimeoutFuture::new(1000)).await;
                            if !current() {
                                return;
                            }
                            match message {
                                Either::Left((Some(event), _)) => {
                                    waited = 0;
                                    let active = section.get_untracked();
                                    let devices =
                                        matches!(active, Section::Desktop | Section::Hosts);
                                    let requests = active == Section::Requests;
                                    let refresh = match event.kind.as_str() {
                                        "ready" => {
                                            self.connected.set(true);
                                            self.approval.update(|count| *count += 1);
                                            retry = 0;
                                            devices || requests
                                        }
                                        "device_presence" | "device_registered"
                                        | "device_revoked" | "device_thumbnail" => devices,
                                        "approval_requested" | "approval_changed"
                                        | "remote_revoked" | "policy_revoked" => {
                                            self.approval.update(|count| *count += 1);
                                            requests
                                        }
                                        _ => false,
                                    };
                                    if refresh {
                                        self.refresh.update(|count| *count += 1);
                                    }
                                }
                                Either::Left((None, _)) => break,
                                Either::Right(_) => {
                                    waited += 1;
                                    let limit = if self.connected.get_untracked() {
                                        15
                                    } else {
                                        5
                                    };
                                    if waited >= limit {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    if !current() {
                        break;
                    }
                    self.connected.set(false);
                    waited = 0;
                    retry += 1;
                    for _ in 0..retry.min(5) {
                        TimeoutFuture::new(1000).await;
                        if !current() {
                            return;
                        }
                    }
                    if matches!(
                        section.get_untracked(),
                        Section::Desktop | Section::Hosts | Section::Requests
                    ) {
                        self.refresh.update(|count| *count += 1);
                    }
                }
            });
        });
    }
}
