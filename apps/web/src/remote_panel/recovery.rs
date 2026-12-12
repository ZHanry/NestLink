//! Controller lifecycle. A sleeping phone is not a keep-alive service. Leave
//! short interruptions to WebRTC, then revalidate before creating a new run.
use super::*;
use crate::wake::{self, Intent, Plan};
use nestlink_sdk::Sdk;

const ANDROID_SLOT: &str = "nestlink.android.wake.v1";
const GRACE_MS: u64 = 15_000;
const PROBE_MS: u64 = 4_000;

fn now() -> u64 {
    js_sys::Date::now() as u64
}
fn online() -> bool {
    window().navigator().on_line()
}
pub(crate) fn foreground() -> bool {
    !document().hidden()
        && !document()
            .document_element()
            .is_some_and(|root| root.has_attribute("data-nestlink-paused"))
}
pub(super) fn activity_id() -> Option<String> {
    let hash = window().location().hash().ok()?;
    let id = hash.strip_prefix("#nl-activity=")?;
    nestlink_protocol::valid_id(id).then(|| id.into())
}
fn store() -> Option<web_sys::Storage> {
    window().local_storage().ok().flatten()
}
fn remembered() -> bool {
    let Some(session) = window()
        .session_storage()
        .ok()
        .flatten()
        .and_then(|tab| tab.get_item("nestlink.management-session").ok().flatten())
    else {
        return false;
    };
    store()
        .and_then(|s| s.get_item("nestlink.remembered-session").ok().flatten())
        .as_ref()
        == Some(&session)
}
fn persist(intent: &Intent) {
    if let (Some(id), Some(storage)) = (activity_id(), store())
        && remembered()
        && let Ok(value) = serde_json::to_string(&(id, intent))
    {
        let _ = storage.set_item(ANDROID_SLOT, &value);
    }
}
fn saved() -> Option<Intent> {
    let activity = activity_id()?;
    let storage = store()?;
    let raw = storage.get_item(ANDROID_SLOT).ok()??;
    if raw.len() > 2048 {
        return None;
    }
    let (id, intent): (String, Intent) = serde_json::from_str(&raw).ok()?;
    (id == activity).then_some(intent)
}
pub(crate) fn forget() {
    if saved().is_some()
        && let Some(storage) = store()
    {
        let _ = storage.remove_item(ANDROID_SLOT);
    }
}
pub(crate) fn restoring() -> bool {
    remembered() && saved().is_some_and(|intent| intent.fresh(now()))
}

pub(super) fn identity(sdk: &Sdk) -> Option<[u8; 32]> {
    let user = sdk.principal()?;
    Some(wake::binding(
        &sdk.health().deployment_id,
        &user.account_id,
        &user.session_id,
    ))
}

pub(super) async fn refresh_if_due(sdk: &mut Sdk) -> Result<(), nestlink_sdk::SdkError> {
    if sdk
        .principal()
        .is_some_and(|user| user.access_expires <= now() / 1000 + 60)
    {
        sdk.refresh().await?;
    }
    Ok(())
}

enum Check {
    Wait,
    Stop,
    Ready(String),
}
async fn check(sdk: &SdkHandle, intent: &Intent) -> Check {
    let mut client = sdk.lock().await;
    if !identity(&client).is_some_and(|current| intent.valid(now(), current)) {
        return Check::Stop;
    }
    let rows = match refresh_if_due(&mut client).await {
        Ok(()) => client.devices().await,
        Err(error) => Err(error),
    };
    let rows = match rows {
        Ok(rows) => rows,
        Err(error) if wake::transient(error.diagnostic_failure()) => return Check::Wait,
        Err(_) => return Check::Stop,
    };
    // This API only lists the authenticated account's devices. Never use a
    // name/code lookup, a cached roster, or fall back from trust to approval.
    if !rows.iter().any(|row| {
        row.device.id == intent.controller && !row.revoked && row.device.platform == "web"
    }) {
        return Check::Stop;
    }
    match rows.into_iter().find(|row| row.device.id == intent.device) {
        Some(row) if !row.revoked && row.device.capabilities.iter().any(|cap| cap == "host") => {
            if row.online {
                Check::Ready(row.device.name)
            } else {
                Check::Wait
            }
        }
        _ => Check::Stop,
    }
}

#[derive(Clone, Copy)]
pub(super) struct Recovery {
    plan: StoredValue<Option<Plan>>,
    epoch: StoredValue<u64>,
    pub pending: RwSignal<bool>,
    probe: StoredValue<Option<u64>>,
    checking: StoredValue<bool>,
    pub cold: StoredValue<Option<Intent>>,
}

impl Recovery {
    pub fn new() -> Self {
        Self {
            plan: StoredValue::new(None),
            epoch: StoredValue::new(0),
            pending: RwSignal::new(false),
            probe: StoredValue::new(None),
            checking: StoredValue::new(false),
            cold: StoredValue::new(None),
        }
    }
    pub fn clear(self) {
        self.epoch.try_update_value(|n| *n = n.wrapping_add(1));
        let _ = self.plan.try_set_value(None);
        let _ = self.probe.try_set_value(None);
        let _ = self.cold.try_set_value(None);
        let _ = self.checking.try_set_value(false);
        let _ = self.pending.try_set(false);
        forget();
    }
    fn schedule(self, intent: Intent) {
        self.plan.set_value(Some(Plan::new(intent)));
        self.pending.set(true);
    }
    pub fn suspend(self, run: &RemoteRun) {
        if !run.presented.get() || run.cancelled.get() {
            return;
        }
        if !self.pending.get_untracked()
            && let Some(mut intent) = run.grant.borrow().clone()
            && let Some(key) = run.resume_key.borrow().as_ref()
            && intent.suspend(now(), activity_id().as_deref(), key)
        {
            self.schedule(intent);
        }
    }
    pub fn ended(self, run: &RemoteRun, failed: bool) {
        if !self.pending.get_untracked() || !failed || run.cancelled.get() {
            return;
        }
        let failure = run.first_failure();
        // A suspended peer may time out before its first JS callback runs.
        // A rejection from a fresh attempt, however, is always terminal.
        let replacement = self
            .plan
            .with_value(|plan| plan.as_ref().is_some_and(Plan::attempting));
        // Never keep sending a host interactive prompts. Creation may have
        // committed even when its HTTP response timed out.
        if (replacement
            && run.request_created.get()
            && run.original.options.access_method == "local_approval")
            || (!failure.is_some_and(wake::transient)
                && (replacement
                    || !matches!(
                        failure,
                        None | Some(
                            ConnectionFailure::AuthorizationExpired
                                | ConnectionFailure::Unclassified
                                | ConnectionFailure::Cancelled
                        )
                    )))
        {
            self.clear();
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct Monitor {
    pub api: Api,
    pub owner: StoredValue<Option<Rc<RemoteRun>>, LocalStorage>,
    pub active: RwSignal<bool>,
    pub generation: RwSignal<u64>,
    pub target: RwSignal<Option<RemoteTarget>>,
    pub pending_cleanup: RwSignal<usize>,
    pub status: RwSignal<String>,
    pub problem: RwSignal<String>,
    pub playback_blocked: RwSignal<bool>,
    pub resume: UnsyncCallback<(Intent, RemoteTarget)>,
}

impl Monitor {
    pub fn install(self, wake: Recovery, scope: Memo<Option<String>>) {
        let initial = StoredValue::new(true);
        Effect::new(move |_| {
            let Some(_) = scope.get() else {
                if !initial.get_value() {
                    wake.clear();
                }
                return;
            };
            if !initial.get_value() {
                return;
            }
            initial.set_value(false);
            if self.target.with_untracked(Option::is_none)
                && remembered()
                && let Some(intent) = saved()
                && intent.fresh(now())
            {
                wake.schedule(intent);
            } else {
                forget();
            }
        });
        let handler = Closure::<dyn FnMut(Event)>::new(move |event: Event| {
            let leaving = matches!(event.type_().as_str(), "pagehide" | "freeze");
            if leaving || !foreground() || !online() {
                wake.probe.set_value(None);
                if let Some(run) = self.owner.get_value() {
                    wake.suspend(&run);
                    if wake.pending.get_untracked() && (leaving || !foreground()) {
                        // WebView may freeze its JS clock immediately. End the old
                        // run on actual Android pause; never depend on a timer to
                        // release it hours later or on stale lease callbacks.
                        if let Some(plan) = wake.plan.get_value() {
                            persist(&plan.intent);
                        }
                        let paused = document()
                            .document_element()
                            .is_some_and(|root| root.has_attribute("data-nestlink-paused"));
                        if leaving || (paused && activity_id().is_some()) {
                            run.cancel();
                        }
                    }
                }
            } else if wake.pending.get_untracked() {
                self.tick(wake);
            }
        });
        let doc: EventTarget = document().into();
        let win: EventTarget = window().into();
        let listeners = [
            (doc.clone(), "visibilitychange"),
            (doc.clone(), "freeze"),
            (doc, "resume"),
            (win.clone(), "pageshow"),
            (win.clone(), "pagehide"),
            (win.clone(), "offline"),
            (win.clone(), "online"),
            (win, "nestlink-visibility"),
        ];
        for (target, event) in &listeners {
            let _ =
                target.add_event_listener_with_callback(event, handler.as_ref().unchecked_ref());
        }
        let keeper = StoredValue::new_local((listeners, handler));
        on_cleanup(move || {
            let _ = keeper.try_with_value(|(listeners, handler)| {
                for (target, event) in listeners {
                    let _ = target.remove_event_listener_with_callback(
                        event,
                        handler.as_ref().unchecked_ref(),
                    );
                }
            });
        });
        let timer = StoredValue::new_local(None::<Interval>);
        Effect::new(move |_| {
            timer.set_value(
                wake.pending
                    .get()
                    .then(|| Interval::new(500, move || self.tick(wake))),
            );
        });
    }
    fn stop(self, wake: Recovery) {
        wake.clear();
        self.status.set(
            t(
                "自动恢复已停止。请检查设备和登录状态。",
                "Automatic reconnect stopped. Check the device and sign-in status.",
            )
            .into(),
        );
    }
    fn tick(self, wake: Recovery) {
        let Some(mut plan) = wake.plan.get_value() else {
            return;
        };
        let time = now();
        if !plan.intent.fresh(time) {
            self.stop(wake);
            return;
        }
        if self.active.get_untracked() {
            let Some(run) = self.owner.get_value() else {
                return;
            };
            if run.cancelled.get() || !run.presented.get() {
                return;
            }
            if activity_id().is_some() && time.saturating_sub(plan.intent.suspended) >= GRACE_MS {
                run.cancel();
                return;
            }
            if !foreground() || !online() {
                return;
            }
            let probe = wake.probe.get_value().unwrap_or_else(|| {
                wake.probe.set_value(Some(time));
                run.request_playback(self.playback_blocked);
                time
            });
            if run.verified.get() >= probe && run.frame_time.get() >= probe && run.check().is_ok() {
                wake.clear();
            } else if time.saturating_sub(probe) >= PROBE_MS || run.check().is_err() {
                run.cancel();
            }
            return;
        }
        if wake.checking.get_value() || wake.cold.with_value(Option::is_some) {
            return;
        }
        if plan.exhausted() {
            self.stop(wake);
            return;
        }
        if !plan.claim(time, foreground(), online()) {
            return;
        }
        let Some(sdk) = self.api.get_value() else {
            self.stop(wake);
            return;
        };
        wake.plan.set_value(Some(plan.clone()));
        let epoch = wake.epoch.get_value();
        let generation = self.generation.get_untracked();
        wake.checking.set_value(true);
        let current = move || {
            wake.epoch.try_get_value() == Some(epoch)
                && self.generation.try_get_untracked() == Some(generation)
        };
        self.status.set(
            t(
                "正在重新验证设备并恢复远程桌面…",
                "Verifying devices and resuming desktop…",
            )
            .into(),
        );
        spawn_local(async move {
            let result = check(&sdk, &plan.intent).await;
            if !current() {
                return;
            }
            if matches!(result, Check::Ready(_))
                && let Some(run) = self.owner.get_value()
                && run.has_pending_cleanup()
            {
                if run.has_pending_files()
                    || run
                        .clipboard
                        .borrow()
                        .as_ref()
                        .is_some_and(BrowserClipboard::has_unsettled_operation)
                {
                    self.stop(wake);
                    return;
                }
                let errors = run.cleanup().await;
                release_clean_run(&run);
                if !current() {
                    return;
                }
                self.pending_cleanup.set(retained_count());
                if !errors.is_empty() {
                    wake.checking.set_value(false);
                    return;
                }
                self.owner.set_value(None);
            }
            wake.checking.set_value(false);
            if matches!(result, Check::Stop) {
                self.stop(wake);
                return;
            }
            if !foreground() || !online() || !plan.intent.fresh(now()) {
                return;
            }
            match result {
                Check::Wait => self
                    .status
                    .set(t("等待设备上线…", "Waiting for the device…").into()),
                Check::Stop => self.stop(wake),
                Check::Ready(name) => {
                    if retained_count() != 0 || self.active.get_untracked() {
                        self.stop(wake);
                        return;
                    }
                    let host = plan.intent.target(name);
                    self.problem.set(String::new());
                    if let Some(selected) = self.target.get_untracked() {
                        if selected.destination != host.destination {
                            self.stop(wake);
                            return;
                        }
                        self.resume.run((plan.intent, host));
                    } else {
                        wake.cold.set_value(Some(plan.intent));
                        self.target.set(Some(host));
                    }
                }
            }
        });
    }
}
