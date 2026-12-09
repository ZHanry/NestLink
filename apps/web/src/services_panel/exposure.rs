//! Explicit service exposure and consumer rights retain the original quota.
use super::*;
use nestlink_protocol::services::private::*;
use nestlink_protocol::spaces::{SpaceDetails, SpaceView};

enum Action {
    Read,
    Save,
    Allow,
    Revoke(String),
}
enum Request {
    Read,
    Save(ServiceExposureUpdate),
    Allow(PrivateServiceAclUpdate),
    Revoke(String, u64),
}

fn mode(value: &str) -> Option<ServiceAccessMode> {
    Some(match value {
        "private" => ServiceAccessMode::Private,
        "public" => ServiceAccessMode::Public,
        "both" => ServiceAccessMode::Both,
        _ => return None,
    })
}
fn mode_name(value: ServiceAccessMode) -> &'static str {
    match value {
        ServiceAccessMode::Private => "private",
        ServiceAccessMode::Public => "public",
        ServiceAccessMode::Both => "both",
    }
}
fn subject_key(subject: &PrivateServiceSubject) -> String {
    match subject {
        PrivateServiceSubject::Account { account_id } => format!("account:{account_id}"),
        PrivateServiceSubject::Installation { installation_id } => {
            format!("device:{installation_id}")
        }
    }
}

#[derive(Clone)]
struct Recipient {
    subject: PrivateServiceSubject,
    name: String,
}

fn recipients(directory: SpaceDetails) -> Vec<Recipient> {
    let accounts = directory
        .members
        .into_iter()
        .filter(|row| row.active)
        .map(|row| Recipient {
            subject: PrivateServiceSubject::Account {
                account_id: row.account_id,
            },
            name: row.name,
        });
    let devices = directory
        .devices
        .into_iter()
        .filter(|row| row.active)
        .map(|row| Recipient {
            subject: PrivateServiceSubject::Installation {
                installation_id: row.installation_id,
            },
            name: row.name,
        });
    let mut rows: Vec<_> = accounts
        .chain(devices)
        .filter(|row| !row.name.trim().is_empty() && !nestlink_protocol::valid_id(row.name.trim()))
        .collect();
    rows.sort_by_key(|row| row.name.to_lowercase());
    rows
}

fn subject_kind(subject: &PrivateServiceSubject) -> &'static str {
    match subject {
        PrivateServiceSubject::Account { .. } => t("账号", "Account"),
        PrivateServiceSubject::Installation { .. } => t("设备", "Device"),
    }
}

fn now_unix_ms() -> Option<u64> {
    #[cfg(target_arch = "wasm32")]
    {
        let now = js_sys::Date::now();
        (now.is_finite() && now >= 0.0 && now <= i64::MAX as f64).then_some(now as u64)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()?
                .as_millis(),
        )
        .ok()
    }
}

fn expiry_label(expires_at_unix_ms: u64) -> String {
    #[cfg(target_arch = "wasm32")]
    {
        js_sys::Date::new(&wasm_bindgen::JsValue::from_f64(expires_at_unix_ms as f64))
            .to_locale_string(t("zh-CN", "en"), &js_sys::Object::new())
            .as_string()
            .unwrap_or_default()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        format!("{expires_at_unix_ms} ms (Unix)")
    }
}

#[component]
pub(super) fn ServiceExposurePanel(
    api: Api,
    page: RwSignal<Option<ServicePage>>,
    selected: RwSignal<String>,
    session_revision: RwSignal<u64>,
    auth_failure: Callback<SdkHandle>,
) -> impl IntoView {
    let policy = RwSignal::new(None::<PrivateServicePolicyView>);
    let loaded = RwSignal::new(false);
    let space = RwSignal::new(String::new());
    let spaces = RwSignal::new(Vec::<SpaceView>::new());
    let directory = RwSignal::new(Vec::<Recipient>::new());
    let exposure_mode = RwSignal::new("public".to_owned());
    let private_quota = RwSignal::new("0".to_owned());
    let public_quota = RwSignal::new(String::new());
    let recipient_key = RwSignal::new(String::new());
    let search = RwSignal::new(String::new());
    let hours = RwSignal::new("1".to_owned());
    let busy = RwSignal::new(false);
    let problem = RwSignal::new(String::new());
    let message = RwSignal::new(String::new());
    let generation = RwSignal::new(0_u64);
    let alive = Arc::new(AtomicBool::new(true));
    let cleanup = alive.clone();
    on_cleanup(move || cleanup.store(false, Ordering::Release));
    let approved = Memo::new(move |_| {
        let id = selected.get();
        page.with(|page| {
            page.as_ref()
                .and_then(|page| {
                    page.services.iter().find(|service| {
                        service.id == id
                            && service.approval == ServiceApprovalState::ApprovedTarget
                            && service.target_sha256.is_some()
                    })
                })
                .map(|service| service.revision)
        })
    });
    let public_available = move || {
        let id = selected.get();
        page.with(|page| {
            page.as_ref().is_some_and(|page| {
                page.services
                    .iter()
                    .any(|service| service.id == id && !service.definition.edge_node_id.is_empty())
            })
        })
    };
    let grant_scope = move || {
        policy.with(|policy| {
            policy.as_ref().is_some_and(|policy| {
                policy.exposure.mode.private_enabled()
                    && approved.get() == Some(policy.exposure.service_revision)
                    && space.with(|space| *space == policy.exposure.space_id)
                    && exposure_mode.with(|mode| mode == mode_name(policy.exposure.mode))
            })
        })
    };
    let draft_quotas = move || {
        let mode = exposure_mode.with(|value| mode(value))?;
        let private = if mode.private_enabled() {
            private_quota.with(|field| traffic_bytes(field, MIB).filter(|amount| *amount > 0))?
        } else {
            0
        };
        let public = if mode.public_enabled() {
            public_quota.with(|field| traffic_bytes(field, MIB).filter(|amount| *amount > 0))?
        } else {
            0
        };
        Some((mode, private, public))
    };
    let unchanged = move || {
        policy.with(|value| {
            value.as_ref().is_some_and(|policy| {
                let saved = &policy.exposure;
                approved.get() == Some(saved.service_revision)
                    && space.with(|id| *id == saved.space_id)
                    && draft_quotas()
                        == Some((
                            saved.mode,
                            saved.private_maximum_bytes,
                            saved.public_maximum_bytes,
                        ))
            })
        })
    };
    let request = Callback::new(move |action: Action| {
        if busy.get_untracked() {
            return;
        }
        let id = selected.get_untracked();
        let service = page
            .get_untracked()
            .and_then(|p| p.services.into_iter().find(|s| s.id == id));
        let Some(service) = service.filter(|s| {
            s.approval == ServiceApprovalState::ApprovedTarget && s.target_sha256.is_some()
        }) else {
            problem.set(
                t(
                    "请选择已由主机批准目标的服务。",
                    "Select a service whose target the host has approved.",
                )
                .into(),
            );
            return;
        };
        let snapshot = policy.get_untracked();
        let invalid = || {
            t(
                "请检查所选的空间、访问方式、额度或接收方。",
                "Check the selected space, access mode, quotas, or recipient.",
            )
            .to_owned()
        };
        let command: Option<Request> = match action {
            Action::Read => Some(Request::Read),
            Action::Save if loaded.get_untracked() => (|| {
                let (mode, private_maximum_bytes, public_maximum_bytes) = untrack(draft_quotas)?;
                let space_id = space.get_untracked();
                if untrack(unchanged)
                    || !spaces.with_untracked(|spaces| {
                        spaces.iter().any(|item| item.space_id == space_id)
                    })
                    || private_maximum_bytes.checked_add(public_maximum_bytes)?
                        > service.definition.limits.maximum_bytes
                    || (mode.public_enabled() && service.definition.edge_node_id.is_empty())
                {
                    return None;
                }
                Some(Request::Save(ServiceExposureUpdate {
                    expected_revision: snapshot.as_ref().map_or(0, |p| p.exposure.revision),
                    expected_service_revision: service.revision,
                    space_id,
                    mode,
                    private_maximum_bytes,
                    public_maximum_bytes,
                }))
            })(),
            Action::Allow => (|| {
                let current = snapshot.as_ref().filter(|p| {
                    p.exposure.mode.private_enabled()
                        && p.exposure.service_revision == service.revision
                })?;
                if space.get_untracked() != current.exposure.space_id
                    || exposure_mode.get_untracked() != mode_name(current.exposure.mode)
                {
                    return None;
                }
                let key = recipient_key.get_untracked();
                let subject = directory.with_untracked(|rows| {
                    rows.iter()
                        .find(|row| subject_key(&row.subject) == key)
                        .map(|row| row.subject.clone())
                })?;
                let duration = hours
                    .get_untracked()
                    .parse::<u64>()
                    .ok()
                    .filter(|hours| matches!(hours, 1 | 24 | 168))?;
                let now = now_unix_ms()?;
                if current.rules.iter().any(|rule| {
                    !rule.revoked && rule.subject == subject && rule.expires_at_unix_ms > now
                }) {
                    return None;
                }
                Some(Request::Allow(PrivateServiceAclUpdate {
                    expected_exposure_revision: current.exposure.revision,
                    subject,
                    expires_at_unix_ms: now.checked_add(duration.checked_mul(3_600_000)?)?,
                }))
            })(),
            Action::Revoke(rule) => snapshot
                .as_ref()
                .filter(|p| p.rules.iter().any(|r| r.rule_id == rule && !r.revoked))
                .map(|p| Request::Revoke(rule, p.exposure.revision)),
            _ => None,
        };
        let Some(command) = command else {
            problem.set(invalid());
            return;
        };
        let Some(sdk) = api.get_value() else {
            return;
        };
        let session = session_revision.get_untracked();
        let operation = generation.get_untracked();
        let service_revision = service.revision;
        let alive = alive.clone();
        let mutation = !matches!(command, Request::Read);
        let update_draft = matches!(command, Request::Read | Request::Save(_));
        busy.set(true);
        problem.set(String::new());
        message.set(String::new());
        spawn_local(async move {
            let current = || {
                alive.load(Ordering::Acquire)
                    && session_revision.try_get_untracked() == Some(session)
                    && generation.try_get_untracked() == Some(operation)
                    && selected.try_get_untracked().as_deref() == Some(id.as_str())
                    && approved.try_get_untracked().flatten() == Some(service_revision)
            };
            let result: Result<Option<PrivateServicePolicyView>, SdkError> = async {
                let sdk = sdk.lock().await;
                if !current() {
                    return Err(SdkError::Invalid);
                }
                match command {
                    Request::Read => match sdk.service_exposure(&id).await? {
                        None => Ok(None),
                        Some(_) => sdk.private_service_policy(&id).await.map(Some),
                    },
                    Request::Save(update) => {
                        sdk.set_service_exposure(&id, update).await?;
                        sdk.private_service_policy(&id).await.map(Some)
                    }
                    Request::Allow(update) => {
                        sdk.grant_private_service(&id, update).await.map(Some)
                    }
                    Request::Revoke(rule, revision) => sdk
                        .revoke_private_service(&id, &rule, revision)
                        .await
                        .map(Some),
                }
            }
            .await;
            if !current() {
                return;
            }
            match result {
                Ok(value) => {
                    let (space_list, members, directory_error) = {
                        let sdk = sdk.lock().await;
                        if !current() {
                            return;
                        }
                        let space_list = if mutation {
                            None
                        } else {
                            Some(sdk.spaces().await.map(|list| {
                                list.into_iter()
                                    .filter(|item| !item.archived)
                                    .collect::<Vec<_>>()
                            }))
                        };
                        let members = if let Some(exposure) = value
                            .as_ref()
                            .map(|item| &item.exposure)
                            .filter(|exposure| exposure.mode.private_enabled())
                        {
                            sdk.space_details(&exposure.space_id)
                                .await
                                .and_then(|details| {
                                    if details.space.archived
                                        || details.space.space_id != exposure.space_id
                                    {
                                        Err(SdkError::Invalid)
                                    } else {
                                        Ok(recipients(details))
                                    }
                                })
                        } else {
                            Ok(Vec::new())
                        };
                        let directory_error = space_list
                            .as_ref()
                            .and_then(|list| list.as_ref().err())
                            .into_iter()
                            .chain(members.as_ref().err())
                            .any(authentication_lost);
                        (space_list, members, directory_error)
                    };
                    if !current() {
                        return;
                    }
                    busy.set(false);
                    if directory_error {
                        auth_failure.run(sdk);
                        return;
                    }
                    if let Some(list) = space_list {
                        match list {
                            Ok(list) => spaces.set(list),
                            Err(error) => {
                                spaces.set(Vec::new());
                                problem.set(sdk_error(&error).into());
                            }
                        }
                    }
                    match members {
                        Ok(rows) => directory.set(rows),
                        Err(error) => {
                            directory.set(Vec::new());
                            problem.set(sdk_error(&error).into());
                        }
                    }
                    if update_draft && let Some(value) = &value {
                        space.set(value.exposure.space_id.clone());
                        exposure_mode.set(mode_name(value.exposure.mode).into());
                        private_quota
                            .set(traffic_amount(value.exposure.private_maximum_bytes, MIB));
                        public_quota.set(traffic_amount(value.exposure.public_maximum_bytes, MIB));
                    } else if update_draft {
                        let available =
                            traffic_amount(service.definition.limits.maximum_bytes, MIB);
                        if service.definition.edge_node_id.is_empty() {
                            exposure_mode.set("private".into());
                            private_quota.set(available);
                        } else {
                            exposure_mode.set("public".into());
                            public_quota.set(available);
                        }
                        space.set(spaces.with_untracked(|spaces| {
                            spaces
                                .first()
                                .filter(|_| spaces.len() == 1)
                                .map(|space| space.space_id.clone())
                                .unwrap_or_default()
                        }));
                    }
                    recipient_key.set(String::new());
                    if update_draft {
                        search.set(String::new());
                    }
                    policy.set(value);
                    loaded.set(true);
                    message.set(if mutation { t("访问设置已更新。现有访问按当前授权重新校验。", "Access settings updated. Existing access is checked against the current authorization.") }
                        else { t("已读取当前设置。", "Current settings loaded.") }.into());
                }
                Err(error) => {
                    busy.set(false);
                    policy.set(None);
                    loaded.set(false);
                    directory.set(Vec::new());
                    if authentication_lost(&error) {
                        auth_failure.run(sdk);
                        return;
                    }
                    problem.set(format!("{} {}",sdk_error(&error),t("请重新读取当前设置再操作；已提交的更改可能已经生效。", "Read current settings before another operation; a submitted change may already have taken effect.")));
                }
            }
        });
    });
    Effect::new(move |_| {
        let _ = session_revision.get();
        selected.track();
        let ready = approved.get().is_some();
        generation.update(|g| *g = g.wrapping_add(1));
        policy.set(None);
        loaded.set(false);
        busy.set(false);
        space.set(String::new());
        spaces.set(Vec::new());
        directory.set(Vec::new());
        private_quota.set("0".into());
        public_quota.set("0".into());
        exposure_mode.set("public".into());
        recipient_key.set(String::new());
        search.set(String::new());
        hours.set("1".into());
        problem.set(String::new());
        message.set(String::new());
        if ready {
            request.run(Action::Read);
        }
    });
    view! {
        <section class="service-editor tunnel-sharing-editor" aria-busy=move || busy.get().to_string()>
            <header class="dialog-head">
                <h2>{move || t("访问和共享", "Access and sharing")}</h2>
                <p>{move || {
                    let id = selected.get();
                    page.with(|page| page.as_ref()
                        .and_then(|page| page.services.iter().find(|service| service.id == id))
                        .map(|service| service.definition.name.clone()).unwrap_or_default())
                }}</p>
            </header>
            <div class="service-editor-body">
            <div class="service-fields">
            <p class="muted">{move || t("为账号或设备授予私有访问权限。", "Grant private access to an account or device.")}</p>
            <button class="text-button" type="button" disabled=move||busy.get()||!approved.with(Option::is_some) on:click=move|_|request.run(Action::Read)>{move||t("刷新访问设置", "Refresh access settings")}</button>
            <Show when=move || busy.get() && !loaded.get()><p class="muted" role="status">{move || t("正在加载访问设置…", "Loading access settings…")}</p></Show>
            <Show when=move||!problem.get().is_empty()><p role="alert">{move||problem.get()}</p></Show><p role="status">{move||message.get()}</p>
            <Show when=move || loaded.get()>
                <label>{move || t("空间", "Space")}
                    <select disabled=move || busy.get() prop:value=move || space.get()
                        on:change=move |event| space.set(event_target_value(&event))>
                        <option value="">{move || t("选择空间", "Choose a space")}</option>
                        <For each=move || spaces.get() key=|space| (space.space_id.clone(), space.name.clone())
                            children=move |item| {
                                let id = item.space_id;
                                let option = id.clone();
                                view! { <option value=option selected=move || space.with(|space| *space == id)>{item.name}</option> }
                            } />
                    </select>
                </label>
                <Show when=move || spaces.with(Vec::is_empty)>
                    <p class="muted">{move || t("可用空间会显示在这里。请在设置中创建或加入空间。", "Create or join a space in Settings to see it here.")}</p>
                </Show>
                <label>{move || t("访问方式", "Access")}
                    <select disabled=move || busy.get() prop:value=move || exposure_mode.get()
                        on:change=move |event| exposure_mode.set(event_target_value(&event))>
                        <option value="private">{move || t("仅私有访问", "Private only")}</option>
                        <option value="public" disabled=move || !public_available()>{move || t("仅公网入口", "Public only")}</option>
                        <option value="both" disabled=move || !public_available()>{move || t("私有与公网", "Private and public")}</option>
                    </select>
                </label>
                <div class="form-columns">
                    <Show when=move || exposure_mode.with(|value| mode(value).is_some_and(ServiceAccessMode::private_enabled))>
                        <label>{move || t("私有额度（MiB）", "Private quota (MiB)")}
                            <input type="number" min="0" step="any" disabled=move || busy.get() prop:value=move || private_quota.get()
                                on:input=move |event| private_quota.set(event_target_value(&event)) />
                        </label>
                    </Show>
                    <Show when=move || exposure_mode.with(|value| mode(value).is_some_and(ServiceAccessMode::public_enabled))>
                        <label>{move || t("公网额度（MiB）", "Public quota (MiB)")}
                            <input type="number" min="0" step="any" disabled=move || busy.get() prop:value=move || public_quota.get()
                                on:input=move |event| public_quota.set(event_target_value(&event)) />
                        </label>
                    </Show>
                </div>
                <p class="muted">{move || t("私有和公网额度共用隧道的流量上限。更改访问设置会撤销先前的私有授权。", "Private and public access share the tunnel’s traffic limit. Changing access settings revokes existing private grants.")}</p>
                <button type="button" class="primary"
                    disabled=move || busy.get() || unchanged() || space.with(|id| !spaces.with(|spaces| spaces.iter().any(|item| item.space_id == *id)))
                    on:click=move |_| request.run(Action::Save)>{move || t("保存访问设置", "Save access settings")}</button>
            </Show>
            <Show when=move || policy.with(|value| value.as_ref().is_some_and(|p| p.exposure.mode.private_enabled()))>
                <h3>{move || t("私有访问授权", "Private access grants")}</h3>
                <label>{move || t("搜索账号或设备", "Search accounts or devices")}
                    <input type="search" maxlength="128" autocomplete="off" disabled=move || busy.get() || !grant_scope()
                        prop:value=move || search.get() on:input=move |event| {
                            search.set(event_target_value(&event));
                            recipient_key.set(String::new());
                        } />
                </label>
                <label>{move || t("接收方", "Recipient")}
                    <select disabled=move || busy.get() || !grant_scope() || directory.with(Vec::is_empty)
                        prop:value=move || recipient_key.get() on:change=move |event| recipient_key.set(event_target_value(&event))>
                        <option value="">{move || t("选择账号或设备", "Choose an account or device")}</option>
                        <For each=move || {
                            let query = search.get().trim().to_lowercase();
                            let now = now_unix_ms().unwrap_or_default();
                            let grants = policy.get().map(|p| p.rules).unwrap_or_default();
                            directory.with(|rows| rows.iter()
                                .filter(|row| row.name.to_lowercase().contains(&query)
                                    && !grants.iter().any(|rule| !rule.revoked && rule.expires_at_unix_ms > now && rule.subject == row.subject))
                                .cloned().collect::<Vec<_>>())
                        } key=|row| (subject_key(&row.subject), row.name.clone()) children=move |row| {
                            let key = subject_key(&row.subject);
                            let option = key.clone();
                            view! { <option value=option selected=move || recipient_key.with(|value| *value == key)>
                                {format!("{} · {}", row.name, subject_kind(&row.subject))}
                            </option> }
                        } />
                    </select>
                </label>
                <label>{move || t("有效期", "Valid for")}
                    <select disabled=move || busy.get() || !grant_scope() prop:value=move || hours.get() on:change=move |event| hours.set(event_target_value(&event))>
                        <option value="1">{move || t("1 小时", "1 hour")}</option>
                        <option value="24">{move || t("1 天", "1 day")}</option>
                        <option value="168">{move || t("7 天", "7 days")}</option>
                    </select>
                </label>
                <button type="button" class="primary" disabled=move || busy.get() || !grant_scope() || recipient_key.with(String::is_empty)
                    on:click=move |_| request.run(Action::Allow)>{move || t("授予访问权限", "Grant access")}</button>
                <For each=move || policy.get().map(|p| p.rules).unwrap_or_default()
                    key=|rule| (rule.rule_id.clone(), rule.revoked, rule.expires_at_unix_ms) children=move |rule| {
                    let id = StoredValue::new(rule.rule_id);
                    let revoked = rule.revoked;
                    let expiry = expiry_label(rule.expires_at_unix_ms);
                    view! { <article class="policy-form">
                        <p>{move || directory.with(|rows| rows.iter().find(|row| row.subject == rule.subject)
                            .map(|row| row.name.clone()).unwrap_or_else(|| subject_kind(&rule.subject).to_owned()))}</p>
                        <p>{move || t("到期时间", "Expires")}" · "{expiry}</p>
                        <Show when=move || revoked><p>{move || t("已撤销", "Revoked")}</p></Show>
                        <button class="danger" type="button" disabled=move || busy.get() || revoked
                            on:click=move |_| request.run(Action::Revoke(id.get_value()))>{move || t("撤销授权", "Revoke access")}</button>
                    </article> }
                } />
            </Show>
            </div>
            </div>
        </section>
    }
}
