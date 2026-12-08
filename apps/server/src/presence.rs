use super::*;
use nestlink_protocol::api::{DevicePresenceReport, DeviceView};
use std::time::Duration;

const ONLINE_FOR: Duration = Duration::from_secs(30);
const RETAIN_FOR: Duration = Duration::from_secs(7 * 24 * 60 * 60);
const MAX_DEVICES: usize = 16_384;

struct Entry {
    account: String,
    seen: Instant,
    seen_unix_ms: u64,
    proof_expires: u64,
    online: bool,
}

#[derive(Default)]
pub(crate) struct Presence {
    devices: HashMap<String, Entry>,
}

pub(crate) struct Change {
    account: String,
    id: String,
    online: bool,
    seen_unix_ms: u64,
}

impl Change {
    pub(crate) fn publish(self, events: &broadcast::Sender<Event>) {
        let _ = events.send(Event {
            kind: "device_presence".into(),
            resource_id: Some(self.id),
            audience: Some(vec![self.account]),
            payload: json!({"online": self.online, "last_seen_unix_ms": self.seen_unix_ms}),
        });
    }
}

impl Presence {
    fn record(
        &mut self,
        account: String,
        id: String,
        seen: Instant,
        seen_unix_ms: u64,
        proof_expires: u64,
    ) -> Result<Option<Change>, ApiError> {
        let previous = self.devices.get(&id);
        if previous.is_some_and(|entry| proof_expires <= entry.proof_expires) {
            return Ok(None);
        }
        let changed = previous.is_none_or(|entry| {
            !entry.online || seen.saturating_duration_since(entry.seen) >= ONLINE_FOR
        });
        if previous.is_none() && self.devices.len() >= MAX_DEVICES {
            let oldest_offline = self
                .devices
                .iter()
                .filter(|(_, entry)| seen.saturating_duration_since(entry.seen) >= ONLINE_FOR)
                .min_by_key(|(_, entry)| entry.seen)
                .map(|(id, _)| id.clone());
            let Some(oldest_offline) = oldest_offline else {
                return Err(ApiError(
                    StatusCode::TOO_MANY_REQUESTS,
                    ErrorCode::CapacityExceeded,
                ));
            };
            self.devices.remove(&oldest_offline);
        }
        let change = changed.then(|| Change {
            account: account.clone(),
            id: id.clone(),
            online: true,
            seen_unix_ms,
        });
        self.devices.insert(
            id,
            Entry {
                account,
                seen,
                seen_unix_ms,
                proof_expires,
                online: true,
            },
        );
        Ok(change)
    }

    pub(crate) fn expire(&mut self, now: Instant) -> Vec<Change> {
        let mut changes = Vec::new();
        self.devices.retain(|id, entry| {
            let elapsed = now.saturating_duration_since(entry.seen);
            if entry.online && elapsed >= ONLINE_FOR {
                entry.online = false;
                changes.push(Change {
                    account: entry.account.clone(),
                    id: id.clone(),
                    online: false,
                    seen_unix_ms: entry.seen_unix_ms,
                });
            }
            elapsed < RETAIN_FOR
        });
        changes
    }

    pub(crate) fn decorate(&self, account: &str, devices: &mut [DeviceView], now: Instant) {
        for device in devices.iter_mut() {
            if let Some(entry) = self.devices.get(&device.device.id)
                && entry.account == account
                && !device.revoked
            {
                device.online = now.saturating_duration_since(entry.seen) < ONLINE_FOR;
                device.last_seen_unix_ms = Some(entry.seen_unix_ms);
            }
        }
        devices.sort_by_key(|device| !device.online);
    }
}

pub(crate) async fn report(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(device_id): Path<String>,
    Json(report): Json<DevicePresenceReport>,
) -> Result<StatusCode, ApiError> {
    let token = access(&headers)?;
    let proof_expires = report.expires_at_unix_ms;
    let reported_device = device_id.clone();
    let (account, at) = state
        .db(move |store| {
            let at = now_ms()?;
            let actor = store.authenticate(&token, at / 1000)?;
            store.verify_device_presence(&actor, &reported_device, &report, at)?;
            Ok((actor.account_id, at))
        })
        .await?;
    let change = state
        .presence
        .lock()
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, ErrorCode::InternalError))?
        .record(account, device_id, Instant::now(), at, proof_expires)?;
    if let Some(change) = change {
        change.publish(&state.events);
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use nestlink_identity::InstallationIdentity;
    use nestlink_protocol::api::{DeviceDescriptor, MANAGEMENT_EVENTS_PROTOCOL, ManagementEvent};
    use tokio_tungstenite::{
        connect_async,
        tungstenite::{Message as Frame, client::IntoClientRequest, http::HeaderValue},
    };

    #[test]
    fn replay_does_not_extend_presence_and_expiration_only_emits_once() -> Result<(), ApiError> {
        let mut presence = Presence::default();
        let first = Instant::now();
        assert!(
            presence
                .record("owner".into(), "device".into(), first, 100, 110)?
                .is_some()
        );
        assert!(
            presence
                .record(
                    "owner".into(),
                    "device".into(),
                    first + Duration::from_secs(7),
                    107,
                    110
                )?
                .is_none()
        );
        assert!(presence.expire(first + Duration::from_secs(29)).is_empty());
        let changes = presence.expire(first + ONLINE_FOR);
        assert_eq!(changes.len(), 1);
        assert!(!changes[0].online);
        assert_eq!(changes[0].seen_unix_ms, 100);
        assert!(presence.expire(first + Duration::from_secs(35)).is_empty());
        assert!(
            presence
                .record(
                    "owner".into(),
                    "device".into(),
                    first + Duration::from_secs(35),
                    135,
                    145
                )?
                .is_some()
        );
        Ok(())
    }

    #[tokio::test]
    async fn signed_host_presence_reaches_only_the_owning_accounts_event_stream()
    -> Result<(), Box<dyn std::error::Error>> {
        let now = now_ms()?;
        let deployment = nestlink_auth::random_id();
        let password = "presence-fixture-password";
        let vault = VaultKey::from_bytes([4; 32]);
        let dummy = hash_password(password)?;
        let mut store = Store::in_memory(&deployment)?;
        store.bootstrap_admin("owner", password)?;
        let owner = store.login("owner", password, None, now / 1000, &vault, &dummy)?;
        store.create_member(&owner.principal, "other", password)?;
        let other = store.login("other", password, None, now / 1000, &vault, &dummy)?;
        let key = InstallationIdentity::generate();
        let mut registration = DeviceRegistration {
            challenge_id: store.enrollment_challenge(&owner.principal, now / 1000)?.id,
            device: DeviceDescriptor {
                id: nestlink_auth::random_id(),
                name: "Presence fixture".into(),
                platform: "windows".into(),
                public_key: URL_SAFE_NO_PAD.encode(key.public_key()),
                capabilities: vec!["host".into(), "view".into()],
                path_mode: "direct_only".into(),
            },
            signature: String::new(),
        };
        let id = registration.device.id.clone();
        let transcript =
            store.registration_transcript(&owner.principal, &registration, now / 1000)?;
        registration.signature = URL_SAFE_NO_PAD.encode(key.sign_action(&transcript)?);
        store.register_device(&owner.principal, registration, now / 1000)?;
        let epoch = store.security_epoch()?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let origin = format!("http://{address}");
        let app = router(AppState::new(
            store,
            vault,
            PermitSigner::generate(),
            origin.clone(),
            false,
        )?);
        let mut server = tokio::task::JoinSet::new();
        server.spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let connect = |origin: &str| -> Result<_, Box<dyn std::error::Error>> {
            let mut request = format!("ws://{address}/api/v3/events").into_client_request()?;
            request
                .headers_mut()
                .insert("origin", HeaderValue::from_str(origin)?);
            request.headers_mut().insert(
                "sec-websocket-protocol",
                HeaderValue::from_static(MANAGEMENT_EVENTS_PROTOCOL),
            );
            Ok(connect_async(request))
        };
        assert!(connect("https://unrelated.example")?.await.is_err());
        let (mut owner_events, _) = connect(&origin)?.await?;
        owner_events
            .send(Frame::Text(owner.access_token.expose().to_owned().into()))
            .await?;
        let (mut other_events, _) = connect(&origin)?.await?;
        other_events
            .send(Frame::Text(other.access_token.expose().to_owned().into()))
            .await?;
        for queue in [&mut owner_events, &mut other_events] {
            let ready = tokio::time::timeout(Duration::from_secs(2), queue.next())
                .await?
                .ok_or("events closed")??;
            assert_eq!(
                serde_json::from_str::<ManagementEvent>(ready.to_text()?)?.kind,
                "ready"
            );
        }
        let expires_at_unix_ms = now_ms()? + nestlink_identity::presence::REPORT_LIFETIME_MS;
        let transcript = nestlink_identity::presence::transcript(
            deployment,
            epoch,
            &owner.principal,
            &id,
            expires_at_unix_ms,
        );
        let report = DevicePresenceReport {
            expires_at_unix_ms,
            signature: URL_SAFE_NO_PAD.encode(key.sign_action(&transcript)?),
        };
        let client = reqwest::Client::new();
        let endpoint = format!("{origin}/api/v3/devices/{id}/presence");
        assert_eq!(
            client
                .post(&endpoint)
                .bearer_auth(other.access_token.expose())
                .json(&report)
                .send()
                .await?
                .status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            client
                .post(&endpoint)
                .bearer_auth(owner.access_token.expose())
                .json(&report)
                .send()
                .await?
                .status(),
            StatusCode::NO_CONTENT
        );
        let seen = tokio::time::timeout(Duration::from_secs(2), async {
            while let Some(frame) = owner_events.next().await {
                if let Frame::Text(text) = frame? {
                    let event: ManagementEvent = serde_json::from_str(&text)?;
                    if event.kind == "device_presence" {
                        return Ok::<_, Box<dyn std::error::Error>>(event);
                    }
                }
            }
            Err("events closed".into())
        })
        .await??;
        assert_eq!(seen.resource_id.as_deref(), Some(id.as_str()));
        assert_eq!(seen.payload["online"], true);
        let observer_leaked = tokio::time::timeout(Duration::from_millis(250), async {
            while let Some(Ok(frame)) = other_events.next().await {
                if let Frame::Text(text) = frame
                    && serde_json::from_str::<ManagementEvent>(&text)
                        .is_ok_and(|event| event.kind == "device_presence")
                {
                    return true;
                }
            }
            false
        })
        .await
        .unwrap_or(false);
        assert!(!observer_leaked);
        let directory: nestlink_protocol::api::DevicesResponse = client
            .get(format!("{origin}/api/v3/devices"))
            .bearer_auth(owner.access_token.expose())
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        assert_eq!(directory.devices.len(), 1);
        assert!(directory.devices[0].online);
        assert!(directory.devices[0].last_seen_unix_ms.is_some());
        Ok(())
    }
}
