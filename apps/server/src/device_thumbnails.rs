//! Short-lived thumbnails for the account that owns a signed installation.
use super::*;
use axum::http::header::CACHE_CONTROL;
use nestlink_protocol::api::{
    DEVICE_THUMBNAIL_HEIGHT, DEVICE_THUMBNAIL_MAX_BYTES, DEVICE_THUMBNAIL_WIDTH, DeviceThumbnail,
    DeviceThumbnailResponse, DeviceThumbnailUpdate, DeviceView,
};
use std::{io::Cursor, time::Duration};

const MAX_ENCODED_BYTES: usize = DEVICE_THUMBNAIL_MAX_BYTES * 4 / 3;
pub(crate) const MAX_BODY_BYTES: usize = MAX_ENCODED_BYTES + 512;
const MAX_ENTRIES: usize = 512;
const IMAGE_LIFETIME: Duration = Duration::from_secs(10 * 60);
const CLEAR_LIFETIME: Duration = Duration::from_secs(30);

struct Entry {
    account: String,
    observed_at: u64,
    thumbnail: Option<DeviceThumbnail>,
    expires: Instant,
}

#[derive(Default)]
pub(crate) struct Thumbnails {
    entries: HashMap<String, Entry>,
}

impl Thumbnails {
    fn record(
        &mut self,
        account: String,
        device_id: String,
        update: DeviceThumbnailUpdate,
        now: Instant,
    ) -> Result<bool, ApiError> {
        self.entries.retain(|_, entry| now < entry.expires);
        if let Some(previous) = self.entries.get(&device_id) {
            if update.observed_at_unix_ms <= previous.observed_at {
                return Ok(false);
            }
        } else if self.entries.len() >= MAX_ENTRIES {
            return Err(ApiError(
                StatusCode::TOO_MANY_REQUESTS,
                ErrorCode::CapacityExceeded,
            ));
        }
        let thumbnail = update.jpeg_base64.map(|jpeg_base64| DeviceThumbnail {
            captured_at_unix_ms: update.observed_at_unix_ms,
            jpeg_base64,
        });
        let lifetime = if thumbnail.is_some() {
            IMAGE_LIFETIME
        } else {
            CLEAR_LIFETIME
        };
        self.entries.insert(
            device_id,
            Entry {
                account,
                observed_at: update.observed_at_unix_ms,
                thumbnail,
                expires: now + lifetime,
            },
        );
        Ok(true)
    }

    fn get(&self, account: &str, id: &str, now: Instant) -> Option<&DeviceThumbnail> {
        let entry = self.entries.get(id)?;
        if entry.account == account && now < entry.expires {
            entry.thumbnail.as_ref()
        } else {
            None
        }
    }

    pub(crate) fn decorate(&self, account: &str, devices: &mut [DeviceView], now: Instant) {
        for device in devices.iter_mut().filter(|device| !device.revoked) {
            device.thumbnail_unix_ms = self
                .get(account, &device.device.id, now)
                .map(|thumbnail| thumbnail.captured_at_unix_ms);
        }
    }
}

fn invalid_image() -> StorageError {
    StorageError::Invalid("invalid device thumbnail")
}

fn validate_jpeg(encoded: &str) -> Result<(), StorageError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| invalid_image())?;
    if bytes.is_empty() || bytes.len() > DEVICE_THUMBNAIL_MAX_BYTES {
        return Err(invalid_image());
    }
    let mut reader = image::ImageReader::with_format(Cursor::new(bytes), image::ImageFormat::Jpeg);
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(DEVICE_THUMBNAIL_WIDTH);
    limits.max_image_height = Some(DEVICE_THUMBNAIL_HEIGHT);
    limits.max_alloc = Some(1024 * 1024);
    reader.limits(limits);
    let decoded = reader.decode().map_err(|_| invalid_image())?;
    if decoded.width() != DEVICE_THUMBNAIL_WIDTH || decoded.height() != DEVICE_THUMBNAIL_HEIGHT {
        return Err(invalid_image());
    }
    Ok(())
}

pub(crate) async fn read(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<
    (
        [(axum::http::HeaderName, &'static str); 1],
        Json<DeviceThumbnailResponse>,
    ),
    ApiError,
> {
    let token = access(&headers)?;
    let device = id.clone();
    let account = state
        .db(move |store| {
            let at = now()?;
            let actor = store.authenticate(&token, at)?;
            store.owns_active_device(&actor, &device, at)?;
            Ok(actor.account_id)
        })
        .await?;
    let thumbnail = state
        .device_thumbnails
        .lock()
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, ErrorCode::InternalError))?
        .get(&account, &id, Instant::now())
        .cloned();
    Ok((
        [(CACHE_CONTROL, "no-store")],
        Json(DeviceThumbnailResponse { thumbnail }),
    ))
}

pub(crate) async fn update(
    State(state): State<AppState>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(update): Json<DeviceThumbnailUpdate>,
) -> Result<StatusCode, ApiError> {
    let token = access(&headers)?;
    if update
        .jpeg_base64
        .as_ref()
        .is_some_and(|image| image.len() > MAX_ENCODED_BYTES)
    {
        return Err(invalid_image().into());
    }
    let check = token.clone();
    let device = id.clone();
    let update = state
        .db(move |store| {
            let at = now_ms()?;
            let actor = store.authenticate(&check, at / 1000)?;
            store.verify_device_thumbnail(&actor, &device, &update, at)?;
            Ok(update)
        })
        .await?;
    let update = if update.jpeg_base64.is_some() {
        state
            .cpu(move || {
                if let Some(image) = &update.jpeg_base64 {
                    validate_jpeg(image)?;
                }
                Ok(update)
            })
            .await?
    } else {
        update
    };
    let device = id.clone();
    let (account, update) = state
        .db(move |store| {
            let at = now_ms()?;
            let actor = store.authenticate(&token, at / 1000)?;
            store.verify_device_thumbnail(&actor, &device, &update, at)?;
            Ok((actor.account_id, update))
        })
        .await?;
    let changed = state
        .device_thumbnails
        .lock()
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, ErrorCode::InternalError))?
        .record(account.clone(), id.clone(), update, Instant::now())?;
    if changed {
        state.emit("device_thumbnail", Some(id), Some(vec![account]), json!({}));
    }
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;
    use nestlink_identity::{
        InstallationIdentity,
        presence::{REPORT_LIFETIME_MS, thumbnail_transcript},
    };
    use nestlink_protocol::api::{DeviceDescriptor, DeviceRegistration, DevicesResponse};
    use tower::ServiceExt;

    fn jpeg(width: u32, height: u32) -> Result<String, image::ImageError> {
        let mut jpeg = Vec::new();
        let rgb = [45, 72, 124].repeat((width * height) as usize);
        image::codecs::jpeg::JpegEncoder::new(&mut jpeg).encode(
            &rgb,
            width,
            height,
            image::ExtendedColorType::Rgb8,
        )?;
        Ok(URL_SAFE_NO_PAD.encode(jpeg))
    }

    #[tokio::test]
    async fn signed_thumbnails_are_private_and_cannot_be_restored_by_a_delayed_upload()
    -> Result<(), Box<dyn std::error::Error>> {
        let now = now_ms()?;
        let deployment = nestlink_auth::random_id();
        let password = "synthetic-thumbnail-test-password";
        let vault = VaultKey::from_bytes([21; 32]);
        let dummy = hash_password(password)?;
        let mut store = Store::in_memory(&deployment)?;
        store.bootstrap_admin("owner", password)?;
        let owner = store.login("owner", password, None, now / 1000, &vault, &dummy)?;
        let second_login = store.login("owner", password, None, now / 1000, &vault, &dummy)?;
        store.create_member(&owner.principal, "other", password)?;
        let other = store.login("other", password, None, now / 1000, &vault, &dummy)?;
        let key = InstallationIdentity::generate();
        let id = nestlink_auth::random_id();
        let mut registration = DeviceRegistration {
            challenge_id: store.enrollment_challenge(&owner.principal, now / 1000)?.id,
            device: DeviceDescriptor {
                id: id.clone(),
                name: "Synthetic PC".into(),
                platform: "windows".into(),
                public_key: URL_SAFE_NO_PAD.encode(key.public_key()),
                capabilities: vec!["host".into(), "view".into()],
                path_mode: "direct_only".into(),
            },
            signature: String::new(),
        };
        let claims = store.registration_transcript(&owner.principal, &registration, now / 1000)?;
        registration.signature = URL_SAFE_NO_PAD.encode(key.sign_action(&claims)?);
        store.register_device(&owner.principal, registration, now / 1000)?;
        let epoch = store.security_epoch()?;
        let app = router(AppState::new(
            store,
            vault,
            PermitSigner::generate(),
            "http://127.0.0.1:5000".into(),
            false,
        )?);
        let path = format!("/api/v3/devices/{id}/thumbnail");
        let request = |method: &str,
                       path: &str,
                       token: &str,
                       body: Option<String>|
         -> Result<_, axum::http::Error> {
            axum::http::Request::builder()
                .method(method)
                .uri(path)
                .header("authorization", format!("Bearer {token}"))
                .header("content-type", "application/json")
                .body(axum::body::Body::from(body.unwrap_or_default()))
        };
        let signed = |jpeg_base64, timestamp| -> Result<_, Box<dyn std::error::Error>> {
            let mut update = DeviceThumbnailUpdate {
                observed_at_unix_ms: timestamp,
                expires_at_unix_ms: timestamp + REPORT_LIFETIME_MS,
                jpeg_base64,
                signature: String::new(),
            };
            let claims =
                thumbnail_transcript(deployment.clone(), epoch, &owner.principal, &id, &update);
            update.signature = URL_SAFE_NO_PAD.encode(key.sign_action(&claims)?);
            Ok(serde_json::to_string(&update)?)
        };
        let token = owner.access_token.expose();
        let captured_at = now_ms()?;
        let jpeg = jpeg(DEVICE_THUMBNAIL_WIDTH, DEVICE_THUMBNAIL_HEIGHT)?;
        let upload = signed(Some(jpeg.clone()), captured_at)?;
        for (token, body, status) in [
            (
                second_login.access_token.expose(),
                upload.clone(),
                StatusCode::FORBIDDEN,
            ),
            (
                other.access_token.expose(),
                upload.clone(),
                StatusCode::FORBIDDEN,
            ),
            (
                token,
                signed(Some(self::jpeg(160, 90)?), captured_at)?,
                StatusCode::BAD_REQUEST,
            ),
            (token, upload.clone(), StatusCode::NO_CONTENT),
        ] {
            let response = app
                .clone()
                .oneshot(request("PUT", &path, token, Some(body))?)
                .await?;
            assert_eq!(response.status(), status);
        }
        let read = app
            .clone()
            .oneshot(request("GET", &path, other.access_token.expose(), None)?)
            .await?;
        assert_eq!(read.status(), StatusCode::FORBIDDEN);
        let read = app
            .clone()
            .oneshot(request("GET", &path, token, None)?)
            .await?;
        assert_eq!(read.status(), StatusCode::OK);
        assert_eq!(read.headers()[CACHE_CONTROL], "no-store");
        let response: DeviceThumbnailResponse =
            serde_json::from_slice(&axum::body::to_bytes(read.into_body(), MAX_BODY_BYTES).await?)?;
        let image = response.thumbnail.ok_or("missing image")?;
        assert_eq!(image.jpeg_base64, jpeg);
        assert_eq!(image.captured_at_unix_ms, captured_at);
        let devices = app
            .clone()
            .oneshot(request("GET", "/api/v3/devices", token, None)?)
            .await?;
        let body = axum::body::to_bytes(devices.into_body(), MAX_BODY_BYTES).await?;
        assert!(!String::from_utf8_lossy(&body).contains(&jpeg));
        let listing: DevicesResponse = serde_json::from_slice(&body)?;
        assert_eq!(listing.devices[0].thumbnail_unix_ms, Some(captured_at));
        for body in [signed(None, captured_at + 1)?, upload] {
            let response = app
                .clone()
                .oneshot(request("PUT", &path, token, Some(body))?)
                .await?;
            assert_eq!(response.status(), StatusCode::NO_CONTENT);
        }
        let read = app.oneshot(request("GET", &path, token, None)?).await?;
        let result: DeviceThumbnailResponse =
            serde_json::from_slice(&axum::body::to_bytes(read.into_body(), MAX_BODY_BYTES).await?)?;
        assert!(result.thumbnail.is_none());
        Ok(())
    }
}
