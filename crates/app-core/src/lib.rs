//! Rust-owned product state. UI bindings send actions and observe immutable views.
//! Credentials and installation keys never enter the view or operation history.
mod action;
#[cfg(windows)]
pub mod host_screen;
mod model;
mod native_network;
mod private_service_access;
mod private_service_proxy;
mod spaces;
pub use action::*;
pub use model::*;
pub use native_network::*;
pub use nestlink_protocol::service_plane::observation::{
    ServiceLeaseObservation, ServiceLeaseObservationRequest,
};
pub use private_service_access::*;
pub use private_service_proxy::*;
pub use spaces::*;

#[cfg(not(target_arch = "wasm32"))]
mod browser_host;
#[cfg(not(target_arch = "wasm32"))]
mod native_session;
#[cfg(not(target_arch = "wasm32"))]
mod runtime;
#[cfg(not(target_arch = "wasm32"))]
mod sdk_call;
mod session_displays;
#[cfg(not(target_arch = "wasm32"))]
pub use browser_host::*;
#[cfg(not(target_arch = "wasm32"))]
pub use native_session::*;
#[cfg(windows)]
pub use nestlink_media_codec::{
    SharedFrameDescriptor, SharedRingDescriptor, TransferredSurfaceRing,
};
#[cfg(windows)]
pub use nestlink_media_session::SharedVideoConsumer;
#[cfg(not(target_arch = "wasm32"))]
pub use nestlink_media_session::{
    DecodedExportLedger, DecodedFrameExport, DecodedVideo, VideoLayout,
};
#[cfg(not(target_arch = "wasm32"))]
pub use runtime::*;

#[cfg(not(target_arch = "wasm32"))]
pub use nestlink_media_session::native_video_qpc;

#[cfg(not(target_arch = "wasm32"))]
mod native_media_provider;
#[cfg(not(target_arch = "wasm32"))]
pub use native_media_provider::NativeMediaProvider;
#[cfg(not(target_arch = "wasm32"))]
mod management_events;
#[cfg(not(target_arch = "wasm32"))]
mod presence;
#[cfg(windows)]
mod thumbnails;
