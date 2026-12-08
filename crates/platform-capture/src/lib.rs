//! First-party capture and Windows owner-thread capture/encode. No grants originate here.
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{
    HostObservation, HostObservationSink, WindowsCapture, WindowsCaptureSource, WindowsHostCapture,
    capture_device_thumbnail, probe_windows_gpu_h264, reap_finished_host_workers,
};
#[cfg(target_os = "linux")]
mod pipewire;
#[cfg(target_os = "linux")]
pub use pipewire::PortalCapture;
#[cfg(target_os = "linux")]
mod x11;
#[cfg(target_os = "linux")]
pub use x11::X11Capture;
