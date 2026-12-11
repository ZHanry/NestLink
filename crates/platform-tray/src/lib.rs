//! A normal-user, bounded tray entry. Its availability never grants remote
//! authority. The UI must remain visible whenever the OS host is unavailable.
#[cfg(windows)]
use std::sync::Mutex;
use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{Receiver, SyncSender},
    },
    time::Duration,
};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(windows)]
#[allow(unsafe_code)]
mod windows;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Open,
    CopyDeviceCode(u32),
    AllowRemoteControl { generation: u64, enabled: bool },
    Exit,
}
#[cfg(windows)]
#[derive(Clone, Copy)]
pub struct DeviceShortcut {
    pub code: u32,
    pub label: &'static str,
    pub generation: u64,
    pub remote_control_paused: bool,
}
#[cfg(windows)]
impl DeviceShortcut {
    fn display_code(self) -> String {
        let code = self.code;
        format!(
            "{:03} {:03} {:03}",
            code / 1_000_000,
            code / 1_000 % 1_000,
            code % 1_000
        )
    }
}
pub struct Icon {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}
impl Icon {
    fn validate(&self) -> io::Result<()> {
        if !(16..=64).contains(&self.width)
            || !(16..=64).contains(&self.height)
            || self.rgba.len() != self.width as usize * self.height as usize * 4
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tray icon exceeds its size budget",
            ));
        }
        Ok(())
    }
}
pub struct Labels {
    pub open: String,
    pub exit: String,
}
impl Labels {
    fn validate(&self) -> io::Result<()> {
        if [&self.open, &self.exit]
            .iter()
            .any(|label| label.is_empty() || label.len() > 128 || label.contains('\0'))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "tray labels invalid",
            ));
        }
        Ok(())
    }
}
#[derive(Clone)]
struct Sink {
    actions: SyncSender<Action>,
    wake: Arc<dyn Fn() + Send + Sync>,
    #[cfg(windows)]
    device_shortcut: Arc<Mutex<Option<DeviceShortcut>>>,
}
impl Sink {
    fn send(&self, action: Action) {
        if self.actions.try_send(action).is_ok() {
            (self.wake)();
        }
    }
}

pub struct Tray {
    available: Arc<AtomicBool>,
    actions: Receiver<Action>,
    #[cfg(windows)]
    device_shortcut: Arc<Mutex<Option<DeviceShortcut>>>,
    #[cfg(windows)]
    worker: windows::Worker,
    #[cfg(target_os = "linux")]
    worker: linux::Worker,
}
impl Tray {
    pub fn create(
        icon: Icon,
        labels: Labels,
        wake: Arc<dyn Fn() + Send + Sync>,
    ) -> io::Result<Self> {
        icon.validate()?;
        labels.validate()?;
        let (actions, incoming) = std::sync::mpsc::sync_channel(8);
        #[cfg(windows)]
        let device_shortcut = Arc::new(Mutex::new(None));
        let sink = Sink {
            actions,
            wake,
            #[cfg(windows)]
            device_shortcut: device_shortcut.clone(),
        };
        let available = Arc::new(AtomicBool::new(false));
        #[cfg(windows)]
        let worker = windows::Worker::start(icon, labels, sink, available.clone())?;
        #[cfg(target_os = "linux")]
        let worker = linux::Worker::start(icon, labels, sink, available.clone())?;
        #[cfg(not(any(windows, target_os = "linux")))]
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "tray host unavailable on this platform",
        ));
        #[cfg(any(windows, target_os = "linux"))]
        Ok(Self {
            available,
            actions: incoming,
            #[cfg(windows)]
            device_shortcut,
            worker,
        })
    }
    pub fn available(&self) -> bool {
        #[cfg(windows)]
        if !self.worker.present() {
            return false;
        }
        self.available.load(Ordering::Acquire)
    }
    pub fn actions(&self) -> impl Iterator<Item = Action> + '_ {
        self.actions.try_iter()
    }

    #[cfg(windows)]
    pub fn set_device_shortcut(&self, value: Option<DeviceShortcut>) {
        if let Ok(mut entry) = self.device_shortcut.lock() {
            *entry = value.filter(|item| {
                (100_000_000..=999_999_999).contains(&item.code)
                    && !item.label.is_empty()
                    && item.label.len() <= 128
                    && !item.label.contains('\0')
            });
        }
    }

    #[cfg(windows)]
    pub fn copy_device_shortcut(&self, code: u32) -> io::Result<()> {
        let entry = self
            .device_shortcut
            .lock()
            .ok()
            .and_then(|entry| *entry)
            .filter(|entry| entry.code == code)
            .ok_or_else(|| io::Error::other("the tray device code changed"))?;
        self.worker.copy_code(entry)
    }

    /// Ask Windows to announce a new request without including account details.
    /// Use this only when NestLink cannot show its own request card: the toast
    /// and the card would otherwise appear in the same screen corner at once.
    #[cfg(windows)]
    pub fn remote_request_notification(&self) {
        self.worker.remote_request(true);
    }

    /// Briefly flash the notification-area icon for a request whose card is
    /// already on screen, without raising a second system notification.
    #[cfg(windows)]
    pub fn remote_request_attention(&self) {
        self.worker.remote_request(false);
    }
}
impl Drop for Tray {
    fn drop(&mut self) {
        self.available.store(false, Ordering::Release);
        self.worker.stop();
    }
}
const STARTUP: Duration = Duration::from_secs(2);

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn icon_and_labels_are_bounded_before_starting_any_os_worker() {
        for icon in [
            Icon {
                width: 0,
                height: 32,
                rgba: Vec::new(),
            },
            Icon {
                width: 65,
                height: 32,
                rgba: vec![0; 65 * 32 * 4],
            },
            Icon {
                width: 32,
                height: 32,
                rgba: vec![0; 4],
            },
        ] {
            assert!(icon.validate().is_err());
        }
        assert!(
            Labels {
                open: "Open\0hidden".into(),
                exit: "Exit".into()
            }
            .validate()
            .is_err()
        );
        assert!(
            Labels {
                open: "Open".into(),
                exit: "x".repeat(129)
            }
            .validate()
            .is_err()
        );
    }
}
