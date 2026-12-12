//! A private session owns exactly one independent virtual display. The local
//! curtain is deliberately visible and dismissible. It never filters input.
use super::*;
use std::ffi::c_void;

unsafe extern "C" {
    fn nl_is_virtual_source(name: *const u16) -> i32;
    fn nl_curtain_open(bounds: *const RECT, count: usize) -> *mut c_void;
    fn nl_curtain_tick(handle: *mut c_void) -> i32;
    fn nl_curtain_close(handle: *mut c_void);
}

fn separate(a: [i32; 4], b: [i32; 4]) -> bool {
    a[2] <= b[0] || b[2] <= a[0] || a[3] <= b[1] || b[3] <= a[1]
}

impl WindowsCaptureSource {
    pub fn is_independent_virtual(&self) -> bool {
        let monitor = &self.original.monitors[self.index];
        // SAFETY: context enumeration owns a terminated GDI name for this call.
        monitor.name.last() == Some(&0)
            && unsafe { nl_is_virtual_source(monitor.name.as_ptr()) } == 1
            && self
                .original
                .monitors
                .iter()
                .enumerate()
                .all(|(i, other)| i == self.index || separate(monitor.bounds, other.bounds))
    }
    pub fn supports_privacy(&self) -> bool {
        self.original.monitors.len() > 1 && self.is_independent_virtual()
    }
}

struct Curtains(*mut c_void);
impl Drop for Curtains {
    fn drop(&mut self) {
        // SAFETY: created once on this thread and never transferred.
        unsafe { nl_curtain_close(self.0) };
    }
}
impl Curtains {
    fn create(source: &WindowsCaptureSource) -> io::Result<Self> {
        let rects: Vec<_> = source
            .original
            .monitors
            .iter()
            .enumerate()
            .filter(|(index, _)| *index != source.index)
            .map(|(_, monitor)| {
                let [left, top, right, bottom] = monitor.bounds;
                RECT {
                    left,
                    top,
                    right,
                    bottom,
                }
            })
            .collect();
        // SAFETY: the native constructor consumes these valid screen rectangles synchronously.
        let handle = unsafe { nl_curtain_open(rects.as_ptr(), rects.len()) };
        if handle.is_null() {
            return Err(denied("physical display privacy unavailable"));
        }
        Ok(Self(handle))
    }
    fn visible(&self) -> bool {
        // SAFETY: called only on the owning UI thread until drop.
        unsafe { nl_curtain_tick(self.0) == 1 }
    }
}

struct StopShare(Arc<Shared>);
impl Drop for StopShare {
    fn drop(&mut self) {
        self.0.stop();
    }
}

pub(super) struct ScreenGuard {
    heartbeat: mpsc::SyncSender<()>,
    worker: thread::JoinHandle<()>,
}
impl ScreenGuard {
    pub(super) fn start(
        source: WindowsCaptureSource,
        privacy: bool,
        shared: Arc<Shared>,
    ) -> io::Result<Self> {
        let (ready, wait) = mpsc::sync_channel(1);
        let (heartbeat, pulses) = mpsc::sync_channel(1);
        let worker = thread::Builder::new()
            .name("nestlink-local-display-guard".into())
            .spawn(move || {
                let Ok(_dpi) = DpiScope::enter() else {
                    shared.stop();
                    return;
                };
                let valid = || {
                    source.is_independent_virtual()
                        && context().is_ok_and(|actual| actual == *source.original)
                };
                if !shared.active() || !valid() {
                    shared.stop();
                    return;
                }
                let curtains = if privacy {
                    let Ok(cover) = Curtains::create(&source) else {
                        shared.stop();
                        return;
                    };
                    Some(cover)
                } else {
                    None
                };
                // Stop the media owner before uncovering the physical screens.
                let _stop = StopShare(shared.clone());
                if !shared.active()
                    || !valid()
                    || curtains.as_ref().is_some_and(|c| !c.visible())
                    || ready.send(()).is_err()
                {
                    return;
                }
                let mut checked = Instant::now();
                let mut last_pulse = checked;
                while shared.active() && last_pulse.elapsed() < Duration::from_secs(10) {
                    if curtains.as_ref().is_some_and(|c| !c.visible()) {
                        break;
                    }
                    if checked.elapsed() >= HEARTBEAT {
                        if !valid() {
                            break;
                        }
                        checked = Instant::now();
                    }
                    match pulses.recv_timeout(Duration::from_millis(25)) {
                        Ok(()) => last_pulse = Instant::now(),
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(mpsc::RecvTimeoutError::Timeout) => {}
                    }
                }
            })?;
        wait.recv_timeout(STARTUP)
            .map_err(|_| denied("virtual screen or privacy curtain not ready"))?;
        Ok(Self { heartbeat, worker })
    }
    pub(super) fn check(&self) -> io::Result<()> {
        if self.worker.is_finished()
            || matches!(
                self.heartbeat.try_send(()),
                Err(mpsc::TrySendError::Disconnected(_))
            )
        {
            return Err(denied("local screen sharing stopped"));
        }
        Ok(())
    }
    pub(super) fn stop(self) {
        drop(self.heartbeat);
        if self.worker.is_finished() {
            let _ = self.worker.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn overlapping_or_cloned_outputs_are_not_independent() {
        let main = [0, 0, 1920, 1080];
        assert!(separate(main, [-1600, 0, 0, 900]));
        assert!(separate(main, [0, 1080, 800, 1680]));
        assert!(!separate(main, main));
        assert!(!separate(main, [1919, 0, 2400, 1080]));
    }
    #[test]
    fn local_stop_invalidates_capture_even_if_transport_is_still_open() {
        let shared = Arc::new(Shared::new());
        let guard = StopShare(shared.clone());
        assert!(shared.active());
        drop(guard);
        assert!(!shared.active());
        assert!(shared.check().is_err());
    }
}
