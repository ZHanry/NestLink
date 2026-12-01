//! Safe owner for the replaceable Windows MiniRTC ABI. The SDK authenticates
//! signaling, supplies ICE credentials and enforces the live session lease.
#![allow(unsafe_code)]

use libloading::os::windows::Library;
use std::ffi::{CString, c_char, c_void};
use std::io;
use std::ptr::NonNull;
use std::sync::{OnceLock, mpsc};
use std::thread;

#[repr(C)]
#[derive(Default)]
struct RawHeader {
    kind: u32,
    width: u32,
    height: u32,
    bytes: u32,
    source: Source,
}

#[repr(transparent)]
struct Source([u8; 64]);

impl Default for Source {
    fn default() -> Self {
        Self([0; 64])
    }
}

type Handle = *mut c_void;
type Open = unsafe extern "C" fn(*const u8, usize) -> Handle;
type Start = unsafe extern "C" fn(Handle) -> i32;
type Remote = unsafe extern "C" fn(Handle, *const u8, usize) -> i32;
type Poll = unsafe extern "C" fn(Handle, *mut RawHeader, *mut u8, usize) -> i32;
type SendData = unsafe extern "C" fn(Handle, *const c_char, *const u8, usize) -> i32;
type Video = unsafe extern "C" fn(Handle, u32, u32, *const u8, usize) -> i32;
type VideoSettings = unsafe extern "C" fn(Handle, i32, i32, i32) -> i32;
type Close = unsafe extern "C" fn(Handle);

struct Api {
    _library: Library,
    open: Open,
    start: Start,
    remote: Remote,
    poll: Poll,
    send: SendData,
    video: Video,
    video_bgra: Video,
    keyframe: Start,
    video_settings: VideoSettings,
    audio: Remote,
    close: Close,
}

fn error() -> io::Error {
    io::Error::other("MiniRTC transport rejected the operation")
}

impl Api {
    fn load() -> io::Result<Self> {
        let exe = std::env::current_exe()?;
        let path = exe.parent().ok_or_else(error)?.join("nestlink_minirtc.dll");
        // Only the application's directory and System32 can supply dependencies.
        // SAFETY: the ABI is verified before resolving the versioned API, all
        // function signatures below match the shipped C header, and the library
        // remains loaded through the lifetime of its workers and callbacks.
        unsafe {
            let library =
                Library::load_with_flags(&path, 0x100 | 0x800).map_err(io::Error::other)?;
            let version = library
                .get::<unsafe extern "C" fn() -> u32>(b"nl_rtc_abi\0")
                .map_err(io::Error::other)?;
            if version() != 1 {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "MiniRTC ABI version",
                ));
            }
            Ok(Self {
                open: *library.get(b"nl_rtc_open\0").map_err(io::Error::other)?,
                start: *library.get(b"nl_rtc_start\0").map_err(io::Error::other)?,
                remote: *library.get(b"nl_rtc_remote\0").map_err(io::Error::other)?,
                poll: *library.get(b"nl_rtc_poll\0").map_err(io::Error::other)?,
                send: *library.get(b"nl_rtc_send\0").map_err(io::Error::other)?,
                video: *library.get(b"nl_rtc_video\0").map_err(io::Error::other)?,
                video_bgra: *library
                    .get(b"nl_rtc_video_bgra\0")
                    .map_err(io::Error::other)?,
                keyframe: *library
                    .get(b"nl_rtc_keyframe\0")
                    .map_err(io::Error::other)?,
                video_settings: *library
                    .get(b"nl_rtc_video_settings\0")
                    .map_err(io::Error::other)?,
                audio: *library.get(b"nl_rtc_audio\0").map_err(io::Error::other)?,
                close: *library.get(b"nl_rtc_close\0").map_err(io::Error::other)?,
                _library: library,
            })
        }
    }
}

fn api() -> io::Result<&'static Api> {
    static API: OnceLock<Result<Api, String>> = OnceLock::new();
    API.get_or_init(|| Api::load().map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|e| io::Error::other(e.clone()))
}

pub fn available() -> bool {
    api().is_ok()
}

pub enum Event {
    Signal(Vec<u8>),
    State(u8),
    Data {
        label: String,
        payload: Vec<u8>,
    },
    Video {
        width: u32,
        height: u32,
        nv12: Vec<u8>,
    },
    Audio(Vec<u8>),
    Stats(Vec<u8>),
}

struct Peer {
    api: &'static Api,
    handle: NonNull<c_void>,
}

impl Drop for Peer {
    fn drop(&mut self) {
        // SAFETY: only this worker owns this handle; all previous calls returned.
        unsafe { (self.api.close)(self.handle.as_ptr()) };
    }
}

impl Peer {
    fn open(config: &[u8]) -> io::Result<Self> {
        let api = api()?;
        // SAFETY: config is borrowed until the function returns. MiniRTC copies it.
        let handle = unsafe { (api.open)(config.as_ptr(), config.len()) };
        let peer = Self {
            api,
            handle: NonNull::new(handle).ok_or_else(error)?,
        };
        // SAFETY: valid, unique handle on its owner thread.
        if unsafe { (api.start)(peer.handle.as_ptr()) } != 0 {
            return Err(error());
        }
        Ok(peer)
    }

    fn poll(&self) -> io::Result<Option<Event>> {
        let mut header = RawHeader::default();
        let ptr = self.handle.as_ptr();
        // SAFETY: the ABI accepts a null output buffer for the size probe.
        let status = unsafe { (self.api.poll)(ptr, &mut header, std::ptr::null_mut(), 0) };
        if status == 0 {
            return Ok(None);
        }
        if status < 0 {
            return Err(status_error(status));
        }
        if status != 2 || header.bytes == 0 || header.bytes > 32 * 1024 * 1024 {
            return Err(error());
        }
        let mut bytes = vec![0; header.bytes as usize];
        // SAFETY: the worker is the sole consumer; the probed entry stays queued.
        let status = unsafe { (self.api.poll)(ptr, &mut header, bytes.as_mut_ptr(), bytes.len()) };
        if status != 1 {
            return Err(status_error(status));
        }
        let label_len = header
            .source
            .0
            .iter()
            .position(|b| *b == 0)
            .ok_or_else(error)?;
        let label = std::str::from_utf8(&header.source.0[..label_len]).map_err(io::Error::other)?;
        let event = match header.kind {
            1 => Event::Signal(bytes),
            2 if bytes.len() == 1 => Event::State(bytes[0]),
            3 => Event::Data {
                label: label.to_owned(),
                payload: bytes,
            },
            4 => Event::Video {
                width: header.width,
                height: header.height,
                nv12: bytes,
            },
            5 => Event::Audio(bytes),
            6 => Event::Stats(bytes),
            _ => return Err(error()),
        };
        Ok(Some(event))
    }
}

type Work = Box<dyn FnOnce(&Peer) + Send>;
/// The C++ handle stays on one dedicated OS thread including destruction.
pub struct Transport {
    requests: Option<mpsc::SyncSender<Work>>,
    worker: Option<thread::JoinHandle<()>>,
}

impl Transport {
    pub fn open(config: zeroize::Zeroizing<Vec<u8>>) -> io::Result<Self> {
        let (requests, pending) = mpsc::sync_channel::<Work>(8);
        let (report, ready) = mpsc::channel();
        let worker = thread::Builder::new()
            .name("nestlink-minirtc".into())
            .spawn(move || {
                let peer = Peer::open(&config);
                drop(config);
                match peer {
                    Ok(peer) => {
                        if report.send(Ok(())).is_ok() {
                            for op in pending {
                                op(&peer);
                            }
                        }
                    }
                    Err(e) => {
                        let _ = report.send(Err(e));
                    }
                }
            })?;
        let transport = Self {
            requests: Some(requests),
            worker: Some(worker),
        };
        ready.recv().map_err(io::Error::other)??;
        Ok(transport)
    }

    fn call<T: Send + 'static>(
        &self,
        operation: impl FnOnce(&Peer) -> io::Result<T> + Send + 'static,
    ) -> io::Result<T> {
        let (reply, receiver) = mpsc::channel();
        self.requests
            .as_ref()
            .ok_or_else(error)?
            .send(Box::new(move |p| {
                let _ = reply.send(operation(p));
            }))
            .map_err(|_| error())?;
        receiver.recv().map_err(io::Error::other)?
    }
    pub fn poll(&self) -> io::Result<Option<Event>> {
        self.call(Peer::poll)
    }
    pub fn accept_verified_signal(&self, signal: Vec<u8>) -> io::Result<()> {
        self.call(move |p| {
            // SAFETY: all ABI operations run within the unique peer worker and buffers
            // remain alive for the entire synchronous call.
            checked(unsafe { (p.api.remote)(p.handle.as_ptr(), signal.as_ptr(), signal.len()) })
        })
    }
    pub fn send(&self, label: &str, bytes: Vec<u8>) -> io::Result<()> {
        let source = CString::new(label).map_err(io::Error::other)?;
        self.call(move |p| {
            checked(unsafe {
                (p.api.send)(
                    p.handle.as_ptr(),
                    source.as_ptr(),
                    bytes.as_ptr(),
                    bytes.len(),
                )
            })
        })
    }
    pub fn video(&self, width: u32, height: u32, nv12: Vec<u8>) -> io::Result<()> {
        self.call(move |p| {
            checked(unsafe {
                (p.api.video)(p.handle.as_ptr(), width, height, nv12.as_ptr(), nv12.len())
            })
        })
    }
    pub fn audio(&self, pcm: Vec<u8>) -> io::Result<()> {
        self.call(move |p| {
            checked(unsafe { (p.api.audio)(p.handle.as_ptr(), pcm.as_ptr(), pcm.len()) })
        })
    }
    pub fn video_bgra(
        &self,
        width: u32,
        height: u32,
        pixels: zeroize::Zeroizing<Vec<u8>>,
    ) -> io::Result<()> {
        self.call(move |p| {
            checked(unsafe {
                (p.api.video_bgra)(
                    p.handle.as_ptr(),
                    width,
                    height,
                    pixels.as_ptr(),
                    pixels.len(),
                )
            })
        })
    }
    pub fn keyframe(&self) -> io::Result<()> {
        self.call(|p| checked(unsafe { (p.api.keyframe)(p.handle.as_ptr()) }))
    }
    pub fn video_settings(&self, quality: i32, fps: i32, preference: i32) -> io::Result<()> {
        self.call(move |p| {
            checked(unsafe { (p.api.video_settings)(p.handle.as_ptr(), quality, fps, preference) })
        })
    }
}

fn checked(status: i32) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(status_error(status))
    }
}

fn status_error(status: i32) -> io::Error {
    if status == -2 {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "MiniRTC selected path changed",
        )
    } else {
        error()
    }
}

impl Drop for Transport {
    fn drop(&mut self) {
        self.requests.take();
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
