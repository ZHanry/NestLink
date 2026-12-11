//! Synchronous Win32 allocations live on one owned normal-user thread. The
//! HWND callback never borrows the GUI and its Context outlives DestroyWindow.
use super::*;
use std::{
    sync::atomic::{AtomicIsize, AtomicU32},
    thread::{self, JoinHandle},
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, GetLastError, GlobalFree, HANDLE, HGLOBAL, HWND, LPARAM, LRESULT, RECT,
        SetLastError, WAIT_FAILED, WAIT_OBJECT_0, WPARAM,
    },
    Graphics::Gdi::{
        BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateBitmap, CreateDIBSection, DIB_RGB_COLORS,
        DeleteObject,
    },
    System::{
        DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData},
        LibraryLoader::GetModuleHandleW,
        Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock},
        Threading::{CreateEventW, INFINITE, SetEvent},
    },
    UI::{
        Shell::{
            NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIIF_RESPECT_QUIET_TIME, NIM_ADD,
            NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW, NOTIFYICONIDENTIFIER, Shell_NotifyIconGetRect,
            Shell_NotifyIconW,
        },
        WindowsAndMessaging::*,
    },
};
const CALLBACK: u32 = WM_APP + 17;
const REMOTE_REQUEST: u32 = WM_APP + 18;
const ATTENTION_TIMER: usize = 2;
static CLASS: AtomicU32 = AtomicU32::new(1);
struct StopEvent(AtomicIsize);
impl StopEvent {
    fn create() -> io::Result<Arc<Self>> {
        // SAFETY: an unnamed manual-reset event is process-local and starts nonsignaled.
        let handle = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Arc::new(Self(AtomicIsize::new(handle as isize))))
    }
    fn signal(&self) {
        let handle = self.0.load(Ordering::Acquire) as HANDLE;
        if !handle.is_null() {
            unsafe {
                SetEvent(handle);
            }
        }
    }
    fn handle(&self) -> HANDLE {
        self.0.load(Ordering::Acquire) as HANDLE
    }
}
impl Drop for StopEvent {
    fn drop(&mut self) {
        let handle = self.0.swap(0, Ordering::AcqRel) as HANDLE;
        if !handle.is_null() {
            unsafe {
                CloseHandle(handle);
            }
        }
    }
}
pub(super) struct Worker {
    window: Arc<AtomicIsize>,
    stop: Arc<StopEvent>,
    thread: Option<JoinHandle<()>>,
}
impl Worker {
    pub fn start(
        icon: Icon,
        labels: Labels,
        sink: Sink,
        available: Arc<AtomicBool>,
    ) -> io::Result<Self> {
        let window = Arc::new(AtomicIsize::new(0));
        let shared = window.clone();
        let stop = StopEvent::create()?;
        let thread_stop = stop.clone();
        let (ready, waiting) = std::sync::mpsc::sync_channel(1);
        let thread = thread::Builder::new()
            .name("nestlink-tray".into())
            .spawn(move || {
                let result = run(icon, labels, sink, available, shared, thread_stop, &ready);
                if let Err(error) = result {
                    let _ = ready.try_send(Err(error));
                }
            })?;
        let mut worker = Self {
            window,
            stop,
            thread: Some(thread),
        };
        match waiting.recv_timeout(STARTUP) {
            Ok(Ok(())) => Ok(worker),
            Ok(Err(error)) => {
                worker.stop();
                Err(error)
            }
            Err(_) => {
                worker.stop();
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "tray startup timed out",
                ))
            }
        }
    }
    pub fn present(&self) -> bool {
        let window = self.window.load(Ordering::Acquire) as HWND;
        if window.is_null() {
            return false;
        }
        let identity = NOTIFYICONIDENTIFIER {
            cbSize: std::mem::size_of::<NOTIFYICONIDENTIFIER>() as u32,
            hWnd: window,
            uID: 1,
            guidItem: unsafe { std::mem::zeroed() },
        };
        let mut rect = RECT::default();
        // SAFETY: a plain identity structure and initialized output; this call
        // consults Shell state and does not dereference our window Context.
        unsafe { Shell_NotifyIconGetRect(&identity, &mut rect) == 0 }
    }
    pub fn remote_request(&self, balloon: bool) {
        let window = self.window.load(Ordering::Acquire) as HWND;
        if !window.is_null() {
            // This message has no pointers or owned values and changes only presentation.
            unsafe {
                PostMessageW(window, REMOTE_REQUEST, usize::from(balloon), 0);
            }
        }
    }
    pub fn copy_code(&self, shortcut: DeviceShortcut) -> io::Result<()> {
        let window = self.window.load(Ordering::Acquire) as HWND;
        if window.is_null() {
            return Err(io::Error::other("the tray window is closed"));
        }
        let units: Vec<u16> = shortcut
            .display_code()
            .encode_utf16()
            .chain(Some(0))
            .collect();
        // SAFETY: use movable memory as required by CF_UNICODETEXT and lock it before writing.
        let memory = unsafe { GlobalAlloc(GMEM_MOVEABLE, std::mem::size_of_val(units.as_slice())) };
        if memory.is_null() {
            return Err(io::Error::last_os_error());
        }
        let mut memory = ClipboardMemory(memory);
        let pointer = unsafe { GlobalLock(memory.0) }.cast::<u16>();
        if pointer.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: source and destination are distinct and the allocation holds every UTF-16 unit.
        unsafe {
            std::ptr::copy_nonoverlapping(units.as_ptr(), pointer, units.len());
            SetLastError(0);
        }
        if unsafe { GlobalUnlock(memory.0) == 0 && GetLastError() != 0 } {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the tray owns a live HWND and the clipboard lock is kept on this calling thread.
        if unsafe { OpenClipboard(window) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let _clipboard = ClipboardLock;
        const CF_UNICODETEXT: u32 = 13;
        if unsafe { EmptyClipboard() } == 0
            || unsafe { SetClipboardData(CF_UNICODETEXT, memory.0) }.is_null()
        {
            return Err(io::Error::last_os_error());
        }
        // Windows owns the HGLOBAL after SetClipboardData succeeds.
        memory.0 = std::ptr::null_mut();
        Ok(())
    }
    pub fn stop(&mut self) {
        // The manual-reset event remains alive while either owner references it.
        // No recycled HWND or thread ID can receive a stop intended for us.
        self.stop.signal();
        if self.thread.as_ref().is_some_and(JoinHandle::is_finished)
            && let Some(thread) = self.thread.take()
        {
            let _ = thread.join();
        }
        // A stuck Shell call is not killed while it holds a callback. The
        // detached thread retains both its event and Context until it returns.
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.stop();
    }
}
struct ClipboardLock;
impl Drop for ClipboardLock {
    fn drop(&mut self) {
        // SAFETY: successful OpenClipboard was called on this thread.
        unsafe { CloseClipboard() };
    }
}
struct ClipboardMemory(HGLOBAL);
impl Drop for ClipboardMemory {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: unused movable memory still belongs to this scope.
            unsafe { GlobalFree(self.0) };
        }
    }
}
struct NativeIcon(HICON);
impl Drop for NativeIcon {
    fn drop(&mut self) {
        unsafe {
            DestroyIcon(self.0);
        }
    }
}
fn native_icon(icon: Icon) -> io::Result<NativeIcon> {
    let info = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: icon.width as i32,
            biHeight: -(icon.height as i32),
            biPlanes: 1,
            biBitCount: 32,
            biCompression: BI_RGB,
            ..Default::default()
        },
        ..Default::default()
    };
    let mut pixels = std::ptr::null_mut();
    // SAFETY: bounded 16..64 geometry; GDI returns a live DIB allocation. Both
    // temporary bitmaps are deleted after CreateIconIndirect copies their data.
    let bitmap = unsafe {
        CreateDIBSection(
            std::ptr::null_mut(),
            &info,
            DIB_RGB_COLORS,
            &mut pixels,
            std::ptr::null_mut(),
            0,
        )
    };
    if bitmap.is_null() {
        return Err(io::Error::last_os_error());
    }
    if pixels.is_null() {
        unsafe {
            DeleteObject(bitmap);
        }
        return Err(io::Error::other("tray DIB has no pixels"));
    }
    let target = unsafe { std::slice::from_raw_parts_mut(pixels.cast::<u8>(), icon.rgba.len()) };
    for (source, target) in icon.rgba.chunks_exact(4).zip(target.chunks_exact_mut(4)) {
        target.copy_from_slice(&[source[2], source[1], source[0], source[3]]);
    }
    let mask = unsafe {
        CreateBitmap(
            icon.width as i32,
            icon.height as i32,
            1,
            1,
            std::ptr::null(),
        )
    };
    if mask.is_null() {
        let error = io::Error::last_os_error();
        unsafe {
            DeleteObject(bitmap);
        }
        return Err(error);
    }
    let info = ICONINFO {
        fIcon: 1,
        hbmMask: mask,
        hbmColor: bitmap,
        ..Default::default()
    };
    let handle = unsafe { CreateIconIndirect(&info) };
    let error = io::Error::last_os_error();
    unsafe {
        DeleteObject(bitmap);
        DeleteObject(mask);
    }
    if handle.is_null() {
        Err(error)
    } else {
        Ok(NativeIcon(handle))
    }
}
struct Context {
    icon: NativeIcon,
    attention_icon: Option<NativeIcon>,
    attention: AtomicU32,
    labels: Labels,
    sink: Sink,
    available: Arc<AtomicBool>,
    taskbar: u32,
}

fn attention_icon(icon: &Icon) -> io::Result<NativeIcon> {
    let mut badge = Icon {
        width: icon.width,
        height: icon.height,
        rgba: icon.rgba.clone(),
    };
    let radius = (badge.width.min(badge.height) / 4) as i32;
    let cx = badge.width as i32 - radius;
    let cy = badge.height as i32 - radius;
    for (index, pixel) in badge.rgba.chunks_exact_mut(4).enumerate() {
        let dx = index as i32 % badge.width as i32 - cx;
        let dy = index as i32 / badge.width as i32 - cy;
        let distance = dx * dx + dy * dy;
        if distance < (radius - 1).pow(2) {
            pixel.copy_from_slice(&[229, 72, 77, 255]);
        } else if distance < radius * radius {
            pixel.copy_from_slice(&[255, 255, 255, 255]);
        }
    }
    native_icon(badge)
}

fn show_remote_request(window: HWND, context: &Context, balloon: bool) {
    if balloon {
        show_remote_request_balloon(window);
    }
    if let Some(icon) = &context.attention_icon {
        context.attention.store(5, Ordering::Release);
        notify(window, icon.0, NIM_MODIFY);
        unsafe {
            SetTimer(window, ATTENTION_TIMER, 300, None);
        }
    }
}
fn show_remote_request_balloon(window: HWND) {
    let mut data = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: window,
        uID: 1,
        uFlags: NIF_INFO,
        dwInfoFlags: NIIF_INFO | NIIF_RESPECT_QUIET_TIME,
        ..Default::default()
    };
    for (target, source) in data.szInfoTitle.iter_mut().zip("NestLink".encode_utf16()) {
        *target = source;
    }
    for (target, source) in data
        .szInfo
        .iter_mut()
        .zip("收到远程控制请求。".encode_utf16())
    {
        *target = source;
    }
    // The registered icon and notification fields remain live through the synchronous call.
    unsafe {
        Shell_NotifyIconW(NIM_MODIFY, &data);
    }
}
fn notify(window: HWND, icon: HICON, command: u32) -> bool {
    let mut data = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: window,
        uID: 1,
        uFlags: NIF_ICON | NIF_MESSAGE | NIF_TIP,
        uCallbackMessage: CALLBACK,
        hIcon: icon,
        ..Default::default()
    };
    for (target, source) in data.szTip.iter_mut().zip("NestLink".encode_utf16()) {
        *target = source;
    }
    // SAFETY: all icon/window resources outlive this synchronous Shell call.
    unsafe { Shell_NotifyIconW(command, &data) != 0 }
}
fn run(
    icon: Icon,
    labels: Labels,
    sink: Sink,
    available: Arc<AtomicBool>,
    window: Arc<AtomicIsize>,
    stop: Arc<StopEvent>,
    ready: &SyncSender<io::Result<()>>,
) -> io::Result<()> {
    let name: Vec<u16> = format!(
        "NestLinkV15Tray{}-{}\0",
        std::process::id(),
        CLASS.fetch_add(1, Ordering::Relaxed)
    )
    .encode_utf16()
    .collect();
    let instance = unsafe { GetModuleHandleW(std::ptr::null()) };
    let class = WNDCLASSW {
        lpfnWndProc: Some(callback),
        hInstance: instance,
        lpszClassName: name.as_ptr(),
        ..Default::default()
    };
    if unsafe { RegisterClassW(&class) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let attention_icon = attention_icon(&icon).ok();
    let icon = match native_icon(icon) {
        Ok(icon) => icon,
        Err(error) => {
            unsafe {
                UnregisterClassW(name.as_ptr(), instance);
            }
            return Err(error);
        }
    };
    let taskbar = unsafe {
        RegisterWindowMessageW(
            "TaskbarCreated\0"
                .encode_utf16()
                .collect::<Vec<_>>()
                .as_ptr(),
        )
    };
    let mut context = Box::new(Context {
        icon,
        attention_icon,
        attention: AtomicU32::new(0),
        labels,
        sink,
        available,
        taskbar,
    });
    // SAFETY: Box address is stable until after DestroyWindow; WM_NCCREATE
    // stores only that borrowed pointer. No callback transfers Box ownership.
    let handle = unsafe {
        CreateWindowExW(
            WS_EX_TOOLWINDOW,
            name.as_ptr(),
            name.as_ptr(),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            instance,
            (&mut *context as *mut Context).cast(),
        )
    };
    if handle.is_null() {
        let error = io::Error::last_os_error();
        unsafe {
            UnregisterClassW(name.as_ptr(), instance);
        }
        return Err(error);
    }
    window.store(handle as isize, Ordering::Release);
    context
        .available
        .store(notify(handle, context.icon.0, NIM_ADD), Ordering::Release);
    unsafe {
        SetTimer(handle, 1, 1000, None);
    }
    if ready.send(Ok(())).is_err() {
        unsafe {
            DestroyWindow(handle);
        }
    } else {
        let mut message = MSG::default();
        let event = stop.handle();
        let mut quit = false;
        loop {
            // SAFETY: `event` is a live manual-reset handle owned by the Worker
            // and this thread; the queue mask wakes the pump for window input.
            let wait = unsafe {
                MsgWaitForMultipleObjectsEx(1, &event, INFINITE, QS_ALLINPUT, MWMO_INPUTAVAILABLE)
            };
            if wait == WAIT_OBJECT_0 {
                break;
            }
            if wait == WAIT_FAILED {
                break;
            }
            if wait == WAIT_OBJECT_0 + 1 {
                while unsafe { PeekMessageW(&mut message, std::ptr::null_mut(), 0, 0, PM_REMOVE) }
                    != 0
                {
                    if message.message == WM_QUIT {
                        quit = true;
                        break;
                    }
                    unsafe {
                        TranslateMessage(&message);
                        DispatchMessageW(&message);
                    }
                }
                if quit {
                    break;
                }
            }
        }
        // Stop events and wait failures both converge on worker-owned teardown.
        if unsafe { IsWindow(handle) } != 0 {
            unsafe {
                DestroyWindow(handle);
            }
        }
    }
    context.available.store(false, Ordering::Release);
    window.store(0, Ordering::Release);
    unsafe {
        UnregisterClassW(name.as_ptr(), instance);
    }
    Ok(())
}
unsafe extern "system" fn callback(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if message == WM_NCCREATE {
        // SAFETY: CreateWindowExW supplied a live CREATESTRUCTW and our stable
        // borrowed Context pointer; it is cleared during WM_NCDESTROY.
        let creation = unsafe { &*(lparam as *const CREATESTRUCTW) };
        unsafe {
            SetWindowLongPtrW(window, GWLP_USERDATA, creation.lpCreateParams as isize);
        }
    }
    let pointer = unsafe { GetWindowLongPtrW(window, GWLP_USERDATA) } as *mut Context;
    if !pointer.is_null() {
        // All callback access is shared. Shell and menu APIs can synchronously
        // reenter this procedure, so creating `&mut Context` here would violate
        // Rust's aliasing rules even though the event thread is single-threaded.
        let context = unsafe { &*pointer };
        if message == context.taskbar && context.taskbar != 0 {
            context
                .available
                .store(notify(window, context.icon.0, NIM_ADD), Ordering::Release);
            return 0;
        }
        match message {
            REMOTE_REQUEST => {
                show_remote_request(window, context, wparam != 0);
                return 0;
            }
            WM_TIMER if wparam == ATTENTION_TIMER => {
                let remaining = context.attention.load(Ordering::Acquire);
                if remaining <= 1 {
                    context.attention.store(0, Ordering::Release);
                    notify(window, context.icon.0, NIM_MODIFY);
                    unsafe {
                        KillTimer(window, ATTENTION_TIMER);
                    }
                } else {
                    context.attention.store(remaining - 1, Ordering::Release);
                    let icon = if remaining % 2 == 0 {
                        context.attention_icon.as_ref().unwrap_or(&context.icon)
                    } else {
                        &context.icon
                    };
                    notify(window, icon.0, NIM_MODIFY);
                }
                return 0;
            }
            WM_TIMER => {
                if !context.available.load(Ordering::Acquire) {
                    context
                        .available
                        .store(notify(window, context.icon.0, NIM_ADD), Ordering::Release);
                }
                return 0;
            }
            CALLBACK => {
                match lparam as u32 {
                    WM_LBUTTONUP | WM_LBUTTONDBLCLK => context.sink.send(Action::Open),
                    WM_RBUTTONUP => unsafe { menu(window, context) },
                    _ => {}
                }
                return 0;
            }
            WM_CLOSE => {
                unsafe {
                    DestroyWindow(window);
                }
                return 0;
            }
            WM_DESTROY => {
                notify(window, context.icon.0, NIM_DELETE);
                context.available.store(false, Ordering::Release);
                unsafe {
                    PostQuitMessage(0);
                }
                return 0;
            }
            WM_NCDESTROY => unsafe {
                SetWindowLongPtrW(window, GWLP_USERDATA, 0);
            },
            _ => {}
        }
    }
    unsafe { DefWindowProcW(window, message, wparam, lparam) }
}
unsafe fn menu(window: HWND, context: &Context) {
    let menu = unsafe { CreatePopupMenu() };
    if menu.is_null() {
        return;
    }
    let open: Vec<u16> = context.labels.open.encode_utf16().chain(Some(0)).collect();
    let exit: Vec<u16> = context.labels.exit.encode_utf16().chain(Some(0)).collect();
    let shortcut = context
        .sink
        .device_shortcut
        .lock()
        .ok()
        .and_then(|entry| *entry);
    let code_label: Option<Vec<u16>> = shortcut.map(|entry| {
        format!("{}  {}", entry.label, entry.display_code())
            .encode_utf16()
            .chain(Some(0))
            .collect()
    });
    let remote_label: Option<Vec<u16>> = shortcut.map(|entry| {
        let label = if entry.remote_control_paused {
            "允许远程控制本机"
        } else {
            "暂停远程控制本机"
        };
        label.encode_utf16().chain(Some(0)).collect()
    });
    unsafe {
        AppendMenuW(menu, MF_STRING, 1, open.as_ptr());
        if let Some(label) = &code_label {
            AppendMenuW(menu, MF_STRING, 3, label.as_ptr());
        }
        if let Some(label) = &remote_label {
            AppendMenuW(menu, MF_STRING, 4, label.as_ptr());
        }
        AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
        AppendMenuW(menu, MF_STRING, 2, exit.as_ptr());
    }
    let mut point = windows_sys::Win32::Foundation::POINT::default();
    if unsafe { GetCursorPos(&mut point) } != 0 {
        unsafe {
            SetForegroundWindow(window);
        }
        let chosen = unsafe {
            TrackPopupMenu(
                menu,
                TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
                point.x,
                point.y,
                0,
                window,
                std::ptr::null(),
            )
        };
        match chosen {
            1 => context.sink.send(Action::Open),
            2 => context.sink.send(Action::Exit),
            3 => {
                if let Some(shortcut) = shortcut {
                    context.sink.send(Action::CopyDeviceCode(shortcut.code));
                }
            }
            4 => {
                if let Some(shortcut) = shortcut {
                    context.sink.send(Action::AllowRemoteControl {
                        generation: shortcut.generation,
                        enabled: shortcut.remote_control_paused,
                    });
                }
            }
            _ => {}
        }
        unsafe {
            PostMessageW(window, WM_NULL, 0, 0);
        }
    }
    // SAFETY: menu is worker-local and TrackPopupMenu has returned.
    unsafe {
        DestroyMenu(menu);
    }
}
