//! A bounded client bridge for native windows connected to the local daemon.
pub mod connection;
pub mod picker;
pub mod service_certificate;
use nestlink_app_core::{
    LocalServiceHostPreview, NativeDisplayRequest, NativeDisplayState, NativeInputAction,
    NativeInputBinding, NativeInputLayout, NativeSessionBinding, OperationId, Snapshot,
};
use nestlink_app_ipc::{
    Client, NativeInputClient, NativeVideoBinding, NativeVideoMessage, VideoClient,
    wire::{Command, ExitResult, Reply, Response, SensitiveReply},
};
use nestlink_protocol::native_quality::{Adjustment, Status as QualityStatus};
#[cfg(test)]
use nestlink_protocol::webrtc::quality::VideoSettings;
use std::{
    collections::VecDeque,
    io,
    path::{Path, PathBuf},
    process::{Child, Command as Process},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, Receiver, SyncSender},
    },
    time::Duration,
};

const DAEMON_STARTUP_BUDGET: Duration = Duration::from_secs(10);
const VIDEO_STATE_POLL: Duration = Duration::from_millis(50);
const VIDEO_RETRY_DELAY: Duration = Duration::from_secs(1);
const INPUT_STATE_POLL: Duration = Duration::from_millis(100);
const INPUT_RETRY_DELAY: Duration = Duration::from_millis(250);
const INPUT_QUEUE_CAPACITY: usize = 128;

/// Notify a UI toolkit that a new daemon snapshot or event is available.
pub type Wake = Arc<dyn Fn() + Send + Sync>;

pub fn local_capabilities() -> Vec<String> {
    if cfg!(any(windows, target_os = "linux")) {
        ["controller", "host", "vp8", "opus"]
            .map(str::to_owned)
            .to_vec()
    } else {
        Vec::new()
    }
}

pub fn default_state_directory() -> io::Result<PathBuf> {
    #[cfg(windows)]
    let parent = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    #[cfg(not(windows))]
    let parent = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|value| PathBuf::from(value).join(".local/state"))
        });
    let parent = parent.ok_or_else(|| io::Error::other("user state location unavailable"))?;
    if !parent.is_absolute() {
        return Err(io::Error::other("user state location must be absolute"));
    }
    // The daemon and IPC lease validate the final private directory.
    std::fs::create_dir_all(&parent)?;
    Ok(parent.join("NestLink-v15"))
}

pub enum Notice {
    Connected,
    PrivilegedInput {
        submission_id: Option<u64>,
        runtime_id: String,
        generation: u64,
        result: nestlink_app_ipc::privileged_input::PrivilegedInputResult,
    },
    NativeNetworkConfigured {
        submission_id: Option<u64>,
        runtime_id: String,
        result:
            Result<nestlink_app_core::NativeNetworkSettings, nestlink_app_core::NativeNetworkError>,
    },
    Accepted {
        submission_id: u64,
        operation_id: OperationId,
    },
    Completed {
        submission_id: Option<u64>,
        result: nestlink_app_core::OperationResult,
        sensitive: Option<SensitiveReply>,
    },
    Rejected {
        submission_id: Option<u64>,
        reason: nestlink_app_ipc::wire::Rejection,
    },
    Exited(ExitResult),
    NativeDownloadRecovery {
        submission_id: Option<u64>,
        runtime_id: String,
        generation: u64,
        result: nestlink_protocol::file_recovery::DownloadRecoveryReply,
    },
    NativeFiles {
        submission_id: Option<u64>,
        runtime_id: String,
        binding: nestlink_app_core::NativeSessionBinding,
        generation: u64,
        result: nestlink_app_ipc::files::NativeFileReply,
    },
    BrowserHostData {
        submission_id: Option<u64>,
        binding: nestlink_app_core::BrowserHostBinding,
        generation: u64,
        result: nestlink_app_ipc::browser_data::BrowserHostDataReply,
    },
    LocalServiceHostPreview {
        submission_id: u64,
        preview: LocalServiceHostPreview,
    },
    LocalServiceHostStopped {
        submission_id: u64,
        accepted: bool,
    },
    NativeClipboard {
        submission_id: Option<u64>,
        generation: u64,
        result: Reply,
    },
    Disconnected,
}
pub enum VideoUpdate {
    Connecting(NativeVideoBinding),
    Message(NativeVideoMessage),
    Disconnected(Option<NativeVideoBinding>),
}
pub use nestlink_app_ipc::compressed_video::{
    ClientControl as CompressedVideoFeedback, CompressedContext,
};
// These updates are consumed by the Windows native GPU presenter.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
pub enum CompressedVideoUpdate {
    #[cfg(windows)]
    SharedPreparing {
        context: nestlink_app_ipc::shared_video::SharedVideoContext,
        ring: nestlink_app_core::TransferredSurfaceRing,
    },
    #[cfg(windows)]
    SharedFrame(nestlink_app_ipc::shared_video::ImportedSharedFrame),
    Preparing {
        context: CompressedContext,
        width: u32,
        height: u32,
    },
    AccessUnit {
        context: CompressedContext,
        delivery_sequence: u64,
        native_sequence: u64,
        pts_90khz: u64,
        due_qpc: u64,
        not_after_qpc: u64,
        keyframe: bool,
        payload: zeroize::Zeroizing<Vec<u8>>,
    },
    Stopped,
}
struct CompressedBridgeState {
    enabled: tokio::sync::watch::Sender<bool>,
    updates: Mutex<VecDeque<CompressedVideoUpdate>>,
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    feedback: tokio::sync::mpsc::Sender<CompressedVideoFeedback>,
    deadline: AtomicU64,
}
impl CompressedBridgeState {
    fn new() -> (
        Arc<Self>,
        tokio::sync::mpsc::Receiver<CompressedVideoFeedback>,
    ) {
        let (feedback, rx) = tokio::sync::mpsc::channel(32);
        (
            Arc::new(Self {
                enabled: tokio::sync::watch::channel(false).0,
                updates: Mutex::new(VecDeque::new()),
                feedback,
                deadline: AtomicU64::new(0),
            }),
            rx,
        )
    }
    fn stop(&self) {
        self.deadline.store(0, Ordering::Release);
        if let Ok(mut q) = self.updates.lock() {
            q.clear();
            q.push_back(CompressedVideoUpdate::Stopped);
        }
    }
}
#[derive(Clone)]
pub struct InputLayoutUpdate {
    pub runtime_id: String,
    pub ui_generation: u64,
    pub layout: NativeInputLayout,
}
struct QueuedInput {
    generation: u64,
    binding: NativeInputBinding,
    action: NativeInputAction,
}
#[derive(Clone)]
struct InputRelease {
    generation: u64,
    binding: NativeInputBinding,
}
#[derive(Default)]
struct DisplayMailbox {
    state: Option<NativeDisplayState>,
    local_pending: Option<NativeDisplayRequest>,
    queued_quality: Option<(u64, nestlink_app_core::DisplaySelection)>,
}
type SharedDisplays = Arc<Mutex<DisplayMailbox>>;
struct NativeMediaContext {
    runtime_id: Arc<Mutex<Option<String>>>,
    displays: SharedDisplays,
}
struct InputWorkerContext {
    directory: PathBuf,
    snapshot: Arc<Mutex<Arc<Snapshot>>>,
    layout_state: Arc<Mutex<Option<InputLayoutUpdate>>>,
    displays: SharedDisplays,
    context: Wake,
    runtime_id: Arc<Mutex<Option<String>>>,
}
struct QueuedCommand {
    submission_id: u64,
    generation: u64,
    command: Command,
}
pub struct Bridge {
    // The UI-facing compressed APIs below have a Windows-only consumer.
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    compressed: Arc<CompressedBridgeState>,
    #[cfg(any(test, feature = "test-support"))]
    layout_commands: Option<Receiver<QueuedCommand>>,
    #[cfg(any(test, feature = "test-support"))]
    layout_notices: Option<SyncSender<Notice>>,
    commands: SyncSender<QueuedCommand>,
    next_submission_id: AtomicU64,
    notices: Receiver<Notice>,
    snapshot: Arc<Mutex<Arc<Snapshot>>>,
    displays: SharedDisplays,
    video_update: Arc<Mutex<Option<VideoUpdate>>>,
    video_interest: tokio::sync::watch::Sender<bool>,
    video_stop: tokio::sync::watch::Sender<bool>,
    runtime_id: Arc<Mutex<Option<String>>>,
    video_thread: Option<std::thread::JoinHandle<()>>,
    input_commands: tokio::sync::mpsc::Sender<QueuedInput>,
    input_interest: tokio::sync::watch::Sender<bool>,
    input_stop: tokio::sync::watch::Sender<bool>,
    input_release: tokio::sync::watch::Sender<Option<InputRelease>>,
    input_layout: Arc<Mutex<Option<InputLayoutUpdate>>>,
    input_thread: Option<std::thread::JoinHandle<()>>,
}
impl Bridge {
    /// Layout tests render the real workspace without starting a daemon or media workers.
    #[cfg(any(test, feature = "test-support"))]
    pub fn for_layout(snapshot: Snapshot) -> Self {
        let (commands, _) = mpsc::sync_channel(16);
        let (layout_notices, notices) = mpsc::sync_channel(32);
        Self {
            compressed: CompressedBridgeState::new().0,
            layout_commands: None,
            layout_notices: Some(layout_notices),
            commands,
            next_submission_id: AtomicU64::new(1),
            notices,
            snapshot: Arc::new(Mutex::new(Arc::new(snapshot))),
            displays: Arc::new(Mutex::new(DisplayMailbox::default())),
            video_update: Arc::new(Mutex::new(None)),
            video_interest: tokio::sync::watch::channel(false).0,
            video_stop: tokio::sync::watch::channel(false).0,
            runtime_id: Arc::new(Mutex::new(None)),
            video_thread: None,
            input_commands: tokio::sync::mpsc::channel(INPUT_QUEUE_CAPACITY).0,
            input_interest: tokio::sync::watch::channel(false).0,
            input_stop: tokio::sync::watch::channel(false).0,
            input_release: tokio::sync::watch::channel(None).0,
            input_layout: Arc::new(Mutex::new(None)),
            input_thread: None,
        }
    }

    #[cfg(any(test, feature = "test-support"))]
    pub fn layout_snapshot(&mut self, snapshot: Snapshot) {
        *self
            .snapshot
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Arc::new(snapshot);
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn layout_runtime_id(&mut self, runtime_id: Option<String>) {
        *self
            .runtime_id
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = runtime_id;
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn layout_enable_commands(&mut self) {
        let (commands, receiver) = mpsc::sync_channel(16);
        self.commands = commands;
        self.layout_commands = Some(receiver);
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn layout_submission(&self) -> Option<(u64, Command)> {
        self.layout_commands
            .as_ref()?
            .try_recv()
            .ok()
            .map(|queued| (queued.submission_id, queued.command))
    }
    #[cfg(any(test, feature = "test-support"))]
    pub fn layout_notice(&self, notice: Notice) {
        let Some(sender) = self.layout_notices.as_ref() else {
            panic!("layout notice channel is unavailable");
        };
        sender
            .try_send(notice)
            .unwrap_or_else(|_| panic!("layout notice queue full"));
    }

    pub fn start(directory: PathBuf, context: Wake) -> Self {
        Self::open(directory, context, true)
    }

    /// Attach to an existing daemon for a session handed off by the workspace.
    pub fn attach(directory: PathBuf, context: Wake) -> Self {
        Self::open(directory, context, false)
    }

    fn open(directory: PathBuf, context: Wake, start_daemon: bool) -> Self {
        let (compressed, compressed_feedback) = CompressedBridgeState::new();
        let video_compressed = compressed.clone();
        let (commands, incoming) = mpsc::sync_channel(16);
        let (outgoing, notices) = mpsc::sync_channel(32);
        let snapshot = Arc::new(Mutex::new(Arc::new(Snapshot::default())));
        let video_update = Arc::new(Mutex::new(None));
        let (video_interest, video_interest_rx) = tokio::sync::watch::channel(false);
        let (video_stop, video_stop_rx) = tokio::sync::watch::channel(false);
        let (input_commands, input_command_rx) = tokio::sync::mpsc::channel(INPUT_QUEUE_CAPACITY);
        let (input_interest, input_interest_rx) = tokio::sync::watch::channel(false);
        let (input_stop, input_stop_rx) = tokio::sync::watch::channel(false);
        let (input_release, input_release_rx) = tokio::sync::watch::channel(None);
        let runtime_id = Arc::new(Mutex::new(None));
        let displays = Arc::new(Mutex::new(DisplayMailbox::default()));
        let main_displays = displays.clone();
        let video_displays = displays.clone();
        let input_displays = displays.clone();
        let main_runtime_id = runtime_id.clone();
        let video_runtime_id = runtime_id.clone();
        let shared = snapshot.clone();
        let video_snapshot = snapshot.clone();
        let video_events = video_update.clone();
        let video_directory = directory.clone();
        let video_context = context.clone();
        let input_runtime_id = runtime_id.clone();
        let input_snapshot = snapshot.clone();
        let input_directory = directory.clone();
        let input_context = context.clone();
        let input_layout = Arc::new(Mutex::new(None));
        let input_layout_worker = input_layout.clone();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            let finished = match runtime {
                Ok(runtime) => runtime.block_on(run(
                    directory,
                    start_daemon,
                    context.clone(),
                    incoming,
                    outgoing.clone(),
                    shared.clone(),
                    NativeMediaContext {
                        runtime_id: main_runtime_id.clone(),
                        displays: main_displays.clone(),
                    },
                )),
                Err(_) => Err(io::Error::other("UI IPC runtime could not start")),
            };
            if let Ok(mut current) = main_runtime_id.lock() {
                *current = None;
            }
            if finished.is_err() {
                if let Ok(mut view) = shared.lock() {
                    *view = Arc::new(Snapshot::default());
                }
                let _ = outgoing.try_send(Notice::Disconnected);
                context();
            }
        });
        let video_thread = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            if let Ok(runtime) = runtime {
                runtime.block_on(run_video(
                    video_directory,
                    video_snapshot,
                    video_events,
                    video_interest_rx,
                    video_stop_rx,
                    video_context,
                    NativeMediaContext {
                        runtime_id: video_runtime_id,
                        displays: video_displays,
                    },
                    video_compressed,
                    compressed_feedback,
                ));
            }
        });
        let input_thread = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build();
            if let Ok(runtime) = runtime {
                runtime.block_on(run_input(
                    InputWorkerContext {
                        directory: input_directory,
                        snapshot: input_snapshot,
                        layout_state: input_layout_worker,
                        displays: input_displays,
                        context: input_context,
                        runtime_id: input_runtime_id,
                    },
                    input_command_rx,
                    input_interest_rx,
                    input_stop_rx,
                    input_release_rx,
                ));
            }
        });
        Self {
            compressed,
            #[cfg(any(test, feature = "test-support"))]
            layout_commands: None,
            #[cfg(any(test, feature = "test-support"))]
            layout_notices: None,
            commands,
            next_submission_id: AtomicU64::new(1),
            notices,
            snapshot,
            video_update,
            displays,
            video_interest,
            video_stop,
            runtime_id,
            video_thread: Some(video_thread),
            input_commands,
            input_interest,
            input_stop,
            input_release,
            input_layout,
            input_thread: Some(input_thread),
        }
    }
    pub fn native_displays(&self) -> Option<NativeDisplayState> {
        let mailbox = self.displays.lock().ok()?;
        let mut state = mailbox.state.clone()?;
        if mailbox.local_pending.is_some() {
            state.pending = mailbox.local_pending.clone();
        }
        if let Some(quality) = state.video_settings.as_mut()
            && mailbox
                .queued_quality
                .as_ref()
                .is_some_and(|(_, selection)| selection == &quality.selection)
        {
            quality.status = QualityStatus::Waiting;
        }
        let snapshot = self.snapshot();
        let session = snapshot.native_session.data.as_ref()?;
        if session.status != nestlink_app_core::NativeSessionStatus::Connected
            || !state.catalog.as_ref().is_some_and(|catalog| {
                catalog.request_id == session.request_id
                    && catalog.connection_generation == session.connection_generation
            })
        {
            return None;
        }
        Some(state)
    }
    pub fn set_native_video_settings(
        &self,
        generation: u64,
        selection: &nestlink_app_core::DisplaySelection,
        settings: impl Into<Adjustment>,
    ) -> bool {
        let settings = settings.into();
        let view = self.snapshot();
        if view.generation != generation
            || !view.native_session.data.as_ref().is_some_and(|session| {
                session.status == nestlink_app_core::NativeSessionStatus::Connected
                    && session.request_id == selection.catalog.request_id
                    && session.connection_generation == selection.catalog.connection_generation
            })
        {
            return false;
        }
        let Ok(mut mailbox) = self.displays.lock() else {
            return false;
        };
        let Some(state) = mailbox.state.as_ref() else {
            return false;
        };
        if mailbox.local_pending.is_some()
            || mailbox.queued_quality.is_some()
            || state.is_host
            || state.pending.is_some()
            || !state.catalog_acknowledged
            || state.catalog.as_ref() != Some(&selection.catalog)
            || state.selected.as_ref() != Some(selection)
            || !state.approved_sources.contains(&selection.source)
            || !state.video_settings.as_ref().is_some_and(|quality| {
                quality.selection == *selection
                    && quality.status != QualityStatus::Waiting
                    && quality.allows(settings)
            })
        {
            return false;
        }
        let command = Command::SetNativeVideoSettings {
            binding: NativeSessionBinding {
                request_id: selection.catalog.request_id.clone(),
                connection_generation: selection.catalog.connection_generation,
            },
            selection: selection.clone(),
            settings,
        };
        let Some(id) = self.submit_tracked(generation, command) else {
            return false;
        };
        mailbox.queued_quality = Some((id, selection.clone()));
        true
    }
    pub fn select_native_display(&self, generation: u64, source: u32) -> bool {
        let Some(state) = self.native_displays() else {
            return false;
        };
        if state.is_host || state.pending.is_some() || !state.approved_sources.contains(&source) {
            return false;
        }
        let Some(selected) = state.selected else {
            return false;
        };
        if source == selected.source {
            return true;
        }
        let Some(sequence) = selected
            .sequence
            .checked_add(1)
            .filter(|n| *n <= i64::MAX as u64)
        else {
            return false;
        };
        let request = NativeDisplayRequest {
            catalog: selected.catalog,
            sequence,
            source,
        };
        let binding = NativeSessionBinding {
            request_id: request.catalog.request_id.clone(),
            connection_generation: request.catalog.connection_generation,
        };
        if let Some(layout) = self.input_layout() {
            self.release_native_input(generation, layout.layout.binding);
        }
        if !self.submit(
            generation,
            Command::SelectNativeDisplay {
                binding,
                request: request.clone(),
            },
        ) {
            return false;
        }
        if let Ok(mut mailbox) = self.displays.lock() {
            mailbox.local_pending = Some(request);
        }
        if let Ok(mut layout) = self.input_layout.lock() {
            *layout = None;
        }
        if let Ok(mut update) = self.video_update.lock() {
            *update = Some(VideoUpdate::Disconnected(None));
        }
        true
    }
    pub fn snapshot(&self) -> Arc<Snapshot> {
        self.snapshot
            .lock()
            .map(|snapshot| snapshot.clone())
            .unwrap_or_else(|_| Arc::new(Snapshot::default()))
    }
    /// Capture the generation from the view that produced this click, before
    /// entering the queue. Reading a newer view at dequeue would relabel an
    /// action intended for a different account/server.
    pub fn submit(&self, generation: u64, command: Command) -> bool {
        self.submit_tracked(generation, command).is_some()
    }
    pub fn submit_tracked(&self, generation: u64, command: Command) -> Option<u64> {
        let submission_id = self.next_submission_id.fetch_add(1, Ordering::Relaxed);
        self.commands
            .try_send(QueuedCommand {
                submission_id,
                generation,
                command,
            })
            .ok()
            .map(|()| submission_id)
    }
    pub fn drain(&self) -> impl Iterator<Item = Notice> + '_ {
        self.notices.try_iter()
    }

    pub fn set_video_interest(&self, interested: bool) {
        self.video_interest.send_if_modified(|current| {
            if *current == interested {
                false
            } else {
                *current = interested;
                true
            }
        });
    }
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    pub fn enable_compressed_video(&self, enabled: bool) {
        self.compressed.enabled.send_if_modified(|v| {
            if *v == enabled {
                false
            } else {
                *v = enabled;
                true
            }
        });
        if !enabled {
            self.compressed.stop();
        }
    }
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    pub fn compressed_authority_deadline(&self) -> u64 {
        self.compressed.deadline.load(Ordering::Acquire)
    }
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    pub fn compressed_authorized(&self) -> bool {
        let deadline = self.compressed_authority_deadline();
        deadline != 0
            && nestlink_app_ipc::compressed_video::qpc().is_ok_and(|(now, _)| now < deadline)
    }
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    pub fn take_compressed_update(&self) -> Option<CompressedVideoUpdate> {
        self.compressed.updates.lock().ok()?.pop_front()
    }
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    pub fn compressed_feedback(&self, feedback: CompressedVideoFeedback) -> bool {
        self.compressed.feedback.try_send(feedback).is_ok()
    }

    pub fn runtime_id(&self) -> Option<String> {
        self.runtime_id
            .lock()
            .ok()
            .and_then(|runtime_id| runtime_id.clone())
    }

    pub fn take_video_update(&self) -> Option<VideoUpdate> {
        self.video_update
            .lock()
            .ok()
            .and_then(|mut update| update.take())
    }

    pub fn set_input_interest(&self, interested: bool) {
        self.input_interest.send_if_modified(|current| {
            if *current == interested {
                false
            } else {
                *current = interested;
                true
            }
        });
    }

    pub fn input_layout(&self) -> Option<InputLayoutUpdate> {
        self.input_layout
            .lock()
            .ok()
            .and_then(|layout| layout.clone())
    }

    pub fn send_native_input(
        &self,
        generation: u64,
        binding: NativeInputBinding,
        action: NativeInputAction,
    ) -> bool {
        self.input_commands
            .try_send(QueuedInput {
                generation,
                binding,
                action,
            })
            .is_ok()
    }

    pub fn release_native_input(&self, generation: u64, binding: NativeInputBinding) {
        self.input_release.send_replace(Some(InputRelease {
            generation,
            binding,
        }));
    }

    pub fn send_native_key_chord(
        &self,
        generation: u64,
        binding: &NativeInputBinding,
        keys: &[u16],
    ) -> bool {
        let Ok(slots) = self.input_commands.try_reserve_many(keys.len() * 2) else {
            return false;
        };
        for (slot, (code, down)) in slots.zip(nestlink_protocol::input::key_chord(keys)) {
            slot.send(QueuedInput {
                generation,
                binding: binding.clone(),
                action: NativeInputAction::Key { code, down },
            });
        }
        true
    }
}
impl Drop for Bridge {
    fn drop(&mut self) {
        self.video_interest.send_replace(false);
        self.video_stop.send_replace(true);
        self.input_interest.send_replace(false);
        if let Some(layout) = self.input_layout() {
            self.release_native_input(layout.ui_generation, layout.layout.binding.clone());
        }
        self.input_stop.send_replace(true);
        if let Some(worker) = self.input_thread.take() {
            let _ = worker.join();
        }
        if let Some(worker) = self.video_thread.take() {
            let _ = worker.join();
        }
        clear_video_update(&self.video_update);
    }
}
fn launch_daemon(directory: &Path) -> io::Result<Child> {
    let executable = std::env::current_exe()?.with_file_name(if cfg!(windows) {
        "nestlink-daemon.exe"
    } else {
        "nestlink-daemon"
    });
    let mut process = Process::new(executable);
    process.arg("--state-dir").arg(directory);
    process.env("NESTLINK_LOCAL_GUI_PID", std::process::id().to_string());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // The user daemon has no console UI and runs at the caller's privilege.
        process.creation_flags(0x0800_0000);
    }
    process
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
}
async fn connect(directory: &Path) -> io::Result<Client> {
    match Client::connect(directory).await {
        Ok(client) => return Ok(client),
        Err(error) if error.is_transient_connect() => {}
        Err(nestlink_app_ipc::Error::Transport(_)) => {
            // Authentication and protocol failures never rotate keys or spawn
            // a sibling that could bypass an existing trust decision.
            return Err(io::Error::other("existing daemon could not authenticate"));
        }
        Err(_) => return Err(io::Error::other("existing daemon response invalid")),
    }
    // Share admission across the spawn-to-IPC handoff. A maintenance owner
    // cannot enter between this check and a real daemon singleton being held.
    let _startup = nestlink_local_ipc::maintenance::StartupPermit::acquire(directory)
        .map_err(io::Error::other)?;
    let mut child = launch_daemon(directory)?;
    let deadline = tokio::time::Instant::now() + DAEMON_STARTUP_BUDGET;
    let mut child_running = true;
    loop {
        match tokio::time::timeout_at(deadline, Client::connect(directory)).await {
            Ok(Ok(client)) => return Ok(client),
            Ok(Err(error)) if error.is_transient_connect() => {}
            Ok(Err(nestlink_app_ipc::Error::Transport(_))) => {
                return Err(io::Error::other("existing daemon could not authenticate"));
            }
            Ok(Err(_)) => return Err(io::Error::other("existing daemon response invalid")),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "user daemon startup exceeded its budget",
                ));
            }
        }
        if child_running {
            // Another UI process may have won the singleton lock and still be
            // publishing its endpoint. Reap our losing sibling, but keep
            // trying until the bounded deadline instead of failing that race.
            child_running = child.try_wait()?.is_none();
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(100)) => {},
            _ = tokio::time::sleep_until(deadline) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "user daemon startup exceeded its budget",
                ));
            }
        }
    }
}
fn apply(
    response: Response,
    submission_id: Option<u64>,
    completed: Option<OperationId>,
    notices: &SyncSender<Notice>,
    snapshot: &Arc<Mutex<Arc<Snapshot>>>,
    pending: &mut VecDeque<(OperationId, Option<u64>)>,
    context: &Wake,
) -> bool {
    let response_generation = response.snapshot.generation;
    let response_runtime_id = response.runtime_id;
    if let Ok(mut value) = snapshot.lock() {
        *value = response.snapshot;
    }
    let mut finished = false;
    match response.result {
        Reply::PrivilegedInput { generation, result } => {
            let _ = notices.try_send(Notice::PrivilegedInput {
                submission_id,
                runtime_id: response_runtime_id,
                generation,
                result,
            });
        }
        Reply::NativeNetworkConfigured { result } => {
            let _ = notices.try_send(Notice::NativeNetworkConfigured {
                submission_id,
                runtime_id: response_runtime_id,
                result,
            });
        }
        Reply::NativeDownloadRecovery { generation, result } => {
            let _ = notices.try_send(Notice::NativeDownloadRecovery {
                submission_id,
                runtime_id: response_runtime_id,
                generation,
                result,
            });
        }
        Reply::NativeFiles {
            binding,
            generation,
            result,
        } => {
            let _ = notices.try_send(Notice::NativeFiles {
                submission_id,
                runtime_id: response_runtime_id,
                binding,
                generation,
                result,
            });
        }
        Reply::BrowserHostData {
            binding,
            generation,
            result,
        } => {
            let _ = notices.try_send(Notice::BrowserHostData {
                submission_id,
                binding,
                generation,
                result,
            });
        }
        Reply::LocalServiceHostPreview { preview } => {
            if let Some(submission_id) = submission_id {
                let _ = notices.try_send(Notice::LocalServiceHostPreview {
                    submission_id,
                    preview,
                });
            }
        }
        Reply::LocalServiceHostStopped { accepted } => {
            if let Some(submission_id) = submission_id {
                let _ = notices.try_send(Notice::LocalServiceHostStopped {
                    submission_id,
                    accepted,
                });
            }
        }
        result @ (Reply::NativeClipboardStatus { .. }
        | Reply::NativeClipboardDirectionsSet { .. }
        | Reply::NativeClipboardActionResult { .. }
        | Reply::NativeClipboardRejected { .. }) => {
            let _ = notices.try_send(Notice::NativeClipboard {
                submission_id,
                generation: response_generation,
                result,
            });
        }
        Reply::Accepted { operation } => {
            pending.push_back((operation, submission_id));
            if let Some(submission_id) = submission_id {
                let _ = notices.try_send(Notice::Accepted {
                    submission_id,
                    operation_id: operation,
                });
            }
        }
        Reply::Completed {
            operation,
            sensitive,
        } => {
            let tracked_submission = submission_id.or_else(|| {
                pending
                    .iter()
                    .find(|(id, _)| *id == operation.id)
                    .and_then(|(_, submission)| *submission)
            });
            pending.retain(|(pending, _)| *pending != operation.id);
            // Delivery is one consumption. A hidden/slow UI cannot create an
            // unbounded secret cache; dropping a full notice clears its secrets.
            let _ = notices.try_send(Notice::Completed {
                submission_id: tracked_submission,
                result: operation,
                sensitive,
            });
        }
        Reply::Rejected { reason } => {
            let tracked_submission = submission_id.or_else(|| {
                completed.and_then(|completed| {
                    pending
                        .iter()
                        .find(|(id, _)| *id == completed)
                        .and_then(|(_, submission)| *submission)
                })
            });
            if let Some(completed) = completed {
                pending.retain(|(id, _)| *id != completed);
            }
            let _ = notices.try_send(Notice::Rejected {
                submission_id: tracked_submission,
                reason,
            });
        }
        Reply::Exited { result } => {
            finished = result == ExitResult::Complete;
            let _ = notices.try_send(Notice::Exited(result));
        }
        _ => {}
    }
    context();
    finished
}
async fn run(
    directory: PathBuf,
    start_daemon: bool,
    context: Wake,
    incoming: Receiver<QueuedCommand>,
    outgoing: SyncSender<Notice>,
    snapshot: Arc<Mutex<Arc<Snapshot>>>,
    media: NativeMediaContext,
) -> io::Result<()> {
    let NativeMediaContext {
        runtime_id,
        displays,
    } = media;
    let mut client = if start_daemon {
        connect(&directory).await?
    } else {
        Client::connect(&directory)
            .await
            .map_err(io::Error::other)?
    };
    if let Ok(mut current) = runtime_id.lock() {
        *current = Some(client.runtime_id().to_owned());
    }
    let response = client
        .request(0, Command::Snapshot)
        .await
        .map_err(io::Error::other)?;
    let mut pending = VecDeque::new();
    apply(
        response,
        None,
        None,
        &outgoing,
        &snapshot,
        &mut pending,
        &context,
    );
    let _ = outgoing.try_send(Notice::Connected);
    let mut interval = tokio::time::interval(Duration::from_millis(350));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        // Commands and completion polling share one authenticated ordered stream.
        // We do not replay mutations after a broken response.
        for _ in 0..16 {
            let command = match incoming.try_recv() {
                Ok(command) => command,
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => return Ok(()),
            };
            let response = client
                .request(command.generation, command.command)
                .await
                .map_err(io::Error::other)?;
            if let Ok(mut mailbox) = displays.lock()
                && mailbox
                    .queued_quality
                    .as_ref()
                    .is_some_and(|(id, _)| *id == command.submission_id)
            {
                if let Reply::NativeDisplays { state, .. } = &response.result {
                    mailbox.state = state.clone();
                }
                mailbox.queued_quality = None;
            }
            if apply(
                response,
                Some(command.submission_id),
                None,
                &outgoing,
                &snapshot,
                &mut pending,
                &context,
            ) {
                return Ok(());
            }
        }
        let operations: Vec<_> = pending.iter().map(|(operation, _)| *operation).collect();
        for operation in operations {
            let response = client
                .request(0, Command::Completion { operation })
                .await
                .map_err(io::Error::other)?;
            apply(
                response,
                None,
                Some(operation),
                &outgoing,
                &snapshot,
                &mut pending,
                &context,
            );
        }
        let response = client
            .request(0, Command::Snapshot)
            .await
            .map_err(io::Error::other)?;
        apply(
            response,
            None,
            None,
            &outgoing,
            &snapshot,
            &mut pending,
            &context,
        );
        let current = snapshot.lock().ok().map(|view| view.clone());
        let binding = current
            .as_ref()
            .and_then(|view| view.native_session.data.as_ref())
            .filter(|session| session.status == nestlink_app_core::NativeSessionStatus::Connected)
            .map(|session| NativeSessionBinding {
                request_id: session.request_id.clone(),
                connection_generation: session.connection_generation,
            });
        if let Some(binding) = binding {
            let response = client
                .request(
                    0,
                    Command::GetNativeDisplays {
                        binding: binding.clone(),
                    },
                )
                .await
                .map_err(io::Error::other)?;
            if let Reply::NativeDisplays {
                binding: returned,
                state,
            } = response.result
                && returned == binding
            {
                if let Ok(mut mailbox) = displays.lock() {
                    if mailbox.local_pending.as_ref().is_some_and(|request| {
                        state.as_ref().is_none_or(|state| {
                            state.catalog.as_ref() != Some(&request.catalog)
                                || state.pending.as_ref() == Some(request)
                                || state
                                    .selected
                                    .as_ref()
                                    .is_some_and(|selected| selected.sequence >= request.sequence)
                        })
                    }) {
                        mailbox.local_pending = None;
                    }
                    mailbox.state = state;
                }
                context();
            }
        } else if let Ok(mut mailbox) = displays.lock() {
            *mailbox = DisplayMailbox::default();
        }
        interval.tick().await;
    }
}

#[derive(Clone, PartialEq, Eq)]
struct VideoTarget {
    runtime_id: String,
    ui_generation: u64,
    request_id: String,
    connection_generation: u64,
    source: u32,
    layout_epoch: u64,
}

fn video_target(
    snapshot: &Arc<Mutex<Arc<Snapshot>>>,
    runtime_id: &Arc<Mutex<Option<String>>>,
    interested: bool,
    displays: &SharedDisplays,
) -> Option<VideoTarget> {
    if !interested {
        return None;
    }
    let runtime_id = runtime_id.lock().ok()?.clone()?;
    let view = snapshot
        .lock()
        .map(|snapshot| snapshot.clone())
        .unwrap_or_else(|_| Arc::new(Snapshot::default()));
    let session = view.native_session.data.as_ref()?;
    if session.status != nestlink_app_core::NativeSessionStatus::Connected {
        return None;
    }
    if session.host_view_authorized {
        return None;
    }
    let mailbox = displays.lock().ok()?;
    if mailbox.local_pending.is_some() {
        return None;
    }
    let state = mailbox.state.as_ref()?;
    if state.pending.is_some() {
        return None;
    }
    let selected = state.selected.as_ref()?;
    if selected.catalog.request_id != session.request_id
        || selected.catalog.connection_generation != session.connection_generation
    {
        return None;
    }
    Some(VideoTarget {
        runtime_id,
        ui_generation: view.generation,
        request_id: session.request_id.clone(),
        connection_generation: session.connection_generation,
        source: selected.source,
        layout_epoch: selected.layout_epoch,
    })
}

impl VideoTarget {
    fn matches_message(&self, message: &NativeVideoMessage) -> bool {
        match message {
            NativeVideoMessage::Layout(layout) => {
                self.matches_binding(&layout.binding) && layout.layout_epoch == self.layout_epoch
            }
            NativeVideoMessage::Frame(frame) => {
                self.matches_binding(&frame.binding) && frame.layout_epoch == self.layout_epoch
            }
            NativeVideoMessage::Closed(binding) => self.matches_binding(binding),
        }
    }
    fn matches_binding(&self, binding: &NativeVideoBinding) -> bool {
        binding.runtime_id == self.runtime_id
            && binding.ui_generation == self.ui_generation
            && binding.request_id == self.request_id
            && binding.connection_generation == self.connection_generation
            && binding.source == self.source
    }
}

fn publish_video(updates: &Arc<Mutex<Option<VideoUpdate>>>, context: &Wake, update: VideoUpdate) {
    if let Ok(mut current) = updates.lock() {
        *current = Some(update);
        context();
    }
}

fn clear_video_update(updates: &Arc<Mutex<Option<VideoUpdate>>>) {
    if let Ok(mut current) = updates.lock() {
        let _ = current.take();
    }
}

/// Owns one binary stream at a time. Receive futures stay pinned while the
/// lightweight state poll runs, so a snapshot check never cancels a partial
/// frame and then tries to reuse the poisoned connection.
// Keep session identity, UI interest and independent feedback ownership explicit.
#[allow(clippy::too_many_arguments)]
async fn run_compressed_session(
    directory: &Path,
    snapshot: &Arc<Mutex<Arc<Snapshot>>>,
    runtime_id: &Arc<Mutex<Option<String>>>,
    displays: &SharedDisplays,
    target: &VideoTarget,
    interested: &tokio::sync::watch::Receiver<bool>,
    stopped: &mut tokio::sync::watch::Receiver<bool>,
    context: &Wake,
    shared: &Arc<CompressedBridgeState>,
    feedback: &mut tokio::sync::mpsc::Receiver<CompressedVideoFeedback>,
) {
    #[cfg(windows)]
    if run_shared_session(
        directory, snapshot, runtime_id, displays, target, interested, stopped, context, shared,
        feedback,
    )
    .await
    {
        return;
    }
    use nestlink_app_ipc::compressed_video::{
        CompressedVideoClient, NativeCompressedOpen, ServerControl,
    };
    let open = NativeCompressedOpen {
        ui_generation: target.ui_generation,
        request_id: target.request_id.clone(),
        connection_generation: target.connection_generation,
        source: target.source,
    };
    let client = match CompressedVideoClient::open(directory, open).await {
        Ok(client) => client,
        Err(_) => {
            shared.stop();
            shared.enabled.send_replace(false);
            context();
            return;
        }
    };
    let mut binding = client.context.clone();
    let (mut tx, mut control, mut data, _owner) = client.split();
    let (control_tx, mut controls) = tokio::sync::mpsc::channel(16);
    let control_reader = tokio::spawn(async move {
        loop {
            let message = control.receive().await;
            let terminal = message.is_err();
            if control_tx.send(message).await.is_err() || terminal {
                break;
            }
        }
    });
    let (data_tx, mut units) = tokio::sync::mpsc::channel(1);
    let data_reader = tokio::spawn(async move {
        loop {
            let unit = data.receive().await;
            let terminal = unit.is_err();
            if data_tx.send(unit).await.is_err() || terminal {
                break;
            }
        }
    });
    struct Readers(tokio::task::JoinHandle<()>, tokio::task::JoinHandle<()>);
    impl Drop for Readers {
        fn drop(&mut self) {
            self.0.abort();
            self.1.abort();
        }
    }
    let _readers = Readers(control_reader, data_reader);
    let mut active = false;
    let mut authority_sequence = 0;
    let mut authority_seen = false;
    let mut control_closed = false;
    let mut closing = false;
    let mut close_deadline = None;
    loop {
        let target_live = video_target(snapshot, runtime_id, *interested.borrow(), displays)
            .as_ref()
            == Some(target);
        let now = nestlink_app_ipc::compressed_video::qpc().ok().map(|v| v.0);
        let expired =
            authority_seen && now.is_none_or(|n| n >= shared.deadline.load(Ordering::Acquire));
        if !closing && (*stopped.borrow() || !*shared.enabled.borrow() || !target_live || expired) {
            closing = true;
            active = false;
            shared.stop();
            context();
            let _ = tx
                .send(CompressedVideoFeedback::Fence {
                    context: binding.clone(),
                })
                .await;
            close_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(250));
        }
        if close_deadline.is_some_and(|d| tokio::time::Instant::now() >= d) {
            // Presenter ownership remains pending; never fabricate joined.
            shared.enabled.send_replace(false);
            return;
        }
        tokio::select! {biased;
            message=controls.recv(),if !control_closed=>{
                if message.as_ref().is_none_or(|v|v.is_err()){control_closed=true;}
                match message {
                    Some(Ok(ServerControl::Prepare{context:next,width,height,qpc_frequency})) if !closing=>{
                        if next.validate().is_err() || next.binding != binding.binding || next.catalog_revision != binding.catalog_revision || next.catalog_sha256 != binding.catalog_sha256 || next.selection_sequence != binding.selection_sequence || next.layout_epoch != binding.layout_epoch || next.format_epoch != binding.format_epoch || next.format_sha256 != binding.format_sha256 || next.format != binding.format || nestlink_app_ipc::compressed_video::qpc().map_or(true,|v|v.1!=qpc_frequency){break;}
                        active=false;shared.deadline.store(0,Ordering::Release);authority_seen=false;
                        binding=next;
                        if let Ok(mut queue)=shared.updates.lock(){queue.clear();queue.push_back(CompressedVideoUpdate::Preparing{context:binding.clone(),width,height});}
                        context();
                    }
                    Some(Ok(ServerControl::Activate{context:next})) if next==binding && !closing=>active=true,
                    Some(Ok(ServerControl::Authority{context:next,sequence,not_after_qpc})) if next==binding && !closing=>{
                        if sequence<=authority_sequence {break;}
                        let Ok((now,freq))=nestlink_app_ipc::compressed_video::qpc() else{break;};
                        if not_after_qpc<=now || not_after_qpc.saturating_sub(now)>freq*150/1000{break;}
                        authority_sequence=sequence;authority_seen=true;shared.deadline.store(not_after_qpc,Ordering::Release);context();
                    }
                    Some(Ok(ServerControl::Stop{..}))|Some(Err(_))|None if !closing=>{
                        closing=true;active=false;shared.stop();context();close_deadline=Some(tokio::time::Instant::now()+Duration::from_millis(250));
                    }
                    _=>{}
                }
            }
            response=feedback.recv()=>{
                let Some(response)=response else{break;};
                if response.context()!=&binding{continue;}
                let joined=matches!(&response,CompressedVideoFeedback::Stopped{joined:true,..});
                if tx.send(response).await.is_err(){break;}
                if joined{shared.stop();context();return;}
            }
            unit=units.recv(),if !closing && active=>{
                let Some(Ok(unit))=unit else{break;};
                if unit.context!=binding{continue;}
                if !active{break;}
                let mut full=false;
                if let Ok(mut queue)=shared.updates.lock(){
                    let bytes=queue.iter().map(|u|match u{CompressedVideoUpdate::AccessUnit{payload,..}=>payload.len(),_=>0}).sum::<usize>();
                    if queue.len()>=8 || bytes.saturating_add(unit.payload.len())>32*1024*1024{queue.clear();full=true;}
                    else{queue.push_back(CompressedVideoUpdate::AccessUnit{context:unit.context,delivery_sequence:unit.delivery_sequence,
                        native_sequence:unit.native_sequence,pts_90khz:unit.pts_90khz,due_qpc:unit.due_qpc,
                        not_after_qpc:unit.not_after_qpc,keyframe:unit.keyframe,payload:unit.payload});}
                }else{break;}
                if full{active=false;shared.deadline.store(0,Ordering::Release);let _=tx.send(CompressedVideoFeedback::NeedKeyframe{context:binding.clone()}).await;}
                context();
            }
            _=tokio::time::sleep(Duration::from_millis(10))=>{},
        }
    }
    shared.stop();
    shared.enabled.send_replace(false);
    context();
}

/// Prefer the original-daemon shared surface on exact HEVC. A H264 route is
/// rejected before reserving an owner and continues through its existing FIFO.
#[cfg(windows)]
#[allow(clippy::too_many_arguments)]
async fn run_shared_session(
    directory: &Path,
    snapshot: &Arc<Mutex<Arc<Snapshot>>>,
    runtime_id: &Arc<Mutex<Option<String>>>,
    displays: &SharedDisplays,
    target: &VideoTarget,
    interested: &tokio::sync::watch::Receiver<bool>,
    stopped: &mut tokio::sync::watch::Receiver<bool>,
    context: &Wake,
    shared: &Arc<CompressedBridgeState>,
    feedback: &mut tokio::sync::mpsc::Receiver<CompressedVideoFeedback>,
) -> bool {
    use nestlink_app_ipc::shared_video::{SharedVideoClient, SharedVideoMessage};
    let binding = NativeVideoBinding {
        runtime_id: target.runtime_id.clone(),
        ui_generation: target.ui_generation,
        request_id: target.request_id.clone(),
        connection_generation: target.connection_generation,
        source: target.source,
    };
    let prepare_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    let mut client = loop {
        if *stopped.borrow()
            || !*shared.enabled.borrow()
            || video_target(snapshot, runtime_id, *interested.borrow(), displays).as_ref()
                != Some(target)
        {
            return true;
        }
        match SharedVideoClient::open(directory, binding.clone()).await {
            Ok(Some(client)) => break client,
            Ok(None) if tokio::time::Instant::now() < prepare_deadline => {
                tokio::time::sleep(Duration::from_millis(25)).await
            }
            _ => return false,
        }
    };
    let original = client.context.clone();
    let ring = client.ring();
    let mut prepared = false;
    let mut seen_authority = false;
    let mut failed = false;
    'session: loop {
        while feedback.try_recv().is_ok() {} // No text message refunds a GPU slot.
        let receive = client.receive();
        tokio::pin!(receive);
        let message = loop {
            let target_live = video_target(snapshot, runtime_id, *interested.borrow(), displays)
                .as_ref()
                == Some(target);
            let expired = seen_authority
                && nestlink_app_ipc::compressed_video::qpc().map_or(true, |(now, _)| {
                    now >= shared.deadline.load(Ordering::Acquire)
                });
            if *stopped.borrow() || !*shared.enabled.borrow() || !target_live || expired {
                break 'session;
            }
            tokio::select! {biased;
                changed=stopped.changed()=>{if changed.is_err() || *stopped.borrow(){break 'session;}}
                result=&mut receive=>break result,
                _=tokio::time::sleep(Duration::from_millis(10))=>{},
            }
        };
        match message {
            Ok(SharedVideoMessage::Authority { not_after_qpc }) => {
                shared.deadline.store(not_after_qpc, Ordering::Release);
                seen_authority = true;
                if !prepared {
                    if let Ok(mut queue) = shared.updates.lock() {
                        queue.clear();
                        queue.push_back(CompressedVideoUpdate::SharedPreparing {
                            context: original.clone(),
                            ring: ring.clone(),
                        });
                    } else {
                        failed = true;
                        break;
                    }
                    prepared = true;
                }
            }
            Ok(SharedVideoMessage::Frame(frame)) => {
                if !prepared
                    || frame.descriptor().context != original
                    || frame.check_current().is_err()
                {
                    failed = true;
                    break;
                }
                if let Ok(mut queue) = shared.updates.lock() {
                    if queue.len() >= 4 {
                        failed = true;
                        break;
                    }
                    queue.push_back(CompressedVideoUpdate::SharedFrame(*frame));
                } else {
                    failed = true;
                    break;
                }
            }
            Err(_) => {
                failed = true;
                break;
            }
        }
        context();
    }
    drop(client); // Revokes all queued frame leases and this exact native peer.
    shared.stop();
    if failed {
        shared.enabled.send_replace(false);
    }
    context();
    true
}

// The CPU mailbox and compressed feedback retain independent ownership here.
#[allow(clippy::too_many_arguments)]
async fn run_video(
    directory: PathBuf,
    snapshot: Arc<Mutex<Arc<Snapshot>>>,
    updates: Arc<Mutex<Option<VideoUpdate>>>,
    mut interested: tokio::sync::watch::Receiver<bool>,
    mut stopped: tokio::sync::watch::Receiver<bool>,
    context: Wake,
    media: NativeMediaContext,
    compressed: Arc<CompressedBridgeState>,
    mut compressed_feedback: tokio::sync::mpsc::Receiver<CompressedVideoFeedback>,
) {
    let NativeMediaContext {
        runtime_id,
        displays,
    } = media;
    loop {
        if *stopped.borrow() {
            clear_video_update(&updates);
            return;
        }
        let Some(target) = video_target(&snapshot, &runtime_id, *interested.borrow(), &displays)
        else {
            clear_video_update(&updates);
            tokio::select! {
                biased;
                changed = stopped.changed() => if changed.is_err() || *stopped.borrow() { return; },
                changed = interested.changed() => if changed.is_err() { return; },
                _ = tokio::time::sleep(VIDEO_STATE_POLL) => {},
            }
            continue;
        };
        if *compressed.enabled.borrow() {
            run_compressed_session(
                &directory,
                &snapshot,
                &runtime_id,
                &displays,
                &target,
                &interested,
                &mut stopped,
                &context,
                &compressed,
                &mut compressed_feedback,
            )
            .await;
            continue;
        }

        let open = VideoClient::open(
            &directory,
            target.ui_generation,
            target.request_id.clone(),
            target.connection_generation,
            target.source,
        );
        tokio::pin!(open);
        let opened = loop {
            if *stopped.borrow() {
                return;
            }
            tokio::select! {
                biased;
                changed = stopped.changed() => if changed.is_err() || *stopped.borrow() { return; },
                changed = interested.changed() => if changed.is_err() { return; },
                result = &mut open => break Some(result),
                _ = tokio::time::sleep(VIDEO_STATE_POLL) => {
                    if video_target(&snapshot, &runtime_id, *interested.borrow(),&displays).as_ref() != Some(&target) {
                        break None;
                    }
                }
            }
        };
        let Some(opened) = opened else {
            continue;
        };
        let mut client = match opened {
            Ok(client)
                if target.matches_binding(client.binding())
                    && video_target(&snapshot, &runtime_id, *interested.borrow(), &displays)
                        .as_ref()
                        == Some(&target) =>
            {
                client
            }
            Ok(client) => {
                publish_video(
                    &updates,
                    &context,
                    VideoUpdate::Disconnected(Some(client.binding().clone())),
                );
                continue;
            }
            Err(_) => {
                publish_video(&updates, &context, VideoUpdate::Disconnected(None));
                tokio::select! {
                    biased;
                    changed = stopped.changed() => if changed.is_err() || *stopped.borrow() { return; },
                    changed = interested.changed() => if changed.is_err() { return; },
                    _ = tokio::time::sleep(VIDEO_RETRY_DELAY) => {},
                }
                continue;
            }
        };

        let binding = client.binding().clone();
        publish_video(&updates, &context, VideoUpdate::Connecting(binding.clone()));
        let mut stream_ended = false;
        while !stream_ended {
            let receive = client.receive();
            tokio::pin!(receive);
            loop {
                if *stopped.borrow()
                    || *compressed.enabled.borrow()
                    || video_target(&snapshot, &runtime_id, *interested.borrow(), &displays)
                        .as_ref()
                        != Some(&target)
                {
                    stream_ended = true;
                    break;
                }
                tokio::select! {
                    biased;
                    changed = stopped.changed() => {
                        if changed.is_err() || *stopped.borrow() {
                            stream_ended = true;
                            break;
                        }
                    }
                    changed = interested.changed() => {
                        if changed.is_err() {
                            stream_ended = true;
                            break;
                        }
                    }
                    result = &mut receive => {
                        match result {
                            Ok(NativeVideoMessage::Closed(_)) => {
                                stream_ended = true;
                            }
                            Ok(message) => {
                                if target.matches_message(&message) && video_target(&snapshot,&runtime_id,*interested.borrow(),&displays).as_ref()==Some(&target) {
                                    publish_video(&updates,&context,VideoUpdate::Message(message));
                                } else {
                                    stream_ended=true;
                                }
                            },
                            Err(_) => stream_ended = true,
                        }
                        break;
                    }
                    _ = tokio::time::sleep(VIDEO_STATE_POLL) => {}
                }
            }
        }
        publish_video(&updates, &context, VideoUpdate::Disconnected(Some(binding)));
        if *stopped.borrow() {
            return;
        }
        if video_target(&snapshot, &runtime_id, *interested.borrow(), &displays).as_ref()
            == Some(&target)
        {
            tokio::select! {
                biased;
                changed = stopped.changed() => if changed.is_err() || *stopped.borrow() { return; },
                changed = interested.changed() => if changed.is_err() { return; },
                _ = tokio::time::sleep(VIDEO_RETRY_DELAY) => {},
            }
        }
    }
}

async fn run_input(
    worker: InputWorkerContext,
    mut commands: tokio::sync::mpsc::Receiver<QueuedInput>,
    mut interested: tokio::sync::watch::Receiver<bool>,
    mut stopped: tokio::sync::watch::Receiver<bool>,
    mut releases: tokio::sync::watch::Receiver<Option<InputRelease>>,
) {
    let InputWorkerContext {
        directory,
        snapshot,
        layout_state,
        displays,
        context,
        runtime_id,
    } = worker;
    let mut client: Option<NativeInputClient> = None;
    let mut target: Option<VideoTarget> = None;
    let mut layout: Option<NativeInputLayout> = None;
    let mut poll = tokio::time::interval(INPUT_STATE_POLL);
    poll.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        if *stopped.borrow() {
            if let (Some(target), Some(layout)) = (&target, &layout) {
                let released = release_input_client(&mut client, target, layout).await;
                if !released {
                    client.take();
                }
            }
            clear_input_layout(&layout_state, &context);
            return;
        }

        let desired = input_target(&snapshot, &runtime_id, *interested.borrow(), &displays);
        if desired != target {
            if let (Some(previous), Some(previous_layout)) = (&target, &layout)
                && !release_input_client(&mut client, previous, previous_layout).await
            {
                client.take();
            }
            while commands.try_recv().is_ok() {}
            target = desired;
            layout = None;
            clear_input_layout(&layout_state, &context);
            if target.is_none() {
                client.take();
            }
        }

        let Some(current_target) = target.clone() else {
            tokio::select! {
                biased;
                changed = stopped.changed() => { let _ = changed; },
                changed = interested.changed() => if changed.is_err() { return; },
                _ = tokio::time::sleep(INPUT_STATE_POLL) => {},
            }
            continue;
        };

        if client.is_none() {
            match NativeInputClient::connect(&directory).await {
                Ok(connected) if connected.runtime_id() == current_target.runtime_id => {
                    client = Some(connected);
                }
                _ => {
                    clear_input_layout(&layout_state, &context);
                    tokio::select! {
                        biased;
                        changed = stopped.changed() => { let _ = changed; },
                        changed = interested.changed() => if changed.is_err() { return; },
                        _ = tokio::time::sleep(INPUT_RETRY_DELAY) => {},
                    }
                    continue;
                }
            }
        }

        if layout.is_none() {
            let fetched = match client.as_mut() {
                Some(connection) => {
                    tokio::time::timeout(
                        Duration::from_secs(2),
                        connection.layout(
                            current_target.ui_generation,
                            current_target.request_id.clone(),
                            current_target.connection_generation,
                            current_target.source,
                        ),
                    )
                    .await
                }
                None => continue,
            };
            match fetched {
                Ok(Ok(Some(next))) if input_layout_matches(&next, &current_target) => {
                    publish_input_layout(
                        &layout_state,
                        &context,
                        Some(InputLayoutUpdate {
                            runtime_id: current_target.runtime_id.clone(),
                            ui_generation: current_target.ui_generation,
                            layout: next.clone(),
                        }),
                    );
                    layout = Some(next);
                }
                Ok(Ok(None)) => clear_input_layout(&layout_state, &context),
                _ => {
                    client.take();
                    clear_input_layout(&layout_state, &context);
                }
            }
            if layout.is_none() {
                tokio::select! {
                    biased;
                    changed = stopped.changed() => { let _ = changed; },
                    changed = interested.changed() => if changed.is_err() { return; },
                    _ = tokio::time::sleep(INPUT_RETRY_DELAY) => {},
                }
            }
            continue;
        }

        if releases.has_changed().unwrap_or(false) {
            let pending = releases.borrow_and_update().clone();
            if let (Some(pending), Some(current_layout)) = (pending, layout.as_ref())
                && pending.generation == current_target.ui_generation
                && input_binding_matches(&pending.binding, &current_layout.binding)
            {
                let result = match client.as_mut() {
                    Some(connection) => {
                        tokio::time::timeout(
                            Duration::from_secs(2),
                            connection.release(pending.generation, pending.binding),
                        )
                        .await
                    }
                    None => continue,
                };
                while commands.try_recv().is_ok() {}
                if !matches!(result, Ok(Ok(()))) {
                    client.take();
                    layout = None;
                    clear_input_layout(&layout_state, &context);
                }
                continue;
            }
        }

        tokio::select! {
            biased;
            changed = stopped.changed() => { let _ = changed; },
            changed = interested.changed() => if changed.is_err() { return; },
            changed = releases.changed() => {
                if changed.is_ok() {
                    releases.mark_changed();
                }
            },
            command = commands.recv() => {
                let Some(command) = command else {
                    clear_input_layout(&layout_state, &context);
                    return;
                };
                let Some(current_layout) = layout.as_ref() else { continue; };
                if command.generation != current_target.ui_generation
                    || !input_binding_matches(&command.binding, &current_layout.binding)
                    || input_target(&snapshot, &runtime_id, *interested.borrow(),&displays).as_ref()
                        != Some(&current_target)
                {
                    continue;
                }
                let result = match client.as_mut() {
                    Some(connection) => tokio::time::timeout(
                        Duration::from_secs(2),
                        connection.send(command.generation, command.binding, command.action),
                    )
                    .await,
                    None => continue,
                };
                if !matches!(result, Ok(Ok(()))) {
                    // Closing the authenticated connection makes app-ipc::serve
                    // release the exact last binding if this send stalled.
                    client.take();
                    while commands.try_recv().is_ok() {}
                    layout = None;
                    clear_input_layout(&layout_state, &context);
                }
            }
            _ = poll.tick() => {
                let fetched = match client.as_mut() {
                    Some(connection) => tokio::time::timeout(
                        Duration::from_secs(2),
                        connection.layout(
                            current_target.ui_generation,
                            current_target.request_id.clone(),
                            current_target.connection_generation,
                            current_target.source,
                        ),
                    )
                    .await,
                    None => continue,
                };
                match fetched {
                    Ok(Ok(Some(next))) if input_layout_matches(&next, &current_target) => {
                        let changed = layout.as_ref().is_some_and(|previous| {
                            !input_binding_matches(&previous.binding, &next.binding)
                                || previous.left != next.left
                                || previous.top != next.top
                                || previous.width != next.width
                                || previous.height != next.height
                        });
                        if changed {
                            if let Some(previous) = layout.as_ref()
                                && !release_input_client(&mut client, &current_target, previous).await
                            {
                                client.take();
                            }
                            layout = Some(next.clone());
                            publish_input_layout(
                                &layout_state,
                                &context,
                                Some(InputLayoutUpdate {
                                    runtime_id: current_target.runtime_id.clone(),
                                    ui_generation: current_target.ui_generation,
                                    layout: next,
                                }),
                            );
                        }
                    }
                    Ok(Ok(None)) => {
                        if let Some(previous) = layout.as_ref()
                            && !release_input_client(&mut client, &current_target, previous).await
                        {
                            client.take();
                        }
                        layout = None;
                        clear_input_layout(&layout_state, &context);
                    }
                    _ => {
                        client.take();
                        layout = None;
                        clear_input_layout(&layout_state, &context);
                    }
                }
            }
        }
    }
}

fn input_target(
    snapshot: &Arc<Mutex<Arc<Snapshot>>>,
    runtime_id: &Arc<Mutex<Option<String>>>,
    interested: bool,
    displays: &SharedDisplays,
) -> Option<VideoTarget> {
    video_target(snapshot, runtime_id, interested, displays)
}

fn input_layout_matches(layout: &NativeInputLayout, target: &VideoTarget) -> bool {
    layout.binding.request_id == target.request_id
        && layout.binding.connection_generation == target.connection_generation
        && layout.binding.source == target.source
        && layout.binding.input_epoch > 0
        && layout.binding.input_epoch <= i64::MAX as u64
        && layout.binding.layout_epoch == target.layout_epoch
        && layout.binding.layout_epoch > 0
        && layout.binding.layout_epoch <= i64::MAX as u64
        && layout.width > 0
        && layout.height > 0
        && layout.width <= 32768
        && layout.height <= 32768
        && i64::from(layout.left) + i64::from(layout.width) <= i64::from(i32::MAX) + 1
        && i64::from(layout.top) + i64::from(layout.height) <= i64::from(i32::MAX) + 1
}

fn input_binding_matches(left: &NativeInputBinding, right: &NativeInputBinding) -> bool {
    left.request_id == right.request_id
        && left.connection_generation == right.connection_generation
        && left.source == right.source
        && left.input_epoch == right.input_epoch
        && left.layout_epoch == right.layout_epoch
}

async fn release_input_client(
    client: &mut Option<NativeInputClient>,
    target: &VideoTarget,
    layout: &NativeInputLayout,
) -> bool {
    let Some(client) = client.as_mut() else {
        return true;
    };
    matches!(
        tokio::time::timeout(
            Duration::from_millis(750),
            client.release(target.ui_generation, layout.binding.clone()),
        )
        .await,
        Ok(Ok(()))
    )
}

fn publish_input_layout(
    layouts: &Arc<Mutex<Option<InputLayoutUpdate>>>,
    context: &Wake,
    layout: Option<InputLayoutUpdate>,
) {
    if let Ok(mut current) = layouts.lock() {
        *current = layout;
        context();
    }
}

fn clear_input_layout(layouts: &Arc<Mutex<Option<InputLayoutUpdate>>>, context: &Wake) {
    publish_input_layout(layouts, context, None);
}

#[cfg(test)]
mod input_queue_tests {
    use super::*;

    #[test]
    fn entire_chord_fits_the_queue_or_none_of_it_is_enqueued()
    -> Result<(), tokio::sync::mpsc::error::TryRecvError> {
        let (sender, mut receiver) = tokio::sync::mpsc::channel(4);
        let mut bridge = Bridge::for_layout(Snapshot::default());
        bridge.input_commands = sender;
        let binding = NativeInputBinding {
            request_id: "test-request".into(),
            connection_generation: 1,
            source: 2,
            input_epoch: 3,
            layout_epoch: 4,
        };
        let existing = NativeInputAction::Key {
            code: 4,
            down: false,
        };
        assert!(bridge.send_native_input(3, binding.clone(), existing.clone()));
        let (_, keys) = nestlink_protocol::input::SESSION_SHORTCUTS[1];
        assert!(!bridge.send_native_key_chord(3, &binding, keys));
        assert_eq!(receiver.try_recv()?.action, existing);
        assert!(receiver.try_recv().is_err());
        assert!(bridge.send_native_key_chord(3, &binding, keys));
        for (code, down) in nestlink_protocol::input::key_chord(keys) {
            let entry = receiver.try_recv()?;
            assert_eq!(entry.generation, 3);
            assert_eq!(entry.binding, binding);
            assert_eq!(entry.action, NativeInputAction::Key { code, down });
        }
        assert!(receiver.try_recv().is_err());
        Ok(())
    }
}

#[cfg(test)]
mod video_bridge_tests {
    use super::*;
    use nestlink_app_core::{NativeSessionStatus, NativeSessionView, Section};
    use zeroize::Zeroizing;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

    const RUNTIME_ID: &str = "00000000-0000-4000-8000-000000000001";
    const REQUEST_ID: &str = "00000000-0000-4000-8000-000000000002";

    fn binding() -> NativeVideoBinding {
        NativeVideoBinding {
            runtime_id: RUNTIME_ID.into(),
            ui_generation: 7,
            request_id: REQUEST_ID.into(),
            connection_generation: 9,
            source: 0,
        }
    }

    fn terminal_snapshot() -> Snapshot {
        Snapshot {
            native_session: Section {
                data: Some(Arc::new(NativeSessionView {
                    request_id: REQUEST_ID.into(),
                    connection_generation: 9,
                    lease_sequence: 4,
                    status: NativeSessionStatus::Stopped,
                    host_view_authorized: false,
                    host_permissions: Vec::new(),
                    path: None,
                    quality: None,
                    recovery_chain_origin_generation: None,
                    stop_reason: Some(nestlink_app_core::NativeSessionStopReason::Revoked),
                    stop_effects: None,
                    cleanup: None,
                    failure: None,
                })),
                ..Section::default()
            },
            ..Snapshot::default()
        }
    }

    fn connected_snapshot() -> Snapshot {
        let mut snapshot = terminal_snapshot();
        let session = snapshot
            .native_session
            .data
            .as_ref()
            .map(|session| (**session).clone())
            .unwrap_or(NativeSessionView {
                request_id: REQUEST_ID.into(),
                connection_generation: 9,
                lease_sequence: 4,
                status: NativeSessionStatus::Connected,
                host_view_authorized: false,
                host_permissions: Vec::new(),
                path: None,
                quality: None,
                recovery_chain_origin_generation: None,
                stop_reason: None,
                stop_effects: None,
                cleanup: None,
                failure: None,
            });
        snapshot.native_session.data = Some(Arc::new(NativeSessionView {
            status: NativeSessionStatus::Connected,
            ..session
        }));
        snapshot
    }

    fn queued_frame() -> VideoUpdate {
        VideoUpdate::Message(NativeVideoMessage::Frame(
            nestlink_app_ipc::NativeVideoFrame {
                codec: 0,
                hardware_decode: false,
                binding: binding(),
                layout_epoch: 2,
                sequence: 1,
                pts_90khz: 90,
                width: 1,
                height: 1,
                pixels: Zeroizing::new(vec![0x7f; 4]),
            },
        ))
    }

    fn controller_display() -> NativeDisplayState {
        let key = nestlink_app_core::DisplayCatalogKey {
            request_id: REQUEST_ID.into(),
            connection_generation: 9,
            revision: 1,
            sha256: [9; 32],
        };
        let selected = nestlink_app_core::DisplaySelection {
            catalog: key.clone(),
            source: 77,
            sequence: 2,
            layout_epoch: 2,
            input_epoch: 2,
        };
        NativeDisplayState {
            format_epoch: 0,
            format_sha256: [0; 32],
            is_host: false,
            catalog: Some(key.clone()),
            displays: Vec::new(),
            local_approval_required: false,
            approved_sources: vec![42, 77],
            initial_source: Some(42),
            catalog_acknowledged: true,
            selected: Some(selected),
            pending: None,
            video_settings: None,
        }
    }

    #[test]
    fn native_video_settings_send_only_advertised_options_for_the_visible_selection() -> TestResult
    {
        use nestlink_protocol::{
            native_quality::NativeVideoSettingsState, webrtc::quality::VideoQuality,
        };

        let mut snapshot = connected_snapshot();
        snapshot.generation = 7;
        let mut bridge = Bridge::for_layout(snapshot);
        bridge.layout_enable_commands();
        let mut state = controller_display();
        let selected = state.selected.clone().ok_or("no selection")?;
        let low = VideoSettings {
            quality: VideoQuality::Low,
            fps: 15,
        };
        let unsupported = VideoSettings {
            quality: VideoQuality::High,
            fps: 60,
        };
        let publish = |state: &NativeDisplayState| -> TestResult {
            bridge
                .displays
                .lock()
                .map_err(|_| "fixture poisoned")?
                .state = Some(state.clone());
            Ok(())
        };
        publish(&state)?;
        assert!(!bridge.set_native_video_settings(7, &selected, low));
        state.video_settings = Some(NativeVideoSettingsState {
            selection: selected.clone(),
            options: vec![low],
            resolution: None,
            confirmed: None,
            status: QualityStatus::Waiting,
        });
        publish(&state)?;
        assert!(!bridge.set_native_video_settings(7, &selected, low));
        state.video_settings.as_mut().ok_or("no settings")?.status = QualityStatus::Unconfirmed;
        publish(&state)?;
        let mut stale = selected.clone();
        stale.layout_epoch += 1;
        assert!(!bridge.set_native_video_settings(7, &stale, low));
        assert!(!bridge.set_native_video_settings(6, &selected, low));
        assert!(!bridge.set_native_video_settings(7, &selected, unsupported));
        assert!(bridge.layout_submission().is_none());
        assert!(bridge.set_native_video_settings(7, &selected, low));
        assert!(!bridge.set_native_video_settings(7, &selected, low));
        let visible = bridge
            .native_displays()
            .and_then(|s| s.video_settings)
            .ok_or("no visible settings")?;
        assert_eq!(visible.status, QualityStatus::Waiting);
        assert_eq!(visible.confirmed, None);
        assert!(
            matches!(bridge.layout_submission(), Some((_, Command::SetNativeVideoSettings { binding, selection, settings }))
            if binding.request_id == REQUEST_ID && binding.connection_generation == 9 && selection == selected && settings == low.into())
        );
        Ok(())
    }

    #[test]
    fn video_target_requires_the_exact_confirmed_catalogue_source_and_epoch() -> TestResult {
        let mut current = connected_snapshot();
        current.generation = 7;
        let snapshot = Arc::new(Mutex::new(Arc::new(current)));
        let runtime = Arc::new(Mutex::new(Some(RUNTIME_ID.into())));
        let displays = Arc::new(Mutex::new(DisplayMailbox::default()));
        assert!(video_target(&snapshot, &runtime, true, &displays).is_none());
        let state = controller_display();
        let key = state.catalog.clone().ok_or("no catalog")?;
        displays.lock().map_err(|_| "fixture poisoned")?.state = Some(state);
        let target =
            video_target(&snapshot, &runtime, true, &displays).ok_or("missing confirmed target")?;
        assert_eq!((target.source, target.layout_epoch), (77, 2));
        displays
            .lock()
            .map_err(|_| "fixture poisoned")?
            .local_pending = Some(NativeDisplayRequest {
            catalog: key,
            sequence: 3,
            source: 42,
        });
        assert!(video_target(&snapshot, &runtime, true, &displays).is_none());
        displays
            .lock()
            .map_err(|_| "fixture poisoned")?
            .local_pending = None;
        if let Some(state) = displays
            .lock()
            .map_err(|_| "fixture poisoned")?
            .state
            .as_mut()
        {
            state
                .selected
                .as_mut()
                .ok_or("no selection")?
                .catalog
                .connection_generation += 1;
        }
        assert!(video_target(&snapshot, &runtime, true, &displays).is_none());
        Ok(())
    }
    #[test]
    fn video_messages_from_retired_layouts_are_never_published() {
        let target = VideoTarget {
            runtime_id: RUNTIME_ID.into(),
            ui_generation: 7,
            request_id: REQUEST_ID.into(),
            connection_generation: 9,
            source: 0,
            layout_epoch: 3,
        };
        let VideoUpdate::Message(message) = queued_frame() else {
            panic!("fixture missing frame")
        };
        assert!(!target.matches_message(&message));
        let NativeVideoMessage::Frame(mut frame) = message else {
            panic!("fixture wrong message")
        };
        frame.layout_epoch = 3;
        assert!(target.matches_message(&NativeVideoMessage::Frame(frame)));
    }
    #[test]
    fn video_mailbox_replaces_old_frames_and_clear_discards_the_latest_message() {
        let mailbox = Arc::new(Mutex::new(None));
        let context = Arc::new(|| {}) as Wake;
        publish_video(&mailbox, &context, VideoUpdate::Connecting(binding()));
        publish_video(&mailbox, &context, queued_frame());
        publish_video(
            &mailbox,
            &context,
            VideoUpdate::Disconnected(Some(binding())),
        );
        assert!(matches!(
            mailbox.lock().ok().and_then(|mut mailbox| mailbox.take()),
            Some(VideoUpdate::Disconnected(Some(_)))
        ));

        publish_video(&mailbox, &context, queued_frame());
        clear_video_update(&mailbox);
        assert!(mailbox.lock().is_ok_and(|mailbox| mailbox.is_none()));
    }

    #[tokio::test]
    async fn revoked_or_terminal_session_clears_the_pending_frame_mailbox() -> TestResult {
        let mailbox = Arc::new(Mutex::new(Some(queued_frame())));
        let snapshot = Arc::new(Mutex::new(Arc::new(terminal_snapshot())));
        let runtime_id = Arc::new(Mutex::new(Some(RUNTIME_ID.to_owned())));
        let (interest, interest_rx) = tokio::sync::watch::channel(true);
        let (stop, stop_rx) = tokio::sync::watch::channel(false);
        let context = Arc::new(|| {}) as Wake;
        let worker = tokio::spawn(run_video(
            PathBuf::new(),
            snapshot,
            mailbox.clone(),
            interest_rx,
            stop_rx,
            context,
            NativeMediaContext {
                runtime_id,
                displays: Arc::new(Mutex::new(DisplayMailbox::default())),
            },
            CompressedBridgeState::new().0,
            tokio::sync::mpsc::channel(32).1,
        ));

        tokio::time::timeout(Duration::from_millis(250), async {
            loop {
                if mailbox.lock().is_ok_and(|mailbox| mailbox.is_none()) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await?;
        stop.send_replace(true);
        worker.await?;
        drop(interest);
        Ok(())
    }

    #[tokio::test]
    async fn hidden_window_interest_does_not_open_or_retain_a_video_subscription() -> TestResult {
        let mailbox = Arc::new(Mutex::new(Some(queued_frame())));
        let snapshot = Arc::new(Mutex::new(Arc::new(connected_snapshot())));
        let runtime_id = Arc::new(Mutex::new(Some(RUNTIME_ID.to_owned())));
        let (interest, interest_rx) = tokio::sync::watch::channel(false);
        let (stop, stop_rx) = tokio::sync::watch::channel(false);
        let worker = tokio::spawn(run_video(
            PathBuf::new(),
            snapshot,
            mailbox.clone(),
            interest_rx,
            stop_rx,
            Arc::new(|| {}) as Wake,
            NativeMediaContext {
                runtime_id,
                displays: Arc::new(Mutex::new(DisplayMailbox::default())),
            },
            CompressedBridgeState::new().0,
            tokio::sync::mpsc::channel(32).1,
        ));
        tokio::time::timeout(Duration::from_millis(250), async {
            loop {
                if mailbox.lock().is_ok_and(|mailbox| mailbox.is_none()) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await?;
        tokio::time::sleep(VIDEO_STATE_POLL * 2).await;
        assert!(mailbox.lock().is_ok_and(|mailbox| mailbox.is_none()));
        stop.send_replace(true);
        worker.await?;
        drop(interest);
        Ok(())
    }
}
