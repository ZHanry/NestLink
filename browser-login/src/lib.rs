//! One RDP connection per disposable browser worker. The only transport is an
//! authenticated NestLink channel to the selected computer's RDP listener.
mod stream;
mod tls;

use futures::{FutureExt, StreamExt, channel::mpsc};
use ironrdp::connector::{
    self, ClientConnector, ClientConnectorState, ConnectionOutcome, ConnectorError,
    ConnectorErrorExt, ConnectorResult, Credentials, DesktopSize,
    connection_activation::ConnectionActivationState, sspi::generator::NetworkRequest,
};
use ironrdp::core::WriteBuf;
use ironrdp::graphics::image_processing::PixelFormat;
use ironrdp::input::{Database, MouseButton, MousePosition, Operation, Scancode, WheelRotations};
use ironrdp::pdu::{
    gcc::{ConnectionType, KeyboardType, RdpVersion},
    nego::SecurityProtocol,
    rdp::{
        capability_sets::MajorPlatformType,
        client_info::{PerformanceFlags, TimezoneInfo},
    },
};
use ironrdp::session::{ActiveStageBuilder, ActiveStageOutput, image::DecodedImage};
use ironrdp_futures::{self as rdp, FramedWrite, LocalFuturesFramed, NetworkClient};
use js_sys::{Function, Promise, Uint8ClampedArray};
use std::cell::RefCell;
use stream::Stream;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::future_to_promise;

// Never delegate authentication to an HTTP gateway or follow redirections.
struct LocalOnly;
impl NetworkClient for LocalOnly {
    async fn send(&mut self, _: &NetworkRequest) -> ConnectorResult<Vec<u8>> {
        Err(ConnectorError::general("external authentication disabled"))
    }
}

type Result<T> = std::result::Result<T, &'static str>;

fn config(account: String, password: String, computer: &str) -> Result<connector::Config> {
    let (domain, username) = if let Some((prefix, name)) = account.split_once('\\') {
        let domain = if prefix == "." { computer } else { prefix };
        (Some(domain.to_owned()), name.to_owned())
    } else {
        (None, account)
    };
    if username.is_empty()
        || username.len() > 512
        || password.is_empty()
        || password.len() > 1024
        || username.contains('\0')
        || password.contains('\0')
        || domain
            .as_ref()
            .is_some_and(|d| d.is_empty() || d.len() > 255 || d.contains('\0'))
    {
        return Err("credentials");
    }
    Ok(connector::Config {
        credentials: Credentials::UsernamePassword { username, password },
        domain,
        // HYBRID/HYBRID_EX perform TLS followed by CredSSP. Do not advertise
        // TLS-only logon or legacy RDP security.
        enable_tls: false,
        enable_credssp: true,
        enable_standard_rdp_security: false,
        keyboard_type: KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_layout: 0,
        keyboard_functional_keys_count: 12,
        connection_type: ConnectionType::Wan,
        ime_file_name: String::new(),
        dig_product_id: String::new(),
        desktop_size: DesktopSize { width: 1280, height: 720 },
        monitor_layout: None,
        bitmap: None,
        client_build: 0,
        client_name: "NestLink".to_owned(),
        client_dir: r"C:\Windows\System32\mstscax.dll".to_owned(),
        platform: MajorPlatformType::WINDOWS,
        enable_server_pointer: false,
        request_data: None,
        autologon: false,
        #[allow(deprecated)] // The connector still requires this field.
        enable_audio_playback: false,
        enable_audio_capture: false,
        redirect_multiple_audio_devices: false,
        audio_playback_mode: None,
        compression_type: None,
        pointer_software_rendering: false,
        multitransport_flags: None,
        support_dyn_vc_gfx_protocol: false,
        rdp_version: RdpVersion::V5_PLUS,
        performance_flags: PerformanceFlags::default(),
        desktop_scale_factor: 0,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: None,
        monitor_extended_layout: None,
        relative_mouse_input: false,
        hardware_id: None,
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        dynamic_time_zone: None,
        alternate_shell: String::new(),
        work_dir: String::new(),
        remote_application_mode: false,
        rail_support_level: ironrdp::pdu::rdp::capability_sets::RailSupportLevel::empty(),
    })
}

fn display(emit: &Function, size: DesktopSize) -> Result<DecodedImage> {
    if !(1..=4096).contains(&size.width)
        || !(1..=4096).contains(&size.height)
        || u32::from(size.width) * u32::from(size.height) > 4096 * 2160
    {
        return Err("display");
    }
    emit.call3(
        &JsValue::NULL,
        &"size".into(),
        &size.width.into(),
        &size.height.into(),
    )
    .map_err(|_| "display")?;
    Ok(DecodedImage::new(
        PixelFormat::RgbA32,
        size.width,
        size.height,
    ))
}

fn paint(
    emit: &Function,
    image: &DecodedImage,
    left: u16,
    top: u16,
    right: u16,
    bottom: u16,
) -> Result<()> {
    if left > right || top > bottom || right >= image.width() || bottom >= image.height() {
        return Err("display");
    }
    let width = right - left + 1;
    let height = bottom - top + 1;
    let bytes = usize::from(width) * 4;
    let mut pixels = Vec::with_capacity(bytes * usize::from(height));
    for y in top..=bottom {
        let start = usize::from(y) * image.stride() + usize::from(left) * 4;
        pixels.extend_from_slice(&image.data()[start..start + bytes]);
    }
    emit.call6(
        &JsValue::NULL,
        &"paint".into(),
        &Uint8ClampedArray::from(pixels.as_slice()),
        &left.into(),
        &top.into(),
        &width.into(),
        &height.into(),
    )
    .map_err(|_| "display")?;
    Ok(())
}

type Input = Option<Vec<Operation>>;
async fn run(
    stream: Stream,
    mut events: mpsc::Receiver<Input>,
    emit: Function,
    computer: String,
    fingerprint: String,
    config: connector::Config,
) -> Result<()> {
    let tls = tls::connector(&fingerprint)?;
    let mut framed = LocalFuturesFramed::new(stream);
    let mut connector = ClientConnector::new(config, ([127, 0, 0, 1], 0).into());
    let upgrade = rdp::connect_begin(&mut framed, &mut connector)
        .await
        .map_err(|_| "nla")?;
    let ClientConnectorState::EnhancedSecurityUpgrade { selected_protocol } = &connector.state
    else {
        return Err("nla");
    };
    if *selected_protocol != SecurityProtocol::HYBRID
        && *selected_protocol != SecurityProtocol::HYBRID_EX
    {
        return Err("nla");
    }
    let (stream, extra) = framed.into_inner();
    if !extra.is_empty() {
        return Err("nla");
    }
    // Windows computer names need not be valid DNS names. We use the pinned
    // listener certificate for identity and the computer name for CredSSP.
    let address = rustls::pki_types::ServerName::IpAddress(std::net::Ipv4Addr::LOCALHOST.into());
    let secure = tls
        .connect(address, stream)
        .await
        .map_err(|_| "certificate")?;
    let leaf = secure
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|list| list.first())
        .ok_or("certificate")?;
    let public_key = tls::public_key(leaf)?;
    let upgraded = rdp::mark_as_upgraded(upgrade, &mut connector);
    let mut framed = LocalFuturesFramed::new(secure);
    let result = rdp::connect_finalize(
        upgraded,
        connector,
        &mut framed,
        &mut LocalOnly,
        computer.into(),
        public_key,
        None,
    )
    .await
    .and_then(ConnectionOutcome::into_connected)
    .map_err(|_| "credentials")?;
    let mut image = display(&emit, result.desktop_size)?;
    let factory = result.activation_factory;
    let mut active = ActiveStageBuilder {
        static_channels: result.static_channels,
        user_channel_id: result.user_channel_id,
        io_channel_id: result.io_channel_id,
        message_channel_id: result.message_channel_id,
        share_id: result.share_id,
        compression_type: result.compression_type,
        enable_server_pointer: result.enable_server_pointer,
        pointer_software_rendering: result.pointer_software_rendering,
    }
    .build();
    let mut input = Database::new();
    loop {
        let outputs = futures::select! {
            packet = framed.read_pdu().fuse() => {
                let (action, bytes) = packet.map_err(|_| "closed")?;
                active.process(&mut image, action, &bytes, framed.last_read_at())
            },
            update = events.next().fuse() => {
                let keys = match update.ok_or("closed")? {
                    Some(ops) => input.apply(ops),
                    None => input.release_all(),
                };
                active.process_fastpath_input(&mut image, &keys)
            }
        }
        .map_err(|_| "session")?;
        for event in outputs {
            match event {
                ActiveStageOutput::ResponseFrame(data) => {
                    framed.write_all(&data).await.map_err(|_| "closed")?
                }
                ActiveStageOutput::GraphicsUpdate(r) => {
                    paint(&emit, &image, r.left, r.top, r.right, r.bottom)?
                }
                ActiveStageOutput::Terminate(_) => return Ok(()),
                ActiveStageOutput::DeactivateAll => {
                    let mut sequence = factory.create();
                    let mut buf = WriteBuf::new();
                    loop {
                        match sequence.connection_activation_state() {
                            ConnectionActivationState::Finalized {
                                desktop_size,
                                share_id,
                                enable_server_pointer,
                                pointer_software_rendering,
                                static_channel_chunk_size,
                                ..
                            } => {
                                if !active.reactivate(
                                    factory.io_channel_id(),
                                    factory.user_channel_id(),
                                    share_id,
                                    enable_server_pointer,
                                    pointer_software_rendering,
                                    static_channel_chunk_size,
                                ) {
                                    return Err("session");
                                }
                                image = display(&emit, desktop_size)?;
                                break;
                            }
                            ConnectionActivationState::Redirected { .. } => return Err("session"),
                            _ => rdp::single_sequence_step(&mut framed, &mut sequence, &mut buf)
                                .await
                                .map_err(|_| "session")?,
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

#[wasm_bindgen]
pub struct Logon {
    stream: Stream,
    emit: Function,
    tx: RefCell<mpsc::Sender<Input>>,
    rx: RefCell<Option<mpsc::Receiver<Input>>>,
}

#[wasm_bindgen]
impl Logon {
    #[wasm_bindgen(constructor)]
    pub fn new(emit: Function) -> Self {
        let (tx, rx) = mpsc::channel(128);
        Self {
            stream: Stream::new(emit.clone()),
            emit,
            tx: RefCell::new(tx),
            rx: RefCell::new(Some(rx)),
        }
    }

    pub fn start(
        &self,
        computer: String,
        fingerprint: String,
        user: String,
        password: String,
    ) -> Promise {
        let stream = self.stream.clone();
        let events = self.rx.borrow_mut().take();
        let emit = self.emit.clone();
        future_to_promise(async move {
            let cfg = config(user, password, &computer)?;
            run(
                stream,
                events.ok_or("session")?,
                emit,
                computer,
                fingerprint,
                cfg,
            )
            .await?;
            Ok(JsValue::UNDEFINED)
        })
    }

    pub fn receive(&self, bytes: Vec<u8>) -> bool {
        self.stream.receive(bytes)
    }
    pub fn ack(&self, len: usize) -> bool {
        self.stream.ack(len)
    }

    pub fn input(&self, kind: &str, x: u16, y: u16, value: i32, down: bool) -> bool {
        let position = Operation::MouseMove(MousePosition { x, y });
        let ops = match kind {
            "reset" => None,
            "move" => Some(vec![position]),
            "button" => {
                let Some(button) = MouseButton::from_web_button(value as u8) else {
                    return false;
                };
                Some(vec![
                    position,
                    if down {
                        Operation::MouseButtonPressed(button)
                    } else {
                        Operation::MouseButtonReleased(button)
                    },
                ])
            }
            "wheel" => Some(vec![Operation::WheelRotations(WheelRotations {
                is_vertical: true,
                rotation_units: value.clamp(-255, 255) as i16,
            })]),
            "key" => {
                let code = Scancode::from_u16(value as u16);
                Some(vec![if down {
                    Operation::KeyPressed(code)
                } else {
                    Operation::KeyReleased(code)
                }])
            }
            _ => return false,
        };
        self.tx.borrow_mut().try_send(ops).is_ok()
    }
}
