use super::{Sdk, SdkError, Secret};
use nestlink_protocol::api::{MANAGEMENT_EVENTS_PROTOCOL, ManagementEvent};
use url::Url;

impl Sdk {
    fn event_url(&self) -> Result<Url, SdkError> {
        let mut url = self
            .origin
            .join("/api/v3/events")
            .map_err(|_| SdkError::Invalid)?;
        let scheme = if url.scheme() == "https" { "wss" } else { "ws" };
        url.set_scheme(scheme).map_err(|_| SdkError::Invalid)?;
        Ok(url)
    }

    fn event_token(&self) -> Result<Secret, SdkError> {
        let login = self.login.as_ref().ok_or(SdkError::SignIn)?;
        Ok(Secret::from_text(login.access.expose().to_owned()))
    }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
    use super::*;
    use futures_util::StreamExt as _;
    use std::{sync::Arc, time::Duration};
    use tokio::net::TcpStream;
    use tokio_tungstenite::{
        Connector, MaybeTlsStream, WebSocketStream, connect_async_tls_with_config,
        tungstenite::{
            Message,
            client::IntoClientRequest,
            http::{HeaderValue, header},
            protocol::WebSocketConfig,
        },
    };

    pub struct ManagementEvents(WebSocketStream<MaybeTlsStream<TcpStream>>);

    impl Sdk {
        /// Use the authenticated login that opened the workspace. The
        /// connection owns its own transport and never blocks SDK mutations.
        pub fn open_events(
            &self,
        ) -> Result<impl Future<Output = Result<ManagementEvents, SdkError>> + use<>, SdkError>
        {
            let mut request = self
                .event_url()?
                .as_str()
                .into_client_request()
                .map_err(|_| SdkError::Invalid)?;
            let token = self.event_token()?;
            let mut value = HeaderValue::from_str(&format!("Bearer {}", token.expose()))
                .map_err(|_| SdkError::Invalid)?;
            value.set_sensitive(true);
            request.headers_mut().insert(header::AUTHORIZATION, value);
            request.headers_mut().insert(
                header::SEC_WEBSOCKET_PROTOCOL,
                HeaderValue::from_static(MANAGEMENT_EVENTS_PROTOCOL),
            );
            let tls = nestlink_transport_stream::tls::public_client_config()
                .map_err(|_| SdkError::Invalid)?;
            Ok(async move {
                let config = WebSocketConfig::default()
                    .max_message_size(Some(16_384))
                    .max_frame_size(Some(16_384));
                let connection = tokio::time::timeout(
                    Duration::from_secs(5),
                    connect_async_tls_with_config(
                        request,
                        Some(config),
                        false,
                        Some(Connector::Rustls(Arc::new(tls))),
                    ),
                )
                .await
                .map_err(|_| SdkError::Timeout)?
                .map_err(|_| SdkError::Invalid)?;
                Ok(ManagementEvents(connection.0))
            })
        }
    }

    impl ManagementEvents {
        pub async fn next(&mut self) -> Option<ManagementEvent> {
            loop {
                let message = tokio::time::timeout(Duration::from_secs(15), self.0.next())
                    .await
                    .ok()??
                    .ok()?;
                match message {
                    Message::Text(text) => return serde_json::from_str(&text).ok(),
                    Message::Ping(_) | Message::Pong(_) => (),
                    _ => return None,
                }
            }
        }
    }
}
#[cfg(not(target_arch = "wasm32"))]
pub use native::ManagementEvents;

#[cfg(target_arch = "wasm32")]
mod browser {
    use super::*;
    use futures_channel::mpsc;
    use futures_util::StreamExt as _;
    use std::cell::RefCell;
    use wasm_bindgen::{JsCast, closure::Closure};
    use web_sys::{Event, MessageEvent, WebSocket};

    pub struct ManagementEvents {
        socket: WebSocket,
        inbox: mpsc::Receiver<ManagementEvent>,
        _open: Closure<dyn FnMut(Event)>,
        _message: Closure<dyn FnMut(MessageEvent)>,
        _closed: Closure<dyn FnMut(Event)>,
    }

    impl Sdk {
        pub fn open_events(&self) -> Result<ManagementEvents, SdkError> {
            let token = RefCell::new(Some(self.event_token()?));
            let socket =
                WebSocket::new_with_str(self.event_url()?.as_str(), MANAGEMENT_EVENTS_PROTOCOL)
                    .map_err(|_| SdkError::BrowserTransport)?;
            let (inbox_sender, inbox) = mpsc::channel(32);
            let opening = socket.clone();
            let open = Closure::<dyn FnMut(Event)>::new(move |_| {
                if let Some(token) = token.borrow_mut().take()
                    && opening.send_with_str(token.expose()).is_err()
                {
                    let _ = opening.close();
                }
            });
            let receiving = socket.clone();
            let mut sender = inbox_sender.clone();
            let message = Closure::<dyn FnMut(MessageEvent)>::new(move |event: MessageEvent| {
                let value = event
                    .data()
                    .as_string()
                    .filter(|value| value.len() <= 16_384)
                    .and_then(|value| serde_json::from_str::<ManagementEvent>(&value).ok());
                if value.is_none_or(|value| sender.try_send(value).is_err()) {
                    sender.close_channel();
                    let _ = receiving.close();
                }
            });
            let mut close_sender = inbox_sender;
            let closed = Closure::<dyn FnMut(Event)>::new(move |_| close_sender.close_channel());
            socket.set_onopen(Some(open.as_ref().unchecked_ref()));
            socket.set_onmessage(Some(message.as_ref().unchecked_ref()));
            socket.set_onclose(Some(closed.as_ref().unchecked_ref()));
            socket.set_onerror(Some(closed.as_ref().unchecked_ref()));
            Ok(ManagementEvents {
                socket,
                inbox,
                _open: open,
                _message: message,
                _closed: closed,
            })
        }
    }

    impl ManagementEvents {
        pub async fn next(&mut self) -> Option<ManagementEvent> {
            self.inbox.next().await
        }
    }

    impl Drop for ManagementEvents {
        fn drop(&mut self) {
            self.socket.set_onopen(None);
            self.socket.set_onmessage(None);
            self.socket.set_onclose(None);
            self.socket.set_onerror(None);
            let _ = self.socket.close();
        }
    }
}
#[cfg(target_arch = "wasm32")]
pub use browser::ManagementEvents;
