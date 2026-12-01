//! The short-lived signed TURN grant supplies the authority and transport.
//! The host only sends allocation credentials after the TLS handshake succeeds.
use async_trait::async_trait;
use nestlink_platform_network::path::NetworkPathManager;
use nestlink_traversal::turn_stream::read_frame;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use std::{io, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf},
    net::{TcpStream, lookup_host},
    sync::{Mutex, watch},
    time::timeout,
};
use webrtc::{
    ice::udp_network::{TurnStream, TurnStreamFactory},
    util::{Conn, Result as ConnResult},
};

pub(super) fn factory(paths: Arc<NetworkPathManager>) -> TurnStreamFactory {
    factory_with_tls(paths, None)
}

async fn managed_tls() -> io::Result<Arc<rustls::ClientConfig>> {
    let roots = match std::env::var_os("NESTLINK_TURN_CA_FILE") {
        None => Vec::new(),
        Some(path) => {
            let mut pem = Vec::new();
            tokio::fs::File::open(path)
                .await?
                .take(256 * 1024 + 1)
                .read_to_end(&mut pem)
                .await?;
            if pem.len() > 256 * 1024 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TURN trust file is too large",
                ));
            }
            let roots = CertificateDer::pem_slice_iter(&pem)
                .collect::<Result<Vec<_>, _>>()
                .map_err(io::Error::other)?;
            if roots.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "TURN trust file has no certificates",
                ));
            }
            roots
        }
    };
    let tls = nestlink_transport_stream::tls::public_client_config_with_roots(roots)
        .map_err(io::Error::other)?;
    Ok(Arc::new(tls))
}

fn factory_with_tls(
    paths: Arc<NetworkPathManager>,
    tls: Option<Arc<rustls::ClientConfig>>,
) -> TurnStreamFactory {
    Arc::new(move |host, port, secure| {
        let paths = Arc::clone(&paths);
        let tls = tls.clone();
        Box::pin(async move {
            timeout(Duration::from_secs(5), async {
                let stream = connect(&paths, &host, port).await?;
                let local = stream.local_addr()?;
                let peer = stream.peer_addr()?;
                paths.validate_bound(local)?;
                stream.set_nodelay(true)?;
                if secure {
                    let tls = match tls {
                        Some(tls) => tls,
                        None => managed_tls().await?,
                    };
                    let name = ServerName::try_from(host).map_err(io::Error::other)?;
                    let stream = tokio_rustls::TlsConnector::from(tls)
                        .connect(name, stream)
                        .await?;
                    Ok(Arc::new(StreamConn::new(stream, local, peer)) as TurnStream)
                } else {
                    Ok(Arc::new(StreamConn::new(stream, local, peer)) as TurnStream)
                }
            })
            .await?
        })
    })
}

async fn connect(paths: &NetworkPathManager, host: &str, port: u16) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::AddrNotAvailable, "no TURN address");
    for peer in lookup_host((host, port)).await?.take(4) {
        let wildcard = if peer.is_ipv4() {
            SocketAddr::from(([0; 4], 0))
        } else {
            SocketAddr::from(([0; 16], 0))
        };
        let result = async {
            let socket = paths.bind_tcp(wildcard)?;
            timeout(Duration::from_millis(1200), socket.connect(peer)).await?
        }
        .await;
        match result {
            Ok(stream) => return Ok(stream),
            Err(error) => last = error,
        }
    }
    Err(last)
}

struct StreamConn<S> {
    reader: Mutex<ReadHalf<S>>,
    writer: Mutex<WriteHalf<S>>,
    closed: watch::Sender<bool>,
    local: SocketAddr,
    peer: SocketAddr,
}

impl<S: AsyncRead + AsyncWrite> StreamConn<S> {
    fn new(stream: S, local: SocketAddr, peer: SocketAddr) -> Self {
        let (reader, writer) = tokio::io::split(stream);
        Self {
            reader: Mutex::new(reader),
            writer: Mutex::new(writer),
            closed: watch::channel(false).0,
            local,
            peer,
        }
    }
}

#[async_trait]
impl<S: AsyncRead + AsyncWrite + Send + Sync + Unpin + 'static> Conn for StreamConn<S> {
    async fn connect(&self, peer: SocketAddr) -> ConnResult<()> {
        if self.peer != peer {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "TURN peer mismatch").into());
        }
        Ok(())
    }
    async fn recv(&self, bytes: &mut [u8]) -> ConnResult<usize> {
        let mut closed = self.closed.subscribe();
        let mut reader = self.reader.lock().await;
        let result = tokio::select! {
            biased;
            _ = closed.wait_for(|closed| *closed) => Err(io::Error::from(io::ErrorKind::BrokenPipe)),
            result = read_frame(&mut *reader, bytes) => result,
        };
        if result.is_err() {
            self.closed.send_replace(true);
        }
        Ok(result?)
    }
    async fn recv_from(&self, bytes: &mut [u8]) -> ConnResult<(usize, SocketAddr)> {
        Ok((self.recv(bytes).await?, self.peer))
    }
    async fn send(&self, bytes: &[u8]) -> ConnResult<usize> {
        let mut closed = self.closed.subscribe();
        let mut writer = self.writer.lock().await;
        let result = tokio::select! {
            biased;
            _ = closed.wait_for(|closed| *closed) => Err(io::Error::from(io::ErrorKind::BrokenPipe)),
            result = timeout(Duration::from_secs(2), async {
                writer.write_all(bytes).await?;
                writer.flush().await
            }) => {
                result.map_err(io::Error::from).and_then(|written| written)
            }
        };
        if result.is_err() {
            self.closed.send_replace(true);
        }
        result?;
        Ok(bytes.len())
    }
    async fn send_to(&self, bytes: &[u8], target: SocketAddr) -> ConnResult<usize> {
        self.connect(target).await?;
        self.send(bytes).await
    }
    fn local_addr(&self) -> ConnResult<SocketAddr> {
        Ok(self.local)
    }
    fn remote_addr(&self) -> Option<SocketAddr> {
        Some(self.peer)
    }
    async fn close(&self) -> ConnResult<()> {
        self.closed.send_replace(true);
        timeout(Duration::from_secs(2), self.writer.lock().await.shutdown())
            .await
            .map_err(io::Error::from)??;
        Ok(())
    }
    fn as_any(&self) -> &(dyn std::any::Any + Send + Sync) {
        self
    }
}

#[cfg(test)]
mod tests;
