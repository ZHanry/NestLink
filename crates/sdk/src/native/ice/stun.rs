use super::AddressPolicy;
use nestlink_traversal::stun;
use std::{io, net::SocketAddr, time::Duration};
use tokio::{net::UdpSocket, time::Instant};

/// Probe every configured server from the socket that ICE and QUIC will use.
/// Only a response to that server's own transaction can supply the mapping.
pub(super) async fn discover(
    socket: std::net::UdpSocket,
    servers: &[SocketAddr],
    policy: &AddressPolicy,
) -> io::Result<Option<SocketAddr>> {
    let local = socket.local_addr()?;
    let socket = UdpSocket::from_std(socket)?;
    let pending: Vec<_> = servers
        .iter()
        .map(|&server| (server, stun::transaction()))
        .collect();
    let mut bytes = [0; stun::MAXIMUM + 1];
    for wait_ms in [250, 500, 750] {
        let until = Instant::now() + Duration::from_millis(wait_ms);
        for (server, transaction) in &pending {
            let request = stun::request(transaction);
            // An unreachable server does not invalidate another server's reply.
            let _ = socket.send_to(&request, server).await;
        }
        while Instant::now() < until {
            let (count, source) = tokio::select! { biased;
                _ = tokio::time::sleep_until(until) => break,
                received = socket.recv_from(&mut bytes) => match received {
                    Ok(packet) => packet,
                    Err(error) if matches!(error.kind(), io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset) => continue,
                    Err(error) => return Err(error),
                },
            };
            if let Some((_, transaction)) = pending.iter().find(|(server, _)| *server == source)
                && let Ok(observed) = stun::mapped_address(&bytes[..count], transaction)
                && observed.is_ipv4() == local.is_ipv4()
                && policy.allows(observed.ip())
            {
                return Ok(Some(observed));
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn secondary_stun_maps_the_original_socket_and_ignores_stale_responses()
    -> Result<(), Box<dyn std::error::Error>> {
        let client = std::net::UdpSocket::bind("127.0.0.1:0")?;
        client.set_nonblocking(true)?;
        let original = client.local_addr()?;
        let silent = UdpSocket::bind("127.0.0.1:0").await?;
        let secondary = UdpSocket::bind("127.0.0.1:0").await?;
        let servers = [silent.local_addr()?, secondary.local_addr()?];
        let mapped: SocketAddr = "203.0.113.42:51234".parse()?;
        let policy = AddressPolicy::new(&[])?;
        let responder = async {
            let mut request = [0; stun::MAXIMUM];
            let (count, peer) = secondary.recv_from(&mut request).await?;
            assert_eq!(peer, original);
            let mut stale = request[..count].to_vec();
            stale[8] ^= 1;
            let old_mapping = SocketAddr::new(mapped.ip(), mapped.port() - 1);
            secondary
                .send_to(&stun::response(&stale, old_mapping)?, peer)
                .await?;
            secondary
                .send_to(&stun::response(&request[..count], mapped)?, peer)
                .await?;
            Ok::<_, io::Error>(())
        };
        let probe = client.try_clone()?;
        let (result, sent) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(discover(probe, &servers, &policy), responder)
        })
        .await?;
        sent?;
        assert_eq!(result?, Some(mapped));
        drop(client);
        assert_eq!(std::net::UdpSocket::bind(original)?.local_addr()?, original);
        Ok(())
    }
}
