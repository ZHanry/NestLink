use nestlink_traversal::stun;
use std::{io, net::SocketAddr};
use tokio::{net::UdpSocket, task::JoinSet};

pub(super) async fn run(servers: Vec<SocketAddr>) -> io::Result<()> {
    if servers.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "no managed STUN endpoints configured",
        ));
    }
    let mut probes = JoinSet::new();
    for (index, server) in servers.into_iter().enumerate() {
        probes.spawn(async move {
            let observed = async {
                let bind = if server.is_ipv4() {
                    "0.0.0.0:0"
                } else {
                    "[::]:0"
                };
                let socket = UdpSocket::bind(bind).await?;
                stun::discover(&socket, &[server], |_| true).await
            }
            .await;
            let status = match observed {
                Ok(Some(_)) => "binding_verified",
                Ok(None) => "no_valid_reply",
                Err(_) => "socket_error",
            };
            (
                index,
                if server.is_ipv4() { "ipv4" } else { "ipv6" },
                status,
            )
        });
    }
    let mut results = Vec::new();
    while let Some(done) = probes.join_next().await {
        results.push(done.map_err(io::Error::other)?);
    }
    results.sort_unstable();
    for (index, family, status) in &results {
        println!(
            "endpoint={} family={} observer=local_machine result={}",
            index + 1,
            family,
            status
        );
    }
    if results
        .iter()
        .all(|(_, _, result)| *result == "binding_verified")
    {
        Ok(())
    } else {
        Err(io::Error::other(
            "one or more configured STUN probes failed",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn managed_probe_requires_the_current_transaction() -> io::Result<()> {
        let peer = UdpSocket::bind("127.0.0.1:0").await?;
        let endpoint = peer.local_addr()?;
        let responder = async {
            let mut packet = [0; stun::MAXIMUM];
            let (len, client) = peer.recv_from(&mut packet).await?;
            let mut stale = packet[..len].to_vec();
            stale[8] ^= 1;
            peer.send_to(&stun::response(&stale, client)?, client)
                .await?;
            peer.send_to(&stun::response(&packet[..len], client)?, client)
                .await?;
            Ok::<_, io::Error>(())
        };
        tokio::try_join!(run(vec![endpoint]), responder)?;
        let silent = UdpSocket::bind("127.0.0.1:0").await?;
        assert!(run(vec![silent.local_addr()?]).await.is_err());
        assert!(run(vec![]).await.is_err());
        Ok(())
    }
}
