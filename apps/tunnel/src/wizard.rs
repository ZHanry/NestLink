use nestlink_protocol::api::{
    ServiceDefinition, ServiceIngress, ServiceLimits, ServiceSourceNetwork,
};
use std::{
    io::{self, Write},
    net::SocketAddr,
};

pub(super) struct Plan {
    pub definition: ServiceDefinition,
    pub backend: &'static str,
    pub target: SocketAddr,
}

fn prompt(label: &str) -> io::Result<String> {
    print!("  {label} › ");
    io::stdout().flush()?;
    let mut line = String::new();
    if io::stdin().read_line(&mut line)? == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(line.trim().to_owned())
}

fn ingress(protocol: &str, entry: String) -> super::Result<(&'static str, ServiceIngress)> {
    Ok(match protocol {
        "1" | "tcp" => (
            "tcp",
            ServiceIngress::Tcp {
                port: entry.parse()?,
            },
        ),
        "2" | "udp" => (
            "udp",
            ServiceIngress::Udp {
                port: entry.parse()?,
            },
        ),
        "3" | "http" => ("http", ServiceIngress::Http { hostname: entry }),
        "4" | "https" => ("http", ServiceIngress::Https { hostname: entry }),
        _ => return Err("请选择 1–4".into()),
    })
}

fn local(value: &str) -> super::Result<SocketAddr> {
    let target: SocketAddr = value.parse()?;
    if !target.ip().is_loopback() || target.port() == 0 {
        return Err("仅允许本机回环地址和非零端口".into());
    }
    Ok(target)
}

fn source(value: &str) -> super::Result<ServiceSourceNetwork> {
    let (ip, prefix) = value.split_once('/').ok_or("需要来源 CIDR")?;
    let network = ServiceSourceNetwork {
        address: ip.into(),
        prefix: prefix.parse()?,
    };
    network.validate()?;
    if network.prefix == 0 {
        return Err("请选择明确的来源网段，不能对所有人开放".into());
    }
    Ok(network)
}

pub(super) fn read(device: &str) -> super::Result<Option<Plan>> {
    let edge_node_id = prompt("边缘节点 ID（向管理员索取）")?;
    if !nestlink_protocol::valid_id(&edge_node_id) {
        return Err("请输入有效的边缘节点 ID".into());
    }
    let name = prompt("穿透名称")?;
    let protocol = prompt("1 TCP   2 UDP   3 HTTP   4 HTTPS（边缘终止 TLS）")?.to_ascii_lowercase();
    let (backend, requested_ingress) = ingress(&protocol, prompt("已分配的入口端口或域名")?)?;
    println!("\n2 / 3  本机服务与来源限制");
    let target = local(&prompt("本机地址，如 127.0.0.1:8080")?)?;
    let allowed_sources = vec![source(&prompt("允许来源 CIDR，如 203.0.113.4/32")?)?];
    let definition = ServiceDefinition {
        name,
        host_device_id: device.into(),
        edge_node_id,
        requested_ingress,
        allowed_sources,
        limits: ServiceLimits {
            maximum_connections: 8,
            bytes_per_second: 1048576,
            maximum_bytes: 1073741824,
            idle_timeout_seconds: 60,
        },
    };
    definition.validate()?;
    let entry = match &definition.requested_ingress {
        ServiceIngress::Tcp { port } => format!("TCP :{port}"),
        ServiceIngress::Udp { port } => format!("UDP :{port}"),
        ServiceIngress::Http { hostname } => format!("http://{hostname}"),
        ServiceIngress::Https { hostname } => format!("https://{hostname}"),
    };
    let allowed = &definition.allowed_sources[0];
    println!("\n3 / 3  确认登记本机并发布一次 · {}", definition.name);
    println!("  入口    {entry}  →  {backend}://{target}");
    println!("  边缘    {}", definition.edge_node_id);
    println!("  来源    {}/{}", allowed.address, allowed.prefix);
    println!("  限额    并发 8 · 1 MiB/s · 总量 1 GiB · 空闲 60 秒 · 最长 1 小时\n");
    Ok(
        (prompt("输入 YES 发布，其他输入取消")? == "YES").then_some(Plan {
            definition,
            backend,
            target,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_fixed_loopback_sockets_and_bounded_sources() {
        for bad in [
            "localhost:80",
            "0.0.0.0:80",
            "127.0.0.1:0",
            "192.168.1.1:80",
        ] {
            assert!(local(bad).is_err());
        }
        assert!(local("[::1]:8080").is_ok());
        for bad in ["0.0.0.0/0", "::/0", "10.0.0.1/24", "*", "10.0.0.0/33"] {
            assert!(source(bad).is_err());
        }
        assert!(source("203.0.113.4/32").is_ok());
    }
    #[test]
    fn https_entry_uses_plain_http_only_on_loopback() -> super::super::Result {
        let (protocol, entry) = ingress("4", "site.example.org".into())?;
        assert!(matches!(entry, ServiceIngress::Https { .. }));
        assert_eq!(protocol, "http");
        assert!(ingress("udp", "abc".into()).is_err());
        Ok(())
    }
}
