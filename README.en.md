# NestLink 1.0.0

NestLink connects Windows PCs through a self-hosted Ubuntu server. Use the Windows app to share a desktop, publish a local service or join a virtual IPv4 network. The included web console can control a PC, manage shares and accounts, and review network access. Both interfaces use Simplified Chinese.

[中文](README.md) · [Guide](docs/guide.md) · [Security](SECURITY.md) · [Build and test](CONTRIBUTING.md) · [Acceptance results](docs/acceptance.md)

## Install

**Install 1.0.0 on a fresh system.** Use matching client and server releases. Back up any existing deployment first. Accounts, devices, grants, shares and networks from other versions are not imported.

| Platform | Download |
| --- | --- |
| Windows 10 22H2 or Windows 11 x64 | [NestLink-1.0.0-windows-x64-setup.exe](https://github.com/ZHanry/NestLink/releases/download/v1.0.0/NestLink-1.0.0-windows-x64-setup.exe) |
| Ubuntu 24.04 LTS with systemd, x64 or ARM64 | [NestLink-1.0.0-server.tar.gz](https://github.com/ZHanry/NestLink/releases/download/v1.0.0/NestLink-1.0.0-server.tar.gz) |

Verify your download against [NestLink-1.0.0-SHA256SUMS.txt](https://github.com/ZHanry/NestLink/releases/download/v1.0.0/NestLink-1.0.0-SHA256SUMS.txt). The Windows installer has no publisher signature. See [CONTRIBUTING.md](CONTRIBUTING.md) to build from source.

Point your console domain at the Ubuntu server using DNS-only records. Allow inbound TCP 80 and 443. To share web apps, point `*.tunnel.console.example.com` at the server too. Optional UDP 28748 helps peers discover their public addresses. Open only the specific TCP or UDP ports you intend to map within 30000–30099.

From an empty directory on the server, replace the example domain and run the command below. It fetches the release and verifies the archive against the GitHub asset digest. See the [installation guide](docs/guide.md#核对文件并安装) to use a downloaded archive.

~~~sh
curl -fsSL https://raw.githubusercontent.com/ZHanry/NestLink/v1.0.0/install.sh -o nestlink-install.sh && sudo bash nestlink-install.sh console.example.com
~~~

The installer selects the correct binary and integrates with system Caddy. For a custom gateway, read the [gateway instructions](docs/guide.md#自有网关) before using `--external`. Keep the local NestLink listener on 28747 and the Caddy admin API private.

Read the initial password with `sudo cat /var/lib/nestlink/initial-password`. Sign in over HTTPS as `admin`. Change the password in **账号设置** to remove the bootstrap file, then create separate accounts for other people. Install the Windows app and run it as a standard user. It can stay in the notification area and optionally start at Windows sign-in.

## Use

- **远程控制** — Select a device and choose **连接**. Compare the security codes over a trusted channel. The host can reject the request, allow viewing or grant input. Only Windows devices on the same account can be remembered. The host can withdraw input, stop sharing or revoke saved access. A single-use assistance code works for five minutes across accounts on the same server. Text and file transfers require confirmation.
- **内网穿透** — Share a local HTTP or HTTPS site using a public HTTPS URL and a separate access code. Raw TCP and UDP mappings default to one source IPv4 address. Selecting public access requires explicit confirmation. Pause and resume without changing the address. Use application authentication and encryption, since the gateway handles forwarded traffic.
- **虚拟组网** — Create a network, join from a second PC, approve the adapter prompt and check connectivity before using the virtual IP. Invite another account to a specific TCP or UDP service on the providing PC. Revoke access when it is no longer needed.

Remote desktop and virtual network data are encrypted between endpoints. Peers use WebRTC when possible and fall back to the existing relay. The server still manages accounts, public keys, session metadata and web client delivery. Short interruptions can resume a verified desktop session for up to 90 seconds while both clients remain running.

**Locked hosts** require a separate opt-in, a previously remembered Windows device with control rights, and a Windows edition supporting Remote Desktop hosting with Network Level Authentication on port 3389. Windows handles authentication. The physical console can remain locked. Keep 3389 off the public Internet. A secure desktop pauses ordinary capture and input.
