# NestLink 2.5.0 RC 1

NestLink connects Windows PCs through a self-hosted Ubuntu server. Use the Windows app to share a desktop, publish a local service or join a virtual IPv4 network. The included web console can control a PC, manage shares and accounts, and review network access. Both interfaces use Simplified Chinese.

[中文](README.md) · [Guide](docs/guide.md) · [Security](SECURITY.md) · [Build and test](CONTRIBUTING.md) · [Acceptance results](docs/acceptance.md)

## Install

**This release candidate is for testing on a fresh system.** Both packages report version 2.5.0. Use matching client and server releases. Back up any existing deployment first. Accounts, devices, grants, shares and networks from other versions are not imported.

| Platform | Download |
| --- | --- |
| Windows 10 22H2 or Windows 11 x64 | [NestLink-2.5.0-windows-x64-setup.exe](https://github.com/ZHanry/NestLink/releases/download/v2.5.0-rc.1/NestLink-2.5.0-windows-x64-setup.exe) |
| Ubuntu 24.04 LTS with systemd, x64 or ARM64 | [NestLink-2.5.0-server.tar.gz](https://github.com/ZHanry/NestLink/releases/download/v2.5.0-rc.1/NestLink-2.5.0-server.tar.gz) |

Verify your download against [NestLink-2.5.0-SHA256SUMS.txt](https://github.com/ZHanry/NestLink/releases/download/v2.5.0-rc.1/NestLink-2.5.0-SHA256SUMS.txt). The Windows installer has no publisher signature. See [CONTRIBUTING.md](CONTRIBUTING.md) to build from source.

Point your console domain at the Ubuntu server using DNS-only records. Allow inbound TCP 80 and 443. To share web apps, point `*.tunnel.console.example.com` at the server too. Optional UDP 28748 helps peers discover their public addresses. Open only the specific TCP or UDP ports you intend to map within 30000–30099.

From an empty directory on the server, replace the example domain and run the command below. It fetches the release and verifies the archive against the GitHub asset digest. See the [installation guide](docs/guide.md#核对文件并安装) to use a downloaded archive.

~~~sh
curl -fsSL https://raw.githubusercontent.com/ZHanry/NestLink/v2.5.0-rc.1/install.sh -o nestlink-install.sh && sudo env NESTLINK_RELEASE=v2.5.0-rc.1 bash nestlink-install.sh console.example.com
~~~

The installer selects the correct binary and integrates with system Caddy. For a custom gateway, read the [gateway instructions](docs/guide.md#自有网关) before using `--external`. Keep the local NestLink listener on 28747 and the Caddy admin API private.

Read the initial password with `sudo cat /var/lib/nestlink/initial-password`. Sign in over HTTPS as `admin`. Change the password in **账号设置** to remove the bootstrap file, then create separate accounts for other people. Install the Windows app. Interactive launch requests administrator privileges. Cancel to keep the current privileges. It can stay in the notification area and optionally start at Windows sign-in.

## Remote desktop in 2.5

Windows starts the H.264 stream with the Media Foundation software encoder while the GPU initializes. If the hardware encoder repeatedly misses the frame budget and software was faster at the same resolution, the stream switches back to software. Windows N editions require the Media Feature Pack. Watch in the native app or a recent Edge or Chrome with H.264 WebCodecs support.

The encrypted relay carries the session while peers exchange ICE candidates and verify direct paths. If a path fails, the session falls back to the relay and retries. Open **连接质量** or click the connection status in the Windows toolbar to see the active path, measured performance and a redacted report.

Windows tries system routing and available physical WLAN or Ethernet interfaces by default. Direct traffic may bypass a VPN or proxy and disclose your address to the peer and STUN server. Choose system routing, a specific adapter, or relay only under **账号设置 → 直连设置**. The browser has an independent relay-only setting.

An elevated host can control elevated apps. UAC secure desktops suspend capture and input until local confirmation. In browser fullscreen, move to the top edge or tap it to show the toolbar.

## Use

- **远程控制** — Select an online device under the same account and choose **连接**. Windows clients and browsers connect automatically when the host allows remote control. The host can revoke input or stop the session. To assist someone, use a five-minute single-use code, compare security codes and have the host approve that request. Text and file transfers require confirmation.
- **内网穿透** — Save a local target even while it is starting. Forwarding starts when the service is ready. Share a local HTTP or HTTPS site using a public HTTPS URL and a separate access code. Raw TCP and UDP mappings default to one source IPv4 address. Selecting public access requires explicit confirmation. Pause and resume without changing the address. Use application authentication and encryption, since the gateway handles forwarded traffic.
- **虚拟组网** — Create a network, join from a second PC, approve the adapter prompt and check connectivity before using the virtual IP. Invite another account to a specific TCP or UDP service on the providing PC. Revoke access when it is no longer needed.

Remote desktop and virtual network data are encrypted between endpoints. Peers use WebRTC when possible and fall back to the existing relay. The server still manages accounts, public keys, session metadata and web client delivery. Short interruptions can resume a verified desktop session for up to 90 seconds while both clients remain running.

**Lock screen access is off by default.** The Windows installer includes a local console service. Sign in to Windows and NestLink, then enable **锁屏连接** in the host's **账号设置**. The Windows and web viewers use the same encrypted session, video and input path for the physical console. Windows authenticates the user. With a remembered account, the confirmation also enables startup at Windows sign-in. You can turn off startup separately. Before sign-in and after sign-out the host stays offline. Security prompts and policies requiring physical interaction still require someone at the computer. The session resumes when the regular desktop returns.
