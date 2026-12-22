# NestLink 2.5.0 RC 5

NestLink connects Windows PCs through a self-hosted Ubuntu server. Use the Windows app to share a desktop, publish a local service or join a virtual IPv4 network. The included web console can control a PC, manage shares and accounts, and review network access. Both interfaces use Simplified Chinese.

[中文](README.md) · [Guide](docs/guide.md) · [Security](SECURITY.md) · [Build and test](CONTRIBUTING.md) · [Acceptance results](docs/acceptance.md)

## Install

**Use a fresh test installation with `2.5.0-rc.5` at both ends.** Back up any existing deployment first. RC 5 uses separate credentials and storage. Accounts, devices, grants, shares and networks from previous builds, including RC 4, stay with the old installation.

| Platform | Download |
| --- | --- |
| Windows 10 22H2 or Windows 11 x64 | [NestLink-2.5.0-rc.5-windows-x64-setup.exe](https://github.com/ZHanry/NestLink/releases/download/v2.5.0-rc.5/NestLink-2.5.0-rc.5-windows-x64-setup.exe) |
| Ubuntu 24.04 LTS with systemd, x64 or ARM64 | [NestLink-2.5.0-rc.5-server.tar.gz](https://github.com/ZHanry/NestLink/releases/download/v2.5.0-rc.5/NestLink-2.5.0-rc.5-server.tar.gz) |

Verify your download against [NestLink-2.5.0-rc.5-SHA256SUMS.txt](https://github.com/ZHanry/NestLink/releases/download/v2.5.0-rc.5/NestLink-2.5.0-rc.5-SHA256SUMS.txt). The Windows installer has no publisher signature. See [CONTRIBUTING.md](CONTRIBUTING.md) to build from source.

Point your console domain at the Ubuntu server using DNS-only records. Allow inbound TCP 80 and 443. To share web apps, point `*.tunnel.console.example.com` at the server too. Optional UDP 28748 helps peers discover their public addresses. Open only the specific TCP or UDP ports you intend to map within 30000–30099.

From an empty directory on the server, replace the example domain and run the command below. It uses the GitHub API and verifies the archive against the published SHA-256 digest. See the [installation guide](docs/guide.md#核对文件并安装) to use a downloaded archive.

~~~sh
curl -fsSL -H 'Accept: application/vnd.github.raw+json' 'https://api.github.com/repos/ZHanry/NestLink/contents/install.sh?ref=v2.5.0-rc.5' -o nestlink-install.sh && sudo bash nestlink-install.sh console.example.com
~~~

The installer selects the correct binary and integrates with system Caddy. For a custom gateway, read the [gateway instructions](docs/guide.md#自有网关) before using `--external`. Keep the local NestLink listener on 28747 and the Caddy admin API private.

Read the initial password with `sudo cat /var/lib/nestlink/initial-password`. Sign in over HTTPS as `admin`. Change the password in **账号设置** to remove the bootstrap file, then create separate accounts for other people. Install the Windows app. Interactive launch requests administrator privileges. Cancel to keep the current privileges. It can stay in the notification area and optionally start at Windows sign-in.

## Remote desktop in 2.5

Windows starts the H.264 stream with the Media Foundation software encoder while the GPU initializes. If the hardware encoder repeatedly misses the frame budget and software was faster at the same resolution, the stream switches back to software. Windows N editions require the Media Feature Pack. Watch in the native app or a recent Edge or Chrome with H.264 WebCodecs support.

Remote desktop and virtual networking require a working two-way UDP path. A lost connection pauses video, input and transfers while both endpoints retry. Open **连接质量** or click the connection status in the Windows toolbar to retry manually or copy a redacted report. If STUN succeeds at both ends but UDP checks receive no replies, try a different network.

Windows tries system routing and available physical WLAN or Ethernet interfaces by default. Direct traffic may bypass a VPN or proxy and disclose your address to the peer and STUN server. Choose system routing or a specific adapter under **账号设置 → 直连设置**. The web console follows the browser's WebRTC policies.

An elevated host can control elevated apps. UAC secure desktops suspend capture and input until local confirmation. In browser fullscreen, move to the top edge or tap it to show the toolbar.

## Use

- **远程控制** — Select an online device under the same account and choose **连接**. Windows clients and browsers connect automatically when the host allows remote control. The host can revoke input or stop the session. To assist someone, use a five-minute single-use code, compare security codes and have the host approve that request. Text and file transfers require confirmation.
- **内网穿透** — Choose HTTPS, TCP or UDP. For a local HTTP site, enter a port such as `23062`. Use `https://` only when the origin supports TLS with a trusted certificate. Confirm public access before publishing. Caddy requests a certificate on first use. Keep the site's own login enabled. TCP and UDP mappings default to one authorized source IPv4 address. Forwarding starts when the local service becomes available. Pause and resume without changing the address.
- **虚拟组网** — Create a network, join from a second PC, approve the adapter prompt and check connectivity before using the virtual IP. Invite another account to a specific TCP or UDP service on the providing PC. Revoke access when it is no longer needed.

Remote desktop and virtual network data travel directly between encrypted endpoints. There is no relay fallback. The server handles accounts, session signaling, limited diagnostics and the web console. HTTPS, TCP and UDP tunnels still pass through the server. Verified desktop sessions can resume after brief interruptions of up to 90 seconds while both clients remain running.

**Lock screen access requires local consent.** The Windows installer includes a console service. Sign in to Windows and NestLink, then choose **允许锁屏连接** when prompted or enable **锁屏连接** in **账号设置**. With a remembered account this also enables startup at Windows sign-in, which can be turned off independently. Once ready, a Windows or web viewer on the same account can connect to the locked physical console. Windows authenticates the user. The host stays offline before sign-in and after sign-out. Prompts that require physical interaction must be handled locally. The session resumes when the regular desktop returns.
