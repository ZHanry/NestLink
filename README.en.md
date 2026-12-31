# NestLink

**Self-hosted remote desktop, private networking and service publishing.** Control a Windows PC from another PC or a browser. Sign in to reach your own devices, or provide assistance without either person signing in to NestLink. Your Ubuntu server manages accounts, devices and permissions.

[简体中文](README.md) · [Download 1.8.0](https://github.com/ZHanry/NestLink/releases/tag/v1.8.0) · [Guest assistance](#guest-assistance) · [Setup guide](docs/guide.md) · [How it works](#how-it-works) · [Security](SECURITY.md) · [Development](CONTRIBUTING.md)

![Remote control in the Windows client with example devices](docs/images/remote.png)

| Task | How to start | Where traffic goes |
| --- | --- | --- |
| Connect to your own PC | Sign in to the same account and choose **Connect** or **File Transfer** beside the device. | The endpoints encrypt video, input, text and files. They try a direct connection first by default. |
| Help someone else | Enter the host's server address and nine-digit device code. Wait for approval or use a control password the host has set. | The host's server coordinates the session and can relay encrypted traffic. |
| Connect devices privately | Create a network on Windows and use the assigned virtual IPv4 addresses. Invite another account to a specific service if needed. | Each pair of Windows devices exchanges encrypted packets directly or through the relay. |
| Publish a service | Create an HTTPS website or a TCP or UDP mapping. Visitors can use an existing browser or client. | The public endpoint forwards traffic through your server to the publishing PC. |

**If direct connections fail**, the administrator can open **Account settings** in the web console and enable **Allow all users to use the relay** (允许所有用户使用中转). This switch is off by default and covers guests too. Desktop, file and network permissions still apply. Users can choose [Auto, Direct only or Always relay](docs/guide.md#直连与代理).

## Downloads

| Platform | 1.8.0 stable release |
| --- | --- |
| Windows 10 22H2 or Windows 11 x64 | [Windows installer](https://github.com/ZHanry/NestLink/releases/download/v1.8.0/NestLink-1.8.0-win-x64-setup.exe) |
| Ubuntu 24.04 LTS with systemd, x64 or ARM64 | [Server and web console](https://github.com/ZHanry/NestLink/releases/download/v1.8.0/NestLink-1.8.0-ubuntu-server.tar.gz) |
| Both packages | [SHA-256 checksums](https://github.com/ZHanry/NestLink/releases/download/v1.8.0/NestLink-1.8.0-sha256.txt) |

If a matching server is already available, install the Windows client on the host. The viewer can use the server's HTTPS page. To run your own server, follow the [setup steps](#set-up-the-server).

The Windows installer is unsigned. Use PowerShell `Get-FileHash` or Linux `sha256sum` to verify your download. **Use matching 1.8.0 packages for a fresh installation.** Back up your existing deployment, keep another way to reach your PCs, install the server in a clean environment and uninstall the old client before installing this one. Create accounts, register devices and set permissions again.

**Remote desktop requires H.265 support.** The host must encode HEVC and the viewer must decode it. Browsers need WebCodecs with HEVC support over HTTPS. Public packages do not include Microsoft HEVC Video Extensions. A separately built private offline installer is for appropriately licensed devices only.

### Guest assistance

1. **On the host**, unlock Windows and open NestLink. Select **Let someone control this PC**, enter the server address and choose **Enable assistance**. Once online, share the server address and nine-digit device code with someone you trust. If signed in, open **Remote control → Temporary assistance**.
2. **On the viewer**, select **Control another PC** in Windows or **Remote assistance** on the host server's web sign-in page. Enter the device code. Leave the password blank to request approval. Compare the security code for this session over a trusted channel. The person at the host can then choose **View only** or **Allow control**.
3. **For access without a prompt**, the host can generate a control password or set a case-sensitive one with 8–32 English letters and digits, including at least one of each. Select 1, 3 or 7 days, or no expiry. Both endpoints verify the password before granting control of the ordinary desktop. An incorrect or expired password stops the attempt.

The device code is reusable. To revoke access without a prompt, end the session and choose **Disable password**. Select **Stop accepting requests** as well to block new requests using the code.

Already signed in to another server? On Windows, choose **Use another server** (使用其他服务器) to keep your existing sign-in. In the browser, select **Cross-server assistance** (跨网协助). Verify the address in the new tab before entering the device code and password there. [Assistance and transfer rules](docs/guide.md#临时协助与传递)

### Set up the server

1. Replace `console.example.com` with your lowercase domain. Point its A record to the server. Allow TCP 80 and 443. UDP 28748 is recommended for built-in STUN. For HTTPS publishing, also point `*.tunnel.console.example.com` to the same server.
2. Run this command in an empty directory on Ubuntu with curl, Python 3 and access to Ubuntu packages. The installer checks the GitHub asset digest, selects the CPU architecture, sets up systemd and integrates with the system Caddy service. For a self-managed proxy, see the [external gateway instructions](docs/guide.md#自有网关).

~~~sh
curl -fsSL -H 'Accept: application/vnd.github.raw+json' 'https://api.github.com/repos/ZHanry/NestLink/contents/install.sh?ref=v1.8.0' -o nestlink-install.sh && sudo bash nestlink-install.sh console.example.com
~~~

3. Run `sudo cat /var/lib/nestlink/initial-password` on the server. Open `https://console.example.com`, sign in as `admin` and change the password in account settings. Create separate accounts for people who need to manage their own PCs or join a private network.

### Connect to your own PC

1. Open NestLink on the Windows host. Enter your server domain and sign in. Make sure remote control is enabled. Windows keeps you signed in. Sign out on shared PCs. Starting NestLink at Windows sign-in remains optional.
2. Sign in to the same account on another Windows PC with HEVC decoding, or use a current Edge or Chrome browser with HEVC WebCodecs support. Click **Connect** beside the device. Use **Note** to add a label of up to 32 characters. It syncs across the Windows and web device lists for this account.
3. The host's main window hides automatically while the desktop is shared. Use the sharing card at the bottom right to revoke control or end the session. Click its left arrow to reopen a collapsed card. The system tray menu also lets you expand the card or end the session.

On Windows, open **Control Center** in the title bar and select full screen. On the web, use the full-screen button. Open Control Center from the floating button in full screen. Drag it to either side. It tucks into the edge when idle.

After Win+L, an authorized viewer on the same account proceeds automatically from the clock to Windows sign-in. Windows still requires authentication. The PC is offline before Windows sign-in and after sign-out. UAC secure desktop prompts require local confirmation.

![Windows viewer title bar with the shield and display picker beside the computer name](docs/images/caption.png)

### Privacy and displays

- **Shield beside the device name**　Turn on the privacy curtain, mute the host's audio outputs or lock Windows on disconnect. These controls are independent and initially off. Without auto-lock, ending the session reveals the desktop. The curtain leaves local input active. System dialogs, secure desktops and some overlays can remain visible.
- **Display picker**　Select a monitor by name. Adjust its Windows resolution or scaling for this session. Restore the display settings from the panel or disconnect. The viewer's 1:1 option only affects local presentation.
- **Super Screen**　The Windows installer installs the virtual display driver by default. Turn on Super Screen to create a temporary monitor and make it the only active display. The host's physical screens stop showing the desktop until the layout is restored. The [Amyuni](https://www.amyuni.com/) USB Mobile Monitor driver is needed only for Super Screen. Copyright 2014–2021 Amyuni Technologies Inc. Its license allows advertising prompts. The original notice is in `licenses/Amyuni.txt`.

Changing host settings requires an ordinary desktop session with control granted on the same account. View-only and temporary assistance sessions can still switch between displays. When the curtain or Super Screen is active, press **Ctrl+Alt+Shift+F10** on the host to end the session. In the Windows viewer, **Ctrl+Left Alt+Shift+Home** opens Control Center.

### Video, shortcuts and clipboard

- **Video**　Use Control Center in the Windows title bar or the quality and FPS menus in the web viewer. Choose a frame rate limit of 30, 60, 90, 120 or 144 FPS and a video bitrate target of 8, 14 or 30 Mbps. The default is 60 FPS at 14 Mbps. The signal icon turns red on a weak link. The selected quality stays in place, though the delivered frame rate may drop. Select 1:1 to see actual pixels and move to an edge to pan. Click the signal icon for live measurements and the display scale.
- **Shortcuts**　On an ordinary desktop with control granted, the focused Windows viewer forwards Win, Win+Shift+S, Print Screen, Alt+Tab, Alt+F4 and F11 to the host. Press **Ctrl+Left Alt+Home** to minimize the viewer and return to your PC. Windows, device drivers and browsers can reserve some shortcuts.
- **Clipboard**　Windows PCs on the same account share new plain text (1 MiB in UTF-8), screenshots and local files (20 files totaling up to 128 MiB) in both directions while control is granted. Sharing continues across apps. Pressing Ctrl+V or Shift+Insert in the viewer may send the current copy even if it was copied before connecting or while sharing was off. Turn off sharing in Account settings on either PC before copying sensitive information.
- **Files**　Select File Transfer beside an online device or open it from Control Center during a remote session. Same-account Windows clients with an authorized file session or remote control can send and retrieve files without per-file approval. Both panes open in Downloads and let you choose a local fixed or removable drive. This also works when either client runs as administrator. Folder access depends on the privileges of the running client. Each file can be up to 128 MiB.
- **Drag and drop**　Drop local files onto the remote desktop, an empty area of the File Explorer file list or a folder icon. Copying starts there with a Windows progress dialog. If Windows blocks drops into an elevated viewer, use **Control Center → Choose files and pick a destination…** and click the destination in the viewer. Recipients still confirm each file in assistance, view-only and web sessions, and when the host initiates a transfer to the viewer.
- **Connection logs**　On Windows, select Export redacted log next to Reconnect after a failed attempt. The device list and Account settings also offer the log until you exit the app. In a browser, export from Connection quality or save the previous log from the device list.

## How it works

### Connection setup

~~~mermaid
flowchart LR
    A["Windows or browser"] <-->|"HTTPS / WSS · signaling and optional encrypted relay"| S["Caddy and NestLink server"]
    B["Windows device"] <-->|"HTTPS / WSS · signaling and optional encrypted relay"| S
    S --- D[("SQLite")]
    A <-->|"Encrypted WebRTC · Windows only for private networking"| B
    C["External visitor"] -->|"HTTPS / TCP / UDP"| S
    S <-->|"Configured tunnel"| B
~~~

The server uses Boost.Asio and Beast. `Store` persists accounts, device public keys, device notes, service permissions and address assignments in SQLite. `Hub` coordinates sessions using current identity, permissions and device state. Windows protects local credentials with DPAPI. The web console uses Web Crypto. Peers verify each other and exchange encrypted messages over WebRTC data channels or a dedicated WSS relay opened with single-use tickets. The relay sees metadata such as participants, session times, permissions and traffic volume.

**Smart Direct is the Windows default.** LAN, IPv6 and regular ICE paths can connect immediately. When both Windows peers authorize and support enhanced checks, public mapping verification can start during the first negotiation. The client prefers a verified source. At most one inferred port on the same public egress is checked after the mapping pattern has been measured and confirmed for the pair. Mutual verification precedes ICE on that socket. Redundant probes stop when a path is ready.

Recent successful strategies guide future attempts for the same device and network. Each session rechecks identity, permissions and endpoints. Windows peers can repeat a disrupted port check once. An interruption pauses input and transfers. Recovery refreshes input credentials. For direct connections, browsers use their own WebRTC support.

> **Network privacy**　Smart Direct and explicit physical adapter selection can bypass a VPN or proxy and disclose your IP to peers and STUN services. Enhanced checks may contact Stuntman and, if needed, resolve that host through Cloudflare DNS over HTTPS. In the Windows client's **Account settings → Connection settings**, follow system routing, select an adapter or disable enhanced checks in advanced settings. [Details](SECURITY.md#直连与诊断)

### From screen capture to pointer feedback

- **Capture and encoding**　Windows uses DXGI desktop duplication or GDI, with GPU scaling and color conversion when available. The desktop, Windows sign-in screen and web viewer all use H.265 (HEVC) exclusively. The host tries hardware HEVC encoding first and can also use a software HEVC encoder. If either end lacks support, an error identifies the affected side.
- **Pacing and recovery**　During congestion, the host adjusts frame pacing while keeping the selected quality tier. All three quality tiers can refine text after scrolling stops. A still desktop needs fewer updates. Cumulative acknowledgments bound the video backlog, and the sender can replace a missing first frame.
- **Rendering and input**　Windows decodes on a worker thread and presents the latest image through Direct2D. Browsers decode through WebCodecs. With control enabled, the local pointer moves immediately. In view-only mode, a picture containing the remote pointer hides the local one over the video. The title bar, web toolbar and margins keep the local pointer.

### Private networks and tunnels

Wintun provides a virtual IPv4 adapter. Both endpoints enforce the device, protocol, port and traffic direction for an invited service. Revoking access stops the flow. See [private networking](docs/guide.md#虚拟组网).

Caddy terminates HTTPS and obtains certificates for active sites on demand. WebSocket is supported. **Published websites are public. Keep authentication enabled in the application.** TCP and UDP mappings default to one allowed public source IPv4 address. Open only the mapped ports you need. The gateway and server can see forwarded traffic. See [tunnels](docs/guide.md#内网穿透).

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| The PC is online but unreachable | Check whether control is paused, the host is busy or the lock screen service is still starting. Export the redacted log from Account settings on both PCs and compare the same attempt. A STUN mapping alone cannot prove connectivity. |
| The signal turns red or video stutters | Click the signal icon. Drag a window and compare network round trip, frame round trip and FPS. Try a 30 FPS limit first, then select the 8 Mbps quality tier if needed. Windows N editions need the Media Feature Pack. |
| A service is online but cannot be reached | Check the local target, wildcard DNS and certificate for HTTPS. For virtual networking, check the listening address, permissions and firewall. |

[Setup guide](docs/guide.md) · [Report an issue](https://github.com/ZHanry/NestLink/issues/new/choose)

## Source guide

| Area | Entry points |
| --- | --- |
| Accounts, devices and session state | [Protocol](common/protocol.hpp) · [Hub](server/hub.cpp) · [Store](server/store.cpp) |
| Routing and session protection | [Channel](client/channel.cpp) · [Smart Direct](client/direct) · [Encryption](client/secure.cpp) · [Relay](server/forward.cpp) |
| Guest assistance | [Windows](client/assistance.cpp) · [Web](web/assist.js) · [Server](server/assistance.cpp) |
| Desktop pipeline | [Capture](client/media.cpp) · [Codec](client/video.cpp) · [Sender](client/host.cpp) · [Playback](client/remote.cpp) · [Viewer](client/viewer.cpp) |
| Private networking and publishing | [Mesh](client/mesh.cpp) · [Grants](server/networks.cpp) · [Forwarding](server/relay.cpp) |
| Web and packaging | [Web console](web) · [Windows](packaging/windows) · [Ubuntu](packaging/server) |

Use Visual Studio 2022 C++ tools and PowerShell 7 to run `./packaging/windows/build.ps1`. Ubuntu builds use CMake and Ninja. [Build and test instructions](CONTRIBUTING.md) · [Acceptance checks](docs/acceptance.md) · [CI](https://github.com/ZHanry/NestLink/actions/workflows/build.yml)

NestLink is licensed under the [Apache License 2.0](LICENSE). Bundled components retain their respective licenses.
