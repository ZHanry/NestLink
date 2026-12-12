# NestLink

**Remote access, tunnels and private networks.** Start with an authorized Windows desktop, publish a private service, or create a space for your devices. [3.0 guide and verification checklist](docs/RELEASE-3.0.0.md) (Chinese).

[中文](README.md) · [GitHub build instructions](docs/refactor/CANDIDATE-BUILD.md) · [Remediation acceptance](docs/refactor/REMEDIATION-ACCEPTANCE.md) · [Changelog](CHANGELOG.md)

| Component | Targets | Deliverables |
| --- | --- | --- |
| Windows | Windows 10/11 x64 | Remote host and controller, tunnels, spaces and administration |
| Web | Current stable Chrome / Edge / Firefox | Device management, private services and browser remote desktop |
| [Android](apps/android/README.md) | Android 10+ | Controller and tunnel management via the deployed Web console |
| [Linux terminal](apps/tunnel/README.md) | Ubuntu 24.04 x64 / ARM64 | Add and run a single tunnel (`-tunnel.tar.gz`) |
| Linux backend | Ubuntu 24.04 x64 / ARM64 | Server package (`nestlink-server`, `nestlink-daemon`, tar.gz) |

Windows registers the local computer, publishes private services and hosts remote desktops. The Web client manages devices and connects to authorized services and desktops. A shared Rust core handles identity, authorization, sessions, media, files and channels. Tunnels and remote sessions have separate permissions and lifetimes; access supports local approval, trusted devices and passwords.

Sign in with the server address, account and password. Server configuration is verified over HTTPS. Each device or browser login renews independently, and signing out ends only that login. Remote sessions use one initial authorization; screen, input, audio, files and clipboard permissions remain visible, and the host can stop the session at any time.

New connections use P2P only. A failed network path prompts for consent before a relay request. The same switch is available while connecting or in a live session. A switch ends the current session and requests access again; it is not a saved preference. Service publication includes source ACLs, quotas and revocation. See [server deployment](docs/refactor/SERVER.md) and [cross-network setup](docs/REMOTE-CONNECTION.md).

## Quick start

The shortest path to a first deployment. Each step links to the full instructions.

1. **Download and verify.** From [Releases](https://github.com/ZHanry/NestLink/releases), download the server package, the Web package, the Windows installer and `SHA256SUMS.txt`, then run `sha256sum --check --ignore-missing SHA256SUMS.txt` in that folder.
2. **Initialize the server** (Ubuntu 24.04). Extract the server package and, as the service user, run:
   ```text
   nestlink-server init --directory <new-directory> --management-origin https://console.example.com
   nestlink-server bootstrap --config <new-directory>/server.toml --username admin --password-file <private-password-file>
   nestlink-server check --config <new-directory>/server.toml
   ```
   The password is 12–1024 bytes and is only read from a file. Directory and permission requirements are in [server deployment](docs/refactor/SERVER.md) (Chinese).
3. **Put HTTPS in front.** Extract the Web package to `/usr/share/nestlink/web`, set `NESTLINK_MANAGEMENT_HOST` to your management host in the [Caddy template](packaging/caddy/Caddyfile), and run `nestlink-server control` with the [systemd template](packaging/systemd/nestlink-control.service).
4. **Sign in to the Web workspace.** Open `https://console.example.com`, sign in as the administrator from step 2, and create accounts for everyday users under Settings › Administration › Account management.
5. **Open up the connection policy.** New deployments start at `deny / direct_only / disabled`, so cross-network remote desktop and public services are off. Under Settings › Administration › Network policy and quotas, set forwarding to `allow` and the path to `direct_preferred` as needed; see [cross-network setup](docs/REMOTE-CONNECTION.md) (Chinese).
6. **Install the Windows client.** Run the installer on each computer you want to reach, enter the same management address and sign in; the computer registers itself. You can then start remote sessions or publish local services from the Web or another Windows computer.

**3.0.0** puts this PC’s code and security controls at the top of the Windows remote desktop page. Enter a peer code or use Connect next to a saved device. Click the device name for a dialog with permissions, including one switch each for file transfer and clipboard sharing. Existing one-way grants are not expanded. A suspended phone can attempt to resume an eligible desktop within 12 hours subject to current identity, sign-in and permission checks. See [Android](apps/android/README.md).

Connecting checks eligible same-account devices or existing trust first. For a device code without matching trust, enter the temporary password or choose **Request confirmation** to ask the host. Update the server before deploying the new Web bundle and clients.

The live toolbar uses a single row (36 logical pixels on Windows and desktop browsers, 44 on touch screens). In fullscreen it hides after three idle seconds; move to the top or tap the handle to reveal it. Shortcuts, display selection and files open on demand.

Approved controllers and valid temporary passwords can reconnect to a signed-in, unlocked desktop. For a locked PC, Windows can launch its separate Remote Desktop client for an authorized private-network login. This requires an RDP-capable, configured host. NestLink does not capture the secure desktop or bypass Windows sign-in.

[GitHub Releases](https://github.com/ZHanry/NestLink/releases) lists downloads, checksums and the actual verification scope. GitHub Actions builds the Windows installer, Linux servers and terminal clients, Web bundle, MiniRTC corresponding source and unsigned Android artifact. Only a signed APK is installable. See [product scope](config/product-scope.json).

The internal `v15` protocol and state namespaces remain separate from the public version. First-party source is Apache-2.0; upstream licenses remain in source and release materials.
