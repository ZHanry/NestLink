# NestLink

**Private-network tunneling + remote desktop.** NestLink provides authorized access to internal HTTP, HTTPS, TCP and UDP services alongside remote desktop sessions. The supported clients are **Windows desktop and Web**. The NestLink name and existing logo remain unchanged.

[中文](README.md) · [GitHub build instructions](docs/refactor/CANDIDATE-BUILD.md) · [Remediation acceptance](docs/refactor/REMEDIATION-ACCEPTANCE.md) · [Changelog](CHANGELOG.md)

| Component | Targets | Deliverables |
| --- | --- | --- |
| Windows desktop | Windows 10/11 x64 | Desktop installer and optional privilege broker package |
| Web | Current stable Chrome / Edge / Firefox | Device management, private services and browser remote desktop |
| Linux backend | Ubuntu 24.04 x64 / ARM64 | Server package (`nestlink-server`, `nestlink-daemon`, tar.gz) |

Windows registers the local computer, publishes private services and hosts remote desktops. The Web client manages devices and connects to authorized services and desktops. A shared Rust core handles identity, authorization, sessions, media, files and channels. Tunnels and remote sessions have separate permissions and lifetimes; access supports local approval, trusted devices and passwords.

Sign in with the server address, account and password. Server configuration is verified over HTTPS. Each device or browser login renews independently, and signing out ends only that login. Remote sessions use one initial authorization; screen, input, audio, files and clipboard permissions remain visible, and the host can stop the session at any time.

Remote desktop automatically prefers the physical network interface for direct connections. Authorized relay remains available when network conditions require it; the actual connection path must be reported honestly. Service publication includes source ACLs, quotas and revocation. See [server deployment](docs/refactor/SERVER.md) and [cross-network setup](docs/REMOTE-CONNECTION.md).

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

The current source version is **2.0.1**. The Windows installer opens the WebView2 workspace by default and preserves local data from the 1.0 RC installer. See [GitHub Releases](https://github.com/ZHanry/NestLink/releases) for Windows, Linux and Web downloads, checksums and verification status.

GitHub Actions builds and packages the Windows installer, Linux server and static Web client from the same commit. Releases include the MiniRTC corresponding source and a SHA-256 manifest. [product-scope.json](config/product-scope.json) defines the current scope. Android sources, JNI, APK production and CI have been removed; old platform evidence remains historical.

The internal `v15` protocol and state namespaces remain separate from the public version. First-party source is Apache-2.0; upstream licenses remain in source and release materials.
