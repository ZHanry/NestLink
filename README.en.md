# NestLink

**Private-network tunneling + remote desktop.** NestLink provides authorized access to internal HTTP, HTTPS, TCP and UDP services alongside remote desktop sessions. The supported clients are **Windows desktop and Web**. The NestLink name and existing logo remain unchanged.

[中文](README.md) · [GitHub build instructions](docs/refactor/CANDIDATE-BUILD.md) · [Remediation acceptance](docs/refactor/REMEDIATION-ACCEPTANCE.md) · [Changelog](CHANGELOG.md)

| Component | Targets | Deliverables |
| --- | --- | --- |
| Windows desktop | Windows 10/11 x64 | Desktop installer and optional privilege broker package |
| Web | Current stable Chrome / Edge / Firefox | Device management, private services and browser remote desktop |
| Linux backend | Ubuntu 24.04 x64 / ARM64 | Server DEBs and OCI image archives |

Windows registers the local computer, publishes private services and hosts remote desktops. The Web client manages devices and connects to authorized services and desktops. A shared Rust core handles identity, authorization, sessions, media, files and channels. Tunnels and remote sessions have separate permissions and lifetimes; access supports local approval, trusted devices and passwords.

Sign in with the server address, account and password. Server configuration is verified over HTTPS. Each device or browser login renews independently, and signing out ends only that login. Remote sessions use one initial authorization; screen, input, audio, files and clipboard permissions remain visible, and the host can stop the session at any time.

Remote desktop automatically prefers the physical network interface for direct connections. Authorized relay remains available when network conditions require it; the actual connection path must be reported honestly. Service publication includes source ACLs, quotas and revocation. See [server deployment](docs/refactor/SERVER.md) and [cross-network setup](docs/REMOTE-CONNECTION.md).

The current source version is **1.0.1**. The Windows installer opens the WebView2 workspace by default and preserves local data from the 1.0 RC installer. See [GitHub Releases](https://github.com/ZHanry/NestLink/releases) for Windows, Linux and Web downloads, checksums and verification status.

All distribution builds and packaging run on GitHub Actions. User computers and deployment servers consume verified artifacts. One clean commit produces Windows, Web, backend, source, SBOM, licenses and build materials. [product-scope.json](config/product-scope.json) defines the current scope. Android sources, JNI, APK production and CI have been removed; old platform evidence remains historical.

The internal `v15` protocol and state namespaces remain separate from the public version. First-party source is Apache-2.0; upstream licenses remain in source and release materials.
