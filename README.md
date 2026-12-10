# NestLink

**内网穿透 + 远程桌面。** NestLink 将内网 HTTP、HTTPS、TCP、UDP 服务发布和授权远控放在同一个工作台。客户端只保留 **Windows 桌面端与 Web 端**，产品名和既有 LOGO 保持不变。

[English](README.en.md) · [GitHub 构建说明](docs/refactor/CANDIDATE-BUILD.md) · [整改验收](docs/refactor/REMEDIATION-ACCEPTANCE.md) · [更新记录](CHANGELOG.md)

| 组件 | 目标范围 | 交付内容 |
| --- | --- | --- |
| Windows 桌面 | Windows 10/11 x64 | 桌面安装器、可选权限代理包 |
| Web | 当前稳定 Chrome / Edge / Firefox | 管理工作台、内网服务访问、浏览器远控 |
| Linux 后端 | Ubuntu 24.04 x64 / ARM64 | 服务端程序包（`nestlink-server`、`nestlink-daemon`，tar.gz） |

Windows 端登记本机、发布内网服务并提供远程桌面；Web 端用于管理设备、访问获准的服务和发起远控。Rust 共享核心负责设备身份、授权、会话、媒体、文件及通道。远控和内网穿透分别授权、启停，支持本机批准、受信设备和密码授权。

使用服务器地址、账号和密码登录，HTTPS 自动读取并校验服务器配置。同一账号可在多台设备和浏览器页面独立登录、续期和退出。远控使用首次会话批准，画面、键鼠、音频、文件和剪贴板权限在会话中明确展示，宿主可随时停止。

远控优先自动选择物理网卡直连，受网络限制时保留受授权的中继能力；实际路径必须如实显示。HTTP、HTTPS、TCP、UDP 服务发布带来源 ACL、配额和撤销控制。部署见[服务端说明](docs/refactor/SERVER.md)，跨网配置见[连接说明](docs/REMOTE-CONNECTION.md)。

## 快速开始

以下是首次部署的最短路径；每一步的完整说明见链接文档。

1. **下载并校验。** 从 [Releases](https://github.com/ZHanry/NestLink/releases) 下载服务端包、Web 包、Windows 安装器和 `SHA256SUMS.txt`，在同一目录运行 `sha256sum --check --ignore-missing SHA256SUMS.txt`。
2. **初始化服务端**（Ubuntu 24.04）。解压服务端包，以服务用户执行：
   ```text
   nestlink-server init --directory <新目录> --management-origin https://console.example.com
   nestlink-server bootstrap --config <新目录>/server.toml --username admin --password-file <私密密码文件>
   nestlink-server check --config <新目录>/server.toml
   ```
   密码 12–1024 字节，只从文件读取。目录和权限要求见[服务端说明](docs/refactor/SERVER.md)。
3. **配置 HTTPS 入口。** 将 Web 包解压到 `/usr/share/nestlink/web`，按 [Caddy 模板](packaging/caddy/Caddyfile) 设置 `NESTLINK_MANAGEMENT_HOST` 为管理域名，用 [systemd 模板](packaging/systemd/nestlink-control.service) 运行 `nestlink-server control`。
4. **登录 Web 工作台。** 浏览器打开 `https://console.example.com`，用第 2 步的管理员登录，在“设置 › 管理 › 账号管理”为日常使用者建账号。
5. **放开连接策略。** 新部署默认 `deny / direct_only / disabled`，跨网络远控和公开服务都不可用。在“设置 › 管理 › 网络策略与配额”中按需将转发设为 `allow`、路径设为 `direct_preferred`，见[跨网络连接说明](docs/REMOTE-CONNECTION.md)。
6. **安装 Windows 客户端。** 在被控电脑运行安装器，填入同一管理地址并登录，本机自动登记；之后即可在 Web 或另一台 Windows 上发起远控、发布内网服务。

当前源码版本为 **2.0.1**。Windows 安装器默认打开新版 WebView2 工作区，并保留 1.0 RC 的本机数据。Windows 客户端、Linux 服务端和 Web 静态包的下载、校验值与验收状态见 [GitHub Releases](https://github.com/ZHanry/NestLink/releases)。

全部发行构建和打包在 GitHub Actions 执行。工作流从同一提交生成 Windows 安装器、Linux 服务端包和 Web 静态包，并附上 MiniRTC 对应源代码及 SHA-256 校验清单。当前平台范围以 [product-scope.json](config/product-scope.json) 为准；Android 源码、JNI、APK 和 CI 已移除，旧平台记录仅作为历史证据保留。

内部协议与本地状态的 `v15` 是兼容性命名空间，独立于公开版本号。第一方源码采用 Apache-2.0；上游原文许可证保留在对应源码和发行材料中。
