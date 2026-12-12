# NestLink

**远控、穿透、组网。** 从工作台直接连接 Windows 电脑、发布本机服务，或创建私有空间并加入设备。[3.0 使用指南与验收清单](docs/RELEASE-3.0.0.md)

[English](README.en.md) · [GitHub 构建说明](docs/refactor/CANDIDATE-BUILD.md) · [整改验收](docs/refactor/REMEDIATION-ACCEPTANCE.md) · [更新记录](CHANGELOG.md)

| 组件 | 目标范围 | 交付内容 |
| --- | --- | --- |
| Windows | Windows 10/11 x64 | 被控与控制、穿透、组网、管理 |
| Web | 当前稳定 Chrome / Edge / Firefox | 管理工作台、内网服务访问、浏览器远控 |
| [Android](apps/android/README.md) | Android 10+ | 远控与穿透管理，使用已部署的 Web 工作台 |
| [Linux 终端](apps/tunnel/README.md) | Ubuntu 24.04 x64 / ARM64 | 仅新增穿透并在前台运行（`-tunnel.tar.gz`） |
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

**3.0.0** 的 Windows 客户端在左侧常驻「远控」「穿透」「组网」。在「远控」页可直接输入识别码，或从设备簿单击查看、双击发起所选类型的连接。底部可复制本机识别码、设置无人值守密码或暂停远控。Web 在顶栏切换任务，手机使用底部导航。已授权的控制端或有效的临时密码可重新连接已登录且未锁定的桌面。锁屏时可从 Windows 端单独打开系统远程桌面，通过私网登录已启用 RDP 的电脑；这不是 NestLink 原生锁屏控制，也不会绕过 Windows 登录。

[GitHub Releases](https://github.com/ZHanry/NestLink/releases) 提供下载、校验值和实际验收结果。GitHub Actions 从同一提交构建 Windows 安装器、Linux 服务端与终端工具、Web 静态包、MiniRTC 对应源代码和 Android 未签名中间件。手机请使用签名后的 APK。平台范围见 [product-scope.json](config/product-scope.json)。

内部协议与本地状态的 `v15` 是兼容性命名空间，独立于公开版本号。第一方源码采用 Apache-2.0；上游原文许可证保留在对应源码和发行材料中。
