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

使用服务器地址、账号和密码登录，HTTPS 自动读取并校验服务器配置。同一账号可在多台设备和浏览器页面独立登录、续期和退出。同账号的有效设备无需重复批准；其他访问可选仅本次、限时信任或密码。被控机可随时停用远控或撤销授权。

远控默认只尝试 P2P 直连。网络建链失败时会询问是否改用中转，不会自动切换。连接中或已经连上时也能手动切换，须先结束当前会话并重新申请访问；不会记作下一次连接的偏好。HTTP、HTTPS、TCP、UDP 服务发布带来源 ACL、配额和撤销控制。部署见[服务端说明](docs/refactor/SERVER.md)，跨网配置见[连接说明](docs/REMOTE-CONNECTION.md)。

Windows 被控端在「本机设备 → 共享屏幕」选择常规共享、虚拟屏或隐私屏。后两项需要已启用的独立虚拟显示器，安装包不附带显示驱动。控制端可以在会话的显示设置中选择跟随哪一端的分辨率；实际支持取决于连接和编码模式。[显示设置、退出方法与限制](docs/RELEASE-3.0.0.md#虚拟屏隐私屏与分辨率)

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
5. **按需允许中转。** 新部署默认 `deny / direct_only / disabled`，可尝试直连，但不允许中转或公网入口。需要中转时，由管理员按需设置转发 `allow`、路径 `direct_preferred`，浏览器和安卓还需可用的 TURN 节点，见[跨网络连接说明](docs/REMOTE-CONNECTION.md)。
6. **安装 Windows 客户端。** 在被控电脑运行安装器，填入同一管理地址并登录，本机自动登记；之后即可在 Web 或另一台 Windows 上发起远控、发布内网服务。

**3.0.0** 的 Windows 客户端左侧常驻「远程控制」「内网穿透」「虚拟组网」。远控页上方是本机识别码、无人值守密码和开关；输入对方识别码或点击设备行末的「连接」即可发起请求。点设备名或「选项」打开权限弹窗。「文件传输」「剪贴板共享」各用一个开关，原单向授权不会自动扩大。Web 在顶栏切换任务，手机使用底部导航。

连接时先核对同账号设备或已有信任，不需要选择授权方式。用识别码连接而没有匹配信任时，输入临时密码，或点「请求确认」请被控端批准。请先升级服务端，再更新 Web 和客户端。

连接成功后，Windows 和桌面浏览器的工具栏只占一行（36 逻辑像素），触屏为 44 像素。全屏时闲置 3 秒自动隐藏，移到顶部或点顶部手柄唤回。快捷键、显示器和文件工具按需弹出。

手机锁屏后回到原任务，可在 12 小时内尝试恢复符合条件的远程桌面；仍需有效登录、设备身份和当前授权，详见[恢复条件](apps/android/README.md)。Windows 被控机锁屏是另一种情况：原生共享只支持已登录且未锁定的桌面。Windows 控制端可单独打开系统远程桌面，通过私网登录已启用 RDP 的电脑，不绕过 Windows 登录。

[GitHub Releases](https://github.com/ZHanry/NestLink/releases) 提供下载、校验值和实际验收结果。GitHub Actions 从同一提交构建 Windows 安装器、Linux 服务端与终端工具、Web 静态包、MiniRTC 对应源代码和 Android 未签名中间件。手机请使用签名后的 APK。平台范围见 [product-scope.json](config/product-scope.json)。

内部协议与本地状态的 `v15` 是兼容性命名空间，独立于公开版本号。第一方源码采用 Apache-2.0；上游原文许可证保留在对应源码和发行材料中。
