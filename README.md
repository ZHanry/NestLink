# NestLink

**自建远程控制、虚拟组网和内网穿透服务。** 在 Windows 上接入设备，在另一台电脑或浏览器里打开远程桌面。账号、设备和授权由自己的 Ubuntu 服务器管理。

[English](README.en.md) · [下载 1.7.0](https://github.com/ZHanry/NestLink/releases/tag/v1.7.0) · [安装与使用](docs/guide.md) · [实现思路](#实现思路) · [安全说明](SECURITY.md) · [开发与验证](CONTRIBUTING.md)

![Windows 客户端的远程控制页，设备与账号为演示数据](docs/images/remote.png)

| 用途 | 怎样开始 | 数据经过哪里 |
| --- | --- | --- |
| 远程操作电脑 | 同账号选在线设备，点击「连接」。帮助他人使用一次性协助码，由对方选择仅查看或允许操作。 | 画面、键鼠、文字和文件优先加密直连。直连失败时，可经自建服务器转发密文。 |
| 让几台电脑互访 | 在 Windows 创建或加入网络，使用分配的虚拟 IPv4。也可以只邀请其他账号访问某台设备的一个服务。 | 两台 Windows 设备直接交换加密的虚拟网络报文。 |
| 分享内网服务 | 在「内网穿透」新建 HTTPS 网站或 TCP、UDP 映射。访客用浏览器或原有应用访问。 | 访客连接公网入口，流量经自建服务器转发到发布设备。 |

本地中继版保留 1.7.0 协议。两端更新并且服务端开启 `callRelay` 后，远控和独立文件会话在三轮直连失败后切换到加密 WSS 中继。虚拟组网始终只走 P2P。原版 1.7.0 下载包不含中继。需要让外部访客访问应用时，单独创建隧道并核对公开范围。

## 下载与安装

| 平台 | 1.7.0 正式版 |
| --- | --- |
| Windows 10 22H2 或 Windows 11 x64 | [Windows 安装程序](https://github.com/ZHanry/NestLink/releases/download/v1.7.0/NestLink-1.7.0-win-x64-setup.exe) |
| Ubuntu 24.04 LTS，x64 或 ARM64，使用 systemd | [服务端与网页控制台](https://github.com/ZHanry/NestLink/releases/download/v1.7.0/NestLink-1.7.0-ubuntu-server.tar.gz) |
| 两个安装包的文件摘要 | [SHA-256 清单](https://github.com/ZHanry/NestLink/releases/download/v1.7.0/NestLink-1.7.0-sha256.txt) · [核对方法](docs/guide.md#核对文件并安装) |

已有配套服务器域名和账号时，只需安装 Windows 客户端。自行搭建请先部署服务端。

Windows 安装程序未做发行者签名。请从本页下载，安装前核对摘要。**客户端和服务端需配套全新部署。** 已有其他部署时先备份，在独立环境安装服务端，退出并卸载原客户端后再安装。账号、设备和授权需要重新设置，详见[全新安装](docs/guide.md#全新安装)。

**远控需要 H.265 支持。** 被控电脑要能编码，Windows 客户端或网页控制端要能解码。请在移除旧部署前确认两端支持 HEVC，并保留其他访问方式。详见[画面与设备要求](docs/guide.md#画面与设备要求)。

### 部署服务器

1. 将下文的 `console.example.com` 替换成自己的小写域名，把 A 记录指向服务器。放行 TCP 80、443，建议开放 UDP 28748 供内置 STUN 使用。发布 HTTPS 网站时，再把 `*.tunnel.console.example.com` 解析到同一台服务器。
2. 在 Ubuntu 的空目录中运行下方命令。需要 curl、Python 3 和可用的软件源。脚本从 GitHub 下载并校验服务端包，选择架构，安装 systemd 服务，接入系统 Caddy。已有自管反向代理时，请先看[自有网关](docs/guide.md#自有网关)。

~~~sh
curl -fsSL -H 'Accept: application/vnd.github.raw+json' 'https://api.github.com/repos/ZHanry/NestLink/contents/install.sh?ref=v1.7.0' -o nestlink-install.sh && sudo bash nestlink-install.sh console.example.com
~~~

3. 在服务器执行 `sudo cat /var/lib/nestlink/initial-password`。打开 `https://console.example.com`，用 `admin` 和初始密码登录，在「账号设置」改密。给其他使用者创建独立账号。

### 连接第一台电脑

1. 在被控电脑安装并打开 NestLink，填入服务器域名和账号，确认「允许远程控制本机」已开启。Windows 客户端自动保持登录，可设置随 Windows 登录启动。公用电脑用完请退出登录。
2. 在另一台支持 HEVC 解码的 Windows 电脑或支持 HEVC WebCodecs 的新版 Edge、Chrome 登录同一账号，点击目标设备旁的「连接」。Windows 在标题栏的「控制中心」切换全屏，网页直接点「全屏」。全屏后点屏幕侧边的悬浮球打开控制中心。可拖到左边或右边，闲置时自动收起。
3. 被控端可以在右下角共享卡片收回键鼠或结束连接。点右箭头收起后只显示一个左箭头，点它即可展开。也可右键单击托盘图标，选择「结束远控」。允许远控时，同账号默认支持[锁屏连接](docs/guide.md#锁屏与身份验证)，连接后自动从 Win+L 的时间和壁纸页转到登录界面，仍须按 Windows 提示验证身份。开机未登录或已注销时设备离线，UAC 安全桌面需要本机确认。

![Windows 远控标题栏，设备名旁有安全盾牌和显示屏入口](docs/images/caption.png)

### 保护被控电脑和切换显示屏

- **设备名旁的盾牌**　打开「安全状态」，分别选择「防窥模式 → 隐私屏保」「被控静音」和「自动锁屏」。三项默认关闭。仅开启防窥时，断开后桌面会再次可见。要让 Windows 在断开时锁定，请同时开启自动锁屏。
- **显示屏**　按名称切换显示器。选中一块屏幕后，可临时调整被控端的分辨率和系统缩放。点「还原显示」或断开连接即可恢复。原始大小 1:1 只影响控制端的显示方式。
- **超级屏**　Windows 安装程序默认安装虚拟显示驱动，使用时再开启「超级屏」。启用后仅在新创建的虚拟屏上显示桌面，实体屏暂时停止输出。驱动由 [Amyuni Technologies Inc.](https://www.amyuni.com/) 提供，许可提示可能包含广告。普通切屏、防窥、静音和自动锁屏无需此驱动。

更改被控电脑设置需要同账号、已获操作权的普通桌面连接。仅查看和临时协助可以切换观看的屏幕。防窥或超级屏启用时，被控端可按 **Ctrl+Alt+Shift+F10** 紧急结束远控。防窥无法遮挡所有系统界面。详见[安全状态](docs/guide.md#安全状态)及[显示设置与超级屏](docs/guide.md#显示设置与超级屏)。

### 调节画面、快捷键与剪贴板

- **画面**　在 Windows 标题栏点「控制中心」，分别选择「画质上限」和「帧率上限」。网页使用画质、帧率菜单。帧率上限可选 30、60、90、120、144 FPS。高清、超清、原画的视频码率上限分别为 8、14、30 Mbps。默认超清 60 FPS。原画在画面停稳后按余量补清文字。查看小字可选择「原始大小 1:1」，移到边缘平移。点信号图标就地查看实测帧率、编解码和显示比例。
- **快捷键**　Windows 远控窗口有焦点且获准操作普通桌面时，Win、Win+Shift+S、Print Screen、Alt+Tab、Alt+F4 和 F11 等发往远端。按 **Ctrl+左 Alt+Home** 最小化窗口，回到本机。Windows 保留的组合键和浏览器快捷键有[例外](docs/guide.md#会话中的操作)。
- **共享剪贴板**　同账号 Windows 两端获准操作后，其他应用写入的纯文字、截图和本地文件也可双向同步。切到其他窗口时仍有效。控制端按 Ctrl+V 或 Shift+Insert 还可发送连接前或共享关闭期间复制的内容。复制敏感信息前请在任一端「账号设置」关闭共享。详见[范围和限制](docs/guide.md#共享剪贴板)。
- **文件传输**　在设备旁点「文件传输」，或在远控中从「控制中心」打开[双栏窗口](docs/guide.md#文件传输)。同账号 Windows 客户端在获准的独立文件会话或有操作权的远控中，可以直接发送和取回文件，无需被控端逐项确认。两栏默认打开「下载」，可切换本地固定盘和移动盘。管理员模式也适用，能访问的目录取决于运行权限。单文件上限为 128 MiB。
- **拖入远控画面**　将本机文件拖到远端桌面、资源管理器文件区空白处或普通文件夹图标，直接复制到该位置，显示 Windows 复制进度。若管理员窗口不接受拖放，选「控制中心 → 选择文件并点选位置…」，再点击远端目标。临时协助、仅查看、网页及被控端主动发送仍需接收方确认。
- **连接日志**　Windows 直连失败时，在「重新连接」旁点「导出脱敏日志」。关掉远控窗口后，仍可从设备列表或「账号设置」导出本次运行的记录。网页在「连接质量」中导出，或回到设备列表点「导出上次日志」。

仅帮别人处理一次问题时，使用[临时协助](docs/guide.md#临时协助与传递)。双方登录同一服务器上的各自账号。协助码 5 分钟内有效，双方核对安全码后，由被协助者在本机选择权限。无需共享账号密码。

## 实现思路

### 连接如何建立

~~~mermaid
flowchart LR
    A["Windows 或浏览器"] <-->|"HTTPS / WSS"| S["Caddy 与 NestLink 服务端"]
    B["Windows 设备"] <-->|"HTTPS / WSS"| S
    S --- D[("SQLite")]
    A <-->|"加密直连 · 远控，组网仅限 Windows"| B
    C["外部访客"] -->|"HTTPS / TCP / UDP"| S
    S <-->|"已配置的隧道"| B
~~~

服务端用 Boost.Asio 和 Beast 处理网络连接。`Store` 将账号、设备公钥、服务授权和地址分配保存在 SQLite。`Hub` 按当前身份、权限和设备状态安排会话。Windows 用 DPAPI 保护本地设备凭据，网页使用 Web Crypto。两端根据设备公钥和本次会话信息派生密钥，验证对端后优先通过 WebRTC 数据通道收发加密消息，必要时建立独立的 WSS 中继连接。服务器仍能看到会话双方、时间和授权等元数据。

**Windows 默认使用智能直连。** 局域网、可用的 IPv6 和常规 ICE 可以先接通。双方获准并支持增强探测时，首轮协商就能复核公网映射，无需先等普通连接失败。优先使用已验证的实际来源。只有分配顺序经对照和配对复核后，才可能验证同一公网出口的一个推算端口。双向验证通过后，在原 UDP 套接字上进行 ICE 协商，路径建立后停止多余探测。

客户端按设备和网络环境记住近期成功策略。下次优先尝试有效路径，重新核对身份、权限和端点。Windows 两端在端口复核受干扰时可重新测量一次。已验证的通道上，常规心跳延迟时另一端可主动补测。短时断网会暂停输入和传递，恢复时更新输入凭证。浏览器使用自身支持的 WebRTC 路径。

> **网络隐私**　智能直连或指定物理网卡可能绕过代理、VPN，让对端和 STUN 服务看见真实 IP。增强探测可能额外访问 Stuntman，必要时通过 Cloudflare 的 HTTPS DNS 查询该站域名。在 Windows 客户端的「账号设置 → 直连设置」中可跟随系统路由、指定网卡，或在高级设置关闭增强探测。[了解具体请求和保存范围](SECURITY.md#直连与诊断)

### 从屏幕变化到鼠标反馈

- **采集与编码**　Windows 使用 DXGI 桌面复制或 GDI 采集，支持 GPU 缩放和颜色转换。普通桌面、Windows 登录画面和网页远控都只用 H.265（HEVC）。被控端优先尝试硬件 HEVC 编码，也可用系统软件 HEVC 编码。缺少编码或解码能力时会提示哪一端需要处理。
- **发送与恢复**　帧率和画质可在会话中独立切换。桌面停稳后原画可在有限预算内补充细节，随后减少发帧。拥塞时调整分辨率、帧率和码率。发送端依据累计回执限制积压，首帧丢失时主动补发关键帧。回执暂时变慢时仍可保留双向心跳正常的路径。
- **呈现与操作**　Windows 在独立线程解码，用 Direct2D 绘制最新画面。浏览器用 WebCodecs 解码。获准操作时显示响应即时的本地指针。仅查看时，若画面已包含被控端的指针，控制端在视频区域隐藏本地指针。标题栏、网页工具栏和黑边仍显示本地指针。

### 组网与服务分享

Windows 通过 Wintun 提供虚拟 IPv4 网卡。同一网络中的设备各有自己的地址。受邀账号只可访问获准设备、协议和目的端口，收发两端都检查流向和回包。撤销授权会停止相应访问。详见[虚拟组网](docs/guide.md#虚拟组网)。

HTTPS 网站由 Caddy 终止 TLS，按启用的域名申请证书，支持 WebSocket。**网站地址公开可达，请保留应用自己的登录验证。** TCP 和 UDP 映射默认限制来源公网 IPv4，只需按实际选择开放端口。网关和服务器可以接触隧道流量。详见[内网穿透](docs/guide.md#内网穿透)。

## 问题排查

| 现象 | 检查方法 |
| --- | --- |
| 设备能登录却连不上 | 检查设备是否忙碌、暂停远控或仍在准备锁屏服务。在两端的「账号设置 → 导出脱敏日志」保存同一时段的记录。仅取得 STUN 映射无法证明双方可互通。 |
| 鼠标能动但画面更新慢 | 拖动窗口时比较网络往返、帧往返和帧率，查看采集和编解码方式。先用超清 60 FPS，带宽或解码吃紧时试高清 30 FPS。Windows N 版需安装媒体功能包。 |
| 服务显示在线却访问不了 | HTTPS 先检查内网地址、通配 DNS 和证书。组网检查应用监听的虚拟地址、服务授权和防火墙。 |

[连接质量说明](docs/guide.md#连接质量) · [排查与卸载](docs/guide.md#排查与卸载) · [报告问题](https://github.com/ZHanry/NestLink/issues/new/choose)

## 从源码开始

| 想了解什么 | 代码入口 |
| --- | --- |
| 登录、设备、会话与持久化 | [协议](common/protocol.hpp) · [会话管理](server/hub.cpp) · [存储](server/store.cpp) |
| 选路、通道与加密 | [连接](client/channel.cpp) · [智能直连](client/direct) · [会话保护](client/secure.cpp) |
| 采集、编码、发送与显示 | [桌面采集](client/media.cpp) · [编码](client/video.cpp) · [发送](client/host.cpp) · [解码](client/remote.cpp) · [窗口](client/viewer.cpp) |
| 虚拟网络与隧道 | [虚拟网卡](client/mesh.cpp) · [组网授权](server/networks.cpp) · [服务转发](server/relay.cpp) |
| 网页和安装包 | [网页控制台](web) · [Windows 安装程序](packaging/windows) · [Ubuntu 打包](packaging/server) |

Windows 使用 Visual Studio 2022 C++ 工具链和 PowerShell 7 执行 `./packaging/windows/build.ps1`。Ubuntu 使用 CMake 和 Ninja。依赖、完整命令与隔离测试见[开发与验证](CONTRIBUTING.md)。另见[功能验收](docs/acceptance.md)和[自动构建](https://github.com/ZHanry/NestLink/actions/workflows/build.yml)。

项目采用 [Apache License 2.0](LICENSE)。随安装包分发的第三方组件遵循各自许可。
