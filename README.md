# NestLink 2.5.0 RC 1

在 Windows 上远程操作电脑，把内网服务分享给访客，或让指定设备通过虚拟 IPv4 互访。Ubuntu 服务端自带网页控制台，支持浏览器发起远控和管理访问权限。

[English](README.en.md) · [安装与使用](docs/guide.md) · [发布说明](https://github.com/ZHanry/NestLink/releases/tag/v2.5.0-rc.1) · [功能与验收](docs/acceptance.md) · [安全说明](SECURITY.md) · [开发与验证](CONTRIBUTING.md)

![Windows 远程控制页面，使用演示数据](docs/images/remote.png)

## 选择安装包

| 运行环境 | 下载 2.5.0 候选版 |
| --- | --- |
| Windows 10 22H2 或 Windows 11 x64 | [NestLink-2.5.0-windows-x64-setup.exe](https://github.com/ZHanry/NestLink/releases/download/v2.5.0-rc.1/NestLink-2.5.0-windows-x64-setup.exe) |
| Ubuntu 24.04 LTS，x64 或 ARM64，使用 systemd | [NestLink-2.5.0-server.tar.gz](https://github.com/ZHanry/NestLink/releases/download/v2.5.0-rc.1/NestLink-2.5.0-server.tar.gz) |

**这是供实机验证的候选版，需要全新安装。** 包内版本为 2.5.0。 两端请使用相同版本。请先备份已有部署，新安装不会导入其他版本的账号、设备、授权、分享或网络。使用 [NestLink-2.5.0-SHA256SUMS.txt](https://github.com/ZHanry/NestLink/releases/download/v2.5.0-rc.1/NestLink-2.5.0-SHA256SUMS.txt) 核对下载。Windows 安装包未做发行者签名。

## 首次使用

1. 准备域名和服务器。将 `console.example.com` 换成自己的域名，直接解析到服务器，允许 TCP 80、443。分享网页时还需将 `*.tunnel.console.example.com` 解析到同一地址。可选开放 UDP 28748 帮助直连。普通端口映射只放行实际使用的 TCP 或 UDP 端口。
2. 在 Ubuntu 的空目录执行下方命令。安装程序下载并核对服务端包、选择架构、启动服务并接入系统 Caddy。已下载压缩包时可[直接安装](docs/guide.md#核对文件并安装)。已有自管代理时先看[自有网关](docs/guide.md#自有网关)。
3. 访问 `https://console.example.com`，使用 `admin` 和 `sudo cat /var/lib/nestlink/initial-password` 读取的初始密码登录。在「账号设置」修改密码，给其他人创建独立账号。管理员改密后初始密码文件自动删除。
4. 在 Windows 上安装并正常启动，填写服务器域名、账号和密码。个人电脑可选「在这台电脑保持登录」。登录后关窗会留在托盘，「账号设置」可开启随 Windows 登录启动。

~~~sh
curl -fsSL https://raw.githubusercontent.com/ZHanry/NestLink/v2.5.0-rc.1/install.sh -o nestlink-install.sh && sudo env NESTLINK_RELEASE=v2.5.0-rc.1 bash nestlink-install.sh console.example.com
~~~

## 远控画面与连接

- **H.264 视频**。Windows 先用系统软件编码出画，显卡就绪后自动试用硬件编码。如果硬件持续跟不上画面、软件明显更快，会切回软件编码。Windows N 版需安装媒体功能包。观看端可用 Windows 客户端或支持 H.264 WebCodecs 的新版 Edge、Chrome。
- **先显示画面，再尝试直连**。授权后即可用加密中继。后台验证直连，路径中断时回到中继并重试。点网页「连接质量」或 Windows 远控栏的连接状态，可查看延时、帧率、回退原因或复制脱敏诊断。
- Windows 默认在系统路由和物理网卡之间择优。物理直连可能绕过代理或 VPN，向对端和 STUN 服务显示真实 IP。可在「账号设置 → 直连设置」改为跟随系统、指定网卡或仅中继。网页可单独选择仅中继。详见[直连与代理](docs/guide.md#直连与代理)。
- 手动启动已安装的 Windows 客户端时会请求管理员权限。取消后继续以当前权限运行。管理员模式可操作已提权的应用，UAC 安全桌面仍需要本机确认。
- 网页全屏时工具栏自动隐藏。将鼠标移到顶部或轻触顶边即可唤出。普通远控使用本地箭头指针。

## 三件常用的事

| 想做的事 | 从哪里开始 | 如何收回权限 |
| --- | --- | --- |
| 远程操作电脑 | 登录同一账号，在 Windows 或网页点「连接」。被控端允许远控时直接接入。帮助他人请用一次性协助码，双方核对安全码并由被控端确认。 | 顶部共享栏可收回键鼠或结束会话。关闭「允许远程控制本机」可阻止新接入。 |
| 分享内网服务 | 在发布电脑点「新建隧道」。可先保存端口或本机网址，服务就绪后自动转发。HTTP 和 HTTPS 默认使用访问码，TCP 和 UDP 默认限制来源 IPv4。 | 暂停保留地址，编辑可更换访问码或范围，删除释放地址。 |
| 通过虚拟 IP 互访 | 第一台电脑创建网络，第二台加入。确认网卡授权，点击「检查」验证两端互通和应用端口。可用「服务授权」邀请其他账号访问本机的指定端口。 | 撤销指定服务，或断开本机、拒绝邀请、删除网络。 |

远控和组网在两端加密，能直连时使用 WebRTC，直连不可用时通过自建服务器中继。短时中断可自动续接。穿透流量经过服务端，请为应用配置自己的身份验证和加密。

**锁屏连接默认关闭。** Windows 安装包自带本机控制台服务。先登录 Windows 和 NestLink，在被控电脑的「账号设置」中开启「锁屏连接」。此后同账号的 Windows 客户端和浏览器都可通过原会话操作同一台电脑的登录界面，仍须完成 Windows 身份验证。开机未登录和注销后保持离线。系统要求本机操作时，解锁后会自动恢复。详见[锁屏与身份验证](docs/guide.md#锁屏与身份验证)。
