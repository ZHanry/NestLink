# NestLink 2.0.0

在 Windows 上远程操作电脑，把内网服务分享给访客，或让指定设备通过虚拟 IPv4 互访。Ubuntu 服务端自带网页控制台，支持浏览器发起远控和管理访问权限。

[English](README.en.md) · [安装与使用](docs/guide.md) · [发布说明](https://github.com/ZHanry/NestLink/releases/tag/v2.0.0) · [功能与验收](docs/acceptance.md) · [安全说明](SECURITY.md) · [开发与验证](CONTRIBUTING.md)

![Windows 远程控制页面，使用演示数据](docs/images/remote.png)

## 选择安装包

| 运行环境 | 下载 2.0.0 |
| --- | --- |
| Windows 10 22H2 或 Windows 11 x64 | [NestLink-2.0.0-windows-x64-setup.exe](https://github.com/ZHanry/NestLink/releases/download/v2.0.0/NestLink-2.0.0-windows-x64-setup.exe) |
| Ubuntu 24.04 LTS，x64 或 ARM64，使用 systemd | [NestLink-2.0.0-server.tar.gz](https://github.com/ZHanry/NestLink/releases/download/v2.0.0/NestLink-2.0.0-server.tar.gz) |

**2.0.0 需要全新安装。** 两端请使用相同版本。请先备份已有部署，新安装不会导入其他版本的账号、设备、授权、分享或网络。使用 [NestLink-2.0.0-SHA256SUMS.txt](https://github.com/ZHanry/NestLink/releases/download/v2.0.0/NestLink-2.0.0-SHA256SUMS.txt) 核对下载。Windows 安装包未做发行者签名。

## 首次使用

1. 准备域名和服务器。将 `console.example.com` 换成自己的域名，直接解析到服务器，允许 TCP 80、443。分享网页时还需将 `*.tunnel.console.example.com` 解析到同一地址。可选开放 UDP 28748 帮助直连。普通端口映射只放行实际使用的 TCP 或 UDP 端口。
2. 在 Ubuntu 的空目录执行下方命令。安装程序下载并核对服务端包、选择架构、启动服务并接入系统 Caddy。已下载压缩包时可[直接安装](docs/guide.md#核对文件并安装)。已有自管代理时先看[自有网关](docs/guide.md#自有网关)。
3. 访问 `https://console.example.com`，使用 `admin` 和 `sudo cat /var/lib/nestlink/initial-password` 读取的初始密码登录。在「账号设置」修改密码，给其他人创建独立账号。管理员改密后初始密码文件自动删除。
4. 在 Windows 上安装并正常启动，填写服务器域名、账号和密码。个人电脑可选「在这台电脑保持登录」。登录后关窗会留在托盘，「账号设置」可开启随 Windows 登录启动。

~~~sh
curl -fsSL https://raw.githubusercontent.com/ZHanry/NestLink/v2.0.0/install.sh -o nestlink-install.sh && sudo bash nestlink-install.sh console.example.com
~~~

## 远控画面与连接

- **H.264 视频**。Windows 先用系统软件编码出画，显卡就绪后自动试用硬件编码。如果硬件持续跟不上画面、软件明显更快，会切回软件编码。Windows N 版需安装媒体功能包。观看端可用 Windows 客户端或支持 H.264 WebCodecs 的新版 Edge、Chrome。
- **先显示画面，再尝试直连**。授权后即可用加密中继。后台验证直连，路径中断时回到中继并重试。点网页「连接质量」或 Windows 远控栏的连接状态，可查看延时、帧率、回退原因或复制脱敏诊断。
- **多网卡按需启用**。默认跟随系统路由。使用 Clash TUN 且允许物理网卡直出时，在「账号设置 → 直连设置」选择「多网卡择优」或指定 WLAN。需要禁用直连和 STUN 时选「仅中继」。详见[直连与代理](docs/guide.md#直连与代理)。
- **管理员运行**。从托盘完全退出后，可右键选择「以管理员身份运行」。普通模式记住的操作权限需要重新确认才能用于管理员模式。安全桌面仍会暂停远控。

## 三件常用的事

| 想做的事 | 从哪里开始 | 如何收回权限 |
| --- | --- | --- |
| 远程操作电脑 | 选设备点「连接」。两端核对安全码，被控端在右下角选择「仅查看」或「允许操作」。同账号 Windows 可勾选记住设备。帮助他人可使用 5 分钟一次性协助码。 | 顶部共享栏收回键鼠或结束，本机设备列表可撤销自动接入。 |
| 分享内网服务 | 在发布电脑点「新建隧道」。HTTP 或 HTTPS 默认生成访问码，链接和访问码分开发送。TCP 或 UDP 默认指定访客来源 IPv4。 | 暂停保留地址，编辑可更换访问码或访问范围，删除释放地址。 |
| 通过虚拟 IP 互访 | 第一台电脑创建网络，第二台加入。确认网卡授权，点击「检查」验证两端互通和应用端口。可用「服务授权」邀请其他账号访问本机的指定端口。 | 撤销指定服务，或断开本机、拒绝邀请、删除网络。 |

远控和组网在两端加密，能直连时使用 WebRTC，直连不可用时通过自建服务器中继。短时中断可自动续接。穿透流量经过服务端，请为应用配置自己的身份验证和加密。

**锁屏连接需单独开启。** 被控端须支持 Windows 远程桌面主机、启用网络级别身份验证，并已记住发起端的操作权限。登录由 Windows 处理，本地控制台可能保留锁定。请勿向公网开放 3389。详见[锁屏与身份验证](docs/guide.md#锁屏与身份验证)。
