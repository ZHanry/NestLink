# NestLink

在 Windows 上远控另一台电脑，把本机或内网网页分享给别人，或让自己的电脑通过虚拟 IP 互相访问。管理网页随 Ubuntu 服务端一起安装。

[English](README.en.md) · [安装和使用](docs/guide.md) · [安全说明](SECURITY.md) · [开发与验证](CONTRIBUTING.md)

## 下载 0.1.0

| 安装位置 | 安装包 |
| --- | --- |
| Windows 10 22H2 或 Windows 11，x64 | [Windows 安装程序](https://github.com/ZHanry/NestLink/releases/download/v0.1.0/NestLink-0.1.0-windows-x64-setup.exe) |
| Ubuntu 24.04 LTS，x64 或 ARM64 | [服务端和控制台](https://github.com/ZHanry/NestLink/releases/download/v0.1.0/NestLink-0.1.0-server.tar.gz) |

[发布页](https://github.com/ZHanry/NestLink/releases/tag/v0.1.0)列出 SHA-256。客户端和服务端需版本一致。使用新部署，不导入其他版本的数据库、账号、设备或密钥。

## 三步开始

1. 将自己的域名（例如 `console.example.com`）解析到一台运行 systemd 的 Ubuntu 24.04 服务器。开放 TCP 80 和 443。需要公开网页时，再把 `*.tunnel.console.example.com` 解析到同一台服务器。使用普通 DNS 解析。
2. 在服务器运行下面这一条命令，把示例域名换成自己的。安装程序会核对安装包、选择架构、启动服务并配置系统 Caddy。已有自管网关时请看[复用网关](docs/guide.md#自有网关)。
3. 打开 `https://console.example.com`，用管理员账号 `admin` 和初始密码登录并修改密码。在两台 Windows 电脑上安装客户端，正常打开，填写同一域名并登录同一账号。

~~~sh
curl -fsSL https://raw.githubusercontent.com/ZHanry/NestLink/v0.1.0/install.sh | sudo bash -s -- console.example.com
~~~

读取初始密码可用 `sudo cat /var/lib/nestlink/initial-password`。管理员改密后服务端会自动删除该文件。首次部署请在登录 Windows 前完成改密。

## 日常使用

![Windows 远控页面，设备名和状态为演示数据](docs/images/remote.png)


- **远程控制**　在另一台 Windows 电脑或网页选择在线设备，点「连接」。被控端每次都要有人确认。支持主屏幕、鼠标和键盘，可随时结束。
- **内网穿透**　确认网页可用，填本机端口 `3000` 或有权公开的内网地址 `192.168.1.25:3000`，再填前缀 `demo`。确认后得到公网 HTTPS 链接。任何人都能访问，务必自行保护网站。
- **虚拟组网**　在第一台电脑创建网络，在第二台加入，分别确认网卡授权。复制对方虚拟 IPv4 访问服务。保留默认防火墙保护，只放行需要共享的应用。

客户端登录后关窗会留在托盘。短暂断网会自动重连，远控需要再次确认。数据经自建服务器转发，请选择信任、带宽足够且靠近两端的服务器。[限制与排查](docs/guide.md#使用边界)
