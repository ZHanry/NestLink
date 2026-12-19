# 安装与使用

## 准备

服务端使用 Ubuntu 24.04 LTS x64 或 ARM64，需 systemd、curl、Python 3、可用的 Ubuntu 软件源和公网域名。Windows 端使用 Windows 10 22H2 或 Windows 11 x64。只在干净环境安装，不会自动覆盖现有部署。

将以下示例中的 `console.example.com` 换成你的域名。

| 记录 | 作用 |
| --- | --- |
| `console.example.com` | 网页控制台和客户端登录 |
| `*.tunnel.console.example.com` | 每个公网网站的独立子域名，仅在使用穿透时需要 |

使用不带代理的 DNS，确认 A 和已配置的 AAAA 记录指向能接收请求的地址。服务器防火墙与云安全组放行 TCP 80、443。Windows 只需能向服务器发起 HTTPS 连接。请勿开放本机的 28747 和网关管理端口。

## 一条命令安装

~~~sh
curl -fsSL https://raw.githubusercontent.com/ZHanry/NestLink/v0.1.0/install.sh | sudo bash -s -- console.example.com
~~~

命令从发布页取得官方安装包和 SHA-256。需要先审阅脚本或 GitHub API 不可用时，可以手动下载并按[发布页](https://github.com/ZHanry/NestLink/releases/tag/v0.1.0)核对安装包摘要，在服务器执行以下命令。

~~~sh
tar -xzf NestLink-0.1.0-server.tar.gz
cd NestLink-0.1.0-server
sudo bash install.sh console.example.com
~~~

等待证书就绪后打开 `https://console.example.com`。管理员为 `admin`，初始密码用 `sudo cat /var/lib/nestlink/initial-password` 读取。在网页「账号设置」中修改管理员密码，服务端会在改密成功后自动删除初始密码文件。建议给日常使用者创建独立账号。修改密码会撤销其他登录，对应的隧道也会删除。

![网页控制台登录示例](images/web-login.png)

忘记管理员密码时，在服务器上停止服务并重置。下列命令输出的新密码仅供管理员使用，重置将撤销该账号的所有登录和相应隧道。

~~~sh
sudo systemctl stop nestlink
sudo -u nestlink /usr/lib/nestlink/nestlink-server --reset-admin /var/lib/nestlink/nestlink.db
sudo systemctl start nestlink
~~~

## 自有网关

默认安装优先复用标准的系统 Caddy。安装前核对 `/etc/caddy/Caddyfile` 和活动配置，检查现有证书策略和域名。自动接入时会保存原配置，校验网站片段并平滑加载。自定义配置、容器网关或端口冲突时可以只安装主体。

~~~sh
curl -fsSL https://raw.githubusercontent.com/ZHanry/NestLink/v0.1.0/install.sh | sudo bash -s -- --external console.example.com
~~~

外部模式不会改动现有网关。授权网关身份只读访问 `/etc/nestlink/global.caddy` 和 `/etc/nestlink/sites.caddy`。使用 Caddy 时，将全局片段导入已有全局选项块，站点片段导入块外。没有全局选项时可按下面的结构添加。

~~~caddyfile
{
    import /etc/nestlink/global.caddy
}
import /etc/nestlink/sites.caddy
~~~

如已有按需证书规则，需按域名合并许可判断，保留其他站点的既有策略。容器需要能访问宿主回环地址。使用其他代理时保留原 Host 和 WebSocket 升级，按生成配置覆盖内部网关密钥及可信来源地址，并自行提供控制台和隧道证书。密钥不可转发给访客。网关验证通过并重新加载后再登录。

## Windows 使用

运行安装程序后从开始菜单正常启动。输入服务器域名、账号和密码。可信电脑可选择「在这台电脑保持登录」，由当前 Windows 账户加密保存登录资料。关窗后程序留在托盘，右键图标可以完全退出。下次打开程序时，仍有效的登录会恢复。

![Windows 登录窗口](images/login.png)

### 远程控制

两端登录同一账号，被控端保持桌面已解锁并允许远控。在另一台电脑或网页选择「连接」，被控端确认后再开始操作。被控端有置顶结束按钮，控制端可用全屏按钮。网络断开后再次连接需要新的同意。

![远控列表，使用示例设备](images/remote.png)

### 内网穿透

在 Windows 上打开要分享的网页，确认有权对外提供该服务。选择「新建隧道」。本机的 `http://127.0.0.1:3000` 填 `3000`，局域网另一台设备的 `http://192.168.1.25:3000` 填 `192.168.1.25:3000`。前缀填 `demo`，核对公开范围后确认。访问 `https://demo.tunnel.console.example.com`。

任何人都能访问公网地址。请在网站上启用身份验证。客户端只连接在本机批准的 `127.0.0.1` 或私有 IPv4 地址和端口。其他设备只能看到端口。请固定目标设备的内网地址，在不同局域网之间移动电脑时先删除该隧道。客户端退出或网络断开时无法访问，保留登录且授权有效时可在重连后恢复。删除隧道会终止当前转发。若目标服务拒绝请求，请检查端口、HTTP 协议和服务允许的 Host。

![隧道列表，使用示例地址](images/tunnels.png)

### 虚拟组网

第一台电脑创建网络，第二台电脑用同一账号加入。核对 Windows 网卡授权提示。连接后可以复制对方的虚拟 IP。例如对方电脑显示 `100.96.1.2` 且站点监听虚拟网卡的 8080 端口时，可在本机访问 `http://100.96.1.2:8080`。

应用需要在对应网卡上监听。只监听 `127.0.0.1` 的服务不能被其他成员直接访问。Windows 防火墙默认可能阻止传入连接，请只对需要共享的应用和虚拟子网授权。请勿为了测试而关闭整机防火墙。断开后虚拟网卡会移除。

![组网列表，使用示例成员](images/networks.png)

## 使用边界

- 流量通过受信任的服务端转发。服务器可读取转发内容。带宽、物理距离和网络丢包都会影响体验。
- 远控提供主屏幕画面、键盘和鼠标，需要有人确认。不支持锁屏、安全桌面、提权窗口、音频和文件传输。Windows 系统快捷键可能由本机处理。
- 穿透支持公网 HTTPS 到本机或内网 HTTP，包括 WebSocket 升级。不提供任意 TCP 或 UDP 端口映射。每账号最多 12 个隧道，每台设备最多 32 个并发转发。
- 组网为同账号、同网络的 IPv4 单播，支持 TCP、UDP 和 ICMP。每台电脑一次连接一个网络，最多 12 个网络、32 台桌面设备。已有路由与虚拟网段冲突时会停止配置。没有二层广播、跨网段路由或 IPv6 转发。
- 登录失效或设备被移除时需重新登录。Windows 登录在连续离线 30 天左右后失效，网页登录仅保存在当前页面内存中，最多 12 小时。

## 排查和卸载

网页打不开先核对 DNS、80/443 和系统时间。只有隧道地址打不开时检查通配 DNS 和目标服务地址。首次访问需要申请证书。可用 `sudo systemctl status nestlink caddy` 和 `sudo journalctl -u nestlink -n 50` 检查服务。对外提交日志前先脱敏。

先退出客户端，再从 Windows 已安装的应用中卸载。服务器执行 `sudo bash /usr/lib/nestlink/uninstall.sh`。自有网关需先移除片段、重新加载，再加 `--external-detached`。卸载保留系统 Caddy、证书和 `/var/lib/nestlink`。自动模式下若接入后改动了 Caddyfile，卸载程序会停止以保护其他站点。
