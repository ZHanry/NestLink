# 安全说明

请先在仓库的 [Security](https://github.com/ZHanry/NestLink/security) 页面查看私密报告入口。如未开放，请仅在 [Issues](https://github.com/ZHanry/NestLink/issues) 中向维护者索取私密联系方式，避免公开漏洞详情。报告中请移除口令、令牌、设备标识、真实域名和部署文件。只支持 [VERSION](VERSION) 指定的当前配套版本。

## 信任范围

- 使用你控制的 HTTPS 服务器。传输加密在网关终止，服务端可读取转发内容。Windows 校验系统信任的证书并禁止登录重定向。明文 HTTP 仅可用于本机 `127.0.0.1` 测试。
- 公网链接允许匿名访问。仅发布有授权且有登录保护的本机或局域网 HTTP 网站。目标仅限 `127.0.0.1` 和 RFC 1918 私有 IPv4 地址。局域网到目标服务使用明文 HTTP，切换网络前请删除隧道，避免同一地址意外指向其他设备。请勿公开本地管理端、开发调试器或内部控制接口。应用需自行处理登录、跨站请求保护和访客权限。子域名间不要共享父域 Cookie。
- 远控需要同账号和本机逐次同意。被控端只接受当前会话输入，锁屏、断线、手动停止时撤销。不要将客户端作为管理员启动。组网只为当前适配器配置独立 IPv4 网段。Windows 防火墙仍负责本机服务权限。
- 网关的本地入口、管理端口及 `/etc/nestlink` 中的配置禁止对外暴露。请仅授予运行网关的身份读取必要片段的权限。
- 设备遗失时从控制台移除设备。修改密码会使其他登录失效并清除对应隧道。退出前请确认不再需要已公开的站点。定期更新系统和 Caddy，并保护好备份。

Check the Security page for a private reporting option. If unavailable, ask for a private contact in Issues without posting vulnerability details. Share the version and sanitized reproduction steps privately.
