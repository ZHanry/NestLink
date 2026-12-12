# NestLink Android

Android 10（API 29）及以上。安装已签名 APK，并将 Android System WebView 更新到支持 WebAssembly、WebCrypto、IndexedDB 和 WebRTC 的版本。需要已部署的 NestLink 3.0 Web 控制台和可信的 HTTPS 证书。

1. 输入管理服务器的**源地址**，如 `https://console.example.com`，不要输入路径、账号或邀请码。
2. 选择「远程控制」或「管理穿透」，登录后按账号权限操作。控制已授权的 Windows 桌面时，用单指点击或拖动。没有被控、录屏、后台常驻或本机穿透能力。
3. 返回键优先在控制台内后退；回到服务器选择页会终止当前连接，但不会退出账号。共用手机时请先在控制台登出。

这是原生服务器选择器和受限同源 WebView，不是离线客户端。实际界面由部署的 Web 包提供，其他可见管理功能取决于登录角色。应用仅申请 Internet 权限，不引入 JS 原生桥，不加载明文 HTTP、混合内容或本地文件。WebRTC 连接能力还取决于系统 WebView、编解码器、服务器策略和网络环境。

## 维护者

`.github/workflows/release-build.yml` 使用 Android SDK 35 运行 `build.sh`，先测试 URL 边界，再用 aapt2、javac、d8 和 zipalign 生成**未签名**中间件。它不是供用户安装的 APK。发布时在受信任的签名环境用专用密钥执行 `apksigner sign` 和 `apksigner verify --verbose --print-certs`，将**签名后**的 APK 加入 SHA-256 清单。后续升级必须使用相同应用 ID 和签名身份。不要把签名密钥、密码或本机发布目录放入仓库或 CI 构件。
