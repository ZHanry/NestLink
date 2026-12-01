# NestLink 1.0.0 RC1

本轮预发布版本使用 `1.0.0-rc.1`，标签为 `v1.0.0-rc.1`。Windows 10/11 x64 提供桌面端，浏览器提供 Web 控制端，Linux x64 和 ARM64 提供自建服务。

## 连接与会话

原生 ICE 从受管部署读取最多四个 STUN 地址，在同一选定地址族和 UDP 端口上探测。发现、ICE 检查和后续 QUIC 使用同一个套接字。账户、本机和本次会话共同授予中继时，端点可以同时准备管理 WSS 和独立中继信息。会话继续核验双方身份，并按画面、输入、剪贴板、文件操作分别授权。浏览器端使用 WebRTC；受限网络需要可达且获准的 TURN 节点。配置见[跨网部署](REMOTE-CONNECTION.md)。

## 升级和回退

1. 升级前备份控制配置、数据库和部署密钥，核对候选附件的精确源码与 SHA-256。
2. 先升级控制服务与 Web，再升级 Windows 两端。保留当前设备身份。Web 登录、安装身份及远控会话各有独立生命周期。
3. 使用现有批准流程确认一次真实画面和键鼠，并核对显示的实际路径。使用中的远控会话要重新申请授权。
4. 二进制回退按[兼容和回滚说明](network-rewrite/COMPATIBILITY-AND-ROLLBACK.md)核对数据库兼容范围。已写入新撤权信息的数据库应前向修复。

## 制品和验收

Windows 两种安装器将可替换的 MiniRTC DLL 和随附许可安装到应用目录。与 DLL 配套的源码、上游版本、文件摘要和构建来源放在下载附件 `NestLink-candidate-licenses.tar.gz` 的 `minirtc/` 目录。GitHub Actions 对安装和重装后的 DLL 做字节核对，并从实际安装目录加载。

同源候选清单记录 Windows 安装器、Web、Linux 服务与 OCI 的长度和 SHA-256。公开标签、制品和运行证据以 GitHub Release 附件为准。真实外网直连率、物理 GPU/HDR、输入到显示延迟和 24 小时长稳按各自实测披露。历史失败与待验项可在 `rc-acceptance-status.json` 和[历史验收记录](network-rewrite/RELEASE-0.8.0-RC.md)中查阅。候选不进入生产自动更新。
