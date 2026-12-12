# 参与开发 / Contributing

NestLink 提供远控、穿透与组网。Windows 提供完整工作台，Web 和 Android 可发起远控、管理穿透；Linux 终端工具仅新增穿透，独立于 x64/ARM64 服务端部署。默认分支为 `main`，贡献按 [Apache-2.0](LICENSE) 提交；保留产品名和既有 LOGO。

说明要解决的问题、改动后的行为和实际验证范围。产品版本以 `Cargo.toml` 的 workspace package 为源，第一方依赖、`VERSION`、兼容性和 OpenAPI 元数据保持一致；内部协议命名空间独立于公开版本。

发行构建和打包统一在 GitHub Actions 完成，不在用户电脑或部署服务器编译、生成安装包。Rust 1.96.0 的格式、Clippy、相关包和 workspace 测试、`cargo xtask check`、原生编解码器检查及 Web 检查由 CI 执行。可在本机做源码审查、格式处理和不调用产品编译器的 Python/Node 边界检查。详见[编解码器锁定清单](docs/refactor/native-codecs.lock.json)、[Web](apps/web/README.md) 和 [RC 构建说明](docs/refactor/CANDIDATE-BUILD.md)。

运行 `python scripts/check-secrets.py`，CI 另外使用 Gitleaks。不要提交凭据、个人部署配置、构建缓存、安装包或设备诊断数据。保留源代码与验收证据的准确边界。

验收结论必须绑定实际源码或固定产物。开发回归不替代真实桌面画面、键鼠、直连、内网服务、安装维护和长稳验收；未执行的项目保持 pending。0.8.1 RC 的 UI 发布授权要求先完成固定 Windows 产物的本机验证；既有网络、硬件、签名失败与 pending 记录按原范围保留，不能借改版标成通过。正式资格仍要求全部适用验收。

English: contribute against `main`, describe the resulting behavior and actual validation, and retain the Apache-2.0 license. Windows, Web, Android and the tunnel-only Linux terminal client have distinct roles; Linux also provides backend services. Distribution builds and packaging run on GitHub Actions. Keep versions consistent, secrets out of source, and acceptance claims limited to recorded evidence.
