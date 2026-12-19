# 开发与验证

根目录的 [CMakeLists.txt](CMakeLists.txt) 在 Windows 构建原生客户端，在 Ubuntu 构建服务端。两端共用 [协议校验](common/protocol.hpp)。[版本](VERSION) 变更时请同步安装入口和文档。

## Windows

使用 Visual Studio 2022 C++ 生成工具、Windows SDK、CMake 和 PowerShell 7。首次运行需要联网获取固定版本的 JSON 头文件、Wintun 和 Inno Setup。构建脚本检查下载摘要和二进制签名。

~~~powershell
./packaging/windows/build.ps1
~~~

客户端和测试位于 `build/win/client/Release`。安装包位于 `dist`。使用 `ui_tests.exe build/preview` 可在独立测试窗口渲染示例页面。网卡和安装测试仅在全新的管理员测试机运行。

## Ubuntu 24.04

~~~sh
sudo apt-get install -y g++ cmake ninja-build libboost-dev libssl-dev libsqlite3-dev nlohmann-json3-dev python3-websockets caddy
cmake -S . -B build/linux -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build/linux --parallel 2
ctest --test-dir build/linux --output-on-failure
python3 -B tests/integration.py build/linux/server/nestlink-server
python3 -B tests/gateway.py build/linux/server/nestlink-server
~~~

HTTPS 测试使用临时数据库和私有测试 CA，需要空闲的本地 8080、8081、8443、28747 端口。建议在隔离容器运行。不要将测试入口开放到公网。

## 跨端联测

在一次性 Ubuntu 测试容器中给 `tests/gateway.py` 的二进制参数后再加一个临时目录，例如 `/tmp/accept`。脚本会在完成网关验证后保持运行。只将容器的 8080 和 8443 映射到 Windows 回环地址的 19241 和 19242 端口。为 Windows 测试进程设置以下环境变量。

| 变量 | 值 |
| --- | --- |
| `NESTLINK_TEST_URL` | `http://127.0.0.1:19241` |
| `NESTLINK_TEST_PASSWORD` | 测试目录 `password` 文件内容，去掉换行，禁止使用真实密码 |
| `NESTLINK_TEST_CA` | 测试目录 `data/caddy/pki/authorities/local/root.crt` 的本机副本路径 |

在单独的 Python 虚拟环境安装 `websockets`、`playwright` 和 `Pillow`。浏览器测试默认使用 Edge。运行以下 PowerShell 命令验证登录恢复、无响应超时、并发传输、WebSocket 和网页交互。

~~~powershell
$bin = "build/win/client/Release"
& "$bin/recovery_tests.exe"
python -B tests/stall.py "$bin/recovery_tests.exe"
python -B tests/windows_loopback.py "$bin/desktop_tests.exe"
python -B tests/browser.py
~~~

单独设置 `NESTLINK_SOAK_SECONDS=3600` 后运行 `desktop_tests.exe` 可以测试连续一小时的合成图像收发。测试会使用隔离账号登录，有每分钟登录次数限制。验证完成后移除临时容器、凭据和测试证书副本。WinHTTP 证书测试和真实网卡测试仅在一次性 Windows 云端环境执行。

## 维护

- `client` 包含 Win32 窗口、Direct2D 绘制、WinHTTP 连接、桌面共享、本机转发和网卡辅助进程。
- `server` 使用 Boost.Asio、Beast、SQLite 与 OpenSSL。在线设备、授权和转发由同一事件循环管理，口令派生在单独的线程执行。
- `web` 使用原生网页接口，无需额外构建工具。服务端只向浏览器提供静态资源和控制接口。
- [验收工作流](.github/workflows/build.yml) 构建 Windows x64、Ubuntu x64 和 Ubuntu ARM64，检查安装、HTTPS 入口、服务恢复和卸载。
- 构建目录可复用。不要提交本地令牌、密钥、数据库、安装包或用户日志。
