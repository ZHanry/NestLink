# 开发与验证

根目录 [CMake](CMakeLists.txt) 在 Windows 构建桌面端，在 Ubuntu 构建服务端。两端共用 [协议与长度校验](common/protocol.hpp)。版本以 [VERSION](VERSION) 为准。变更协议或安装方式时同步检查根目录安装入口、指南、变更记录和验收用例。

客户端和服务端使用相同的版本号，网页由服务端提供。登录和 WebSocket 入口统一在 `/api/v1/` 下。新建实例初始化独立的数据目录。测试应覆盖版本不匹配时拒绝连接、数据库不被覆盖，以及同一版本重装和重启后配置可用。

## 代码入口

| 目录 | 责任 |
| --- | --- |
| [client](client) | Win32、Direct2D、WinHTTP、Media Foundation HEVC、Wintun 辅助进程。`Runtime` 管理设备配置和连接生命周期，`Channel` 处理加密信令与 WebRTC 直连，`Mesh` 负责网内设备互通。 |
| [server](server) | Boost.Asio / Beast / SQLite / OpenSSL。`Store` 管理持久数据，`Hub` 管理在线状态、会话、授权和路由，密码派生使用独立执行线程。 |
| [web](web) | 原生浏览器界面，Web Crypto、WebCodecs、WebRTC 和 WebSocket。安装包直接包含这些静态资源。 |
| [packaging](packaging) | Windows 单安装程序、双架构 Ubuntu 归档及 systemd 和 Caddy 接入脚本。 |
| [tests](tests) | 本地校验、跨端联测、数据格式与隔离安装测试。验证范围见[逐项验收](docs/acceptance.md)。 |

尽量沿用现有连接和状态机。断线后只有双方仍允许的状态才可恢复。会话权限、设备身份、账号令牌分别检查。新增流量类型时为消息长度、队列、并发、取消和空闲时间设置边界。提交前检查 `git diff --check`，C++ 使用根目录的 `.clang-format`。请勿提交本地令牌、密钥、数据库、安装包、用户截图或日志。

Windows 的远控、控制台服务和会话辅助进程共用一份受保护的可执行文件。见 [service.cpp](client/service.cpp)、[console.cpp](client/console.cpp) 和 [media.cpp](client/media.cpp)。浏览器和 Windows 客户端共用 NestLink 远控协议。

## Windows x64

使用 Visual Studio 2022 C++ 生成工具、Windows SDK、Git、CMake 和 PowerShell 7。首次构建联网获取固定版本的 JSON 头文件、数据通道源码、Wintun、Amyuni USB Mobile Monitor IDD v2 和 Inno Setup。脚本核对下载摘要，验证 Wintun、虚拟显示驱动目录文件与默认编译器安装程序的签名。

[数据通道构建](client/rtc/CMakeLists.txt) 固定 libdatachannel 0.25.0、libjuice、usrsctp、plog 和 Mbed TLS。Git 在构建目录应用[网卡绑定及计数接口](client/rtc/ice.patch)。本地改动和上游来源随安装包提供于 `licenses/Sources.txt`。更新依赖时，先从全新目录编译，再复验原生、网页和组网。

~~~powershell
./packaging/windows/build.ps1
~~~

脚本构建 Release、运行 CTest 并生成 `dist` 安装程序。构建目录为 `build/win`。不要在同一构建目录并发配置。已有构建可在开发者 PowerShell 中复验。

个人离线构建请在上述构建命令后加 `-PrivateHevcBundle <本地授权的设备厂商版 2.4.171.0.appxbundle 路径>`。脚本核对 SHA-256 和微软签名，单独编译 `hevc_probe`，生成以 `-relay-hevc-win-x64-setup.exe` 结尾的安装包。直接使用 `-PackageOnly` 时需提前构建该目标。不要把扩展或个人安装包提交到仓库、上传到服务器或作为公开发行附件。无此参数的标准构建不打包扩展。检测器使用客户端的 VideoDecoder 读取固定测试帧，独立于编码器。

~~~powershell
cmake --build build/win --config Release --parallel 3
ctest --test-dir build/win -C Release --output-on-failure
$bin = "build/win/client/Release"
& "$bin/ui_tests.exe" build/preview
& "$bin/mesh_tests.exe" --timeouts
~~~

`mesh_tests.exe --timeouts` 另用真实时钟验证 UDP 的未发送、无回包和迟到回包，约需 30 秒。`ui_tests.exe` 使用演示数据和独立测试桌面。`session_tests.exe` 的采集、输入、锁屏和系统登录由测试替身处理，需下文的临时网关。可用 `session_tests.exe --idle` 先让两个实例每 500 毫秒处理一次事件，连续在线 180 秒后报告合计 CPU 时间和最高采样工作集，再测试远控。`adapter_tests.exe`、[安装测试](packaging/windows/test-install.ps1)及完整的 TLS 证书信任测试只在一次性 Windows 测试机执行。请勿在日常电脑添加测试信任根、改变网卡或切换真实桌面来运行这些用例。

### 会话设置与显示回归

[被控端设置](client/settings_runtime.cpp)核对当前授权、设备范围和屏幕版本。远端只能选择[本机列出的档位](client/display.cpp)。[会话助手](client/settings_guard.cpp)以当前交互用户运行，[恢复记录](client/session_changes.cpp)只存放在被控端。[虚拟屏](client/virtual_display.cpp)核对设备实例、监视器路径和本次接入时间后才清理。[窗口面板](client/viewer_panels.cpp)与[网页面板](web/controls.js)只展示已确认的结果。

~~~powershell
ctest --test-dir build/win -C Release --output-on-failure -R '^(session_settings|session_guard|display_modes|display_topology|floating_ball|desktop_ui_layout)$'
~~~

这些测试使用合成设备、隔离桌面及回显子进程。通过 GitHub Actions 手动运行完整工作流时，托管 Windows 测试机额外执行真实驱动安装、临时显示、遮罩、撤销、系统锁屏和卸载。独立的 `display-lock` 任务会在另一台临时 Windows 测试机上开启超级屏并触发系统锁屏，检查虚拟目标已拔出、断开锁屏仍然有效。关注日志中的 `SKIP`，尤其是缺少交互桌面、可控音频设备或 HEVC 的情况。切勿在日常电脑上运行破坏性分支。具体检查点见[专项验收](docs/acceptance.md#07-的专项检查)。

安装包仅包含 Amyuni 原始驱动的 INF、CAT、x64 DLL 和未修改的许可，不包含厂商的设备管理工具。调整版本时需要同时核对[构建脚本](packaging/windows/build.ps1)、[安装逻辑](client/display_driver.cpp)、上游许可及[用户说明](docs/guide.md#显示设置与超级屏)。

### Windows 智能直连与画面回归

[调度测试](tests/pulse.cpp)在真实 Windows 消息循环里模拟持续重绘、批处理中追加消息、回调异常和嵌套弹窗。即使没有定时器兜底，已排队的撤权消息也应先于后到的消息送达。[显示列表测试](tests/inventory.cpp)检查布局变动后丢弃过时的设备信息。

`standard` 包含独立文件会话，核对空闲 16 秒后仍可直传、锁屏撤销和日志脱敏。`files-blocked` 仅允许地址探测，检查三轮失败后由控制端报告直连失败。`motion-catalog` 让显示驱动在直连后继续阻塞至少 12 秒，同时让首次显示列表和会话设置发送遇到满队列。检查首帧先到、设置补发、旧授权失效及真实发送失败后的恢复。

使用 [native_pair.py](tests/field/native_pair.py) 在 Windows 进程中运行两套客户端。测试替换桌面来源、系统输入和登录界面，使用合成画面、独立剪贴板、临时注册表和回环网卡。临时网关需要本机 Docker Desktop、已缓存的 `python:3.13-slim` 以及配套的 Linux x64 服务端文件。容器不连接外网。以下命令沿用上面的构建目录，服务端文件路径可按本机调整。

~~~powershell
cmake --build build/win --config Release --target native_pair_test native_mesh_test native_motion_test video_quality_test
$version = (Get-Content -Raw VERSION).Trim()
$gateway = "build/NestLink-$version-server/bin/amd64"
$lab = @("-B", "tests/field/overlap_lab.py", "--native", "--server", $gateway, "--bin", $bin)
python @lab standard ordinary files-blocked host-only viewer-only decline mid-decline late-ordinary
python @lab wan wan-loss wan-stall wan-basic auto remember remember-change competition disturbed
python @lab stable one-site both-vary both-vary-repeat irregular repeat-first partial-control late-survey
python @lab --media-link --signaling-ms 320 auto-wlan swap swap-busy anchor-loss busy-control busy-live
python @lab --media-link --signaling-ms 320 dns-zero dns-three dns-six dns-wlan dns-full
python @lab assist assist-denied mesh mesh-preempt mesh-wait mesh-wait-recheck cancel mismatch silent
python @lab unit reverse-host auth-source loss recovery rebuild-loss resume outage readonly churn manual quiet
python @lab --media-link --signaling-ms 320 sustain
python @lab motion-5ms motion-5ms-1440p motion-5ms-4k motion-pause motion-repair motion-lost motion-broken
python @lab motion-5ms-rates motion-5ms-levels-4k motion-5ms-busy motion-5ms-slow motion-5ms-cut motion-5ms-files
python @lab motion-5ms-repair motion-5ms-repair-p
python @lab motion-15ms-detail motion-15ms-still motion-15ms-caret
& "$bin/video_quality_test.exe"
& "$bin/video_quality_test.exe" --switch
python @lab motion-first motion-ack motion-delay motion-frozen motion-switch motion-catalog
~~~

开发时可只执行受影响的场景。`wan-stall` 丢弃一次额外 STUN 回复，在已配对的复核阶段叠加 65 毫秒调度延迟，核对原事务补发和同一条真实通道。`standard` 验证同账号、锁屏、撤权和临时协助。`late-ordinary` 与 `mid-decline` 核实常规路径先接通或用户中途关闭增强探测时会停止额外测量。`remember` 更换全部端口再次连接，`remember-change` 同时改变端口分配规律。`competition` 让常规 ICE 和增强测量共享同一个模拟出口。`mesh-preempt` 验证桌面优先和组网重新排队。`mesh-wait-recheck` 将组网的首次测量推迟到第二轮，并让第五组端口的确认结果发生变化。核对两端重新测量一次，只接触复核后的对端，随后验证服务授权和撤权。

`auto-wlan` 模拟自动选路下有线控制端映射变化、WLAN 被控端映射稳定。`swap` 把两端的映射行为对调。`busy-control` 和 `busy-live` 分别干扰对照和配对阶段，后者还延迟送达旧端口的认证包。`auto-wlan` 和 `swap-busy` 同时施加这两种干扰。`anchor-loss` 让一端收不到第二站回复。`one-site` 让两个站点指向同一端点，检查两端均只使用两次实测的端口，并明确提示「第二站不可用」。

`late-survey` 验证首轮常规 ICE 先结束时仍可复测。`stable` 检查双方映射稳定时只运行首组对照。`irregular` 只允许通过真实认证来源找到不规则端口。`repeat-first` 在首组及其重测中都插入一次其他分配。`partial-control` 在两次完整测量中都丢弃同一位置的对照回复，要求只互证实测端口。`both-vary` 模拟两端映射均随目标变化且实测端口不可达，验证无额外推算、无越权数据，并保留常规 ICE 重试。`both-vary-repeat` 在对照端的第一轮映射中显式插入一次额外分配，验证复测后仍只使用互证过的地址。

五项 `dns-*` 用例沿用 `auto-wlan` 的双重干扰，只让 WLAN 端模拟第二站解析不可用，按上面的顺序分别等待 0、3、6、8.3 和 10.8 秒。测试验证仍能完成端口复核、双向认证、视频传输、输入和撤权。常规 ICE 仍与测量并行。单次增强测量默认限时 24 秒，只有确认一端端口随目标变化、需要继续测量时，才为超过 4 秒的准备阶段补回最多 8 秒。此上限针对每次测量，不含后续 ICE 和画面启动时间。

`outage` 同时阻断查看端信令和媒体 20 秒。`quiet` 模拟网卡枚举、候选回调和队列读数缺失。`sustain` 在断流恢复后继续发送一分钟合成画面并检查权限。网关退出前会核对临时设备和未结束通话已清零。测试程序、模拟网络和调试开关均不进入 Windows 安装包。

在 1366 × 768 等宽度不是 8 的倍数的画面上，支持此功能的查看端会在握手中声明 `edgePadding`。硬件编码时仅在右边复制边缘列，视频头的宽度仍为可见宽度，标志位 `0x10` 表示编码宽度向上补齐到 8 的倍数。Windows 和网页只绘制原图区域。编码前后的总像素和单包限制保持不变。用原生 HEVC 往返和浏览器协助测试核对最后 8 列及相邻标线。

在具备硬件 HEVC 编码和解码的 Windows 机器上，另行构建目标 `video_sharpness_test`，运行时加 `--compare` 可在当前目录保存同一合成文字页的前后对照位图。`motion-15ms-detail` 在双客户端链路上验证 2560 × 1440 原画、3 秒滚动后每秒 4 次的光标闪动以及完全静止后的亮度信噪比和边缘。`motion-15ms-still` 停滚后不再改动画面，`motion-15ms-caret` 连续闪动 15 秒。`motion-15ms-detail-4k` 用 3840 × 2160 画面检验停稳后保留参考帧。`video_quality_test.exe --detail` 对照冷启动、画面突变和停稳时的字形误差。这些文字画面测试还会在无新图像时核对自定义指针的样式、热点和切换。

[动画和虚拟输入](tests/field/motion.hpp)使用真实的采集调度、编码、数据通道、解码和隐藏查看窗口。`motion-5ms` 、`motion-5ms-1440p` 和 `motion-5ms-4k` 分别对 1080p、1440p 和 4K 源模拟单向 2.5 毫秒传输，记录输入到达、对应画面提交、画面间隔、纹理读取和编码耗时的分位值，同时报告实际接收尺寸、硬编帧数、关键帧数与视频字节数。它们不测物理屏幕或实际桌面复制耗时。`motion-pause` 暂停 UI 绘制 300 毫秒。`motion-repair` 损坏静止画面首帧，`motion-lost` 还会丢弃首次补帧请求。`motion-broken` 持续损坏视频，检查双方都收到明确的 HEVC 解码失败提示。

`motion-5ms-rates` 在 960 × 540 画面中逐档切换五个帧率上限，`motion-5ms-levels-4k` 在同一 4K 来源中核对各档实际收到的宽高。`motion-5ms-repair` 和 `motion-5ms-repair-p` 分别模拟 HEVC 关键帧与预测帧损坏，检查恢复后所有帧仍使用 HEVC。`motion-5ms-busy` 模拟一秒满队列，检查沿用原视频路径，并切换授权验证静止画面上的指针。`motion-5ms-slow` 在限速的回环链路上验证大关键帧传输期间仍可维持心跳。`motion-5ms-cut` 在首帧中途切断链路，检查超时且没有显示半帧。`motion-5ms-files` 在剪贴板文件仍在传输时持续扣留视频回执，验证重试和重新出图。

`hevc_roundtrip` 使用实际可用的 Windows HEVC 编解码器。没有这对系统组件的测试机返回跳过码 77，`video` 仍需验证帧头、参数集、尺寸和组件缺失时的错误。浏览器集成测试先验证缺少支持时无法发起远控。无 HEVC 的 Linux 测试环境可通过 `NESTLINK_TEST_UI_ONLY=1` 继续验证权限、信令和界面，日志明确标记跳过真实解码。发布前还需用支持 HEVC 的 Edge 或 Chrome 验证真实画面。

[编码质量测试](tests/field/codec.cpp)使用相同的合成文字和运动区域，逐帧编码、解码，输出实际码流、编码时间、硬编帧数和文字区域亮度 PSNR。`--switch` 记录同一编码器连续切换码率的结果。性能对比需固定设备、输入尺寸、网络模拟、编译配置与后台负载，记录多轮结果和失败样本。避免将单独的编码耗时换算成端到端帧率。

`motion-first` 在应用层丢弃整张首帧，`motion-ack` 仅丢弃首次画面回执。两者使用静止合成桌面，后者再模拟一次鼠标移动。`motion-delay` 保持心跳并暂扣 6 秒画面回执，验证原路径能继续使用。`motion-frozen` 一直丢弃回执直到重连，验证重试有上限、局域网恢复无需额外测量。`motion-switch` 在同样的重连期间撤掉模拟局域网路径，检查能否自动恢复增强直连。这些故障由测试程序主动注入，不能用来估计实际发生率。

## Ubuntu 24.04

1.8.0 的中转与协助测试使用独立数据库和回环网关。信令使用 `/api/v1/link` 和 `/api/v1/assist`。桌面、独立文件和组网通过一次性票据连接 `/api/v1/stream`，各自使用独立的加密上下文。管理员开关默认关闭，网关需允许这三条路径的 WebSocket 升级。

按前文在 Windows 上准备专用二进制、Docker Desktop 和本地 Linux 服务器。以下命令在隔离的网关上验证弱网画质、WebCrypto 互操作及跨账号组网。网页测试额外需要 Edge、Playwright 和 cryptography。网关将两台测试服务器映射到回环地址，临时证书只在浏览器的隔离测试上下文使用。

~~~powershell
python @lab relay-only relay-auto relay-lan guest-access guest-lan relay-quality
python @lab motion-5ms-quality motion-5ms-quality-hd motion-5ms-quality-4k motion-5ms-quality-16x10 motion-5ms-levels-4k
python @lab motion-15ms-detail motion-15ms-detail-4k
python @lab motion-15ms-still-4k motion-15ms-caret-4k
python -B tests/field/browser_assist.py --server $gateway --bin $bin --out build/browser-preview
python -B tests/field/mesh_relay.py --server $gateway --bin $bin
node --test tests/signal.test.mjs
~~~

`guest-access` 使用两套独立服务端，覆盖免登录接入、跨网、设备重新登记、密码修改、会话中途到期、停止接入和空密码的本机确认。`guest-lan` 在中转关闭时使用同一设备码连续发起两次免登录直连，分别确认仅查看和允许操作，再验证本机撤权。`motion-5ms-quality` 在真实 HEVC 通道上把传输限到 1.76 Mbps，再恢复带宽，核对固定分辨率及红色、绿色信号。`relay-quality` 在独立网关上将服务端中转带宽限制为 2 Mbps，核对真实 HEVC 解码、最终画面和弱网信号。弱网场景都会在限速期间停滚 6 秒（4K 为 14 秒），对收到的文字页和原始图像逐像素计算亮度误差与边缘保留情况，再恢复滚动。4K 测试用文字滚动、静止和光标闪烁比较解码后的亮度和边缘质量。浏览器测试还核对设备备注、管理员中转开关、跨服务器标签页隔离和文件会话。组网用合成网卡分别验证直连、中转、服务授权变化和故障恢复。包含首次协商中途更改选路、两次中转失败和直连重试耗尽后单端重新检测、网卡恢复及重试耗尽后最后一张网卡消失。

在隔离的测试系统安装依赖。网关测试需要空闲的本地 TCP 8080、8081、8443、28747，集成测试还会绑定 UDP 28748 和部分端口映射范围。请勿把这些测试入口暴露到公网。

~~~sh
sudo apt-get update
sudo apt-get install -y g++ cmake ninja-build libboost-dev libssl-dev libsqlite3-dev nlohmann-json3-dev python3-websockets caddy
cmake -S . -B build/linux -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build/linux --parallel 2
ctest --test-dir build/linux --output-on-failure
binary=build/linux/server/nestlink-server
python3 -B tests/integration.py "$binary"
python3 -B tests/storage.py "$binary"
python3 -B tests/assistance.py "$binary"
python3 -B tests/relay.py "$binary"
python3 -B tests/gateway.py "$binary"
~~~

`tests/storage.py` 使用临时数据库验证全新初始化、拒绝未知格式且不改动原文件、设备密钥绑定、令牌撤销和同版本重启后的地址及暂停状态。可选执行 `python3 -B tests/lifetimes.py "$binary"`，约 5 分钟，按真实时钟检查来访拒绝、心跳过期、续接超时、历史清理、旧检查结果过期和跨账号协助。

在 x64 和 ARM64 分别编译，执行 `strip -o "nestlink-server-$(dpkg --print-architecture)" "$binary"`。将两份文件汇总到同一个 Ubuntu 构建目录，如 `build/bin`，运行 `bash packaging/server/package.sh build/bin dist`。归档中包含对应架构二进制、网页、许可、安装与卸载脚本及文件摘要。仓库根目录的 `install.sh` 供已有对应 GitHub Release 和资产摘要的版本在线安装使用。本地包安装命令见[指南](docs/guide.md)。

两种安装包放在同一目录后，可在 Ubuntu 中生成供用户核对的 SHA-256 清单。先审查构建来源和版本。文件变更后应重新测试并生成清单。

~~~sh
v=$(cat VERSION)
(
    cd dist
    sha256sum "NestLink-$v-ubuntu-server.tar.gz" "NestLink-$v-win-x64-setup.exe" > "NestLink-$v-sha256.txt"
    sha256sum --check --strict "NestLink-$v-sha256.txt"
)
~~~

## 跨端联测

在临时 Ubuntu 容器运行 `python3 -B tests/gateway.py build/linux/server/nestlink-server /tmp/accept`。目录参数会让网关在自检通过后保持运行。每轮使用全新的测试目录。Windows 主机只通过 `127.0.0.1` 访问以下映射。

| Windows 端口 | Ubuntu 端口 | 用途 |
| --- | --- | --- |
| 19241/TCP | 8080/TCP | 仅回环的原生协议测试入口 |
| 19242/TCP | 8443/TCP | Caddy HTTPS、网页、WebSocket |
| 19243/TCP | 30005/TCP | TCP 映射 |
| 19244/UDP | 30006/UDP | UDP 映射 |
| 19245/UDP | 28748/UDP | 可选 STUN 回环测试，在容器里启动网关前设置 `NESTLINK_TEST_STUN_PORT=19245` |

在 Windows 的临时 Python 虚拟环境中安装 `websockets`、`playwright`、`cryptography`、`aiohttp`。默认使用 Edge。为当前测试进程设置以下变量。测试 CA 只供相应测试连接使用。

| 变量 | 内容 |
| --- | --- |
| `NESTLINK_TEST_URL` | `http://127.0.0.1:19241` |
| `NESTLINK_TEST_PASSWORD` | 临时目录内 `password` 的内容，去掉换行。切勿使用真实账号口令。 |
| `NESTLINK_TEST_CA` | 将 `data/caddy/pki/authorities/local/root.crt` 复制到测试机后的文件路径。 |
| `NESTLINK_PREVIEW` | 可选，存放网页测试截图的已创建目录。 |

第一轮验证两端授权与恢复、网页界面、跨账号组网、浏览器与原生端的数据互通。

~~~powershell
$bin = "build/win/client/Release"
& "$bin/session_tests.exe"
python -B tests/browser.py
python -B tests/network_link.py "$bin/desktop_tests.exe"
python -B tests/mapped.py "$bin/desktop_tests.exe"
python -B tests/mapped.py "$bin/desktop_tests.exe" --mode remap
foreach ($mode in 'remap-viewer', 'strict-viewer', 'remap-host', 'strict-host') {
    python -B tests/mapped.py "$bin/desktop_tests.exe" --mode $mode
    if ($LASTEXITCODE) { throw "Mapped UDP control failed ($mode)" }
}
python -B tests/mapped.py "$bin/desktop_tests.exe" --mode delayed
python -B tests/mapped.py "$bin/desktop_tests.exe" --mode noise
python -B tests/mapped.py "$bin/desktop_tests.exe" --mode symmetric
python -B tests/mapped.py "$bin/desktop_tests.exe" --mode blocked
python -B tests/mapped.py "$bin/channel_tests.exe" --mode crossing
$cases = @(
    'sticky', 'sticky-one', 'sticky-mirror', 'sticky-mesh', 'sticky-dual', 'sticky-unmapped'
    'late-adapter', 'late-adapter-host', 'late-adapter-gone', 'late-adapter-drop', 'late-adapter-mesh'
    'late-system', 'late-system-host', 'late-system-gone'
    'second-host', 'second-viewer', 'second-mixed', 'second-both', 'first-retained'
    'v6extra-host', 'v6extra-viewer'
)
foreach ($mode in $cases) {
    python -B tests/mapped.py "$bin/channel_tests.exe" --mode $mode
    if ($LASTEXITCODE) { throw "ICE test failed ($mode)" }
}
python -B tests/native_browser.py "$bin/desktop_tests.exe"
& "$bin/recovery_tests.exe"
~~~

在 `tests/native_browser.py` 的可执行文件参数后加 `--full-size` 测试 128 MiB 上限。测试使用临时文件，模拟两个方向各丢失一个块后逐字节比对。在受控环境按需选用下列参数，每组单独运行。直连前及断线期间须无画面、输入授权和文件传输。测试端分别核对 WSS 信令和业务负载。

| 参数 | 检查 |
| --- | --- |
| `--multipath --interrupt --full-size` | 允许本机物理接口与系统路由同时协商，断开选中的通道，检查新一轮直连、输入授权换新和完整文件。 |
| `--pinned --interrupt` | 固定本机第一张可用物理网卡，检查实际选中地址以及中断后的恢复。 |
| `--multipath --late-offer` | 第一条路径失败后延迟送达第二份连接描述，验证同一轮内仍能直连。 |
| `--slow-idr` | 每个方向限速 135000 字节/秒，在同一轮直连中接收大尺寸 HEVC 首帧，测试两个方向连续小包排队，并核对双向文件内容。 |
| `--motion --interrupt` | 连续 H.265 视频漏发参考帧，验证 WebCodecs 请求关键帧。关闭数据通道，检查恢复前后绘制帧数和过期画面。 |
| `--mapped --files-only --blocked` | 三轮失败后保留重试和导出日志，未传输文件。 |
| `--mapped --files-only` | 禁用网页视频解码，验证独立文件传输、逐项确认、双向重传和关闭后的脱敏日志下载。 |
| `--mapped --late --motion` | 仅交换端口转换后的反射候选，双方发包后才允许 UDP 通过，候选延迟 4.7 秒后验证连接和连续画面。 |
| `--mapped --interrupt` | 令既有 UDP 映射静默失效，验证新端口上的再次直连和授权更新。 |
| `--late` | 两端增量候选延迟 4.7 秒，仍能建立直连。 |
| `--blocked` | 限制浏览器的 UDP 候选，检查三轮后停止自动重试，WSS 远控业务数据为零。 |
| `--mapped --blocked` | 允许双方 STUN，阻断对等 UDP。核对双端已映射、候选已添加、检查无响应、未选中候选对及失败提示。 |
| `--mapped --third-round` | 前两轮阻断，第三轮放行。检查乱序旧消息、协调释放、双方提名、实际画面、输入和文件。 |
| `--mapped --missing-go` | 丢弃最后一轮的协调消息，确认等待有上限，接着按普通 ICE 检查完成双向通信。 |
| `--mapped --restore` | 首轮双方均已映射但对等 UDP 被阻断。恢复放行，验证下一轮自动直连和双向收发。 |
| `--restore` | 首轮限制浏览器的 UDP 候选，恢复后点击重试，在同一会话内直连。 |
| `--heartbeat` 或 `--slow` | 分别丢弃或延迟心跳回包。丢失后暂停并重试，单纯高延迟保留可用通道。 |
| `--interrupt` | 直连成功后主动中断，检查业务暂停和重新协商。 |

用 `NESTLINK_TEST_SOFTWARE=1` 强制合成视频源使用软件编码。仅在允许物理直出的测试环境使用多网卡选项。测试页将 `console.localhost` 映射到临时网关，保留浏览器代理设置。[端口转换测试](tests/mapped.py) 只绑定并转发回环地址。默认模式测试双方端口映射不变、互相发包后允许返回。`remap` 模拟一端对 STUN 与对端使用不同的源端口，另一端允许从同地址的新端口返回，预期选中对端反射候选。`symmetric` 模拟两端均按目的端改变映射，拒绝来自其他目的端的流量。`blocked` 仅允许 STUN。后两种模式均需三轮停止，信令中没有业务负载。本机模拟无法覆盖两个独立的公网 NAT。

用 `remap-viewer` 与 `strict-viewer` 固定控制端换端口，用 `remap-host` 与 `strict-host` 固定被控端换端口。每轮根据 ICE 检查中的角色区分两端，避免首个 STUN 请求的先后影响测试。每对只改变接收条件。前者允许同一对端从新端口返回，须在另一端确认 `prflx`、提名和双向加密数据。后者只允许曾发往的确切端口。须逐轮验证两个方向都发起检查、原条件下可通过的包被严格条件拦下、第三轮停止且没有业务转发。两端都不能先向尚未获知的映射端口发包。对成功用例可额外设置 `NESTLINK_SOAK_SECONDS=45` 对照合成视频及反向输入，完成后清除此变量。

`tests/channel.cpp` 使用 IPv4、IPv6 回环分别核对双向检查计数、绑定、提名及收发。用 `& "$bin/channel_tests.exe" --self` 在本机物理 IPv4 地址上跑双端自测，只向本机地址发包。它不能证明两台机器之间的可达性。[计数代码](client/rtc/probe.c) 按套接字区分映射服务器、其他来源、不同端口和有效检查。`delayed` 模拟往返约 210 毫秒的数据路径，`noise` 验证无关来包不会计为检查响应。`tests/gateway.py` 在临时网络环境中先复现内部代理 Host 错误，验证只修改授权请求的 Host 后平滑加载，核对有效网站、未启用网站和公网入口。

`crossing` 使用同进程两个原生端点和独立轮询周期，只交换映射候选。测试信令单程延迟 160 毫秒，首包相差超过或等于 80 毫秒时，该模拟路径本轮不再通过。这是专门的时序压力用例。请勿据此推算一般 NAT 的成功率。

`dual-system` 模拟两台各有一张双栈物理网卡的 Windows 客户端。第一轮注入误投回复，随后仅放行两端系统路由相差不到 80 ms 的首个检查。须在第三轮的槽位 1 同时选择两条非绑定路径，保留物理网卡对和两种交叉尝试。

六个 `sticky` 用例只在回环上运行。第一轮阻断对端数据，给选定的系统路径返回与检查事务匹配、来自映射服务地址且未通过对端认证的回复。其他路径收到错误事务号和无关数据。第二轮分别只放行物理到物理、物理到系统、系统到物理，组网用例不依赖诊断回报。`sticky-dual` 检查对端已占满三个路径名额时不替换任何组合，`sticky-unmapped` 检查本机物理网卡未取得映射时不开额外配对。各用例都核对双方提名、尝试过的组合和双向加密消息。

`late-adapter` 和 `late-adapter-host` 在双方第三轮已向映射发起检查后，分别给控制端或被控端增加一张排序更靠前的模拟网卡。原网卡继续在线，只有新网卡对应的物理配对可通。`-mesh` 用例改为组网，不依赖远控诊断。`-gone` 用例在本轮结束前撤回新增网卡，须三轮停止。`-drop` 用例让旧路径先在第三轮接通，新增网卡不会打断连接。随后中断旧路径，验证业务暂停及新网卡上的双向恢复。所有网卡均为测试进程中的回环地址，不修改实际网卡。

`late-system` 和 `late-system-host` 分别在控制端或被控端模拟第三轮中途更换系统 IPv4 出口。保留原有网卡，阻断原三轮的所有映射，只放行新网络的系统出口配对。`late-system-gone` 在原检查结束前切回原出口，必须三轮停止。`sticky-mirror` 还会替换临时 IPv6 地址，已经工作的系统 IPv4 连接应继续双向传输。所有变化只注入测试进程，不操作系统路由。

`second-host`、`second-viewer` 和 `second-both` 分别要求被控端、控制端或两端使用第二张双栈网卡的 IPv4 出口。`second-mixed` 的被控端第二张卡只有 IPv4。`first-retained` 要求原主网卡在第三轮仍能连接。测试只传递回环映射候选，主网卡 IPv6 使用回环，第二个 IPv6 地址使用文档保留地址，只参与排序，不要求能绑定。每组都应尝试原有主网卡配对、两个方向的交叉配对及新增配对，并仅在获准的路径上提名、双向收发。

`v6extra-host`、`v6extra-viewer` 分别在被控端或控制端模拟一张双栈网卡和一张仅 IPv6 的网卡。前两轮不转交映射候选，第三轮仅放行物理 IPv4 配对。前者验证被控端不丢失主 IPv4 出口，后者让被控端只提供 IPv4，验证控制端不会把三条路径全部配到系统出口。

在允许使用实际网卡和自有 STUN 的环境下，可给 `channel_tests.exe` 传入 `--wan-auto <公网IPv4:端口>`。两端均使用自动模式。用 `--wan <公网IPv4:端口>` 对照实体网卡与跟随系统的组合。仅交换本次测试生成的映射候选。程序只汇总结果，不打印地址或密钥。同机公网回环无法替代两台异地设备。请勿在日常构建中自动执行这些联网测试。

`--wan-recovery <公网IPv4:端口>` 让被控端保留首张可用物理网卡的原地址族，仅将控制端限制为 IPv4。模拟第一轮丢失物理路径的映射候选，系统路径继续真实协商。该对照要求网络支持物理出口公网回环且系统路径首轮无法互通。只有双方在第二轮选中第三个物理配对、完成提名并各收到 80 条按序校验的加密消息才通过。若首轮系统路径已通，则未复现测试条件。要在相同条件下验证视频与输入，使用上述隔离网关，在单次 `desktop_tests.exe` 测试进程中设置 `NESTLINK_TEST_WAN_STUN` 和 `NESTLINK_SOAK_SECONDS=300`，不要同时设置模拟映射端口或 NAT 模式。测试发送合成画面与模拟输入，逐帧解码、校验和回执。

`udp_compare.exe --self-test` 离线校验 STUN 报文解析和输出，工具仅用于测试，不加入安装包。经授权的对照实验可运行 `udp_compare.exe <目标A的公网IPv4:端口> <目标B的公网IPv4:端口> [ethernet|wifi]`。两个服务必须位于不同的公网 IPv4 地址。两项服务均能看到请求的来源。工具分别使用物理网卡和系统出口，每个出口在两个独立的套接字上分别按 ABA、BAB 顺序各发送三次标准 Binding 请求，不重发、不重定向。每组内复用同一套接字。输出只包含网卡类型、比较结果、请求状态、延迟和端口保留次数。收到另一目标的匹配回复时仍等待正确来源，超时后只标出“另一目标回复”，不采信其中的映射。结果只能描述这两个目的地的样本，不能确定 NAT 类型或端到端可达性。

`udp_compare.exe --hairpin <自有STUN公网IPv4:端口> [ethernet|wifi]` 仅供开发者在获授权的网络复测公网回环。必须指定自己控制且可信的服务，因为测试依据它报告的三个映射发送随机标记。工具在一张实体网卡上保持三个套接字，前后核对映射，最多发送 9 个 Binding 请求和 8 个 16 字节标记，不尝试其他端口。先验证 R 和 P 双向通信，再观察 R 未主动联系同地址的 Q 端口前能否收到 Q 的三个标记，最后须验证 R 和 Q 双向通信。只有已核对来源、内容、接收套接字和时间的标记才有效。基准不通、早期只收到部分标记、映射变化或来源异常时均得不到结论。返回码 0 表示本次回环对照完整，2 表示参数或网卡不可用，3 表示证据不足。结果不能测量外部网络的入站策略，也不能确定由哪台设备过滤。

在只映射到本机回环的隔离容器中，给 `tests/browser.py` 设置 `NESTLINK_TEST_INGRESS=1`，可通过 TCP 19243 到容器 30005 验证非回环入站、服务端先发数据和窄屏状态。默认模式限制到回环来源，只测等待和排版。

认证接口每来源每分钟限制 12 次。连续执行多个测试时，分批使用新的临时网关并更新密码和 CA 副本，或等待限速窗口结束。用 Windows 客户端保存端口，验证内网 HTTP 服务晚启动后 Caddy 首次签发、本机转发、暂停、恢复和删除。另测端口映射、握手超时、无响应后的恢复，以及 Windows 拒绝不可信证书。

~~~powershell
python -B tests/windows_loopback.py "$bin/desktop_tests.exe" "$bin/recovery_tests.exe"
python -B tests/mapping.py "$bin/desktop_tests.exe"
python -B tests/tunnel_latency.py "$bin/desktop_tests.exe" .05 --faults
python -B tests/stall.py "$bin/recovery_tests.exe"
& "$bin/desktop_tests.exe"
python -B tests/tls.py "$bin/desktop_tests.exe" --untrusted-only
~~~

延迟测试只在发布端到测试网关的回环路径上加延迟。省略 `--faults` 时，记录首个请求及后续六次 POST 的中位数。用同一网关对照两份相同协议版本的构建。`--faults` 另测空连接被关闭、四秒过期、不同 Cookie 隔离以及一次提交。请单独安排静默断网用例，避免前面多次设备登录触发测试服限流。

长时间运行时，在独立测试进程设置 `$env:NESTLINK_SOAK_SECONDS = "3600"` 后运行 `desktop_tests.exe`。它按约 30 FPS 的上限发送合成运动画面的 H.265 视频，在回环链路上验证加密、解密、解码、回执和模拟输入。结束后移除测试凭据、临时目录和 CA 副本，释放容器。该结果不能用于估算实际公网帧率或键鼠延迟。

[剪贴板测试](tests/clipboard.cpp)用两个独立端口和临时目录验证复制、取消和权限变化。[系统剪贴板测试](tests/system_clipboard.cpp)仅在隔离窗口站运行，无法创建时标为跳过。普通界面测试只用合成按键。[系统快捷键测试](tests/shortcuts.cpp)只在手动调度的 GitHub 托管一次性 Windows 测试机上运行。使用合成桌面、系统输入和进程内接收端，不连接真实被控电脑。确认日志包含快捷键顺序、控制中心与传输菜单的外部点击拦截、授权切换四条通过记录。

浏览器验收使用加密测试端模拟普通桌面、安全桌面和已授权的 Windows 登录画面。检查显示器消息先于解锁授权到达时，登录提示不被遮盖、正常桌面恢复后屏幕信息仍可用。在 Windows 上运行 `tests/browser.py` 和 `tests/native_browser.py`，以日志确认实际 HEVC 解码。无 HEVC 的 Linux 浏览器只覆盖界面和信令。

`curtain_tests.exe` 通过替身核对时间壁纸页的自动请求、过期、撤权、前台切换和重试限制。`console_tests.exe` 验证登录界面的核验顺序、本机管道、像素上限、授权切换和取消。`session_tests.exe` 另测已锁屏连接、拒绝操作后恢复、服务故障、断线恢复和临时协助限制。日常测试不操作真实桌面。

手动调度 [构建工作流](.github/workflows/build.yml) 可在一次性 Windows 运行器执行锁屏验收。选中 `console_only` 可单独构建并验证这部分。Windows Server 在内存核对真实登录帧、服务重启恢复、伪造与首次授权拒绝。Windows 11 复用同一份 x64 测试程序。若运行器在辅助进程启动前自动解锁，验证禁止读取登录画面，并明确跳过持续锁屏检查。没有 HEVC 组件时单独报告跳过编解码。测试不向系统登录界面发送输入或保存图像。Win+L 时间壁纸页、真实 Windows 认证、UAC、开机和注销请按[实机验收](docs/acceptance.md#实机验收)在专用测试机完成。

## 安装验证

[验收工作流](.github/workflows/build.yml) 包含 Windows 安装、管理员启动、卸载、Wintun 数据收发、TLS、双架构 Ubuntu 构建、HTTPS 网关、浏览器及系统服务检查。`tests/install.sh` 会实际安装服务、切换配置、终止测试进程及卸载，只用于全新的一次性测试系统。手工执行仅支持已明确标记 `/run/nestlink-disposable` 且被系统识别为 QEMU 的临时虚拟机。请保留脚本的环境检查。
