> **🤖 AI 项目声明：这是一个 AI 项目（AI Project）。**
> 本仓库的代码、脚本、文档与测试主要由 AI 生成，并由维护者审阅、测试与维护。

# Android DHCPv6 Client NG v2.0 (Android 11–17+)

简体中文 | [English](README.en.md)

一个干净、零外部依赖的 Magisk / KernelSU / APatch 模块，为 Android 提供全自动、零轮询、事件驱动的 **Stateful DHCPv6 (`IA_NA`)** 客户端支持，并提供开箱即用的 **KernelSU WebUI** 状态面板。

## 核心特性

1. **全自动网络模式感知（SLAAC Only / DHCPv6 Only / SLAAC + DHCPv6）**
   - 直接在守护进程中监听 `ICMPv6 Router Advertisement`（发送 `RS` 并解析 `M` / `O` / `A` / `RDNSS` 标志）。
   - **SLAAC + DHCPv6**：拿稳 `/128` 地址并同步 Android 策略路由表，与 SLAAC 和平共存。
   - **DHCPv6 Only（纯 IPv6 无 SLAAC/RDNSS）**：`DNS_MODE="auto"` 在检测到无 IPv4 且无 RDNSS 时自动启用按接口隔离的 `ip6tables` 53 端口重定向。
   - **SLAAC Only / IPv4 Only**：`PROBE_WHEN_M0="once"` 最多快速探测 4 秒即进入 `DORMANT` 静默状态（关闭 socket、零发包）；设为 `strict` 则严格遵循 `M=0` 零探测。
   - **Rapid Commit & 漫游 CONFIRM**：支持 `OPT_RAPID_COMMIT` 1 RTT 快速拿地址，并在路由器或 Wi-Fi SSID 变化时通过 `DHCP6_CONFIRM` 秒级校验链路有效性。
2. **自动识别蜂窝、WLAN 客户端与热点接口**
   - 通过 `NETLINK_ROUTE` + `sysfs` + `nl80211` 自动识别接口角色，自动管理活跃的 **WLAN STA**（兼容多 Wi-Fi 与 `wlan1` 等异名接口），自动跳过蜂窝（`rmnet*` / `ccmni*`）、SoftAP 热点（`swlan*` / `ap0` / `nl80211 AP`）、`p2p-*` 与隧道接口（可选 `INCLUDE_ETHERNET="1"` 纳管有线网卡）。
3. **绕过 Android 15/16/17 UDP 546 端口冲突**
   - `dhcp6na` 默认通过 **`AF_PACKET` + 内核 BPF 过滤器**旁路收发报文（`MODE="raw"`），或按需使用 `MODE="auto"` 在 `EADDRINUSE` 时自动切换，与系统 `NetworkStack` 和平共存。
4. **零轮询省电与 Doze 精准续租**
   - 单进程 C 守护进程整合 `signalfd` + `timerfd(CLOCK_BOOTTIME_ALARM)` + `NETLINK_ROUTE` + `ICMPv6 RA` + `inotify`，彻底消灭 Shell 轮询和事件 fork 风暴。
   - 获取租约（`BOUND`）或静默（`DORMANT`）时直接关闭 DHCPv6 socket；默认 `T1`/`T2` 基于 `plft` 计算并在深度休眠下准时唤醒续租。
5. **KernelSU WebUI 与一键诊断 (`action.sh`)**
   - 内置离线 WebUI（支持浅色/深色主题），可实时查看网络模式、RA 标志、当前接口/SSID、UDP 546 占用者、租约倒计时进度条、收发统计、运行日志，并支持无重启热更新配置。

## 编译与打包

### 1. 运行主机单元测试
```sh
make test
make test-san
```

### 2. 使用 mise 管理工具链并一键编译打包（推荐）
仓库根目录的 `.mise.toml` 固定了 `android-sdk` 版本，并定义了常用任务：

```sh
mise install     # 安装 mise 管理的 Android SDK command-line tools 与 JDK 21
mise run ndk     # 通过 sdkmanager 安装 NDK r27c (27.2.12479018) 到 SDK 的 ndk/ 目录
mise run test    # 主机单元测试 + sanitizer 检查
mise run build   # 测试 + 交叉编译 arm64-v8a / armeabi-v7a / x86_64 + 打包 ZIP
```

也可以单独运行 `mise run android`（仅交叉编译）或 `mise run zip`（仅打包）。
若网络需要代理，请先设置 `http_proxy` / `https_proxy` / `all_proxy` 环境变量。

### 3. 使用 Android NDK 手动交叉编译并打包 ZIP
```sh
ANDROID_NDK_HOME=/path/to/android-ndk make android
make zip
```
未设置 `ANDROID_NDK_HOME` 时，`make android` 会自动选用 `$ANDROID_HOME/ndk/` 下最新的 NDK。
生成的刷机包位于 `dist/dhcpv6-client-ng.zip`（默认动态链接系统 Bionic `libc.so`，兼容 Android 11–17+）。

> 如果你暂时没有本地 NDK，也可以将本仓库推送到 GitHub，通过内置的 `.github/workflows/build.yml` 自动编译并下载成品 ZIP；或者在手机 Termux 中用 `clang -O2 -fPIE -pie src/dhcp6_proto.c src/dhcp6_net.c src/dhcp6na.c -o /data/adb/dhcpv6_ng/bin/dhcp6na` 本地编译。

## 配置文件说明 (`/data/adb/dhcpv6_ng/dhcp6.conf`)

- `INTERFACE_MODE="auto"`：自动纳管活跃 WLAN STA 接口（可改为 `custom` 配合 `INTERFACES="wlan0"` 手动指定）。
- `INCLUDE_ETHERNET="0"`：设为 `1` 可同时自动纳管 USB/OTG 有线网卡。
- `MODE="raw"`：默认 `AF_PACKET` + BPF 旁路；改为 `auto` 则先尝试标准 UDP/546 并自动回退。
- `PROBE_WHEN_M0="once"`：RA `M=0` 时最多快速探测 4 秒后静默；设为 `strict` 则严格零发包。
- `SYNC_ANDROID_ROUTE="1"`：自动同步接口独立策略路由表默认路由。
- `DNS_MODE="auto"`：仅在无 IPv4 且无 RA RDNSS 时自动启用 53 端口重定向（支持 `auto` / `always` / `off`）。注意：在既无 IPv4 又无 RA RDNSS 的极端纯 DHCPv6 网络下，Android `IpClient` 需在 Wi-Fi 静态设置中配置占位 IPv6 DNS 才能完成校验并发出 53 端口报文供 `ip6tables` DNAT 接管。
- `DISABLE_CAPTIVE_PORTAL="0"`：纯 IPv6 无 SLAAC 网络可设为 `1` 关闭系统断网误判。
- `VERBOSE="0"`：设为 `1` 输出详细调试日志。

## 致谢 / Credits

- 致谢 / Credits：感谢 `horrzs-ng` 提供的初版 `v1.0` 实现以及 `AF_PACKET` + BPF 旁路 UDP/546 的核心思路。
- 开源协议 / License：MIT License（详见 [LICENSE](LICENSE)）。
