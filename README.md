# Android DHCPv6 Client NG (Android 11–17+)

一个干净、零外部脚本依赖的 Magisk / KernelSU / APatch 模块，用于在 Android 上提供完整的 **Stateful DHCPv6 (`IA_NA`)** 客户端支持，专为解决 **Android 15/16/17 端口冲突**与现代 `netd` 策略路由而设计。

## 为什么需要它？

1. **绕过 Android 15/16/17 UDP 546 端口冲突**
   新版 Android 通过 Mainline `NetworkStack` 实现了 DHCPv6-PD 并占用了 UDP 546 端口，导致传统客户端（`wide-dhcpv6` / `odhcp6c`）直接报错 `bind: Address already in use`。
   内置的轻量 C 客户端 `dhcp6na` 支持 **`AF_PACKET` + 内核 BPF 过滤器**旁路收发报文（模块默认 `MODE="raw"`，避免与系统 `NetworkStack` 启动顺序竞争），也支持 `MODE="auto"` 模式先尝试标准 UDP/546 并在遇到 `EADDRINUSE` 时自动切换旁路，与系统 `NetworkStack` 和平共存。
2. **原生 `ip -6 monitor` 事件驱动**
   不依赖第三方 BusyBox 或 `inotifyd`，直接使用 Android 原生 `iproute2` 监听接口 UP/DOWN 与链路本地地址就绪事件，省电且响应迅速。
3. **干净的升级与配置保留**
   安装脚本使用 `$TMPDIR` 备份恢复 `/data/adb/dhcpv6_ng/dhcp6.conf` 与持久化 `duid`，并在升级时清理旧版运行时文件，避免目录嵌套 Bug。
4. **Android 策略路由与可选 DNS NAT**
   获取 `/128` 地址后自动检查并同步当前接口在 Android 独立路由表中的默认路由；可选通过 `ip6tables` 接管 53 端口以适配仅靠 DHCPv6 下发 DNS 的网络。
5. **一键诊断 (`action.sh`)**
   支持在 Magisk 28+ / KernelSU / APatch 模块界面直接点击运行按钮，查看 UDP 546 占用状态、守护进程状态、IPv6 地址与最近日志。

## 编译与打包

### 1. 运行主机单元测试
```sh
make test
```

### 2. 使用 Android NDK 交叉编译并打包 ZIP
```sh
ANDROID_NDK_HOME=/path/to/android-ndk make android
make zip
```
生成的刷机包位于 `dist/dhcpv6-client-ng.zip`（默认动态链接系统 Bionic `libc.so`，兼容 Android 11–17+）。

> 如果你暂时没有本地 NDK，也可以将本仓库推送到 GitHub，通过内置的 `.github/workflows/build.yml` 自动编译并下载成品 ZIP；或者在手机 Termux 中用 `clang -O2 -fPIE -pie src/dhcp6na.c -o /data/adb/dhcpv6_ng/bin/dhcp6na` 本地编译。

## 配置文件说明 (`/data/adb/dhcpv6_ng/dhcp6.conf`)

- `INTERFACES="wlan0"`：监听的接口列表（空格分隔）。
- `MODE="raw"`：默认使用 `AF_PACKET` + BPF 旁路（推荐，完全避免与 Android 15–17 `NetworkStack` 竞争 UDP 546）；改为 `auto` 则优先尝试标准 UDP 546 并在冲突时回退。
- `SYNC_ANDROID_ROUTE="1"`：自动同步接口独立路由表的默认路由。
- `ENABLE_DNS_NAT="0"`：设为 `1` 可通过 `ip6tables` 将端口 53 重定向到 DHCPv6 下发的 DNS。
- `DISABLE_CAPTIVE_PORTAL="0"`：纯 IPv6 无 SLAAC 网络可设为 `1` 以关闭系统断网误判。
