# Linux 网关集成测试

只在无外网的一次性 Linux 虚拟机中执行。测试会创建虚拟网卡、策略路由、nftables 表、DNS 服务和命名空间，禁止在工作站或运行中的路由器上手动运行 guest.sh。

测试环境使用 Debian 12、Linux 6.1、iproute2、nftables、BusyBox 和 AdGuard Home v1.0.3。amd64 与 arm64 分别使用原生架构的二进制。QEMU 使用 `-nic none`。Go 仅编译测试机内的模拟服务与客户端，网关程序本身使用 Rust。

构建与放置方式如下。

- 在源码根目录运行 `cargo build --release --locked --features gateway --bin meowx-core`。放置到客户机 /meowx-core。
- 使用 `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o probe tests/gateway/probe.go` 构建 /probe。ARM64 将架构改为 arm64。
- 放置 /AdGuardHome、/agh.yml、/etc/meowx/fixture.yaml、/test.sh，最后一个文件取自 guest.sh。只在客户机创建空文件 /gateway-fixture。
- init 挂载 proc、sysfs、devtmpfs 和可写的 /run、/tmp，启用 lo。加载 veth、nf_tables、nft_tproxy 及其依赖，再运行 `ip netns add lan` 和 `ip netns add wan`。最后运行 `sh -e /test.sh`，记录标准输出、/gateway.log 和退出状态。

客户机把 LAN 的 10.23.4.2 和本机客户端的请求送到 WAN 的 192.0.2.2。不开启 IP 转发，测试依赖透明转发才能连到对端。防火墙的接管标记为 1，出站豁免标记为 666。测试检查真实数据、UDP 回复源、HTTP CONNECT、代理组切换、重载失败时的配置保留、HTTP / SOCKS 入口、REST 鉴权、WebSocket 流量、两种 DNS 布局、DoH 和不同出站的标记计数。DoH 的测试证书由每次启动的模拟服务现场生成。

测试文件中的令牌和地址只供该隔离测试环境使用。系统服务的预检、切换、手动和自动回退还需要带 systemd 的独立环境。

## Linux 桌面客户端

另起一个同样的无外网客户机测试常规动态库。编译库时只用 `cargo build --locked --release --lib --target <目标>`。用目标架构的 C 编译器将 `desktop.c` 与 `-lmeow_rust_tunnel` 链接，在客户机中放置 `/lib/libmeow_rust_tunnel.so` 及 `/desktop-probe`。先按上文放好通用测试夹具，启动脚本以 `sh /test.sh desktop` 执行。

测试程序使用与 Flutter 客户端相同的 meow_action 和 meow_free 函数。它先在非特权用户下确认权限错误不会残留监听，再验证真实 nftables 接管的本机及局域网请求、UDP 原始目标和回包、DNS、出站标记、端口切换、占用冲突、TUN 互斥、20 次无间隔重启以及最终退出。预期出现 `Desktop TProxy FFI PASS`，并核对 nftables 计数。
