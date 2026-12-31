# MeowX Rust 网关

这是独立运行的 Linux 网关测试版，二进制名为 `meowx-core`。支持 Linux amd64 和 arm64，要求 glibc 2.28 或更新、libstdc++、libgcc_s 和内核的 nftables TProxy 支持。OpenWrt 原生 musl 系统需要另行构建。

## 先校验，再决定是否切换

先用 `uname -m` 确定架构。x86_64 对应 amd64，aarch64 对应 arm64。把压缩包解到网关的独立目录，保留原有的 YAML、规则库、systemd 单元和 meowx-nft.sh。下列命令在解压后的目录执行。示例值需要与现有服务的实际路径一致。

```sh
export MEOWX_UNIT=meowx-core.service
export MEOWX_BIN=/usr/local/bin/meowx-core
export MEOWX_HOME=/etc/meowx
export MEOWX_CONFIG="$MEOWX_HOME/config.yaml"
./gateway.sh check
```

`check` 核对 SHA-256、架构和配置，等效预检为 `./meowx-core -t -d "$MEOWX_HOME" -f "$MEOWX_CONFIG"`。可在原服务运行时执行。它不会抢占端口、启动服务或修改防火墙。预检无法判断实时路由、权限、代理节点状态和上游可达性。检查现有单元的 ExecStart、ExecStartPre、ExecStopPost 和 EnvironmentFile，确认使用的参数已支持。启用独立监听需要 CAP_NET_ADMIN 和透明套接字权限，回复源端口 443 等低端口还可能需要 CAP_NET_BIND_SERVICE。

现有 systemd 单元直接执行该路径时，可在有可用的本机控制台或备用管理连接的维护窗口，以 root 执行一次替换。切换会重启原服务，现有连接可能中断，原单元里的网络脚本会按原顺序执行。

```sh
./gateway.sh replace
```

工具先执行预检，再检查 MainPID 是否直接运行指定文件。它在同一文件系统中保存原程序为 `$MEOWX_BIN.before-rust`，用原子重命名替换可执行文件，重启服务并检查 PID 是否稳定。旧备份存在时拒绝覆盖。未通过启动检查时自动恢复原程序并尝试重启。切换成功后仍需验证实际 DNS 和 LAN 下载。如果转发异常，使用相同环境变量手动回退。

```sh
./gateway.sh rollback
```

该工具适用于支持硬链接的本地文件系统和 systemd 直接管理的程序。容器、软链接、包装进程和特殊安全标签请沿用原部署方式。程序依赖文件 capabilities 时应安装 getcap 和 setcap。脚本只备份可执行文件，配置和原服务单元由原部署管理。包内 `meowx-core.service` 供新装参考，没有包含任何假定的 nft 脚本参数。包内 `config.example.yaml` 是直连测试配置，实际代理继续用现有配置。

## 核心接口

| 现有配置或操作 | 网关行为 |
| --- | --- |
| `tproxy-port: 9888` | 监听 IPv4 TCP 和 UDP，支持 nftables 的 `tproxy ip to :9888`。逐包读取 UDP 原目标，并用它作为回复源地址。规则可用 `IN-TYPE,TProxy` 和 `IN-PORT`。 |
| `routing-mark: 666` | 代理、直连、DNS、DoH、规则提供者下载等使用 SO_MARK。十进制 666 等于 0x29a。开启 TProxy 且未填写时默认 666。标记失败会返回错误。 |
| `dns.listen: 127.0.0.1:1054` | 供同机 AdGuard Home 用作 TCP 和 UDP 上游。保持 AdGuard Home 监听 53，保留现有防火墙的 DNS 排除规则。 |
| `dns.listen: 0.0.0.0:1053` | 适用于由原网关把 DNS 转入 1053 的部署。只允许可信网段访问。以上两种布局按原配置选一种。 |
| `external-controller: 0.0.0.0:9090` | 外部访问使用 `secret` 或 `CLASH_OVERRIDE_SECRET` 设置令牌。未配置令牌时仅回环客户端可用。外部 API 是明文 HTTP，建议限制在管理网，跨网访问使用有 TLS 的受控入口。 |
| `mixed-port`、`port`、`socks-port` | 支持混合、独立 HTTP 和 SOCKS5 入口，沿用 allow-lan 及认证配置。 |
| `-d`、`-f`、`-t`、`-v` | 工作目录、配置路径、预检、版本。支持 CLASH_HOME_DIR、CLASH_CONFIG_FILE、CLASH_OVERRIDE_EXTERNAL_CONTROLLER。 |
| SIGHUP 或 `PUT /configs` | 重新载入启动时的文件。配置校验失败保留上次有效配置。修改透明端口、DNS 监听、独立监听、控制器地址、令牌或标记时重启。 |

原有 nftables 仍负责 LAN 与本机接管、排除出站标记及防火墙访问范围。策略路由需将接管标记导入本地路由表。出站豁免标记和接管标记应各自匹配原脚本。网关不添加或清空路由、nftables 或 iptables 规则。若系统 DNS 指到 AdGuard Home，请给 Rust 配置可独立访问的 IP 类型 default-nameserver，避免引导查询再回到 AdGuard Home。

## 验收

```sh
systemctl is-active "$MEOWX_UNIT"
ss -lntup | grep -E ':(9888|1053|1054|9090)\b'
ip rule show
nft list ruleset | grep -Ei 'tproxy|mark|1053|1054'
dig @127.0.0.1 -p 1054 example.org A
dig @127.0.0.1 -p 1054 example.org A +tcp
dig @127.0.0.1 -p 53 example.org A
```

独立 1053 布局请将查询端口改成 1053。再从 LAN 设备和网关本机分别访问一个已知的直连目标和代理目标，核对规则命中与原脚本计数器。请勿将令牌、订阅链接、完整节点信息写入问题报告。

## 控制接口与兼容边界

已支持 Bearer 认证，WebSocket 可用 token 查询参数。常用接口包括 GET /version、/configs、/proxies、/proxies/{name}、/proxies/{name}/delay、/group、/rules、/providers/proxies、/providers/rules、/connections、/traffic、/memory、/dns/query，以及 PUT /proxies/{name}、PATCH /configs、PUT /configs、更新提供者、关闭连接和清理 DNS / Fake-IP 缓存。提供 /traffic、/memory、/connections、/logs 的 WebSocket 流。PUT /configs 限定原文件，禁止通过控制面指定任意路径。

本版覆盖截图里的 IPv4 TProxy 和常用控制接口。IPv6 TProxy、redir-port、桌面 TUN 同时接管、内置静态面板 /ui、其他旧核心专用命令和完整 Mihomo API 均不在本次验收范围。原始 meowx-nft.sh、网关 YAML 和 systemd 单元未提供。测试基于相同端口及标记的隔离网络模型，实机路径、规则顺序和订阅语法仍以现场预检和验收为准。

## 源码构建

在 Rust 源码根目录执行 `cargo build --release --locked --features gateway --bin meowx-core`。同目录的源码包配套提供 Rust 代码、Cargo.lock、网关部署文件和 tests/gateway 测试。保留随包许可证。
