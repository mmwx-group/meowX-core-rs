# Chromium 网络栈移植说明

本 crate 是 Chromium 客户端网络栈的 Rust 移植，给 `type: naive` 出站用，今后别的协议也复用。

| 项 | 值 |
|---|---|
| 翻译基线 | [MetaCubeX/naiveproxy-go](https://github.com/MetaCubeX/naiveproxy-go) 提交 `e610e4928f72da59ab49c95fa8ff5adf03e3e6b4` 的 `internal/` |
| 上游版本 | [NaiveProxy v154.0.8037.49-5](https://github.com/klzgrad/naiveproxy/tree/d04efe1ea4477c2db24a7d0e2f068b3bee931e45)（Chromium 154.0.8037.49） |
| 存疑时以谁为准 | 同版本的 C++ 源码（`src/net`、`src/base`、`src/url`、`src/net/third_party/quiche`），差异记在本文件「与 Go 基线的差异」 |
| 许可证 | 本目录按 BSD-3-Clause（`LICENSE`、`licenses/`），每个文件头保留上游的版权声明与路径 |

Go 基线是把 C++ 逐文件翻成 Go，本 crate 再把 Go 逐文件翻成 Rust：`internal/a/b/foo_bar.go` ↔ `src/internal/a/b/foo_bar.rs`，
测试 `foo_test.go` ↔ `foo_test.rs`。读代码时三边可以对着看。

## 范围

- 已有：走 HTTPS 的 naive（TLS 之上 HTTP/2 CONNECT，带 HTTP/1.1 CONNECT 回退）与明文 `http`；
  TLS 是 BoringSSL 的移植（`internal/boringssl`、`internal/net/ssl`，说明见 `PORTING-boringssl.md`），
  证书由 Chromium 的校验器与 Chrome 根证书库判断（`internal/net/cert`，说明见 `PORTING_CERT.md`）。
- 已有：走 QUIC 的 naive（HTTP/3 CONNECT；`internal/quiche/quic`、`internal/net/http3`、`internal/net/quic`、
  `net/http/quic_proxy_client_socket`，说明见 `src/internal/quiche/quic/PORTING.md`）。
- brotli / zstd / zlib 解码用现成 crate（`brotli-decompressor`、`ruzstd`、`flate2`），不翻译 `internal/{brotli,zstd,zlib}`。

## 编译开关

`Cargo.toml` 的 `p_*` 特性是移植期间留下的：各模块能单独编译，互不拖累。默认全开（`p_all`），平时用不着管。现有的开关：

| 特性 | 目录 | 说明 |
|---|---|---|
| `p_base_util` `p_base_task` | `base`、`modp_b64` | 工具函数 / 任务队列与定时器 |
| `p_url` | `url` | |
| `p_quiche_common` | `quiche/common` | `quiche_hostname_utils` 另需 `p_url` |
| `p_h2_decoder` `p_hpack` `p_h2` | `quiche/http2` 及其子目录 | `chromium_framer_test` 另需 `p_net_spdy` |
| `p_net_base` `p_net_io` | `net/base` | `p_net_io` 是 `io_buffer`、`stream_socket_io`；它依赖 `p_net_base` |
| `p_net_ssl` | `net/ssl` | 含握手实现，依赖 `p_bssl_ssl`、`p_net_cert`；原来的 `p_net_ssl_impl` 并进了这里 |
| `p_bssl_*` | `boringssl/{crypto,ssl}` | `p_bssl_all` 是全部，见 `PORTING-boringssl.md` |
| `p_pki*` `p_net_cert` | `boringssl/pki`、`net/cert` | `p_cert_all` 是全部，见 `PORTING_CERT.md` |
| `p_net_spdy` `p_net_filter` | 同名目录 | |
| `p_net_http_util` | `net/http/httputil` | |
| `p_net_serverprops` | `net/http/serverproperties` | 2026-12-22 从 `p_net` 拆出 |
| `p_net_socket` | `net/socket` | 2026-12-22 从 `p_net` 拆出 |
| `p_net_http_core` | `net/http` 的头、认证、HTTP/1 流解析 | 2026-12-22 从 `p_net` 拆出 |
| `p_net_http2` | `net/http2` | 2026-12-22 从 `p_net` 拆出 |
| `p_quic_*` `p_qpack` `p_h3*` `p_net_quic` `p_net_http3` | `quiche/quic`、`net/quic`、`net/http3`、`net/http/quic_proxy_client_socket` | `p_quic_all` 是全部 |
| `p_net` | `net/http` 其余文件（会话、代理连接任务、代理套接字） | |
| `p_embedder` | `components/embedder_support` | 2026-12-22 从 `p_naive` 拆出 |
| `p_naive_padding` | `net/tools/naive` 的填充帧与应用侧连接 | 不依赖会话与连接池；`internal/net/mod.rs` 里 `tools` 由它打开 |
| `p_naive` | `net/tools/naive` 其余文件，以及 crate 根的 `client.rs`、`transport.rs` | |

`src/internal/testutil/` 只在测试里编译：`on_sequence`、`await_rv`、`result_cell`、`settle`、`SSLClientSocket`、`headerblock`。

## 翻译约定（所有文件都照这个来）

### 文件与模块

- 一个 Go 包 = 一个目录模块。目录下的 `mod.rs` 对每个文件写 `mod foo; pub use foo::*;`，测试文件写 `#[cfg(test)] mod foo_test;`。
  同包的文件之间用 `use super::*;` 互相看见，跨包用完整路径，例如 `use crate::internal::quiche::http2::decoder::DecodeBuffer;`。
- Go 里按平台分的文件（`_linux.go`、`_windows.go`、`_other.go`）保留文件名，在 `mod.rs` 里用 `#[cfg(...)]` 选。
- 文件头三行：前两行照抄 Go 文件的版权与许可证行，第三行写
  `// Rust translation of <上游 C++ 路径> in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).`
  Go 文件里解释「为什么这样」的注释保留（英文原文），讲 Go 语言特性的注释换成对应的 Rust 说明或删掉。
- 需要拆文件时保留相同的文件名前缀。Rust 这边新增而 Go 没有的文件，在文件头写明原因，并登记到下面的对应表备注里。

### 名字

- 类型名照抄 Go（`HttpHeaderBlock`、`IOBuffer`、`SpdySessionKey`…）；Go 的未导出类型首字母改大写（`taskQueueImpl` → `TaskQueueImpl`）。
- 函数、方法、字段、局部变量：Go 的 `FooBar` / `fooBar` → `foo_bar`。构造函数 `NewFoo` → `Foo::new`（包级的 `New` → `类型::new`）。
- 常量：`maxFrameChunkSize` / `DefaultHeaderTableSize` → `MAX_FRAME_CHUNK_SIZE` / `DEFAULT_HEADER_TABLE_SIZE`；
  网络错误码照抄：`ERR_IO_PENDING`。
- 可见性：Go 导出的（大写开头）→ `pub`；未导出的 → `pub(super)`（包内可见），字段同理。
- Go 的成组 typed const：取值封闭的 → `enum`，变体名照抄 Go（`DecodeStatus::DecodeDone`），线上有数值的写明判别值并提供
  `from_u8` 之类的转换；取值开放的（会收到未知值的帧类型、设置项、错误码）→ newtype + 关联常量
  （`pub struct FrameType(pub u8); impl FrameType { pub const DATA: FrameType = FrameType(0); }`）。
- 分支顺序、提前返回、错误处理的先后、数值宽度与取整方式照原样，不合并、不重排、不「顺手优化」。
  整数溢出语义要对上：Go 的无符号回绕用 `wrapping_*`，`int` 按 64 位对待（`isize`/`i64`），C++ 里是 `int`/`int32_t` 的照 `i32`。

### 字节与字符串

- Go 的 `string` 在这套代码里常常装的是任意字节（HTTP 头值、HPACK 字符串）。**凡是来自网络、不保证 UTF-8 的**，Rust 用
  `Vec<u8>` / `&[u8]`；确定是 ASCII / UTF-8 的配置项、常量才用 `String` / `&str`。
  `common::Header` / `HttpHeaderBlock` 的键值一律是字节串。
- 同步代码里的 `[]byte` 参数 → `&[u8]` / `&mut [u8]` / `Vec<u8>`。

### 错误码与返回值（网络层）

- `NetError` 就是 `i32`（`pub type NetError = i32;`），常量 `OK = 0`、`ERR_IO_PENDING = -1`…，同 Chromium。
- Go 的 `(n int, err error)` 这类 I/O 返回值，Rust 一律用 Chromium 原本的单个 `i32`：`>= 0` 是字节数（读到 `0` 是 EOF），
  `< 0` 是 `NetError`。宿主的 I/O 错误在宿主边界（`net/base/stream_socket_io.rs`）用 `map_system_error` 折成 `NetError`，
  所以 Go 里「同一次返回既有字节又有错误」的分支在 Rust 里不会出现，按 C++ 的写法处理。
- 完成回调：`CompletionOnceCallback = Box<dyn FnOnce(i32)>`；无参的 `OnceClosure = Box<dyn FnOnce()>`，
  可重复的 `RepeatingClosure = Rc<dyn Fn()>`（定义在 `internal/base`）。
- 只有返回 `ERR_IO_PENDING` 才留下回调，同步结果由调用方的状态机当场接着走（同 Chromium）。
- 非 I/O 的 `(T, error)` / `(T, bool)` 按自然的 `Result<T, NetError>` / `Option<T>`。

### 对象模型（有状态、带回调的那一半）

Chromium 的网络对象全活在一条序列上，互相持有指针、互相回调。Rust 这边：

- 这类对象放在 `Rc<T>` 里，**字段各自用 `Cell` / `RefCell`**，方法收 `&self`（要把自己交给回调时收 `self: &Rc<Self>`）。
  不要把整个对象包进一个 `RefCell`——回调重入时会二次借用。
- **任何 `RefCell` 借用都不得跨越可能跑到外部代码的调用**（回调、delegate / visitor 的方法、别的对象上可能回调回来的方法）。
  先把要用的值拿出来（`take()` / `clone()` / 复制），放掉借用，再调用。
- 所有权照 C++：`unique_ptr` / 成员对象 → 持有 `Rc`（或直接内嵌）；裸指针回指、delegate、`WeakPtr` → `Weak`。
  给回调捕获的自身引用一律是 `Weak`（等价于 `weak_factory_.GetWeakPtr()`），回调里 `upgrade()` 失败就直接返回。
- delegate / visitor 接口 → trait，方法收 `&self`。
- 这些对象都是 `!Send`，只在所属客户端的网络序列上碰。跨线程只有两处：宿主 I/O 就绪的唤醒，以及应用侧的连接对象
  （`net/tools/naive/client_socket.rs`），都经 `internal/base` 的任务队列回到序列上。

### 纯编解码的那一半（`quiche/http2`、`quiche/common`、`url`、`base` 的字符串工具）

- 普通的 Rust 结构体，方法收 `&mut self`，不用 `Rc` / `RefCell`。
- Go / C++ 里「解码器存着一个 listener 指针」的地方，Rust 改成**调用时把 listener 作为 `&mut dyn Trait` 参数传进去**；
  一个对象既拥有解码器又是它的 listener 时，把状态拆成两个字段分别借用（`let Self { decoder, state } = self;`）。
  函数名与调用顺序不变。

### 缓冲区

- `internal/net/base/io_buffer.rs` 的 `IOBuffer` 相当于 Go 的 `[]byte` 切片：共享底层存储的一段视图，可 `clone()`、可再切
  （`slice(a..b)`），`with(|&[u8]|)` / `with_mut(|&mut [u8]|)` 访问。异步读写接口传它；同步代码传 `&[u8]`。

### 任务队列与时间

- 一个客户端一条网络序列：`base::SingleThreadTaskExecutor` 的 `run()` 是一个 `!Send` 的 future，跑在专门的网络线程上
  （当前线程的 tokio 运行时），各客户端各占一个本地任务。
- `SingleThreadTaskRunner::post_task` / `post_delayed_task` / `post_cancelable_delayed_task` 只在序列上调用。
  宿主的 future（读写就绪、拨号、握手）经 `single_thread_task_runner_io.rs` 的接口挂到序列上，完成时以任务的形式回到队列。
- 时间：`base::TimeTicks`（微秒精度的单调时钟）与 `base::TimeDelta`，不直接用 `std::time::Instant`，测试可换时钟。

### 测试

- Go 的单测逐个翻过来，测试名照 Go（`TestFooBar` → `fn test_foo_bar`）。
- 「参考测试」（`reference.Comparison`：按固定操作序列算输出的 SHA-256，与上游 C++ 的结果比）也翻：操作序列照搬，
  摘要用 Go 测试里的同一个期望值。
- 依赖外部进程的（Caddy、Python 对端、原版 naive 可执行文件）不翻，记在对应表备注里。

## 与 Go 基线的差异

已完成模块的有意差异。只影响写法、不影响行为的（切片换 `Vec`、多返回值换 `Option`）不逐条列。

### 运行模型与宿主边界

| 位置 | Go | Rust | 原因 |
|---|---|---|---|
| `base/message_pump_io.rs` | 协程上阻塞等条件变量 | 当前线程运行时上的异步循环；每 32 轮或 tokio 协作预算用完时让出一次 | 宿主 future 在泵里轮询会耗尽协作预算，不让出会空转不前进 |
| `net/base/stream_socket_io.rs` | 每个阻塞读写开一个协程，结果投回序列 | 直接轮询宿主的 `AsyncRead` / `AsyncWrite`，未就绪才登记唤醒 | 省掉线程切换；写仍是「整块写完并 flush 才完成」，与 `net.Conn.Write` 一致 |
| 同上，`close_host` | 在别的协程上 `Close`，完成后回投 | 当场丢弃连接，再回投完成 | Rust 里丢弃不阻塞 |
| 各处 `context.Context` | 主机操作随 context 取消 | 没有 context；丢掉 `spawn_host` 返回的句柄即取消 | |
| `net/socket/ssl_connect_job.rs` | 直接用 `ssl.ClientContext`、`ssl.ClientSocket` | 经 `ConnectContext` / `ConnectSocket` 两个小接口（`net/ssl/ssl_connect_context.rs`），真实实现是 `NativeClientContext` / `SslClientSocketImpl` | 连接任务的测试要换上替身；`HostTls`、`ClientContext`、`Conn`、`native_host_tls` 只在测试里编译 |

### 编解码层

| 位置 | 差异 |
|---|---|
| `quiche/http2/http2_frame_decoder_adapter.rs`、`decoder/`、`hpack/` | 解码器不存 listener / visitor，每次调用时传入；出错后「换成空 listener」改成一个标志位 |
| `quiche/http2/hpack/hpack_header_table.rs` | 动态索引存条目的插入序号，代替条目指针；「指针相等才删」改成比序号 |
| `quiche/http2/hpack/hpack_encoder.rs` | `ProgressiveEncoder::next` 多收一个编码器参数（Go 里存指针） |
| `quiche/http2/decoder/go_math_rand.rs` | Rust 新增、只在测试里编译：Go `math/rand` 的逐位移植，参考测试按固定种子生成操作序列要用 |
| `quiche/common/structured_headers.rs` | `Item` 是封闭枚举，Go 是 `any` |
| `net/base/gurl_test.rs` 的 `TestURLReference`、各参考测试里对外部 C++ 程序的调用 | 不翻：Go 里没设环境变量时也跳过 |

### 会话、连接池与 naive 层

| 位置 | 差异 |
|---|---|
| 全局 | Go 用 context 取消的地方，Rust 一律是「丢掉句柄 / 调 `cancel_request` 即取消」；Go 的 `JobValues`、`WaitGroup`、读写截止时间没有对应物 |
| `net/base/stream_socket_io.rs` `HostIo` | 宿主连接要求 `Send`；TLS 收到 `close_notify` 就算「已关闭」。Go / C++ 只看 TCP 是否还活着，对端只发 `close_notify`、不断 TCP 时会把连接当空闲的再用，Rust 会重连。正常服务端随后就断 TCP，两边一致 |
| `net/spdy/buffered_spdy_framer.rs` | 方法收 `&self`，visitor 每次调用时传入 |
| `net/http/http_auth*` | 407 带 `realm=` 一律得到 `ERR_PROXY_AUTH_UNSUPPORTED`，与上游用 ICU 空实现的构建一致；委托看到的是清洗前的 407 头 |
| `net/http2/spdy_proxy_client_socket.rs` | Go 的 `ErrResponseComplete`（上传停了、响应还能读完）用错误码偏移 `RESPONSE_COMPLETE_OFFSET` 表示，判断用 `response_complete(rv)`；只出现在写的结果里 |
| `net/http2/spdy_session*.rs` | 宿主错误都已是 `NetError`，按 C++ 的路径先排 GOAWAY 再关（Go 遇到非 `NetError` 时不发）；`SessionPool` 丢弃前要先 `close_all_sessions()` |
| `net/http2/spdy_stream.rs` | 代理套接字与流拆成两个对象，互相用 `Weak`；丢掉 `release_stream()` 的返回值即断开 |
| `net/http` 快速打开 | 失败只留原因的错误码，不带外层说明 |
| `net/socket/` | 连接池的关闭必须在网络序列上调用；空组的移除时机、ECH 重试条件与 Go 一致（与 C++ 略有不同，见 Go 文件内注释） |
| `net/filter/` | 解码器用现成 crate，对合法输入逐字节一致（692 组、57409 步与 Go 的摘要相同）。只对损坏的输入有差别：个别情况下报错位置或已消费字节数不同，zstd 的超大窗口检查没有翻译 |
| `net/tools/naive/naive_connection.rs` | 拉 / 推两个方向用循环代替递归；每条连接一个下行读缓冲；填充帧在缓冲里原地解 |
| `net/tools/naive/naive_proxy.rs` | 拨号请求排队等 Accept，代替 Go 的 channel；取消经 oneshot |
| `client.rs`、`transport.rs` | 所有客户端共用一条网络线程，各有自己的任务队列；对外给 `TunnelStream`（`AsyncRead` + `AsyncWrite`），代替 `net.Conn`；超时以秒为单位；UDP 拨号另走 `Host::datagram`，只有 `Protocol::Quic` 需要 |
| `net/cert/cert_verifier.rs`、`caching_cert_verifier.rs` | 多了内核要的两样，Chromium 没有：`with_additional_roots`（Chrome 根证书库之外再信任整份配置里的 `tls.custom-certificates`）、`leaf_only`（证书指纹固定 / 跳过校验，只看叶证书，握手签名照验） |
| `client.rs` `Config::trust`、`Config::ech` | 代替 Go 的 `RootCAs`、`ResolveECH`；设了 `ech` 时同 Go，必须协商出 ECH |

### 没有翻译的测试

| 测试 | 原因 |
|---|---|
| `net/http2/tls_interop_test` 的真实 TLS 与 Python hyper-h2 对端 | 依赖外部进程，改成内存管道加回显对端 |
| 各参考测试里对外部 C++ 程序的调用 | Go 里没设环境变量时也跳过；期望摘要照用 |
| `net/tools/naive` 的三个参考测试对外部 C++ 程序的调用 | 改成与 Go 基线输出的 SHA-256 比对，五组输入（约 2.9 万个）全部一致；User-Agent 随内核变化的 6 个用例改为逐字比对 |
| `net/tools/naive` 的 `TestPreambleEmptyRead`、`TestRelayReadBudgetAndDeadline` 的截止时间部分、`TestRelayShortWriteCompletion` 返回 -1 的一项 | Rust 里没有对应情形：一次读只有一个返回值，没有截止时间，-1 是 `ERR_IO_PENDING` |
| 两个模糊测试的随机部分 | 只跑种子用例；随机填充帧与随机 HTML 另有测试覆盖 |

## 与参考客户端的明文层对照

2026-12-22，本机。服务端是源码编的 mihomo Alpha `d46a8e8b` 的 naive 入站，参考客户端是同一份 mihomo 的 naive 出站
（依赖的就是基线提交）。两端各自全新启动，经同一个解开 TLS 的抓帧器跑同一串操作：67 条隧道，含 HTTP、HTTPS、并发与 16 MiB / 96 MiB 下载。

| 项 | 参考客户端 | 本 crate |
|---|---|---|
| SETTINGS（值与顺序） | `1=65536 2=0 4=67108864 6=262144` | 相同 |
| 连接窗口 | `WINDOW_UPDATE 0 +134152193` | 相同 |
| 预热请求 | 流 1 `GET /`，权重 256、独占，17 个头，随后 SETTINGS ACK | 头的内容与顺序逐行相同 |
| CONNECT | 权重 147、独占、依赖前一条打开的流；`:method :authority padding padding-type-request proxy-authorization` | 相同 |
| 预热次数 / 隧道数 | 67 / 67 | 67 / 67 |
| `padding` 请求头长度 | 16–31，均值 23.0 | 16–32，均值 23.7 |
| 小包填充（净荷 < 100） | 填充 172–252，均值 216 | 173–254，均值 215 |
| 中等包填充（100–400） | 2–252，均值 121 | 4–253，均值 124 |
| 下行前 8 帧后停止填充 | 是 | 是 |
| 大流量窗口更新 | 流 +33.55 M，连接 +67.11 M | 相同（尾数随读到的字节数变） |
| HTTP/1.1 回退 | `CONNECT preamble:0` 预热，之后 `fastopen: 1`；头的顺序见抓包 | 相同，12 条隧道各 12 次预热 |

看得到的差别只有时序：服务端先关流时，参考客户端约一半的流会赶在读到 `RST_STREAM NO_ERROR` 之前再发
`DATA END_STREAM` 与 `RST_STREAM CANCEL`，本 crate 约一成。两边的帧序列种类相同，原因是 Go 的读写隔着协程，
Rust 在一次读里就处理完了后到的 RST。

## 换上移植版 TLS 之后的端到端结果

2026-12-22，本机，服务端与参考客户端同上一节。

**互通**：HTTPS、HTTP/1.1 回退、无 TLS、socks5 前置、自定义 SNI、`ca`、整份配置的 `tls.custom-certificates`、指纹固定、跳过校验、ECH 都通；
96 MiB 下载与 64 MiB 上传校验和一致，120 条并发隧道全部成功，UDP over TCP v1 / v2、服务端重启与冻结后恢复正常。

**该失败的都失败**：伪造的 CA、主机名不符、不受信任的证书、指纹不符报「服务端证书不可信」；密码错误单独报出；
下行记录被翻转一个比特后连接立即断开，已交付的 196596 字节是原文件的前缀，被改的数据没有交付。

**ECH**（参考客户端结果相同）：配置过期而服务端下发新配置时自动换新重连；服务端不下发、外层证书不覆盖 `public_name`、服务端不支持 ECH 时都拒绝连接。

**票据恢复**：服务端断开后重连走恢复握手，内核测试 `tunnels_over_the_ported_tls` 有断言。已知服务端支持 HTTP/2 时，
重连常会多开一条没有请求的备用连接：断开 6 次，参考客户端 6 次都是两条，本 crate 5 次两条、1 次一条。
会话缓存在客户端对象里，换网络会丢弃客户端，之后第一次是完整握手。

**记录切分**（同一串操作：下载、15 次 HTTPS、两次 8 MiB 上传）：

| 项 | 参考客户端 | 本 crate |
|---|---|---|
| 上传每 64 KiB | 4 条 16401 字节，再 1 条 62 字节 | 相同 |
| 满记录数 / 上传段明文字节 | 1017 / 16791290 | 1024 / 16791504 |
| 开头的记录 | 53、87、474、26 | 相同，之后是随机填充 |
| ClientHello 首包 | 1913–2161，间隔 32（GREASE ECH 的随机长度） | 相同 |

满记录数随时序略有浮动（取决于本机应用侧每次读到多少）：后来几次复测是 1016–1023 对 989–1009，开头的序列与总字节数仍一致。

### 性能

M4 Pro，本机回环，X25519MLKEM768 + AES-128-GCM，客户端进程的用户态 CPU，15 轮交错取中位数。`chrome_tls` 是主线 929a581 的版本
（上传已改成原地加密）。

| 项 | 移植版 | `chrome_tls` | BoringSSL（C） |
|---|---|---|---|
| 完整握手，µs | 334 | 191 | 140 |
| 票据恢复，µs | 135 | 没有这个功能 | 74 |
| 下载，ms/GiB | 193 | 187 | 170 |
| 上传，ms/GiB | 174 | 197（两档：约 168 或 200） | 133 |

收发再与 `chrome_tls` 成对比较（同一轮里相邻各跑 384 MiB，40 轮，次序交替，取比值的中位数）：

| 移植版 ÷ `chrome_tls` | 下载 | 上传 |
|---|---|---|
| 总周期（含内核态） | 1.001 | 1.000 |
| 用户态时间 | 1.042 | 1.035 |
| 内核态时间 | 0.934 | 0.998 |

AEAD 单列（16 KiB 一条，ms/GiB）：加密 133、解密 144，与直接调 `ring` 相同；约占下载用户态的四分之三，上传也是。
余下的主要是一次 16 KiB 拷贝：`ring` 只能原地加解密，BoringSSL 能边拷边算，差距就在这里。

为了追平 `chrome_tls` 做过的事（差异记在 `PORTING-boringssl.md`）：记录缓冲与 BIO 缓冲复用且不清零；封好的记录整块交给 BIO，
不再拷进环形缓冲；大记录的正文直接读进记录缓冲；读写能立即完成时不分配回调。

所有 naive 客户端共用一条网络线程。手机上没有实测。

## QUIC 的端到端结果

2026-12-22，本机，服务端是同一个 mihomo 的 naive 入站（`network: [tcp, udp]`），参考客户端是同一份 mihomo 的 `protocol: quic`。

**互通**（21 个用例）：直连、socks5 前置（UDP）、自定义 SNI、`ca`、整份配置的 `tls.custom-certificates`、指纹固定、跳过校验、ECH 都通；
线路上有 1% 的包被翻转比特、3% 丢包加 3% 乱序时下载内容仍正确。96 MiB 下载与 64 MiB 上传校验和一致，120 条并发隧道全部成功，
UDP over TCP v1 / v2、服务端重启与冻结后恢复正常。

**该失败的都失败**：不受信任的证书、伪造的 CA、主机名不符、指纹不符、ECH 过期 / 外层证书不符 / 服务端不支持 ECH、密码错误、前置节点不支持 UDP。

**失败说得出原因**：Chromium 的 QUIC 握手失败一律是 `ERR_QUIC_PROTOCOL_ERROR`，HTTPS 一头则汇成 `ERR_PROXY_CONNECTION_FAILED` 与
`ERR_PROXY_CERTIFICATE_INVALID`；Go 把真正的原因包在 `error` 链里。这里返回的错误码仍照 Chromium（重试等逻辑只看它），原因另走一路：
`socket::ConnectFailure`（出错那一层的错误码 + TLS / QUIC 的原文）由连接任务记在 `ConnectState` 上，经套接字池、句柄到 `DialError::failure`。
内核据此分开提示：域名不符、过期、签发者不可信、指纹不符、ECH 没被接受、TLS 握手出错、QUIC 没有回应、连接被拒绝；其余带上 QUIC 的原文。
20 种失败与参考客户端逐条对过，没有一种说得比它含糊。

**吞吐**，MiB/s，中位数。有丢包的线路两个客户端同时跑；不丢包时瓶颈是 CPU，轮流单独跑：

| 线路 | 下载：参考 / 本 crate | 上传：参考 / 本 crate |
|---|---|---|
| 本机回环 | 110 / 118 | 160 / 160 |
| 往返 30 ms，不丢包 | 171 / 172 | 19.0 / 20.1（同时跑） |
| 往返 60 ms，丢 0.5% | 0.43 / 0.45 | 0.69 / 0.73 |
| 往返 20 ms，丢 1% | 0.98 / 0.97 | 1.33 / 1.54 |
| 往返 4 ms，丢 1% | 4.28 / 4.38 | 5.99 / 6.25 |
| 往返 2 ms，丢 3%、乱序 3% | 2.69 / 2.66 | 5.11 / 5.36 |

回环上每传 1 GiB 的 CPU 时间：下载 13.7 秒 / 7.1 秒，上传 7.3 秒 / 5.4 秒。四个客户端（两种各两个）直连、同时把
同一个服务端跑满时，每个都在 56～59 MiB/s，不分高下。量的时候别让几个客户端共用一个线路模拟进程：它会先跑满，参考客户端那边显得快 4%～10%，
各走各的模拟进程就没有这个差距。

**定时器精度**：tokio 的定时器按毫秒向上取整，Windows 上还受 15.6 ms 的系统节拍限制，而 QUIC 的确认最短只等往返时间的四分之一。用它时
最后一行的下载只有 2.31，比参考慢 14%～16%。50 ms 以内的等待改用系统的高精度定时器（`base/high_resolution_timer.rs`：Linux / 安卓 timerfd，
苹果 kqueue，Windows 高精度可等待定时器），睡着等、不自旋；建不出来时仍由 tokio 的定时器兜底。三个系统上都实际跑过它的测试（安卓是模拟器）；
Windows 的这种定时器按 0.5 ms 一格到期，等 0.5 ms 实际约 1 ms。吞吐只在 macOS 上量过。

## 文件对应表

路径规则：`internal/<目录>/<名字>.go` ↔ `src/internal/<目录>/<名字>.rs`，下表按目录列出名字（`*` 是测试）。

| 目录 | 文件数 | 行数 Go → Rust | 文件 |
|---|---|---|---|
| `base` | 53 | 3160 → 4865 | `base64` `base64_test`* `circular_deque` `circular_deque_test`* `delayed_task_handle` `escape` `icu_utf` `join_string_internal` `lru_cache_internal` `lru_cache_internal_test`* `message_pump_io` `rand_util` `rand_util_io` `rand_util_test`* `sequence_manager_impl` `sequence_manager_impl_test`* `single_thread_task_executor` `single_thread_task_runner_io` `strcat` `strcat_test`* `string_number_conversions` `string_number_conversions_internal` `string_number_conversions_test`* `string_split` `string_split_internal` `string_split_test`* `string_tokenizer` `string_util` `task_order` `task_queue_impl` `task_queue_selector` `task_runner` `task_runner_test`* `tasks` `thread_controller_with_message_pump_impl` `time` `time_test`* `time_ticks_linux` `time_ticks_other` `time_ticks_windows` `time_ticks_windows_test`* `timer` `timer_test`* `token` `trim_string_internal` `utf_string_conversion_utils` `utf_string_conversions` `utf_string_conversions_test`* `version` `version_test`* `work_deduplicator` `work_deduplicator_test`* `work_queue` |
| `base/version_info` | 3 | 49 → 67 | `version_info` `version_info_values` `version_info_with_user_agent` |
| `components/embedder_support` | 4 | 386 → 528 | `uname_linux` `uname_other` `user_agent_utils` `user_agent_utils_test`* |
| `modp_b64` | 2 | 58 → 64 | `modp_b64` `modp_b64_data` |
| `net/base` | 34 | 2881 → 3576 | `auth` `auth_test`* `ech_mode` `gurl_test`* `host_port_pair` `io_buffer` `io_buffer_test`* `ip_address` `ip_address_test`* `load_states` `lookup_string_in_fixed_set` `net_error_list` `net_errors` `net_errors_errno` `net_errors_errno_test`* `net_errors_native` `net_errors_other` `net_errors_posix` `net_errors_system` `net_errors_win` `net_string_util_icu_alternatives_dummy` `network_anonymization_key` `priority_queue` `priority_queue_test`* `proxy_chain` `proxy_chain_test`* `proxy_server` `proxy_string_util` `registry_controlled_domain` `registry_controlled_domain_test`* `stream_socket_io` `url_util` `url_util_io` `url_util_test`* |
| `net/filter` | 7 | 829 → 2138 | `brotli_source_stream` `filter_source_stream` `filter_source_stream_test`* `gzip_header` `gzip_source_stream` `source_stream` `zstd_source_stream` |
| `net/http` | 51 | 7222 → 11115 | `client_socket_handle` `client_socket_pool_manager` `connect_fuzz_test`* `connect_job_params_factory` `connect_job_params_factory_test`* `fastopen` `http_auth` `http_auth_cache` `http_auth_cache_test`* `http_auth_challenge_tokenizer` `http_auth_controller` `http_auth_handler` `http_auth_handler_basic` `http_auth_handler_digest` `http_auth_handler_factory` `http_auth_handler_ntlm` `http_auth_handler_ntlm_portable` `http_auth_multi_round_parse` `http_auth_ntlm_mechanism` `http_auth_reference_test`* `http_auth_scheme` `http_auth_test`* `http_connection_info` `http_headers_test`* `http_network_session` `http_network_session_io` `http_proxy_client_socket` `http_proxy_connect_job` `http_proxy_connect_job_io` `http_proxy_connect_job_test`* `http_request_headers` `http_request_info` `http_response_headers` `http_response_info` `http_stream_parser` `http_stream_parser_test`* `http_util` `http_util_test`* `http_version` `proxy_client_socket` `proxy_client_socket_test`* `proxy_fastopen_test`* `quic_proxy_client_socket` `quic_proxy_client_socket_test`* `reference_test`* `session_pool_test`* `spdy_http_utils` `spdy_http_utils_test`* `spdy_proxy_client_socket` `stream_reference_test`* `structured_headers` |
| `net/http/httputil` | 1 | 65 → 89 | `http_util` |
| `net/http/serverproperties` | 3 | 328 → 506 | `broken_alternative_services` `http_server_properties` `http_server_properties_test`* |
| `net/http2` | 23 | 6374 → 8212 | `http_network_session` `http_server_properties_test`* `spdy_chromium_flow_test`* `spdy_flow_control_test`* `spdy_fragmentation_test`* `spdy_proxy_client_socket` `spdy_proxy_client_socket_io` `spdy_proxy_client_socket_io_test`* `spdy_proxy_client_socket_test`* `spdy_read_loop_test`* `spdy_session` `spdy_session_frames` `spdy_session_io` `spdy_session_key` `spdy_session_pool` `spdy_session_pool_test`* `spdy_session_request` `spdy_session_test`* `spdy_stream` `spdy_stream_test`* `spdy_write_queue` `spdy_write_queue_test`* `tls_interop_test`* |
| `net/http3` | 19 | 5734 → 5846 | `http3_interop_test`* `quic_chromium_client_session` `quic_chromium_client_session_io` `quic_chromium_client_session_stream_request` `quic_chromium_client_stream` `quic_chromium_client_stream_io` `quic_chromium_client_stream_io_test`* `quic_chromium_client_stream_test`* `quic_clock_skew_detector` `quic_session_attempt` `quic_session_attempt_test`* `quic_session_pool` `quic_session_pool_crypto` `quic_session_pool_crypto_test`* `quic_session_pool_direct_job` `quic_session_pool_io` `quic_session_pool_job` `quic_session_pool_test`* `quic_stream_flow_test`* |
| `net/quic` | 2 | 40 → 39 | `quic_session_alias_key` `quic_session_key` |
| `net/socket` | 20 | 3393 → 5123 | `client_socket_handle` `client_socket_handle_test`* `client_socket_pool` `client_socket_pool_manager` `client_socket_pool_manager_impl` `client_socket_pool_manager_impl_test`* `connect_job` `connect_job_io` `connect_job_test`* `socket_pool_additional_capacity` `ssl_connect_job` `ssl_connect_job_retry_test`* `ssl_connect_job_test`* `tcp_connect_job` `tcp_connect_job_connector` `transport_client_socket_pool` `transport_client_socket_pool_group` `transport_client_socket_pool_idle` `transport_client_socket_pool_io` `transport_client_socket_pool_test`* |
| `net/spdy` | 13 | 1151 → 1769 | `alps_decoder` `buffered_spdy_framer` `header_coalescer` `http2_priority_dependencies` `protocol_test`* `quic_http_utils` `request_priority` `session` `spdy_buffer` `spdy_buffer_producer` `spdy_buffer_test`* `spdy_http_utils` `spdy_read_queue` |
| `net/ssl` | 10 | 1465 → 786 | `next_proto` `ssl_cipher_suite_names` `ssl_client_context` `ssl_client_socket` `ssl_client_socket_impl_io` `ssl_client_socket_impl_test`* `ssl_config` `ssl_connection_status_flags` `ssl_connection_status_flags_test`* `ssl_info` |
| `net/tools/naive` | 21 | 5470 → 6749 | `client_socket` `naive_config` `naive_connection` `naive_connection_io` `naive_connection_test`* `naive_fuzz_test`* `naive_padding_framer` `naive_padding_socket` `naive_padding_test`* `naive_protocol` `naive_proxy` `naive_proxy_bin` `naive_proxy_delegate` `naive_proxy_io` `naive_proxy_test`* `padding_utils` `preamble_getter` `preamble_getter_socket` `reference_test`* `relay_reference_test`* `schedule_reference_test`* |
| `quiche/common` | 24 | 3409 → 4199 | `abseil_tables` `ascii` `ascii_test`* `charconv` `charconv_parse` `charconv_test`* `escaping` `float_conversion` `headers` `http_header_block` `http_header_block_test`* `http_header_storage` `numbers` `numbers_test`* `quiche_circular_deque` `quiche_circular_deque_test`* `quiche_data_reader` `quiche_data_test`* `quiche_data_writer` `quiche_hostname_utils` `quiche_hostname_utils_test`* `quiche_text_utils` `structured_headers` `structured_headers_test`* |
| `quiche/http2` | 13 | 2920 → 4058 | `chromium_framer_test`* `header_validator` `http2_frame_decoder_adapter` `spdy_alt_svc_wire_format` `spdy_alt_svc_wire_format_test`* `spdy_frame_builder` `spdy_frame_builder_test`* `spdy_framer` `spdy_framer_error` `spdy_framer_test`* `spdy_no_op_visitor` `spdy_protocol` `spdy_protocol_test`* |
| `quiche/http2/decoder` | 25 | 1989 → 2898 | `altsvc_payload_decoder` `continuation_payload_decoder` `data_payload_decoder` `decode_buffer` `decode_buffer_test`* `decode_http2_structures` `decode_status` `frame_decoder_state` `goaway_payload_decoder` `headers_payload_decoder` `http2_constants` `http2_constants_test`* `http2_frame_decoder` `http2_frame_decoder_listener` `http2_frame_decoder_test`* `http2_structure_decoder` `http2_structures` `ping_payload_decoder` `priority_payload_decoder` `priority_update_payload_decoder` `push_promise_payload_decoder` `rst_stream_payload_decoder` `settings_payload_decoder` `unknown_payload_decoder` `window_update_payload_decoder` |
| `quiche/http2/hpack` | 33 | 3653 → 5216 | `chunked_queue` `hpack_block_decoder` `hpack_codec_test`* `hpack_constants` `hpack_decoder` `hpack_decoder_adapter` `hpack_decoder_listener` `hpack_decoder_state` `hpack_decoder_string_buffer` `hpack_decoder_tables` `hpack_decoding_error` `hpack_encoder` `hpack_entry` `hpack_entry_decoder` `hpack_entry_decoder_listener` `hpack_entry_type_decoder` `hpack_header_table` `hpack_header_table_test`* `hpack_huffman_decoder` `hpack_huffman_encoder` `hpack_output_stream` `hpack_static_table` `hpack_string_decoder` `hpack_string_decoder_listener` `hpack_varint_decoder` `hpack_varint_encoder` `hpack_whole_entry_buffer` `hpack_whole_entry_listener` `http2_hpack_constants` `huffman_decoder_tables` `huffman_spec_tables` `no_op_headers_handler` `tables` |
| `quiche/quic/core` | 148 | 36590 → 41425 | `aead_base_crypter` `aes_base_crypter` `cell_ext` `chacha_base_crypter` `congestion_control_test`* `crypto_utils` `crypto_utils_test`* `cubic_bytes` `datagram_socket_io` `general_loss_algorithm` `hybrid_slow_start` `loss_detection_interface` `pacing_sender` `priority_write_scheduler` `priority_write_scheduler_test`* `prr_sender` `quic_ack_frame` `quic_ack_frame_test`* `quic_alarm` `quic_alarm_reference_test`* `quic_bandwidth` `quic_chaos_protector` `quic_chaos_protector_test`* `quic_chromium_alarm_factory` `quic_chromium_client_session` `quic_chromium_client_session_path` `quic_chromium_client_stream` `quic_chromium_client_stream_stop_test`* `quic_chromium_packet_reader` `quic_chromium_packet_reader_io` `quic_chromium_packet_reader_test`* `quic_chromium_packet_writer` `quic_chromium_packet_writer_io` `quic_chromium_packet_writer_test`* `quic_coalesced_packet` `quic_config` `quic_config_test`* `quic_connection` `quic_connection_alarms` `quic_connection_alarms_test`* `quic_connection_close_frame` `quic_connection_config` `quic_connection_flusher` `quic_connection_id` `quic_connection_id_manager` `quic_connection_path` `quic_connection_receive` `quic_connection_stats` `quic_connection_test`* `quic_connection_timeouts` `quic_connection_write` `quic_constants` `quic_context` `quic_control_frame_manager` `quic_controllers_test`* `quic_crypto_client_stream` `quic_crypto_stream` `quic_crypto_stream_test`* `quic_data_reader` `quic_data_writer` `quic_error` `quic_error_codes` `quic_error_tables` `quic_flow_controller` `quic_frame` `quic_framer` `quic_framer_close` `quic_framer_decrypt` `quic_framer_header` `quic_framer_read` `quic_framer_test`* `quic_framer_write` `quic_idle_network_detector` `quic_inlined_string_view` `quic_interop_test`* `quic_interval_deque` `quic_interval_deque_test`* `quic_interval_set` `quic_interval_set_test`* `quic_migration_concurrency_test`* `quic_network_blackhole_detector` `quic_packet_creator` `quic_packet_creator_path` `quic_packet_creator_test`* `quic_packet_flusher` `quic_packet_flusher_test`* `quic_packet_number` `quic_packets` `quic_packets_test`* `quic_path_validator` `quic_path_validator_test`* `quic_ping_manager` `quic_port_migration_caddy_test`* `quic_received_packet_manager` `quic_received_packet_manager_test`* `quic_sent_packet_manager` `quic_sent_packet_manager_test`* `quic_session` `quic_session_config` `quic_session_config_test`* `quic_session_io` `quic_session_pool` `quic_session_pool_test`* `quic_session_saved_config` `quic_session_test`* `quic_spdy_session` `quic_spdy_stream` `quic_spdy_stream_test`* `quic_stream` `quic_stream_buffer_test`* `quic_stream_id_manager` `quic_stream_io` `quic_stream_io_test`* `quic_stream_peek_test`* `quic_stream_priority` `quic_stream_reset_test`* `quic_stream_send_buffer_inlining` `quic_stream_sequencer` `quic_stream_sequencer_buffer` `quic_stream_write` `quic_sustained_bandwidth_recorder` `quic_tag` `quic_time` `quic_transmission_info` `quic_types` `quic_unacked_packet_map` `quic_unacked_packet_map_test`* `quic_utils` `quic_varint_test`* `quic_versions` `quic_versions_test`* `quic_write_blocked_list` `quiche_data_test`* `quiche_linked_hash_map` `quiche_linked_hash_map_test`* `quiche_random` `rtt_stats` `tcp_cubic_sender_bytes` `tls_client_connection` `tls_client_handshaker` `tls_handshaker` `tls_handshaker_test`* `transport_parameters` `transport_parameters_string` `transport_parameters_test`* `uber_loss_algorithm` `uber_quic_stream_id_manager` `uber_received_packet_manager` |
| `quiche/quic/core/crypto` | 5 | 363 → 431 | `crypto_handshake` `quic_client_session_cache` `quic_client_session_cache_test`* `quic_crypto_client_config` `quic_lru_cache` |
| `quiche/quic/core/http` | 22 | 4410 → 5203 | `http_codec_test`* `http_constants` `http_decoder` `http_decoder_visitor` `http_encoder` `http_error_codes` `http_frames` `quic_control_reference_test`* `quic_receive_control_stream` `quic_receive_control_stream_test`* `quic_send_control_stream` `quic_spdy_client_session_base` `quic_spdy_session` `quic_spdy_session_test`* `quic_spdy_stream` `quic_spdy_stream_body_manager` `quic_spdy_stream_body_manager_test`* `quic_spdy_stream_test`* `quic_stream_priority_test`* `spdy_utils` `spdy_utils_test`* `transport_stream` |
| `quiche/quic/core/qpack` | 28 | 3286 → 3861 | `new_qpack_blocking_manager` `qpack_codec_test`* `qpack_decoded_headers_accumulator` `qpack_decoder` `qpack_decoder_stream_receiver` `qpack_decoder_stream_sender` `qpack_encoder` `qpack_encoder_stream_receiver` `qpack_encoder_stream_sender` `qpack_header_table` `qpack_index_conversions` `qpack_instruction_decoder` `qpack_instruction_encoder` `qpack_instructions` `qpack_instructions_test`* `qpack_progressive_decoder` `qpack_receive_stream` `qpack_receive_stream_test`* `qpack_required_insert_count` `qpack_send_stream` `qpack_send_stream_test`* `qpack_static_table` `qpack_static_table_test`* `quic_error_codes` `quic_header_list` `tables` `value_splitting_header_list` `value_splitting_header_list_test`* |
| `testutil` | 2 | 173 → 133 | `request` `ssl_client_socket` |
| `url` | 20 | 3072 → 4037 | `gurl` `gurl_test`* `origin` `scheme_host_port` `url_canon` `url_canon_etc` `url_canon_host` `url_canon_icu_alternatives_dummy` `url_canon_internal` `url_canon_ip` `url_canon_non_special_url` `url_canon_path` `url_canon_pathurl` `url_canon_query` `url_canon_relative` `url_canon_stdurl` `url_parse` `url_parse_component` `url_parse_internal` `url_util` |

crate 根：`client.go` → `client.rs`，`transport.go` → `transport.rs`。

Go 有而这里没有：

- `brotli`、`zlib`、`zstd`：用现成 crate。
- `boringssl/`、`net/ssl` 的握手、`net/cert` 的对应表在 `PORTING-boringssl.md` 与 `PORTING_CERT.md`。
- `net/base/net_errors_{wasip1,wasm}`：没有对应平台。
- `testutil/{caddy,proxy}`、`testutil/{codec,peer}`、`integration`、`quiche/internal/reference`：依赖外部进程。

Rust 有而 Go 没有：

- `quiche/http2/decoder/go_math_rand`（测试用，Go `math/rand` 的移植，许可证见 `licenses/go.txt`）。
- `net/base/stream_socket_io_test`、`net/tools/naive/client_socket_test`：宿主边界与应用侧连接是 Rust 自己的实现，单独写了测试。
- `quiche/quic/core` 的 `datagram_socket_io`（宿主的 UDP 边界）、`quic_error`、`cell_ext`，`quiche/quic/core/http/transport_stream`：见那里的 `PORTING.md`。
- `base/high_resolution_timer`：短等待用的系统定时器，见「QUIC 的端到端结果」。
- crate 根的 `client_quic_test`：Go `client_test.go` 里 QUIC 的用例。
