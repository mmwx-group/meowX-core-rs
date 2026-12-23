# QUIC / HTTP/3 的翻译约定（补充 chromium-net/PORTING.md）

只写 `internal/quiche/quic`、`internal/net/http3`、`internal/net/quic` 特有的部分，没写到的照总约定。

## 对象模型

- **所有权照 C++**：Go 把 `quicConnection` 内嵌在 `Session` 里；Rust 是 `Session { connection: Rc<QuicConnection>, .. }`，
  `Session` 对 `QuicConnection` 实现 `Deref`，所以 Go 的 `s.framer`、`s.sent` 写法不变。
  `QuicConnection.visitor`、各管理器的 `delegate` / `session` 回指都是 `Weak`。
- **带回指或被多处共享的**（连接、会话、流、封包器、帧编解码器、已发包管理器、流控、控制帧管理器、闹钟、统计）：
  放在 `Rc` 里，标量字段用 `Cell`，其余用 `RefCell`，方法收 `&self`。`x += n` 写 `x.add(n)`（`cell_ext.rs`）。
- **纯数据结构**（区间集、发送缓冲、重组缓冲、三次方算法、慢启动、写调度器等）：普通结构体，方法收 `&mut self`，由持有者放进 `RefCell`。
- 上面两类之间的界线：**调用时会不会回到外面**。会，就不能让外层的 `RefCell` 借用跨过它。

## 名字

- Go 的包级常量照总约定转大写下划线：`qNoError` → `Q_NO_ERROR`、`fStream` → `F_STREAM`、`rStreamCancelled` → `R_STREAM_CANCELLED`。
- 与 `quiche/common` 重名的：`dataReader` → `QuicDataReader`、`dataWriter` → `QuicDataWriter`（C++ 的名字），对 `common` 的同名类型 `Deref`。
- `levelCount` / `spaceCount` 既是枚举值又是数组长度：枚举里保留变体 `LevelCount` / `SpaceCount`，数组长度用 `LEVEL_COUNT` / `SPACE_COUNT`，
  下标写 `level.idx()`。

## 值

- 时间：`time.Time` → `base::TimeTicks`，零值就是「未设置」（`IsZero()` → `is_null()`）；`time.Duration` → `base::TimeDelta`。
  Go 的时长是纳秒而 C++ 是微秒，这里回到微秒；Go 测试里不足一微秒的输入按截断后的值写。
  Go 测试的 `time.Unix(0, 0)` 不是零值而 `TimeTicks(0)` 是，测试里统一加一个基准偏移。
- `infiniteDuration` 取 Go 的值（`1<<63-1` 纳秒，即 9223372036854775 微秒），不取 C++ 的 `int64` 最大值，边界判断才与基线一致。
- Go 的 `error`：QUIC 内部用 `QuicError`（`quic_error.rs`），到 `net/http3` 边界再折成 `NetError`。
- 关闭原因、连接 ID、各种 token 是字节串。

## 与 Go 基线的差异

宿主边界与关闭：

| 位置 | Go | Rust | 原因 |
|---|---|---|---|
| `datagram_socket_io.rs`（Rust 独有） | `net.Conn` | `HostDatagram { poll_send, poll_recv }`、`HostDatagramConn { io, local_addr, remote_addr }` | 宿主是异步套接字 |
| `quic_chromium_packet_writer.rs`、`quic_chromium_packet_reader.rs` | 收发各一个 goroutine | 在网络序列上直接 poll，靠 `HostWaker` 唤醒；读者没有预读缓冲 | 套接字自己排着数据报，不需要搬运线程 |
| 同上 | 写可以「部分写出并报错」，读可以同时返回数据与 EOF | 短写报 `ERR_FAILED`；数据与 EOF 分两次返回 | Rust 套接字没有这两种情形 |
| `quic_session_io.rs` 关闭 | `closeLocal` 设 200 毫秒写截止时间 | 200 毫秒看门狗（失败关闭 300 毫秒），之后丢弃套接字 | 没有写截止时间 |
| `crypto_connect` | 阻塞，`context` 取消 | 回调；未完成返回 `ERR_IO_PENDING`；取消是 `cancel_crypto_connect` | 同总约定 |
| `Redial` | 收 `context`，可能取消后仍交回套接字 | 返回 `Future`；取消就是丢掉它，连同里面的套接字 | 不存在迟到的套接字 |
| 「拨回同一条连接」检查 | 有 | 没有 | 宿主交出所有权，不可能把同一个对象交两次 |
| `NewClientSession(nil)` | 报错 | 没有这个情形 | 按值传入 |

内部结构（行为相同）：

| 位置 | Go | Rust |
|---|---|---|
| 会话锁 `s.mu` | 每个入口加解锁 | 没有：全部在一条序列上 |
| `streamMap` | `map` | `BTreeMap` |
| 流的 `ScopedPacketFlusher` | 手动调用 | RAII：`SessionPacketFlusher`；会话侧叫 `scoped_stream_flusher` |
| 中止包处理 | 哨兵错误 | `QuicError::StopPacketProcessing` |
| `configureSessionAttempt`、`tls_client_connection.go` | 方法 | 自由函数 |
| `QUICConn` | 随时可用的指针 | 运行时从 `RefCell` 取出再放回（`with_conn`），回调才能重入 |
| 匹配到的信任锚 | 在 `VerifyCert` 里读 | `do_handshake` 返回后读 |
| 不同名的方法 | `BufferedDataBytes`（句柄）、`sendCryptoData`（会话）、`onSessionGoingAway` | `handle_buffered_data_bytes`、`send_session_crypto_data`、`process_session_going_away` |
| IPv4 映射地址 | `net.UDPAddr` 的 16 字节形式 | `SocketAddr::V4`；显式的 `::ffff:` 仍按 IPv6 算包长 |
| QPACK `InstructionDecoder`、HTTP/3 `Decoder` | 构造时存 delegate / visitor | 状态在 `Cell` 里，delegate / visitor 当参数传入，回调里可以查解码器 |
| QPACK 动态表的观察者 | 指针，手动注销 | `Weak`，仍手动注销；阻塞流链表改成 `Vec<u64>` |
| QPACK `StreamSequencer.GetReadableRegion`、HTTP/3 `PeekRegion` | 借用重组缓冲 | 拷贝出来：解码途中可能关流，释放那块缓冲 |
| `StreamBodyManager` | 存对重组缓冲的切片 | 存流偏移区间，读正文时从重组缓冲拷贝（`copy_region`）；缓冲已随连接释放时读到 0 字节 |
| `SettingsFrame` | `map`，应用顺序随机 | `BTreeMap`，按编号从小到大应用；有多项不合法时报编号最小的那项 |
| HTTP/3 帧序列化失败 | 返回 `nil` | 返回空 `Vec` |
| `SpdySession` 的回指 | 普通指针 | 控制流、QPACK 接收流、`ControlStreamVisitor` 都用 `Weak` |
| `transport_stream.rs`（Rust 独有） | 靠结构化类型满足接口 | 给 `core::Stream` 逐个实现 HTTP/3 与 QPACK 要的接口 |

`net/http3` 与 `net/http/quic_proxy_client_socket.rs`：

| 位置 | Go | Rust | 原因 |
|---|---|---|---|
| 对外的错误 | `error`，可以联结、包裹 | `i32` 的 `NetError`；连接失败的原因另放在 `socket::ConnectFailure` 里（见总说明「QUIC 的端到端结果」）；快速打开被拒后只报原因，不联结 `ERR_SOCKET_NOT_CONNECTED` | 同总约定与第一期的 `fastopen.rs` |
| `Network` | `socket.Network` 管 TCP 与 UDP | `quic_session_pool_io.rs` 自己的 `Network { resolve, dial }`，只有数据报拨号 | 数据报套接字与字节流是两种宿主类型 |
| 宿主解析、拨号的取消 | `context` | 丢掉 `HostTask` | 同总约定 |
| 会话池关闭 | `Close()` 阻塞等待 | `shut_down()` 同步发起；`close().await` 另外等会话收尾 | 第一期的 `NetworkSession::close` 是同步的 |
| 流与它的 `Handle` | 两个对象 | 合一，用 `attached` 记录句柄是否还连着 | 没有悬空指针可清 |
| 同一作业上的多个请求 | `map`，完成顺序随机 | 按加入顺序完成 | 确定性 |
| 缓存的 `ClientConfig` 引用计数 | 手动释放 | 句柄 `Drop` 时释放 | RAII |

没有 Rust 对应的 Go 用例：`TestSessionAttemptErrorWithSocket`（返回值不可能既有错误又有套接字）、
`TestSessionConstructionFailure` 里 nil 套接字那一半（按值传入，其余部分叫 `test_session_construction`）、
作业测试里检查 `context` 截止时间和取值的断言。

包保护与包头保护（用户 2026-12-22 定的例外，与 `crypto/aead` 用 ring 是同一个原因：自译版没有汇编）：

| 位置 | Go | Rust |
|---|---|---|
| `aead_base_crypter.rs` 的 AES-128/256-GCM、ChaCha20-Poly1305 | Go 标准库的 GCM、自带的 ChaCha20-Poly1305 | `ring::aead::LessSafeKey`。不套 `crypto/aead` 的 `Context`：它要 `&mut self`，解密还要求标签连在缓冲区里。解密先把密文拷进输出再原地解，失败时输出清零 |
| `aes_base_crypter.rs`、`chacha_base_crypter.rs` | `crypto/aes` 单块、`chacha20` | `ring::aead::quic::HeaderProtectionKey` |
| 包头掩码的类型 | `[16]byte`，只用前 5 字节 | `[u8; HP_MASK_LEN]`（5 字节），ring 只给这么多 |
| 没设密钥就取 ChaCha20 掩码 | 按全零密钥算 | 返回 `None`，与 AES 一致；正常路径走不到 |
| 密钥对象析构 | 不清 | 不清，ring 没有提供清零 |

HKDF、SHA、Retry 标签的比较仍用自译的 `boringssl/crypto`。自译的 GCM、ChaCha20-Poly1305、AES 单块留在 `test_packet_crypto_matches_translation` 里
与 ring 逐字节核对。每包耗时（1250 字节，本机 release，`bench_packet_crypter`，默认跳过）：

| 套件 | 掩码 | 加密 | 解密 |
|---|---|---|---|
| AES-128-GCM | 260 → 21 ns | 7930 → 215 ns | 8000 → 250 ns |
| AES-256-GCM | 347 → 22 ns | 9800 → 222 ns | 9810 → 254 ns |
| ChaCha20-Poly1305 | 96 → 76 ns | 2390 → 763 ns | 2690 → 797 ns |

## 照上游保留的已知问题

- **Retry 加大量 0-RTT 数据会卡到空闲超时（29 秒）。** 条件：恢复会话时发了较多 0-RTT 数据，服务端要求 Retry，
  而且这些包在 Retry 到达前已全部发出。服务端丢弃 Retry 之前的 0-RTT 包，客户端判定丢失；处理完服务端握手包后，
  `OnCanWrite` 先重传丢失的数据再写缓冲着的 TLS Finished，重传被 PRR（恢复期限流）拦住，Finished 就一直排在后面；
  服务端没有 Finished 又不能确认 1-RTT 包，窗口不再打开，只剩指数退避的探测包。
  2026-12-22 用未改动逻辑的 naiveproxy-go 对接同一个对端复现（两次空闲超时，PRR 状态 `acks=2`、`acks=3`，丢失 25 包）。
  这里没有改顺序；互通用例 `test_quic_interop_early_data` 的 `retry` 模式因此只发 8800 字节（Go 是 38500）。

## 单测与对端

- 互通用例由环境变量 `QUICHE_QUIC_PEER` 指定对端，没设就跳过（同 Go）。对端可以是 `tools/interop/quic_go_peer/build.sh`
  编出来的程序（本机 Go 模块缓存里的 quic-go，不联网），也可以是 `python -B quic_peer.py`（aioquic）。
- `net/http3` 的互通用例由 `QUICHE_H3_PEER` 指定对端：`tools/interop/http3_go_peer/build.sh <输出路径>` 编出来的程序
  （quic-go 裸流加自写的 HTTP/3 帧与 QPACK 动态表，不联网），或 `python -B http3_peer.py`（aioquic）。两者的命令行与模式相同。
  quic-go 会把自己的 QPACK 解码确认（流 11）并进同一个包，所以 `posted` 模式比对同包的流之前先去掉流 11。
- Go 的迁移用例用 Caddy 回报客户端端口；这里由同一个对端的 `source` 模式代替。
- `TestQUICInteropPortMigrationLateDialResult`：Go 测「取消后宿主仍交回套接字」，这里改测「关闭时拨号还没完成」与「结果同时到达」。
