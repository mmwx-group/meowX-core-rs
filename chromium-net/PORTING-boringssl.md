# BoringSSL 移植说明（会话 1）

补充 `PORTING.md`，只管 `src/internal/boringssl/` 与 `src/internal/net/ssl` 的握手实现。先读 `PORTING.md`，两边冲突时以本文件为准（只在这两个目录里）。

## 来源

| 项 | 位置 |
|---|---|
| Go 基线（e610e492） | naiveproxy-go 的 `internal/` |
| BoringSSL C 源码（NaiveProxy v154.0.8037.49-5 的 DEPS 钉在 `ac39ea6853833c1f18fd23614091d11855e71752`） | naiveproxy 的 `src/third_party/boringssl/src/` |

Go 基线的 `boringssl/crypto` 把一部分原语交给了 Go 标准库（`crypto/aes`、`crypto/cipher`、`crypto/sha*`、`crypto/hmac`、`crypto/ecdh`、
`crypto/elliptic`、`math/big`、`crypto/subtle`、`crypto/rand`）。Rust 没有对应物，这些从上表的 BoringSSL C 源码补翻，不接任何 crate。

**唯一的例外（用户 2026-12-22 定）**：`crypto/aead` 里的 AES-128/256-GCM（普通、TLS 1.2、TLS 1.3）和 ChaCha20-Poly1305 用 `ring::aead`。
原因只有速度：自译版没有汇编。范围只到这几个 AEAD；X25519、ML-KEM、椭圆曲线、RSA、SHA、HMAC、HKDF、CBC 套件都仍用翻译的。
自译的 `fipsmodule/aes` GCM 与 `crypto/chacha` 保留，在测试里与 ring 逐字节核对。

## 公用文件里我加的行（合并时照着补）

- `Cargo.toml`：`[dependencies]` 的 `ring = "0.17"`（及上面两行注释；内核本来就依赖 0.17.14，不会多一份），`[dev-dependencies]` 里 `rustls` 的 features 加 `"tls12"`；`[features]` 里从 `# [会话1/BoringSSL]` 注释到 `p_net_ssl_impl` 的整段。（2026-12-22 合进 naive 工作树后：`p_net_ssl_impl` 并进 `p_net_ssl`，`p_bssl_all` 已进 `p_all`。）
- `src/internal/mod.rs`：`#[cfg(any(feature = "p_bssl_internal", feature = "p_pki_der"))] pub mod boringssl;` 两行。
- `src/internal/boringssl/mod.rs`：`crypto`、`ssl` 两项（`pki` 归会话 2）。
- `src/internal/net/ssl/mod.rs`：开头的 `#![allow(unexpected_cfgs)]`（`p_quic_crypto`、`p_quic_core` 定义后删掉）；从「下面是 BoringSSL 握手接线层」到文件末尾。
- `licenses/boringssl.txt`：新增（照抄 Go 基线的同名文件）。
- `Cargo.lock`：因 `ring` 重新生成。

## 约定

### 1. 文件对应与文件头

- Go 文件一一对应：`internal/boringssl/crypto/hkdf/hkdf.go` ↔ `src/internal/boringssl/crypto/hkdf/hkdf.rs`，测试 `x_test.go` ↔ `x_test.rs`，`testdata/` 照搬。
  文件头照 `PORTING.md`：前两行（版权、许可证）照抄 Go 文件，第三行
  `// Rust translation of <上游 C 路径> in NaiveProxy v154.0.8037.49-5 (via naiveproxy-go e610e492).`
- **Rust 侧新增、Go 没有的文件**（从 C 补翻的原语）：版权行照抄 C 文件，然后

  ```
  // Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
  // Rust translation of BoringSSL <crypto/...路径> at ac39ea6853833c1f18fd23614091d11855e71752 (NaiveProxy v154.0.8037.49-5).
  //
  // Rust-only file: naiveproxy-go uses Go's <crypto/xxx> here.
  ```

  放在与 BoringSSL 同名的位置：Go 有对应包的进那个包（`crypto/bn`、`crypto/ec`、`crypto/curve25519`），没有的进 `crypto/fipsmodule/{sha,hmac,aes}`。
  文件名用 C 文件名去掉 `.cc.inc`。C 的名字照 `PORTING.md` 的规则转：`SHA256_Update` → `sha256_update`，`SHA256_CTX` → `Sha256Ctx`，
  `BN_ULONG` → `BnUlong`，宏常量保持大写。
- 一个目录一个 `mod.rs`（`mod foo; pub use foo::*;`，测试 `#[cfg(test)] mod foo_test;`）。**上层的 `mod.rs`（`boringssl/mod.rs`、`crypto/mod.rs`、
  `crypto/fipsmodule/mod.rs`）和 `Cargo.toml` 已经写好，不要改**；需要改时告诉协调者。

### 2. 签名形状照 Go

- Go 的出参（`out *T`、`outLen *int`）在 Rust 里仍是 `&mut T` 参数，仍返回 `bool`。这样
  `if !c.GetU16(&v) || !c.GetBytes(&body, 32) { return false }` 这类 `||` 连写可以逐行照搬成
  `if !c.get_u16(&mut v) || !c.get_bytes(&mut body, 32) { return false; }`。
- Go 的多返回值照 `PORTING.md`：`(T, bool)` → `Option<T>`，`(T, error)` → `Result<T, E>`。
- 例外：出参是「指向被调对象内部缓冲区的可写切片」的（如 `CBB.AddSpace(&ptr, n)`），Rust 改成返回 `Option<&mut [u8]>`。
- Go 的 `*big.Int` → `bn::BigNum`；`hash.Hash` → `digest::Hash`（trait）；`cipher.AEAD` / `cipher.Block` → `fipsmodule::aes` 里的具体类型。
- 分支顺序、提前返回、错误先后、数值宽度照原样。C / Go 靠无符号回绕的地方一律写 `wrapping_*`（debug 构建会查溢出）。

### 3. 常数时间（凡是碰密钥、私有标量、明文、MAC、填充的代码）

上游用常数时间写法的地方，翻过来必须仍是常数时间。工具在 `crate::internal::boringssl::crypto::internal`
（`constant_time_*`、`value_barrier_*`、`crypto_memcmp`、`openssl_cleanse`、`CryptoWord`）。

- 不得出现依赖秘密数据的：`if` / `match` / `while` 条件、`?` 与提前返回、切片下标、`Vec` 长度与分配大小、循环次数。
- 查表：下标是秘密时，扫描整张表并用 `constant_time_eq_w` + `constant_time_select_w` 取值，照 C 的写法；不要写 `table[secret]`。
- 比较：秘密字节串相等用 `crypto_memcmp(a, b) == 0`，不要用 `==`（切片的 `==` 会提前返回）。
- 选择：照 C 用掩码运算；C 里过了 `value_barrier_*` 的地方 Rust 也要过。不要把掩码运算改写成 `if`，也不要用
  `min` / `max` / `abs` / `checked_*` / `saturating_*` / `bool as u64` 再乘这类编译器可能变成分支的写法去替代。
- 不对秘密值做 `/`、`%`（多数 CPU 上是变长时间），除非 C 就是这么写的——那就照写并记进清单。
- `u128` 乘法在 32 位目标上会落到编译器运行时的 `__multi3`，是否常数时间取决于目标；照写，记进清单。
- C 里 `OPENSSL_cleanse` 的地方用 `openssl_cleanse`。
- 公开数据（密文长度、公钥、验签的全部输入、曲线参数）不受这些限制，照 C 即可；C 里标了 `vartime` 的函数保持变长时间实现。

**每个翻译者都要交一份「常数时间保证不了的位置」清单**：文件、函数、原因（例如：依赖编译器不把某个掩码选择优化成分支而 C 在此处也没有
`value_barrier`；32 位上的 `u128`；C 用了汇编而这里是可移植实现；对秘密值的移位 / 除法）。没有就写「无」。不要为了让清单变短而改写法。

### 4. 测试

- Go 包里的 `*_test.go` 全部翻过来并通过，测试名照 Go（`TestFooBar` → `test_foo_bar`），测试向量与 `testdata/` 照搬。
- 从 C 补翻的原语没有 Go 测试：把 BoringSSL 同名 `*_test.cc` 里的已知答案测试（KAT）翻过来（向量多的取有代表性的一部分，注明出处），
  并且**用 `ring` 做交叉核对**：随机输入下与 `ring` 的结果逐字节一致。除「来源」一节写明的例外（`crypto/aead` 的 `Primitive`），`ring` 不得出现在非测试代码里。
- 「参考测试」（`reference_test.go`，按固定操作序列算 SHA-256 与上游 C++ 结果比）照翻；测试里算 SHA-256 用 dev 依赖的 `sha2` 或自己的 `fipsmodule::sha` 都可以。

### 5. 构建与排版

- 只开自己的 feature 构建与测试，避免被别人在翻的模块拖累：

  ```
  cd chromium-net
  cargo test --offline --no-default-features --features <自己的 feature> <模块路径过滤>
  cargo build --offline --release --no-default-features --features <自己的 feature>
  ```

  多个翻译者共用一个 `target/`，遇到 `Blocking waiting for file lock` 等它即可。不要 `cargo clean`，不要改 `Cargo.toml` / `Cargo.lock`。
- 不要跑 `cargo fmt`（会动到别人的文件）。按 rustfmt 的习惯手排，行宽不超过约 110 列。自己的模块里不得有编译告警。
- 不提交、不推送、不动本目录以外的任何文件。

## `boringssl/ssl` 的对象模型（协调者定的，翻这个包的人都照做）

Go 基线的 `ssl` 包是 BoringSSL 逻辑加上 Go 的习惯（`error` 值、`context.Context`、`sync.Mutex` / `atomic`、`io.ReadWriter`、`net.ErrClosed`）。
这一层在 Rust 里是**单线程的同步状态机**：只在所属客户端的网络序列上碰，全部是普通结构体 + `&mut self`，不用 `RefCell`，不依赖 `internal/base`、`internal/net`
（只依赖 `boringssl::crypto` 与 `std`），这样与第一期的代码互不牵连。

- **文件与函数**：45 个 Go 文件一一对应。做法是「先出签名、再填函数体」：先由一人把全部类型定义和 444 个函数的 Rust 签名写出来（函数体 `todo!()`），
  crate 从此能编；之后按文件分组并行填函数体。**签名定了就不要各改各的**，要改先告诉协调者。
- **锁与原子量**：`sync.Mutex`、`atomic.*` 去掉，变成普通字段（`Cell` 也不需要）。`context.Context` 去掉：取消由持有者丢弃连接完成，
  `VerifyPeer` 回调不带 `ctx` 参数。
- **错误**：`ssl::Error`（`err.rs` / `internal.rs`）是一个 `Clone` 的枚举，能表示：`Reason`（`SSL_R_*`、`ERR_R_*`）、`AlertError { alert, remote, err }`、
  `fmt.Errorf("%w: …")` 包一层说明的（`Wrapped { base, msg }`）、哨兵值（`ErrWantRead` / `ErrWantWrite` / `ErrWantX509Lookup` / `ErrEarlyDataRejected` /
  `ErrWantCertificateVerify` / `ErrWantRenegotiate`、`errBadWriteRetry`）、传输层来的（`Eof`、`UnexpectedEof`、`Closed`（`net.ErrClosed`）、`Timeout`、其他带文本的）。
  Go 的 `err == X` / `errors.Is(err, X)` → `err.is(&X)`（沿 `Wrapped` / `AlertError` 链展开）；`errors.As(&AlertError)` → `err.as_alert()`。
  Go 返回 `error` 的函数 → `Result<(), Error>`；`(T, error)` → `Result<T, Error>`；`(hsWait, error)` 这类两个值都有意义的 → `(HsWait, Result<(), Error>)` 或按 Go 的用法定。
- **传输**：`io.ReadWriter` → `pub trait Transport { fn read(&mut self, buf: &mut [u8]) -> Result<usize, Error>; fn write(&mut self, buf: &[u8]) -> Result<usize, Error>; }`，
  连接持有 `Option<Box<dyn Transport>>`。非阻塞用 `ErrWantRead` / `ErrWantWrite`。
- **`Connection` 与 `Handshake`**：Go 的 `handshake.ssl *connection` 回指去掉。握手函数是 `impl Handshake` 的方法，多带一个参数：
  `fn foo(&mut self, c: &mut Connection, …)`；驱动函数（`do_handshake` 等）调用前把 `c.hs`（`Option<Box<Handshake>>`）`take()` 出来，返回后放回。
  `Connection` 上会读 `c.hs` 的访问器，在握手函数内部要用显式带 `hs` 的版本。Go 的 `type Conn struct{ *connection }`、`QUICConn` → 包一层的新类型，`Deref` 到 `Connection`。
- **`Config`**：连接持有 `Option<Rc<Config>>`（握手期间只读；用到时 `let config = c.config.clone()` 再去改 `c`）。`Handshake` 不另存一份。
  握手开始前调用方通过 `conn.config_mut() -> Option<&mut Config>`（`Rc::get_mut`）配置。Go 的 `NewSSL(ctx) (*Conn, *Config, error)` → `new_ssl(ctx) -> Result<Conn, Error>`。
  回调字段是 `Option<Rc<dyn Fn(..)>>`：`verify_peer(chain: &[Vec<u8>], ocsp: &[u8], scts: &[u8], ech_name_override: Option<&str>) -> Result<(), Error>`（异步校验时返回 `ErrWantCertificateVerify`，
  校验完成后调用方再次驱动握手）、`client_cert_requested() -> Result<(), Error>`。
- **`Context`**：`Rc<Context>`，多个连接共享。**`Session`**：建立后不可变，`Rc<Session>` 共享（握手中的新会话按值构造，建立时包进 `Rc`）。
  `NewSession` 回调：`Option<Box<dyn FnMut(Rc<Session>)>>`。时间用 `std::time::SystemTime`，`Context.now` 可替换。
- **握手消息**：`message` 自己持有字节（`raw: Vec<u8>`，`body()` 返回借用它的 `CBS<'_>`），不借用连接的缓冲区，避免拿着消息时不能改连接。
- **`QUICMethod`**：trait，方法收 `&self`（实现方自己用内部可变性），连接持有 `Option<Rc<dyn QUICMethod>>`。回调期间不得重入同一个连接。
- **证书压缩**：`CertCompression { id, decompress: Rc<dyn Fn(usize, &[u8]) -> Option<Vec<u8>>> }`。
- **随机数**：`crypto::internal::rand_bytes`（不会失败，Go 里 `rand.Read` 的错误分支在 Rust 里不存在，照 C）。
- **密钥材料**：握手密钥、流量密钥、预主密钥在 C 里用完 `OPENSSL_cleanse` 的地方，Rust 也清（`openssl_cleanse`）；Go 基线没清的地方以 C 为准，记进差异表。

## 与 Go 基线的差异

| 位置 | Go 的做法 | Rust 的做法 | 原因 |
|---|---|---|---|
| `crypto/base64` 长度参数 | `int`，拒绝负数 | `usize`，溢出判断照 C 的 `size_t` | 与 C 一致 |
| `crypto/base64` 掩码函数 | 包内自带，`constantTimeSelect8` 无屏障 | 用 `crypto/internal.rs`，选择时过 `value_barrier_w` | C 就是这样 |
| `crypto/fipsmodule/keccak` | X2 跑两次标量置换；无 cSHAKE、X4 | 同 Go | C 用向量扩展并行，结果相同 |
| `keccak::State` 的比较 / 打印 | 结构体可直接 `==` | 只在测试构建里有 | 状态可能含秘密 |
| `crypto/curve25519` 标量乘 | Go 标准库 `crypto/ecdh` | 从 C 补翻（fiat 64 / 32 位域运算、阶梯、基点预计算表） | Rust 无对应物 |
| `crypto/chacha` 输入输出别名 | `ChaCha20`、`SealInto`、`SealScatter`、`Open` 允许同一块内存 | 拆成不重叠版与 `*_in_place` 版，共用一份实现 | Rust 借用规则 |
| `crypto/chacha` `Open(out[:0], …)` | 容量不够另行分配 | `open_into` 返回 `Err` | 切片不能增长；C 也报错 |
| `crypto/chacha` 参考测试 | 有 `BORINGSSL_TLS_REFERENCE` 时调外部 C++ 程序 | 不翻外部进程分支 | `PORTING.md` 规定 |
| `crypto/curve25519` 返回值 | `error` | 无返回值（`key_pair`、`public_from_private`） | `rand_bytes` 失败即中止，长度由类型保证；与 C 的 `void` 一致 |
| `crypto/curve25519` 汇编 | 标准库自带汇编 | 不翻 C 的 NEON / ADX，一律走通用路径 | 首版不含汇编 |
| `crypto/bytestring` CBB 结构 | 父持 `child` 指针，子指向根缓冲区 | 整棵树共享一个缓冲区加「未完成子节点」栈，句柄记深度与编号 | 借用规则；回填与出错粘滞语义不变 |
| `crypto/bytestring` 对已 flush 的子 CBB 操作 | 出错路径解引用 nil 而 panic | 返回 `false`；只有 `len()` / `data()` 仍 panic | 没有空指针 |
| `crypto/bytestring` `InitFixed` | 借用切片 | 收 `Vec` 所有权，`finish` 交还 | 否则 `CBB` 要带生命周期 |
| `crypto/bytestring`、`crypto/buf` 内存 | 不清零 | 扩容、清理、丢弃时 `openssl_cleanse` 旧块 | C 的 `OPENSSL_free` / `realloc` 会清零 |
| `crypto/bytestring` `D2IFromCBS` / `FinishI2D` | `*T`、`*[]byte` 游标 | `Rc<T>`、`I2DOutput` 枚举 | 返回值与出参是同一对象 |
| `crypto/digest` `hash.Hash` 状态复制 | `BinaryMarshaler` / `BinaryUnmarshaler` | `Hash::clone_box` | 没有对应接口 |
| `crypto/digest`、`hmac` 内存 | 不清 | drop、`reset` 时 `openssl_cleanse` | C 在释放与 `HMAC_CTX_cleanup` 时清 |
| `crypto/hkdf` 失败 | 返回 `nil` | `None`；长度 0 是 `Some(vec![])`；`tls1_prf` 不会失败 | 长度用 `usize`，表示不出负数 |
| `fipsmodule/hmac` 判断哈希是否更换 | C 比 `EVP_MD` 指针 | 比哈希对象的具体类型 | Rust 函数指针地址不可靠 |
| `fipsmodule/{sha,hmac}` | Go 标准库 | 从 C 补翻；去掉 FIPS service indicator、汇编分支 | Rust 无对应物；首版不含汇编 |
| `fipsmodule/aes` | Go 标准库（有硬件加速） | 从 C 补翻 `nohw` 位切片实现、GCM / CBC / CTR；不翻 `hwaes` / `vpaes` / `bsaes` / 汇编 / SSE2 | 不含汇编，约 200 MB/s。非测试代码里只剩 CBC 套件和 QUIC 的包头保护用它；GCM 改用 ring，见下 |
| `fipsmodule/aes` 原地与双缓冲区 | C 允许 `in == out` | 以 `*_in_place` 为主体，双缓冲区版先复制 | Rust 借用规则 |
| `fipsmodule/aes` CBC 长度、GCM 超长 | C 只在 debug 断言；超长时不写 `out` | release 也断言；失败时清零 `out` | 免得留下明文副本 |
| 密钥对象析构 | 不清 | `AesKey`、`Gcm128Key`、`AeadChaCha20Poly1305`、`PrivateKey768`、`BigNum`、`EcdhPrivateKey`、CBC `Context` 析构清零；**ring 的 `LessSafeKey` 不清** | C 的 `OPENSSL_free` 会清；ring 没有提供清零 |
| `fipsmodule/mlkem` 选择与压缩 | `crypto/subtle`、`>> 31` 取进位 | 照 C 用 `constant_time_*` | 以 C 为准，结果相同 |
| `fipsmodule/mlkem` 封装、公钥解析 | 没有 | 从 C 补翻，只在 `cfg(test)` 编译 | 测试的假服务端要用 |
| `fipsmodule/mldsa` | Go 无屏障 | 照 C 用 `constant_time_select_32` | 以 C 为准 |
| `crypto/bn` | `math/big` | 从 C 补翻可移植路径（先乘后约减，无汇编、MONT5、RSAZ） | Rust 无对应物 |
| `crypto/bn` `to_bin_padded` | `math/big`，非常数时间 | 走常数时间的 `bn_bn2bin_padded` | C 就是这样 |
| `crypto/tlscbc` SHA-1 | 自带 `sha1.go`、`md32_common.go` | 不建对应文件，用 `fipsmodule::sha` 的 `ShaCtx`、`sha1_transform` | Go 自带是因为标准库不给链接变量；C 共用 `SHA_CTX` |
| `crypto/tlscbc` 掩码 | `crypto/subtle`，无屏障 | 照 C 的 `constant_time_*` 与 `value_barrier` | 以 C 为准 |
| `crypto/aead` 的 AES-GCM、ChaCha20-Poly1305 | Go 标准库的 AES-GCM；自带的 ChaCha20-Poly1305 | `ring::aead::LessSafeKey`（`Primitive`）；接口、nonce 单调检查、长度检查、出错清零不变，`test_evp_aead_reference` 的 libcrypto 摘要照旧通过 | 用户定的例外，为速度。ring 只能原地加密，所以先把明文拷进输出再加密，ChaCha20 不再单独实现 `SealScatter` |
| `crypto/aead` GCM `SealInto` 出错、nonce 长度不对 | 不清 `out`；panic | 清零整个 `out`；返回 `Err` | 同 C 的 `EVP_AEAD_CTX_*` |
| `crypto/ec` 曲线算术 | `crypto/elliptic`、`crypto/ecdh` | 从 C `crypto/fipsmodule/ec` 补翻通用蒙哥马利路径；P-256 不用 `p256.cc.inc` / nistz 汇编 | Rust 无对应物；较慢，换来一份代码管三条曲线 |
| `crypto/ec` 分支取舍 | 不适用 | 去掉方法表、自定义曲线、P-224、a ≠ −3 与 p ≢ 3 (mod 4) 的分支 | 只有 P-256 / P-384 / P-521 |
| `crypto/ec` `point_mul_scalar_public` | 两次乘法再相加；负标量取绝对值 | C 的 wNAF 联合乘法；超范围（含负数）按阶取模 | 以 C 为准，正常调用不会传负数 |
| `crypto/ec` `ec_felem_neg` | 不适用 | 比 C 多一个 `value_barrier_w` | 照 C 直译时 LLVM 编成依赖值的跳转 |
| `crypto/ec/ecdh.rs` | `crypto/ecdh`，坏公钥返回 `error` | 失败返回 `None`；抽不到合法标量时 panic；标量与结果点用完清零 | C 的 `ECKeyShare`；清零同 `BN_free` / `EC_POINT_free` |
| `crypto/evp` `DigestVerifyInit` 的出参 `**PKeyContext` | 返回指向上下文内部的指针 | 返回 `bool`，另用 `ctx.pkey_context()` 取 `&mut PKeyContext` | 借用规则 |
| `crypto/evp` `pkeyData`、`PKey` | 四个指针字段；可变 | 枚举 `PKeyData` + `Arc`；解析后不可变 | 它本来就是「单个随类型变的指针」 |
| `crypto/evp` 未 init 就用、方法与数据不匹配 | 空指针 / panic | 返回 `false` / 0 | 没有空指针 |
| `crypto/evp` Ed25519、RSASSA-PSS OID | Ed25519 只解析不验签；PSS OID 的密钥不接受 | 同 Go（与 C 不同） | 有意照 Go |
| `crypto/ecdsa` 求 s 的逆 | `ModInverse` | `s^(n-2) mod n` | C 也用费马小定理；`bn` 没有模逆 |
| `crypto/rsa` 模幂 | `big.Int.Exp` | 每次新建 Montgomery 上下文再 `bn_mod_exp_mont` | 照 Go 不缓存；C 缓存在密钥里 |
| `crypto/rsa` `encrypt_pkcs1` 的填充缓冲区 | 不清 | `openssl_cleanse` | C 的 `OPENSSL_free` 会清 |
| `boringssl/ssl` 整包 | 锁、原子量、`context.Context` | 去掉 | 单序列驱动，取消由调用方 `abort` / `close` |
| `ssl` `Handshake` | `h.ssl` 回指连接 | 方法带参数 `c`，运行时从 `c.hs` 取出 | 所有权 |
| `ssl` `VerifyPeer` 回调 | 回调里自己读 `GetECHNameOverride()` | 第 4 个参数 `ech_name_override: Option<&str>` | 回调期间连接被借用 |
| `ssl` `GetECHNameOverride` | 空字符串表示无 | `Option<&str>` | 惯用写法 |
| `ssl` `NewSSL` / `NewQUICClient` | 另外返回 `*Config` | `config_mut()`，释放后为 `None` | 所有权 |
| `ssl` QUIC 与 `new_session` 回调 | 可以访问连接 | 不能重入连接 | 同上 |
| `ssl` `message` | 指向 `hsBuf` | 自带一份拷贝 | 处理消息时要改连接 |
| `ssl` 待重试的写入 | 保存调用者切片 | 只存地址和长度（同 C 的 `wpend_buf`）；超时后转为拷贝 | 借用不能跨调用 |
| `ssl` `Transport` | 可同时返回字节和错误 | 二者取一，错误留到下次 | 接口简化 |
| `ssl` `Conn.Write` | `(int, error)` | `(usize, Result<(), Error>)` | 保留「写了一部分又出错」 |
| `ssl` `SSLBuffer` | Go 用池，放回前清零；C 有 8 字节对齐 | 读：同一连接接着用上一条记录的内存，只追加不清零，要等数据时就释放；写：网络线程共用一块存密文的内存。都不对齐 | 每条记录清零 16 KB 比拷贝还贵；明文不跨连接；原语不要求对齐 |
| `ssl` `Transport` | `io.ReadWriter` | 多两个带默认实现的方法：`read_append`（追加到 `Vec`，免清零）、`write_storage`（整块交出已封好的记录，免一次拷贝） | 性能；默认实现等同 `read` / `write` |
| `ssl` `rotateTrafficKey` | `GetSession()` | 直接用 `established` | 只在握手后调用 |
| `ssl` 密钥材料 | 靠 GC | `SecretBytes` 等在 drop 时清零 | 同 C；C 不清的 `merged_key` 这里也清 |
| `ssl` 密码套件规则表 | 指针链表 | 下标链表 | 所有权 |
| `ssl` `ECHConfig` | 字段指向 `raw` | 各自拥有 | 所有权 |
| `ssl` `addPreSharedKey` | binder 直接写进 `out.Data()` | 在拷贝里算好，再 `discard` + `add_bytes` 换掉末尾 | `CBB` 只给只读视图；多一次 ClientHello 大小的拷贝 |
| `ssl` 扩展的第二个输出 | 非内层时两个输出是同一个 `CBB` | 传 `None`，扩展里 `out_compressible.unwrap_or(out)` | 不能同时有两个可变借用 |
| `ssl` `checkDuplicateExtensions`、`parseU16Array` | 先数再取 | 一遍收集 | 两遍只为定长分配，结果相同 |
| `ssl` 协商出的 ALPN | `string` 可装任意字节 | `String::from_utf8_lossy` | 只影响本地自己配置了非 UTF-8 的协议名 |
| `ssl` 处理 `rand.Read` 的错误 | 返回 `error` | 没有这个分支 | `rand_bytes` 不会失败（同 C） |
| `ssl` HelloRetryRequest 过滤 PSK、ECH 接受后换转录 | 原地改切片；结构体赋值 | `Vec::retain`；`mem::take` | 惯用写法 |
| `ssl` `checkECHConfirmation`、ECH 确认值比较 | `subtle.ConstantTimeCompare` | `crypto_memcmp` | 同 C |
| `ssl` ticket 的 `sessionID` | `crypto/sha256` | `fipsmodule::sha::sha256` | 本包自己的实现 |
| `ssl` `QUICConn` 的 `PeerTransportParameters` | 返回拷贝 | 返回借用 | 惯用写法 |
| `ssl` 测试：环境变量指定的外部 C++ 参考程序 | 有就另跑一遍 | 不翻；摘要对照照翻 | 没有这个程序 |
| `ssl` 测试：清零 / 改写输入以验证没有别名、`context` 取消、对 nil 调用 setter | 有 | 去掉 | 类型系统已保证；没有 `context`；没有 nil |
| `ssl` 测试 `TestECLeafUsesKeyConversionForm` | 改 `key.EC.ConvForm` 后期望 `SSL_R_BAD_ECC_CERT` | 改测压缩、非压缩两种 SPKI 都得到非压缩形式并通过 | `PKey` 不可变；解析器只产出非压缩形式，该错误分支没有测试走到 |
| `ssl` `doSendClientKeyExchange` 的预主密钥 | 不清零 | `SecretBytes`，释放时清零 | 同 C |
| `ssl` 状态机里必有的 `session` / `earlySession` | 为 nil 时空指针 panic | `expect("TLS: missing …")` | 状态机保证存在；缺失时两边都崩溃 |
| `ssl` 测试里靠多个 goroutine 或取消 `context` 的 9 个 | 并发、取消 | 先挂起（`ErrWantRead` / `ErrWantWrite`）再从同一线程继续；取消改为 `abort()` | 单序列；去掉的部分写在各测试的注释里 |
| `ssl` 测试 `TestCancelWhileSettingFatalDeadline` | 有 | 不翻 | 只测取消与设置写截止时间的竞争，这里两者都没有 |
| `ssl` 测试 `TestSharedContextOptions` | 比较压缩算法列表的地址 | 比较 `Rc<Context>` 是否同一个 | 列表随 `Context` 共享 |
| `net/ssl` 错误返回 | `error` 链 | 单个 `i32` 网络错误码，BoringSSL 的描述在 `handshake_error()` | 与第一期的套接字接口一致 |
| `net/ssl` 部分写后出错（`TestSocketBIOPartialWriteError`） | 同时返回已写长度和错误 | 只报错误，该测试不翻 | `i32` 装不下两者 |
| `net/ssl` 传输层 | 阻塞读写协程、`bufferedInput`、`ReadIfReady` 未实现时回退、`ObserveIdleTransport` | 都没有；对应的 4 个测试不翻 | `HostStream` 本来就是异步读写，且总有 `IsConnectedAndIdle` |
| `net/ssl` BIO 缓冲区 | `sync.Pool`，放回前清零 | 网络线程上最多留 4 块，不清零（只有密文）；空闲连接不占缓冲 | 清零的开销；读只追加，写只给宿主看环里有效的部分 |
| `net/ssl` BIO 读 | 一律先读进 17 KB 缓冲 | 缓冲已空而记录还缺 8 KB 以上时，直接读进记录缓冲 | 少一次拷贝；每次读的上限变成记录剩余长度，只影响本机的系统调用，线上字节不变 |
| `net/ssl` `defaultAESHardware` | x86 / arm 四种架构一律当作有 | 运行时探测 CPU（x86：AES、PCLMUL、SSSE3；arm64：AES、PMULL），32 位 arm 照 Go | C 的 `EVP_has_aes_hardware` 就是探测；它决定套件顺序，要与同一台设备上的 Chrome 一致 |
| `net/ssl` 进程级 `SSL_CTX` | 全局变量 | `thread_local` | `Rc` 不能跨线程；所有连接都在网络线程上 |
| `net/ssl` 取消 | `context` | 丢句柄或 `disconnect` 即取消；`TestSocketBIOHandshakeCancellation` 并入 `close_during_connect` 的用例 | 移植约定 |
| `net/ssl` `trust_anchor_ids` | 判断 `!= nil` | 判断非空 | 列表不会是「非 nil 的空」 |
| `net/ssl` ECH 公开名 | 校验时从连接上取 | 走校验回调的第 4 个参数 | 回调期间连接正被借用 |
| `net/ssl` QUIC 校验没给 runner | 无此情形 | `ERR_INVALID_ARGUMENT` | 参数是 `Option` |
| `net/ssl` `native_host_tls.rs` | 无 | 新增；`ThreadBound` 用了 `unsafe impl Send`：记录创建线程，换线程访问会 panic、换线程析构则泄漏 | 第一期的 `HostIo` 要求 `Send` |
| `net/ssl` 参考测试的对端 | 外部 C++ BoringSSL 服务端、C++ 套接字对照程序 | 进程内 `rustls`；ClientHello 摘要与 `testdata/socket_trace.txt` 取自 Go 基线的输出 | 没有那两个程序；`rustls` 做不到的（ALPS、ECH、X25519MLKEM768、CBC、RSA 密钥交换）由 `interop_test.rs` 连 `goserver` 覆盖，ALPS 除外 |
| `net/ssl` `TestQUICReference` | 对 C++ QUIC TLS 服务端 | 不翻；`boringssl/ssl/interop_test.rs` 的 `test_rustls_quic` 在下一层覆盖握手、密钥、重试请求、恢复、0-RTT | 没有那个程序 |
| `net/ssl` `TestObsoleteSSLStatusForCipherSuite`、两个基准测试 | 有 | 不翻；前者经 `is_tls_cipher_suite_allowed_by_http2` 的测试间接覆盖 | 被测函数在第一期文件里是私有的 |
<!-- diff-end -->

## 常数时间保证不了的位置

逐条来自各翻译者的清单与协调者的复核。

最后一列是反汇编核对的结果。做法：用客户端的发布配置（`opt-level` 默认、thin-LTO、单代码单元）编出测试程序，列出碰秘密的函数里每一个条件跳转和它前面的比较，
逐个对照源码判断来源（2026-12-22，rustc 1.98.0，aarch64-apple-darwin 与 x86_64-apple-darwin；普通 release 也各看了一遍）。
「两架构无」= 这两个目标上没有发现依赖秘密的条件跳转，也没有除法指令。这种核对的边界：
- 只对这个编译器版本和这份产物成立，换版本或换优化选项要重做；
- 只看条件跳转与除法，「用秘密当下标」靠读源码排除；
- 看的是 macOS 目标，安卓 arm64、Windows、32 位没有看（32 位客户端目前不发布）。

`crypto/aead` 的 AES-GCM、ChaCha20-Poly1305 用 ring，常数时间由 ring 自己的实现（BoringSSL 的汇编与同源 C）负责，不在下表里。
下表中 `chacha/poly1305.rs`、`aes/gcm_nohw.rs` 两行只对直接调用自译版的代码有意义。

| 文件 · 函数 | 原因 | 反汇编核对 |
|---|---|---|
| 全部 · 非 x86 / arm / riscv / loongarch 目标 | `value_barrier_*` 退回 `core::hint::black_box`，只是尽力而为 | 不适用 |
| `base64/base64.rs` · `decode_quad` | `a == 0xff \|\| …` 短路与按填充模式 `match`，泄露某组是否合法与填充形态；C 相同 | 源码即分支 |
| `base64/base64.rs` · `decode_update`、`decode_block` | 按输入是否空白分支；C 相同 | 源码即分支 |
| `base64/base64.rs` · `ascii_to_bin`、`constant_time_lt_args_8`、`constant_time_in_range_8` | 掩码无 `value_barrier`；C 相同 | 两架构无（内联进 `decode_quad` / `encode_block`，跳转只来自长度与源码里已有的合法性判断） |
| `curve25519/curve25519_fe.rs` · `fe_cswap`、`fe_cmov` | 掩码无 `value_barrier`；C 相同 | 两架构无（阶梯只剩循环边界，查表函数只有一次下标越界检查） |
| `curve25519/curve25519_64.rs` · `carry_mul`、`carry_square`、`carry_scmul_121666` | 依赖 64×64→128 乘法指令常数时间；C 相同 | 取决于硬件 |
| `curve25519/curve25519_32.rs` · 同名函数 | 依赖 32×32→64 乘法常数时间，个别老 32 位核不满足；C 在 32 位 ARM 优先用 NEON | 取决于硬件 |
| `curve25519` · 仅 debug / `overflow-checks` 构建 | `assert_fe*` 与溢出检查会对秘密值做恒不触发的比较 | release 不存在 |
| `chacha/poly1305.rs` · `Poly1305State::finish` | 末尾条件减法 `h & nb \| g & b` 无 `value_barrier`；C、Go 相同 | 两架构无 |
| `fipsmodule/aes/aes_nohw.rs` · 全部位运算 | 依赖编译器不引入分支；C 无屏障 | 两架构无（只有轮数、批数、长度） |
| `fipsmodule/aes/gcm_nohw.rs` · `gcm_mul64_nohw`、`gcm_init_nohw` | 掩码 / `carry` 无 `value_barrier`；乘法假定定长时间（64 位用 `u128`，32 位用 `u64`）；C 相同 | 两架构无（`gcm_gmult_nohw` 没有任何条件跳转） |
| `fipsmodule/mlkem/arithmetic.rs` · `reduce_once` | 掩码选择无 `value_barrier`，C 有意省略 | 两架构无（`decap768` 及其调用的函数只有定长循环） |
| `fipsmodule/mlkem/sampling.rs` · `scalar_centered_binomial_distribution_eta2` | 同上 | 两架构无 |
| `fipsmodule/mlkem/encoding.rs` · `compress`、`scalar_decode1` + `decompress(_, 1)` | 掩码无屏障；秘密比特乘 3329 理论上可变成分支；C 相同 | 两架构无 |
| `fipsmodule/mlkem` · `reduce_partial`、`compress` | 依赖 32×32→64 乘法常数时间 | 取决于硬件 |
| `bn/internal.rs` · `crypto_addc_w`、`crypto_subc_w`；`bn/generic.rs` · `mul_add_c` 系列；`bn/bn.rs` · `bn_num_bits_word` | 依赖编译器把比较编成标志位指令；C 无屏障 | 加减进位与 `mul_add_c`：两架构无。`bn_num_bits_word` 只剩内联副本，没有单独核对；两处调用都只处理公开值 |
| `bn/bn.rs` · `bn_num_bits`、`bn_minimal_width`；`bn/exponentiation.rs` · `bn_mod_exp_mont*` | 泄露前导零字数 / 对指数变长时间；C 相同 | 源码即如此，只用于公开值 |
| `tlscbc/tls_cbc.rs` · `remove_padding`、`copy_mac` | 循环里的掩码与 `good & (padding_length + 1)` 无屏障；C 相同 | 两架构无（最后按「填充与 MAC 是否都对」跳一次，C 也在此处公开） |
| `ec/ec_montgomery.rs` · `ec_gfp_mont_add` | 「两点相等」解密级后跳转，C 相同；常数时间标量乘走不到 | 源码即分支 |
| `ec/ec_impl.rs`、`ec/ecdh.rs` · 无穷远、在曲线上的检查 | 按结果跳转，C 相同；合法输入下结果固定 | 源码即分支 |
| `ec/{wnaf,ec,felem,oct,scalar}.rs` | 变长时间，只用于公开数据（验签、公钥解析） | 不适用 |
| `ec/simple_mul.rs` · 预计算表与临时点 | 不是时序问题：留在栈上不清零，C 相同 | 不适用 |
| `rsa/rsa_crypt.rs` · `rand_nonzero` | 对「随机填充字节是否为 0」分支；分布公开，C 相同并标了 declassify | 源码即分支 |
| `rsa/rsa_crypt.rs` · `encrypt_pkcs1` | 对 `f >= n` 分支；填充以 `00 02` 开头，结果恒为假，C 相同 | 源码即分支 |
<!-- ct-end -->

## 文件对应表

### `internal/boringssl/crypto`（Go 63 个源文件、25 个测试文件）

规则：Go 的 `目录/x.go` → Rust 的 `目录/x.rs`，`x_test.go` → `x_test.rs`，文件名不变。63 个源文件里 61 个这样一一对应，25 个测试文件全部对应，
每个 Go 测试函数都有同名（snake_case）的 Rust 测试（2026-12-22 用脚本核对）。

**没有单独对应文件的 2 个**：`tlscbc/sha1.go`、`tlscbc/md32_common.go` → 并入 `fipsmodule/sha/{sha1,md32_common}.rs`。

**Rust 侧新增**（Go 用了标准库，从 BoringSSL C 补翻）：

| Rust | 来源（C，`crypto/` 下） | 替代的 Go 标准库 |
|---|---|---|
| `internal.rs` | `internal.h`、`mem.cc`、`rand/` 的取随机数 | `crypto/subtle`、`crypto/rand` |
| `fipsmodule/sha/*` | `fipsmodule/sha`、`fipsmodule/digest/md32_common.h` | `crypto/sha1`、`sha256`、`sha512` |
| `fipsmodule/hmac/*` | `fipsmodule/hmac` | `crypto/hmac` |
| `fipsmodule/aes/*` | `fipsmodule/aes`（`aes_nohw`、`gcm_nohw` 可移植路径）、`fipsmodule/modes` | `crypto/aes`、`crypto/cipher` |
| `curve25519/curve25519_{fe,ge,64,32,tables}.rs` | `curve25519/`、`third_party/fiat` | `crypto/ecdh` 的 X25519 |
| `bn/*`（除 `bn_asn1.rs`、`convert.rs`） | `fipsmodule/bn` | `math/big` |
| `ec/{internal,builtin_curves,felem_impl,scalar_impl,ec_montgomery,simple,simple_mul,wnaf,ec_impl,oct_impl}.rs` | `fipsmodule/ec` | `crypto/elliptic` |
| `ec/ecdh.rs` | `ssl/ssl_key_share.cc` 的 `ECKeyShare` | `crypto/ecdh` |
| `fipsmodule/mlkem/encap.rs`（仅测试） | `fipsmodule/mlkem` | 无 |
| 各目录 `mod.rs`、`*_ring_test.rs`、`*/testdata` | Rust 侧模块声明、自译版与 `ring` 的交叉核对、测试向量 | 无 |

### `internal/boringssl/ssl`、`internal/net/ssl`

**`boringssl/ssl`（Go 45 个源文件、11 个测试文件）**：`x.go` → `x.rs`、`x_test.go` → `x_test.rs`，全部一一对应，文件名不变。

Rust 侧新增：`mod.rs`；`key_schedule_test.rs`、`ssl_key_share_test.rs`（与 `ring` 交叉核对）；`interop_test.rs`（与进程内 `rustls` 互通，含 QUIC 接口；
另有两个 `#[ignore]` 用例连外部服务端）；`extensions_test.rs` 末尾 3 个 `*_reference`（与 Go 基线逐字节对照的摘要）；`testdata/goserver/main.go`（Go `crypto/tls`
对端，手动用）；`testdata/proxy.pem`（来自 naiveproxy-go 的 `net/ssl` 测试证书）。

**`net/ssl`（Go 21 个源文件、11 个测试文件）**：feature `p_net_ssl`。naive 已改用这套握手（经 `ssl_connect_context.rs` 的两个接口）；第一期的宿主握手接口（`ssl_client_context.rs`、`ssl_client_socket_impl_io.rs`、`native_host_tls.rs`）只留给测试。

| Go | Rust | 说明 |
|---|---|---|
| `cert_compression.go`、`naive_proxy_bin.go`、`openssl_ssl_util.go`、`socket_bio_adapter{,_io}.go`、`ssl_client_session_cache.go`、`ssl_client_socket_impl.go`、`ssl_config_service.go` | 同名 `.rs` | |
| `ssl_client_context.go` | `native_client_context.rs`（`NativeClientContext`） | 原名已是第一期的宿主版 `ClientContext` |
| `ssl_client_socket_impl_io.go` | `ssl_client_socket_impl_native_io.rs` | 同上；Go 的 `Conn` 在这里叫 `SslClientSocketImpl` |
| `ssl_client_socket.go` 的 `CreateSSLClientSocket` | `native_client_context.rs` 的 `create_ssl_client_socket` | 接口本身用第一期的 |
| `next_proto.go`、`ssl_cipher_suite_names.go`、`ssl_client_socket.go`、`ssl_config.go`、`ssl_connection_status_flags.go`、`ssl_info.go` | 第一期已翻 | 直接用 |
| `proof_verifier_chromium.go`、`quic_chromium_client_session.go`、`quic_session_pool.go`、`tls_client_connection.go`、`tls_client_handshaker.go` | 同名 `.rs` | QUIC 胶水，还要 `p_quic_crypto`（会话 3 定义）才编译 |
| 无 | `native_host_tls.rs` | `impl HostTls for NativeClientContext`：第一期的 `ClientContext` 不改就能用上这套握手 |
| 无 | `interop_test.rs`、`native_host_tls_test.rs`、`cert_compression_test.rs`、`quic_crypto_config_test.rs` | 真实 TCP 互通与导出 ClientHello（`#[ignore]`，手动用）；适配器；证书压缩；QUIC 胶水 |

### 容易误判成问题的上游行为

- **False Start 期间关写端不起作用**：TLS 1.2 握手还没真正完成时 `SSL_shutdown` 静默成功、不发 close_notify（C、Go、Rust 一致）。要半关闭，先等收到第一个回应。
- **关了写端就不再收新票据**：`tls13_client.cc` 在写端已关时忽略 NewSessionTicket，之后不能恢复会话。
- **`*.badssl.com` 间歇断开**：对带 X25519MLKEM768 的大 ClientHello，`openssl s_client` 也约四成被断开，不带就不断；两种都偶尔超时。不是本实现的问题。

### 互通怎么复跑

`boringssl/ssl/testdata/goserver` 编成二进制后（`-max 12`、`-key rsa`、`-ech` 等参数见源码），用 `net/ssl/interop_test.rs` 三个 `#[ignore]` 用例，环境变量格式写在各用例的注释里：
`test_external_server`（本机或公网）、`test_external_ech`、`test_print_client_hello`。`reference_test.rs` 的 `test_tcp_reference_session_isolation_rsa` 用 `TLS_GOSERVER` 指定二进制。
