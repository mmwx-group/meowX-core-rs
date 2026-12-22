# 证书校验器与根证书库移植说明（`boringssl/pki`、`net/cert`）

本文件是 `PORTING.md` 的补充，只管这两个目录；`PORTING.md` 的约定全部适用，这里写的是它没定的部分。

| 项 | 值 |
|---|---|
| Go 基线 | naiveproxy-go `e610e4928f72da59ab49c95fa8ff5adf03e3e6b4` 的 `internal/boringssl/pki`、`internal/net/cert` |
| `pki` 的上游 | BoringSSL `pki/`，提交 `ac39ea6853833c1f18fd23614091d11855e71752`（NaiveProxy v154.0.8037.49-5 的 DEPS 所钉） |
| `net/cert` 的上游 | NaiveProxy v154.0.8037.49-5 的 `src/net/cert` |
| 许可证 | `pki` 按 Apache-2.0（`licenses/boringssl.txt`），`net/cert` 按 BSD-3-Clause（`LICENSE`） |
| 密码学 | 全部来自会话 (1) 的 `internal/boringssl/crypto`，本目录不实现任何原语 |

## 模块与开关

| Go 包 | Rust 目录 | feature |
|---|---|---|
| `internal/boringssl/pki/der` | `src/internal/boringssl/pki/der/` | `p_pki_der` |
| `internal/boringssl/pki`（不验签的部分） | `src/internal/boringssl/pki/` | `p_pki_parse` |
| `internal/boringssl/pki`（验签、路径校验与构建、OCSP、MTC） | 同上 | `p_pki` |
| `internal/net/cert` | `src/internal/net/cert/` | `p_net_cert` |

`p_cert_all` 是全部；合并时把它并进 `p_all`。

公用文件里本会话加的行：

- `Cargo.toml`：`[features]` 里 `# [会话2/证书]` 注释下的五行；`[dev-dependencies]` 里 `# [会话2/证书]` 注释下的 `rustls`、`webpki-roots`（只给对照测试用）。
- `src/internal/mod.rs`：`#[cfg(any(feature = "p_bssl_internal", feature = "p_pki_der"))] pub mod boringssl;`（与会话 (1) 合用一行）。
- `src/internal/boringssl/mod.rs`：`#[cfg(feature = "p_pki_der")] pub mod pki;`。
- `src/internal/net/mod.rs`：`#[cfg(feature = "p_net_cert")] pub mod cert;`。
- `licenses/boringssl.txt`（与会话 (1) 的同一份）。

## 翻译约定（补充）

### 文件头

`pki` 的文件前两行照抄 Go 文件，第三行把 `Go translation of` 换成 `Rust translation of`，末尾加 `(via naiveproxy-go e610e492)`：

```rust
// Copyright 2015 The Chromium Authors
// Licensed under the Apache License, Version 2.0. See licenses/boringssl.txt.
// Rust translation of BoringSSL pki/input.{h,cc} at ac39ea6853833c1f18fd23614091d11855e71752 (via naiveproxy-go e610e492).
```

`net/cert` 的文件按 `PORTING.md` 的写法。

### `der::Input`

Go 的 `der.Input` 是 `[]byte`，靠垃圾回收让切片活着；C++ 的是借用视图，靠调用方留着 `CRYPTO_BUFFER`。
Rust 的 `der::Input` 是**自己持有底层存储的只读切片视图**（`Arc<[u8]>` 或 `&'static [u8]` 加区间）：
`clone()`、`subspan()` 都不复制字节，没有生命周期参数，`Send + Sync`，`Deref<Target = [u8]>`。

| Go | Rust |
|---|---|
| 参数 `x der.Input` | `x: &Input` |
| 字段、局部变量、返回值 `der.Input` | `Input`（要留下就 `.clone()`） |
| `var x der.Input` / `nil` | `Input::default()`（空视图） |
| `*der.Input`（可空） | `Option<Input>` |
| `der.Input(kFooOid)`、字面量 | 常量本身就是 `Input`：`&K_FOO_OID`；字面量用 `Input::from_static(&[..])` |
| `x.Equal(y)` / `bytes.Equal(x, y)` | `x == y`（`Input` 与 `Input`、`[u8]`、`&[u8]`、`[u8; N]` 都能比） |
| `x[i]`、`len(x)`、`for _, c := range x` | `x[i]`、`x.len()`（或 `x.size()`）、`for &c in x.iter()` |
| `x[a:b]` 要留下的 | `x.subspan(a, b - a)`；只读一下的用 `&x[a..b]` |
| `string(x)` 当 map 键 | 直接用 `Input` 当键（实现了 `Ord`、`Hash`） |
| 外面进来的 `[]byte` 变成 `der.Input` | `Input::copy_from_slice(b)`（复制一次）或 `Input::from(vec)` / `Input::from_arc(arc)`（不复制） |
| 从 `CBS` 读出来的子切片要留成 `Input` | `input.slice_ref(cbs.data())`（`cbs` 必须是在读 `input` 的那块数据） |

### 出参与返回值

- C 风格的「返回 `bool` + 出参」**照原样**：`func ParseX(in der.Input, out *T) bool` → `pub fn parse_x(input: &Input, out: &mut T) -> bool`，
  调用处先 `let mut v = T::default();`。这样 `if !a(..) || !b(..) { return false }` 的连写与提前返回可以逐行对上，
  失败前对出参的部分写入也与上游一致。会话 (1) 的 `bytestring` 是同一个约定。
- 可以传 `nil` 的出参 → `Option<&mut T>`。
- Go 的多返回值 `(T, bool)` → `Option<T>`；`(T, error)` → `Result`。
- 返回可空指针的工厂（`CreateGeneralNames(...) *GeneralNames`）→ `Option<Box<T>>`，被共享的（`*ParsedCertificate`）→ `Option<Arc<T>>`。

### 指针、共享与接口

| Go | Rust |
|---|---|
| `*ParsedCertificate`（参数） | `&Arc<ParsedCertificate>`；可空的 `Option<&Arc<ParsedCertificate>>` |
| `*ParsedCertificate`（字段、返回值） | `Arc<ParsedCertificate>` / `Option<Arc<ParsedCertificate>>` |
| `ParsedCertificateList` | `pub type ParsedCertificateList = Vec<Arc<ParsedCertificate>>;`，出参是 `&mut ParsedCertificateList` |
| 指针相等 `a == b` | `Arc::ptr_eq(a, b)` |
| `errors *CertErrors`（上游保证非空的） | `errors: &mut CertErrors` |
| `errors *CertErrors`（上游允许 `nil`，函数里有 `if errors == nil` 的） | `errors: Option<&mut CertErrors>`，函数开头照上游换成本地的临时对象 |
| 小的可选标量 `*uint8` | `Option<u8>` |
| 接口（`TrustStore`、`CertIssuerSource`、`CertPathBuilderDelegate`、`SignatureVerifyCache`、`CertErrorParams`…） | `pub trait`，方法收 `&self`；参数里是 `&dyn Trait`，被持有的是 `Arc<dyn Trait>`（要跨线程的加 `Send + Sync` 约束） |
| 接口值可为 `nil` | `Option<&dyn Trait>` / `Option<Arc<dyn Trait>>` |

`pki` 整层是普通的同步代码：结构体方法收 `&self` / `&mut self`，不用 `Rc` / `RefCell`。一次校验在一个线程上从头跑到尾，
跨线程共享的只有不可变的 `Arc<ParsedCertificate>` 与信任存储。

`net/cert` 里跑在网络序列上的对象（`Verifier` 的缓存与合并任务、`Request`）按 `PORTING.md`「对象模型」：`Rc` + 各字段 `Cell` / `RefCell`，
回调里的自身引用用 `Weak`。交给工作线程的只有不可变的配置（`Arc`）与请求参数。

### 字符串

- Go 的 `string` 里装**任意字节**的 → `Vec<u8>` / `&[u8]`：PEM 与 base64 的数据、`der` 与 `pki` 各字符串解析函数的输出、
  邮件地址、`net/cert` 的 `CertPrincipal` 各字段。规范化后的名称（`normalized_subject`、`normalized_issuer`）是 `Input`。
- 确定是 ASCII / UTF-8 的（RFC 2253 文本、DNS 名、调试字符串、错误标识）→ `String` / `&str`。
- `CertErrorID` 是 `pub struct CertErrorID(pub &'static str);`，按字符串内容比较（同 Go；C++ 是比地址，同一标识只有一个定义，结果相同）。

### 常量

- `constants.go` 里 `kFooOid = "\x55\x04\x03"` 这类 → `pub(super) static K_FOO_OID: Input = Input::from_static(&[0x55, 0x04, 0x03]);`
  （Go 里是包内可见，按可见性规则用 `pub(super)`；`net/cert` 要用到的由 `pki` 里已有的导出别名提供）。
- 名字机械转换：`kTypeCommonNameOid` → `K_TYPE_COMMON_NAME_OID`，`kCertificateRevoked` → `K_CERTIFICATE_REVOKED`，导出别名 `ErrCertificateRevoked` → `ERR_CERTIFICATE_REVOKED`。

### 测试

- 参考测试的期望摘要照抄 Go。摘要用会话 (1) 的 SHA-256 算（Go 里用的是标准库）。
- 需要外部进程的分支（环境变量 `BORINGSSL_PKI_REFERENCE`、`BORINGSSL_DER_REFERENCE` 指向 C++ 参考程序）不翻，只保留「与钉住的摘要比」这一支。
  `TestPKIExternalBundle`（`BORINGSSL_PKI_BUNDLE` 指向额外证书包，Go 里默认跳过）整个没翻。
- `net/cert` 里两个只能与 C++ 外部进程比的 `*Reference` 测试，改为与 Go 基线对同一批输入算出的摘要比。
- `FuzzCertificateList` 改成对种子做固定变异的普通测试。
- `chain_test.rs` 的测试签名用会话 (1) 的 `ec` / `bn` 算（Go 用 `crypto/elliptic`、`math/big`）。
- 调试摘要不一致时：在 Go 基线的测试里把每个用例的输出行打印出来，与 Rust 的逐行比（见「怎么对照 Go 基线」）。

## 怎么对照 Go 基线

Go 基线零第三方依赖，本机装了 Go 就能直接跑：`cd <naiveproxy-go> && go test ./internal/boringssl/pki/... ./internal/net/cert/...`。
参考测试是「逐用例生成一行文本，全部行算一个 SHA-256」。摘要对不上时在 Go 测试里临时加一行把各用例的文本写到文件，
Rust 侧同样写出来，`diff` 即可定位到具体用例与字段。

## 与 Go 基线的差异

（逐条登记：位置、Go 的做法、Rust 的做法、原因。）

| 位置 | Go | Rust | 原因 |
|---|---|---|---|
| `der/input.rs` `Input` | `[]byte` 切片 | 持有 `Arc<[u8]>` / `&'static [u8]` 的视图 | 见上「`der::Input`」 |
| `der/input.rs` `ByteReader::read_bytes` | `n int`，先判 `n < 0` | `n: usize`，没有负数分支 | 长度在 Rust 里无符号 |
| `der/parser.rs` `Parser` | 字段 `cbs bs.CBS` | 字段 `data: Input`（未读部分），每次操作在它上面开一个 `CBS` | `CBS<'a>` 是借用游标，`Parser` 要能脱离调用栈保存 |
| `net/cert/trust_store_chrome.rs` `init` | 参数 `certsAreStatic` 决定复不复制 | 没有这个参数 | `Input` 自带存储 |
| `trust_store_chrome.rs` `anchor_extra_data` | 以字符串为键的 map | `BTreeMap<Input, _>` | 重复插入保留首键、替换值，与上游的 `flat_map` 一致 |
| `system_trust_store.rs` | 另存两个 collection | 由 `local: Option<..>` 推出 | 内容完全由有没有自带根决定 |
| `multi_threaded_cert_verifier.rs` | `context.Context` 取消 | `StopFlag`（`Arc<AtomicBool>`），停下时返回 `ERR_ABORTED` | 没有 context；调用方此时已取消，看不到这个值 |
| `Verifier::verify` | 运行时检查 `result` / `callback` 为 `nil` | 由类型排除 | |
| `coalescing_cert_verifier.rs` | 侵入式链表 | `VecDeque` | 顺序相同 |
| 校验时间 | `time.Time`（纳秒） | `Time`（微秒） | 上游 C++ 的 `base::Time` 就是微秒 |

## 根证书库

| 项 | 值 |
|---|---|
| 来源 | Chromium `net/data/ssl/chrome_root_store/`（NaiveProxy v154.0.8037.49-5），经 Go 基线的 `chrome_root_store_data.go` 与 `chrome_root_store.bin` |
| 版本 | **Chrome Root Store v39**（`CHROME_ROOT_STORE_VERSION`） |
| 内容 | 115 个信任锚（47 个带版本 / SCT 约束，28 个有 trust anchor ID）、58 条 EV 根元数据 |
| 封锁名单 | `SPKIBlockList.bin`、`KnownInterceptionList.bin`（SHA-256 排序表，同一版本） |

更新办法：先把 naiveproxy-go 更新到新版本（它的数据由上游的 `root_store.textproto` / `root_store.certs` 生成），然后

```bash
python3 tools/gen_chrome_root_store.py <naiveproxy-go 根目录>
```

它重写 `src/internal/net/cert/chrome_root_store_data.rs` 并复制三个 `.bin`，不要手改这些文件。之后跑
`cargo test --no-default-features --features p_net_cert net::cert`：根的数量、版本与摘要变了的断言按 Go 的新值改。
带约束的根看的是 `version_info` 里的产品版本，所以根证书库要与产品版本一起更新，不要只更新其中一个。
`pki` 的 OID 等常量由 `tools/gen_pki_constants.py` 生成。

## 与内核现有 rustls 路径的对照

内核（`src/transport.rs`）用 rustls 的标准校验器（ring）加 `webpki-roots` 1.0.12。`rustls_comparison_test.rs` 把同一条链交给两边：

- `testdata/public_chains.pem`：68 个公网站点在 2026-12-22 发来的链（167 张不同的证书），校验时间固定在当天。**两边接受 / 拒绝的结论全部一致**：59 个接受，9 个拒绝。
- `testdata/negative_chains.pem`：`tools/gen_negative_chains.py` 生成的 23 条链，覆盖过期、未生效、根不受信、名称约束、用途、路径长度、弱签名算法等；
  主机名不匹配、换根、改签名在测试里直接构造。
- 这 91 条链的完整结果（错误码、状态位、选中的路径、根编号、OCSP 状态）与 Go 基线逐行相同，测试里固定了摘要。

已知的结论差别：

| 情形 | 本模块 | rustls 路径 | 原因 |
|---|---|---|---|
| 链里有 1024～2047 位的 RSA 公钥签名 | 接受 | 拒绝 | Chromium 的下限是 1024 位（`ERR_CERT_WEAK_KEY` 只管更短的），ring 只验 2048 位以上。公共 CA 不会签，只影响自建 CA |
| 服务器漏发中间证书，而中间证书是 WR1～4、WE1～4、AE1、E7～9、R12～14 | 接受 | 拒绝 | Chrome 根证书库把它们直接列为信任锚 |
| 只能链到下面「只有 Chrome 信任」的根 | 接受 | 拒绝 | 两份根证书库不同 |
| 只能链到下面「只有 Mozilla 信任」的根 | 拒绝 | 接受 | 同上 |

- 只有 Chrome v39 信任的根（不算上面那些中间证书）：Buypass Class 2 / Class 3 Root CA、Certigna Root CA、DigiCert Trusted Root G4、QuoVadis Root CA 3 G3
  （这五个都带「只认某日之前的 SCT」的约束，但这一层没有 CT，约束不起作用）、emSign ECC Root CA - G3。
- 只有 webpki-roots 1.0.12 信任的根：BJCA Global Root CA1 / CA2、Certum Trusted Network CA 2、GTS Root R3、Hellenic Academic RootCA 2015（RSA 与 ECC）、
  IdenTrust Public Sector Root CA 1、NetLock Arany、SECOM TLS ECC / RSA Root CA 2024、SecureSign Root CA14 / CA15、Starfield Services Root CA - G2、
  Telia EC / RSA TLS Root CA v3、TrustAsia Global Root CA G3 / G4、TWCA Root Certification Authority。

接入时要注意：给 `Verifier::new(Some(PEM 包))` 时，包里的根**替换**内嵌的根（照上游）；内核 `src/transport.rs` 的 `extra_roots` 是在 Mozilla 根之外**追加**。

拒绝的原因码也可能不同（同一条链有几处毛病时先报哪个），例如 `sha1-2017.badssl.com`：本模块报 `ERR_CERT_INVALID`，rustls 报过期。
对照用的是 crates.io 的 rustls 0.23.49，内核用的是 0.23.46 的 fork；做路径校验的 rustls-webpki 都是 0.103.17。

## 上游客户端路径里就没有的

- **在线吊销检查**：不查 OCSP / CRL，也不下载 CRLSet；只有内嵌的封锁名单，以及校验服务器装订的 OCSP 响应。`revoked.badssl.com` 两边都接受。
- **CT**：用的是 `DoNothingCTVerifier` 与默认策略，不解析 SCT、不要求 CT，根的 `sct_not_after` 约束因此不生效。
- **AIA 补链**：没有取中间证书的网络通道（`incomplete-chain.badssl.com` 两边都拒绝）。
- **系统 / 用户安装的根**：不读操作系统的信任库；只有内嵌的根，或调用方给的 PEM 包。

## 文件对应表

Go 的 `internal/<目录>/<名>.go` 对应 `src/internal/<目录>/<名>.rs`，名字相同，下面只列名字。

| 目录 | 代码 | 单测 |
|---|---|---|
| `boringssl/pki/der` | `encode_values`, `input`, `parse_values`, `parser` | `parser_test` |
| `boringssl/pki` | `cert_error_params`, `cert_errors`, `cert_issuer_source`, `cert_issuer_source_static`, `certificate_policies`, `common_cert_errors`, `constants`, `extended_key_usage`, `general_names`, `ip_util`, `merkle_tree`, `name_constraints`, `ocsp`, `ocsp_verify`, `parse_certificate`, `parse_name`, `parsed_certificate`, `path_builder`, `path_iter`, `path_verifier`, `pem`, `revocation_util`, `signature_algorithm`, `simple_path_builder_delegate`, `string_util`, `trust_store`, `trust_store_collection`, `trust_store_in_memory`, `valid_policy_graph`, `verify_certificate_chain`, `verify_mtc`, `verify_name_match`, `verify_signed_data` | `chain_test`, `digest_reference_test`, `fixtures_test`, `ocsp_test`, `public_key_test`, `reference_test`, `verify_certificate_chain_test`, `verify_signed_data_test` |
| `net/cert` | `asn1_util`, `caching_cert_verifier`, `cert_status_flags`, `cert_status_flags_list`, `cert_verifier`, `cert_verify_proc`, `cert_verify_proc_builtin`, `cert_verify_proc_trust_store`, `cert_verify_result`, `chrome_root_store_data`, `coalescing_cert_verifier`, `crl_set`, `ct_policy_enforcer`, `ev_root_ca_metadata`, `evp`, `expiring_cache`, `multi_threaded_cert_verifier`, `revocation_checker`, `system_trust_store`, `trust_store_chrome`, `x509_cert_types`, `x509_certificate`, `x509_util` | `caching_cert_verifier_test`, `cert_status_flags_test`, `cert_verify_proc_test`, `certificate_list_test`, `coalescing_cert_verifier_test`, `evp_test`, `revocation_checker_test`, `trust_store_chrome_test`, `x509_cert_types_test` |

例外：

| Go | Rust | 说明 |
|---|---|---|
| `net/cert/certificate_list_fuzz_test.go` | `net/cert/certificate_list_test.rs` | 合并进去 |
| （无） | 各目录的 `mod.rs` | Rust 的模块声明 |
| （无） | `net/cert/rustls_comparison_test.rs`、`testdata/{public,negative}_chains.pem` | 与 rustls 的对照 |
| 各 `testdata/`、三个 `.bin` | 同名 | 原样复制 |
