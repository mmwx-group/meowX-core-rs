#![no_main]
// 整份订阅配置（YAML 解析、节点、组、规则、DNS 编译）
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    meow_rust_tunnel::fuzzing::config(data);
});
