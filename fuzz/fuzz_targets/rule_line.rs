#![no_main]
// 订阅里的规则行（含 AND/OR/NOT 嵌套、SUB-RULE、正则）
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok(line) = std::str::from_utf8(data) {
        meow_rust_tunnel::fuzzing::rule_line(line);
    }
});
