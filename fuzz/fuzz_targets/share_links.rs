#![no_main]
// 节点集的分享链接列表（vless://、vmess://、ss://… 及其 Base64 整体）
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    meow_rust_tunnel::fuzzing::share_links(data);
});
