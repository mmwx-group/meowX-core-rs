// 设备中继互通测试的辅助程序：用官方 tailscale 的 udprelay.Server（BSD-3，以依赖引入，不拷源码）当中继。
// 编：cd tests/peer-relay-fixture && go mod tidy && go build -o relayfixture .
// 跑：MEOWX_RELAY_FIXTURE=$PWD/relayfixture cargo test --locked --lib peer_relay -- --include-ignored
// 本机没有网络时可以加 replace tailscale.com => <官方源码目录>，并 GOFLAGS=-mod=mod GOPROXY=off 用模块缓存。
module relayfixture

go 1.26

require tailscale.com v1.105.0
