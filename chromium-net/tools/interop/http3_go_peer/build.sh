#!/bin/sh
# 用法：build.sh 输出路径
# 只用本机 Go 模块缓存编译（GOPROXY=off，不联网），不改模块缓存。quic-go 没有公开
# “先攒着、一次发出”和“临时加发并发流额度”的入口，所以把它复制到临时目录补上再编。
# QPACK 静态表直接取自缓存里的 quic-go/qpack。
set -eu
out=$1
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GOPROXY=off GOFLAGS=-mod=mod
cache=$(go env GOMODCACHE)/github.com/quic-go
quic=$work/quic-go
cp -R "$cache/quic-go@v0.59.1" "$quic"
chmod -R u+w "$quic"
cp "$here/go.mod" "$here/main.go" "$here/qpack.go" "$here/trace.go" "$work/"
sed -n '/^var staticTableEntries/,/^}/p' "$cache/qpack@v0.6.0/static_table.go" > "$work/table"
{ echo "package main"; echo; cat "$work/table"; } > "$work/static_table.go"

awk '
/^type framer struct \{$/ { print; print "\tcorked atomic.Bool"; next }
/^import \($/ { print; print "\t\"sync/atomic\""; next }
{ print }
/^func \(f \*framer\) HasData\(\) bool \{$/ { print "\tif f.corked.Load() {\n\t\treturn false\n\t}" }
/^\) \(\[\]ackhandler.Frame, \[\]ackhandler.StreamFrame, protocol.ByteCount\) \{$/ { append = 1 }
append && /^\tf.controlFrameMutex.Lock\(\)$/ {
    print "\tif f.corked.Load() {\n\t\tf.controlFrameMutex.Unlock()\n\t\treturn frames, streamFrames, 0\n\t}"
    append = 0
}' "$cache/quic-go@v0.59.1/framer.go" > "$quic/framer.go"

cat > "$quic/interop_hooks.go" <<'GO'
package quic

import (
	"github.com/quic-go/quic-go/internal/protocol"
	"github.com/quic-go/quic-go/internal/wire"
)

// Between Cork and Uncork the connection sends nothing but acknowledgements,
// so the writes in between share a packet, in order.
// The lock keeps out a packet that is being filled: it would take only the first of the writes.
func (c *Conn) Cork() {
	c.framer.controlFrameMutex.Lock()
	defer c.framer.controlFrameMutex.Unlock()
	c.framer.corked.Store(true)
}

func (c *Conn) Uncork() {
	c.framer.corked.Store(false)
	c.scheduleSending()
}

// GrantStreams raises the limit of a connection that started without any.
func (c *Conn) GrantStreams(n uint64) {
	m := c.streamsMap.incomingBidiStreams
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.maxNumStreams = n
	m.maxStream = protocol.StreamNum(n).StreamID(protocol.StreamTypeBidi, protocol.PerspectiveClient)
	m.queueMaxStreamID(&wire.MaxStreamsFrame{Type: protocol.StreamTypeBidi, MaxStreamNum: protocol.StreamNum(n)})
}
GO
cd "$work"
go mod edit -replace github.com/quic-go/quic-go="$quic"
go build -o "$out" .
