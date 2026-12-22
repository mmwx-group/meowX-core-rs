#!/bin/sh
# 用法：build.sh 输出路径
# 只用本机 Go 模块缓存编译（GOPROXY=off，不联网）。quic-go 没有公开“立刻更新密钥”和
# “发两张票据”的入口，所以先把它复制到临时目录补上，再用 replace 指过去；标准库 crypto/tls
# 不许一条连接发两次票据，用 -overlay 在编译时去掉这处检查。模块缓存和 Go 安装目录都不改。
set -eu
out=$1
here=$(cd "$(dirname "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GOPROXY=off GOFLAGS=-mod=mod
cached=$(go env GOMODCACHE)/github.com/quic-go/quic-go@v0.59.1
quic=$work/quic-go
cp -R "$cached" "$quic"
chmod -R u+w "$quic"
cp "$here/go.mod" "$here/main.go" "$work/"

awk '
/^var FirstKeyUpdateInterval uint64 = 100$/ {
    print "var FirstKeyUpdateInterval uint64 = 1 << 40\n\nvar RequestKeyUpdate atomic.Bool"
    next
}
{ print }
/^func \(a \*updatableAEAD\) shouldInitiateKeyUpdate\(\) bool \{$/ {
    print "\tif a.updateAllowed() && RequestKeyUpdate.CompareAndSwap(true, false) {\n\t\treturn true\n\t}"
}' "$cached/internal/handshake/updatable_aead.go" > "$quic/internal/handshake/updatable_aead.go"

awk '
/^func \(h \*cryptoSetup\) GetSessionTicket\(\)/ { print "var TwoTickets bool\n"; in_ticket = 1 }
in_ticket && /^\t\t\tif ticket != nil \{$/ { print "\t\t\tif ticket != nil && !TwoTickets {"; next }
in_ticket && /^\t\t\tticket = ev.Data$/ { print "\t\t\tticket = append(ticket, ev.Data...)"; next }
in_ticket && /^\tvar ticket \[\]byte$/ {
    print "\tif TwoTickets {"
    print "\t\tif err := h.conn.SendSessionTicket(tls.QUICSessionTicketOptions{"
    print "\t\t\tEarlyData: h.allow0RTT,"
    print "\t\t\tExtra:     [][]byte{addSessionStateExtraPrefix(h.getDataForSessionTicket())},"
    print "\t\t}); err != nil {\n\t\t\treturn nil, err\n\t\t}\n\t}"
}
/^}$/ { in_ticket = 0 }
{ print }' "$cached/internal/handshake/crypto_setup.go" > "$quic/internal/handshake/crypto_setup.go"

cat > "$quic/interop_hooks.go" <<'GO'
package quic

import "github.com/quic-go/quic-go/internal/handshake"

func RequestKeyUpdate()    { handshake.RequestKeyUpdate.Store(true) }
func SetTwoTickets(v bool) { handshake.TwoTickets = v }
GO
cd "$work"
go mod edit -replace github.com/quic-go/quic-go="$quic"
tls=$(go env GOROOT)/src/crypto/tls/quic.go
sed 's/^\tif q.sessionTicketSent {$/\tif false {/' "$tls" > "$work/tls_quic.go.txt"
printf '{"Replace": {"%s": "%s"}}' "$tls" "$work/tls_quic.go.txt" > overlay.json
go build -overlay overlay.json -o "$out" .
