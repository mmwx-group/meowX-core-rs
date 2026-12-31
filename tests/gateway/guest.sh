#!/bin/sh
# Only run inside the disposable guest created for this test.
set -eu
test -f /gateway-fixture
test "$(cat /proc/1/comm)" = init || test "$(cat /proc/1/comm)" = busybox
conf=/etc/meowx/fixture.yaml
core() { /meowx-core -d /etc/meowx -f "$conf" "$@"; }
if [ "${1-}" != desktop ]; then
core -v
core -t
echo 'tproxy-port: 99990' >/tmp/bad.yaml
if /meowx-core -d /etc/meowx -f /tmp/bad.yaml -t; then exit 1; fi
test ! -e /etc/meowx/gateway-selected.json
fi
for side in lan wan; do
    /bin/ip link add "$side"0 type veth peer name "$side"1
    /bin/ip link set "$side"1 netns "$side"
    /bin/ip link set "$side"0 up
    /bin/ip netns exec "$side" /bin/ip link set lo up
    /bin/ip netns exec "$side" /bin/ip link set "$side"1 up
done
/bin/ip addr add 10.23.4.1/24 dev lan0
/bin/ip addr add 192.0.2.1/24 dev wan0
/bin/ip netns exec lan /bin/ip addr add 10.23.4.2/24 dev lan1
/bin/ip netns exec lan /bin/ip route add default via 10.23.4.1
/bin/ip netns exec wan /bin/ip addr add 192.0.2.2/24 dev wan1
/bin/ip netns exec wan /probe serve >/origin.log 2>&1 &
/bin/ip rule add fwmark 1 lookup 100
/bin/ip route add local 0.0.0.0/0 dev lo table 100
nft -f - <<'NFT'
table inet fixture {
    chain pre {
        type filter hook prerouting priority mangle; policy accept;
        iifname { "lo", "lan0" } ip daddr 192.0.2.2 meta l4proto { tcp, udp } counter tproxy ip to :9888 meta mark set 1 accept
    }
    chain out {
        type route hook output priority mangle; policy accept;
        ip daddr 192.0.2.2 meta mark 666 udp dport 5353 counter return
        ip daddr 192.0.2.2 meta mark 666 tcp dport 8443 counter return
        ip daddr 192.0.2.2 meta mark 666 tcp dport 18083 counter return
        ip daddr 192.0.2.2 meta mark 666 tcp dport 18080 counter return
        ip daddr 192.0.2.2 meta mark 666 udp dport { 18081, 18082 } counter return
        meta mark 666 return
        ip daddr 192.0.2.2 meta l4proto { tcp, udp } counter meta mark set 1
    }
}
NFT
if [ "${1-}" = desktop ]; then
    trap 'cat /origin.log; nft list table inet fixture' EXIT
    mkdir /tmp/desktop
    cp "$conf" /tmp/desktop/config.yaml
    chown -R 65534:65534 /tmp/desktop
    /desktop-probe unprivileged
    /desktop-probe
    test "$(nft list chain inet fixture out | grep -c 'counter packets [1-9]')" -ge 5
    echo 'Confirmed marked desktop DNS, proxy, direct TCP/UDP and unmarked client output'
    exit 0
fi
start() {
    /meowx-core -d /etc/meowx -f "$conf" >>/gateway.log 2>&1 &
    pid=$!
    sleep 2
    kill -0 "$pid"
}
start
mkdir -p /tmp/agh
/AdGuardHome -c /agh.yml -w /tmp/agh --no-check-update >/agh.log 2>&1 &
agh=$!
sleep 3
tail -10 /agh.log
netstat -nlut
trap 'cat /origin.log; nft list table inet fixture' EXIT
/probe dns 1054
/bin/ip netns exec lan /probe traffic
/probe traffic
/probe api
/bin/ip netns exec lan /probe reject
/probe accept
cp "$conf" /tmp/good
cp /tmp/bad.yaml "$conf"
/probe reload-failed
cp /tmp/good "$conf"
kill -HUP "$pid"
sleep 1
/bin/ip netns exec lan /probe traffic
/probe dns 53
kill "$agh"
kill -TERM "$pid"
wait "$pid"
sed -i 's/127.0.0.1:1054/0.0.0.0:1053/' "$conf"
start
/probe dns 1053
kill -TERM "$pid"
wait "$pid"
sed -i '/^  nameserver:/,+1 s#192.0.2.2:5353#https://192.0.2.2:8443/dns-query#' "$conf"
cat /tmp/roots >>"$conf"
start
/probe dns 1053
kill -TERM "$pid"
wait "$pid"
test "$(nft list chain inet fixture out | grep -c 'counter packets [1-9]')" -eq 6
echo 'Confirmed marked DNS, DoH, proxy, direct TCP/UDP and unmarked client output'
