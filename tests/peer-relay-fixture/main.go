// 本机联调用：用官方 tailscale 的 udprelay.Server（BSD-3）当设备中继，给 Rust 内核的使用方协议做互通测试。
// 用法：relayfixture <端口>；标准输入每行「两端 disco 公钥（十六进制）」，标准输出每行一份分配结果 JSON。
package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"go4.org/mem"
	"tailscale.com/disco"
	"tailscale.com/net/udprelay"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
	"tailscale.com/types/views"
	"tailscale.com/util/usermetric"
)

func discoKey(s string) key.DiscoPublic {
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		panic("bad disco key")
	}
	return key.DiscoPublicFromRaw32(mem.B(b))
}

func main() {
	port, _ := strconv.Atoi(os.Args[1])
	s, err := udprelay.NewServer(logger.Discard, uint16(port), true, new(usermetric.Registry), nil)
	if err != nil {
		panic(err)
	}
	s.SetStaticAddrPorts(views.SliceOf([]netip.AddrPort{netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port))}))
	fmt.Println("ready")
	in := bufio.NewScanner(os.Stdin)
	for in.Scan() {
		f := strings.Fields(in.Text())
		if len(f) == 2 && f[0] == "parse" {
			// Rust 编的 disco 明文（类型 + 版本 + 内容）交给官方解析器
			b, _ := hex.DecodeString(f[1])
			m, err := disco.Parse(b)
			if err != nil {
				fmt.Println(`{"error":` + strconv.Quote(err.Error()) + `}`)
				continue
			}
			out, _ := json.Marshal(map[string]any{"type": fmt.Sprintf("%T", m), "msg": m})
			fmt.Println(string(out))
			continue
		}
		if len(f) == 3 && f[0] == "marshal-response" {
			// 官方编的分配应答（明文），交给 Rust 解析
			se, err := s.AllocateEndpoint(discoKey(f[1]), discoKey(f[2]))
			if err != nil {
				panic(err)
			}
			m := &disco.AllocateUDPRelayEndpointResponse{Generation: 77, UDPRelayEndpoint: disco.UDPRelayEndpoint{
				ServerDisco: se.ServerDisco, ClientDisco: se.ClientDisco, LamportID: se.LamportID, VNI: se.VNI,
				BindLifetime: se.BindLifetime.Duration, SteadyStateLifetime: se.SteadyStateLifetime.Duration,
				AddrPorts: append(se.AddrPorts, netip.MustParseAddrPort("[2001:db8::7]:40000")),
			}}
			fmt.Println(hex.EncodeToString(m.AppendMarshal(nil)))
			continue
		}
		if len(f) == 1 && f[0] == "sessions" {
			out, _ := json.Marshal(s.GetSessions())
			fmt.Println(string(out))
			continue
		}
		se, err := s.AllocateEndpoint(discoKey(f[0]), discoKey(f[1]))
		if err != nil {
			fmt.Println(`{"error":` + strconv.Quote(err.Error()) + `}`)
			continue
		}
		raw := se.ServerDisco.AppendTo(nil)
		out, _ := json.Marshal(map[string]any{
			"server": hex.EncodeToString(raw), "vni": se.VNI, "lamport": se.LamportID,
			"clients": []string{hex.EncodeToString(se.ClientDisco[0].AppendTo(nil)), hex.EncodeToString(se.ClientDisco[1].AppendTo(nil))},
			"addrs": se.AddrPorts, "bind_ns": se.BindLifetime.Duration, "steady_ns": se.SteadyStateLifetime.Duration,
		})
		fmt.Println(string(out))
	}
}
