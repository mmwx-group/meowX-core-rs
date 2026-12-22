// goserver：互通测试用的 Go crypto/tls 服务端（只用标准库，只监听回环）。
// 启动后在标准输出打印 "PORT <n>"，之后每条连接打印一行 JSON 状态。
// 回显收到的数据。给 interop_test.rs 的 test_external_server 当对端：`go run main.go -curves p256`。
package main

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"strings"
	"time"
)

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

const echPublicName = "public.interop.test"

// echConfig 生成一把 X25519 密钥和对应的 ECHConfig（draft-ietf-tls-esni，版本 0xfe0d）。
func echConfig(id byte) ([]byte, []byte) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	check(err)
	body := []byte{id, 0, 0x20, 0, 32}
	body = append(body, key.PublicKey().Bytes()...)
	body = append(body, 0, 4, 0, 1, 0, 1, 32, byte(len(echPublicName)))
	body = append(append(body, echPublicName...), 0, 0)
	return append(binary.BigEndian.AppendUint16([]byte{0xfe, 0x0d}, uint16(len(body))), body...), key.Bytes()
}

func main() {
	minV := flag.Int("min", 12, "最低版本 12/13")
	maxV := flag.Int("max", 13, "最高版本 12/13")
	key := flag.String("key", "ecdsa", "ecdsa / ecdsa384 / rsa")
	curves := flag.String("curves", "", "x25519,p256,p384,p521,mlkem；只留 p256 可触发 HelloRetryRequest")
	alpn := flag.String("alpn", "h2,http/1.1", "")
	suites := flag.String("suites", "", "TLS 1.2 套件名，逗号分隔")
	certOut := flag.String("cert", "", "把自签证书写到这里")
	ech := flag.Bool("ech", false, "启用 ECH，多打印一行 ECH <可用的 ECHConfigList> <密钥已过期的 ECHConfigList>")
	flag.Parse()

	var priv any
	var pub any
	switch *key {
	case "rsa":
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		check(err)
		priv, pub = k, &k.PublicKey
	case "ecdsa384":
		k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		check(err)
		priv, pub = k, &k.PublicKey
	default:
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		check(err)
		priv, pub = k, &k.PublicKey
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "interop.test"},
		DNSNames: []string{"interop.test", echPublicName}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(48 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	check(err)
	if *certOut != "" {
		check(os.WriteFile(*certOut, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	}
	ver := map[int]uint16{12: tls.VersionTLS12, 13: tls.VersionTLS13}
	cfg := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}, MinVersion: ver[*minV], MaxVersion: ver[*maxV]}
	if *alpn != "" {
		cfg.NextProtos = strings.Split(*alpn, ",")
	}
	ids := map[string]tls.CurveID{"x25519": tls.X25519, "p256": tls.CurveP256, "p384": tls.CurveP384, "p521": tls.CurveP521, "mlkem": tls.X25519MLKEM768}
	for _, c := range strings.Split(*curves, ",") {
		if id, ok := ids[c]; ok {
			cfg.CurvePreferences = append(cfg.CurvePreferences, id)
		}
	}
	for _, name := range strings.Split(*suites, ",") {
		for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
			if s.Name == name {
				cfg.CipherSuites = append(cfg.CipherSuites, s.ID)
			}
		}
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	check(err)
	fmt.Printf("PORT %d\n", ln.Addr().(*net.TCPAddr).Port)
	if *ech {
		config, key := echConfig(7)
		cfg.EncryptedClientHelloKeys = []tls.EncryptedClientHelloKey{{Config: config, PrivateKey: key, SendAsRetry: true}}
		stale, _ := echConfig(7)
		list := func(c []byte) string {
			return hex.EncodeToString(append(binary.BigEndian.AppendUint16(nil, uint16(len(c))), c...))
		}
		fmt.Println("ECH", list(config), list(stale))
	}
	for {
		c, err := ln.Accept()
		check(err)
		go func() {
			defer c.Close()
			t := tls.Server(c, cfg)
			t.SetDeadline(time.Now().Add(30 * time.Second))
			res := map[string]any{}
			if err := t.Handshake(); err != nil {
				res["error"] = err.Error()
			} else {
				s := t.ConnectionState()
				res["version"], res["suite"], res["alpn"] = tls.VersionName(s.Version), tls.CipherSuiteName(s.CipherSuite), s.NegotiatedProtocol
				res["resumed"], res["sni"], res["curve"], res["hrr"] = s.DidResume, s.ServerName, s.CurveID.String(), s.HelloRetryRequest
				res["ech"] = s.ECHAccepted
				n, err := io.Copy(t, t)
				res["echoed"] = n
				if err != nil {
					res["io_error"] = err.Error()
				}
				t.CloseWrite()
			}
			b, _ := json.Marshal(res)
			fmt.Println(string(b))
		}()
	}
}
