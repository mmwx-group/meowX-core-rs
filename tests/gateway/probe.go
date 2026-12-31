// Standalone client and origin for the isolated Linux test only.
// Uses only the Go standard library. Neither binary nor daemon needs Internet.
package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

func check(err error) {
	if err != nil {
		panic(err)
	}
}
func expect(ok bool, what string) {
	if !ok {
		panic(what)
	}
}
func listen(port string, handler func(net.Conn)) {
	l, err := net.Listen("tcp4", "192.0.2.2:"+port)
	check(err)
	for {
		c, err := l.Accept()
		check(err)
		go handler(c)
	}
}
func dnsAnswer(data []byte) []byte {
	if len(data) < 17 {
		return nil
	}
	end := 12
	for end < len(data) && data[end] != 0 {
		end += int(data[end]) + 1
	}
	end += 5
	if end > len(data) {
		return nil
	}
	data = data[:end]
	data[2] = 129
	data[3] = 128
	data[7] = 1
	data[10] = 0
	data[11] = 0
	return append(data, 192, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 77)
}

// Per-run test CA. Trust is scoped to this VM's last DNS test.
func serveDoH() {
	key, priv, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	start := time.Now().Add(-time.Hour)
	root := &x509.Certificate{SerialNumber: big.NewInt(1), IsCA: true, BasicConstraintsValid: true,
		NotBefore: start, NotAfter: start.Add(2 * time.Hour), KeyUsage: x509.KeyUsageCertSign}
	ca, err := x509.CreateCertificate(rand.Reader, root, root, key, priv)
	check(err)
	leaf, leafPriv, err := ed25519.GenerateKey(rand.Reader)
	check(err)
	cert := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: root.NotBefore, NotAfter: root.NotAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, IPAddresses: []net.IP{net.ParseIP("192.0.2.2")}}
	der, err := x509.CreateCertificate(rand.Reader, cert, root, leaf, priv)
	check(err)
	pemText := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca})
	check(os.WriteFile("/tmp/roots", []byte("\ntls:\n  custom-certificates:\n    - |\n      "+strings.ReplaceAll(string(pemText), "\n", "\n      ")+"\n"), 0600))
	server := http.Server{Addr: "192.0.2.2:8443", TLSConfig: &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: leafPriv}}}}
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q []byte
		if r.Method == "POST" {
			q, _ = io.ReadAll(r.Body)
		} else {
			q, _ = base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
		}
		w.Header().Set("Content-Type", "application/dns-message")
		w.Write(dnsAnswer(q))
	})
	check(server.ListenAndServeTLS("", ""))
}
func serve() {
	go serveDoH()

	go listen("18080", func(c net.Conn) { defer c.Close(); io.Copy(c, c) })
	go listen("18083", func(c net.Conn) {
		defer c.Close()
		data := make([]byte, 2048)
		n, e := c.Read(data)
		if e != nil || !strings.HasPrefix(string(data[:n]), "CONNECT 192.0.2.2:18084 ") {
			return
		}
		fmt.Fprint(c, "HTTP/1.1 200 OK\r\n\r\n")
		io.Copy(c, c)
	})
	for _, port := range []string{"18081", "18082", "5353"} {
		s, err := net.ListenPacket("udp4", "192.0.2.2:"+port)
		check(err)
		go func(s net.PacketConn, p string) {
			buf := make([]byte, 65535)
			for {
				n, from, err := s.ReadFrom(buf)
				check(err)
				data := buf[:n]
				if p == "5353" {
					data = dnsAnswer(data)
					if len(data) == 0 {
						continue
					}
				}
				_, err = s.WriteTo(data, from)
				check(err)
			}
		}(s, port)
	}
	select {}
}
func dial(proto, addr string) net.Conn {
	c, e := net.DialTimeout(proto, addr, 5*time.Second)
	check(e)
	c.SetDeadline(time.Now().Add(6 * time.Second))
	return c
}
func tcp(port string, ok bool) {
	c := dial("tcp4", "192.0.2.2:"+port)
	defer c.Close()
	data := bytes.Repeat([]byte("meowx-gateway"), 1024)
	_, err := c.Write(data)
	reply := make([]byte, len(data))
	if err == nil {
		_, err = io.ReadFull(c, reply)
	}
	if ok {
		check(err)
		expect(bytes.Equal(data, reply), "TCP data mismatch")
	} else {
		expect(err != nil, "REJECT not applied")
	}
	fmt.Println("TCP", port, "pass", ok)
}
func udp() {
	s, err := net.ListenPacket("udp4", "0.0.0.0:0")
	check(err)
	defer s.Close()
	s.SetDeadline(time.Now().Add(8 * time.Second))
	expectByPeer := map[string]string{}
	for _, p := range []string{"18081", "18082"} {
		peer := "192.0.2.2:" + p
		addr, e := net.ResolveUDPAddr("udp4", peer)
		check(e)
		msg := strings.Repeat(p, 236)
		expectByPeer[peer] = msg
		_, e = s.WriteTo([]byte(msg), addr)
		check(e)
	}
	for len(expectByPeer) > 0 {
		data := make([]byte, 2000)
		n, from, e := s.ReadFrom(data)
		check(e)
		expect(n == 1180 && string(data[:n]) == expectByPeer[from.String()], "UDP wrong original address or payload: "+from.String())
		delete(expectByPeer, from.String())
	}
	fmt.Println("UDP two destinations, original tuple and body OK")
}
func dns(port, proto string) {
	c := dial(proto+"4", "127.0.0.1:"+port)
	defer c.Close()
	for j := 0; j < 2; j++ {
		name := fmt.Sprintf("fixture%d", j)
		query := []byte{23, byte(j), 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, byte(len(name))}
		query = append(query, name...)
		query = append(query, 4, 't', 'e', 's', 't', 0, 0, 1, 0, 1)
		buf := make([]byte, 4096)
		if proto == "tcp" {
			check(binary.Write(c, binary.BigEndian, uint16(len(query))))
			_, err := c.Write(query)
			check(err)
			var n uint16
			check(binary.Read(c, binary.BigEndian, &n))
			buf = buf[:n]
			_, err = io.ReadFull(c, buf)
			check(err)
		} else {
			_, err := c.Write(query)
			check(err)
			n, err := c.Read(buf)
			check(err)
			buf = buf[:n]
		}
		expect(len(buf) > 16 && bytes.Equal(query[:2], buf[:2]) && buf[3]&15 == 0 && bytes.Contains(buf, []byte{192, 0, 2, 77}), fmt.Sprintf("DNS invalid: %x", buf))
	}
	fmt.Println("DNS", proto, port, "OK")
}
func api(method, route, body string, want int, auth bool, contains string) {
	req, e := http.NewRequest(method, "http://127.0.0.1:9090"+route, strings.NewReader(body))
	check(e)
	if auth {
		req.Header.Set("Authorization", "Bearer fixture-only")
	}
	c := http.Client{Timeout: 10 * time.Second}
	r, e := c.Do(req)
	check(e)
	defer r.Body.Close()
	b, e := io.ReadAll(r.Body)
	check(e)
	expect(r.StatusCode == want && strings.Contains(string(b), contains) && !strings.Contains(string(b), "fixture-only"), fmt.Sprintf("API %v %v %d %q", method, route, r.StatusCode, b))
	fmt.Println(method, route, want, "OK")
}
func explicit(port string, socks bool) {
	c := dial("tcp4", "127.0.0.1:"+port)
	defer c.Close()
	if socks {
		_, e := c.Write([]byte{5, 1, 0})
		check(e)
		rep := make([]byte, 2)
		_, e = io.ReadFull(c, rep)
		check(e)
		expect(rep[1] == 0, "SOCKS auth")
		_, e = c.Write([]byte{5, 1, 0, 1, 192, 0, 2, 2, 70, 160})
		check(e)
		rep = make([]byte, 10)
		_, e = io.ReadFull(c, rep)
		check(e)
		expect(rep[1] == 0, "SOCKS connect")
	} else {
		fmt.Fprint(c, "CONNECT 192.0.2.2:18080 HTTP/1.1\r\nHost: 192.0.2.2:18080\r\n\r\n")
		rep, e := http.ReadResponse(bufio.NewReader(c), nil)
		check(e)
		expect(rep.StatusCode == 200, "HTTP connect")
	}
	_, e := c.Write([]byte("ok"))
	check(e)
	b := make([]byte, 2)
	_, e = io.ReadFull(c, b)
	check(e)
	expect(string(b) == "ok", "explicit proxy echo")
	fmt.Println("Explicit proxy", port, "OK")
}

func ws() {
	c := dial("tcp4", "127.0.0.1:9090")
	defer c.Close()
	fmt.Fprint(c, "GET /traffic?token=fixture-only HTTP/1.1\r\nHost: 127.0.0.1:9090\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
	buf := bufio.NewReader(c)
	r, err := http.ReadResponse(buf, nil)
	check(err)
	expect(r.StatusCode == 101, "upgrade failed")
	h := make([]byte, 2)
	_, err = io.ReadFull(buf, h)
	check(err)
	data := make([]byte, int(h[1]&127))
	_, err = io.ReadFull(buf, data)
	check(err)
	expect(bytes.Contains(data, []byte("down")), "invalid traffic stream")
	fmt.Println("WebSocket traffic OK")
}
func main() {
	switch os.Args[1] {
	case "serve":
		serve()
	case "traffic":
		tcp("18080", true)
		udp()
		tcp("18084", true)
	case "reject":
		tcp("18080", false)
	case "dns":
		for _, proto := range []string{"udp", "tcp"} {
			dns(os.Args[2], proto)
		}
	case "api":
		explicit("7890", false)
		explicit("7891", false)
		explicit("7892", true)
		ws()
		api("GET", "/dns/query?name=fixture3.test&type=A", "", 200, true, "192.0.2.77")
		api("GET", "/version", "", 401, false, "")
		for _, p := range []string{"version", "configs", "proxies", "connections", "traffic", "rules", "memory", "providers/rules"} {
			api("GET", "/"+p, "", 200, true, "")
		}
		api("PUT", "/configs", "{}", 204, true, "")
		api("PATCH", "/configs", "{\"mode\":\"global\"}", 204, true, "")
		api("GET", "/configs", "", 200, true, "\"mode\":\"global\"")
		api("PATCH", "/configs", "{\"mode\":\"rule\"}", 204, true, "")
		api("PUT", "/proxies/Gate", "{\"name\":\"REJECT\"}", 204, true, "")
		api("GET", "/proxies/Gate", "", 200, true, "\"now\":\"REJECT\"")
	case "accept":
		api("PUT", "/proxies/Gate", "{\"name\":\"DIRECT\"}", 204, true, "")
	case "reload-failed":
		api("PUT", "/configs", "{}", 400, true, "")
		api("GET", "/configs", "", 200, true, "\"mode\":\"rule\"")
	}
}
