// Local independent RFC 9000 peer for quic_interop_test.rs. It follows the
// command line and the echo rules of naiveproxy-go's tools/interop/quic_peer.py,
// with quic-go instead of aioquic. The extra mode "source" answers every
// request with the client port, as the Caddy peer of the migration tests does.
//
// build.sh compiles it from the local Go module cache.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"slices"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func certificate(root string) tls.Certificate {
	key := must(ecdsa.GenerateKey(elliptic.P256(), rand.Reader))
	name := pkix.Name{CommonName: "proxy.example"}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: name, Issuer: name,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true, IsCA: true, DNSNames: []string{"proxy.example"},
	}
	der := must(x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key))
	if err := os.WriteFile(root, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); err != nil {
		panic(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

type peer struct {
	conn      *quic.Conn
	transport *quic.Transport
	source    bool

	mu  sync.Mutex
	uni []*quic.SendStream
}

// The reply to client stream 4n+2 uses server stream 4n+3.
func (p *peer) replyStream(id quic.StreamID) (*quic.SendStream, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	n := int(id / 4)
	for len(p.uni) <= n {
		st, err := p.conn.OpenUniStreamSync(p.conn.Context())
		if err != nil {
			return nil, err
		}
		p.uni = append(p.uni, st)
	}
	return p.uni[n], nil
}

type writer interface {
	io.WriteCloser
	CancelWrite(quic.StreamErrorCode)
}

func (p *peer) echo(r io.Reader, w writer, stop func(quic.StreamErrorCode)) {
	buf := make([]byte, 64<<10)
	for {
		n, err := r.Read(buf)
		data := buf[:n]
		switch {
		case stop != nil && string(data) == "stop":
			stop(0x112)
			return
		case string(data) == "reset":
			w.CancelWrite(0x113)
			return
		case string(data) == "oversize":
			must(p.transport.WriteTo(make([]byte, 3000), p.conn.RemoteAddr()))
		case string(data) == "key_update":
			quic.RequestKeyUpdate()
		}
		if n > 0 {
			if _, err := w.Write(data); err != nil {
				return
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				w.Close()
			}
			return
		}
	}
}

// The request is a HEADERS frame that ends the stream.
func (p *peer) replySource(st *quic.Stream) {
	request, err := io.ReadAll(st)
	if err != nil || !bytes.Contains(request, []byte("proxy.example")) {
		st.CancelWrite(0x102)
		return
	}
	fmt.Fprintf(st, "source=%d", p.conn.RemoteAddr().(*net.UDPAddr).Port)
	st.Close()
}

func (p *peer) serve() {
	go func() {
		for {
			r, err := p.conn.AcceptUniStream(p.conn.Context())
			if err != nil {
				return
			}
			go func() {
				if w, err := p.replyStream(r.StreamID()); err == nil {
					p.echo(r, w, r.CancelRead)
				}
			}()
		}
	}()
	for {
		st, err := p.conn.AcceptStream(p.conn.Context())
		if err != nil {
			return
		}
		if p.source {
			go p.replySource(st)
		} else {
			go p.echo(st, st, nil)
		}
	}
}

func main() {
	mode := func(name string) bool { return slices.Contains(os.Args[2:], name) }
	quic.SetTwoTickets(mode("two-tickets"))
	config := &tls.Config{Certificates: []tls.Certificate{certificate(os.Args[1])}, NextProtos: []string{"h3"}}
	if mode("reject") {
		// A ticket of the previous connection cannot be opened.
		base := config.Clone()
		config.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
			fresh := base.Clone()
			var key [32]byte
			must(rand.Read(key[:]))
			fresh.SetSessionTicketKeys([][32]byte{key})
			return fresh, nil
		}
	}
	socket := must(net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}))
	transport := &quic.Transport{Conn: socket}
	if mode("retry") {
		transport.VerifySourceAddress = func(net.Addr) bool { return true }
	}
	listener := must(transport.ListenEarly(config, &quic.Config{Allow0RTT: true}))
	fmt.Println(socket.LocalAddr().(*net.UDPAddr).Port)
	go func() {
		for {
			conn, err := listener.Accept(context.Background())
			if err != nil {
				return
			}
			go (&peer{conn: conn, transport: transport, source: mode("source")}).serve()
		}
	}()
	io.Copy(io.Discard, os.Stdin)
	transport.Close()
}
