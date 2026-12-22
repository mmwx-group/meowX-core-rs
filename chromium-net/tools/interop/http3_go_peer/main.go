// Independent HTTP/3 loopback proxy for http3_interop_test.rs. It follows the
// command line, the modes and the x-test operations of naiveproxy-go's
// tools/interop/http3_peer.py, with quic-go streams instead of aioquic. HTTP/3
// frames and QPACK are written here, because the tests need malformed ones.
//
// The CONNECT target is this process itself: it echoes what it receives.
// build.sh compiles it from the local Go module cache.
package main

import (
	"bufio"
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
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/qlogwriter"
	"github.com/quic-go/quic-go/quicvarint"
)

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func assert(ok bool, format string, args ...any) {
	if !ok {
		panic(fmt.Sprintf(format, args...))
	}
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

func frame(kind uint64, payload []byte) []byte {
	b := quicvarint.Append(nil, kind)
	return append(quicvarint.Append(b, uint64(len(payload))), payload...)
}

func varint(v uint64) []byte { return quicvarint.Append(nil, v) }

type proxy struct {
	conn      *quic.Conn
	mode      string
	authority string

	control, encoderStream, decoderStream *quic.SendStream
	decoder                               *decoder

	mu       sync.Mutex
	changed  *sync.Cond
	encoder  encoder
	settings bool
	streams  map[quic.StreamID]*quic.Stream
	uni      map[quic.StreamID]*quic.ReceiveStream
	resume   map[quic.StreamID][]byte
	monitor  *quic.Stream
}

func newProxy(conn *quic.Conn, mode, authority string) *proxy {
	p := &proxy{
		conn: conn, mode: mode, authority: authority, decoder: newDecoder(),
		encoder: encoder{seen: map[HeaderField]bool{}, entries: map[HeaderField]int{}},
		streams: map[quic.StreamID]*quic.Stream{},
		uni:     map[quic.StreamID]*quic.ReceiveStream{},
		resume:  map[quic.StreamID][]byte{},
	}
	p.changed = sync.NewCond(&p.mu)
	return p
}

func (p *proxy) serve() {
	conn := p.conn
	if p.mode == "untyped" {
		// Reset the first unidirectional stream before assigning its
		// type. The actual control stream will use the next stream ID.
		must(conn.OpenUniStream()).CancelWrite(0x104)
	}
	p.control = must(conn.OpenUniStream())
	p.encoderStream = must(conn.OpenUniStream())
	p.decoderStream = must(conn.OpenUniStream())
	settings := []uint64{1, tableCapacity, 7, 16, 8, 1}
	if p.mode == "datagram" {
		settings = append(settings, 0x33, 1)
	}
	var payload []byte
	for _, v := range settings {
		payload = quicvarint.Append(payload, v)
	}
	conn.Cork()
	p.control.Write(append([]byte{0}, frame(4, payload)...))
	if p.mode == "pending-control-fin" {
		// The stream type and SETTINGS are still in the send buffer.
		// Queue FIN now so they arrive in one STREAM at offset zero.
		p.control.Close()
	}
	p.encoderStream.Write([]byte{2})
	p.decoderStream.Write([]byte{3})
	conn.Uncork()

	context.AfterFunc(conn.Context(), func() {
		p.decoder.close()
		p.changed.Broadcast()
	})
	go func() {
		for {
			st, err := conn.AcceptUniStream(conn.Context())
			if err != nil {
				return
			}
			p.mu.Lock()
			p.uni[st.StreamID()] = st
			p.mu.Unlock()
			p.changed.Broadcast()
			go p.receive(st)
		}
	}()
	for {
		st, err := conn.AcceptStream(conn.Context())
		if err != nil {
			return
		}
		p.mu.Lock()
		p.streams[st.StreamID()] = st
		p.mu.Unlock()
		go p.request(st)
	}
}

// observer reports the client's QPACK decoder stream through the CONNECT
// preceding GOAWAY. The other proxy handle is already detached.
type observer struct {
	p  *proxy
	st *quic.ReceiveStream
}

func (o observer) Read(b []byte) (int, error) {
	n, err := o.st.Read(b)
	if n > 0 && o.st.StreamID() == 6 {
		o.p.mu.Lock()
		monitor := o.p.monitor
		o.p.mu.Unlock()
		if monitor != nil {
			monitor.Write(frame(0, b[:n]))
		}
	}
	return n, err
}

func (p *proxy) receive(st *quic.ReceiveStream) {
	r := bufio.NewReader(observer{p, st})
	kind, err := quicvarint.Read(r)
	if err != nil {
		return
	}
	switch kind {
	case 0:
		for {
			kind, payload, err := readFrame(r)
			if err != nil {
				return
			}
			if kind == 4 {
				p.receiveSettings(payload)
			}
		}
	case 2:
		for {
			if err := p.decoder.instruction(r); err != nil {
				var closed *quic.StreamError
				assert(errors.As(err, &closed) || p.closing(), "encoder stream: %v", err)
				return
			}
		}
	default:
		io.Copy(io.Discard, r)
	}
}

func (p *proxy) closing() bool {
	select {
	case <-p.conn.Context().Done():
		return true
	case <-time.After(50 * time.Millisecond):
		return p.conn.Context().Err() != nil
	}
}

func (p *proxy) receiveSettings(payload []byte) {
	r := bytes.NewReader(payload)
	capacity := uint64(0)
	for r.Len() > 0 {
		id, value := must(quicvarint.Read(r)), must(quicvarint.Read(r))
		if id == 1 {
			capacity = value
		}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	assert(!p.settings, "duplicate SETTINGS from the client")
	p.settings = true
	if capacity >= tableCapacity {
		p.encoder.maxEntries = int(capacity / 32)
		p.encoderStream.Write(appendInt(nil, 0x20, 5, tableCapacity))
	}
	p.changed.Broadcast()
}

type frameReader interface {
	quicvarint.Reader
	io.Reader
}

func readFrame(r frameReader) (uint64, []byte, error) {
	kind, err := quicvarint.Read(r)
	if err != nil {
		return 0, nil, err
	}
	n, err := quicvarint.Read(r)
	if err != nil {
		return 0, nil, err
	}
	payload := make([]byte, n)
	_, err = io.ReadFull(r, payload)
	return kind, payload, err
}

// headers encodes and writes one HEADERS frame.
func (p *proxy) headers(st *quic.Stream, fields ...HeaderField) {
	p.mu.Lock()
	inserts, block := p.encoder.encode(false, fields...)
	if len(inserts) > 0 {
		p.encoderStream.Write(inserts)
	}
	p.mu.Unlock()
	st.Write(frame(1, block))
}

func status(code string) HeaderField { return HeaderField{":status", code} }

type handler func(data []byte) (done bool)

func (p *proxy) request(st *quic.Stream) {
	r := bufio.NewReaderSize(st, 64<<10)
	kind, block, err := readFrame(r)
	if err != nil {
		return
	}
	assert(kind == 1, "request starts with frame %d", kind)
	headers, acknowledge, err := p.decoder.decode(block)
	if err != nil {
		assert(p.closing(), "request headers: %v", err)
		return
	}
	if acknowledge {
		p.decoderStream.Write(appendInt(nil, 0x80, 7, uint64(st.StreamID())))
	}
	onData := p.dispatch(st, headers)
	if onData == nil {
		io.Copy(io.Discard, r)
		return
	}
	for {
		kind, err := quicvarint.Read(r)
		if err != nil {
			if errors.Is(err, io.EOF) {
				onData(nil)
			}
			return
		}
		n, err := quicvarint.Read(r)
		if err != nil {
			return
		}
		assert(kind == 0, "unexpected request frame %d", kind)
		for n > 0 {
			// A command arrives in one piece.
			data := make([]byte, min(n, 16<<10))
			if _, err := io.ReadFull(r, data); err != nil {
				return
			}
			n -= uint64(len(data))
			if onData(data) {
				onData = func([]byte) bool { return false }
			}
		}
	}
}

func (p *proxy) sendControl(kind uint64, payload []byte) { p.control.Write(frame(kind, payload)) }

func (p *proxy) clientStream(id quic.StreamID) *quic.ReceiveStream {
	p.mu.Lock()
	defer p.mu.Unlock()
	for p.uni[id] == nil && p.conn.Context().Err() == nil {
		p.changed.Wait()
	}
	return p.uni[id]
}

func (p *proxy) dispatch(st *quic.Stream, headers map[string]string) handler {
	id := uint64(st.StreamID())
	if headers[":method"] == "GET" {
		if path := headers[":path"]; strings.HasPrefix(path, "/continuous.") {
			// Trailers let the test establish that the whole response is
			// available before its single 64-KiB subresource read.
			p.headers(st, status("200"))
			blocks := 20
			if strings.HasSuffix(path, ".css") {
				blocks = 12
			}
			for i := range blocks {
				st.Write(frame(0, bytes.Repeat([]byte{byte(i)}, 4096)))
			}
			st.Write(frame(0, []byte("!")))
			p.headers(st, HeaderField{"x-continuous", "done"})
		} else {
			p.headers(st, status("200"))
		}
		st.Close()
		return nil
	}
	_, scheme := headers[":scheme"]
	_, path := headers[":path"]
	assert(headers[":method"] == "CONNECT" && headers[":authority"] == p.authority && !scheme && !path &&
		headers["proxy-authorization"] == "Basic ZGVtbzpwYXNz", "request headers %q", headers)

	switch op := headers["x-test"]; op {
	case "connect", "":
		p.headers(st, status("200"), HeaderField{"padding-type-reply", "0"},
			HeaderField{"x-proxy", "Independent QUIC loopback peer"})
		return func(data []byte) bool {
			if data == nil {
				st.Close()
			} else {
				st.Write(frame(0, data))
			}
			return false
		}
	case "invalid-quarter-id":
		// Truncated ID, active CONNECT without a visitor, unknown
		// stream, and the first quarter ID outside QUICHE's range.
		for _, data := range [][]byte{{0x40}, []byte("\x00payload"), varint(1<<30 - 1), varint(1 << 30)} {
			if err := p.conn.SendDatagram(data); err != nil {
				assert(p.closing(), "datagram: %v", err)
			}
		}
	case "hang":
	case "goaway":
		p.sendControl(7, varint(id))
	case "reply-before-goaway":
		return func(data []byte) bool { p.replyBeforeGoAway(st, string(data)); return true }
	case "goaway-monitor":
		assert(id == 0, "monitor on stream %d", id)
		p.mu.Lock()
		p.monitor = st
		p.mu.Unlock()
		p.headers(st, status("200"))
		return func(data []byte) bool {
			for _, command := range data {
				p.afterGoAway(command)
			}
			return false
		}
	case "goaway-target":
		assert(id == 4, "target on stream %d", id)
		p.headers(st, status("200"))
	case "blocked-resume":
		p.mu.Lock()
		for !p.settings && p.conn.Context().Err() == nil {
			p.changed.Wait()
		}
		// Hold back just the insert.
		inserts, block := p.encoder.encode(true, status("200"), HeaderField{"x-unblocked", "yes"})
		p.mu.Unlock()
		assert(len(inserts) > 0, "nothing to hold back")
		st.Write(append(frame(1, block), frame(0, bytes.Repeat([]byte("resumed"), 5000))...))
		st.Close()
		return func([]byte) bool { p.encoderStream.Write(inserts); return true }
	case "blocked-reset", "reset-after-response", "reset-unread-data", "reset-pending":
		if op == "blocked-reset" {
			// RIC 64, Base 64, static :status 200 and dynamic entry 63.
			// Withhold the corresponding inserts until the client has
			// explicitly signalled that the header section is blocked.
			st.Write(frame(1, []byte{0x41, 0, 0xd9, 0x80}))
		} else {
			p.headers(st, status("200"))
		}
		if op == "reset-unread-data" {
			st.Write(frame(0, bytes.Repeat([]byte("x"), 65536)))
		}
		reset := false
		return func(data []byte) bool {
			if !reset {
				reset = true
				st.CancelWrite(0x10c)
				return op == "reset-after-response" || op == "reset-unread-data"
			}
			if data != nil {
				st.CancelRead(0x10c)
			}
			return true
		}
	case "reset":
		st.CancelWrite(0x10c)
	case "duplicate-settings":
		p.sendControl(4, nil)
	case "stop-control":
		if control := p.clientStream(2); control != nil {
			control.CancelRead(0x104)
		}
	case "fin-control":
		p.control.Close()
	case "unknown-unidirectional":
		unknown := must(p.conn.OpenUniStream())
		unknown.Write(append(varint(0x1fffffff), "ignored"...))
		<-unknown.Context().Done()
		var stopped *quic.StreamError
		if errors.As(context.Cause(unknown.Context()), &stopped) {
			p.headers(st, status("200"), HeaderField{"x-stop-sending", strconv.FormatUint(uint64(stopped.ErrorCode), 10)})
			st.Close()
		}
	case "second-control":
		must(p.conn.OpenUniStream()).Write([]byte{0})
	case "reset-encoder":
		// A 0-RTT CONNECT can arrive before even the stream type went out.
		// RESET_STREAM discards unsent bytes, so let the client get it first.
		time.Sleep(100 * time.Millisecond)
		p.encoderStream.CancelWrite(0x104)
	case "invalid-priority":
		p.sendControl(0xf0700, append(varint(id), "u="...))
	case "bad-data":
		st.Write(frame(0, []byte("no headers")))
	case "invalid-headers":
		p.headers(st, status("101"))
	default:
		panic("unknown operation " + op)
	}
	return nil
}

// Wait for the client to register a pending ReadInitialHeaders. Place the
// request STREAM ahead of the control STREAM in the same 1-RTT packet.
// checkPosted verifies the wire order.
func (p *proxy) replyBeforeGoAway(st *quic.Stream, data string) {
	id := uint64(st.StreamID())
	name, closing := strings.CutSuffix(data, "-close")
	p.conn.Cork()
	defer p.conn.Uncork()
	if name == "hints" {
		p.headers(st, status("103"))
	}
	p.headers(st, status("200"))
	if name == "accept" {
		id += 4
	}
	p.sendControl(7, varint(id))
	if closing {
		// Duplicate SETTINGS closes the connection in this read,
		// before the transport yields to the task runner.
		p.sendControl(4, nil)
	}
}

func (p *proxy) afterGoAway(command byte) {
	const id = 4
	p.mu.Lock()
	defer p.mu.Unlock()
	st := p.streams[id]
	switch command {
	case 'B':
		inserts, block := p.encoder.encode(true, HeaderField{"x-end", "yes"})
		assert(len(inserts) > 0, "nothing to hold back")
		p.resume[id] = inserts
		st.Write(frame(1, block))
	case 'G':
		p.sendControl(7, varint(id))
	case 'U':
		p.encoderStream.Write(p.resume[id])
	case 'R':
		st.CancelWrite(0x10c)
	case 'S':
		st.CancelRead(0x10c)
	default:
		panic(command)
	}
}

func main() {
	directory, mode := os.Args[1], os.Args[2]
	config := &tls.Config{Certificates: []tls.Certificate{certificate(filepath.Join(directory, "root.pem"))}, NextProtos: []string{"h3"}}
	if mode == "reject" || mode == "reject-static-limit" {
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

	var mu sync.Mutex
	var traces []*trace
	var limited []*proxy
	connections := 0
	quicConfig := &quic.Config{Allow0RTT: true, EnableDatagrams: mode == "datagram"}
	if strings.HasPrefix(mode, "trace-") {
		quicConfig.Tracer = func(context.Context, bool, quic.ConnectionID) qlogwriter.Trace {
			mu.Lock()
			defer mu.Unlock()
			traces = append(traces, new(trace))
			return traces[len(traces)-1]
		}
	}
	quicConfig.GetConfigForClient = func(*quic.ClientInfo) (*quic.Config, error) {
		mu.Lock()
		defer mu.Unlock()
		connections++
		config := quicConfig.Clone()
		config.GetConfigForClient = nil
		switch {
		case mode == "exact-static-limit":
			config.MaxIncomingUniStreams = 3
		case mode == "short-static-limit" || mode == "reject-static-limit" && connections > 1:
			// No space for the third critical stream. In the latter case
			// reduce the limit only when rejecting a resumed connection.
			config.MaxIncomingUniStreams = 2
		case mode == "limited":
			config.MaxIncomingStreams = -1
		}
		return config, nil
	}

	target := must(net.Listen("tcp", "127.0.0.1:0"))
	defer target.Close()
	port := target.Addr().(*net.TCPAddr).Port
	socket := must(net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)}))
	transport := &quic.Transport{Conn: socket}
	if mode == "retry" {
		transport.VerifySourceAddress = func(net.Addr) bool { return true }
	}
	listener := must(transport.ListenEarly(config, quicConfig))
	fmt.Println(socket.LocalAddr().(*net.UDPAddr).Port, port)
	go func() {
		for {
			conn, err := listener.Accept(context.Background())
			if err != nil {
				return
			}
			p := newProxy(conn, mode, "127.0.0.1:"+strconv.Itoa(port))
			mu.Lock()
			limited = append(limited, p)
			mu.Unlock()
			go p.serve()
		}
	}()
	commands := bufio.NewReader(os.Stdin)
	for {
		command, err := commands.ReadByte()
		if err != nil {
			break
		}
		mu.Lock()
		for _, p := range limited {
			switch command {
			case '+':
				p.conn.GrantStreams(2)
			case '-':
				p.sendControl(7, varint(0))
			}
		}
		mu.Unlock()
	}
	if strings.HasPrefix(mode, "trace-") {
		time.Sleep(50 * time.Millisecond)
		mu.Lock()
		if mode != "trace-posted" {
			assert(len(traces) == 1, "%d connections", len(traces))
		}
		for _, t := range traces {
			check := t.checkPosted
			if mode != "trace-posted" {
				check = func() error { return t.checkResets(mode) }
			}
			if err := check(); err != nil {
				fmt.Fprintln(os.Stderr, "peer:", err)
				os.Exit(1)
			}
		}
		mu.Unlock()
	}
	transport.Close()
}
