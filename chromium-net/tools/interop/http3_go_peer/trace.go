package main

import (
	"fmt"
	"os"
	"reflect"
	"slices"
	"sync"

	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
)

type resetFrame struct {
	Sent bool
	Name string
	Code uint64
}

type packetFrames struct {
	sent    bool
	number  int64
	streams []uint64
	resets  map[uint64][]resetFrame
}

// trace records the stream frames of each packet of one connection.
type trace struct {
	mu      sync.Mutex
	packets []packetFrames
}

func (t *trace) AddProducer() qlogwriter.Recorder { return t }
func (t *trace) SupportsSchemas(string) bool      { return true }
func (t *trace) Close() error                     { return nil }

func (t *trace) RecordEvent(event qlogwriter.Event) {
	p := packetFrames{resets: map[uint64][]resetFrame{}}
	var frames []qlog.Frame
	switch e := event.(type) {
	case qlog.PacketSent:
		p.sent, p.number, frames = true, int64(e.Header.PacketNumber), e.Frames
	case qlog.PacketReceived:
		p.number, frames = int64(e.Header.PacketNumber), e.Frames
	default:
		return
	}
	for _, f := range frames {
		switch f := f.Frame.(type) {
		case *qlog.StreamFrame:
			p.streams = append(p.streams, uint64(f.StreamID))
		case *qlog.ResetStreamFrame:
			id := uint64(f.StreamID)
			p.resets[id] = append(p.resets[id], resetFrame{p.sent, "reset_stream", uint64(f.ErrorCode)})
		case *qlog.StopSendingFrame:
			id := uint64(f.StreamID)
			p.resets[id] = append(p.resets[id], resetFrame{p.sent, "stop_sending", uint64(f.ErrorCode)})
		}
	}
	t.mu.Lock()
	t.packets = append(t.packets, p)
	t.mu.Unlock()
}

func (t *trace) checkPosted() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, p := range t.packets {
		// The QPACK streams may share the packet: the acknowledgement of the request on 11, and on 7
		// the table capacity, if the client's SETTINGS came in just before the request.
		streams := slices.DeleteFunc(slices.Clone(p.streams), func(id uint64) bool { return id == 7 || id == 11 })
		if p.sent && slices.Equal(streams, []uint64{0, 3}) {
			return nil
		}
	}
	return fmt.Errorf("expected response and GOAWAY, in order, inside one packet")
}

// checkResets compares the decrypted frames, not what the stream API reports.
func (t *trace) checkResets(mode string) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	type kind struct {
		stream uint64
		frames string
	}
	last := map[kind]int64{}
	frames := map[uint64][]resetFrame{}
	for _, p := range t.packets {
		for id, controls := range p.resets {
			// A retransmission repeats the frames of an earlier packet.
			key := kind{id, fmt.Sprint(controls)}
			if old, ok := last[key]; ok {
				if p.number <= old {
					return fmt.Errorf("unexpected repeated reset on %d: %v, packets %d and %d", id, controls, old, p.number)
				}
				fmt.Fprintf(os.Stderr, "repeated stream %d reset in packets %d and %d\n", id, old, p.number)
				continue
			}
			last[key] = p.number
			frames[id] = append(frames[id], controls...)
		}
	}
	client := func(code uint64) []resetFrame {
		return []resetFrame{{false, "stop_sending", code}, {false, "reset_stream", code}}
	}
	peer := resetFrame{true, "reset_stream", 0x10c}
	var expected map[uint64][]resetFrame
	switch mode {
	case "trace-cancel":
		expected = map[uint64][]resetFrame{
			0: append(client(0x10c), peer),                               // locally timed out
			4: append([]resetFrame{peer}, client(0x10c)...),              // header wait timed out
			8: append(client(0x101), resetFrame{true, peer.Name, 0x101}), // invalid response
		}
	case "trace-resets":
		both := []resetFrame{peer, {true, "stop_sending", 0x10c}, {false, "reset_stream", 0x10c}}
		expected = map[uint64][]resetFrame{
			0: both,   // QPACK blocked
			4: {peer}, // response already delivered
			8: both,   // outstanding body read
		}
	default:
		expected = map[uint64][]resetFrame{
			0: client(0x10c), // GET closed explicitly after both FINs
			4: client(0x10c), // CONNECT closed explicitly after both FINs
		}
	}
	if !reflect.DeepEqual(frames, expected) {
		return fmt.Errorf("reset frames %v, expected %v", frames, expected)
	}
	return nil
}
