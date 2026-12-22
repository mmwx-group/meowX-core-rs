package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"sync"

	"golang.org/x/net/http2/hpack"
)

// HeaderField names the entries of static_table.go, which build.sh takes from
// quic-go/qpack. That module has no dynamic table, so RFC 9204 is done here.
type HeaderField struct{ Name, Value string }

func (f HeaderField) size() int { return len(f.Name) + len(f.Value) + 32 }

func appendInt(b []byte, flags byte, prefix uint, v uint64) []byte {
	limit := uint64(1)<<prefix - 1
	if v < limit {
		return append(b, flags|byte(v))
	}
	b = append(b, flags|byte(limit))
	for v -= limit; v >= 0x80; v >>= 7 {
		b = append(b, byte(v)|0x80)
	}
	return append(b, byte(v))
}

func appendString(b []byte, flags byte, prefix uint, s string) []byte {
	return append(appendInt(b, flags, prefix, uint64(len(s))), s...)
}

func readInt(r io.ByteReader, first byte, prefix uint) (uint64, error) {
	limit := uint64(1)<<prefix - 1
	v := uint64(first) & limit
	if v < limit {
		return v, nil
	}
	for shift := uint(0); shift < 56; shift += 7 {
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		v += uint64(b&0x7f) << shift
		if b < 0x80 {
			return v, nil
		}
	}
	return 0, errors.New("qpack: integer overflow")
}

type byteReader interface {
	io.Reader
	io.ByteReader
}

// The Huffman flag is the bit above the length prefix.
func readString(r byteReader, first byte, prefix uint) (string, error) {
	n, err := readInt(r, first, prefix)
	if err != nil {
		return "", err
	}
	if n > 1<<16 {
		return "", errors.New("qpack: string too long")
	}
	data := make([]byte, n)
	if _, err := io.ReadFull(r, data); err != nil {
		return "", err
	}
	if first&(1<<prefix) != 0 {
		return hpack.HuffmanDecodeToString(data)
	}
	return string(data), nil
}

func readValue(r byteReader) (string, error) {
	first, err := r.ReadByte()
	if err != nil {
		return "", err
	}
	return readString(r, first, 7)
}

const tableCapacity, maxEntries = 4096, tableCapacity / 32

type decoder struct {
	mu       sync.Mutex
	inserted *sync.Cond
	entries  []HeaderField
	dropped  int
	capacity int
	size     int
	closed   bool
}

func newDecoder() *decoder {
	d := new(decoder)
	d.inserted = sync.NewCond(&d.mu)
	return d
}

func (d *decoder) close() {
	d.mu.Lock()
	d.closed = true
	d.mu.Unlock()
	d.inserted.Broadcast()
}

func (d *decoder) count() int { return d.dropped + len(d.entries) }

func (d *decoder) lookup(absolute int) (HeaderField, error) {
	if absolute < d.dropped || absolute >= d.count() {
		return HeaderField{}, fmt.Errorf("qpack: entry %d outside [%d, %d)", absolute, d.dropped, d.count())
	}
	return d.entries[absolute-d.dropped], nil
}

func static(index uint64) (HeaderField, error) {
	if index >= uint64(len(staticTableEntries)) {
		return HeaderField{}, fmt.Errorf("qpack: static entry %d", index)
	}
	return staticTableEntries[index], nil
}

func (d *decoder) evict() {
	for d.size > d.capacity {
		d.size -= d.entries[0].size()
		d.entries = d.entries[1:]
		d.dropped++
	}
}

func (d *decoder) insert(f HeaderField) error {
	if f.size() > d.capacity {
		return errors.New("qpack: entry exceeds the table")
	}
	d.entries = append(d.entries, f)
	d.size += f.size()
	d.evict()
	d.inserted.Broadcast()
	return nil
}

// One encoder stream instruction.
func (d *decoder) instruction(r *bufio.Reader) error {
	first, err := r.ReadByte()
	if err != nil {
		return err
	}
	var index uint64
	var name, value string
	switch {
	case first&0x80 != 0:
		if index, err = readInt(r, first, 6); err == nil {
			value, err = readValue(r)
		}
	case first&0x40 != 0:
		if name, err = readString(r, first, 5); err == nil {
			value, err = readValue(r)
		}
	default:
		index, err = readInt(r, first, 5)
	}
	if err != nil {
		return err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	switch {
	case first&0xc0 == 0xc0:
		f, err := static(index)
		if err != nil {
			return err
		}
		return d.insert(HeaderField{f.Name, value})
	case first&0x80 != 0:
		f, err := d.lookup(d.count() - 1 - int(index))
		if err != nil {
			return err
		}
		return d.insert(HeaderField{f.Name, value})
	case first&0x40 != 0:
		return d.insert(HeaderField{name, value})
	case first&0x20 != 0:
		if index > tableCapacity {
			return errors.New("qpack: capacity exceeds SETTINGS")
		}
		d.capacity = int(index)
		d.evict()
		return nil
	default:
		f, err := d.lookup(d.count() - 1 - int(index))
		if err != nil {
			return err
		}
		return d.insert(f)
	}
}

// decode waits for the inserts that the section requires. The result tells
// whether the section has to be acknowledged.
func (d *decoder) decode(block []byte) (map[string]string, bool, error) {
	r := bytes.NewReader(block)
	prefix := func(bits uint) (byte, uint64, error) {
		first, err := r.ReadByte()
		if err != nil {
			return 0, 0, err
		}
		v, err := readInt(r, first, bits)
		return first, v, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	_, encoded, err := prefix(8)
	if err != nil {
		return nil, false, err
	}
	sign, delta, err := prefix(7)
	if err != nil {
		return nil, false, err
	}
	required := 0
	if encoded != 0 {
		limit := d.count() + maxEntries
		required = limit/(2*maxEntries)*(2*maxEntries) + int(encoded) - 1
		if required > limit {
			required -= 2 * maxEntries
		}
	}
	for d.count() < required && !d.closed {
		d.inserted.Wait()
	}
	base := required + int(delta)
	if sign&0x80 != 0 {
		base = required - int(delta) - 1
	}
	headers := map[string]string{}
	for r.Len() > 0 {
		first, _ := r.ReadByte()
		var f HeaderField
		var index uint64
		switch {
		case first&0x80 != 0:
			if index, err = readInt(r, first, 6); err != nil {
				break
			}
			if first&0x40 != 0 {
				f, err = static(index)
			} else {
				f, err = d.lookup(base - 1 - int(index))
			}
		case first&0x40 != 0:
			if index, err = readInt(r, first, 4); err != nil {
				break
			}
			if first&0x10 != 0 {
				f, err = static(index)
			} else {
				f, err = d.lookup(base - 1 - int(index))
			}
			if err == nil {
				f.Value, err = readValue(r)
			}
		case first&0x20 != 0:
			if f.Name, err = readString(r, first, 3); err == nil {
				f.Value, err = readValue(r)
			}
		case first&0x10 != 0:
			if index, err = readInt(r, first, 4); err == nil {
				f, err = d.lookup(base + int(index))
			}
		default:
			if index, err = readInt(r, first, 3); err == nil {
				f, err = d.lookup(base + int(index))
			}
			if err == nil {
				f.Value, err = readValue(r)
			}
		}
		if err != nil {
			return nil, false, err
		}
		if _, ok := headers[f.Name]; ok {
			return nil, false, fmt.Errorf("duplicate header %q", f.Name)
		}
		headers[f.Name] = f.Value
	}
	return headers, required != 0, nil
}

// encoder inserts a field the second time that it is sent, like pylsqpack.
// It never fills the table, so nothing is evicted.
type encoder struct {
	// From the client's SETTINGS. Zero until they arrive.
	maxEntries int
	seen       map[HeaderField]bool
	entries    map[HeaderField]int
}

// encode returns the inserts and the section that refers to them.
func (e *encoder) encode(force bool, headers ...HeaderField) (inserts, block []byte) {
	required := 0
	dynamic := make([]int, len(headers))
	for i, f := range headers {
		dynamic[i] = -1
		if e.maxEntries == 0 || staticIndex(f) >= 0 {
			continue
		}
		index, ok := e.entries[f]
		if !ok {
			if !e.seen[f] && !force {
				e.seen[f] = true
				continue
			}
			index = len(e.entries)
			e.entries[f] = index
			inserts = appendString(inserts, 0x40, 5, f.Name)
			inserts = appendString(inserts, 0, 7, f.Value)
		}
		dynamic[i] = index
		required = max(required, index+1)
	}
	if required == 0 {
		block = []byte{0, 0}
	} else {
		block = append(appendInt(nil, 0, 8, uint64(required%(2*e.maxEntries)+1)), 0)
	}
	for i, f := range headers {
		if index := staticIndex(f); index >= 0 {
			block = appendInt(block, 0xc0, 6, uint64(index))
		} else if dynamic[i] >= 0 {
			block = appendInt(block, 0x80, 6, uint64(required-1-dynamic[i]))
		} else {
			block = appendString(block, 0x20, 3, f.Name)
			block = appendString(block, 0, 7, f.Value)
		}
	}
	return
}

func staticIndex(f HeaderField) int {
	for i, entry := range staticTableEntries {
		if entry == f {
			return i
		}
	}
	return -1
}
