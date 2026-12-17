// Package pcapio reads classic pcap and pcapng capture files with the
// standard library only. Every record carries the file offset of its
// packet bytes, so callers can store the offset instead of the bytes and
// read them back later with ReadAt.
package pcapio

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/bits"
)

// MaxPacket caps a single record. Real snaplens are at most 262144; the cap
// stops a corrupt or hostile length field from allocating gigabytes.
const MaxPacket = 1 << 24

// ErrFormat means the input is neither pcap nor pcapng.
var ErrFormat = errors.New("not a pcap or pcapng file")

// Record is one captured packet. Data is only valid until the next call
// to Next.
type Record struct {
	Data     []byte
	TS       int64 // unix nanoseconds; 0 if the format gives no timestamp
	CapLen   uint32
	OrigLen  uint32
	LinkType uint16
	Offset   int64 // file offset of Data[0]
}

// Reader returns records until io.EOF. A file cut off mid-record returns
// io.ErrUnexpectedEOF; everything read before it is valid.
type Reader interface {
	Next() (*Record, error)
	Format() string
}

// NewReader detects the format from the first bytes of r.
func NewReader(r io.Reader) (Reader, error) {
	s := &src{br: bufio.NewReaderSize(r, 1<<20)}
	magic, err := s.br.Peek(4)
	if err != nil {
		return nil, ErrFormat
	}
	switch binary.LittleEndian.Uint32(magic) {
	case 0xa1b2c3d4, 0xd4c3b2a1, 0xa1b23c4d, 0x4d3cb2a1:
		return newPcap(s)
	case 0x0a0d0d0a:
		return &ngReader{s: s}, nil
	}
	return nil, ErrFormat
}

// src tracks the absolute read position.
type src struct {
	br  *bufio.Reader
	pos int64
}

func (s *src) read(p []byte) error {
	n, err := io.ReadFull(s.br, p)
	s.pos += int64(n)
	return err
}

// readRecord maps a clean EOF before any byte to io.EOF and a partial read
// to io.ErrUnexpectedEOF.
func (s *src) readRecord(p []byte, first bool) error {
	err := s.read(p)
	if err == io.EOF && !first {
		return io.ErrUnexpectedEOF
	}
	return err
}

func grow(b []byte, n int) []byte {
	if cap(b) < n {
		return make([]byte, n, n+n/4)
	}
	return b[:n]
}

// ---------- classic pcap ----------

type pcapReader struct {
	s    *src
	bo   binary.ByteOrder
	nano bool
	link uint16
	hdr  [16]byte
	buf  []byte
	rec  Record
}

func newPcap(s *src) (*pcapReader, error) {
	var h [24]byte
	if err := s.read(h[:]); err != nil {
		return nil, fmt.Errorf("pcap header: %w", ErrFormat)
	}
	r := &pcapReader{s: s}
	switch binary.LittleEndian.Uint32(h[0:4]) {
	case 0xa1b2c3d4:
		r.bo = binary.LittleEndian
	case 0xd4c3b2a1:
		r.bo = binary.BigEndian
	case 0xa1b23c4d:
		r.bo, r.nano = binary.LittleEndian, true
	case 0x4d3cb2a1:
		r.bo, r.nano = binary.BigEndian, true
	}
	// Upper 16 bits of the link field carry FCS info, not the link type.
	r.link = uint16(r.bo.Uint32(h[20:24]) & 0xffff)
	return r, nil
}

func (r *pcapReader) Format() string {
	if r.nano {
		return "pcap-ns"
	}
	return "pcap"
}

func (r *pcapReader) Next() (*Record, error) {
	if err := r.s.readRecord(r.hdr[:1], true); err != nil {
		return nil, err
	}
	if err := r.s.readRecord(r.hdr[1:], false); err != nil {
		return nil, err
	}
	sec := int64(r.bo.Uint32(r.hdr[0:4]))
	frac := int64(r.bo.Uint32(r.hdr[4:8]))
	incl := r.bo.Uint32(r.hdr[8:12])
	orig := r.bo.Uint32(r.hdr[12:16])
	if incl > MaxPacket {
		return nil, fmt.Errorf("pcap record at offset %d: length %d too large", r.s.pos-16, incl)
	}
	r.buf = grow(r.buf, int(incl))
	off := r.s.pos
	if err := r.s.readRecord(r.buf, false); err != nil {
		return nil, err
	}
	if !r.nano {
		frac *= 1000
	}
	r.rec = Record{Data: r.buf, TS: sec*1e9 + frac, CapLen: incl, OrigLen: orig, LinkType: r.link, Offset: off}
	return &r.rec, nil
}

// ---------- pcapng ----------

type ngIface struct {
	link  uint16
	snap  uint32
	units uint64 // timestamp units per second
}

type ngReader struct {
	s      *src
	bo     binary.ByteOrder
	ifaces []ngIface
	hdr    [8]byte
	buf    []byte
	rec    Record
}

func (r *ngReader) Format() string { return "pcapng" }

func (r *ngReader) Next() (*Record, error) {
	for {
		start := r.s.pos
		if err := r.s.readRecord(r.hdr[:1], true); err != nil {
			return nil, err
		}
		if err := r.s.readRecord(r.hdr[1:], false); err != nil {
			return nil, err
		}
		if binary.LittleEndian.Uint32(r.hdr[0:4]) == 0x0a0d0d0a {
			if err := r.section(start); err != nil {
				return nil, err
			}
			continue
		}
		if r.bo == nil {
			return nil, fmt.Errorf("pcapng: block before section header: %w", ErrFormat)
		}
		typ := r.bo.Uint32(r.hdr[0:4])
		blen := r.bo.Uint32(r.hdr[4:8])
		if blen < 12 || blen%4 != 0 || blen > MaxPacket+4096 {
			return nil, fmt.Errorf("pcapng block at offset %d: bad length %d", start, blen)
		}
		r.buf = grow(r.buf, int(blen-8))
		bodyStart := r.s.pos
		if err := r.s.readRecord(r.buf, false); err != nil {
			return nil, err
		}
		body := r.buf[:len(r.buf)-4] // drop trailing length copy
		switch typ {
		case 1:
			r.idb(body)
		case 6:
			if rec, ok := r.epb(body, bodyStart); ok {
				return rec, nil
			}
		case 3:
			if rec, ok := r.spb(body, bodyStart); ok {
				return rec, nil
			}
		case 2:
			if rec, ok := r.pb(body, bodyStart); ok {
				return rec, nil
			}
		}
	}
}

func (r *ngReader) section(start int64) error {
	var bom [4]byte
	if err := r.s.readRecord(bom[:], false); err != nil {
		return err
	}
	switch binary.LittleEndian.Uint32(bom[:]) {
	case 0x1a2b3c4d:
		r.bo = binary.LittleEndian
	case 0x4d3c2b1a:
		r.bo = binary.BigEndian
	default:
		return fmt.Errorf("pcapng section at offset %d: bad byte-order magic: %w", start, ErrFormat)
	}
	blen := r.bo.Uint32(r.hdr[4:8])
	if blen < 28 || blen%4 != 0 || blen > 1<<20 {
		return fmt.Errorf("pcapng section at offset %d: bad length %d", start, blen)
	}
	r.ifaces = r.ifaces[:0]
	r.buf = grow(r.buf, int(blen-12))
	return r.s.readRecord(r.buf, false)
}

func (r *ngReader) idb(b []byte) {
	if len(b) < 8 {
		return
	}
	in := ngIface{link: r.bo.Uint16(b[0:2]), snap: r.bo.Uint32(b[4:8]), units: 1e6}
	opts := b[8:]
	for len(opts) >= 4 {
		code, l := r.bo.Uint16(opts[0:2]), int(r.bo.Uint16(opts[2:4]))
		if code == 0 || 4+l > len(opts) {
			break
		}
		if code == 9 && l >= 1 {
			v := opts[4]
			if v&0x80 == 0 && v <= 19 {
				u := uint64(1)
				for i := byte(0); i < v; i++ {
					u *= 10
				}
				in.units = u
			} else if v&0x80 != 0 && v&0x7f <= 63 {
				in.units = 1 << (v & 0x7f)
			}
		}
		opts = opts[4+(l+3)&^3:]
	}
	r.ifaces = append(r.ifaces, in)
}

func (r *ngReader) iface(id uint32) (ngIface, bool) {
	if int(id) >= len(r.ifaces) {
		return ngIface{}, false
	}
	return r.ifaces[id], true
}

// tsNanos converts a 64-bit timestamp in units/second to unix nanoseconds
// without overflowing for any resolution.
func tsNanos(ts, units uint64) int64 {
	if units == 0 {
		return 0
	}
	sec, rem := ts/units, ts%units
	hi, lo := bits.Mul64(rem, 1e9)
	ns, _ := bits.Div64(hi, lo, units)
	return int64(sec)*1e9 + int64(ns)
}

func (r *ngReader) packet(id uint32, tsh, tsl uint32, caplen, orig uint32, body []byte, dataOff int, bodyStart int64) (*Record, bool) {
	in, ok := r.iface(id)
	if !ok || int(caplen) > len(body)-dataOff {
		return nil, false
	}
	ts := tsNanos(uint64(tsh)<<32|uint64(tsl), in.units)
	r.rec = Record{Data: body[dataOff : dataOff+int(caplen)], TS: ts, CapLen: caplen, OrigLen: orig,
		LinkType: in.link, Offset: bodyStart + int64(dataOff)}
	return &r.rec, true
}

func (r *ngReader) epb(b []byte, bodyStart int64) (*Record, bool) {
	if len(b) < 20 {
		return nil, false
	}
	return r.packet(r.bo.Uint32(b[0:4]), r.bo.Uint32(b[4:8]), r.bo.Uint32(b[8:12]),
		r.bo.Uint32(b[12:16]), r.bo.Uint32(b[16:20]), b, 20, bodyStart)
}

func (r *ngReader) pb(b []byte, bodyStart int64) (*Record, bool) {
	if len(b) < 20 {
		return nil, false
	}
	return r.packet(uint32(r.bo.Uint16(b[0:2])), r.bo.Uint32(b[4:8]), r.bo.Uint32(b[8:12]),
		r.bo.Uint32(b[12:16]), r.bo.Uint32(b[16:20]), b, 20, bodyStart)
}

// spb has no timestamp and no captured length; caplen is derived.
func (r *ngReader) spb(b []byte, bodyStart int64) (*Record, bool) {
	in, ok := r.iface(0)
	if !ok || len(b) < 4 {
		return nil, false
	}
	orig := r.bo.Uint32(b[0:4])
	caplen := uint32(len(b) - 4)
	if orig < caplen {
		caplen = orig
	}
	if in.snap > 0 && in.snap < caplen {
		caplen = in.snap
	}
	r.rec = Record{Data: b[4 : 4+caplen], CapLen: caplen, OrigLen: orig, LinkType: in.link, Offset: bodyStart + 4}
	return &r.rec, true
}
