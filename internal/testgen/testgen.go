// Package testgen builds packets and capture files with known contents for
// tests and sample data. Checksums are computed so Wireshark shows the
// files as clean.
package testgen

import (
	"encoding/binary"
	"io"
	"net/netip"
	"strings"
)

// TCP flags.
const (
	FIN = 0x01
	SYN = 0x02
	RST = 0x04
	PSH = 0x08
	ACK = 0x10
)

var (
	MACA = [6]byte{0x02, 0, 0, 0, 0, 0x0a}
	MACB = [6]byte{0x02, 0, 0, 0, 0, 0x0b}
)

func be16(b []byte, v uint16) { binary.BigEndian.PutUint16(b, v) }
func be32(b []byte, v uint32) { binary.BigEndian.PutUint32(b, v) }

func csum(sum uint32, b []byte) uint32 {
	for len(b) >= 2 {
		sum += uint32(b[0])<<8 | uint32(b[1])
		b = b[2:]
	}
	if len(b) == 1 {
		sum += uint32(b[0]) << 8
	}
	return sum
}

func fold(sum uint32) uint16 {
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// Eth wraps payload in an Ethernet II header, with optional VLAN tag.
func Eth(src, dst [6]byte, etype uint16, vlan uint16, payload []byte) []byte {
	b := make([]byte, 0, 18+len(payload)+46)
	b = append(b, dst[:]...)
	b = append(b, src[:]...)
	if vlan != 0 {
		b = append(b, 0x81, 0x00, byte(vlan>>8), byte(vlan))
	}
	b = append(b, byte(etype>>8), byte(etype))
	b = append(b, payload...)
	for len(b) < 60 { // minimum frame: tests that IP length trims padding
		b = append(b, 0)
	}
	return b
}

// IP builds an IPv4 or IPv6 header around an L4 segment. For TCP and UDP
// the L4 checksum is filled in.
func IP(src, dst netip.Addr, proto uint8, l4 []byte) []byte {
	l4 = append([]byte(nil), l4...)
	var pseudo uint32
	if src.Is4() {
		s, d := src.As4(), dst.As4()
		pseudo = csum(csum(0, s[:]), d[:]) + uint32(proto) + uint32(len(l4))
	} else {
		s, d := src.As16(), dst.As16()
		pseudo = csum(csum(0, s[:]), d[:]) + uint32(proto) + uint32(len(l4))
	}
	switch proto {
	case 6:
		l4[16], l4[17] = 0, 0
		be16(l4[16:], fold(csum(pseudo, l4)))
	case 17:
		l4[6], l4[7] = 0, 0
		c := fold(csum(pseudo, l4))
		if c == 0 {
			c = 0xffff
		}
		be16(l4[6:], c)
	case 58:
		l4[2], l4[3] = 0, 0
		be16(l4[2:], fold(csum(pseudo, l4)))
	case 1:
		l4[2], l4[3] = 0, 0
		be16(l4[2:], fold(csum(0, l4)))
	}
	if src.Is4() {
		h := make([]byte, 20, 20+len(l4))
		h[0] = 0x45
		be16(h[2:], uint16(20+len(l4)))
		h[6] = 0x40 // DF
		h[8] = 64
		h[9] = proto
		s, d := src.As4(), dst.As4()
		copy(h[12:], s[:])
		copy(h[16:], d[:])
		be16(h[10:], fold(csum(0, h)))
		return append(h, l4...)
	}
	h := make([]byte, 40, 40+len(l4))
	h[0] = 0x60
	be16(h[4:], uint16(len(l4)))
	h[6] = proto
	h[7] = 64
	s, d := src.As16(), dst.As16()
	copy(h[8:], s[:])
	copy(h[24:], d[:])
	return append(h, l4...)
}

// TCP builds a TCP segment (checksum filled by IP).
func TCP(sport, dport uint16, seq, ack uint32, flags uint8, payload []byte) []byte {
	b := make([]byte, 20, 20+len(payload))
	be16(b[0:], sport)
	be16(b[2:], dport)
	be32(b[4:], seq)
	be32(b[8:], ack)
	b[12] = 5 << 4
	b[13] = flags
	be16(b[14:], 64240)
	return append(b, payload...)
}

// UDP builds a UDP datagram (checksum filled by IP).
func UDP(sport, dport uint16, payload []byte) []byte {
	b := make([]byte, 8, 8+len(payload))
	be16(b[0:], sport)
	be16(b[2:], dport)
	be16(b[4:], uint16(8+len(payload)))
	return append(b, payload...)
}

// EtherType for an address family.
func EtherType(a netip.Addr) uint16 {
	if a.Is4() {
		return 0x0800
	}
	return 0x86dd
}

// Frame is a full Ethernet frame for an IP packet.
func Frame(src, dst netip.Addr, proto uint8, l4 []byte, vlan uint16, fromA bool) []byte {
	sm, dm := MACA, MACB
	if !fromA {
		sm, dm = MACB, MACA
	}
	return Eth(sm, dm, EtherType(src), vlan, IP(src, dst, proto, l4))
}

func dnsName(name string) []byte {
	var b []byte
	for _, l := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

// DNSQuery builds a standard query.
func DNSQuery(id uint16, name string, qtype uint16) []byte {
	b := make([]byte, 12)
	be16(b[0:], id)
	b[2] = 0x01 // RD
	be16(b[4:], 1)
	b = append(b, dnsName(name)...)
	return append(b, byte(qtype>>8), byte(qtype), 0, 1)
}

// DNSAnswerA builds a response with A records, using a compression
// pointer back to the question name. rcode 3 gives NXDOMAIN with no answers.
func DNSAnswerA(id uint16, name string, rcode uint8, ips ...netip.Addr) []byte {
	b := make([]byte, 12)
	be16(b[0:], id)
	b[2] = 0x81
	b[3] = 0x80 | rcode
	be16(b[4:], 1)
	be16(b[6:], uint16(len(ips)))
	b = append(b, dnsName(name)...)
	b = append(b, 0, 1, 0, 1)
	for _, ip := range ips {
		a := ip.As4()
		b = append(b, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0x0e, 0x10, 0, 4)
		b = append(b, a[:]...)
	}
	return b
}

// ARP builds an Ethernet ARP request.
func ARP(sha [6]byte, spa, tpa netip.Addr) []byte {
	p := make([]byte, 28)
	be16(p[0:], 1)
	be16(p[2:], 0x0800)
	p[4], p[5] = 6, 4
	be16(p[6:], 1)
	copy(p[8:], sha[:])
	s, t := spa.As4(), tpa.As4()
	copy(p[14:], s[:])
	copy(p[24:], t[:])
	return Eth(sha, [6]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, 0x0806, 0, p)
}

// Pkt is one packet to write.
type Pkt struct {
	TS   int64 // unix ns
	Data []byte
	Link uint16
}

// WritePcap writes a classic pcap (microseconds unless nano) in the given
// byte order.
func WritePcap(w io.Writer, link uint16, nano bool, bo binary.ByteOrder, pkts []Pkt) error {
	h := make([]byte, 24)
	magic := uint32(0xa1b2c3d4)
	if nano {
		magic = 0xa1b23c4d
	}
	bo.PutUint32(h[0:], magic)
	bo.PutUint16(h[4:], 2)
	bo.PutUint16(h[6:], 4)
	bo.PutUint32(h[16:], 262144)
	bo.PutUint32(h[20:], uint32(link))
	if _, err := w.Write(h); err != nil {
		return err
	}
	rh := make([]byte, 16)
	for _, p := range pkts {
		frac := p.TS % 1e9
		if !nano {
			frac /= 1000
		}
		bo.PutUint32(rh[0:], uint32(p.TS/1e9))
		bo.PutUint32(rh[4:], uint32(frac))
		bo.PutUint32(rh[8:], uint32(len(p.Data)))
		bo.PutUint32(rh[12:], uint32(len(p.Data)))
		if _, err := w.Write(rh); err != nil {
			return err
		}
		if _, err := w.Write(p.Data); err != nil {
			return err
		}
	}
	return nil
}

// NgIface is one pcapng interface.
type NgIface struct {
	Link    uint16
	TSResol byte // 0 means default (6 = microseconds)
}

func ngBlock(bo binary.ByteOrder, typ uint32, body []byte) []byte {
	for len(body)%4 != 0 {
		body = append(body, 0)
	}
	n := uint32(12 + len(body))
	b := make([]byte, 8, n)
	bo.PutUint32(b[0:], typ)
	bo.PutUint32(b[4:], n)
	b = append(b, body...)
	t := make([]byte, 4)
	bo.PutUint32(t, n)
	return append(b, t...)
}

// WritePcapNG writes one section with the given interfaces. Packets use
// Pkt.Link to pick the interface (first with that link type). If spb is
// true, packets on interface 0 are written as Simple Packet Blocks.
func WritePcapNG(w io.Writer, bo binary.ByteOrder, ifaces []NgIface, pkts []Pkt, spb bool) error {
	shb := make([]byte, 16)
	bo.PutUint32(shb[0:], 0x1a2b3c4d)
	bo.PutUint16(shb[4:], 1)
	bo.PutUint64(shb[8:], ^uint64(0))
	out := ngBlock(bo, 0x0a0d0d0a, shb)
	for _, in := range ifaces {
		body := make([]byte, 8)
		bo.PutUint16(body[0:], in.Link)
		bo.PutUint32(body[4:], 262144)
		if in.TSResol != 0 {
			opt := make([]byte, 8)
			bo.PutUint16(opt[0:], 9)
			bo.PutUint16(opt[2:], 1)
			opt[4] = in.TSResol
			body = append(body, opt...)
			body = append(body, 0, 0, 0, 0) // opt_endofopt
		}
		out = append(out, ngBlock(bo, 1, body)...)
	}
	if _, err := w.Write(out); err != nil {
		return err
	}
	for _, p := range pkts {
		id := 0
		for i, in := range ifaces {
			if in.Link == p.Link {
				id = i
				break
			}
		}
		var blk []byte
		if spb && id == 0 {
			body := make([]byte, 4, 4+len(p.Data))
			bo.PutUint32(body, uint32(len(p.Data)))
			blk = ngBlock(bo, 3, append(body, p.Data...))
		} else {
			units := uint64(1e6)
			if r := ifaces[id].TSResol; r != 0 && r&0x80 == 0 {
				units = 1
				for i := byte(0); i < r; i++ {
					units *= 10
				}
			}
			ts := uint64(p.TS/1e9)*units + uint64(p.TS%1e9)*units/1e9
			body := make([]byte, 20, 20+len(p.Data))
			bo.PutUint32(body[0:], uint32(id))
			bo.PutUint32(body[4:], uint32(ts>>32))
			bo.PutUint32(body[8:], uint32(ts))
			bo.PutUint32(body[12:], uint32(len(p.Data)))
			bo.PutUint32(body[16:], uint32(len(p.Data)))
			blk = ngBlock(bo, 6, append(body, p.Data...))
		}
		if _, err := w.Write(blk); err != nil {
			return err
		}
	}
	return nil
}
