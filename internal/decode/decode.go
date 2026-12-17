// Package decode parses link, network and transport headers into a flat
// Packet struct with no allocations. All input is treated as hostile:
// every length field is bounds checked and Ethernet padding is trimmed
// using the IP length, never the captured length.
package decode

import (
	"encoding/binary"
	"net/netip"
)

// Link types (LINKTYPE_* values from tcpdump.org).
const (
	LinkNull     = 0
	LinkEthernet = 1
	LinkRaw      = 101
	LinkLoop     = 108
	LinkSLL      = 113
	LinkIPv4     = 228
	LinkIPv6     = 229
	LinkSLL2     = 276
	linkRawAlt   = 12 // RAW on some BSDs
	linkRawAlt14 = 14 // RAW on OpenBSD
)

// L3 kinds.
const (
	L3None = iota
	L3IPv4
	L3IPv6
	L3ARP
	L3Other
)

// IP protocol numbers used here.
const (
	ProtoICMP   = 1
	ProtoTCP    = 6
	ProtoUDP    = 17
	ProtoICMPv6 = 58
)

// TCP flag bits.
const (
	FIN = 0x01
	SYN = 0x02
	RST = 0x04
	PSH = 0x08
	ACK = 0x10
	URG = 0x20
	ECE = 0x40
	CWR = 0x80
)

// Packet is the decoded view of one frame. Payload aliases the input.
type Packet struct {
	HasEth    bool
	SrcMAC    [6]byte
	DstMAC    [6]byte
	VLAN      uint16 // first tag, 0 if none
	EtherType uint16

	L3     int
	Src    netip.Addr
	Dst    netip.Addr
	Proto  uint8
	TTL    uint8
	Frag   bool // non-first fragment: no transport header
	FragMF bool // first fragment of a fragmented datagram

	HasL4    bool
	SrcPort  uint16
	DstPort  uint16
	TCPFlags uint8
	Seq      uint32
	Ack      uint32
	Window   uint16
	ICMPType uint8
	ICMPCode uint8

	ArpOp  uint16
	ArpSHA [6]byte

	Payload   []byte
	Truncated bool // a header or declared length ran past the captured bytes
	BadLink   bool // unsupported link type
}

func be16(b []byte) uint16 { return binary.BigEndian.Uint16(b) }
func be32(b []byte) uint32 { return binary.BigEndian.Uint32(b) }

// Decode fills p from one frame. It never panics on malformed input.
func Decode(link uint16, b []byte, p *Packet) {
	*p = Packet{}
	switch link {
	case LinkEthernet:
		ether(b, p)
	case LinkRaw, linkRawAlt, linkRawAlt14:
		if len(b) == 0 {
			p.Truncated = true
			return
		}
		switch b[0] >> 4 {
		case 4:
			ipv4(b, p)
		case 6:
			ipv6(b, p)
		}
	case LinkIPv4:
		ipv4(b, p)
	case LinkIPv6:
		ipv6(b, p)
	case LinkNull, LinkLoop:
		if len(b) < 4 {
			p.Truncated = true
			return
		}
		fam := binary.LittleEndian.Uint32(b)
		if link == LinkLoop || fam > 0xffff {
			fam = be32(b)
		}
		switch fam {
		case 2:
			ipv4(b[4:], p)
		case 10, 23, 24, 28, 30:
			ipv6(b[4:], p)
		}
	case LinkSLL:
		if len(b) < 16 {
			p.Truncated = true
			return
		}
		l3(be16(b[14:16]), b[16:], p)
	case LinkSLL2:
		if len(b) < 20 {
			p.Truncated = true
			return
		}
		l3(be16(b[0:2]), b[20:], p)
	default:
		p.BadLink = true
	}
}

func ether(b []byte, p *Packet) {
	if len(b) < 14 {
		p.Truncated = true
		return
	}
	p.HasEth = true
	copy(p.DstMAC[:], b[0:6])
	copy(p.SrcMAC[:], b[6:12])
	et := be16(b[12:14])
	off := 14
	for i := 0; i < 4 && (et == 0x8100 || et == 0x88a8 || et == 0x9100); i++ {
		if len(b) < off+4 {
			p.Truncated = true
			return
		}
		if p.VLAN == 0 {
			p.VLAN = be16(b[off:]) & 0x0fff
		}
		et = be16(b[off+2:])
		off += 4
	}
	if et <= 1500 { // 802.3 length field: LLC frame, not IP
		p.EtherType = 0
		p.L3 = L3Other
		return
	}
	l3(et, b[off:], p)
}

func l3(et uint16, b []byte, p *Packet) {
	p.EtherType = et
	switch et {
	case 0x0800:
		ipv4(b, p)
	case 0x86dd:
		ipv6(b, p)
	case 0x0806:
		arp(b, p)
	default:
		p.L3 = L3Other
	}
}

func arp(b []byte, p *Packet) {
	p.L3 = L3ARP
	// Ethernet/IPv4 ARP only: htype 1, ptype 0x0800, hlen 6, plen 4.
	if len(b) < 28 {
		p.Truncated = true
		return
	}
	if be16(b[0:2]) != 1 || be16(b[2:4]) != 0x0800 || b[4] != 6 || b[5] != 4 {
		return
	}
	p.ArpOp = be16(b[6:8])
	copy(p.ArpSHA[:], b[8:14])
	p.Src = netip.AddrFrom4([4]byte(b[14:18]))
	p.Dst = netip.AddrFrom4([4]byte(b[24:28]))
}

func ipv4(b []byte, p *Packet) {
	p.L3 = L3IPv4
	if len(b) < 20 || b[0]>>4 != 4 {
		p.Truncated = true
		return
	}
	ihl := int(b[0]&0x0f) * 4
	tot := int(be16(b[2:4]))
	if ihl < 20 || ihl > len(b) || tot < ihl {
		p.Truncated = true
		return
	}
	end := tot
	if end > len(b) {
		end = len(b)
		p.Truncated = true
	}
	p.TTL = b[8]
	p.Proto = b[9]
	p.Src = netip.AddrFrom4([4]byte(b[12:16]))
	p.Dst = netip.AddrFrom4([4]byte(b[16:20]))
	ff := be16(b[6:8])
	if ff&0x1fff != 0 {
		p.Frag = true
		p.Payload = b[ihl:end]
		return
	}
	p.FragMF = ff&0x2000 != 0
	l4(b[ihl:end], p)
}

func ipv6(b []byte, p *Packet) {
	p.L3 = L3IPv6
	if len(b) < 40 || b[0]>>4 != 6 {
		p.Truncated = true
		return
	}
	end := 40 + int(be16(b[4:6]))
	if end > len(b) {
		end = len(b)
		p.Truncated = true
	}
	p.TTL = b[7]
	p.Src = netip.AddrFrom16([16]byte(b[8:24]))
	p.Dst = netip.AddrFrom16([16]byte(b[24:40]))
	nh := b[6]
	off := 40
	for i := 0; i < 8; i++ {
		switch nh {
		case 0, 43, 60: // hop-by-hop, routing, destination options
			if off+2 > end {
				p.Truncated = true
				p.Proto = nh
				return
			}
			n := (int(b[off+1]) + 1) * 8
			nh = b[off]
			off += n
		case 44: // fragment
			if off+8 > end {
				p.Truncated = true
				p.Proto = nh
				return
			}
			fo := be16(b[off+2:]) >> 3
			mf := be16(b[off+2:])&1 != 0
			nh = b[off]
			off += 8
			if fo != 0 {
				p.Proto = nh
				p.Frag = true
				if off <= end {
					p.Payload = b[off:end]
				}
				return
			}
			p.FragMF = mf
		case 51: // AH
			if off+2 > end {
				p.Truncated = true
				p.Proto = nh
				return
			}
			n := (int(b[off+1]) + 2) * 4
			nh = b[off]
			off += n
		default:
			i = 8
			continue
		}
		if off > end {
			p.Truncated = true
			p.Proto = nh
			return
		}
	}
	p.Proto = nh
	l4(b[off:end], p)
}

func l4(b []byte, p *Packet) {
	switch p.Proto {
	case ProtoTCP:
		if len(b) < 20 {
			p.Truncated = true
			return
		}
		doff := int(b[12]>>4) * 4
		if doff < 20 || doff > len(b) {
			p.Truncated = true
			return
		}
		p.HasL4 = true
		p.SrcPort, p.DstPort = be16(b[0:2]), be16(b[2:4])
		p.Seq, p.Ack = be32(b[4:8]), be32(b[8:12])
		p.TCPFlags = b[13]
		p.Window = be16(b[14:16])
		p.Payload = b[doff:]
	case ProtoUDP:
		if len(b) < 8 {
			p.Truncated = true
			return
		}
		p.HasL4 = true
		p.SrcPort, p.DstPort = be16(b[0:2]), be16(b[2:4])
		ul := int(be16(b[4:6]))
		switch {
		case ul >= 8 && ul <= len(b):
			p.Payload = b[8:ul]
		case ul > len(b):
			p.Payload = b[8:]
			p.Truncated = true
		default: // 0 (jumbogram) or bogus: use what the IP layer gave
			p.Payload = b[8:]
		}
	case ProtoICMP, ProtoICMPv6:
		if len(b) < 4 {
			p.Truncated = true
			return
		}
		p.HasL4 = true
		p.ICMPType, p.ICMPCode = b[0], b[1]
		p.Payload = b[4:]
	default:
		p.Payload = b
	}
}

// FlagString renders TCP flags like tcpdump: "S", "S.", "P.", "F.", "R".
func FlagString(f uint8) string {
	var out [9]byte
	n := 0
	for _, x := range []struct {
		bit uint8
		c   byte
	}{{SYN, 'S'}, {FIN, 'F'}, {RST, 'R'}, {PSH, 'P'}, {URG, 'U'}, {ECE, 'E'}, {CWR, 'W'}} {
		if f&x.bit != 0 {
			out[n] = x.c
			n++
		}
	}
	if f&ACK != 0 {
		out[n] = '.'
		n++
	}
	if n == 0 {
		return "none"
	}
	return string(out[:n])
}

// ProtoName names common IP protocols.
func ProtoName(p uint8) string {
	switch p {
	case ProtoICMP:
		return "ICMP"
	case ProtoTCP:
		return "TCP"
	case ProtoUDP:
		return "UDP"
	case ProtoICMPv6:
		return "ICMPv6"
	case 2:
		return "IGMP"
	case 47:
		return "GRE"
	case 50:
		return "ESP"
	case 51:
		return "AH"
	case 132:
		return "SCTP"
	}
	return "IP-" + itoa(int(p))
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
