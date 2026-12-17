package decode_test

import (
	"testing"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/decode"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/testgen"
)

func TestTCPOverEthernetTrimsPadding(t *testing.T) {
	// A bare SYN is 54 bytes; Eth pads to 60. Payload must stay empty.
	f := testgen.Frame(testgen.Client, testgen.Web, 6, testgen.TCP(50000, 80, 1, 0, testgen.SYN, nil), 0, true)
	if len(f) != 60 {
		t.Fatalf("frame len %d, expected padding to 60", len(f))
	}
	var p decode.Packet
	decode.Decode(decode.LinkEthernet, f, &p)
	if p.L3 != decode.L3IPv4 || !p.HasL4 || p.Proto != 6 {
		t.Fatalf("decode: %+v", p)
	}
	if p.Src != testgen.Client || p.Dst != testgen.Web || p.SrcPort != 50000 || p.DstPort != 80 {
		t.Fatalf("addresses: %v:%d -> %v:%d", p.Src, p.SrcPort, p.Dst, p.DstPort)
	}
	if p.TCPFlags != decode.SYN || p.Seq != 1 {
		t.Fatalf("flags %x seq %d", p.TCPFlags, p.Seq)
	}
	if len(p.Payload) != 0 {
		t.Fatalf("padding leaked into payload: %d bytes", len(p.Payload))
	}
	if p.Truncated {
		t.Fatal("truncated")
	}
}

func TestVLANIPv6UDP(t *testing.T) {
	f := testgen.Frame(testgen.V6C, testgen.V6R, 17, testgen.UDP(5353, 53, []byte("abc")), 100, true)
	var p decode.Packet
	decode.Decode(decode.LinkEthernet, f, &p)
	if p.VLAN != 100 || p.L3 != decode.L3IPv6 || p.Proto != 17 || string(p.Payload) != "abc" {
		t.Fatalf("got vlan %d l3 %d proto %d payload %q", p.VLAN, p.L3, p.Proto, p.Payload)
	}
}

func TestIPv6ExtensionAndFragment(t *testing.T) {
	udp := testgen.UDP(1000, 2000, []byte("data"))
	pkt := testgen.IP(testgen.V6C, testgen.V6R, 17, udp)
	// Insert a hop-by-hop header (8 bytes) before UDP.
	hbh := []byte{17, 0, 1, 4, 0, 0, 0, 0}
	ext := append(append(append([]byte{}, pkt[:40]...), hbh...), pkt[40:]...)
	ext[6] = 0
	ext[4], ext[5] = 0, byte(len(hbh)+len(udp))
	var p decode.Packet
	decode.Decode(decode.LinkRaw, ext, &p)
	if p.Proto != 17 || !p.HasL4 || p.DstPort != 2000 || string(p.Payload) != "data" {
		t.Fatalf("hop-by-hop: proto %d l4 %v port %d payload %q", p.Proto, p.HasL4, p.DstPort, p.Payload)
	}
	// Non-first fragment: no transport header must be parsed.
	frag := append(append(append([]byte{}, pkt[:40]...), 17, 0, 0, 8, 0, 0, 0, 1), []byte("rest-of-datagram")...)
	frag[6] = 44
	frag[4], frag[5] = 0, byte(8+16)
	decode.Decode(decode.LinkRaw, frag, &p)
	if !p.Frag || p.HasL4 || p.Proto != 17 {
		t.Fatalf("fragment: frag %v l4 %v proto %d", p.Frag, p.HasL4, p.Proto)
	}
}

func TestIPv4NonFirstFragment(t *testing.T) {
	pkt := testgen.IP(testgen.Client, testgen.Web, 6, testgen.TCP(1, 2, 0, 0, 0, []byte("xxxx")))
	pkt[6], pkt[7] = 0x00, 0x10 // fragment offset 16 (128 bytes)
	var p decode.Packet
	decode.Decode(decode.LinkIPv4, pkt, &p)
	if !p.Frag || p.HasL4 {
		t.Fatalf("frag %v l4 %v", p.Frag, p.HasL4)
	}
}

func TestOtherLinkTypes(t *testing.T) {
	ip := testgen.IP(testgen.Client, testgen.Web, 17, testgen.UDP(1, 53, nil))
	null := append([]byte{2, 0, 0, 0}, ip...)   // macOS loopback, little endian AF_INET
	nullBE := append([]byte{0, 0, 0, 2}, ip...) // big endian capture host
	loop := append([]byte{0, 0, 0, 2}, ip...)   // OpenBSD loop: network order
	sll := append(make([]byte, 16), ip...)      // Linux cooked v1
	sll[14], sll[15] = 0x08, 0x00
	sll2 := append(make([]byte, 20), ip...) // Linux cooked v2
	sll2[0], sll2[1] = 0x08, 0x00
	for _, tc := range []struct {
		name string
		link uint16
		b    []byte
	}{
		{"null", decode.LinkNull, null}, {"null-be", decode.LinkNull, nullBE}, {"loop", decode.LinkLoop, loop},
		{"sll", decode.LinkSLL, sll}, {"sll2", decode.LinkSLL2, sll2}, {"raw", decode.LinkRaw, ip},
		{"ipv4", decode.LinkIPv4, ip},
	} {
		var p decode.Packet
		decode.Decode(tc.link, tc.b, &p)
		if p.L3 != decode.L3IPv4 || p.DstPort != 53 || p.Src != testgen.Client {
			t.Errorf("%s: l3 %d port %d src %v", tc.name, p.L3, p.DstPort, p.Src)
		}
	}
	var p decode.Packet
	decode.Decode(9999, ip, &p)
	if !p.BadLink {
		t.Error("unknown link type not flagged")
	}
}

func TestARP(t *testing.T) {
	mac := [6]byte{2, 0, 0, 0, 0, 1}
	var p decode.Packet
	decode.Decode(decode.LinkEthernet, testgen.ARP(mac, testgen.Gateway, testgen.Client), &p)
	if p.L3 != decode.L3ARP || p.ArpOp != 1 || p.ArpSHA != mac || p.Src != testgen.Gateway || p.Dst != testgen.Client {
		t.Fatalf("arp: %+v", p)
	}
}

func TestTruncatedHeadersNeverPanic(t *testing.T) {
	f := testgen.Frame(testgen.Client, testgen.Web, 6, testgen.TCP(1, 2, 3, 4, testgen.ACK, []byte("payload")), 7, true)
	for n := 0; n <= len(f); n++ {
		var p decode.Packet
		decode.Decode(decode.LinkEthernet, f[:n], &p)
	}
	// IP total length larger than captured bytes: flagged, payload bounded.
	var p decode.Packet
	short := f[:len(f)-4]
	decode.Decode(decode.LinkEthernet, short, &p)
	if !p.Truncated {
		t.Fatal("snaplen-cut packet not flagged as truncated")
	}
}

func TestFlagString(t *testing.T) {
	for f, want := range map[uint8]string{decode.SYN: "S", decode.SYN | decode.ACK: "S.", decode.PSH | decode.ACK: "P.",
		decode.FIN | decode.ACK: "F.", decode.RST: "R", 0: "none"} {
		if got := decode.FlagString(f); got != want {
			t.Errorf("%x: %s want %s", f, got, want)
		}
	}
}

func FuzzDecode(f *testing.F) {
	f.Add(uint16(1), testgen.Frame(testgen.Client, testgen.Web, 6, testgen.TCP(1, 2, 3, 4, 0x18, []byte("x")), 5, true))
	f.Add(uint16(101), testgen.IP(testgen.V6C, testgen.V6R, 17, testgen.UDP(1, 2, []byte("y"))))
	f.Add(uint16(113), make([]byte, 40))
	f.Fuzz(func(t *testing.T, link uint16, b []byte) {
		var p decode.Packet
		decode.Decode(link, b, &p)
		if len(p.Payload) > len(b) {
			t.Fatal("payload longer than input")
		}
		if p.Src.IsValid() && !p.Src.Is4() && !p.Src.Is6() {
			t.Fatal("invalid address")
		}
	})
}
