package testgen

import (
	"net/netip"

	"time"
)

// Base is the start time of every scenario: 2026-01-01 00:00:00 UTC.
var Base = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC).UnixNano()

var (
	Client  = netip.MustParseAddr("10.0.0.5")
	Gateway = netip.MustParseAddr("10.0.0.1")
	Web     = netip.MustParseAddr("93.184.216.34")
	CDN     = netip.MustParseAddr("1.1.1.1")
	Google  = netip.MustParseAddr("8.8.8.8")
	V6C     = netip.MustParseAddr("fe80::5")
	V6R     = netip.MustParseAddr("fe80::1")
	Scanner = netip.MustParseAddr("10.0.0.66")
	Target  = netip.MustParseAddr("10.0.0.10")
)

// Lengths of the web scenario payloads.
const (
	HTTPReq  = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"
	HTTPResp = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"
)

// WebScenario returns a small mixed capture with known answers:
//   - DNS lookup for example.com (answered) and bad.example (NXDOMAIN)
//   - one full HTTP connection with one retransmitted server segment
//   - one TCP flow seen mid-conversation (server speaks first, port 443)
//   - an ARP request from the gateway
//   - an IPv6 DNS query inside VLAN 100, with no answer
//   - one ICMP echo request with no answer
func WebScenario() []Pkt {
	var out []Pkt
	t := Base
	add := func(d []byte) {
		out = append(out, Pkt{TS: t, Data: d, Link: 1})
		t += 10e6 // 10 ms apart
	}
	add(Frame(Client, Gateway, 17, UDP(53000, 53, DNSQuery(0x1111, "example.com", 1)), 0, true))
	add(Frame(Gateway, Client, 17, UDP(53, 53000, DNSAnswerA(0x1111, "example.com", 0, Web)), 0, false))

	c, s := uint32(1000), uint32(5000)
	add(Frame(Client, Web, 6, TCP(50000, 80, c, 0, SYN, nil), 0, true))
	add(Frame(Web, Client, 6, TCP(80, 50000, s, c+1, SYN|ACK, nil), 0, false))
	c, s = c+1, s+1
	add(Frame(Client, Web, 6, TCP(50000, 80, c, s, ACK, nil), 0, true))
	add(Frame(Client, Web, 6, TCP(50000, 80, c, s, PSH|ACK, []byte(HTTPReq)), 0, true))
	c += uint32(len(HTTPReq))
	add(Frame(Web, Client, 6, TCP(80, 50000, s, c, ACK, nil), 0, false))
	resp := Frame(Web, Client, 6, TCP(80, 50000, s, c, PSH|ACK, []byte(HTTPResp)), 0, false)
	add(resp)
	add(resp) // retransmission
	s += uint32(len(HTTPResp))
	add(Frame(Client, Web, 6, TCP(50000, 80, c, s, ACK, nil), 0, true))
	add(Frame(Client, Web, 6, TCP(50000, 80, c, s, FIN|ACK, nil), 0, true))
	add(Frame(Web, Client, 6, TCP(80, 50000, s, c+1, FIN|ACK, nil), 0, false))
	add(Frame(Client, Web, 6, TCP(50000, 80, c+1, s+1, ACK, nil), 0, true))

	add(Frame(Client, Gateway, 17, UDP(53001, 53, DNSQuery(0x2222, "bad.example", 1)), 0, true))
	add(Frame(Gateway, Client, 17, UDP(53, 53001, DNSAnswerA(0x2222, "bad.example", 3)), 0, false))

	add(Frame(CDN, Client, 6, TCP(443, 51515, 7000, 9000, PSH|ACK, []byte("midstream-data")), 0, false))
	add(Frame(Client, CDN, 6, TCP(51515, 443, 9000, 7014, ACK, nil), 0, true))

	add(ARP([6]byte{0x02, 0, 0, 0, 0, 0x01}, Gateway, Client))
	add(Frame(V6C, V6R, 17, UDP(53002, 53, DNSQuery(0x3333, "example.com", 28)), 100, true))
	add(Frame(Client, Google, 1, []byte{8, 0, 0, 0, 0, 1, 0, 1, 'p', 'i', 'n', 'g'}, 0, true))
	return out
}

// ScanScenario returns a SYN scan of 205 ports on one target from one source port:
// ports 22 and 80 answer SYN+ACK (and the scanner resets), ports 201 to
// 205 never answer, every other port answers RST+ACK.
func ScanScenario() []Pkt {
	var out []Pkt
	t := Base
	add := func(d []byte) {
		out = append(out, Pkt{TS: t, Data: d, Link: 1})
		t += 1e6
	}
	for port := uint16(1); port <= 205; port++ {
		add(Frame(Scanner, Target, 6, TCP(40000, port, 777, 0, SYN, nil), 0, true))
		switch {
		case port == 22 || port == 80:
			add(Frame(Target, Scanner, 6, TCP(port, 40000, 100, 778, SYN|ACK, nil), 0, false))
			add(Frame(Scanner, Target, 6, TCP(40000, port, 778, 0, RST, nil), 0, true))
		case port <= 200:
			add(Frame(Target, Scanner, 6, TCP(port, 40000, 0, 778, RST|ACK, nil), 0, false))
		}
	}
	return out
}
