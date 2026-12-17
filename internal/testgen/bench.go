package testgen

import (
	"bytes"
	"encoding/binary"
	"net/netip"
)

// BenchCapture builds a pcap with n TCP connections from 250 clients, each
// with a DNS query, a handshake, six 1400-byte server segments and a FIN
// exchange (11 packets per connection, 2 flows per connection).
func BenchCapture(n int) []byte {
	var pkts []Pkt
	ts := Base
	srv := netip.MustParseAddr("192.0.2.80")
	body := bytes.Repeat([]byte("A"), 1400)
	add := func(d []byte) { pkts = append(pkts, Pkt{TS: ts, Data: d, Link: 1}); ts += 50e3 }
	for i := 0; i < n; i++ {
		c := netip.AddrFrom4([4]byte{10, 1, 0, byte(i%250 + 1)})
		sp := uint16(20000 + i%40000)
		add(Frame(c, Gateway, 17, UDP(sp, 53, DNSQuery(uint16(i), "host.example.com", 1)), 0, true))
		add(Frame(c, srv, 6, TCP(sp, 443, 1, 0, SYN, nil), 0, true))
		add(Frame(srv, c, 6, TCP(443, sp, 1, 2, SYN|ACK, nil), 0, false))
		seq := uint32(2)
		for j := 0; j < 6; j++ {
			add(Frame(srv, c, 6, TCP(443, sp, seq, 2, ACK, body), 0, false))
			seq += 1400
		}
		add(Frame(c, srv, 6, TCP(sp, 443, 2, seq, FIN|ACK, nil), 0, true))
		add(Frame(srv, c, 6, TCP(443, sp, seq, 3, FIN|ACK, nil), 0, false))
	}
	var buf bytes.Buffer
	WritePcap(&buf, 1, false, binary.LittleEndian, pkts)
	return buf.Bytes()
}

// BenchHTTPCapture builds n HTTP connections, each a GET with an 8400-byte
// response, so the HTTP parser and reassembly are on the hot path.
func BenchHTTPCapture(n int) []byte {
	var pkts []Pkt
	srv := netip.MustParseAddr("192.0.2.80")
	body := bytes.Repeat([]byte("A"), 8400)
	resp := append([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 8400\r\n\r\n"), body...)
	for i := 0; i < n; i++ {
		c := netip.AddrFrom4([4]byte{10, 1, byte(i / 250 % 250), byte(i%250 + 1)})
		v := NewConv(c, srv, uint16(20000+i%40000), 80, Base+int64(i)*1e6)
		v.Step = 10e3
		v.Send(true, []byte("GET /file HTTP/1.1\r\nHost: bench.example\r\nUser-Agent: bench\r\n\r\n"))
		v.Send(false, resp)
		pkts = append(pkts, v.Close()...)
	}
	var buf bytes.Buffer
	WritePcap(&buf, 1, false, binary.LittleEndian, SortPkts(pkts))
	return buf.Bytes()
}
