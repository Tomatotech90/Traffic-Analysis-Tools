package testgen

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math/big"
	"net/netip"
	"sort"
	"time"
)

// Conv builds one TCP conversation: handshake, data in segments of at most
// 1400 bytes (each acknowledged), and a FIN exchange.
type Conv struct {
	C, S       netip.Addr
	CP, SP     uint16
	T          int64 // time of the next packet
	Step       int64
	Out        []Pkt
	cseq, sseq uint32
	cmac, smac [6]byte
}

// NewConv starts a conversation with a full three-way handshake.
func NewConv(c, s netip.Addr, cp, sp uint16, t int64) *Conv {
	v := &Conv{C: c, S: s, CP: cp, SP: sp, T: t, Step: 1e6, cseq: 1000, sseq: 50000, cmac: MACA, smac: MACB}
	v.pkt(true, SYN, nil)
	v.cseq++
	v.pkt(false, SYN|ACK, nil)
	v.sseq++
	v.pkt(true, ACK, nil)
	return v
}

func (v *Conv) pkt(fromC bool, flags uint8, data []byte) {
	src, dst, sp, dp, seq, ack, sm, dm := v.C, v.S, v.CP, v.SP, v.cseq, v.sseq, v.cmac, v.smac
	if !fromC {
		src, dst, sp, dp, seq, ack, sm, dm = v.S, v.C, v.SP, v.CP, v.sseq, v.cseq, v.smac, v.cmac
	}
	if flags&SYN != 0 && flags&ACK == 0 {
		ack = 0
	}
	f := Eth(sm, dm, EtherType(src), 0, IP(src, dst, 6, TCP(sp, dp, seq, ack, flags, data)))
	v.Out = append(v.Out, Pkt{TS: v.T, Data: f, Link: 1})
	v.T += v.Step
}

// Send sends data from one side, acknowledged by the other.
func (v *Conv) Send(fromClient bool, data []byte) *Conv {
	for len(data) > 0 {
		n := min(len(data), 1400)
		v.pkt(fromClient, PSH|ACK, data[:n])
		if fromClient {
			v.cseq += uint32(n)
		} else {
			v.sseq += uint32(n)
		}
		v.pkt(!fromClient, ACK, nil)
		data = data[n:]
	}
	return v
}

// Wait moves the clock.
func (v *Conv) Wait(d time.Duration) *Conv { v.T += int64(d); return v }

// Close exchanges FINs and returns the packets.
func (v *Conv) Close() []Pkt {
	v.pkt(true, FIN|ACK, nil)
	v.cseq++
	v.pkt(false, FIN|ACK, nil)
	v.sseq++
	v.pkt(true, ACK, nil)
	return v.Out
}

// ---------- TLS ----------

func u16s(v ...uint16) []byte {
	var b []byte
	for _, x := range v {
		b = binary.BigEndian.AppendUint16(b, x)
	}
	return b
}
func v16(b []byte) []byte { return append(u16s(uint16(len(b))), b...) }
func v8(b []byte) []byte  { return append([]byte{byte(len(b))}, b...) }
func v24(b []byte) []byte {
	return append([]byte{byte(len(b) >> 16), byte(len(b) >> 8), byte(len(b))}, b...)
}
func hsMsg(t byte, body []byte) []byte {
	return append([]byte{t}, v24(body)...)
}

// TLSRecord wraps handshake bytes in one record.
func TLSRecord(typ byte, b []byte) []byte {
	return append([]byte{typ, 3, 1, byte(len(b) >> 8), byte(len(b))}, b...)
}

// ClientHello builds a ClientHello message with SNI, ALPN, groups,
// signature algorithms and, when tls13 is set, supported_versions.
func ClientHello(sni string, alpn []string, tls13 bool) []byte {
	var body []byte
	body = append(body, u16s(0x0303)...)
	body = append(body, bytes.Repeat([]byte{7}, 32)...)
	body = append(body, v8(nil)...)
	body = append(body, v16(u16s(0x1301, 0x1302, 0xc02b, 0xc02f, 0x009c, 0x002f))...)
	body = append(body, v8([]byte{0})...)
	var ext []byte
	add := func(t uint16, d []byte) { ext = append(ext, append(u16s(t), v16(d)...)...) }
	if sni != "" {
		add(0x0000, v16(append([]byte{0}, v16([]byte(sni))...)))
	}
	add(0x000a, v16(u16s(0x001d, 0x0017)))
	add(0x000b, v8([]byte{0}))
	add(0x000d, v16(u16s(0x0403, 0x0804, 0x0401)))
	if len(alpn) > 0 {
		var l []byte
		for _, a := range alpn {
			l = append(l, v8([]byte(a))...)
		}
		add(0x0010, v16(l))
	}
	if tls13 {
		add(0x002b, v8(u16s(0x0304, 0x0303)))
	}
	body = append(body, v16(ext)...)
	return hsMsg(1, body)
}

// ServerHello builds a ServerHello; version 0x0304 is sent through
// supported_versions as TLS 1.3 does.
func ServerHello(version, cipher uint16) []byte {
	legacy := version
	var ext []byte
	if version == 0x0304 {
		legacy = 0x0303
		ext = append(u16s(0x002b), v16(u16s(0x0304))...)
	}
	body := append(u16s(legacy), bytes.Repeat([]byte{9}, 32)...)
	body = append(body, v8(nil)...)
	body = append(body, u16s(cipher)...)
	body = append(body, 0)
	body = append(body, v16(ext)...)
	return hsMsg(2, body)
}

// SelfSignedCert is a fixed Ed25519 certificate (deterministic bytes).
func SelfSignedCert(cn string, notBefore, notAfter time.Time) []byte {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{42}, 32))
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1001), Subject: pkix.Name{CommonName: cn},
		NotBefore: notBefore, NotAfter: notAfter, DNSNames: []string{cn}}
	der, err := x509.CreateCertificate(nil, tmpl, tmpl, key.Public(), key)
	if err != nil {
		panic(err)
	}
	return der
}

// CertificateMsg wraps one DER certificate in a Certificate message.
func CertificateMsg(der []byte) []byte { return hsMsg(11, v24(v24(der))) }

// ---------- the threat scenario ----------

// Threat scenario addresses.
var (
	Victim   = netip.MustParseAddr("10.0.0.20")
	Admin    = netip.MustParseAddr("10.0.0.21")
	Tunneler = netip.MustParseAddr("10.0.0.22")
	DGAHost  = netip.MustParseAddr("10.0.0.23")
	Uploader = netip.MustParseAddr("10.0.0.24")
	Shell    = netip.MustParseAddr("10.0.0.25")
	Router   = netip.MustParseAddr("10.0.0.2")
	Resolver = netip.MustParseAddr("10.0.0.1")
	C2       = netip.MustParseAddr("203.0.113.50")
	Dropper  = netip.MustParseAddr("198.51.100.7")
	Phish    = netip.MustParseAddr("203.0.113.80")
	Cloud    = netip.MustParseAddr("1.1.1.1")
	Exfil    = netip.MustParseAddr("203.0.113.99")
	Listener = netip.MustParseAddr("203.0.113.66")
	SSHHost  = netip.MustParseAddr("203.0.113.10")
	TelnetSv = netip.MustParseAddr("10.0.0.30")
)

// FakeEXE is the body of the downloaded "executable".
var FakeEXE = append([]byte("MZ\x90\x00\x03\x00\x00\x00This program cannot be run in DOS mode."), bytes.Repeat([]byte{0xcc}, 3000)...)

// ThreatScenario returns a capture with one example of most detections:
// beaconing over HTTP on 8081, an executable download with curl, HTTP Basic
// auth, a DNS tunnel, DGA-style NXDOMAIN lookups, a port-445 host sweep, a
// self-signed and expired certificate on TLS 1.0, a normal TLS 1.3 session,
// a Telnet session, a shell on port 4444, an upload of upload bytes, a two
// hour SSH session and a second MAC address claiming the resolver's IP.
func ThreatScenario(upload int) []Pkt {
	var out []Pkt
	t := Base
	ms := int64(time.Millisecond)

	// 1. Beacon every 60 s (+-0.5 s) with a tiny HTTP check-in.
	for i := 0; i < 10; i++ {
		jit := int64((i*37)%11-5) * 100 * ms
		v := NewConv(Victim, C2, uint16(49200+i), 8081, t+1e9+int64(i)*60e9+jit)
		v.Send(true, []byte("GET /check?id=7f3a HTTP/1.1\r\nHost: 203.0.113.50:8081\r\nUser-Agent: Mozilla/5.0\r\n\r\n"))
		v.Send(false, []byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
		out = append(out, v.Close()...)
	}

	// 2. Executable download with curl.
	v := NewConv(Victim, Dropper, 49300, 80, t+5*ms)
	v.Send(true, []byte("GET /files/update.exe HTTP/1.1\r\nHost: updates.example.net\r\nUser-Agent: curl/8.4.0\r\nAccept: */*\r\n\r\n"))
	v.Send(false, append([]byte(fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n", len(FakeEXE))), FakeEXE...))
	out = append(out, v.Close()...)

	// 3. HTTP Basic auth to the router.
	cred := base64.StdEncoding.EncodeToString([]byte("admin:hunter2"))
	v = NewConv(Admin, Router, 49400, 80, t+20e9)
	v.Send(true, []byte("GET /admin HTTP/1.1\r\nHost: router.lan\r\nAuthorization: Basic "+cred+"\r\n\r\n"))
	v.Send(false, []byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 13\r\n\r\n<html></html>"))
	out = append(out, v.Close()...)

	// 4. DNS tunnel: 40 TXT queries with 32-character hex labels.
	tt := t + 30e9
	for i := 0; i < 40; i++ {
		name := fmt.Sprintf("%032x.t.evil-tunnel.com", uint64(i)*0x9e3779b97f4a7c15+12345)
		out = append(out, Pkt{TS: tt, Link: 1, Data: Frame(Tunneler, Resolver, 17, UDP(uint16(40000+i), 53, DNSQuery(uint16(i), name, 16)), 0, true)})
		out = append(out, Pkt{TS: tt + ms, Link: 1, Data: Frame(Resolver, Tunneler, 17, UDP(53, uint16(40000+i), DNSAnswerA(uint16(i), name, 0)), 0, false)})
		tt += 250 * ms
	}

	// 5. DGA: 25 random .com names, all NXDOMAIN.
	tt = t + 45e9
	for i := 0; i < 25; i++ {
		name := fmt.Sprintf("q%07xzk%03d.com", uint32(i)*2654435761, i)
		out = append(out, Pkt{TS: tt, Link: 1, Data: Frame(DGAHost, Resolver, 17, UDP(uint16(41000+i), 53, DNSQuery(uint16(500+i), name, 1)), 0, true)})
		out = append(out, Pkt{TS: tt + ms, Link: 1, Data: Frame(Resolver, DGAHost, 17, UDP(53, uint16(41000+i), DNSAnswerA(uint16(500+i), name, 3)), 0, false)})
		tt += 100 * ms
	}

	// 6. Host sweep on 445: 30 SYNs, no answers.
	tt = t + 50e9
	for i := 0; i < 30; i++ {
		dst := netip.AddrFrom4([4]byte{10, 0, 0, byte(100 + i)})
		out = append(out, Pkt{TS: tt, Link: 1, Data: Frame(Scanner, dst, 6, TCP(45000, 445, 1, 0, SYN, nil), 0, true)})
		tt += 20 * ms
	}

	// 7. TLS 1.0 with a self-signed certificate that expired in 2025.
	der := SelfSignedCert("secure-login.example", time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC), time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC))
	v = NewConv(Victim, Phish, 49500, 443, t+70e9)
	v.Send(true, TLSRecord(22, ClientHello("secure-login.example", []string{"http/1.1"}, false)))
	v.Send(false, TLSRecord(22, append(append(ServerHello(0x0301, 0x002f), CertificateMsg(der)...), hsMsg(14, nil)...)))
	v.Send(true, TLSRecord(20, []byte{1}))
	v.Send(true, TLSRecord(23, bytes.Repeat([]byte{0xab}, 300)))
	out = append(out, v.Close()...)

	// 8. A normal TLS 1.3 session.
	v = NewConv(Victim, Cloud, 49501, 443, t+72e9)
	v.Send(true, TLSRecord(22, ClientHello("cloudflare-dns.com", []string{"h2", "http/1.1"}, true)))
	v.Send(false, append(TLSRecord(22, ServerHello(0x0304, 0x1301)), TLSRecord(23, bytes.Repeat([]byte{0x55}, 2000))...))
	v.Send(true, TLSRecord(23, bytes.Repeat([]byte{0x66}, 500)))
	out = append(out, v.Close()...)

	// 9. Telnet login.
	v = NewConv(Admin, TelnetSv, 49600, 23, t+80e9)
	v.Send(false, []byte("login: "))
	v.Send(true, []byte("root\r\n"))
	v.Send(false, []byte("Password: "))
	v.Send(true, []byte("toor\r\n"))
	out = append(out, v.Close()...)

	// 10. A shell on 4444.
	v = NewConv(Shell, Listener, 49700, 4444, t+90e9)
	v.Send(false, []byte("$ "))
	v.Send(true, []byte("uname -a\n"))
	out = append(out, v.Close()...)

	// 11. Upload.
	if upload > 0 {
		v = NewConv(Uploader, Exfil, 49800, 443, t+100e9)
		v.Send(true, bytes.Repeat([]byte{0x42}, upload))
		v.Send(false, []byte("ok"))
		out = append(out, v.Close()...)
	}

	// 12. A two hour SSH session with a keep-alive every 10 minutes.
	v = NewConv(Victim, SSHHost, 49900, 22, t+110e9)
	v.Send(false, []byte("SSH-2.0-OpenSSH_9.6\r\n"))
	v.Send(true, []byte("SSH-2.0-OpenSSH_9.6\r\n"))
	for i := 0; i < 12; i++ {
		v.Wait(10 * time.Minute)
		v.Send(true, bytes.Repeat([]byte{1}, 48))
	}
	out = append(out, v.Close()...)

	// 13. ARP: a second MAC claims the resolver's address, and the
	// resolver answers with its own MAC.
	evil := [6]byte{0x02, 0, 0, 0, 0, 0x66}
	out = append(out, Pkt{TS: t + 40e9, Link: 1, Data: ARP(evil, Resolver, Victim)})
	return SortPkts(out)
}

// SortPkts orders packets by time (stable).
func SortPkts(p []Pkt) []Pkt {
	sort.SliceStable(p, func(i, j int) bool { return p[i].TS < p[j].TS })
	return p
}
