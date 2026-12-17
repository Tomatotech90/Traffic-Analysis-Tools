package tlsx

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// --- builders ---

func u16b(v ...uint16) []byte {
	var b []byte
	for _, x := range v {
		b = binary.BigEndian.AppendUint16(b, x)
	}
	return b
}
func vec16(b []byte) []byte { return append(u16b(uint16(len(b))), b...) }
func vec8(b []byte) []byte  { return append([]byte{byte(len(b))}, b...) }
func ext(t uint16, data []byte) []byte {
	return append(u16b(t), vec16(data)...)
}

type helloSpec struct {
	version uint16
	ciphers []uint16
	exts    []uint16 // order; data is filled for known types
	sni     string
	alpn    []string
	groups  []uint16
	sigalgs []uint16
	supver  []uint16
	pointf  []byte
}

func buildClientHello(s helloSpec) []byte {
	var body []byte
	body = append(body, u16b(s.version)...)
	body = append(body, make([]byte, 32)...)
	body = append(body, vec8(make([]byte, 32))...)
	body = append(body, vec16(u16b(s.ciphers...))...)
	body = append(body, vec8([]byte{0})...)
	var exts []byte
	for _, t := range s.exts {
		var d []byte
		switch t {
		case extSNI:
			name := append([]byte{0}, vec16([]byte(s.sni))...)
			d = vec16(name)
		case extALPN:
			var l []byte
			for _, a := range s.alpn {
				l = append(l, vec8([]byte(a))...)
			}
			d = vec16(l)
		case extGroups:
			d = vec16(u16b(s.groups...))
		case extSigAlgs:
			d = vec16(u16b(s.sigalgs...))
		case extSupVersion:
			d = vec8(u16b(s.supver...))
		case extPointFmts:
			d = vec8(s.pointf)
		}
		exts = append(exts, ext(t, d)...)
	}
	body = append(body, vec16(exts)...)
	msg := []byte{typeClientHello, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}
	return append(msg, body...)
}

func record(hs []byte) []byte {
	return append([]byte{22, 3, 1, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}

// The worked example of the JA4 specification (FoxIO JA4.md), with GREASE
// values added: they must not change the result.
func TestJA4SpecExample(t *testing.T) {
	s := helloSpec{
		version: 0x0303,
		ciphers: []uint16{0x2a2a, 0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc013, 0xc014, 0x009c, 0x009d, 0x002f, 0x0035},
		exts:    []uint16{0x0a0a, 0x001b, 0x0000, 0x0033, 0x0010, 0x4469, 0x0017, 0x002d, 0x000d, 0x0005, 0x0023, 0x0012, 0x002b, 0xff01, 0x000b, 0x000a, 0x0015, 0xfafa},
		sni:     "www.example.com",
		alpn:    []string{"h2", "http/1.1"},
		groups:  []uint16{0x3a3a, 0x001d, 0x0017, 0x0018},
		sigalgs: []uint16{0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601},
		supver:  []uint16{0x9a9a, 0x0304, 0x0303},
		pointf:  []byte{0},
	}
	hs := buildClientHello(s)
	types, bodies, err := Messages(hs)
	if err != nil || len(types) != 1 || types[0] != typeClientHello {
		t.Fatal(types, err)
	}
	ch, err := ParseClientHello(bodies[0])
	if err != nil {
		t.Fatal(err)
	}
	if ch.JA4 != "t13d1516h2_8daaf6152771_e5627efa2ab1" {
		t.Fatalf("JA4 %s", ch.JA4)
	}
	if ch.SNI != "www.example.com" || ch.MaxVersion != 0x0304 || ch.ALPN[1] != "http/1.1" {
		t.Fatalf("%+v", ch)
	}
	wantJA3 := "771,4865-4866-4867-49195-49199-49196-49200-52393-52392-49171-49172-156-157-47-53," +
		"27-0-51-16-17513-23-45-13-5-35-18-43-65281-11-10-21,29-23-24,0"
	if ch.JA3 != wantJA3 {
		t.Fatalf("JA3\n got %s\nwant %s", ch.JA3, wantJA3)
	}
	if len(ch.JA3Hash) != 32 {
		t.Fatal(ch.JA3Hash)
	}
}

func TestJA4Parts(t *testing.T) {
	for _, tc := range []struct {
		alpn []string
		want string
	}{
		{nil, "00"}, {[]string{""}, "00"}, {[]string{"h"}, "hh"}, {[]string{"http/1.1"}, "h1"},
		{[]string{"\x20a"}, "21"}, {[]string{"h3"}, "h3"},
	} {
		if g := ja4ALPN(tc.alpn); g != tc.want {
			t.Errorf("alpn %q: %s, want %s", tc.alpn, g, tc.want)
		}
	}
	// No SNI, no extensions, TLS 1.2: the empty hashes are all zeros.
	hs := buildClientHello(helloSpec{version: 0x0303})
	_, b, _ := Messages(hs)
	ch, _ := ParseClientHello(b[0])
	if ch.JA4 != "t12i000000_000000000000_000000000000" {
		t.Fatal(ch.JA4)
	}
	if !IsGREASE(0x0a0a) || !IsGREASE(0xfafa) || IsGREASE(0x0a0b) || IsGREASE(0x1301) {
		t.Fatal("grease")
	}
}

// A real handshake from Go's TLS stack: the parser must read it, and the
// SNI, ALPN and certificate must match what was configured.
func TestRealHandshake(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "lab.test"},
		NotBefore: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), NotAfter: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
		DNSNames: []string{"lab.test"}}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}

	cl, sv := net.Pipe()
	var cBytes, sBytes bytes.Buffer
	srv := tls.Server(&tap{Conn: sv, w: &sBytes}, &tls.Config{Certificates: []tls.Certificate{cert},
		MaxVersion: tls.VersionTLS12, NextProtos: []string{"h2"}})
	cli := tls.Client(&tap{Conn: cl, w: &cBytes}, &tls.Config{ServerName: "lab.test", InsecureSkipVerify: true,
		NextProtos: []string{"h2", "http/1.1"}})
	done := make(chan error, 1)
	go func() { done <- srv.Handshake() }()
	if err := cli.Handshake(); err != nil {
		t.Fatal(err)
	}
	<-done
	cl.Close()
	sv.Close()

	hs, err := Records(cBytes.Bytes(), 4)
	if err != nil {
		t.Fatal(err)
	}
	types, bodies, _ := Messages(hs)
	ch, err := ParseClientHello(bodies[0])
	if err != nil || types[0] != typeClientHello {
		t.Fatal(err)
	}
	if ch.SNI != "lab.test" || ch.ALPN[0] != "h2" || !strings.HasPrefix(ch.JA4, "t13d") || !strings.HasSuffix(ch.JA4[:10], "h2") {
		t.Fatalf("%s %v %s", ch.SNI, ch.ALPN, ch.JA4)
	}
	// Server side: ServerHello then Certificate, in one or more records.
	shs, err := Records(sBytes.Bytes(), 1<<20)
	if err != nil && err != ErrShort {
		t.Fatal(err)
	}
	types, bodies, _ = Messages(shs)
	var sh *ServerHello
	var c *Cert
	for i, ty := range types {
		switch ty {
		case typeServerHello:
			sh, err = ParseServerHello(bodies[i])
		case typeCertificate:
			c, err = ParseCertificate(bodies[i])
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if sh == nil || sh.Version != 0x0303 || sh.ALPN != "h2" || sh.JA3SHash == "" {
		t.Fatalf("%+v", sh)
	}
	if c == nil || c.Subject != "CN=lab.test" || !c.SelfSigned || c.SANs[0] != "lab.test" ||
		!c.NotAfter.Equal(tmpl.NotAfter) {
		t.Fatalf("%+v", c)
	}
}

type tap struct {
	net.Conn
	w *bytes.Buffer
}

func (t *tap) Write(b []byte) (int, error) { t.w.Write(b); return t.Conn.Write(b) }

func TestRecordsAndShort(t *testing.T) {
	hs := buildClientHello(helloSpec{version: 0x0303, ciphers: []uint16{0x1301}})
	rec := record(hs)
	for i := 0; i < len(rec); i++ {
		if _, err := Records(rec[:i], 4+len(hs)-4); err != ErrShort {
			t.Fatalf("cut at %d: %v", i, err)
		}
	}
	if !LooksLikeTLS(rec) || LooksLikeTLS([]byte("GET / HTTP/1.1")) {
		t.Fatal("LooksLikeTLS")
	}
	if _, err := Records([]byte("GET / HTTP/1.1\r\n"), 4); err == nil {
		t.Fatal("http accepted as TLS")
	}
}

func FuzzParse(f *testing.F) {
	f.Add(buildClientHello(helloSpec{version: 0x0303, ciphers: []uint16{0x1301}, exts: []uint16{0, 16, 43}, sni: "a", alpn: []string{"h2"}, supver: []uint16{0x304}}))
	f.Fuzz(func(t *testing.T, b []byte) {
		types, bodies, _ := Messages(b)
		for i := range types {
			ParseClientHello(bodies[i])
			ParseServerHello(bodies[i])
			ParseCertificate(bodies[i])
		}
		ParseClientHello(b)
		ParseServerHello(b)
		Records(b, 1<<16)
	})
}
