// Package tlsx reads the clear-text part of a TLS handshake: the
// ClientHello (SNI, ALPN, versions, JA3 and JA4 fingerprints), the
// ServerHello (chosen version and cipher, JA3S) and, before TLS 1.3, the
// server certificate. It never panics on malformed input.
package tlsx

import (
	"bytes"
	"crypto/md5"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Handshake message types.
const (
	typeClientHello = 1
	typeServerHello = 2
	typeCertificate = 11
)

// Extension numbers used here.
const (
	extSNI        = 0x0000
	extGroups     = 0x000a
	extPointFmts  = 0x000b
	extSigAlgs    = 0x000d
	extALPN       = 0x0010
	extSupVersion = 0x002b
)

// ErrShort means more bytes are needed.
var ErrShort = errors.New("tls: need more data")

// IsGREASE reports a reserved GREASE value (RFC 8701): 0x0a0a, 0x1a1a, ...
func IsGREASE(v uint16) bool { return v&0x0f0f == 0x0a0a && v>>8 == v&0xff }

// ClientHello is what the client offered.
type ClientHello struct {
	Version    uint16 // legacy_version field
	MaxVersion uint16 // highest supported_versions value, or Version
	Ciphers    []uint16
	Extensions []uint16 // in order, GREASE included
	Groups     []uint16
	PointFmts  []uint8
	SigAlgs    []uint16
	SNI        string
	ALPN       []string
	JA3        string // the raw JA3 string
	JA3Hash    string // md5 of JA3
	JA4        string
	supMax     uint16
}

// ServerHello is what the server chose.
type ServerHello struct {
	Version    uint16 // negotiated (supported_versions if present)
	Cipher     uint16
	Extensions []uint16
	ALPN       string
	JA3S       string
	JA3SHash   string
}

// Cert is the leaf certificate a server sent (TLS 1.2 and older).
type Cert struct {
	Subject    string
	Issuer     string
	SANs       []string
	NotBefore  time.Time
	NotAfter   time.Time
	SelfSigned bool
	SHA256     string
}

type reader struct {
	b   []byte
	bad bool
}

func (r *reader) n(k int) []byte {
	if r.bad || k < 0 || len(r.b) < k {
		r.bad = true
		return nil
	}
	v := r.b[:k]
	r.b = r.b[k:]
	return v
}
func (r *reader) u8() uint8 {
	b := r.n(1)
	if b == nil {
		return 0
	}
	return b[0]
}
func (r *reader) u16() uint16 {
	b := r.n(2)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint16(b)
}
func (r *reader) u24() int {
	b := r.n(3)
	if b == nil {
		return 0
	}
	return int(b[0])<<16 | int(b[1])<<8 | int(b[2])
}
func (r *reader) vec8() []byte  { return r.n(int(r.u8())) }
func (r *reader) vec16() []byte { return r.n(int(r.u16())) }

// Records joins the handshake payload of consecutive TLS records at the
// start of a stream. It returns ErrShort while a record is incomplete and
// an error when the bytes are not TLS handshake records.
func Records(stream []byte, need int) ([]byte, error) {
	var out []byte
	for len(stream) > 0 && len(out) < need {
		if len(stream) < 5 {
			return out, ErrShort
		}
		typ, ver, n := stream[0], binary.BigEndian.Uint16(stream[1:3]), int(binary.BigEndian.Uint16(stream[3:5]))
		if ver>>8 != 3 || n > 18432 {
			return out, fmt.Errorf("not a TLS record")
		}
		if typ != 22 { // handshake only; ChangeCipherSpec or data ends the clear part
			return out, nil
		}
		if len(stream) < 5+n {
			return out, ErrShort
		}
		out = append(out, stream[5:5+n]...)
		stream = stream[5+n:]
	}
	if len(out) < need {
		return out, ErrShort
	}
	return out, nil
}

// LooksLikeTLS reports whether a stream starts with a TLS handshake record.
func LooksLikeTLS(b []byte) bool {
	return len(b) >= 3 && b[0] == 22 && b[1] == 3 && b[2] <= 4
}

// Messages splits handshake bytes into (type, body) pairs. A cut-off
// final message is reported with ErrShort.
func Messages(hs []byte) (types []uint8, bodies [][]byte, err error) {
	for len(hs) > 0 {
		if len(hs) < 4 {
			return types, bodies, ErrShort
		}
		n := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
		if len(hs) < 4+n {
			return types, bodies, ErrShort
		}
		types = append(types, hs[0])
		bodies = append(bodies, hs[4:4+n])
		hs = hs[4+n:]
	}
	return types, bodies, nil
}

// ParseClientHello reads a ClientHello message body.
func ParseClientHello(b []byte) (*ClientHello, error) {
	r := &reader{b: b}
	ch := &ClientHello{Version: r.u16()}
	r.n(32)  // random
	r.vec8() // session id
	cs := r.vec16()
	r.vec8() // compression methods
	if r.bad || len(cs)%2 != 0 {
		return nil, errors.New("tls: bad ClientHello")
	}
	for i := 0; i+1 < len(cs); i += 2 {
		ch.Ciphers = append(ch.Ciphers, binary.BigEndian.Uint16(cs[i:]))
	}
	if len(r.b) >= 2 {
		exts := &reader{b: r.vec16()}
		for len(exts.b) > 0 && !exts.bad {
			typ := exts.u16()
			data := exts.vec16()
			if exts.bad {
				break
			}
			ch.Extensions = append(ch.Extensions, typ)
			parseClientExt(ch, typ, data)
		}
	}
	ch.MaxVersion = ch.Version
	ch.fingerprints()
	return ch, nil
}

func u16list(b []byte) []uint16 {
	var out []uint16
	for i := 0; i+1 < len(b); i += 2 {
		out = append(out, binary.BigEndian.Uint16(b[i:]))
	}
	return out
}

func parseClientExt(ch *ClientHello, typ uint16, data []byte) {
	d := &reader{b: data}
	switch typ {
	case extSNI:
		list := &reader{b: d.vec16()}
		for len(list.b) > 0 && !list.bad {
			kind := list.u8()
			name := list.vec16()
			if kind == 0 && !list.bad && ch.SNI == "" {
				ch.SNI = printable(name)
			}
		}
	case extALPN:
		list := &reader{b: d.vec16()}
		for len(list.b) > 0 && !list.bad {
			p := list.vec8()
			if !list.bad {
				ch.ALPN = append(ch.ALPN, string(p))
			}
		}
	case extGroups:
		ch.Groups = u16list(d.vec16())
	case extPointFmts:
		ch.PointFmts = append([]uint8(nil), d.vec8()...)
	case extSigAlgs:
		ch.SigAlgs = u16list(d.vec16())
	case extSupVersion:
		for _, v := range u16list(d.vec8()) {
			if !IsGREASE(v) && (ch.supMax == 0 || v > ch.supMax) {
				ch.supMax = v
			}
		}
	}
}

// printable escapes bytes outside printable ASCII as \xNN so names from
// the wire cannot carry control characters.
func printable(b []byte) string {
	var s strings.Builder
	for _, c := range b {
		if c >= 0x20 && c < 0x7f && c != '\\' {
			s.WriteByte(c)
		} else {
			fmt.Fprintf(&s, `\x%02x`, c)
		}
	}
	return s.String()
}

func joinDec[T uint8 | uint16](v []T, skipGrease bool) string {
	var p []string
	for _, x := range v {
		if skipGrease && IsGREASE(uint16(x)) {
			continue
		}
		p = append(p, strconv.Itoa(int(x)))
	}
	return strings.Join(p, "-")
}

func hex4(v []uint16, drop func(uint16) bool) []string {
	var out []string
	for _, x := range v {
		if IsGREASE(x) || (drop != nil && drop(x)) {
			continue
		}
		out = append(out, fmt.Sprintf("%04x", x))
	}
	return out
}

func sha12(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])[:12]
}

// JA4Version maps a TLS version number to the JA4 two-letter code.
func JA4Version(v uint16) string {
	switch v {
	case 0x0304:
		return "13"
	case 0x0303:
		return "12"
	case 0x0302:
		return "11"
	case 0x0301:
		return "10"
	case 0x0300:
		return "s3"
	case 0x0002:
		return "s2"
	case 0xfeff:
		return "d1"
	case 0xfefd:
		return "d2"
	case 0xfefc:
		return "d3"
	}
	return "00"
}

func isAlnum(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

// ja4ALPN is the two ALPN characters of JA4_a.
func ja4ALPN(alpn []string) string {
	if len(alpn) == 0 || alpn[0] == "" {
		return "00"
	}
	v := alpn[0]
	if isAlnum(v[0]) && isAlnum(v[len(v)-1]) {
		return string([]byte{v[0], v[len(v)-1]})
	}
	h := hex.EncodeToString([]byte(v))
	return string([]byte{h[0], h[len(h)-1]})
}

func (ch *ClientHello) fingerprints() {
	if ch.supMax != 0 {
		ch.MaxVersion = ch.supMax
	}
	// JA3: legacy version, ciphers, extensions, groups, point formats; all
	// decimal, GREASE removed.
	ch.JA3 = strings.Join([]string{strconv.Itoa(int(ch.Version)), joinDec(ch.Ciphers, true),
		joinDec(ch.Extensions, true), joinDec(ch.Groups, true), joinDec(ch.PointFmts, false)}, ",")
	sum := md5.Sum([]byte(ch.JA3))
	ch.JA3Hash = hex.EncodeToString(sum[:])

	ciphers := hex4(ch.Ciphers, nil)
	exts := hex4(ch.Extensions, nil)
	sni := "i"
	if ch.SNI != "" || contains(ch.Extensions, extSNI) {
		sni = "d"
	}
	a := fmt.Sprintf("t%s%s%02d%02d%s", JA4Version(ch.MaxVersion), sni, min(len(ciphers), 99), min(len(exts), 99), ja4ALPN(ch.ALPN))
	sort.Strings(ciphers)
	b := "000000000000"
	if len(ciphers) > 0 {
		b = sha12(strings.Join(ciphers, ","))
	}
	ce := hex4(ch.Extensions, func(x uint16) bool { return x == extSNI || x == extALPN })
	sort.Strings(ce)
	c := "000000000000"
	if len(ce) > 0 {
		in := strings.Join(ce, ",")
		if sa := hex4(ch.SigAlgs, nil); len(sa) > 0 {
			in += "_" + strings.Join(sa, ",")
		}
		c = sha12(in)
	}
	ch.JA4 = a + "_" + b + "_" + c
}

func contains(v []uint16, x uint16) bool {
	for _, y := range v {
		if y == x {
			return true
		}
	}
	return false
}

// ParseServerHello reads a ServerHello message body.
func ParseServerHello(b []byte) (*ServerHello, error) {
	r := &reader{b: b}
	sh := &ServerHello{Version: r.u16()}
	legacy := sh.Version
	r.n(32)
	r.vec8()
	sh.Cipher = r.u16()
	r.u8() // compression
	if r.bad {
		return nil, errors.New("tls: bad ServerHello")
	}
	if len(r.b) >= 2 {
		exts := &reader{b: r.vec16()}
		for len(exts.b) > 0 && !exts.bad {
			typ := exts.u16()
			data := exts.vec16()
			if exts.bad {
				break
			}
			sh.Extensions = append(sh.Extensions, typ)
			switch typ {
			case extSupVersion:
				if len(data) == 2 {
					sh.Version = binary.BigEndian.Uint16(data)
				}
			case extALPN:
				d := &reader{b: data}
				list := &reader{b: d.vec16()}
				if p := list.vec8(); !list.bad {
					sh.ALPN = string(p)
				}
			}
		}
	}
	sh.JA3S = strings.Join([]string{strconv.Itoa(int(legacy)), strconv.Itoa(int(sh.Cipher)), joinDec(sh.Extensions, true)}, ",")
	sum := md5.Sum([]byte(sh.JA3S))
	sh.JA3SHash = hex.EncodeToString(sum[:])
	return sh, nil
}

// ParseCertificate reads the leaf of a TLS 1.0-1.2 Certificate message.
func ParseCertificate(b []byte) (*Cert, error) {
	r := &reader{b: b}
	list := &reader{b: r.n(r.u24())}
	der := list.n(list.u24())
	if r.bad || list.bad || len(der) == 0 {
		return nil, errors.New("tls: bad Certificate message")
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(der)
	out := &Cert{Subject: printable([]byte(c.Subject.String())), Issuer: printable([]byte(c.Issuer.String())),
		NotBefore: c.NotBefore, NotAfter: c.NotAfter, SHA256: hex.EncodeToString(sum[:])}
	for _, n := range c.DNSNames {
		out.SANs = append(out.SANs, printable([]byte(n)))
	}
	for _, ip := range c.IPAddresses {
		out.SANs = append(out.SANs, ip.String())
	}
	out.SelfSigned = bytes.Equal(c.RawSubject, c.RawIssuer) && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil
	return out, nil
}

// VersionName is a readable TLS version.
func VersionName(v uint16) string {
	switch v {
	case 0x0304:
		return "TLS 1.3"
	case 0x0303:
		return "TLS 1.2"
	case 0x0302:
		return "TLS 1.1"
	case 0x0301:
		return "TLS 1.0"
	case 0x0300:
		return "SSL 3.0"
	case 0:
		return ""
	}
	return fmt.Sprintf("0x%04x", v)
}
