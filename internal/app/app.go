// Package app finds HTTP/1.x and TLS inside TCP flows and turns them into
// rows. The protocol is recognised from the first payload bytes, not the
// port, so HTTP on 8081 or TLS on 4444 is found too. Only flows that start
// with an HTTP request or a TLS ClientHello are followed, which keeps
// memory small on large captures.
package app

import (
	"crypto/tls"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/decode"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/httpx"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/stream"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/tlsx"
)

// Limits.
const (
	MaxConns     = 200_000   // connections followed at the same time
	maxClientBuf = 64 << 10  // ClientHello
	maxServerBuf = 256 << 10 // ServerHello + Certificate
)

// HTTPRow is one HTTP transaction.
type HTTPRow struct {
	FlowID uint64
	Client netip.Addr
	Server netip.Addr
	SPort  uint16
	*httpx.Txn
}

// TLSRow is one TLS handshake.
type TLSRow struct {
	FlowID     uint64
	Frame      uint64 // ClientHello frame
	TS         int64
	Client     netip.Addr
	Server     netip.Addr
	SPort      uint16
	Hello      *tlsx.ClientHello
	ServerHi   *tlsx.ServerHello
	Cert       *tlsx.Cert
	Incomplete bool
}

const (
	kindHTTP = 1
	kindTLS  = 2
)

type conn struct {
	kind    int
	flow    uint64
	cli     netip.Addr
	cport   uint16
	srv     netip.Addr
	sport   uint16
	dir     [2]stream.Dir // 0 client to server, 1 server to client
	http    *httpx.Conn
	cbuf    []byte
	sbuf    []byte
	cdone   bool
	sdone   bool
	tls     *TLSRow
	gapSide [2]bool
}

// Tracker follows the application layer of many flows.
type Tracker struct {
	conns  map[uint64]*conn
	skip   map[uint64]bool
	OnHTTP func(*HTTPRow)
	OnTLS  func(*TLSRow)
	// OnBody, if set, receives HTTP body bytes (for carving).
	OnBody func(r *HTTPRow, resp bool, b []byte)
	// Only, if set, limits tracking to these flows.
	Only map[uint64]bool
	// Skipped counts flows not followed because MaxConns was reached.
	Skipped uint64
}

// New returns a tracker.
func New() *Tracker {
	return &Tracker{conns: map[uint64]*conn{}, skip: map[uint64]bool{}}
}

// Packet takes one decoded packet of a flow.
func (t *Tracker) Packet(flow uint64, p *decode.Packet, frame uint64, ts int64) {
	if p.Proto != decode.ProtoTCP || !p.HasL4 || t.skip[flow] || (t.Only != nil && !t.Only[flow]) {
		return
	}
	c := t.conns[flow]
	if c == nil {
		if len(p.Payload) == 0 {
			return
		}
		switch {
		case httpx.LooksLikeRequest(p.Payload):
			c = &conn{kind: kindHTTP}
		case tlsx.LooksLikeTLS(p.Payload) && len(p.Payload) > 5 && p.Payload[5] == 1:
			c = &conn{kind: kindTLS}
		default:
			t.skip[flow] = true
			return
		}
		if len(t.conns) >= MaxConns {
			t.skip[flow] = true
			t.Skipped++
			return
		}
		c.flow, c.cli, c.cport, c.srv, c.sport = flow, p.Src, p.SrcPort, p.Dst, p.DstPort
		if c.kind == kindHTTP {
			c.http = httpx.NewConn(func(x *httpx.Txn) {
				if t.OnHTTP != nil {
					t.OnHTTP(&HTTPRow{FlowID: c.flow, Client: c.cli, Server: c.srv, SPort: c.sport, Txn: x})
				}
			})
			if t.OnBody != nil {
				c.http.OnBody = func(x *httpx.Txn, resp bool, b []byte) {
					t.OnBody(&HTTPRow{FlowID: c.flow, Client: c.cli, Server: c.srv, SPort: c.sport, Txn: x}, resp, b)
				}
			}
		} else {
			c.tls = &TLSRow{FlowID: flow, Frame: frame, TS: ts, Client: c.cli, Server: c.srv, SPort: c.sport}
		}
		t.conns[flow] = c
	}
	side := 1
	if p.Src == c.cli && p.SrcPort == c.cport {
		side = 0
	}
	if p.TCPFlags&decode.SYN != 0 {
		c.dir[side].SYN(p.Seq)
	}
	if len(p.Payload) == 0 || (c.kind == kindTLS && c.cdone && c.sdone) {
		return
	}
	c.dir[side].Add(p.Seq, p.Payload, frame, ts,
		func(ch stream.Chunk) { c.data(side, ch) },
		func() { c.gap(side) })
}

func (c *conn) data(side int, ch stream.Chunk) {
	if c.kind == kindHTTP {
		c.http.Feed(side == 1, ch.Data, ch.Frame, ch.TS)
		return
	}
	if side == 0 && !c.cdone {
		c.cbuf = append(c.cbuf, ch.Data...)
		c.client()
	} else if side == 1 && !c.sdone {
		c.sbuf = append(c.sbuf, ch.Data...)
		c.server()
	}
}

func (c *conn) gap(side int) {
	c.gapSide[side] = true
	if c.kind == kindHTTP {
		c.http.Gap(side == 1)
		return
	}
	if side == 0 && !c.cdone {
		c.cdone, c.cbuf, c.tls.Incomplete = true, nil, true
	}
	if side == 1 && !c.sdone {
		c.server() // keep what is complete
		c.sdone, c.sbuf = true, nil
	}
}

func (c *conn) client() {
	hs, err := tlsx.Records(c.cbuf, 4)
	if err == nil || (err == tlsx.ErrShort && len(hs) >= 4) {
		n := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
		if hs, err = tlsx.Records(c.cbuf, 4+n); err == nil {
			if hs[0] == 1 {
				c.tls.Hello, _ = tlsx.ParseClientHello(hs[4 : 4+n])
			}
			c.cdone, c.cbuf = true, nil
			return
		}
	}
	if (err != nil && err != tlsx.ErrShort) || len(c.cbuf) > maxClientBuf {
		c.cdone, c.cbuf = true, nil
	}
}

func (c *conn) server() {
	hs, err := tlsx.Records(c.sbuf, maxServerBuf)
	types, bodies, _ := tlsx.Messages(hs)
	done := err == nil || (err != tlsx.ErrShort) || len(c.sbuf) > maxServerBuf
	for i, ty := range types {
		switch ty {
		case 2:
			if c.tls.ServerHi == nil {
				c.tls.ServerHi, _ = tlsx.ParseServerHello(bodies[i])
				if c.tls.ServerHi != nil && c.tls.ServerHi.Version >= 0x0304 {
					done = true // the rest of a TLS 1.3 handshake is encrypted
				}
			}
		case 11:
			if c.tls.Cert == nil {
				c.tls.Cert, _ = tlsx.ParseCertificate(bodies[i])
			}
			done = true
		case 14: // ServerHelloDone
			done = true
		}
	}
	if done {
		c.sdone, c.sbuf = true, nil
	}
}

// End finishes one flow and emits its rows.
func (t *Tracker) End(flow uint64) {
	delete(t.skip, flow)
	c := t.conns[flow]
	if c == nil {
		return
	}
	delete(t.conns, flow)
	for side := 0; side < 2; side++ {
		s := side
		c.dir[s].Flush(func(ch stream.Chunk) { c.data(s, ch) }, func() { c.gap(s) })
	}
	if c.kind == kindHTTP {
		c.http.Close()
		return
	}
	if !c.sdone && len(c.sbuf) > 0 {
		c.server()
	}
	if c.tls.Hello == nil {
		c.tls.Incomplete = true
	}
	if t.OnTLS != nil {
		t.OnTLS(c.tls)
	}
}

// Flush ends every flow still followed.
func (t *Tracker) Flush() {
	ids := make([]uint64, 0, len(t.conns))
	for id := range t.conns {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, id := range ids {
		t.End(id)
	}
	t.skip = map[uint64]bool{}
}

// CipherName names a cipher suite.
func CipherName(id uint16) string {
	if id == 0 {
		return ""
	}
	return tls.CipherSuiteName(id)
}

// CertTimes formats certificate validity as unix nanoseconds (0 if none).
func CertTimes(c *tlsx.Cert) (int64, int64) {
	if c == nil {
		return 0, 0
	}
	return clampNS(c.NotBefore), clampNS(c.NotAfter)
}

func clampNS(t time.Time) int64 {
	if t.Year() < 1678 {
		return -1 << 62
	}
	if t.Year() > 2261 {
		return 1 << 62
	}
	return t.UnixNano()
}

// Join joins non-empty strings.
func Join(v []string, sep string) string {
	var out []string
	for _, s := range v {
		if s != "" {
			out = append(out, s)
		}
	}
	return strings.Join(out, sep)
}
