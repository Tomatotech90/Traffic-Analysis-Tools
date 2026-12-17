package app

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/decode"
)

// FuzzTracker feeds random segments in both directions of one flow that
// starts as HTTP or TLS. It must never panic or keep unbounded data.
func FuzzTracker(f *testing.F) {
	f.Add([]byte("GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\nff\r\n"), []byte{0x16, 3, 1, 0, 5, 1, 0, 0, 1, 0})
	f.Fuzz(func(t *testing.T, a, b []byte) {
		tr := New()
		n := 0
		tr.OnHTTP = func(*HTTPRow) { n++ }
		tr.OnTLS = func(*TLSRow) { n++ }
		c, s := netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.0.2")
		for i, chunk := range [][]byte{a, b, a, b} {
			for j := 0; j+5 <= len(chunk); j += 7 {
				seq := binary.BigEndian.Uint32(chunk[j:]) % 4096
				p := decode.Packet{Proto: decode.ProtoTCP, HasL4: true, Src: c, Dst: s, SrcPort: 1000, DstPort: 80, Seq: seq,
					Payload: chunk[j+4 : min(len(chunk), j+4+int(chunk[j+4]%64))]}
				if i%2 == 1 {
					p.Src, p.Dst, p.SrcPort, p.DstPort = s, c, 80, 1000
				}
				if i == 0 && j == 0 {
					p.Payload, p.Seq = a, 0
				}
				tr.Packet(1, &p, uint64(j), int64(j))
			}
		}
		tr.Flush()
		if len(tr.conns) != 0 {
			t.Fatal("connection left after flush")
		}
	})
}
