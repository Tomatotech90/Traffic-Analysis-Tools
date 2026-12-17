package pcapio

import (
	"bytes"
	"testing"
)

func TestWriterRoundTrip(t *testing.T) {
	type pk struct {
		ts   int64
		link uint16
		data []byte
		orig uint32
	}
	in := []pk{{1767225600123456789, 1, []byte("abcdef"), 6}, {1767225601000000001, 1, []byte("xyz"), 60}, {1767225602000000002, 101, []byte{0x45, 0, 0}, 3}}
	for _, ng := range []bool{false, true} {
		var buf bytes.Buffer
		var w *Writer
		var err error
		if ng {
			w, err = NewNGWriter(&buf)
		} else {
			w, err = NewWriter(&buf, 1)
		}
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, p := range in {
			if !ng && p.link != 1 {
				if w.WritePacket(p.ts, p.link, p.data, p.orig) == nil {
					t.Fatal("mixed link types accepted by pcap writer")
				}
				continue
			}
			if err := w.WritePacket(p.ts, p.link, p.data, p.orig); err != nil {
				t.Fatal(err)
			}
			n++
		}
		w.Flush()
		r, err := NewReader(&buf)
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < n; i++ {
			rec, err := r.Next()
			if err != nil {
				t.Fatalf("ng=%v rec %d: %v", ng, i, err)
			}
			if rec.TS != in[i].ts || rec.LinkType != in[i].link || !bytes.Equal(rec.Data, in[i].data) || rec.OrigLen != in[i].orig {
				t.Fatalf("ng=%v rec %d: %+v", ng, i, rec)
			}
		}
		if _, err := r.Next(); err == nil {
			t.Fatal("extra record")
		}
	}
}
