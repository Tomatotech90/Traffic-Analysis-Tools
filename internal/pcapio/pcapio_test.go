package pcapio_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/pcapio"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/testgen"
)

func readAll(t *testing.T, b []byte) ([]pcapio.Record, string, error) {
	t.Helper()
	r, err := pcapio.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("NewReader: %v", err)
	}
	var out []pcapio.Record
	for {
		rec, err := r.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				err = nil
			}
			return out, r.Format(), err
		}
		c := *rec
		c.Data = append([]byte(nil), rec.Data...)
		out = append(out, c)
	}
}

func check(t *testing.T, file []byte, got []pcapio.Record, want []testgen.Pkt, tsExact bool) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("got %d records, want %d", len(got), len(want))
	}
	for i := range want {
		if !bytes.Equal(got[i].Data, want[i].Data) {
			t.Fatalf("record %d: data differs", i)
		}
		if int(got[i].CapLen) != len(want[i].Data) || int(got[i].OrigLen) != len(want[i].Data) {
			t.Fatalf("record %d: lengths %d/%d", i, got[i].CapLen, got[i].OrigLen)
		}
		// The offset must point at the packet bytes inside the file.
		o := got[i].Offset
		if !bytes.Equal(file[o:o+int64(got[i].CapLen)], want[i].Data) {
			t.Fatalf("record %d: offset %d does not point at its data", i, o)
		}
		if tsExact && got[i].TS != want[i].TS {
			t.Fatalf("record %d: ts %d want %d", i, got[i].TS, want[i].TS)
		}
	}
}

func TestPcapVariants(t *testing.T) {
	pkts := testgen.WebScenario()
	pkts[1].TS += 123 // sub-microsecond part: only survives in ns files
	for _, tc := range []struct {
		name string
		nano bool
		bo   binary.ByteOrder
	}{
		{"pcap-le-us", false, binary.LittleEndian},
		{"pcap-be-us", false, binary.BigEndian},
		{"pcap-le-ns", true, binary.LittleEndian},
		{"pcap-be-ns", true, binary.BigEndian},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := testgen.WritePcap(&buf, 1, tc.nano, tc.bo, pkts); err != nil {
				t.Fatal(err)
			}
			got, format, err := readAll(t, buf.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			check(t, buf.Bytes(), got, pkts, false)
			wantTS := pkts[1].TS
			if !tc.nano {
				wantTS -= 123
			}
			if got[1].TS != wantTS {
				t.Fatalf("ts %d want %d", got[1].TS, wantTS)
			}
			if got[0].LinkType != 1 {
				t.Fatalf("link %d", got[0].LinkType)
			}
			if tc.nano != (format == "pcap-ns") {
				t.Fatalf("format %s", format)
			}
		})
	}
}

func TestPcapNG(t *testing.T) {
	pkts := testgen.WebScenario()
	for _, tc := range []struct {
		name  string
		bo    binary.ByteOrder
		resol byte
	}{
		{"le-default-us", binary.LittleEndian, 0},
		{"be-default-us", binary.BigEndian, 0},
		{"le-ns", binary.LittleEndian, 9},
		{"le-ms", binary.LittleEndian, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := testgen.WritePcapNG(&buf, tc.bo, []testgen.NgIface{{Link: 1, TSResol: tc.resol}}, pkts, false); err != nil {
				t.Fatal(err)
			}
			got, format, err := readAll(t, buf.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			if format != "pcapng" {
				t.Fatal(format)
			}
			check(t, buf.Bytes(), got, pkts, true) // scenario times are whole ms
		})
	}
}

func TestPcapNGMultiInterface(t *testing.T) {
	// Interface 0 is Ethernet, interface 1 is raw IP with ns timestamps.
	eth := testgen.WebScenario()[:3]
	raw := testgen.Pkt{TS: testgen.Base + 1, Link: 101,
		Data: testgen.IP(testgen.Client, testgen.Web, 17, testgen.UDP(1, 2, []byte("x")))}
	pkts := append(append([]testgen.Pkt{}, eth...), raw)
	var buf bytes.Buffer
	err := testgen.WritePcapNG(&buf, binary.LittleEndian,
		[]testgen.NgIface{{Link: 1}, {Link: 101, TSResol: 9}}, pkts, false)
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := readAll(t, buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	check(t, buf.Bytes(), got, pkts, true)
	if got[3].LinkType != 101 || got[0].LinkType != 1 {
		t.Fatalf("link types %d %d", got[0].LinkType, got[3].LinkType)
	}
}

func TestPcapNGSimplePacketBlock(t *testing.T) {
	pkts := testgen.WebScenario()[:4]
	var buf bytes.Buffer
	if err := testgen.WritePcapNG(&buf, binary.LittleEndian, []testgen.NgIface{{Link: 1}}, pkts, true); err != nil {
		t.Fatal(err)
	}
	got, _, err := readAll(t, buf.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	check(t, buf.Bytes(), got, pkts, false)
	if got[0].TS != 0 {
		t.Fatalf("SPB has no timestamp, got %d", got[0].TS)
	}
}

func TestTruncatedFile(t *testing.T) {
	pkts := testgen.WebScenario()
	var buf bytes.Buffer
	testgen.WritePcap(&buf, 1, false, binary.LittleEndian, pkts)
	cut := buf.Bytes()[:buf.Len()-7]
	got, _, err := readAll(t, cut)
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("err %v, want ErrUnexpectedEOF", err)
	}
	if len(got) != len(pkts)-1 {
		t.Fatalf("got %d complete records, want %d", len(got), len(pkts)-1)
	}
}

func TestNotACapture(t *testing.T) {
	for _, b := range [][]byte{nil, []byte("hello world, not a pcap"), {0xd4, 0xc3}} {
		if _, err := pcapio.NewReader(bytes.NewReader(b)); !errors.Is(err, pcapio.ErrFormat) {
			t.Fatalf("%q: err %v", b, err)
		}
	}
}

func TestHugeLengthRejected(t *testing.T) {
	var buf bytes.Buffer
	testgen.WritePcap(&buf, 1, false, binary.LittleEndian, nil)
	rh := make([]byte, 16)
	binary.LittleEndian.PutUint32(rh[8:], 0xfffffff0)
	buf.Write(rh)
	_, _, err := readAll(t, buf.Bytes())
	if err == nil {
		t.Fatal("expected error for absurd record length")
	}
}

func FuzzReaders(f *testing.F) {
	var a, b bytes.Buffer
	testgen.WritePcap(&a, 1, false, binary.LittleEndian, testgen.WebScenario()[:3])
	testgen.WritePcapNG(&b, binary.BigEndian, []testgen.NgIface{{Link: 1, TSResol: 9}}, testgen.WebScenario()[:3], false)
	f.Add(a.Bytes())
	f.Add(b.Bytes())
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := pcapio.NewReader(bytes.NewReader(data))
		if err != nil {
			return
		}
		for i := 0; i < 10000; i++ {
			rec, err := r.Next()
			if err != nil {
				return
			}
			if int(rec.CapLen) != len(rec.Data) || rec.Offset < 0 || rec.Offset+int64(len(rec.Data)) > int64(len(data)) {
				t.Fatalf("bad record: caplen %d len %d off %d file %d", rec.CapLen, len(rec.Data), rec.Offset, len(data))
			}
			if !bytes.Equal(data[rec.Offset:rec.Offset+int64(len(rec.Data))], rec.Data) {
				t.Fatal("offset does not match data")
			}
		}
	})
}
