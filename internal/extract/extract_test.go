package extract_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/extract"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/frame"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/ingest"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/pcapio"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store/sqlitetest"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/testgen"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/view"
)

var page = bytes.Repeat([]byte("<html>compressed page</html>\n"), 200)

var realDriver string

func setup(t *testing.T) (*store.Reader, *frame.Capture) {
	t.Helper()
	if realDriver != "" {
		store.DriverName = realDriver
	} else {
		name, err := sqlitetest.Register()
		if err != nil {
			t.Skip("python3 not available")
		}
		store.DriverName = name
	}
	pkts := testgen.ThreatScenario(0)
	// A gzip-encoded page, sent chunked, to test decoding.
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(page)
	zw.Close()
	body := gz.Bytes()
	chunked := fmt.Sprintf("%x\r\n%s\r\n%x\r\n%s\r\n0\r\n\r\n", 40, body[:40], len(body)-40, body[40:])
	v := testgen.NewConv(testgen.Victim, testgen.Web, 49999, 80, testgen.Base+200e9)
	v.Send(true, []byte("GET /news HTTP/1.1\r\nHost: example.com\r\n\r\n"))
	v.Send(false, []byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n"+chunked))
	pkts = testgen.SortPkts(append(pkts, v.Close()...))

	dir := t.TempDir()
	var buf bytes.Buffer
	testgen.WritePcap(&buf, 1, false, binary.LittleEndian, pkts)
	pcap := filepath.Join(dir, "t.pcap")
	os.WriteFile(pcap, buf.Bytes(), 0o600)
	db := filepath.Join(dir, "case.db")
	w, err := store.Create(db)
	if err != nil {
		t.Fatal(err)
	}
	w.SetMeta("pcap_size", strconv.Itoa(buf.Len()))
	if _, err := ingest.Run(context.Background(), bytes.NewReader(buf.Bytes()), w, ingest.Options{}); err != nil {
		t.Fatal(err)
	}
	w.Close()
	r, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	c, err := frame.OpenCapture(r.DB, pcap, false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return r, c
}

func TestCarve(t *testing.T) {
	r, c := setup(t)
	var files []*extract.File
	err := extract.Bodies(r.DB, c, extract.Selection{Kinds: []string{"pe"}}, func(f *extract.File) error {
		files = append(files, f)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var exeID int64
	var stored string
	r.DB.QueryRow("SELECT id, resp_sha256 FROM http WHERE uri = '/files/update.exe'").Scan(&exeID, &stored)
	if len(files) != 1 || !bytes.Equal(files[0].Data, testgen.FakeEXE) || files[0].Name != fmt.Sprintf("%d-update.exe", exeID) || files[0].Kind != "pe" {
		t.Fatalf("%d files %+v", len(files), files[0].Name)
	}
	if stored != files[0].WireSHA || files[0].SHA256 != files[0].WireSHA {
		t.Fatal("sha mismatch")
	}

	// gzip + chunked: decoded when asked, raw otherwise.
	var id int64
	r.DB.QueryRow("SELECT id FROM http WHERE uri = '/news'").Scan(&id)
	for _, dec := range []bool{true, false} {
		files = nil
		extract.Bodies(r.DB, c, extract.Selection{HTTPIDs: []int64{id}, Decode: dec}, func(f *extract.File) error {
			files = append(files, f)
			return nil
		})
		if len(files) != 1 {
			t.Fatalf("decode=%v: %d files", dec, len(files))
		}
		if dec && (!files[0].Decoded || !bytes.Equal(files[0].Data, page) || files[0].Kind != "html") {
			t.Fatalf("decoded: %+v", files[0].Name)
		}
		if !dec && (files[0].Decoded || files[0].Kind != "gzip") {
			t.Fatalf("raw: %+v", files[0])
		}
	}
	// Everything: 10 beacon replies, the exe, the admin page and the news page.
	files = nil
	extract.Bodies(r.DB, c, extract.Selection{All: true}, func(f *extract.File) error { files = append(files, f); return nil })
	var newsID int64
	r.DB.QueryRow("SELECT id FROM http WHERE uri = '/news'").Scan(&newsID)
	found := false
	for _, f := range files {
		found = found || f.Name == fmt.Sprintf("%d-news.gz", newsID)
	}
	if len(files) != 13 || !found {
		t.Fatalf("%d files", len(files))
	}
	if err := extract.Bodies(r.DB, c, extract.Selection{}, func(*extract.File) error { return nil }); err == nil {
		t.Fatal("empty selection accepted")
	}
}

func TestSafeName(t *testing.T) {
	for _, tc := range []struct {
		fn, uri, kind, want string
		resp                bool
	}{
		{"", "/a/b/evil.exe?x=1", "pe", "7-evil.exe", true},
		{"../../etc/passwd", "/", "data", "7-_.._etc_passwd", true},
		{"", "/", "html", "7-body.html", true},
		{"", "/up", "", "7-request-up", false},
		{"..", "/", "pe", "7-body.exe", true},
	} {
		if g := extract.SafeName(7, tc.resp, tc.fn, tc.uri, tc.kind); g != tc.want {
			t.Errorf("%q %q: %q, want %q", tc.fn, tc.uri, g, tc.want)
		}
	}
}

func TestExportPackets(t *testing.T) {
	r, c := setup(t)
	q, args, err := extract.PacketSQL(view.Flows, view.Options{Filter: "flow.sport == 4444"})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	n, err := extract.Packets(r.DB, c, q, args, &out)
	if err != nil {
		t.Fatal(err)
	}
	var want int64
	r.DB.QueryRow("SELECT pkts_out + pkts_in FROM flows WHERE sport = 4444").Scan(&want)
	if int64(n) != want || want == 0 {
		t.Fatalf("exported %d, flow has %d", n, want)
	}
	rd, err := pcapio.NewReader(&out)
	if err != nil {
		t.Fatal(err)
	}
	got := 0
	for {
		if _, err := rd.Next(); err != nil {
			break
		}
		got++
	}
	if got != n {
		t.Fatalf("read back %d of %d", got, n)
	}
	// DNS rows export their flows; hosts cannot be exported.
	q, args, _ = extract.PacketSQL(view.DNS, view.Options{Filter: `dns.qname ~ "evil-tunnel"`})
	out.Reset()
	if n, err = extract.Packets(r.DB, c, q, args, &out); err != nil || n != 80 {
		t.Fatalf("dns export %d %v", n, err)
	}
	if _, _, err := extract.PacketSQL(view.Hosts, view.Options{}); err == nil {
		t.Fatal("hosts export accepted")
	}
	if _, err := extract.Packets(r.DB, c, "SELECT p.idx, p.ts, p.file_off, p.caplen, p.origlen, p.linktype FROM packets p WHERE 0", nil, &out); err == nil {
		t.Fatal("empty export accepted")
	}
}
