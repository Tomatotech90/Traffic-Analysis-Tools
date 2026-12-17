package store_test

// This test runs the real Writer and Reader against real SQLite through the
// sqlitetest driver: schema, pragmas, batched inserts, indexes and every
// Summary query.

import (
	"bytes"
	"context"
	"encoding/binary"
	"path/filepath"
	"testing"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/ingest"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store/sqlitetest"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/testgen"
)

func TestWriterAndSummaryInRealSQLite(t *testing.T) {
	name, err := sqlitetest.Register()
	if err != nil {
		t.Skip("python3 not available")
	}
	scenario(t, name)
}

// scenario ingests the web capture with the given driver and checks every
// table and Summary query against known answers.
func scenario(t *testing.T, driverName string) {
	old := store.DriverName
	store.DriverName = driverName
	defer func() { store.DriverName = old }()
	db := filepath.Join(t.TempDir(), "case.db")

	w, err := store.Create(db)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	testgen.WritePcap(&buf, 1, false, binary.LittleEndian, testgen.WebScenario())
	w.SetMeta("pcap_name", "web.pcap")
	w.SetMeta("pcap_sha256", "abc123")
	if _, err := ingest.Run(context.Background(), &buf, w, ingest.Options{}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	r, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	s, err := r.Summary(10)
	if err != nil {
		t.Fatal(err)
	}

	if s.Meta["packets"] != "20" || s.Meta["flows"] != "6" || s.Meta["hosts"] != "7" || s.Meta["dns"] != "5" {
		t.Fatalf("meta: %v", s.Meta)
	}
	if s.Meta["pcap_name"] != "web.pcap" || s.Meta["schema_version"] != store.SchemaVersion {
		t.Fatalf("meta: %v", s.Meta)
	}
	if s.Retrans != 1 {
		t.Fatalf("retrans %d", s.Retrans)
	}
	if len(s.TopFlows) != 6 || s.TopFlows[0].Server != "93.184.216.34" || s.TopFlows[0].SPort != 80 || s.TopFlows[0].State != "closed" {
		t.Fatalf("top flow: %+v", s.TopFlows[0])
	}
	if s.TopHosts[0].IP != "10.0.0.5" {
		t.Fatalf("top host: %+v", s.TopHosts[0])
	}
	want := map[string]int64{"example.com": 2, "bad.example": 1}
	if len(s.TopQNames) != 2 || s.TopQNames[0].Name != "example.com" || s.TopQNames[0].Count != want["example.com"] {
		t.Fatalf("dns: %+v", s.TopQNames)
	}
	if len(s.DNSRcodes) != 2 { // NOERROR and NXDOMAIN
		t.Fatalf("rcodes: %+v", s.DNSRcodes)
	}
	states := map[string]int64{}
	for _, c := range s.TCPStates {
		states[c.Name] = c.Count
	}
	if states["closed"] != 1 || states["midstream"] != 1 {
		t.Fatalf("tcp states %v", states)
	}
	ports := map[int64]int64{}
	for _, p := range s.TopPorts {
		ports[p.Port] = p.Flows
	}
	if ports[53] != 3 || ports[80] != 1 || ports[443] != 1 {
		t.Fatalf("ports %v", ports)
	}

	// Indexes, per-packet rows, MACs and the audit entry exist.
	var idx, pk, macs, audit int64
	err = r.DB.QueryRow(`SELECT (SELECT COUNT(*) FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%'),
		(SELECT COUNT(*) FROM packets), (SELECT COUNT(*) FROM host_macs), (SELECT COUNT(*) FROM audit_log)`).Scan(&idx, &pk, &macs, &audit)
	if err != nil {
		t.Fatal(err)
	}
	if idx != 12 || pk != 20 || audit != 1 || macs == 0 {
		t.Fatalf("indexes %d packets %d macs %d audit %d", idx, pk, macs, audit)
	}
	// The HTTP exchange was reassembled once, despite the retransmitted
	// response segment; the hex string is sha256("hello").
	var method, host, uri, sha string
	var status, rlen, frame, rframe, nhttp int64
	err = r.DB.QueryRow(`SELECT method, host, uri, status, resp_len, resp_sha256, frame, resp_frame, (SELECT COUNT(*) FROM http) FROM http`).
		Scan(&method, &host, &uri, &status, &rlen, &sha, &frame, &rframe, &nhttp)
	if err != nil || nhttp != 1 || method != "GET" || host != "example.com" || uri != "/" || status != 200 || rlen != 5 ||
		sha != "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" || frame != 6 || rframe != 8 {
		t.Fatalf("http: %v %d %s %s %s %d %d %s %d %d", err, nhttp, method, host, uri, status, rlen, sha, frame, rframe)
	}
	// Offsets point at the packet bytes.
	var off, caplen int64
	if err := r.DB.QueryRow("SELECT file_off, caplen FROM packets WHERE idx = 3").Scan(&off, &caplen); err != nil {
		t.Fatal(err)
	}
	var file bytes.Buffer
	testgen.WritePcap(&file, 1, false, binary.LittleEndian, testgen.WebScenario())
	if !bytes.Equal(file.Bytes()[off:off+caplen], testgen.WebScenario()[2].Data) {
		t.Fatal("packet 3 offset does not point at its bytes")
	}
}
