package report_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/ingest"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/report"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store/sqlitetest"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/testgen"
)

// Hostile is a DNS name an attacker controls. Printable, so it is stored
// as is; the page must show it as text.
const Hostile = `x</script><img src=x onerror=alert(1)>.evil`

// mixedCapture is web + scan (10 s later) + one hostile DNS query.
func mixedCapture() []testgen.Pkt {
	pkts := testgen.WebScenario()
	for _, p := range testgen.ScanScenario() {
		p.TS += 10e9
		pkts = append(pkts, p)
	}
	q := testgen.DNSQuery(0x4444, Hostile, 1)
	pkts = append(pkts, testgen.Pkt{TS: testgen.Base + 20e9, Link: 1,
		Data: testgen.Frame(testgen.Client, testgen.Gateway, 17, testgen.UDP(53999, 53, q), 0, true)})
	return pkts
}

func build(t *testing.T, lim report.Limits) (*report.Data, []byte) {
	t.Helper()
	name, err := sqlitetest.Register()
	if err != nil {
		t.Skip("python3 not available")
	}
	store.DriverName = name
	path := filepath.Join(t.TempDir(), "case.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	w.SetMeta("pcap_name", "mixed.pcap")
	w.SetMeta("pcap_sha256", "0123456789abcdef")
	var buf bytes.Buffer
	testgen.WritePcap(&buf, 1, false, binary.LittleEndian, mixedCapture())
	if _, err := ingest.Run(context.Background(), &buf, w, ingest.Options{}); err != nil {
		t.Fatal(err)
	}
	w.Close()
	r, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	d, err := report.Collect(r, lim, "test")
	if err != nil {
		t.Fatal(err)
	}
	page, err := report.Page(`mixed <b>.pcap`, d)
	if err != nil {
		t.Fatal(err)
	}
	return d, page
}

func TestCollect(t *testing.T) {
	d, _ := build(t, report.DefaultLimits)
	if d.Tables["flows"].Total != 212 || len(d.Tables["flows"].Rows) != 212 {
		t.Fatalf("flows %d/%d", len(d.Tables["flows"].Rows), d.Tables["flows"].Total)
	}
	if d.Tables["packets"].Total != 428 || len(d.Tables["packets"].Rows) != 428 {
		t.Fatalf("packets %d", len(d.Tables["packets"].Rows))
	}
	if d.Tables["hosts"].Total != 9 || d.Tables["dns"].Total != 6 {
		t.Fatalf("hosts %d dns %d", d.Tables["hosts"].Total, d.Tables["dns"].Total)
	}
	// Time columns are microseconds so JavaScript keeps them exact.
	dns := d.Tables["dns"]
	if dns.Rows[1][1] != (testgen.Base+10e6)/1000 {
		t.Fatalf("dns time %v, want %d us", dns.Rows[1][1], (testgen.Base+10e6)/1000)
	}
	cols := d.Tables["flows"].Cols
	if cols[len(cols)-1] != "ws" {
		t.Fatalf("last column %s", cols[len(cols)-1])
	}
	// Timeline covers 20 s; every packet is counted once.
	var sum int64
	for _, n := range d.Timeline.Pkts {
		sum += n
	}
	tl := d.Timeline
	if sum != 428 || tl.Start != testgen.Base/1000 || len(tl.Pkts) > 241 {
		t.Fatalf("timeline sum %d start %d buckets %d", sum, tl.Start, len(tl.Pkts))
	}
	// The last packet (+20 s) must fall inside the last bucket's range.
	lastUs := (testgen.Base + 20e9) / 1000
	if end := tl.Start + int64(len(tl.Pkts))*tl.Bucket; end <= lastUs || tl.Pkts[len(tl.Pkts)-1] == 0 {
		t.Fatalf("timeline ends at %d, last packet at %d", end, lastUs)
	}
}

func TestCaps(t *testing.T) {
	d, _ := build(t, report.Limits{Flows: 10, Hosts: 3, DNS: 2, Ports: 5, Packets: 100})
	f := d.Tables["flows"]
	if len(f.Rows) != 10 || f.Total != 212 {
		t.Fatalf("flow cap: %d of %d", len(f.Rows), f.Total)
	}
	if p := d.Tables["packets"]; len(p.Rows) != 0 || p.Total != 428 {
		t.Fatalf("packets over cap: %d rows, total %d", len(p.Rows), p.Total)
	}
	if len(d.Tables["hosts"].Rows) != 3 || len(d.Tables["dns"].Rows) != 2 || len(d.Tables["ports"].Rows) != 5 {
		t.Fatal("caps not applied")
	}
}

func TestPageIsSafe(t *testing.T) {
	_, page := build(t, report.DefaultLimits)
	s := string(page)
	if strings.Count(s, "</script>") != 2 { // the data block and the app block, nothing from the capture
		t.Fatalf("unexpected </script> count %d", strings.Count(s, "</script>"))
	}
	if strings.Contains(s, "<img src=x") || strings.Contains(s, "<b>.pcap") {
		t.Fatal("captured text reached the page as markup")
	}
	if !strings.Contains(s, `\u003c/script\u003e\u003cimg`) {
		t.Fatal("hostile name not present in escaped form")
	}
	// The embedded JSON must parse back to the same data.
	m := regexp.MustCompile(`(?s)<script type="application/json" id="tat-data">(.*?)</script>`).FindStringSubmatch(s)
	var d report.Data
	if m == nil || json.Unmarshal([]byte(m[1]), &d) != nil || d.Tables["dns"].Total != 6 {
		t.Fatal("embedded data does not round-trip")
	}
	// CSP: no network, inline code allowed only by hash.
	csp := regexp.MustCompile(`http-equiv="Content-Security-Policy" content="([^"]+)"`).FindStringSubmatch(s)
	if csp == nil || !strings.Contains(csp[1], "default-src 'none'") || strings.Contains(csp[1], "unsafe-inline") ||
		!strings.Contains(csp[1], "script-src 'sha256-") {
		t.Fatalf("csp %v", csp)
	}
	if out := os.Getenv("TAT_REPORT_OUT"); out != "" {
		os.WriteFile(out, page, 0o644) // for the browser test
	}
	if out := os.Getenv("TAT_MIXED_PCAP"); out != "" {
		var b bytes.Buffer
		testgen.WritePcap(&b, 1, false, binary.LittleEndian, mixedCapture())
		os.WriteFile(out, b.Bytes(), 0o644)
	}
}

func TestGraph(t *testing.T) {
	d, _ := build(t, report.DefaultLimits)
	g := d.Graph
	if len(g.Nodes) != 9 || len(g.Edges) != 6 || g.TotalHosts != 9 || g.TotalPairs != 6 {
		t.Fatalf("nodes %d edges %d totals %d/%d", len(g.Nodes), len(g.Edges), g.TotalHosts, g.TotalPairs)
	}
	nodes := map[string]*report.Node{}
	for _, n := range g.Nodes {
		nodes[n.ID] = n
	}
	if w := nodes["93.184.216.34"]; w.Label != "example.com" || w.Local || !w.Anom {
		t.Fatalf("web server node %+v", w)
	}
	if gw := nodes["10.0.0.1"]; !gw.DNS || !gw.Local || gw.Anom {
		t.Fatalf("dns server node %+v", gw)
	}
	if !nodes["fe80::1"].DNS || !nodes["fe80::5"].Local {
		t.Fatal("ipv6 link-local nodes")
	}
	var scan, dns *report.Edge
	for _, e := range g.Edges {
		if e.A == "10.0.0.10" && e.B == "10.0.0.66" {
			scan = e
		}
		if e.A == "10.0.0.1" && e.B == "10.0.0.5" {
			dns = e
		}
	}
	if scan == nil || scan.Flows != 205 || scan.Anom != 205 || len(scan.Ports) != 6 {
		t.Fatalf("scan edge %+v", scan)
	}
	if dns == nil || dns.Flows != 3 || dns.Anom != 0 || dns.Ports[0] != "53/udp" {
		t.Fatalf("dns edge %+v", dns)
	}
	// DNS lookups at 0 ms, 130 ms and 20 s: three activity spans.
	if len(dns.Spans) != 3 || dns.Spans[2][0] != (testgen.Base+20e9)/1000 {
		t.Fatalf("dns spans %v", dns.Spans)
	}
	if len(scan.Spans) != 1 {
		t.Fatalf("scan spans %v (flows 1 ms apart should merge)", scan.Spans)
	}
	if g.Edges[0].A != "10.0.0.10" { // largest pair by bytes first
		t.Fatalf("first edge %+v", g.Edges[0])
	}
}

func TestGraphGrouping(t *testing.T) {
	lim := report.DefaultLimits
	lim.MapHosts = 3
	d, _ := build(t, lim)
	g := d.Graph
	var single, groups int
	hosts := 0
	for _, n := range g.Nodes {
		if n.Group > 0 {
			groups++
			hosts += n.Group
		} else {
			single++
		}
	}
	if single != 3 || single+hosts != 9 {
		t.Fatalf("single %d grouped hosts %d", single, hosts)
	}
	ids := map[string]bool{}
	for _, n := range g.Nodes {
		ids[n.ID] = true
	}
	for _, e := range g.Edges {
		if !ids[e.A] || !ids[e.B] || e.A == e.B {
			t.Fatalf("edge %s-%s does not join drawn nodes", e.A, e.B)
		}
	}
}
