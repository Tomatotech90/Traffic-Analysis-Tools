package view_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/ingest"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/query"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store/sqlitetest"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/testgen"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/view"
)

// buildCase ingests web + scan scenarios into one database with driver.
func buildCase(t *testing.T, driver string) *sql.DB {
	t.Helper()
	old := store.DriverName
	store.DriverName = driver
	t.Cleanup(func() { store.DriverName = old })
	path := filepath.Join(t.TempDir(), "case.db")
	w, err := store.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	pkts := testgen.WebScenario()
	for _, p := range testgen.ScanScenario() {
		p.TS += 10e9 // scan starts 10 s after the web session
		pkts = append(pkts, p)
	}
	var buf bytes.Buffer
	testgen.WritePcap(&buf, 1, false, binary.LittleEndian, pkts)
	if _, err := ingest.Run(context.Background(), &buf, w, ingest.Options{}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r.DB
}

func run(t *testing.T, db *sql.DB, v *view.View, o view.Options) *view.Result {
	t.Helper()
	res, err := v.Run(db, o)
	if err != nil {
		t.Fatalf("%s %+v: %v", v.Name, o, err)
	}
	return res
}

func TestViewsPython(t *testing.T) {
	name, err := sqlitetest.Register()
	if err != nil {
		t.Skip("python3 not available")
	}
	checkViews(t, buildCase(t, name))
}

// checkViews holds the known answers for the combined web + scan capture:
// 6 web flows + 205 scan flows, 9 hosts, 5 DNS messages, 427 packets.
func checkViews(t *testing.T, db *sql.DB) {
	base := testgen.Base

	all := run(t, db, view.Flows, view.Options{})
	if all.Total != 211 || len(all.Rows) != 211 {
		t.Fatalf("flows total %d rows %d", all.Total, len(all.Rows))
	}
	if top := all.Rows[0]; top.Str("server") != "93.184.216.34" || top.Int("retrans") != 1 {
		t.Fatalf("largest flow %+v", top)
	}
	lim := run(t, db, view.Flows, view.Options{Limit: 3})
	if len(lim.Rows) != 3 || lim.Total != 211 {
		t.Fatalf("limit: rows %d total %d", len(lim.Rows), lim.Total)
	}

	for filter, want := range map[string]int64{
		`flow.state == rejected`:                      198,
		`flow.state == no-reply`:                      5,
		`flow.proto == udp`:                           3,
		`flow.proto == icmp`:                          1,
		`flow.ip == 10.0.0.10`:                        205,
		`flow.ip == 10.0.0.0/24`:                      210,
		`flow.ip != 10.0.0.0/24`:                      1, // only the IPv6 flow
		`flow.client == fe80::/10`:                    1,
		`flow.port == 80`:                             2,
		`flow.sport == 80 and flow.state == closed`:   1,
		`flow.retrans > 0`:                            1,
		`flow.bytes > 700`:                            1,
		`flow.bytes >= 0.1KB and flow.pkts == 1`:      0,
		`flow.duration >= 100ms`:                      1,
		`not flow.proto == tcp`:                       4,
		`flow.vlan == 100`:                            1,
		`flow.sport >= 200 and flow.sport <= 202`:     3,
		`flow.start >= "2026-01-01 00:00:10"`:         205,
		`flow.state == reset or flow.state == closed`: 3,
	} {
		res := run(t, db, view.Flows, view.Options{Filter: filter})
		if res.Total != want {
			t.Errorf("flows %q: %d, want %d", filter, res.Total, want)
		}
	}

	// Time range: overlap with [base+100ms, base+160ms] hits flows 2, 3, 4.
	tr := run(t, db, view.Flows, view.Options{From: base + 100e6, To: base + 160e6, Sort: "id"})
	var ids []int64
	for _, r := range tr.Rows {
		ids = append(ids, r.Int("id"))
	}
	if len(ids) != 3 || ids[0] != 2 || ids[1] != 3 || ids[2] != 4 {
		t.Fatalf("time range ids %v", ids)
	}

	// Sorting.
	byStart := run(t, db, view.Flows, view.Options{Sort: "start", Limit: 2})
	if byStart.Rows[0].Int("id") != 1 {
		t.Fatalf("sort start: first id %d", byStart.Rows[0].Int("id"))
	}
	desc := run(t, db, view.Flows, view.Options{Sort: "start", Desc: true, Limit: 1})
	if desc.Rows[0].Int("id") != 211 {
		t.Fatalf("sort start desc: first id %d", desc.Rows[0].Int("id"))
	}
	if _, err := view.Flows.Run(db, view.Options{Sort: "nope"}); err == nil || !strings.Contains(err.Error(), "choose one of") {
		t.Fatalf("bad sort: %v", err)
	}

	hosts := run(t, db, view.Hosts, view.Options{})
	if hosts.Total != 9 {
		t.Fatalf("hosts %d", hosts.Total)
	}
	gw := run(t, db, view.Hosts, view.Options{Filter: `host.ip == 10.0.0.1`})
	if gw.Rows[0].Str("macs") != "02:00:00:00:00:01 02:00:00:00:00:0b" {
		t.Fatalf("gateway macs %q", gw.Rows[0].Str("macs"))
	}
	if r := run(t, db, view.Hosts, view.Options{Filter: `host.mac == 02:00:00:00:00:01`}); r.Total != 1 {
		t.Fatalf("host.mac filter %d", r.Total)
	}
	if r := run(t, db, view.Hosts, view.Options{Filter: `host.flows_out >= 205`}); r.Total != 1 || r.Rows[0].Str("ip") != "10.0.0.66" {
		t.Fatalf("scanner by flows_out: %+v", r.Rows)
	}

	for filter, want := range map[string]int64{
		`dns.response == false`:            3,
		`dns.rcode == NXDOMAIN`:            1,
		`dns.qtype == AAAA`:                1,
		`dns.qname ~ "^example\.com$"`:     3,
		`dns.qname == "EXAMPLE.com"`:       3,
		`dns.qname !~ "example"`:           0,
		`dns.answers ~ "93\.184\.216\.34"`: 1,
		`dns.src == fe80::5`:               1,
	} {
		if r := run(t, db, view.DNS, view.Options{Filter: filter}); r.Total != want {
			t.Errorf("dns %q: %d, want %d", filter, r.Total, want)
		}
	}

	pk := run(t, db, view.Packets, view.Options{Filter: `packet.flow == 2`})
	if pk.Total != 11 || pk.Rows[0].Int("frame") != 3 || pk.Rows[0].Str("src") != "10.0.0.5" || pk.Rows[1].Str("src") != "93.184.216.34" {
		t.Fatalf("packets of flow 2: total %d first %+v", pk.Total, pk.Rows[0])
	}
	syn := run(t, db, view.Packets, view.Options{Filter: `packet.flag == SYN and packet.flag != ACK`})
	if syn.Total != 206 { // 1 web SYN + 205 scan SYNs
		t.Fatalf("pure SYNs %d", syn.Total)
	}
	arp := run(t, db, view.Packets, view.Options{Filter: `packet.frame == 18`})
	if arp.Rows[0].Int("flow") != 0 || arp.Rows[0].Str("src") != "" {
		t.Fatalf("ARP frame row %+v", arp.Rows[0])
	}
	if r := run(t, db, view.Packets, view.Options{Filter: `packet.src == 10.0.0.10 and flow.sport == 22`}); r.Total != 1 {
		t.Fatalf("packet.src with flow field: %d", r.Total)
	}

	ports := run(t, db, view.Ports, view.Options{Filter: `flow.server == 10.0.0.10`})
	if ports.Total != 205 {
		t.Fatalf("ports total %d", ports.Total)
	}
	p22 := run(t, db, view.Ports, view.Options{Filter: `flow.sport == 22`})
	if r := p22.Rows[0]; r.Int("flows") != 1 || r.Int("answered") != 1 || r.Int("rejected") != 0 {
		t.Fatalf("port 22 row %+v", r)
	}
	p53 := run(t, db, view.Ports, view.Options{Filter: `flow.proto == udp`, Limit: 1})
	if r := p53.Rows[0]; r.Int("port") != 53 || r.Int("flows") != 3 || r.Int("clients") != 2 || r.Int("answered") != 2 {
		t.Fatalf("dns port row %+v", r)
	}

	// Wireshark filters.
	web := run(t, db, view.Flows, view.Options{Filter: `flow.id == 2`}).Rows[0]
	if ws := view.Flows.WS(web); ws != "ip.addr==10.0.0.5 && ip.addr==93.184.216.34 && tcp.port==50000 && tcp.port==80" {
		t.Fatalf("ws %q", ws)
	}
	v6 := run(t, db, view.Flows, view.Options{Filter: `flow.vlan == 100`}).Rows[0]
	if ws := view.Flows.WS(v6); ws != "ipv6.addr==fe80::5 && ipv6.addr==fe80::1 && udp.port==53002 && udp.port==53 && vlan.id==100" {
		t.Fatalf("ws %q", ws)
	}
	icmp := run(t, db, view.Flows, view.Options{Filter: `flow.proto == icmp`}).Rows[0]
	if ws := view.Flows.WS(icmp); ws != "ip.addr==10.0.0.5 && ip.addr==8.8.8.8 && icmp" {
		t.Fatalf("ws %q", ws)
	}
	if ws := view.Ports.WS(p53.Rows[0]); ws != "udp.port==53" {
		t.Fatalf("ws %q", ws)
	}

	// Filters for the wrong table are rejected.
	if _, err := view.Flows.Run(db, view.Options{Filter: `dns.qname == x`}); err == nil {
		t.Fatal("dns field accepted by flows view")
	}
}

func TestForFilter(t *testing.T) {
	for in, want := range map[string]string{
		"flow.sport == 1": "flows", "host.ip == 1.1.1.1": "hosts", "dns.qname == a": "dns",
		"packet.len > 1": "packets", "packet.len > 1 and flow.sport == 2": "packets",
	} {
		v := mustView(t, in)
		if v.Name != want {
			t.Errorf("%s: %s want %s", in, v.Name, want)
		}
	}
	for _, in := range []string{"flow.sport == 1 and dns.qname == a", "packet.len > 1 and host.ip == 1.1.1.1"} {
		if _, err := forFilter(in); err == nil {
			t.Errorf("%s: mixed tables accepted", in)
		}
	}
}

func forFilter(in string) (*view.View, error) {
	c, err := query.Compile(in, view.AllFields)
	if err != nil {
		return nil, err
	}
	return view.ForFilter(c.Prefixes)
}

func mustView(t *testing.T, in string) *view.View {
	t.Helper()
	v, err := forFilter(in)
	if err != nil {
		t.Fatalf("%s: %v", in, err)
	}
	return v
}

func TestTextSearchAndColumnSort(t *testing.T) {
	name, err := sqlitetest.Register()
	if err != nil {
		t.Skip("python3 not available")
	}
	db := buildCase(t, name)
	for text, want := range map[string]int64{"10.0.0.5": 5, "REJECTED": 198, "fe80": 1, "%": 0, "_": 0, "53001": 1} {
		if r := run(t, db, view.Flows, view.Options{Text: text}); r.Total != want {
			t.Errorf("flows text %q: %d, want %d", text, r.Total, want)
		}
	}
	if r := run(t, db, view.DNS, view.Options{Text: "bad.exam"}); r.Total != 2 {
		t.Errorf("dns text: %d", r.Total)
	}
	if r := run(t, db, view.Ports, view.Options{Text: "53"}); r.Total < 1 {
		t.Errorf("ports text: %d", r.Total)
	}
	// Sort by any column, with paging.
	a := run(t, db, view.Flows, view.Options{Sort: "client", Limit: 2})
	b := run(t, db, view.Flows, view.Options{Sort: "client", Limit: 2, Offset: 2})
	if a.Rows[0].Str("client") > b.Rows[0].Str("client") || a.Rows[0].Int("id") == b.Rows[0].Int("id") {
		t.Fatalf("column sort/paging: %v %v", a.Rows[0], b.Rows[0])
	}
	if _, err := view.Flows.Run(db, view.Options{Sort: "client; DROP TABLE flows"}); err == nil {
		t.Fatal("unknown sort key accepted")
	}
}
