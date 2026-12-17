package ingest_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"testing"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/flow"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/ingest"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/testgen"
)

// memSink keeps everything in memory.
type memSink struct {
	pkts  []ingest.PacketRow
	flows []flow.Flow
	dns   []ingest.DNSRow
	hosts map[string]ingest.Host
	st    *ingest.Stats
}

func (m *memSink) Packet(r *ingest.PacketRow) error { m.pkts = append(m.pkts, *r); return nil }
func (m *memSink) Flow(f *flow.Flow) error          { m.flows = append(m.flows, *f); return nil }
func (m *memSink) DNS(d *ingest.DNSRow) error       { m.dns = append(m.dns, *d); return nil }
func (m *memSink) Host(h *ingest.Host) error {
	if m.hosts == nil {
		m.hosts = map[string]ingest.Host{}
	}
	m.hosts[h.IP.String()] = *h
	return nil
}
func (m *memSink) Finish(s *ingest.Stats) error { m.st = s; return nil }

func runPkts(t *testing.T, pkts []testgen.Pkt) *memSink {
	t.Helper()
	var buf bytes.Buffer
	if err := testgen.WritePcap(&buf, 1, false, binary.LittleEndian, pkts); err != nil {
		t.Fatal(err)
	}
	m := &memSink{}
	if _, err := ingest.Run(context.Background(), &buf, m, ingest.Options{}); err != nil {
		t.Fatal(err)
	}
	return m
}

func findFlow(m *memSink, client string, cport uint16) *flow.Flow {
	for i := range m.flows {
		if m.flows[i].Client.String() == client && m.flows[i].CPort == cport {
			return &m.flows[i]
		}
	}
	return nil
}

func TestWebScenario(t *testing.T) {
	pkts := testgen.WebScenario()
	m := runPkts(t, pkts)
	st := m.st

	if st.Packets != uint64(len(pkts)) || len(m.pkts) != len(pkts) {
		t.Fatalf("packets %d rows %d want %d", st.Packets, len(m.pkts), len(pkts))
	}
	if m.pkts[0].Idx != 1 {
		t.Fatalf("first idx %d, want 1 (Wireshark frame numbers)", m.pkts[0].Idx)
	}
	if st.Flows != 6 || len(m.flows) != 6 {
		t.Fatalf("flows %d (%d rows), want 6", st.Flows, len(m.flows))
	}
	if st.NonIP != 1 || st.TruncatedPkts != 0 || st.UnknownLink != 0 {
		t.Fatalf("nonip %d trunc %d badlink %d", st.NonIP, st.TruncatedPkts, st.UnknownLink)
	}

	web := findFlow(m, "10.0.0.5", 50000)
	if web == nil {
		t.Fatal("HTTP flow missing")
	}
	if web.Server != testgen.Web || web.SPort != 80 {
		t.Fatalf("server %v:%d", web.Server, web.SPort)
	}
	if web.Out.Pkts != 6 || web.In.Pkts != 5 {
		t.Fatalf("pkts out %d in %d, want 6/5", web.Out.Pkts, web.In.Pkts)
	}
	if web.Out.Payload != uint64(len(testgen.HTTPReq)) || web.In.Payload != 2*uint64(len(testgen.HTTPResp)) {
		t.Fatalf("payload out %d in %d", web.Out.Payload, web.In.Payload)
	}
	if web.In.Retrans != 1 || web.Out.Retrans != 0 {
		t.Fatalf("retrans in %d out %d, want 1/0", web.In.Retrans, web.Out.Retrans)
	}
	if web.State() != "closed" || web.SYN != 1 || web.SYNACK != 1 || web.FIN != 2 {
		t.Fatalf("state %s syn %d synack %d fin %d", web.State(), web.SYN, web.SYNACK, web.FIN)
	}
	if web.ClientMAC != testgen.MACA || web.ServerMAC != testgen.MACB {
		t.Fatal("MACs not recorded")
	}

	mid := findFlow(m, "10.0.0.5", 51515)
	if mid == nil || mid.Server != testgen.CDN || mid.SPort != 443 || mid.State() != "midstream" {
		t.Fatalf("midstream flow not oriented to the client: %+v", mid)
	}

	v6 := findFlow(m, "fe80::5", 53002)
	if v6 == nil || v6.VLAN != 100 || v6.State() != "oneway" {
		t.Fatalf("ipv6 vlan flow: %+v", v6)
	}
	icmp := findFlow(m, "10.0.0.5", 0)
	if icmp == nil || icmp.Proto != 1 || icmp.Server != testgen.Google {
		t.Fatalf("icmp flow: %+v", icmp)
	}

	if len(m.dns) != 5 || st.DNS != 5 {
		t.Fatalf("dns rows %d", len(m.dns))
	}
	if m.dns[1].Msg.Answers[0].Data != "93.184.216.34" || m.dns[3].Msg.RCode != 3 || m.dns[4].Msg.QType != 28 {
		t.Fatalf("dns content: %+v %+v %+v", m.dns[1].Msg, m.dns[3].Msg, m.dns[4].Msg)
	}
	if m.dns[0].PktIdx != 1 || m.dns[1].PktIdx != 2 {
		t.Fatal("dns packet index")
	}

	if len(m.hosts) != 7 || st.Hosts != 7 {
		t.Fatalf("hosts %d: %v", len(m.hosts), m.hosts)
	}
	c := m.hosts["10.0.0.5"]
	// The client sent: 1+1 DNS queries, 6 web, 1 midstream ACK, 1 ICMP.
	if c.PktsSent != 10 || c.FlowsOut != 5 {
		t.Fatalf("client sent %d flows_out %d, want 10/5", c.PktsSent, c.FlowsOut)
	}
	gw := m.hosts["10.0.0.1"]
	if len(gw.MACs) != 2 { // MACB from DNS replies, 02:..:01 from ARP
		t.Fatalf("gateway MACs %v", gw.MACs)
	}

	var ipv4, arp uint64
	for _, p := range st.Protos {
		if p.Layer == "network" && p.Name == "IPv4" {
			ipv4 = p.Pkts
		}
		if p.Name == "ARP" {
			arp = p.Pkts
		}
	}
	if ipv4 != uint64(len(pkts))-2 || arp != 1 {
		t.Fatalf("ipv4 %d arp %d", ipv4, arp)
	}
}

func TestScanScenario(t *testing.T) {
	m := runPkts(t, testgen.ScanScenario())
	if len(m.flows) != 205 {
		t.Fatalf("flows %d, want 205", len(m.flows))
	}
	states := map[string]int{}
	for i := range m.flows {
		states[m.flows[i].State()]++
	}
	if states["rejected"] != 198 || states["reset"] != 2 || states["no-reply"] != 5 {
		t.Fatalf("states %v", states)
	}
	sc := m.hosts["10.0.0.66"]
	if sc.FlowsOut != 205 || sc.FlowsIn != 0 {
		t.Fatalf("scanner flows out %d in %d", sc.FlowsOut, sc.FlowsIn)
	}
}

func TestKeepAliveIsNotRetransmission(t *testing.T) {
	a, b := testgen.Client, testgen.Web
	var pkts []testgen.Pkt
	ts := testgen.Base
	add := func(d []byte) { pkts = append(pkts, testgen.Pkt{TS: ts, Data: d, Link: 1}); ts += 1e9 }
	add(testgen.Frame(a, b, 6, testgen.TCP(1234, 22, 100, 0, testgen.SYN, nil), 0, true))
	add(testgen.Frame(b, a, 6, testgen.TCP(22, 1234, 500, 101, testgen.SYN|testgen.ACK, nil), 0, false))
	add(testgen.Frame(a, b, 6, testgen.TCP(1234, 22, 101, 501, testgen.ACK, []byte("abc")), 0, true))
	// Keep-alive: one byte at next_seq - 1.
	add(testgen.Frame(a, b, 6, testgen.TCP(1234, 22, 103, 501, testgen.ACK, []byte{0}), 0, true))
	// Real retransmission of the data.
	add(testgen.Frame(a, b, 6, testgen.TCP(1234, 22, 101, 501, testgen.ACK, []byte("abc")), 0, true))
	m := runPkts(t, pkts)
	if len(m.flows) != 1 || m.flows[0].Out.Retrans != 1 {
		t.Fatalf("retrans %d, want 1", m.flows[0].Out.Retrans)
	}
}

func TestPortReuseAfterCloseIsNewFlow(t *testing.T) {
	a, b := testgen.Client, testgen.Web
	var pkts []testgen.Pkt
	ts := testgen.Base
	add := func(d []byte) { pkts = append(pkts, testgen.Pkt{TS: ts, Data: d, Link: 1}); ts += 1e8 }
	for i := 0; i < 2; i++ {
		add(testgen.Frame(a, b, 6, testgen.TCP(4000, 80, 1, 0, testgen.SYN, nil), 0, true))
		add(testgen.Frame(b, a, 6, testgen.TCP(80, 4000, 9, 2, testgen.SYN|testgen.ACK, nil), 0, false))
		add(testgen.Frame(a, b, 6, testgen.TCP(4000, 80, 2, 10, testgen.RST, nil), 0, true))
	}
	m := runPkts(t, pkts)
	if len(m.flows) != 2 {
		t.Fatalf("flows %d, want 2", len(m.flows))
	}
	for _, f := range m.flows {
		if f.Out.Retrans != 0 || f.SYN != 1 {
			t.Fatalf("flow %d: retrans %d syn %d", f.ID, f.Out.Retrans, f.SYN)
		}
	}
}

func TestIdleTimeoutSplitsFlow(t *testing.T) {
	a, b := testgen.Client, testgen.Gateway
	pkts := []testgen.Pkt{
		{TS: testgen.Base, Link: 1, Data: testgen.Frame(a, b, 17, testgen.UDP(5000, 123, []byte("ntp")), 0, true)},
		{TS: testgen.Base + 1000e9, Link: 1, Data: testgen.Frame(a, b, 17, testgen.UDP(5000, 123, []byte("ntp")), 0, true)},
	}
	m := runPkts(t, pkts)
	if len(m.flows) != 2 {
		t.Fatalf("flows %d, want 2 after idle timeout", len(m.flows))
	}
}
