package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/notes"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store/sqlitetest"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/testgen"
)

func setup(t *testing.T) string {
	t.Helper()
	name, err := sqlitetest.Register()
	if err != nil {
		t.Skip("python3 not available")
	}
	store.DriverName = name
	t.Setenv("TAT_HOME", t.TempDir())
	return t.TempDir()
}

func tat(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	code := run(args, &out, &errb)
	return code, out.String(), errb.String()
}

func writeFile(t *testing.T, path string, ng bool, pkts []testgen.Pkt) {
	t.Helper()
	var b bytes.Buffer
	if ng {
		testgen.WritePcapNG(&b, binary.LittleEndian, []testgen.NgIface{{Link: 1}}, pkts, false)
	} else {
		testgen.WritePcap(&b, 1, false, binary.LittleEndian, pkts)
	}
	if err := os.WriteFile(path, b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestEndToEnd(t *testing.T) {
	dir := setup(t)
	web := filepath.Join(dir, "web.pcap")
	writeFile(t, web, false, testgen.WebScenario())

	code, out, errs := tat(t, "ingest", web, "--quiet")
	if code != 0 || !strings.Contains(out, "case ") {
		t.Fatalf("ingest: %d %q %q", code, out, errs)
	}
	if fi, err := os.Stat(web); err != nil || fi.Mode().Perm() != 0o644 {
		t.Fatal("pcap was modified")
	}

	code, _, errs = tat(t, "ingest", web)
	if code != 0 || !strings.Contains(errs, "using cached case") {
		t.Fatalf("second ingest should be cached: %d %q", code, errs)
	}

	code, out, errs = tat(t, "summary", web)
	if code != 0 {
		t.Fatalf("summary: %d %s", code, errs)
	}
	for _, want := range []string{
		"web.pcap (pcap", "packets   20", "flows 6", "hosts 7",
		"tcp retransmissions  1", "10.0.0.5:50000", "93.184.216.34:80", "closed",
		"53/udp", "example.com", "NXDOMAIN", "[fe80::5]:53002", "ARP",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("summary missing %q\n%s", want, out)
		}
	}

	code, out, _ = tat(t, "summary", web, "--json", "--top", "3")
	var s store.Summary
	if code != 0 || json.Unmarshal([]byte(out), &s) != nil || len(s.TopHosts) != 3 || s.Meta["packets"] != "20" {
		t.Fatalf("json summary: %d %.300s", code, out)
	}

	code, out, _ = tat(t, "cases")
	if code != 0 || !strings.Contains(out, "web.pcap") {
		t.Fatalf("cases: %q", out)
	}
	id := s.Meta["pcap_sha256"][:16]
	if code, _, _ = tat(t, "summary", id[:6]); code != 0 {
		t.Fatal("summary by ID prefix failed")
	}
}

func TestPcapNGAndScan(t *testing.T) {
	dir := setup(t)
	p := filepath.Join(dir, "scan.pcapng")
	writeFile(t, p, true, testgen.ScanScenario())
	code, out, errs := tat(t, "summary", p, "--quiet")
	if code != 0 {
		t.Fatalf("%d %s", code, errs)
	}
	for _, want := range []string{"pcapng", "flows 205", "rejected", "198", "no-reply"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
}

func TestBadInputs(t *testing.T) {
	dir := setup(t)
	junk := filepath.Join(dir, "junk.pcap")
	os.WriteFile(junk, []byte("this is not a capture file at all"), 0o644)
	if code, _, _ := tat(t, "ingest", junk); code != exitBadInput {
		t.Fatalf("junk file exit %d, want %d", code, exitBadInput)
	}
	if code, _, _ := tat(t, "nope"); code != exitUsage {
		t.Fatalf("unknown command exit %d", code)
	}
	if code, _, _ := tat(t, "ingest"); code != exitUsage {
		t.Fatalf("missing arg exit %d", code)
	}
	if code, _, _ := tat(t, "summary", "deadbeef"); code != exitError {
		t.Fatalf("unknown case exit %d", code)
	}
	// Truncated capture: ingests what is there and warns.
	var b bytes.Buffer
	testgen.WritePcap(&b, 1, false, binary.LittleEndian, testgen.WebScenario())
	cut := filepath.Join(dir, "cut.pcap")
	os.WriteFile(cut, b.Bytes()[:b.Len()-5], 0o644)
	code, _, errs := tat(t, "ingest", cut)
	if code != 0 || !strings.Contains(errs, "truncated") {
		t.Fatalf("truncated: %d %q", code, errs)
	}
	// Leftover temp folders are cleaned up.
	ents, _ := os.ReadDir(filepath.Join(os.Getenv("TAT_HOME"), "cases"))
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Fatalf("temp folder left behind: %s", e.Name())
		}
	}
}

func TestListingCommands(t *testing.T) {
	dir := setup(t)
	web := filepath.Join(dir, "web.pcap")
	writeFile(t, web, false, testgen.WebScenario())
	code, ingOut, errs := tat(t, "ingest", web, "--quiet")
	if code != 0 {
		t.Fatal(errs)
	}
	caseID := strings.Fields(ingOut)[1]
	for _, tc := range []struct {
		args []string
		want []string
	}{
		{[]string{"flows", web}, []string{"10.0.0.5:50000", "93.184.216.34:80", "closed", "[fe80::5]:53002"}},
		{[]string{"flows", web, "--state", "midstream"}, []string{"1.1.1.1:443"}},
		{[]string{"flows", web, "--host", "8.8.8.8", "--ws"}, []string{"ICMP", "ip.addr==10.0.0.5 && ip.addr==8.8.8.8 && icmp"}},
		{[]string{"flows", web, "--port", "53", "--proto", "udp"}, []string{"10.0.0.5:53000", "10.0.0.5:53001"}},
		{[]string{"hosts", web}, []string{"10.0.0.1", "02:00:00:00:00:01 02:00:00:00:00:0b"}},
		{[]string{"ports", web}, []string{"53/udp", "80/tcp", "443/tcp"}},
		{[]string{"dns", web, "--rcode", "NXDOMAIN"}, []string{"bad.example", "NXDOMAIN"}},
		{[]string{"dns", web, "--qname", `^example\.com$`}, []string{"A 93.184.216.34", "AAAA"}},
		{[]string{"packets", web, "--flow", "2"}, []string{"S.", "F.", "93.184.216.34:80"}},
		{[]string{"packets", web, "-f", "packet.frame == 18"}, []string{"non-IP"}},
		{[]string{"search", web, "flow.retrans > 0"}, []string{"FLOWS matching", "50000"}},
		{[]string{"search", web, `dns.answers ~ "93\.184"`}, []string{"DNS matching", "example.com"}},
		{[]string{"flows", web, "--from", "+100ms", "--to", "+160ms"}, []string{"50000", "53001", "51515"}},
		{[]string{"pivot", web, "ip", "93.184.216.34"}, []string{"HOST 93.184.216.34", "PEERS", "80/tcp", "DNS NAMES THAT RESOLVED TO IT", "example.com"}},
		{[]string{"pivot", web, "ip", "10.0.0.5"}, []string{"PORTS IT CONNECTED TO", "DNS QUERIES IT SENT", "bad.example"}},
		{[]string{"show", web, "2"}, []string{"DNS       response NOERROR id 0x1111", "93.184.216.34", "frame.number==2", "|.......example.c|"}},
		{[]string{"show", web, "6", "--max", "16"}, []string{"flags P.", "payload 37", "more bytes"}},
		{[]string{"fields"}, []string{"flow.state", "dns.qname", "packet.flag", "Examples"}},
	} {
		code, out, errs := tat(t, tc.args...)
		if code != 0 {
			t.Errorf("%v: exit %d %s", tc.args, code, errs)
			continue
		}
		for _, w := range tc.want {
			if !strings.Contains(out, w) {
				t.Errorf("%v: missing %q\n%s", tc.args, w, out)
			}
		}
	}

	// Rows outside the filter must not appear.
	_, out, _ := tat(t, "flows", web, "--from", "+100ms", "--to", "+160ms")
	if strings.Contains(out, "53000") || strings.Contains(out, "fe80") {
		t.Errorf("time range leaked rows:\n%s", out)
	}
	_, out, errs = tat(t, "flows", web, "--limit", "2")
	if strings.Count(out, "\n") != 3 || !strings.Contains(errs, "showing 2 of 6") {
		t.Errorf("limit: %q %q", out, errs)
	}

	// JSON and CSV.
	_, out, _ = tat(t, "flows", web, "--json", "--state", "closed")
	var rows []map[string]any
	if err := json.Unmarshal([]byte(out), &rows); err != nil || len(rows) != 1 || rows[0]["ws_filter"] != "ip.addr==10.0.0.5 && ip.addr==93.184.216.34 && tcp.port==50000 && tcp.port==80" {
		t.Fatalf("json: %v %s", err, out)
	}
	_, out, _ = tat(t, "dns", web, "--csv")
	if lines := strings.Split(strings.TrimSpace(out), "\n"); len(lines) != 6 || !strings.HasSuffix(lines[0], ",ws_filter") || !strings.HasSuffix(lines[1], "frame.number==1") {
		t.Fatalf("csv: %s", out)
	}
	_, out, _ = tat(t, "pivot", web, "ip", "10.0.0.1", "--json")
	var pv map[string]any
	if err := json.Unmarshal([]byte(out), &pv); err != nil || pv["ip"] != "10.0.0.1" || pv["flows_total"].(float64) != 2 {
		t.Fatalf("pivot json: %v %s", err, out)
	}

	// Errors are usage errors with a clear message.
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"search", web, "flow.nope == 1"}, "unknown field"},
		{[]string{"search", web, "flow.sport == 1 and dns.qname == x"}, "one table"},
		{[]string{"flows", web, "--state", "open"}, "not one of"},
		{[]string{"flows", web, "--sort", "size"}, "choose one of"},
		{[]string{"flows", web, "--from", "noon"}, "--from"},
		{[]string{"flows", web, "--json", "--csv"}, "not both"},
		{[]string{"pivot", web, "ip", "not-an-ip"}, "not an IP"},
		{[]string{"show", web, "abc"}, "not a frame number"},
	} {
		code, _, errs := tat(t, tc.args...)
		if code != exitUsage || !strings.Contains(errs, tc.want) {
			t.Errorf("%v: exit %d %q, want usage error with %q", tc.args, code, errs, tc.want)
		}
	}
	if code, _, errs := tat(t, "show", web, "999"); code != exitError || !strings.Contains(errs, "not found") {
		t.Errorf("show missing frame: %d %s", code, errs)
	}
	if code, _, errs := tat(t, "pivot", web, "ip", "9.9.9.9"); code != exitError || !strings.Contains(errs, "does not appear") {
		t.Errorf("pivot unknown ip: %d %s", code, errs)
	}

	// show refuses a different file at the ingested path.
	if code, _, _ := tat(t, "show", caseID, "1"); code != 0 {
		t.Fatal("show by case ID failed")
	}
	os.WriteFile(web, []byte("replaced"), 0o644)
	if code, _, errs := tat(t, "show", caseID, "1"); code == 0 || !strings.Contains(errs, "not the ingested file") {
		t.Errorf("show on replaced file: %d %s", code, errs)
	}
}

func TestOutputSanitizing(t *testing.T) {
	if got := termSafe("a\x1b[31mb\tc\n"); got != "a?[31mb?c?" {
		t.Errorf("termSafe %q", got)
	}
	for in, want := range map[string]string{"=cmd()": "'=cmd()", "-5": "-5", "+1.5": "+1.5", "@x": "'@x", "ok": "ok"} {
		if got := csvSafe(in); got != want {
			t.Errorf("csvSafe(%q) = %q", in, got)
		}
	}
}

func TestCopyAtAnotherPath(t *testing.T) {
	dir := setup(t)
	orig := filepath.Join(dir, "orig.pcap")
	writeFile(t, orig, false, testgen.WebScenario())
	if code, _, errs := tat(t, "ingest", orig, "--quiet"); code != 0 {
		t.Fatal(errs)
	}
	cp := filepath.Join(t.TempDir(), "copy.pcap")
	b, _ := os.ReadFile(orig)
	os.WriteFile(cp, b, 0o644)

	if _, _, errs := tat(t, "flows", cp); !strings.Contains(errs, "same content as case") {
		t.Fatalf("first use of copy: %q", errs)
	}
	if _, _, errs := tat(t, "flows", cp); strings.Contains(errs, "ingested") || strings.Contains(errs, "same content") {
		t.Fatalf("second use of copy parsed again: %q", errs)
	}
	// With the original gone, show reads the copy the user named.
	os.Remove(orig)
	code, out, errs := tat(t, "show", cp, "2")
	if code != 0 || !strings.Contains(out, "example.com") {
		t.Fatalf("show from copy: %d %q", code, errs)
	}
}

func TestReportCommand(t *testing.T) {
	dir := setup(t)
	web := filepath.Join(dir, "web.pcap")
	writeFile(t, web, false, testgen.WebScenario())
	out := filepath.Join(dir, "r.html")
	code, stdout, errs := tat(t, "report", web, "-o", out, "--quiet")
	if code != 0 || !strings.Contains(stdout, "report ") {
		t.Fatalf("report: %d %s %s", code, stdout, errs)
	}
	fi, err := os.Stat(out)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("report file: %v %v", fi, err)
	}
	b, _ := os.ReadFile(out)
	if !strings.Contains(string(b), `id="tat-data">{"mode":"report"`) || !strings.Contains(string(b), "web.pcap") {
		t.Fatal("report content")
	}
	// Default name: <capture>-<sha8>.html in the current folder.
	wd, _ := os.Getwd()
	os.Chdir(dir)
	defer os.Chdir(wd)
	if code, stdout, _ := tat(t, "report", web, "--quiet"); code != 0 || !strings.Contains(stdout, "web-6395ad8c.html") {
		t.Fatalf("default name: %s", stdout)
	}
}

func TestProCommands(t *testing.T) {
	dir := setup(t)
	thr := filepath.Join(dir, "threats.pcap")
	writeFile(t, thr, false, testgen.ThreatScenario(0))
	web := filepath.Join(dir, "web.pcap")
	writeFile(t, web, false, testgen.WebScenario())

	code, out, errs := tat(t, "findings", thr, "--severity", "high", "--quiet")
	if code != 0 || strings.Count(out, "HIGH") != 3 || strings.Contains(out, "MEDIUM") {
		t.Fatalf("findings: %d %s %s", code, out, errs)
	}
	code, out, _ = tat(t, "http", thr, "--kind", "pe")
	if code != 0 || !strings.Contains(out, "/files/update.exe") || !strings.Contains(out, "curl/8.4.0") {
		t.Fatalf("http: %s", out)
	}
	code, out, _ = tat(t, "tls", thr, "--sni", "secure")
	if code != 0 || !strings.Contains(out, "TLS 1.0") || !strings.Contains(out, "(self-signed)") || strings.Contains(out, "cloudflare") {
		t.Fatalf("tls: %s", out)
	}
	code, out, _ = tat(t, "search", thr, `tls.ja4 ~ "^t13"`)
	if code != 0 || !strings.Contains(out, "cloudflare-dns.com") {
		t.Fatalf("search tls: %s", out)
	}
	code, _, errs = tat(t, "search", thr, "flow.byte > 1")
	if code != exitUsage || !strings.Contains(errs, "did you mean flow.bytes?") {
		t.Fatalf("suggestion: %d %s", code, errs)
	}
	code, _, errs = tat(t, "flws", thr)
	if code != exitUsage || !strings.Contains(errs, "did you mean flows?") {
		t.Fatalf("command suggestion: %d %s", code, errs)
	}
	if code, out, _ = tat(t, "rules"); code != 0 || !strings.Contains(out, "dns-tunnel") {
		t.Fatal("rules")
	}
	if code, out, _ = tat(t, "fields"); code != 0 || !strings.Contains(out, "http.kind") || !strings.Contains(out, "JA4 client fingerprint") {
		t.Fatal("fields")
	}

	// export: the 4444 shell flow, then refuse to overwrite.
	pc := filepath.Join(dir, "shell.pcap")
	code, out, errs = tat(t, "export", thr, "flow.sport == 4444", "-o", pc)
	if code != 0 || !strings.Contains(out, "wrote 10 packets") {
		t.Fatalf("export: %d %s %s", code, out, errs)
	}
	if code, _, errs = tat(t, "export", thr, "flow.sport == 4444", "-o", pc); code == 0 || !strings.Contains(errs, "exists") {
		t.Fatal("export overwrote")
	}
	// The exported file is a valid capture tat can read.
	if code, out, _ = tat(t, "flows", pc, "--quiet"); code != 0 || !strings.Contains(out, "203.0.113.66:4444") {
		t.Fatalf("re-read export: %s", out)
	}

	// carve executables.
	cdir := filepath.Join(dir, "files")
	code, out, errs = tat(t, "carve", thr, "--kind", "exe", "--out", cdir, "--quiet")
	if code != 0 || !strings.Contains(out, "saved 1 files") {
		t.Fatalf("carve: %d %s %s", code, out, errs)
	}
	ents, _ := os.ReadDir(cdir)
	var exe string
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), "-update.exe") {
			exe = e.Name()
		}
	}
	b, _ := os.ReadFile(filepath.Join(cdir, exe))
	if !bytes.Equal(b, testgen.FakeEXE) {
		t.Fatal("carved bytes differ")
	}
	if fi, _ := os.Stat(filepath.Join(cdir, exe)); fi.Mode().Perm() != 0o600 {
		t.Fatal("carved file mode")
	}
	man, _ := os.ReadFile(filepath.Join(cdir, "manifest.csv"))
	if !strings.Contains(string(man), "updates.example.net/files/update.exe") {
		t.Fatalf("manifest: %s", man)
	}
	if code, out, _ = tat(t, "carve", thr, "--kind", "exe", "--out", cdir, "--quiet"); code != 0 || !strings.Contains(out, "1 already there") {
		t.Fatalf("carve again: %s", out)
	}

	// notes and tags.
	if code, out, errs = tat(t, "note", thr, "host:10.0.0.22", "tunnel", "client"); code != 0 || !strings.Contains(out, "note 1 added") {
		t.Fatalf("note: %d %s %s", code, out, errs)
	}
	if code, _, _ = tat(t, "tag", thr, "host:10.0.0.22", "infected"); code != 0 {
		t.Fatal("tag")
	}
	if code, _, errs = tat(t, "note", thr, "hots:1", "x"); code != exitUsage {
		t.Fatalf("bad target: %d %s", code, errs)
	}
	code, out, _ = tat(t, "notes", thr)
	if code != 0 || !strings.Contains(out, "tunnel client") || !strings.Contains(out, "#infected") {
		t.Fatalf("notes: %s", out)
	}
	// Notes show up in the report.
	rep := filepath.Join(dir, "r.html")
	if code, _, _ = tat(t, "report", thr, "-o", rep); code != 0 {
		t.Fatal("report")
	}
	if b, _ := os.ReadFile(rep); !bytes.Contains(b, []byte(`"body":"tunnel client"`)) {
		t.Fatal("note missing from report")
	}

	// diff: baseline web, new threats.
	code, out, errs = tat(t, "diff", web, thr, "--quiet")
	if code != 0 || !strings.Contains(out, "NEW FINDINGS") || !strings.Contains(out, "203.0.113.66 4444/tcp") ||
		!strings.Contains(out, "HOSTS NO LONGER SEEN") {
		t.Fatalf("diff: %d %s %s", code, out, errs)
	}
	code, out, _ = tat(t, "diff", web, web, "--quiet")
	if code != 0 || !strings.Contains(out, "No differences.") {
		t.Fatalf("diff same: %s", out)
	}
}

func TestMenuAndOldCases(t *testing.T) {
	dir := setup(t)
	web := filepath.Join(dir, "web.pcap")
	writeFile(t, web, false, testgen.WebScenario())
	if code, _, _ := tat(t, "ingest", web, "--quiet"); code != 0 {
		t.Fatal("ingest")
	}
	// Menu: case 1, then summary.
	var out, errb bytes.Buffer
	if err := cmdMenu(context.Background(), strings.NewReader("1\n3\n"), &out, &errb); err != nil {
		t.Fatal(err, errb.String())
	}
	if !strings.Contains(out.String(), "1)  web.pcap") || !strings.Contains(out.String(), "CAPTURE  web.pcap") {
		t.Fatalf("menu: %s", out.String())
	}
	// A case written by an older tat is read again automatically.
	root := filepath.Join(os.Getenv("TAT_HOME"), "cases")
	ents, _ := os.ReadDir(root)
	db, _ := notes.Open(filepath.Join(root, ents[0].Name(), "case.db"))
	db.Exec("UPDATE meta SET value = '1' WHERE key = 'schema_version'")
	db.Close()
	code, sout, errs := tat(t, "summary", web)
	if code != 0 || !strings.Contains(errs, "made by an older tat") || !strings.Contains(sout, "packets   20") {
		t.Fatalf("old case: %d %s %s", code, sout, errs)
	}
}
