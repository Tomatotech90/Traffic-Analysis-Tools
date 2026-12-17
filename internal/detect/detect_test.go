package detect_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/detect"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/ingest"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store/sqlitetest"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/testgen"
)

type finding struct {
	rule, sev, title, detail, host, peer, tab, filter, ws string
	count                                                 int64
}

// realDriver is set by driver_test.go to run the same checks on the Go
// SQLite driver.
var realDriver string

func load(t *testing.T, pkts []testgen.Pkt) *store.Reader {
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
	var buf bytes.Buffer
	testgen.WritePcap(&buf, 1, false, binary.LittleEndian, pkts)
	db := filepath.Join(t.TempDir(), "case.db")
	w, err := store.Create(db)
	if err != nil {
		t.Fatal(err)
	}
	w.AfterLoad = detect.Run
	if _, err := ingest.Run(context.Background(), &buf, w, ingest.Options{}); err != nil {
		t.Fatal(err)
	}
	w.Close()
	r, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

func findings(t *testing.T, r *store.Reader) []finding {
	rows, err := r.DB.Query(`SELECT rule, severity, title, detail, host, peer, tab, filter, ws_filter, count FROM findings ORDER BY id`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []finding
	for rows.Next() {
		var f finding
		rows.Scan(&f.rule, &f.sev, &f.title, &f.detail, &f.host, &f.peer, &f.tab, &f.filter, &f.ws, &f.count)
		out = append(out, f)
	}
	return out
}

func TestThreatScenario(t *testing.T) {
	old := detect.UploadBytes
	detect.UploadBytes = 100_000
	defer func() { detect.UploadBytes = old }()
	r := load(t, testgen.ThreatScenario(150_000))
	fs := findings(t, r)
	byRule := map[string][]finding{}
	for _, f := range fs {
		byRule[f.rule] = append(byRule[f.rule], f)
		t.Logf("%-16s %-6s %s | %s", f.rule, f.sev, f.title, f.filter)
	}
	want := map[string]int{"beacon": 1, "exe-download": 1, "cleartext-auth": 2, "dns-tunnel": 1, "nxdomain": 1, "host-sweep": 1,
		"tls-cert": 1, "old-tls": 1, "suspicious-port": 1, "large-upload": 1, "long-connection": 1, "arp-conflict": 1,
		"scripted-client": 1, "http-bare-ip": 1, "rare-port": 1}
	for rule, n := range want {
		if len(byRule[rule]) != n {
			t.Errorf("%s: %d findings, want %d", rule, len(byRule[rule]), n)
		}
	}
	for rule := range byRule {
		if _, ok := want[rule]; !ok {
			t.Errorf("unexpected rule %s", rule)
		}
	}
	// Order: most severe first.
	rank := map[string]int{"high": 0, "medium": 1, "low": 2, "info": 3}
	for i := 1; i < len(fs); i++ {
		if rank[fs[i].sev] < rank[fs[i-1].sev] {
			t.Fatalf("finding %d (%s) after a less severe one", i, fs[i].sev)
		}
	}
	check := func(rule string, f func(finding) bool) {
		t.Helper()
		if len(byRule[rule]) == 0 || !f(byRule[rule][0]) {
			t.Errorf("%s: %+v", rule, byRule[rule])
		}
	}
	check("beacon", func(f finding) bool {
		return f.count == 10 && f.host == "10.0.0.20" && f.peer == "203.0.113.50" && strings.Contains(f.title, "every 1m0s")
	})
	check("exe-download", func(f finding) bool {
		return strings.Contains(f.title, "update.exe from updates.example.net") && f.tab == "http" && strings.HasPrefix(f.filter, "http.flow == ")
	})
	check("dns-tunnel", func(f finding) bool {
		return f.count == 40 && strings.Contains(f.title, "evil-tunnel.com") && f.host == "10.0.0.22"
	})
	check("nxdomain", func(f finding) bool { return f.count == 25 && f.host == "10.0.0.23" })
	check("host-sweep", func(f finding) bool { return f.count == 30 && strings.Contains(f.title, "port 445/tcp") })
	check("tls-cert", func(f finding) bool {
		return strings.Contains(f.title, "expired on 2025-06-01") && strings.Contains(f.title, "secure-login.example")
	})
	check("arp-conflict", func(f finding) bool { return f.host == "10.0.0.1" && strings.Contains(f.detail, "02:00:00:00:00:66") })
	check("suspicious-port", func(f finding) bool { return strings.Contains(f.title, "4444/tcp") })
	check("rare-port", func(f finding) bool { return strings.Contains(f.title, "8081/tcp") })
	for _, f := range byRule["cleartext-auth"] {
		if strings.Contains(f.title+f.detail, "hunter2") || strings.Contains(f.title+f.detail, "toor") {
			t.Fatal("a password reached the findings")
		}
	}
	// Nothing in the database holds the Basic password.
	var leak int64
	r.DB.QueryRow(`SELECT COUNT(*) FROM http WHERE basic_user LIKE '%hunter2%' OR uri LIKE '%hunter2%'`).Scan(&leak)
	if leak != 0 {
		t.Fatal("password stored")
	}

	// TLS rows: fingerprints and certificate fields.
	var sni, ver, ja4, subj, ja3h string
	var self, na int64
	r.DB.QueryRow(`SELECT sni, version, ja4, cert_subject, cert_self_signed, cert_not_after, ja3_hash FROM tls WHERE sport = 443 AND server = '203.0.113.80'`).
		Scan(&sni, &ver, &ja4, &subj, &self, &na, &ja3h)
	if sni != "secure-login.example" || ver != "TLS 1.0" || !strings.HasPrefix(ja4, "t12d0605h1_") || subj != "CN=secure-login.example" || self != 1 || len(ja3h) != 32 {
		t.Fatalf("tls: %s %s %s %s %d %s", sni, ver, ja4, subj, self, ja3h)
	}
	r.DB.QueryRow(`SELECT version, ja4, alpn, alpn_chosen FROM tls WHERE server = '1.1.1.1'`).Scan(&ver, &ja4, &sni, &subj)
	if ver != "TLS 1.3" || !strings.HasPrefix(ja4, "t13d0606h2_") || sni != "h2,http/1.1" {
		t.Fatalf("tls13: %s %s %s", ver, ja4, sni)
	}
	// The executable's hash is the hash of the bytes sent.
	var kind, sha string
	var n int64
	r.DB.QueryRow(`SELECT resp_kind, resp_sha256, resp_len FROM http WHERE uri = '/files/update.exe'`).Scan(&kind, &sha, &n)
	if kind != "pe" || n != int64(len(testgen.FakeEXE)) || len(sha) != 64 {
		t.Fatalf("exe: %s %s %d", kind, sha, n)
	}
}

func TestQuietCaptures(t *testing.T) {
	// The web scenario has one real oddity (the gateway answers ARP with a
	// second MAC); the scan scenario is one port scan.
	fs := findings(t, load(t, testgen.WebScenario()))
	if len(fs) != 1 || fs[0].rule != "arp-conflict" || fs[0].host != "10.0.0.1" {
		t.Fatalf("%+v", fs)
	}
	fs = findings(t, load(t, testgen.ScanScenario()))
	if len(fs) != 1 || fs[0].rule != "port-scan" || fs[0].count != 205 || !strings.Contains(fs[0].detail, "Answered: 22, 80.") ||
		fs[0].host != "10.0.0.66" || fs[0].peer != "10.0.0.10" {
		t.Fatalf("%+v", fs)
	}
}

func TestBaseDomain(t *testing.T) {
	for in, want := range map[string]string{"a.b.example.com": "example.com", "x.bbc.co.uk": "bbc.co.uk", "example.com.": "example.com",
		"localhost": "localhost", "a.b.c.example.com.au": "example.com.au"} {
		if g := detect.BaseDomain(in); g != want {
			t.Errorf("%s: %s, want %s", in, g, want)
		}
	}
}
