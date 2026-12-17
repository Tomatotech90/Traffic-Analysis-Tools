package diff_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/detect"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/diff"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/ingest"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store/sqlitetest"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/testgen"
)

func open(t *testing.T, pkts []testgen.Pkt) *store.Reader {
	var buf bytes.Buffer
	testgen.WritePcap(&buf, 1, false, binary.LittleEndian, pkts)
	p := filepath.Join(t.TempDir(), "case.db")
	w, _ := store.Create(p)
	w.AfterLoad = detect.Run
	if _, err := ingest.Run(context.Background(), &buf, w, ingest.Options{}); err != nil {
		t.Fatal(err)
	}
	w.Close()
	r, err := store.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	return r
}

func TestCompare(t *testing.T) {
	name, err := sqlitetest.Register()
	if err != nil {
		t.Skip("python3 not available")
	}
	store.DriverName = name
	base := open(t, testgen.WebScenario())
	// The second capture has the web traffic plus the threat scenario.
	both := testgen.SortPkts(append(testgen.WebScenario(), testgen.ThreatScenario(0)...))
	now := open(t, both)
	secs, err := diff.Compare(base.DB, now.DB)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]diff.Section{}
	for _, s := range secs {
		by[s.Name] = s
	}
	keys := func(n string) string {
		var k []string
		for _, it := range by[n].Items {
			k = append(k, it.Key)
		}
		return strings.Join(k, ",")
	}
	if by["gone_hosts"].Total != 0 || by["gone_services"].Total != 0 {
		t.Fatalf("gone: %s | %s", keys("gone_hosts"), keys("gone_services"))
	}
	for _, want := range []string{"203.0.113.50", "198.51.100.7", "10.0.0.22"} {
		if !strings.Contains(keys("new_hosts"), want) {
			t.Errorf("new hosts lack %s: %s", want, keys("new_hosts"))
		}
	}
	if !strings.Contains(keys("new_services"), "203.0.113.66 4444/tcp") || !strings.Contains(keys("new_sni"), "secure-login.example") ||
		!strings.Contains(keys("new_user_agents"), "curl/8.4.0") || !strings.Contains(keys("new_dns"), "evil-tunnel.com") {
		t.Fatalf("services %s\nsni %s\nua %s", keys("new_services"), keys("new_sni"), keys("new_user_agents"))
	}
	if strings.Contains(keys("new_dns"), "example.com,") || strings.Contains(keys("new_http_hosts"), "example.com,") {
		t.Fatal("example.com is in both")
	}
	if !strings.HasPrefix(keys("new_findings"), "dns-tunnel ") {
		t.Fatalf("findings: %s", keys("new_findings"))
	}
	// Same capture twice: no differences at all.
	again, _ := diff.Compare(base.DB, base.DB)
	if txt := diff.Text(again, 5, func(s string) string { return s }); txt != "\nNo differences.\n" {
		t.Fatal(txt)
	}
}
