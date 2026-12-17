package ai_test

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/ai"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/ai/bert"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/ingest"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store/sqlitetest"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/testgen"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/view"
)

// trigrams is a stand-in embedder for the analysis logic: hashed character
// trigrams, normalised. Similar spellings get similar vectors; a random
// hex label gets a vector unlike the rest. The real model is tested in
// model_test.go.
type trigrams struct{}

func (trigrams) Dim() int { return 256 }
func (t trigrams) Embed(s string) []float32 {
	v := make([]float32, 256)
	s = "  " + strings.ToLower(s) + "  "
	for i := 0; i+3 <= len(s); i++ {
		h := fnv.New32a()
		h.Write([]byte(s[i : i+3]))
		v[h.Sum32()%256]++
	}
	var n float64
	for _, x := range v {
		n += float64(x * x)
	}
	for i := range v {
		v[i] /= float32(math.Sqrt(n))
	}
	return v
}
func (t trigrams) EmbedAll(xs []string, _ func(int)) [][]float32 {
	out := make([][]float32, len(xs))
	for i, x := range xs {
		out[i] = t.Embed(x)
	}
	return out
}

func build(t *testing.T) *store.Reader {
	t.Helper()
	name, err := sqlitetest.Register()
	if err != nil {
		t.Skip("python3 not available")
	}
	store.DriverName = name
	pkts := testgen.ThreatScenario(0)
	// A normal baseline: 30 ordinary names, each asked twice.
	ts := testgen.Base + 300e9
	for i := 0; i < 30; i++ {
		n := fmt.Sprintf("%s.%s.com", []string{"www", "mail", "api", "cdn", "static"}[i%5], []string{"google", "apple", "github", "office", "amazon", "netflix"}[i%6])
		for r := 0; r < 2; r++ {
			pkts = append(pkts, testgen.Pkt{TS: ts, Link: 1, Data: testgen.Frame(testgen.Victim, testgen.Resolver, 17,
				testgen.UDP(uint16(42000+i*2+r), 53, testgen.DNSQuery(uint16(900+i), n, 1)), 0, true)})
			ts += 1e6
		}
	}
	var buf bytes.Buffer
	testgen.WritePcap(&buf, 1, false, binary.LittleEndian, testgen.SortPkts(pkts))
	p := filepath.Join(t.TempDir(), "case.db")
	w, err := store.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	w.AfterLoad = func(db *sql.DB) error { return ai.Analyze(db, trigrams{}, ai.Options{}) }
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

func items(t *testing.T, r *store.Reader, where string) []ai.Item {
	rows, err := r.DB.Query("SELECT kind, text, count, score, unusual, grp, grp_size, tab, filter FROM ai_items WHERE " + where + " ORDER BY score DESC")
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []ai.Item
	for rows.Next() {
		var it ai.Item
		var u int64
		rows.Scan(&it.Kind, &it.Text, &it.Count, &it.Score, &u, &it.Group, &it.GSize, &it.Tab, &it.Filter)
		it.Unusual = u == 1
		out = append(out, it)
	}
	return out
}

func TestAnalyze(t *testing.T) {
	r := build(t)
	// Every kind is present: 30 normal + 40 tunnel + 25 DGA names, 12 HTTP
	// requests in 3 distinct pages, 3 user agents, 2 server names.
	counts := map[string]int{}
	for _, it := range items(t, r, "1") {
		counts[it.Kind]++
	}
	if counts["dns"] != 95 || counts["http"] != 3 || counts["ua"] != 2 || counts["sni"] != 2 {
		t.Fatalf("counts %v", counts)
	}
	// Few items: no unusual score for user agents and server names.
	if u := items(t, r, "kind IN ('ua', 'sni') AND (unusual = 1 OR score <> 0)"); len(u) != 0 {
		t.Fatalf("scored small kinds: %+v", u)
	}
	// The tunnel names are similar to each other, so they form one group;
	// the ordinary names are not in it.
	tun := items(t, r, "kind = 'dns' AND text LIKE '%evil-tunnel.com'")
	if len(tun) != 40 {
		t.Fatalf("tunnel names %d", len(tun))
	}
	gsize := map[int64]int64{}
	for _, it := range tun {
		gsize[it.Group] = it.GSize
	}
	t.Logf("tunnel names in %d groups: %v", len(gsize), gsize)
	if g := items(t, r, "kind = 'dns' AND text = 'www.google.com'"); len(g) != 1 || gsize[g[0].Group] != 0 {
		t.Fatalf("www.google.com grouped with the tunnel: %+v", g)
	}
	// Unusual names are flagged, at most MaxUnusual, and each one has a
	// filter that finds its rows.
	un := items(t, r, "kind = 'dns' AND unusual = 1")
	if len(un) != 10 { // 10% of 95, rounded up
		t.Fatalf("unusual dns %d", len(un))
	}
	for _, it := range un {
		if !strings.HasPrefix(it.Text, "q") || !strings.HasSuffix(it.Text, ".com") || strings.Contains(it.Text, "google") {
			t.Errorf("unexpected unusual name %s", it.Text) // the random DGA names are least like the rest
		}
	}
	// Ordinary names are never flagged.
	if n := items(t, r, "kind = 'dns' AND unusual = 1 AND text LIKE 'www.%'"); len(n) != 0 {
		t.Fatal("ordinary name flagged")
	}
	for _, it := range un {
		res, err := view.DNS.Run(r.DB, view.Options{Filter: it.Filter})
		if err != nil || res.Total == 0 {
			t.Fatalf("%s: filter %s finds %v %v", it.Text, it.Filter, res, err)
		}
	}
	// HTTP evidence filters: the beacon page has 10 requests.
	for _, it := range items(t, r, "kind = 'http'") {
		res, err := view.HTTP.Run(r.DB, view.Options{Filter: it.Filter})
		if err != nil || res.Total != it.Count {
			t.Fatalf("%s: %s finds %v (want %d) %v", it.Text, it.Filter, res.Total, it.Count, err)
		}
	}
	if ai.Count(r.DB) != 102 {
		t.Fatalf("count %d", ai.Count(r.DB))
	}
}

func TestSearch(t *testing.T) {
	r := build(t)
	res, err := ai.Search(r.DB, trigrams{}, "updates.example.net/files/update.exe", nil, 5)
	if err != nil || len(res) == 0 || res[0].Text != "GET updates.example.net/files/update.exe" || res[0].Sim < 0.9 {
		t.Fatalf("%v %+v", err, res)
	}
	res, _ = ai.Search(r.DB, trigrams{}, "google", []string{"sni"}, 10)
	for _, it := range res {
		if it.Kind != "sni" {
			t.Fatal("kind filter ignored")
		}
	}
	if _, err := ai.Search(r.DB, trigrams{}, "  ", nil, 5); err == nil {
		t.Fatal("empty search accepted")
	}
	for i := 1; i < len(res); i++ {
		if res[i].Sim > res[i-1].Sim {
			t.Fatal("not sorted")
		}
	}
}

func TestPlainBuild(t *testing.T) {
	if ai.Available() {
		t.Skip("built with the model")
	}
	if _, _, err := ai.Default(); err != ai.ErrNotBuilt {
		t.Fatal(err)
	}
}

// The encoder plugs into the analysis (tiny random weights: the numbers
// mean nothing, the wiring is what is tested).
func TestWithEncoder(t *testing.T) {
	st, _ := os.ReadFile("bert/testdata/tiny.safetensors")
	ts, err := bert.ReadSafetensors(st)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	cfg := bert.Config{Hidden: 32, Layers: 2, Heads: 4, Inter: 64, MaxPos: 64, TypeVocab: 2, Vocab: 51, Eps: 1e-12}
	bert.WriteModel(&buf, "tiny", "", cfg, ts, true)
	vf, _ := os.Open("bert/testdata/vocab.txt")
	defer vf.Close()
	tok, _ := bert.NewTokenizer(vf)
	m, err := bert.Load(buf.Bytes(), tok)
	if err != nil {
		t.Fatal(err)
	}
	var _ ai.Embedder = m
	r := build(t)
	if err := ai.Analyze(r.DB, m, ai.Options{}); err != nil {
		t.Fatal(err)
	}
	if ai.Count(r.DB) != 102 {
		t.Fatal(ai.Count(r.DB))
	}
	res, err := ai.Search(r.DB, m, "evil tunnel", []string{"dns"}, 3)
	if err != nil || len(res) == 0 {
		t.Fatal(err, res)
	}
}
