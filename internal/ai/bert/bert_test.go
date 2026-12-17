package bert

import (
	"bytes"
	"encoding/json"
	"math"
	"os"
	"strings"
	"testing"
)

type refFile struct {
	Config Config `json:"config"`
	Cases  []struct {
		Text      string    `json:"text"`
		IDs       []int32   `json:"ids"`
		Embedding []float64 `json:"embedding"`
	} `json:"cases"`
}

// tiny loads the random test model through the same path as the real one:
// safetensors -> tat format -> Load.
func tiny(t *testing.T, quant bool) (*Model, *refFile) {
	t.Helper()
	st, err := os.ReadFile("testdata/tiny.safetensors")
	if err != nil {
		t.Fatal(err)
	}
	ts, err := ReadSafetensors(st)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := ts["embeddings.position_ids"]; ok {
		t.Fatal("integer buffer should be skipped")
	}
	if _, ok := ts["encoder.layer.1.output.dense.weight"]; !ok {
		t.Fatal("bert. prefix not removed")
	}
	rb, _ := os.ReadFile("testdata/ref.json")
	var ref refFile
	if err := json.Unmarshal(rb, &ref); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := WriteModel(&buf, "tiny", "test", ref.Config, ts, quant); err != nil {
		t.Fatal(err)
	}
	vf, _ := os.Open("testdata/vocab.txt")
	defer vf.Close()
	tok, err := NewTokenizer(vf)
	if err != nil {
		t.Fatal(err)
	}
	m, err := Load(buf.Bytes(), tok)
	if err != nil {
		t.Fatal(err)
	}
	return m, &ref
}

func cosine64(a []float32, b []float64) float64 {
	var d, na, nb float64
	for i := range a {
		d += float64(a[i]) * b[i]
		na += float64(a[i]) * float64(a[i])
		nb += b[i] * b[i]
	}
	return d / math.Sqrt(na*nb)
}

// The Go encoder against an independent numpy implementation (float64).
func TestForwardMatchesReference(t *testing.T) {
	m, ref := tiny(t, false)
	for _, c := range ref.Cases {
		ids := m.tok.Encode(c.Text, MaxTokens)
		if len(ids) != len(c.IDs) {
			t.Fatalf("%q: ids %v, want %v", c.Text, ids, c.IDs)
		}
		for i := range ids {
			if ids[i] != c.IDs[i] {
				t.Fatalf("%q: ids %v, want %v", c.Text, ids, c.IDs)
			}
		}
		e := m.Forward(ids)
		var maxDiff float64
		for i := range e {
			maxDiff = max(maxDiff, math.Abs(float64(e[i])-c.Embedding[i]))
		}
		if cos := cosine64(e, c.Embedding); cos < 0.99999 || maxDiff > 1e-4 {
			t.Errorf("%q: cosine %.7f, max diff %.2e", c.Text, cos, maxDiff)
		}
	}
}

// int8 weights stay close to the float result.
func TestInt8Close(t *testing.T) {
	m, ref := tiny(t, true)
	worst := 1.0
	for _, c := range ref.Cases {
		worst = min(worst, cosine64(m.Embed(c.Text), c.Embedding))
	}
	t.Logf("worst int8 cosine on the random model: %.5f", worst)
	if worst < 0.99 {
		t.Fatalf("int8 cosine %.5f", worst)
	}
}

func TestTokenizerRules(t *testing.T) {
	m, _ := tiny(t, false)
	names := func(s string) string {
		inv := map[int32]string{}
		for k, v := range m.tok.vocab {
			inv[v] = k
		}
		var out []string
		for _, id := range m.tok.Encode(s, MaxTokens) {
			out = append(out, inv[id])
		}
		return strings.Join(out, " ")
	}
	for in, want := range map[string]string{
		"unaffable runs":         "[CLS] un ##aff ##able run ##s [SEP]",
		"Café naïve":             "[CLS] cafe naive [SEP]",
		"evil-tunnel.com":        "[CLS] evil - tunnel . com [SEP]",
		"\x00the\u200blogin":     "[CLS] [UNK] [SEP]",    // NUL and the zero-width space (Cf) are dropped, leaving "thelogin"
		"THE\u3000PAGE":          "[CLS] the page [SEP]", // ideographic space is whitespace
		"zz zzz":                 "[CLS] zz [UNK] [SEP]",
		strings.Repeat("x", 101): "[CLS] [UNK] [SEP]",
	} {
		if g := names(in); g != want {
			t.Errorf("%q: %s, want %s", in, g, want)
		}
	}
	if got := len(m.tok.Encode(strings.Repeat("a b ", 200), MaxTokens)); got != MaxTokens {
		t.Fatalf("truncation: %d tokens", got)
	}
}

func TestBadFiles(t *testing.T) {
	if _, err := ReadSafetensors([]byte{1, 2}); err == nil {
		t.Fatal("short file accepted")
	}
	if _, err := ReadSafetensors([]byte{255, 255, 255, 255, 0, 0, 0, 0, '{'}); err == nil {
		t.Fatal("bad header length accepted")
	}
	if _, _, err := readModel([]byte("TATM\x01\xff\xff\xff\x7f")); err == nil {
		t.Fatal("bad model header accepted")
	}
	if f16(0x3c00) != 1 || f16(0xc000) != -2 || f16(0x0001) != float32(math.Pow(2, -24)) {
		t.Fatal("f16")
	}
}

func FuzzTokenizer(f *testing.F) {
	vf, _ := os.ReadFile("testdata/vocab.txt")
	tok, _ := NewTokenizer(bytes.NewReader(vf))
	f.Add("Café naïve résumé http://x/?a=1")
	f.Fuzz(func(t *testing.T, s string) {
		ids := tok.Encode(s, MaxTokens)
		if len(ids) < 2 || len(ids) > MaxTokens || ids[0] != tok.cls || ids[len(ids)-1] != tok.sep {
			t.Fatalf("%q -> %v", s, ids)
		}
	})
}

func BenchmarkForwardMiniLMShape(b *testing.B) {
	// Random weights with the real all-MiniLM-L6-v2 shape, to measure speed.
	cfg := Config{Hidden: 384, Layers: 6, Heads: 12, Inter: 1536, MaxPos: 512, TypeVocab: 2, Vocab: 51, Eps: 1e-12}
	ts := map[string]*Tensor{}
	r := uint32(1)
	rnd := func(shape ...int) *Tensor {
		n := 1
		for _, d := range shape {
			n *= d
		}
		t := &Tensor{Shape: shape, Data: make([]float32, n)}
		for i := range t.Data {
			r = r*1664525 + 1013904223
			t.Data[i] = (float32(r>>8)/float32(1<<24) - 0.5) * 0.1
		}
		return t
	}
	h := cfg.Hidden
	ts["embeddings.word_embeddings.weight"] = rnd(cfg.Vocab, h)
	ts["embeddings.position_embeddings.weight"] = rnd(cfg.MaxPos, h)
	ts["embeddings.token_type_embeddings.weight"] = rnd(2, h)
	ts["embeddings.LayerNorm.weight"], ts["embeddings.LayerNorm.bias"] = rnd(h), rnd(h)
	for l := 0; l < 6; l++ {
		p := "encoder.layer." + string(rune('0'+l)) + "."
		for _, n := range []string{"attention.self.query", "attention.self.key", "attention.self.value", "attention.output.dense"} {
			ts[p+n+".weight"], ts[p+n+".bias"] = rnd(h, h), rnd(h)
		}
		ts[p+"attention.output.LayerNorm.weight"], ts[p+"attention.output.LayerNorm.bias"] = rnd(h), rnd(h)
		ts[p+"intermediate.dense.weight"], ts[p+"intermediate.dense.bias"] = rnd(1536, h), rnd(1536)
		ts[p+"output.dense.weight"], ts[p+"output.dense.bias"] = rnd(h, 1536), rnd(h)
		ts[p+"output.LayerNorm.weight"], ts[p+"output.LayerNorm.bias"] = rnd(h), rnd(h)
	}
	for k, v := range ts {
		v.Name = k
	}
	var buf bytes.Buffer
	WriteModel(&buf, "bench", "", cfg, ts, true)
	vf, _ := os.ReadFile("testdata/vocab.txt")
	tok, _ := NewTokenizer(bytes.NewReader(vf))
	m, err := Load(buf.Bytes(), tok)
	if err != nil {
		b.Fatal(err)
	}
	ids := make([]int32, 16) // a typical DNS name or user agent is 8 to 20 tokens
	for i := range ids {
		ids[i] = int32(i % 40)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m.Forward(ids)
	}
	b.ReportMetric(float64(b.N)/b.Elapsed().Seconds(), "items/s/core")
}
