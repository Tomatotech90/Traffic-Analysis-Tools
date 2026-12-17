//go:build ai

package ai

import (
	"encoding/json"
	"math"
	"os"
	"testing"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/ai/bert"
)

// TestModelMatchesReference checks the built-in model against embeddings
// made by the original model in sentence-transformers
// (tools/getmodel/reference.py): same token ids, and nearly the same
// vectors. The float32 copy, when present, must match much more closely.
func TestModelMatchesReference(t *testing.T) {
	b, err := os.ReadFile("model/ref.json")
	if err != nil {
		t.Skip("model/ref.json missing: run tools/getmodel/reference.py (see README)")
	}
	var ref struct {
		Cases []struct {
			Text      string    `json:"text"`
			IDs       []int32   `json:"ids"`
			Embedding []float64 `json:"embedding"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(b, &ref); err != nil {
		t.Fatal(err)
	}
	m8, _, err := Default()
	if err != nil {
		t.Fatal(err)
	}
	models := []struct {
		name string
		m    *bert.Model
		cos  float64
	}{{"int8", m8.(*bert.Model), 0.99}}
	if f32, err := os.ReadFile("model/minilm-f32.tatm"); err == nil {
		m, err := bert.Load(f32, m8.(*bert.Model).Tokenizer())
		if err != nil {
			t.Fatal(err)
		}
		models = append(models, struct {
			name string
			m    *bert.Model
			cos  float64
		}{"float32", m, 0.9999})
	} else {
		t.Log("model/minilm-f32.tatm missing: only the int8 model is checked")
	}
	for _, mm := range models {
		worst := 1.0
		for _, c := range ref.Cases {
			ids := mm.m.Tokenizer().Encode(c.Text, bert.MaxTokens)
			if len(ids) != len(c.IDs) {
				t.Fatalf("%q: token ids %v, want %v", c.Text, ids, c.IDs)
			}
			for i := range ids {
				if ids[i] != c.IDs[i] {
					t.Fatalf("%q: token ids %v, want %v", c.Text, ids, c.IDs)
				}
			}
			e := mm.m.Forward(ids)
			var d, n1, n2 float64
			for i := range e {
				d += float64(e[i]) * c.Embedding[i]
				n1 += float64(e[i]) * float64(e[i])
				n2 += c.Embedding[i] * c.Embedding[i]
			}
			cos := d / math.Sqrt(n1*n2)
			worst = min(worst, cos)
			if cos < mm.cos {
				t.Errorf("%s %q: cosine %.6f, want at least %.4f", mm.name, c.Text, cos, mm.cos)
			}
		}
		t.Logf("%s: worst cosine to the original model over %d sentences: %.6f", mm.name, len(ref.Cases), worst)
	}
}
