package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Converts the tiny test model from local files, as getmodel does with
// the real download, and checks that settings it cannot run are refused.
func TestConvertLocal(t *testing.T) {
	src := t.TempDir()
	write := func(name, s string) {
		p := filepath.Join(src, name)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(s), 0o644)
	}
	cfg := `{"model_type":"bert","hidden_act":"gelu","hidden_size":32,"num_hidden_layers":2,"num_attention_heads":4,
		"intermediate_size":64,"max_position_embeddings":64,"type_vocab_size":2,"vocab_size":51,"layer_norm_eps":1e-12}`
	write("config.json", cfg)
	write("tokenizer_config.json", `{"do_lower_case": true}`)
	write("1_Pooling/config.json", `{"pooling_mode_mean_tokens": true}`)
	write("modules.json", `[{"type":"sentence_transformers.models.Transformer"},{"type":"sentence_transformers.models.Pooling"},{"type":"sentence_transformers.models.Normalize"}]`)
	for _, f := range []string{"vocab.txt", "tiny.safetensors"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "internal", "ai", "bert", "testdata", f))
		if err != nil {
			t.Fatal(err)
		}
		name := f
		if f == "tiny.safetensors" {
			name = "model.safetensors"
		}
		os.WriteFile(filepath.Join(src, name), b, 0o644)
	}
	out := t.TempDir()
	if err := run("main", out, src); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"minilm.tatm", "minilm-f32.tatm", "vocab.txt"} {
		if st, err := os.Stat(filepath.Join(out, f)); err != nil || st.Size() == 0 {
			t.Fatalf("%s missing", f)
		}
	}
	// Settings tat cannot run are refused.
	for _, bad := range []struct{ file, body, want string }{
		{"config.json", strings.Replace(cfg, `"gelu"`, `"gelu_new"`, 1), "hidden_act"},
		{"tokenizer_config.json", `{"do_lower_case": false}`, "uncased"},
		{"1_Pooling/config.json", `{"pooling_mode_cls_token": true}`, "mean pooling"},
		{"modules.json", `[]`, "Normalize"},
	} {
		orig, _ := os.ReadFile(filepath.Join(src, bad.file))
		write(bad.file, bad.body)
		if err := run("main", t.TempDir(), src); err == nil || !strings.Contains(err.Error(), bad.want) {
			t.Errorf("%s: %v", bad.file, err)
		}
		write(bad.file, string(orig))
	}
}
