// Command getmodel downloads all-MiniLM-L6-v2 from Hugging Face once and
// converts it for tat-ai. Run it on a developer machine, from the repo root:
//
//	go run ./tools/getmodel
//
// It writes internal/ai/model/minilm.tatm (int8, compiled into tat-ai),
// internal/ai/model/vocab.txt, and minilm-f32.tatm (float32, only for the
// accuracy test; not compiled in). Machines that run tat-ai never download
// anything. It checks the model's own settings files so a changed model
// is refused instead of converted wrongly.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/ai/bert"
)

const repo = "sentence-transformers/all-MiniLM-L6-v2"

func main() {
	rev := flag.String("rev", "main", "model revision (a commit hash pins it)")
	out := flag.String("o", "internal/ai/model", "output folder")
	from := flag.String("from", "", "use files already downloaded in this folder instead of the network")
	flag.Parse()
	if err := run(*rev, *out, *from); err != nil {
		fmt.Fprintln(os.Stderr, "getmodel:", err)
		os.Exit(1)
	}
}

func fetch(rev, name, from string) ([]byte, error) {
	if from != "" {
		return os.ReadFile(filepath.Join(from, name))
	}
	url := "https://huggingface.co/" + repo + "/resolve/" + rev + "/" + name
	fmt.Fprintf(os.Stderr, "  downloading %s\n", url)
	c := &http.Client{Timeout: 10 * time.Minute}
	res, err := c.Get(url)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != 200 {
		return nil, fmt.Errorf("%s: %s", name, res.Status)
	}
	return io.ReadAll(io.LimitReader(res.Body, 1<<30))
}

func run(rev, out, from string) error {
	get := func(name string) ([]byte, error) {
		b, err := fetch(rev, name, from)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		return b, nil
	}
	var cfg struct {
		Hidden    int     `json:"hidden_size"`
		Layers    int     `json:"num_hidden_layers"`
		Heads     int     `json:"num_attention_heads"`
		Inter     int     `json:"intermediate_size"`
		MaxPos    int     `json:"max_position_embeddings"`
		TypeVocab int     `json:"type_vocab_size"`
		Vocab     int     `json:"vocab_size"`
		Eps       float64 `json:"layer_norm_eps"`
		Act       string  `json:"hidden_act"`
		Type      string  `json:"model_type"`
	}
	var tokCfg struct {
		Lower *bool `json:"do_lower_case"`
	}
	var pool struct {
		Mean bool `json:"pooling_mode_mean_tokens"`
		CLS  bool `json:"pooling_mode_cls_token"`
		Max  bool `json:"pooling_mode_max_tokens"`
	}
	var modules []struct {
		Type string `json:"type"`
	}
	for _, f := range []struct {
		name string
		dst  any
	}{{"config.json", &cfg}, {"tokenizer_config.json", &tokCfg}, {"1_Pooling/config.json", &pool}, {"modules.json", &modules}} {
		b, err := get(f.name)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, f.dst); err != nil {
			return fmt.Errorf("%s: %w", f.name, err)
		}
	}
	// tat's encoder implements exactly this: BERT, exact GELU, uncased
	// WordPiece, mean pooling, then L2 normalisation.
	switch {
	case cfg.Type != "bert":
		return fmt.Errorf("model_type %q, tat supports bert", cfg.Type)
	case cfg.Act != "gelu":
		return fmt.Errorf("hidden_act %q, tat supports gelu", cfg.Act)
	case tokCfg.Lower == nil || !*tokCfg.Lower:
		return errors.New("tokenizer is not lower-case (uncased); tat's tokenizer is uncased")
	case !pool.Mean || pool.CLS || pool.Max:
		return errors.New("pooling is not mean pooling")
	}
	norm := false
	for _, m := range modules {
		norm = norm || m.Type == "sentence_transformers.models.Normalize"
	}
	if !norm {
		return errors.New("model has no Normalize module")
	}
	vocab, err := get("vocab.txt")
	if err != nil {
		return err
	}
	tok, err := bert.NewTokenizer(bytes.NewReader(vocab))
	if err != nil {
		return err
	}
	if tok.Size() != cfg.Vocab {
		return fmt.Errorf("vocab.txt has %d tokens, config says %d", tok.Size(), cfg.Vocab)
	}
	st, err := get("model.safetensors")
	if err != nil {
		return err
	}
	sum := sha256.Sum256(st)
	src := hex.EncodeToString(sum[:])
	ts, err := bert.ReadSafetensors(st)
	if err != nil {
		return err
	}
	bc := bert.Config{Hidden: cfg.Hidden, Layers: cfg.Layers, Heads: cfg.Heads, Inter: cfg.Inter, MaxPos: cfg.MaxPos,
		TypeVocab: cfg.TypeVocab, Vocab: cfg.Vocab, Eps: cfg.Eps}
	if err := os.MkdirAll(out, 0o755); err != nil {
		return err
	}
	for _, f := range []struct {
		name  string
		quant bool
	}{{"minilm.tatm", true}, {"minilm-f32.tatm", false}} {
		var b bytes.Buffer
		if err := bert.WriteModel(&b, repo+"@"+rev, src, bc, ts, f.quant); err != nil {
			return err
		}
		// Load it back: the converted file must be complete and usable.
		if _, err := bert.Load(b.Bytes(), tok); err != nil {
			return fmt.Errorf("%s does not load: %w", f.name, err)
		}
		if err := os.WriteFile(filepath.Join(out, f.name), b.Bytes(), 0o644); err != nil {
			return err
		}
		fmt.Printf("%s  %.1f MB\n", filepath.Join(out, f.name), float64(b.Len())/1e6)
	}
	if err := os.WriteFile(filepath.Join(out, "vocab.txt"), vocab, 0o644); err != nil {
		return err
	}
	fmt.Printf("source model.safetensors sha256 %s\n", src)
	fmt.Println("next: python3 tools/getmodel/reference.py (writes the reference embeddings for the accuracy test)")
	return nil
}
