//go:build ai

package ai

import (
	"bytes"
	_ "embed"
	"fmt"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/ai/bert"
)

// The model files come from go run ./tools/getmodel (see README). If this
// fails to build with "no matching files found", run that first.
//
//go:embed model/minilm.tatm
var modelFile []byte

//go:embed model/vocab.txt
var vocabFile []byte

func init() {
	loadModel = func() (Embedder, string, error) {
		tok, err := bert.NewTokenizer(bytes.NewReader(vocabFile))
		if err != nil {
			return nil, "", err
		}
		m, err := bert.Load(modelFile, tok)
		if err != nil {
			return nil, "", err
		}
		src := m.Source
		if len(src) > 12 {
			src = src[:12]
		}
		return m, fmt.Sprintf("%s int8 (weights sha256 %s)", m.Name, src), nil
	}
}
