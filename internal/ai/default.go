package ai

import (
	"database/sql"
	"errors"
	"sync"
)

// ErrNotBuilt means this tat was built without the model (plain tat).
var ErrNotBuilt = errors.New("this tat has no AI model: build tat-ai with -tags ai (see README)")

// loadModel is set by model_ai.go in tat-ai builds.
var loadModel func() (Embedder, string, error)

var (
	once     sync.Once
	model    Embedder
	modelID  string
	modelErr error
)

// Available reports whether this binary carries the model.
func Available() bool { return loadModel != nil }

// Default returns the built-in model, loading it on first use, and a
// name for it (model and source sha256).
func Default() (Embedder, string, error) {
	if loadModel == nil {
		return nil, "", ErrNotBuilt
	}
	once.Do(func() { model, modelID, modelErr = loadModel() })
	return model, modelID, modelErr
}

// Run analyses a case with the built-in model and records which model did
// it in the meta table.
func Run(db *sql.DB, opt Options) error {
	m, id, err := Default()
	if err != nil {
		return err
	}
	if err := Analyze(db, m, opt); err != nil {
		return err
	}
	_, err = db.Exec("INSERT OR REPLACE INTO meta(key, value) VALUES('ai_model', ?)", id)
	return err
}
