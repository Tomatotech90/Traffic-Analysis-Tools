//go:build !nodriver

package store_test

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/ingest"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/testgen"
)

// Runs the same known-answer scenario through the real Go SQLite driver
// (modernc.org/sqlite). Only built when the module is available.
func TestScenarioGoSQLite(t *testing.T) { scenario(t, "sqlite") }

// BenchmarkStoreGoSQLite measures full ingest into SQLite on disk:
// go test ./internal/store -run '^$' -bench GoSQLite -benchtime 3x
func BenchmarkStoreGoSQLite(b *testing.B) {
	data := testgen.BenchCapture(20000)
	b.SetBytes(int64(len(data)))
	for i := 0; i < b.N; i++ {
		w, err := store.Create(filepath.Join(b.TempDir(), "case.db"))
		if err != nil {
			b.Fatal(err)
		}
		if _, err := ingest.Run(context.Background(), bytes.NewReader(data), w, ingest.Options{}); err != nil {
			b.Fatal(err)
		}
		w.Close()
	}
}
