package casefs_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/casefs"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store/sqlitetest"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/testgen"
)

func TestSameContentTwoPaths(t *testing.T) {
	name, err := sqlitetest.Register()
	if err != nil {
		t.Skip("python3 not available")
	}
	store.DriverName = name
	root := t.TempDir()
	dir := t.TempDir()
	var b bytes.Buffer
	testgen.WritePcap(&b, 1, false, binary.LittleEndian, testgen.WebScenario())
	a, c := filepath.Join(dir, "a.pcap"), filepath.Join(dir, "copy.pcap")
	os.WriteFile(a, b.Bytes(), 0o644)
	os.WriteFile(c, b.Bytes(), 0o644)
	ctx := context.Background()

	r1, err := casefs.Ingest(ctx, root, a, false, nil)
	if err != nil || r1.Cached || r1.Stats == nil {
		t.Fatalf("first ingest: %+v %v", r1, err)
	}
	r2, err := casefs.Ingest(ctx, root, c, false, nil)
	if err != nil || !r2.Dedup || r2.Dir != r1.Dir {
		t.Fatalf("copy should dedup into the same case: %+v %v", r2, err)
	}
	r3, err := casefs.Ingest(ctx, root, c, false, nil)
	if err != nil || !r3.Cached || r3.Dedup || r3.Stats != nil {
		t.Fatalf("second run on the copy should hit the cache without parsing: %+v %v", r3, err)
	}
	if got, err := casefs.Resolve(root, c); err != nil || got != r1.Dir {
		t.Fatalf("resolve copy: %s %v", got, err)
	}
	cases, _ := casefs.List(root)
	if len(cases) != 1 || len(cases[0].Seen) != 1 || cases[0].Seen[0].Path != c {
		t.Fatalf("case.json seen list: %+v", cases)
	}
	// Re-running on the copy must not add duplicate entries.
	casefs.Ingest(ctx, root, c, true, nil)
	if os.Remove(a) != nil {
		t.Fatal("remove")
	}
	if got, err := casefs.Resolve(root, c); err != nil || got != r1.Dir {
		t.Fatalf("resolve after original deleted: %s %v", got, err)
	}
}
