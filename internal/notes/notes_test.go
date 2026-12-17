package notes_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/ingest"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/notes"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store/sqlitetest"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/testgen"
)

var realDriver string

func TestNotesAndTags(t *testing.T) {
	if realDriver != "" {
		store.DriverName = realDriver
	} else {
		name, err := sqlitetest.Register()
		if err != nil {
			t.Skip("python3 not available")
		}
		store.DriverName = name
	}
	var buf bytes.Buffer
	testgen.WritePcap(&buf, 1, false, binary.LittleEndian, testgen.WebScenario())
	path := filepath.Join(t.TempDir(), "case.db")
	w, _ := store.Create(path)
	if _, err := ingest.Run(context.Background(), &buf, w, ingest.Options{}); err != nil {
		t.Fatal(err)
	}
	w.Close()
	db, err := notes.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	id, err := notes.Add(db, "flow:2", "web session, looks normal <b>")
	if err != nil || id != 1 {
		t.Fatal(id, err)
	}
	if _, err := notes.Add(db, "host:::ffff:10.0.0.5", "client"); err != nil {
		t.Fatal(err)
	}
	if err := notes.Tag(db, "host:10.0.0.5", "victim", false); err != nil {
		t.Fatal(err)
	}
	if err := notes.Tag(db, "host:10.0.0.5", "victim", false); err != nil {
		t.Fatal("duplicate tag should be a no-op:", err)
	}
	all, _ := notes.List(db, "")
	if len(all) != 3 || all[1].Target != "host:10.0.0.5" || !all[2].Tag || all[0].Body != "web session, looks normal <b>" {
		t.Fatalf("%+v", all)
	}
	one, _ := notes.List(db, "host:10.0.0.5")
	if len(one) != 2 {
		t.Fatalf("%+v", one)
	}
	for _, bad := range []string{"flow:x", "flow:0", "host:999.1.1.1", "user:1", "", "flow"} {
		if _, err := notes.Add(db, bad, "x"); err == nil {
			t.Errorf("target %q accepted", bad)
		}
	}
	if _, err := notes.Add(db, "flow:1", strings.Repeat("a", notes.MaxBody+1)); err == nil {
		t.Fatal("long note accepted")
	}
	if err := notes.Tag(db, "flow:1", "bad tag!", false); err == nil {
		t.Fatal("bad tag accepted")
	}
	if err := notes.Delete(db, 1); err != nil {
		t.Fatal(err)
	}
	if err := notes.Delete(db, 1); err == nil {
		t.Fatal("double delete")
	}
	if err := notes.Tag(db, "host:10.0.0.5", "victim", true); err != nil {
		t.Fatal(err)
	}
	var audits int64
	db.QueryRow("SELECT COUNT(*) FROM audit_log WHERE action IN ('note', 'tag')").Scan(&audits)
	if audits != 6 { // two notes, two tag calls, one delete, one untag
		t.Fatalf("audit rows %d", audits)
	}
}
