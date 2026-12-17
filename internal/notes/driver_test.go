//go:build !nodriver

package notes_test

import "testing"

func TestNotesGoSQLite(t *testing.T) {
	realDriver = "sqlite"
	defer func() { realDriver = "" }()
	TestNotesAndTags(t)
}
