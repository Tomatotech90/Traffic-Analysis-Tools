//go:build !nodriver

package detect_test

import "testing"

// The detections on the real Go SQLite driver (modernc.org/sqlite).
func TestDetectGoSQLite(t *testing.T) {
	realDriver = "sqlite"
	defer func() { realDriver = "" }()
	t.Run("threats", TestThreatScenario)
	t.Run("quiet", TestQuietCaptures)
}
