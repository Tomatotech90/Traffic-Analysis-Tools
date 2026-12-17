//go:build !nodriver

package extract_test

import "testing"

func TestExtractGoSQLite(t *testing.T) {
	realDriver = "sqlite"
	defer func() { realDriver = "" }()
	t.Run("carve", TestCarve)
	t.Run("export", TestExportPackets)
}
