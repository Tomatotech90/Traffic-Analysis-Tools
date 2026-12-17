//go:build pybridge

package main

// Development-only build (-tags "nodriver pybridge"): uses the Python
// SQLite bridge from the tests instead of the Go SQLite module.

import (
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store/sqlitetest"
)

func init() {
	if name, err := sqlitetest.Register(); err == nil {
		store.DriverName = name
	}
}
