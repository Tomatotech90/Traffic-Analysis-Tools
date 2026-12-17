//go:build !nodriver

package view_test

import "testing"

// Same known answers through the real Go SQLite driver, which also checks
// the Go REGEXP and tat_cidr functions registered in store/driver.go.
func TestViewsGoSQLite(t *testing.T) { checkViews(t, buildCase(t, "sqlite")) }
