//go:build !nodriver

package store

// Pure-Go SQLite (no cgo). Build with -tags nodriver to compile without it.

import (
	"database/sql/driver"
	"fmt"

	"modernc.org/sqlite"
)

func init() {
	sqlite.MustRegisterDeterministicScalarFunction("regexp", 2,
		func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
			pat, ok1 := args[0].(string)
			if !ok1 {
				return nil, fmt.Errorf("regexp: pattern must be text")
			}
			val, ok := args[1].(string)
			if !ok {
				if b, isBytes := args[1].([]byte); isBytes {
					val = string(b)
				} else {
					return int64(0), nil // NULL or number: no match
				}
			}
			m, err := Regexp(pat, val)
			if err != nil {
				return nil, err
			}
			if m {
				return int64(1), nil
			}
			return int64(0), nil
		})
	sqlite.MustRegisterDeterministicScalarFunction("tat_cidr", 2,
		func(_ *sqlite.FunctionContext, args []driver.Value) (driver.Value, error) {
			ip, _ := args[0].(string)
			pfx, _ := args[1].(string)
			if CIDR(ip, pfx) {
				return int64(1), nil
			}
			return int64(0), nil
		})
}
