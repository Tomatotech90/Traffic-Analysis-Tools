// Package sqlitetest provides a database/sql driver for tests that runs
// every statement in real SQLite through Python's sqlite3 module. It lets
// the full tat pipeline (ingest -> case.db -> queries) be tested where the
// Go SQLite module cannot be downloaded. It is slow and only for tests.
//
// Statements inside a transaction are buffered and replayed on COMMIT in
// one Python call; statements outside a transaction run immediately.
package sqlitetest

import (
	"bytes"
	"database/sql"
	"database/sql/driver"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
)

var (
	once   sync.Once
	regErr error
)

// Register installs the driver under name "sqlite-py" and returns that name.
// It fails if python3 is not installed.
func Register() (string, error) {
	once.Do(func() {
		py, err := exec.LookPath("python3")
		if err != nil {
			regErr = err
			return
		}
		_, file, _, _ := runtime.Caller(0)
		sql.Register("sqlite-py", &drv{py: py, bridge: filepath.Join(filepath.Dir(file), "sqlite_bridge.py")})
	})
	return "sqlite-py", regErr
}

type drv struct{ py, bridge string }

func (d *drv) Open(dsn string) (driver.Conn, error) { return &conn{d: d, db: dsn}, nil }

type conn struct {
	d   *drv
	db  string
	buf [][2]any
	tx  bool
}

func (c *conn) Prepare(q string) (driver.Stmt, error) { return &stmt{c: c, q: q}, nil }
func (c *conn) Close() error                          { return nil }
func (c *conn) Begin() (driver.Tx, error) {
	c.tx, c.buf = true, [][2]any{{"BEGIN", []any{}}}
	return tx{c}, nil
}

type tx struct{ c *conn }

func (t tx) Commit() error {
	t.c.buf = append(t.c.buf, [2]any{"COMMIT", []any{}})
	err := t.c.replay(t.c.buf)
	t.c.tx, t.c.buf = false, nil
	return err
}

func (t tx) Rollback() error {
	t.c.tx, t.c.buf = false, nil
	return nil
}

func (c *conn) replay(stmts [][2]any) error {
	f, err := os.CreateTemp("", "tat-sql-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err := json.NewEncoder(f).Encode(stmts); err != nil {
		f.Close()
		return err
	}
	f.Close()
	out, err := exec.Command(c.d.py, "-I", c.d.bridge, "replay", c.db, f.Name()).CombinedOutput()
	if err != nil {
		return fmt.Errorf("sqlite replay: %v: %s", err, out)
	}
	return nil
}

type stmt struct {
	c *conn
	q string
}

func (s *stmt) Close() error  { return nil }
func (s *stmt) NumInput() int { return -1 }

// vals passes arguments as JSON; byte slices (BLOBs) travel as
// {"$b": base64}.
func vals(args []driver.Value) []any {
	a := make([]any, len(args))
	for i, v := range args {
		if b, ok := v.([]byte); ok {
			a[i] = map[string]string{"$b": base64.StdEncoding.EncodeToString(b)}
			continue
		}
		a[i] = v
	}
	return a
}

func (s *stmt) Exec(args []driver.Value) (driver.Result, error) {
	st := [2]any{s.q, vals(args)}
	if s.c.tx {
		s.c.buf = append(s.c.buf, st)
		return driver.RowsAffected(1), nil
	}
	return driver.RowsAffected(1), s.c.replay([][2]any{st})
}

func (s *stmt) Query(args []driver.Value) (driver.Rows, error) {
	if s.c.tx {
		return nil, errors.New("sqlitetest: queries inside a transaction are not supported")
	}
	a, _ := json.Marshal(vals(args))
	out, err := exec.Command(s.c.d.py, "-I", s.c.d.bridge, "query", s.c.db, s.q, string(a)).Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return nil, errors.New(string(ee.Stderr))
		}
		return nil, err
	}
	var res struct {
		Cols []string `json:"cols"`
		Rows [][]any  `json:"rows"`
	}
	dec := json.NewDecoder(bytes.NewReader(out))
	dec.UseNumber()
	if err := dec.Decode(&res); err != nil {
		return nil, err
	}
	return &rows{cols: res.Cols, rows: res.Rows}, nil
}

type rows struct {
	cols []string
	rows [][]any
	i    int
}

func (r *rows) Columns() []string { return r.cols }
func (r *rows) Close() error      { return nil }
func (r *rows) Next(dest []driver.Value) error {
	if r.i >= len(r.rows) {
		return io.EOF
	}
	for j, v := range r.rows[r.i] {
		if n, ok := v.(json.Number); ok {
			if i, err := n.Int64(); err == nil {
				dest[j] = i
			} else {
				dest[j], _ = n.Float64()
			}
			continue
		}
		if m, ok := v.(map[string]any); ok {
			if s, ok := m["$b"].(string); ok {
				dest[j], _ = base64.StdEncoding.DecodeString(s)
				continue
			}
		}
		dest[j] = v
	}
	r.i++
	return nil
}
