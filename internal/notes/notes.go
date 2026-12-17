// Package notes adds analyst notes and tags to a case. Every change is
// also written to the audit log, so a case shows what changed and when.
package notes

import (
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store"
)

// Limits.
const (
	MaxBody = 4000
	MaxTags = 50 // per target
)

var tagRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,40}$`)

// Kinds of targets: flow:12, host:10.0.0.5, frame:7, finding:3, http:4,
// tls:2, case (the whole case).
var kinds = map[string]bool{"flow": true, "host": true, "frame": true, "finding": true, "http": true, "tls": true}

// Target checks and normalises a target string.
func Target(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "case" {
		return s, nil
	}
	k, v, ok := strings.Cut(s, ":")
	k = strings.ToLower(k)
	if !ok || !kinds[k] {
		return "", fmt.Errorf("target %q: use flow:N, host:IP, frame:N, finding:N, http:N, tls:N or case", s)
	}
	if k == "host" {
		a, err := netip.ParseAddr(v)
		if err != nil {
			return "", fmt.Errorf("target %q: %q is not an IP address", s, v)
		}
		return "host:" + a.Unmap().String(), nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 1 {
		return "", fmt.Errorf("target %q: %q is not a number", s, v)
	}
	return k + ":" + strconv.FormatInt(n, 10), nil
}

// Open opens a case database for writing notes.
func Open(path string) (*sql.DB, error) {
	db, err := sql.Open(store.DriverName, path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("PRAGMA busy_timeout=5000"); err != nil {
		db.Close()
		return nil, err
	}
	return db, nil
}

func audit(db *sql.DB, action, detail string) error {
	_, err := db.Exec("INSERT INTO audit_log(ts, action, detail) VALUES(?, ?, ?)", time.Now().UnixNano(), action, detail)
	return err
}

// Add writes a note and returns its ID.
func Add(db *sql.DB, target, body string) (int64, error) {
	t, err := Target(target)
	if err != nil {
		return 0, err
	}
	body = strings.TrimSpace(body)
	if body == "" {
		return 0, errors.New("empty note")
	}
	if !utf8.ValidString(body) || len(body) > MaxBody {
		return 0, fmt.Errorf("a note is at most %d bytes of text", MaxBody)
	}
	var id int64
	if err := db.QueryRow("INSERT INTO notes(ts, target, body) VALUES(?, ?, ?) RETURNING id", time.Now().UnixNano(), t, body).Scan(&id); err != nil {
		return 0, err
	}
	return id, audit(db, "note", fmt.Sprintf("added note %d on %s", id, t))
}

// Delete removes a note.
func Delete(db *sql.DB, id int64) error {
	var gone int64
	if err := db.QueryRow("DELETE FROM notes WHERE id = ? RETURNING id", id).Scan(&gone); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("no note %d", id)
		}
		return err
	}
	return audit(db, "note", fmt.Sprintf("deleted note %d", id))
}

// Tag adds (or with remove, removes) a tag.
func Tag(db *sql.DB, target, tag string, remove bool) error {
	t, err := Target(target)
	if err != nil {
		return err
	}
	if !tagRe.MatchString(tag) {
		return fmt.Errorf("tag %q: use 1 to 40 letters, digits, dots, dashes or underscores", tag)
	}
	if remove {
		var x string
		if err := db.QueryRow("DELETE FROM tags WHERE target = ? AND tag = ? RETURNING tag", t, tag).Scan(&x); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("%s has no tag %q", t, tag)
			}
			return err
		}
		return audit(db, "tag", "removed "+tag+" from "+t)
	}
	var n int64
	if err := db.QueryRow("SELECT COUNT(*) FROM tags WHERE target = ?", t).Scan(&n); err != nil {
		return err
	}
	if n >= MaxTags {
		return fmt.Errorf("%s already has %d tags", t, n)
	}
	if _, err := db.Exec("INSERT OR IGNORE INTO tags(target, tag) VALUES(?, ?)", t, tag); err != nil {
		return err
	}
	return audit(db, "tag", "added "+tag+" to "+t)
}

// Note is one note or tag.
type Note struct {
	ID     int64
	TS     int64
	Target string
	Body   string
	Tag    bool
}

// List returns notes and tags, optionally for one target.
func List(db *sql.DB, target string) ([]Note, error) {
	q := `SELECT id, ts, target, body, 0 FROM notes WHERE (? = '' OR target = ?)
		UNION ALL SELECT 0, 0, target, tag, 1 FROM tags WHERE (? = '' OR target = ?) ORDER BY 5, 2, 1, 3, 4`
	if target != "" {
		t, err := Target(target)
		if err != nil {
			return nil, err
		}
		target = t
	}
	rows, err := db.Query(q, target, target, target, target)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Note
	for rows.Next() {
		var n Note
		var tag int64
		if err := rows.Scan(&n.ID, &n.TS, &n.Target, &n.Body, &tag); err != nil {
			return nil, err
		}
		n.Tag = tag == 1
		out = append(out, n)
	}
	return out, rows.Err()
}
