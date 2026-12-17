// Package casefs manages case folders: one per capture, named by the
// first 16 hex digits of the pcap's sha256, holding case.db and case.json.
// The pcap is only ever opened read-only.
package casefs

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/detect"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/ingest"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store"
)

// Hooks run after the detections when a capture is read (tat-ai adds its
// analysis here).
var Hooks []func(*sql.DB) error

// Version is the tat version written into each case.
var Version = "0.1.0-dev"

// Info is case.json.
type Info struct {
	ID       string `json:"id"`
	PcapPath string `json:"pcap_path"`
	PcapName string `json:"pcap_name"`
	Size     int64  `json:"size"`
	MTime    int64  `json:"mtime_unix_ns"`
	SHA256   string `json:"sha256"`
	Created  string `json:"created_utc"`
	Version  string `json:"tat_version"`
	// Seen lists other paths where byte-identical copies were ingested.
	Seen []Seen `json:"seen,omitempty"`
}

// Seen is one file location known to hold this case's capture.
type Seen struct {
	Path  string `json:"path"`
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime_unix_ns"`
}

func (in Info) matches(abs string, size, mtime int64) bool {
	if in.PcapPath == abs && in.Size == size && in.MTime == mtime {
		return true
	}
	for _, s := range in.Seen {
		if s.Path == abs && s.Size == size && s.MTime == mtime {
			return true
		}
	}
	return false
}

func writeInfo(dir string, in Info) error {
	b, err := json.MarshalIndent(in, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, ".case.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "case.json"))
}

// Root returns $TAT_HOME/cases or ~/.tat/cases, creating it with 0700.
func Root() (string, error) {
	base := os.Getenv("TAT_HOME")
	if base == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		base = filepath.Join(home, ".tat")
	}
	root := filepath.Join(base, "cases")
	if err := os.MkdirAll(root, 0o700); err != nil {
		return "", err
	}
	return root, nil
}

// List returns all cases under root.
func List(root string) ([]Info, error) {
	ents, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var out []Info
	for _, e := range ents {
		if !e.IsDir() || strings.HasPrefix(e.Name(), ".") {
			continue
		}
		if in, err := readInfo(filepath.Join(root, e.Name())); err == nil {
			out = append(out, in)
		}
	}
	return out, nil
}

func readInfo(dir string) (Info, error) {
	var in Info
	b, err := os.ReadFile(filepath.Join(dir, "case.json"))
	if err != nil {
		return in, err
	}
	err = json.Unmarshal(b, &in)
	return in, err
}

// DBPath is the database inside a case folder.
func DBPath(dir string) string { return filepath.Join(dir, "case.db") }

// findByStat finds a case for the same path, size and mtime, including
// paths recorded for identical copies.
func findByStat(root, abs string, size, mtime int64) (string, bool) {
	cases, err := List(root)
	if err != nil {
		return "", false
	}
	for _, c := range cases {
		if c.matches(abs, size, mtime) {
			dir := filepath.Join(root, c.ID)
			if _, err := os.Stat(DBPath(dir)); err == nil {
				return dir, true
			}
		}
	}
	return "", false
}

// Resolve turns an argument into a case folder: a case folder path, a case
// ID or unique ID prefix, or a pcap path that was already ingested.
func Resolve(root, arg string) (string, error) {
	if st, err := os.Stat(arg); err == nil {
		if st.IsDir() {
			if _, err := os.Stat(DBPath(arg)); err == nil {
				return arg, nil
			}
			return "", fmt.Errorf("%s is not a case folder", arg)
		}
		abs, _ := filepath.Abs(arg)
		if dir, ok := findByStat(root, abs, st.Size(), st.ModTime().UnixNano()); ok {
			return dir, nil
		}
		return "", fmt.Errorf("%s has not been ingested yet (or changed since): run tat ingest", arg)
	}
	cases, err := List(root)
	if err != nil {
		return "", err
	}
	var hit []string
	for _, c := range cases {
		if strings.HasPrefix(c.ID, strings.ToLower(arg)) {
			hit = append(hit, c.ID)
		}
	}
	switch len(hit) {
	case 1:
		return filepath.Join(root, hit[0]), nil
	case 0:
		return "", fmt.Errorf("no case or file matches %q", arg)
	}
	return "", fmt.Errorf("%q matches %d cases, use more characters", arg, len(hit))
}

// Source returns the capture a case was made from, if that file is still
// there unchanged (same size and modification time): first the recorded
// path, then paths of identical copies.
func Source(dir string) (string, error) {
	in, err := readInfo(dir)
	if err != nil {
		return "", err
	}
	cands := []Seen{{Path: in.PcapPath, Size: in.Size, MTime: in.MTime}}
	cands = append(cands, in.Seen...)
	for _, c := range cands {
		if st, err := os.Stat(c.Path); err == nil && st.Size() == c.Size && st.ModTime().UnixNano() == c.MTime {
			return c.Path, nil
		}
	}
	return "", fmt.Errorf("the capture for case %s is no longer at %s (or has changed)", in.ID, in.PcapPath)
}

// countingReader counts bytes for progress reporting.
type countingReader struct {
	r io.Reader
	n atomic.Int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n.Add(int64(n))
	return n, err
}

// Result describes one Ingest call.
type Result struct {
	Dir    string
	Cached bool // an existing case was used
	Dedup  bool // the file was parsed, then matched an existing case by sha256
	Info   Info
	Stats  *ingest.Stats // nil when Cached without parsing
}

// Ingest parses pcapPath into a case under root. If the same file (path,
// size, mtime) was ingested before and force is false, the existing case
// is returned. progress, if set, is called about twice a second.
func Ingest(ctx context.Context, root, pcapPath string, force bool, progress func(read, total int64)) (*Result, error) {
	abs, err := filepath.Abs(pcapPath)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(abs) // read-only
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", pcapPath)
	}
	size, mtime := st.Size(), st.ModTime().UnixNano()
	if !force {
		if dir, ok := findByStat(root, abs, size, mtime); ok {
			in, _ := readInfo(dir)
			return &Result{Dir: dir, Cached: true, Info: in}, nil
		}
	}

	var rnd [6]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return nil, err
	}
	tmp := filepath.Join(root, ".tmp-"+hex.EncodeToString(rnd[:]))
	if err := os.Mkdir(tmp, 0o700); err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(tmp)
		}
	}()

	w, err := store.Create(DBPath(tmp))
	if err != nil {
		return nil, err
	}
	defer w.Close()
	w.AfterLoad = func(db *sql.DB) error {
		if err := detect.Run(db); err != nil {
			return err
		}
		for _, h := range Hooks {
			if err := h(db); err != nil {
				return err
			}
		}
		return nil
	}

	h := sha256.New()
	tee := io.TeeReader(f, h)
	cr := &countingReader{r: tee}

	stop := make(chan struct{})
	if progress != nil {
		go func() {
			t := time.NewTicker(500 * time.Millisecond)
			defer t.Stop()
			for {
				select {
				case <-stop:
					return
				case <-t.C:
					progress(cr.n.Load(), size)
				}
			}
		}()
	}
	started := time.Now().UTC()
	info := Info{PcapPath: abs, PcapName: filepath.Base(abs), Size: size, MTime: mtime,
		Created: started.Format(time.RFC3339), Version: Version}
	stats, err := ingest.Run(ctx, cr, w, ingest.Options{
		BeforeFinish: func(*ingest.Stats) {
			// Hash the whole file even if parsing stopped early.
			io.Copy(io.Discard, tee)
			info.SHA256 = hex.EncodeToString(h.Sum(nil))
			info.ID = info.SHA256[:16]
			for k, v := range map[string]string{
				"pcap_path": abs, "pcap_name": info.PcapName, "pcap_size": strconv.FormatInt(size, 10),
				"pcap_mtime": strconv.FormatInt(mtime, 10), "pcap_sha256": info.SHA256,
				"tat_version": Version, "ingest_started": info.Created,
			} {
				w.SetMeta(k, v)
			}
		},
	})
	close(stop)
	if err != nil {
		return nil, err
	}
	if progress != nil {
		progress(size, size)
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	os.Chmod(DBPath(tmp), 0o600)
	if err := writeInfo(tmp, info); err != nil {
		return nil, err
	}

	final := filepath.Join(root, info.ID)
	if _, err := os.Stat(final); err == nil {
		if !force {
			// Same content already ingested from another path: keep the
			// existing case, drop this one, and record this path so the
			// next run finds it without parsing.
			in, err := readInfo(final)
			if err != nil {
				return nil, err
			}
			if !in.matches(abs, size, mtime) {
				in.Seen = append(in.Seen, Seen{Path: abs, Size: size, MTime: mtime})
				if err := writeInfo(final, in); err != nil {
					return nil, err
				}
			}
			return &Result{Dir: final, Cached: true, Dedup: true, Info: in, Stats: stats}, nil
		}
		if err := os.RemoveAll(final); err != nil {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err := os.Rename(tmp, final); err != nil {
		return nil, err
	}
	ok = true
	return &Result{Dir: final, Info: info, Stats: stats}, nil
}
