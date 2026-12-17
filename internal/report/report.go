// Package report builds the analysis data for one case and renders it as
// a single self-contained HTML file. The same page assets are used by the
// live dashboard (tat gui); in a report the data is embedded as JSON.
package report

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"strings"
	"time"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/view"
)

//go:embed assets/page.html
var pageHTML string

//go:embed assets/app.css
var appCSS string

//go:embed assets/app.js
var appJS string

// Limits caps how much goes into a report so the file stays small. The
// live dashboard has no caps.
type Limits struct {
	Flows    int // top flows by bytes
	Hosts    int
	DNS      int
	Ports    int
	Packets  int // include every packet row only if the capture has at most this many
	MapHosts int // hosts drawn on the map; the rest are grouped by subnet
	MapEdges int // host pairs drawn on the map
	HTTP     int
	TLS      int
	Findings int
	AI       int
}

// DefaultLimits keeps a report around a few MB at most.
var DefaultLimits = Limits{Flows: 5000, Hosts: 5000, DNS: 10000, Ports: 2000, Packets: 20000, MapHosts: 150, MapEdges: 600,
	HTTP: 10000, TLS: 10000, Findings: 5000, AI: 12000}

// Table is one tab's rows in column order. Time columns are unix
// microseconds; durations stay in nanoseconds (they are small).
type Table struct {
	Cols  []string `json:"cols"`
	Rows  [][]any  `json:"rows"`
	Total int64    `json:"total"` // rows in the case; more than len(Rows) when capped
}

// Timeline is packets and bytes per time bucket. Times are microseconds:
// nanosecond timestamps (about 1.8e18) do not fit exactly in a JavaScript
// number, microseconds (about 1.8e15) do.
type Timeline struct {
	Start  int64   `json:"start"`  // unix microseconds
	Bucket int64   `json:"bucket"` // microseconds per bucket
	Pkts   []int64 `json:"pkts"`
	Bytes  []int64 `json:"bytes"`
}

// Data is everything the page shows.
type Data struct {
	Mode      string            `json:"mode"` // "report" or "live"
	Generated string            `json:"generated"`
	Version   string            `json:"version"`
	Summary   *store.Summary    `json:"summary"`
	Timeline  Timeline          `json:"timeline"`
	Tables    map[string]*Table `json:"tables"`
	Graph     *Graph            `json:"graph"`
	// Help explains every column of every tab (tooltips).
	Help map[string]map[string]string `json:"help"`
	// Flagged maps addresses named in high or medium findings to the
	// worst severity, so tables and the map can mark them.
	Flagged map[string]string `json:"flagged"`
	Notes   []Note            `json:"notes"`
	// AI is set when the case was analysed by tat-ai.
	AI *AIInfo `json:"ai"`
}

// AIInfo describes tat-ai's results for the page.
type AIInfo struct {
	Model   string     `json:"model"`
	Search  bool       `json:"search"` // the server can search by meaning (live dashboard of tat-ai)
	Unusual []AIUnseen `json:"unusual"`
}

// AIUnseen is one unusual item for the overview.
type AIUnseen struct {
	Kind   string  `json:"kind"`
	Text   string  `json:"text"`
	Count  int64   `json:"count"`
	Score  float64 `json:"score"`
	Tab    string  `json:"tab"`
	Filter string  `json:"filter"`
}

func aiInfo(db *sql.DB) (*AIInfo, error) {
	var model string
	db.QueryRow("SELECT value FROM meta WHERE key = 'ai_model'").Scan(&model)
	if model == "" {
		return nil, nil
	}
	info := &AIInfo{Model: model, Unusual: []AIUnseen{}}
	rows, err := db.Query(`SELECT kind, text, count, score, tab, filter FROM ai_items WHERE unusual = 1 ORDER BY score DESC, id LIMIT 12`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var u AIUnseen
		if err := rows.Scan(&u.Kind, &u.Text, &u.Count, &u.Score, &u.Tab, &u.Filter); err != nil {
			return nil, err
		}
		info.Unusual = append(info.Unusual, u)
	}
	return info, rows.Err()
}

// Note is an analyst note or tag on something in the case.
type Note struct {
	ID     int64  `json:"id"`
	TS     int64  `json:"ts"` // microseconds
	Target string `json:"target"`
	Body   string `json:"body"`
	Tag    bool   `json:"tag"`
}

// Views are the tabs with tables, in page order.
var Views = []*view.View{view.Findings, view.Hosts, view.Flows, view.Ports, view.DNS, view.HTTP, view.TLS, view.Packets}

func (d *Data) extras(db *sql.DB) error {
	d.Help = map[string]map[string]string{}
	for _, v := range Views {
		d.Help[v.Name] = view.ColumnHelp(v)
	}
	d.Flagged = map[string]string{}
	rows, err := db.Query(`SELECT host, peer, severity FROM findings WHERE severity IN ('high', 'medium') ORDER BY id`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var h, p, sev string
		if err := rows.Scan(&h, &p, &sev); err != nil {
			rows.Close()
			return err
		}
		for _, ip := range []string{h, p} {
			if ip != "" && d.Flagged[ip] != "high" {
				d.Flagged[ip] = sev
			}
		}
	}
	rows.Close()
	if d.Notes, err = LoadNotes(db); err != nil {
		return err
	}
	if d.AI, err = aiInfo(db); err != nil {
		return err
	}
	if d.AI != nil {
		d.Help["ai"] = view.ColumnHelp(view.AI)
	}
	return nil
}

// LoadNotes reads notes and tags, oldest first.
func LoadNotes(db *sql.DB) ([]Note, error) {
	out := []Note{}
	rows, err := db.Query(`SELECT id, ts / 1000, target, body, 0 FROM notes UNION ALL SELECT 0, 0, target, tag, 1 FROM tags ORDER BY 5, 2, 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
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

// Collect reads a case into Data.
func Collect(r *store.Reader, lim Limits, version string) (*Data, error) {
	s, err := r.Summary(10)
	if err != nil {
		return nil, err
	}
	d := &Data{Mode: "report", Generated: time.Now().UTC().Format(time.RFC3339), Version: version,
		Summary: s, Tables: map[string]*Table{}}
	if d.Timeline, err = timeline(r.DB, 240); err != nil {
		return nil, err
	}
	if d.Graph, err = BuildGraph(r.DB, lim.MapHosts, lim.MapEdges); err != nil {
		return nil, err
	}
	for _, t := range []struct {
		v   *view.View
		max int
	}{{view.Hosts, lim.Hosts}, {view.Flows, lim.Flows}, {view.Ports, lim.Ports}, {view.DNS, lim.DNS},
		{view.HTTP, lim.HTTP}, {view.TLS, lim.TLS}, {view.Findings, lim.Findings}, {view.AI, lim.AI}} {
		tb, err := table(r.DB, t.v, t.max)
		if err != nil {
			return nil, err
		}
		d.Tables[t.v.Name] = tb
	}
	var npk int64
	if err := r.DB.QueryRow("SELECT COUNT(*) FROM packets").Scan(&npk); err != nil {
		return nil, err
	}
	if npk <= int64(lim.Packets) {
		tb, err := table(r.DB, view.Packets, 0)
		if err != nil {
			return nil, err
		}
		d.Tables["packets"] = tb
	} else {
		d.Tables["packets"] = &Table{Cols: colNames(view.Packets), Rows: [][]any{}, Total: npk}
	}
	return d, d.extras(r.DB)
}

func colNames(v *view.View) []string {
	var c []string
	for _, col := range v.Cols {
		c = append(c, col.Name)
	}
	return append(c, "ws")
}

func table(db *sql.DB, v *view.View, limit int) (*Table, error) {
	res, err := v.Run(db, view.Options{Limit: limit})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", v.Name, err)
	}
	return TableOf(res), nil
}

// TableOf turns a listing into page rows: columns in order, time columns
// in microseconds, and the Wireshark filter last.
func TableOf(res *view.Result) *Table {
	v := res.View
	t := &Table{Cols: colNames(v), Rows: make([][]any, 0, len(res.Rows)), Total: res.Total}
	for _, row := range res.Rows {
		out := make([]any, 0, len(v.Cols)+1)
		for _, c := range v.Cols {
			val := row[c.Name]
			if n, ok := val.(int64); ok && c.Kind == view.CTime {
				val = n / 1000
			}
			out = append(out, val)
		}
		t.Rows = append(t.Rows, append(out, v.WS(row)))
	}
	return t
}

// CollectLive is the dashboard's starting data: everything except table
// rows, which the page asks the server for.
func CollectLive(r *store.Reader, lim Limits, version string) (*Data, error) {
	s, err := r.Summary(10)
	if err != nil {
		return nil, err
	}
	d := &Data{Mode: "live", Generated: time.Now().UTC().Format(time.RFC3339), Version: version,
		Summary: s, Tables: map[string]*Table{}}
	if d.Timeline, err = timeline(r.DB, 240); err != nil {
		return nil, err
	}
	if d.Graph, err = BuildGraph(r.DB, lim.MapHosts, lim.MapEdges); err != nil {
		return nil, err
	}
	for _, v := range append(Views, view.AI) {
		res, err := v.Run(r.DB, view.Options{Limit: 1})
		if err != nil {
			return nil, err
		}
		d.Tables[v.Name] = &Table{Cols: colNames(v), Rows: [][]any{}, Total: res.Total}
	}
	return d, d.extras(r.DB)
}

// timeline splits the capture into at most n buckets. All arithmetic is
// in whole microseconds so the page can map buckets back to times exactly.
func timeline(db *sql.DB, n int64) (Timeline, error) {
	var first, last sql.NullInt64
	if err := db.QueryRow("SELECT MIN(ts) / 1000, MAX(ts) / 1000 FROM packets WHERE ts > 0").Scan(&first, &last); err != nil {
		return Timeline{}, err
	}
	if !first.Valid {
		return Timeline{Pkts: []int64{}, Bytes: []int64{}}, nil
	}
	span := last.Int64 - first.Int64 // microseconds
	bucket := span/n + 1
	if bucket < 1000 {
		bucket = 1000 // 1 ms minimum
	}
	nb := span/bucket + 1
	tl := Timeline{Start: first.Int64, Bucket: bucket, Pkts: make([]int64, nb), Bytes: make([]int64, nb)}
	rows, err := db.Query("SELECT (ts / 1000 - ?) / ?, COUNT(*), SUM(origlen) FROM packets WHERE ts > 0 GROUP BY 1",
		first.Int64, bucket)
	if err != nil {
		return tl, err
	}
	defer rows.Close()
	for rows.Next() {
		var b, c, by int64
		if err := rows.Scan(&b, &c, &by); err != nil {
			return tl, err
		}
		if b >= 0 && b < nb {
			tl.Pkts[b], tl.Bytes[b] = c, by
		}
	}
	return tl, rows.Err()
}

// CSS is the shared style sheet.
func CSS() string { return appCSS }

// CSPHash returns a CSP source for an inline block.
func CSPHash(s string) string { return hash(s) }

// hash returns a CSP source for an inline block.
func hash(s string) string {
	h := sha256.Sum256([]byte(s))
	return "'sha256-" + base64.StdEncoding.EncodeToString(h[:]) + "'"
}

// Page renders the HTML shell. data may be nil (live mode loads it).
func Page(title string, data *Data) ([]byte, error) {
	dataJSON := []byte("null")
	if data != nil {
		var err error
		// encoding/json escapes <, > and & as \u003c etc., so captured text
		// cannot close the script element it sits in.
		if dataJSON, err = json.Marshal(data); err != nil {
			return nil, err
		}
	}
	csp := "default-src 'none'; img-src data:; connect-src 'self'; style-src " + hash(appCSS) +
		"; script-src " + hash(appJS) + "; base-uri 'none'; form-action 'none'"
	r := strings.NewReplacer(
		"{{CSP}}", csp,
		"{{TITLE}}", html.EscapeString(title),
		"{{CSS}}", appCSS,
		"{{JS}}", appJS,
		"{{DATA}}", string(dataJSON),
	)
	var b bytes.Buffer
	r.WriteString(&b, pageHTML)
	return b.Bytes(), nil
}
