// Package view defines the tables tat can list (flows, hosts, dns,
// packets, ports), the filter fields for each, and runs a listing with a
// filter, time range, sort and limit.
package view

import (
	"database/sql"
	"fmt"
	"sort"
	"strings"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/query"
)

// Col is one output column. Kind drives text formatting.
type Col struct {
	Name string
	SQL  string
	Kind ColKind
}

// ColKind selects how a column is printed as text.
type ColKind int

const (
	CInt ColKind = iota
	CStr
	CTime
	CBytes
	CProto
	CFlags
	CDur
	CQType
	CRCode
	CBool
)

// View is a listable table.
type View struct {
	Name     string
	From     string
	Cols     []Col
	Prefixes []string // filter field prefixes allowed
	GroupBy  string
	TimeLo   string // overlap test: TimeHi >= from AND TimeLo <= to
	TimeHi   string
	Sorts    map[string]Sort // --sort name
	Default  string          // default sort name
	Tie      string          // tie breaker for stable order
	WS       func(r Row) string
	// FlowSQL selects the flow IDs behind the matching rows, for pcap
	// export ("" when rows are not tied to flows).
	FlowSQL string
}

// Sort is a sort key and its natural direction (largest first for sizes
// and counts, earliest first for time and frame numbers).
type Sort struct {
	SQL  string
	Desc bool
}

// Row is one result row by column name.
type Row map[string]any

// Options for Run.
type Options struct {
	Filter string
	Extra  []Cond // conditions from command flags, ANDed with Filter
	From   int64  // 0 = open
	To     int64  // 0 = open
	Sort   string
	Asc    bool
	Desc   bool
	Limit  int // 0 = no limit
	Offset int
	// Text, if set, matches rows whose text or number columns contain it
	// (case-insensitive substring; LIKE wildcards in Text are escaped).
	Text string
}

// Cond is a ready filter expression from a convenience flag.
type Cond string

// Result is the rows of one listing.
type Result struct {
	View  *View
	Cols  []Col
	Rows  []Row
	Total int64
}

// Fields lists filter fields for the given prefixes, sorted.
func Fields(prefixes ...string) []string {
	var out []string
	for k := range AllFields {
		for _, p := range prefixes {
			if strings.HasPrefix(k, p+".") {
				out = append(out, k)
			}
		}
	}
	sort.Strings(out)
	return out
}

func (v *View) fields() map[string]query.Field {
	m := map[string]query.Field{}
	for k, f := range AllFields {
		for _, p := range v.Prefixes {
			if strings.HasPrefix(k, p+".") {
				m[k] = f
			}
		}
	}
	return m
}

// Compile checks a filter against this view without running it.
func (v *View) Compile(filter string) (*query.Compiled, error) {
	return query.Compile(filter, v.fields())
}

// Where builds the WHERE clause (with a leading space, or empty) for the
// filter, conditions, text search and time range in o.
func (v *View) Where(o Options) (string, []any, error) {
	var where []string
	var args []any
	exprs := []string{}
	if strings.TrimSpace(o.Filter) != "" {
		exprs = append(exprs, o.Filter)
	}
	for _, c := range o.Extra {
		exprs = append(exprs, string(c))
	}
	for _, e := range exprs {
		c, err := v.Compile(e)
		if err != nil {
			return "", nil, err
		}
		where = append(where, c.Where)
		args = append(args, c.Args...)
	}
	if t := strings.TrimSpace(o.Text); t != "" {
		pat := "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(t) + "%"
		var ors []string
		for _, c := range v.Cols {
			if c.Kind == CStr || c.Kind == CInt {
				if v.GroupBy != "" && strings.Contains(c.SQL, "(") {
					continue // aggregates cannot be searched in WHERE
				}
				ors = append(ors, "CAST("+c.SQL+" AS TEXT) LIKE ? ESCAPE '\\'")
				args = append(args, pat)
			}
		}
		if len(ors) > 0 {
			where = append(where, "("+strings.Join(ors, " OR ")+")")
		}
	}
	if o.From != 0 {
		where = append(where, v.TimeHi+" >= ?")
		args = append(args, o.From)
	}
	if o.To != 0 {
		where = append(where, v.TimeLo+" <= ?")
		args = append(args, o.To)
	}
	if len(where) == 0 {
		return "", args, nil
	}
	return " WHERE " + strings.Join(where, " AND "), args, nil
}

// Run executes the listing.
func (v *View) Run(db *sql.DB, o Options) (*Result, error) {
	w, args, err := v.Where(o)
	if err != nil {
		return nil, err
	}
	g := ""
	if v.GroupBy != "" {
		g = " GROUP BY " + v.GroupBy
	}

	var total int64
	countQ := "SELECT COUNT(*) FROM " + v.From + w
	if g != "" {
		countQ = "SELECT COUNT(*) FROM (SELECT 1 FROM " + v.From + w + g + ")"
	}
	if err := db.QueryRow(countQ, args...).Scan(&total); err != nil {
		return nil, fmt.Errorf("count: %w", err)
	}

	sortName := o.Sort
	if sortName == "" {
		sortName = v.Default
	}
	srt, ok := v.Sorts[sortName]
	if !ok {
		// Any output column can be a sort key too (the dashboard sorts by
		// clicking a column header).
		for _, c := range v.Cols {
			if c.Name == sortName {
				srt, ok = Sort{SQL: c.SQL, Desc: false}, true
			}
		}
	}
	if !ok {
		var names []string
		for k := range v.Sorts {
			names = append(names, k)
		}
		sort.Strings(names)
		return nil, fmt.Errorf("--sort %q: choose one of %s", sortName, strings.Join(names, ", "))
	}
	desc := srt.Desc
	if o.Asc {
		desc = false
	}
	if o.Desc {
		desc = true
	}
	dir := " ASC"
	if desc {
		dir = " DESC"
	}

	var sel []string
	for _, c := range v.Cols {
		sel = append(sel, c.SQL)
	}
	q := "SELECT " + strings.Join(sel, ", ") + " FROM " + v.From + w + g + " ORDER BY " + srt.SQL + dir + ", " + v.Tie
	if o.Limit > 0 {
		q += " LIMIT ? OFFSET ?"
		args = append(args, o.Limit, o.Offset)
	}
	rows, err := db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	res := &Result{View: v, Cols: v.Cols, Total: total}
	for rows.Next() {
		vals := make([]any, len(v.Cols))
		ptrs := make([]any, len(v.Cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return nil, err
		}
		r := Row{}
		for i, c := range v.Cols {
			if b, ok := vals[i].([]byte); ok {
				vals[i] = string(b)
			}
			r[c.Name] = vals[i]
		}
		res.Rows = append(res.Rows, r)
	}
	return res, rows.Err()
}

// Int reads an integer column (nil gives 0).
func (r Row) Int(k string) int64 {
	switch v := r[k].(type) {
	case int64:
		return v
	case int:
		return int64(v)
	case float64:
		return int64(v)
	}
	return 0
}

// Str reads a text column.
func (r Row) Str(k string) string {
	if s, ok := r[k].(string); ok {
		return s
	}
	if r[k] == nil {
		return ""
	}
	return fmt.Sprint(r[k])
}
