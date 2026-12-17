// Package diff compares two cases: what appears in the second capture that
// was not in the first (and what disappeared). Typical use: a baseline
// capture against today's, or before and after an incident.
package diff

import (
	"database/sql"
	"fmt"
	"sort"
	"strings"
)

// MaxItems caps each section.
const MaxItems = 1000

// Item is one difference.
type Item struct {
	Key    string `json:"key"`
	Detail string `json:"detail"`
	weight int64
}

// Section is one kind of difference.
type Section struct {
	Name  string `json:"name"`
	Title string `json:"title"`
	Total int    `json:"total"`
	Items []Item `json:"items"`
}

type set map[string]Item

func load(db *sql.DB, q string) (set, error) {
	rows, err := db.Query(q)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	s := set{}
	for rows.Next() {
		var k, d string
		var w int64
		if err := rows.Scan(&k, &d, &w); err != nil {
			return nil, err
		}
		if k != "" {
			s[k] = Item{Key: k, Detail: d, weight: w}
		}
	}
	return s, rows.Err()
}

// only lists items of x that are not in y, heaviest first.
func only(x, y set) []Item {
	var out []Item
	for k, it := range x {
		if _, ok := y[k]; !ok {
			out = append(out, it)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].weight != out[j].weight {
			return out[i].weight > out[j].weight
		}
		return out[i].Key < out[j].Key
	})
	return out
}

func human(n int64) string {
	switch {
	case n >= 1e9:
		return fmt.Sprintf("%.1f GB", float64(n)/1e9)
	case n >= 1e6:
		return fmt.Sprintf("%.1f MB", float64(n)/1e6)
	case n >= 1e3:
		return fmt.Sprintf("%.1f KB", float64(n)/1e3)
	}
	return fmt.Sprintf("%d B", n)
}

var queries = []struct {
	name, newTitle, goneTitle, sql string
}{
	{"hosts", "New hosts", "Hosts no longer seen",
		`SELECT ip, '', bytes_sent + bytes_recv FROM hosts`},
	{"services", "New services (answered server ports)", "Services no longer answering",
		`SELECT server || ' ' || sport || '/' || CASE proto WHEN 6 THEN 'tcp' WHEN 17 THEN 'udp' ELSE proto END,
		 COUNT(*) || ' flows', SUM(bytes_out + bytes_in) FROM flows WHERE proto IN (6, 17) AND pkts_in > 0 GROUP BY server, sport, proto`},
	{"dns", "New DNS names", "",
		`SELECT LOWER(qname), COUNT(*) || ' queries', COUNT(*) FROM dns WHERE qr = 0 GROUP BY LOWER(qname)`},
	{"sni", "New TLS server names", "",
		`SELECT LOWER(sni), COUNT(*) || ' handshakes', COUNT(*) FROM tls WHERE sni <> '' GROUP BY LOWER(sni)`},
	{"ja4", "New TLS client fingerprints (JA4)", "",
		`SELECT ja4, 'e.g. ' || MIN(client) || ' to ' || COALESCE(NULLIF(MIN(sni), ''), MIN(server)), COUNT(*) FROM tls WHERE ja4 <> '' GROUP BY ja4`},
	{"user_agents", "New HTTP user agents", "",
		`SELECT user_agent, 'e.g. ' || MIN(client), COUNT(*) FROM http WHERE user_agent <> '' GROUP BY user_agent`},
	{"http_hosts", "New HTTP hosts", "",
		`SELECT LOWER(host), COUNT(*) || ' requests', COUNT(*) FROM http WHERE host <> '' GROUP BY LOWER(host)`},
	{"findings", "New findings", "Findings that are gone",
		`SELECT rule || ' ' || host || CASE WHEN peer <> '' THEN ' -> ' || peer ELSE '' END, severity || ': ' || title,
		 CASE severity WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END FROM findings`},
}

// Compare returns the differences from a (baseline) to b.
func Compare(a, b *sql.DB) ([]Section, error) {
	var out []Section
	add := func(name, title string, items []Item) {
		s := Section{Name: name, Title: title, Total: len(items), Items: items}
		if len(s.Items) > MaxItems {
			s.Items = s.Items[:MaxItems]
		}
		if s.Items == nil {
			s.Items = []Item{}
		}
		out = append(out, s)
	}
	for _, q := range queries {
		sa, err := load(a, q.sql)
		if err != nil {
			return nil, fmt.Errorf("%s (first case): %w", q.name, err)
		}
		sb, err := load(b, q.sql)
		if err != nil {
			return nil, fmt.Errorf("%s (second case): %w", q.name, err)
		}
		n := only(sb, sa)
		if q.name == "hosts" {
			for i := range n {
				n[i].Detail = human(n[i].weight)
			}
		}
		add("new_"+q.name, q.newTitle, n)
		if q.goneTitle != "" {
			g := only(sa, sb)
			if q.name == "hosts" {
				for i := range g {
					g[i].Detail = human(g[i].weight) + " before"
				}
			}
			add("gone_"+q.name, q.goneTitle, g)
		}
	}
	// Hosts in both whose traffic changed tenfold (and is at least 1 MB on
	// the larger side).
	ha, err := load(a, `SELECT ip, '', bytes_sent + bytes_recv FROM hosts`)
	if err != nil {
		return nil, err
	}
	hb, err := load(b, `SELECT ip, '', bytes_sent + bytes_recv FROM hosts`)
	if err != nil {
		return nil, err
	}
	var vol []Item
	for k, x := range hb {
		y, ok := ha[k]
		if !ok {
			continue
		}
		hi, lo := max(x.weight, y.weight), min(x.weight, y.weight)
		if hi >= 1e6 && hi >= 10*max(lo, 1) {
			dir := "up"
			if x.weight < y.weight {
				dir = "down"
			}
			vol = append(vol, Item{Key: k, Detail: fmt.Sprintf("%s: %s -> %s", dir, human(y.weight), human(x.weight)), weight: hi})
		}
	}
	sort.Slice(vol, func(i, j int) bool {
		return vol[i].weight > vol[j].weight || (vol[i].weight == vol[j].weight && vol[i].Key < vol[j].Key)
	})
	add("volume", "Hosts whose traffic changed tenfold", vol)
	return out, nil
}

// Text renders sections for a terminal, at most n items each.
func Text(secs []Section, n int, clean func(string) string) string {
	var b strings.Builder
	for _, s := range secs {
		if s.Total == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n%s (%d)\n", strings.ToUpper(s.Title), s.Total)
		for i, it := range s.Items {
			if i == n {
				fmt.Fprintf(&b, "  ... %d more (--all or --json)\n", s.Total-n)
				break
			}
			if it.Detail != "" {
				fmt.Fprintf(&b, "  %-44s %s\n", clean(it.Key), clean(it.Detail))
			} else {
				fmt.Fprintf(&b, "  %s\n", clean(it.Key))
			}
		}
	}
	if b.Len() == 0 {
		return "\nNo differences.\n"
	}
	return b.String()
}
