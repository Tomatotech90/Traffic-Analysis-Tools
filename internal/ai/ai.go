// Package ai is tat-ai's analysis layer. It embeds the distinct DNS names,
// HTTP requests, user agents and TLS server names of a case with a small
// sentence-embedding model, then:
//
//   - scores how unusual each item is next to the others of its kind (the
//     mean similarity to its nearest neighbours; low similarity = unusual),
//   - groups items with similar meaning,
//   - answers searches by meaning ("login pages", "software updates").
//
// Everything runs offline. Results are stored in the ai_items table with
// the tab and filter that show the traffic behind each item, so every
// result can be checked by hand.
package ai

import (
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Embedder turns texts into L2-normalised vectors.
type Embedder interface {
	EmbedAll(texts []string, progress func(done int)) [][]float32
	Embed(text string) []float32
	Dim() int
}

// Tuning. Changing one changes results, nothing else.
var (
	MaxPerKind   = 3000 // items embedded per kind: the most and least frequent halves
	Neighbours   = 5    // k for the unusual score
	MinItems     = 8    // fewer items of a kind: no unusual score (nothing to compare with)
	UnusualShare = 0.10 // unusual = the most unusual 10% of a kind ...
	UnusualGap   = 0.10 // ... that are also this much less similar to their neighbours than the median item
	MaxUnusual   = 25   // per kind
	GroupCos     = 0.80 // similarity to join a group
	SearchMin    = 0.25 // lowest similarity a search returns
)

// Kinds of items, in display order.
var Kinds = []struct{ ID, Title string }{
	{"dns", "DNS names"}, {"http", "HTTP requests"}, {"ua", "User agents"}, {"sni", "TLS server names"},
}

// Item is one row of ai_items.
type Item struct {
	ID      int64   `json:"id"`
	Kind    string  `json:"kind"`
	Text    string  `json:"text"`
	Count   int64   `json:"count"`
	First   int64   `json:"first"`
	Score   float64 `json:"score"`
	Unusual bool    `json:"unusual"`
	Group   int64   `json:"group"`
	GSize   int64   `json:"group_size"`
	Tab     string  `json:"tab"`
	Filter  string  `json:"filter"`
	Sim     float64 `json:"similarity,omitempty"` // search results only
	vec     []float32
}

// Options for Run.
type Options struct {
	Log func(format string, args ...any) // progress lines; may be nil
}

func (o Options) logf(f string, a ...any) {
	if o.Log != nil {
		o.Log(f, a...)
	}
}

type raw struct {
	text, tab, filter string
	count, first      int64
}

var q = strconv.Quote

func collect(db *sql.DB, kind string) ([]raw, error) {
	var query string
	switch kind {
	case "dns":
		query = `SELECT LOWER(qname), COUNT(*), MIN(ts) FROM dns WHERE qr = 0 AND qname <> ''
			AND LOWER(qname) NOT LIKE '%.arpa' AND LOWER(qname) NOT LIKE '%.local' GROUP BY LOWER(qname)`
	case "http":
		// method, host and path (query values are left out so one page is one item)
		query = `SELECT method || ' ' || host || CASE WHEN INSTR(uri, '?') > 0 THEN SUBSTR(uri, 1, INSTR(uri, '?') - 1) ELSE uri END,
			COUNT(*), MIN(ts) FROM http WHERE method <> '' GROUP BY 1`
	case "ua":
		query = `SELECT user_agent, COUNT(*), MIN(ts) FROM http WHERE user_agent <> '' GROUP BY user_agent`
	case "sni":
		query = `SELECT LOWER(sni), COUNT(*), MIN(ts) FROM tls WHERE sni <> '' GROUP BY LOWER(sni)`
	default:
		return nil, fmt.Errorf("unknown kind %s", kind)
	}
	rows, err := db.Query(query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []raw
	for rows.Next() {
		var r raw
		if err := rows.Scan(&r.text, &r.count, &r.first); err != nil {
			return nil, err
		}
		r.tab, r.filter = evidence(kind, r.text)
		out = append(out, r)
	}
	return out, rows.Err()
}

// evidence is the tab and filter that list the rows behind an item.
func evidence(kind, text string) (string, string) {
	switch kind {
	case "dns":
		return "dns", "dns.qname == " + q(text)
	case "ua":
		return "http", "http.user_agent == " + q(text)
	case "sni":
		return "tls", "tls.sni == " + q(text)
	}
	method, rest, _ := strings.Cut(text, " ")
	host, path := rest, "/"
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		host, path = rest[:i], rest[i:]
	}
	return "http", "http.method == " + q(method) + " and http.host == " + q(host) +
		" and http.uri ~ " + q("^"+regexp.QuoteMeta(path)+`(\?|$)`)
}

// pick keeps at most n items: half the most frequent (what is normal here)
// and half the least frequent (where the odd ones are).
func pick(items []raw, n int) []raw {
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].count != items[j].count {
			return items[i].count > items[j].count
		}
		return items[i].text < items[j].text
	})
	if len(items) <= n {
		return items
	}
	return append(items[:n/2:n/2], items[len(items)-(n-n/2):]...)
}

func dot(a, b []float32) float64 {
	var s float32
	b = b[:len(a)]
	for i := range a {
		s += a[i] * b[i]
	}
	return float64(s)
}

// knnScore returns, per item, 1 minus the mean similarity to its k nearest
// other items.
func knnScore(vecs [][]float32, k int) []float64 {
	n := len(vecs)
	out := make([]float64, n)
	var wg sync.WaitGroup
	work := make(chan int)
	for w := 0; w < runtime.NumCPU(); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			top := make([]float64, 0, k+1)
			for i := range work {
				top = top[:0]
				for j := 0; j < n; j++ {
					if j == i {
						continue
					}
					s := dot(vecs[i], vecs[j])
					if len(top) < k {
						top = append(top, s)
						sort.Float64s(top)
					} else if s > top[0] {
						top[0] = s
						sort.Float64s(top)
					}
				}
				var sum float64
				for _, s := range top {
					sum += s
				}
				out[i] = 1 - sum/float64(len(top))
			}
		}()
	}
	for i := 0; i < n; i++ {
		work <- i
	}
	close(work)
	wg.Wait()
	return out
}

// group assigns each item (taken most frequent first) to the first group
// whose leader is similar enough, or starts a new group.
func group(vecs [][]float32, order []int) []int {
	g := make([]int, len(vecs))
	var leaders []int
	for _, i := range order {
		best, bestS := -1, GroupCos
		for gi, l := range leaders {
			if s := dot(vecs[i], vecs[l]); s >= bestS {
				best, bestS = gi, s
			}
		}
		if best < 0 {
			leaders = append(leaders, i)
			best = len(leaders) - 1
		}
		g[i] = best
	}
	return g
}

// packVec stores a vector as a float32 scale and int8 values.
func packVec(v []float32) []byte {
	var m float32
	for _, x := range v {
		m = max(m, float32(math.Abs(float64(x))))
	}
	s := m / 127
	b := make([]byte, 4+len(v))
	binary.LittleEndian.PutUint32(b, math.Float32bits(s))
	for i, x := range v {
		var y float64
		if s > 0 {
			y = math.Round(float64(x / s))
		}
		b[4+i] = byte(int8(max(-127, min(127, y))))
	}
	return b
}

func unpackVec(b []byte) []float32 {
	if len(b) < 5 {
		return nil
	}
	s := math.Float32frombits(binary.LittleEndian.Uint32(b))
	v := make([]float32, len(b)-4)
	var n float64
	for i := range v {
		v[i] = float32(int8(b[4+i])) * s
		n += float64(v[i]) * float64(v[i])
	}
	if n > 0 {
		inv := float32(1 / math.Sqrt(n))
		for i := range v {
			v[i] *= inv
		}
	}
	return v
}

// Analyze embeds and scores every kind and replaces the ai_items rows.
func Analyze(db *sql.DB, m Embedder, opt Options) error {
	if _, err := db.Exec("DELETE FROM ai_items"); err != nil {
		return err
	}
	var all []Item
	var nextGroup int64
	for _, k := range Kinds {
		items, err := collect(db, k.ID)
		if err != nil {
			return fmt.Errorf("%s: %w", k.ID, err)
		}
		total := len(items)
		items = pick(items, MaxPerKind)
		if len(items) == 0 {
			continue
		}
		texts := make([]string, len(items))
		for i, it := range items {
			texts[i] = it.text
		}
		if total > len(items) {
			opt.logf("  ai: %s: %d of %d distinct items (most and least frequent)", k.Title, len(items), total)
		} else {
			opt.logf("  ai: %s: %d distinct items", k.Title, len(items))
		}
		vecs := m.EmbedAll(texts, nil)
		var scores []float64
		if len(items) >= MinItems {
			scores = knnScore(vecs, min(Neighbours, len(items)-1))
		} else {
			scores = make([]float64, len(items))
		}
		// Unusual: the least typical tenth of the kind, and clearly less
		// typical than the median item. A share rather than a statistical
		// cut-off, because odd items often come in bursts (a DGA or a
		// tunnel) that would hide themselves by moving a mean or a spread.
		order := make([]int, len(items))
		for i := range order {
			order[i] = i
		}
		unusual := map[int]bool{}
		if len(items) >= MinItems {
			sorted := append([]float64(nil), scores...)
			sort.Float64s(sorted)
			med := sorted[len(sorted)/2]
			limit := min(MaxUnusual, int(math.Ceil(float64(len(items))*UnusualShare)))
			byScore := append([]int(nil), order...)
			sort.SliceStable(byScore, func(a, b int) bool { return scores[byScore[a]] > scores[byScore[b]] })
			for _, i := range byScore {
				if len(unusual) >= limit || scores[i] < med+UnusualGap {
					break
				}
				unusual[i] = true
			}
		}
		groups := group(vecs, order) // items are already most frequent first
		size := map[int]int64{}
		for _, g := range groups {
			size[g]++
		}
		for i, it := range items {
			all = append(all, Item{Kind: k.ID, Text: it.text, Count: it.count, First: it.first, Score: scores[i],
				Unusual: unusual[i], Group: nextGroup + int64(groups[i]), GSize: size[groups[i]], Tab: it.tab,
				Filter: it.filter, vec: vecs[i]})
		}
		nextGroup += int64(len(size))
	}
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	st, err := tx.Prepare(`INSERT INTO ai_items(kind, text, count, first_ts, score, unusual, grp, grp_size, tab, filter, vec)
		VALUES(?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		tx.Rollback()
		return err
	}
	for _, it := range all {
		u := 0
		if it.Unusual {
			u = 1
		}
		if _, err := st.Exec(it.Kind, it.Text, it.Count, it.First, it.Score, u, it.Group, it.GSize, it.Tab, it.Filter, packVec(it.vec)); err != nil {
			st.Close()
			tx.Rollback()
			return err
		}
	}
	st.Close()
	return tx.Commit()
}

// Search ranks stored items by similarity to the query's meaning.
func Search(db *sql.DB, m Embedder, query string, kinds []string, limit int) ([]Item, error) {
	query = strings.TrimSpace(query)
	if query == "" {
		return nil, errors.New("empty search")
	}
	qv := m.Embed(query)
	want := map[string]bool{}
	for _, k := range kinds {
		want[k] = true
	}
	rows, err := db.Query(`SELECT id, kind, text, count, first_ts, score, unusual, grp, grp_size, tab, filter, vec FROM ai_items`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Item
	for rows.Next() {
		var it Item
		var u int64
		var vb []byte
		if err := rows.Scan(&it.ID, &it.Kind, &it.Text, &it.Count, &it.First, &it.Score, &u, &it.Group, &it.GSize, &it.Tab, &it.Filter, &vb); err != nil {
			return nil, err
		}
		if len(want) > 0 && !want[it.Kind] {
			continue
		}
		v := unpackVec(vb)
		if len(v) != len(qv) {
			continue
		}
		it.Unusual = u == 1
		it.Sim = dot(qv, v)
		if it.Sim >= SearchMin {
			out = append(out, it)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Sim > out[j].Sim })
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out, nil
}

// Count returns how many items the case has (0 = not analysed).
func Count(db *sql.DB) int64 {
	var n int64
	db.QueryRow("SELECT COUNT(*) FROM ai_items").Scan(&n)
	return n
}
