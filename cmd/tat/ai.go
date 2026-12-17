package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/ai"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/casefs"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/notes"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store"
)

// aiLog prints AI progress lines; ingestFile switches it off for --quiet.
var aiLog = func(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...) }

func init() {
	if !ai.Available() {
		return
	}
	casefs.Hooks = append(casefs.Hooks, func(db *sql.DB) error {
		t0 := time.Now()
		if err := ai.Run(db, ai.Options{Log: aiLog}); err != nil {
			// The capture is still useful without the AI step.
			aiLog("  ai: skipped: %v", err)
			return nil
		}
		aiLog("  ai: done in %s", time.Since(t0).Round(time.Millisecond))
		return nil
	})
}

// ensureAIDir analyses a case read by plain tat the first time tat-ai
// opens it.
func ensureAIDir(dir string, quiet bool, stderr io.Writer) error {
	return runAI(dir, quiet, stderr)
}

func runAI(dir string, quiet bool, stderr io.Writer) error {
	db, err := notes.Open(casefs.DBPath(dir))
	if err != nil {
		return err
	}
	defer db.Close()
	log := func(f string, a ...any) {
		if !quiet {
			fmt.Fprintf(stderr, f+"\n", a...)
		}
	}
	log("  ai: analysing this case (once)")
	t0 := time.Now()
	if err := ai.Run(db, ai.Options{Log: log}); err != nil {
		return err
	}
	log("  ai: done in %s", time.Since(t0).Round(time.Millisecond))
	return nil
}

func kindTitle(k string) string {
	for _, x := range ai.Kinds {
		if x.ID == k {
			return x.Title
		}
	}
	return k
}

func cmdAI(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) > 0 && args[0] == "search" {
		return cmdAISearch(ctx, args[1:], stdout, stderr)
	}
	fs := flag.NewFlagSet("ai", flag.ContinueOnError)
	rerun := fs.Bool("rerun", false, "analyse again")
	kind := fs.String("kind", "", "only dns, http, ua or sni")
	asJSON := fs.Bool("json", false, "JSON output")
	quiet := fs.Bool("quiet", false, "no progress output")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError{"usage: tat ai <case> [--kind dns|http|ua|sni] [--rerun] [--json]\n       tat ai search <case> \"what to look for\" [--kind K] [--limit N]"}
	}
	if !ai.Available() {
		return ai.ErrNotBuilt
	}
	r, dir, _, err := openCase(ctx, pos[0], *quiet || *asJSON, stderr)
	if err != nil {
		return err
	}
	if *rerun {
		r.Close()
		if err := runAI(dir, *quiet || *asJSON, stderr); err != nil {
			return err
		}
		if r, err = store.Open(casefs.DBPath(dir)); err != nil {
			return err
		}
	}
	defer r.Close()
	where, qargs := "unusual = 1", []any{}
	if *kind != "" {
		where += " AND kind = ?"
		qargs = append(qargs, *kind)
	}
	rows, err := r.DB.Query(`SELECT kind, text, count, score, grp_size, tab, filter FROM ai_items WHERE `+where+` ORDER BY kind, score DESC`, qargs...)
	if err != nil {
		return err
	}
	type out struct {
		Kind   string  `json:"kind"`
		Text   string  `json:"text"`
		Count  int64   `json:"count"`
		Score  float64 `json:"score"`
		Group  int64   `json:"group_size"`
		Tab    string  `json:"tab"`
		Filter string  `json:"filter"`
	}
	var list []out
	for rows.Next() {
		var o out
		if err := rows.Scan(&o.Kind, &o.Text, &o.Count, &o.Score, &o.Group, &o.Tab, &o.Filter); err != nil {
			rows.Close()
			return err
		}
		list = append(list, o)
	}
	rows.Close()
	if *asJSON {
		if list == nil {
			list = []out{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		return enc.Encode(map[string]any{"model": metaStr(r, "ai_model"), "unusual": list})
	}
	fmt.Fprintf(stdout, "MODEL %s\n", metaStr(r, "ai_model"))
	var n int64
	r.DB.QueryRow("SELECT COUNT(*) FROM ai_items").Scan(&n)
	fmt.Fprintf(stdout, "  %d distinct names, requests, user agents and server names analysed\n", n)
	if len(list) == 0 {
		fmt.Fprintln(stdout, "\nNothing stands out: no item is clearly less like the others of its kind.")
		return nil
	}
	last := ""
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	for _, o := range list {
		if o.Kind != last {
			fmt.Fprintf(tw, "\nUNUSUAL %s\t\t\t\n", strings.ToUpper(kindTitle(o.Kind)))
			fmt.Fprintln(tw, "SCORE\tSEEN\tITEM\tSHOW WITH")
			last = o.Kind
		}
		fmt.Fprintf(tw, "%.2f\t%d\t%s\t%s\n", o.Score, o.Count, termSafe(clip(o.Text, 70)), termSafe(o.Filter))
	}
	tw.Flush()
	fmt.Fprintln(stdout, "\nScore: 0 = like the others; higher = less like anything else in this capture. Unusual is not the same as bad.")
	return nil
}

func cmdAISearch(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("ai search", flag.ContinueOnError)
	kind := fs.String("kind", "", "only dns, http, ua or sni")
	limit := fs.Int("limit", 20, "results")
	asJSON := fs.Bool("json", false, "JSON output")
	quiet := fs.Bool("quiet", false, "no progress output")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 2 {
		return usageError{`usage: tat ai search <case> "what to look for" [--kind dns|http|ua|sni] [--limit N]`}
	}
	m, _, err := ai.Default()
	if err != nil {
		return err
	}
	r, _, _, err := openCase(ctx, pos[0], *quiet || *asJSON, stderr)
	if err != nil {
		return err
	}
	defer r.Close()
	var kinds []string
	if *kind != "" {
		kinds = []string{*kind}
	}
	res, err := ai.Search(r.DB, m, strings.Join(pos[1:], " "), kinds, *limit)
	if err != nil {
		return usageError{err.Error()}
	}
	if *asJSON {
		if res == nil {
			res = []ai.Item{}
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		return enc.Encode(res)
	}
	if len(res) == 0 {
		fmt.Fprintln(stdout, "no close matches")
		return nil
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "MATCH\tKIND\tSEEN\tITEM\tSHOW WITH")
	for _, it := range res {
		fmt.Fprintf(tw, "%.2f\t%s\t%d\t%s\t%s\n", it.Sim, it.Kind, it.Count, termSafe(clip(it.Text, 70)), termSafe(it.Filter))
	}
	return tw.Flush()
}
