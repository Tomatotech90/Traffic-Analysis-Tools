package main

import (
	"bufio"
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/casefs"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/detect"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/diff"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/extract"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/frame"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/notes"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/query"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/view"
)

// capturePath picks the file to read packet bytes from: --pcap, the file
// named on the command line, or the path recorded at ingest.
func capturePath(r *store.Reader, argPcap, override string) (string, bool) {
	if override != "" {
		return override, false
	}
	if argPcap != "" {
		return argPcap, false
	}
	return metaStr(r, "pcap_path"), true
}

func cmdRules(stdout io.Writer) error {
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "RULE\tSEVERITY\tFIRES WHEN")
	for _, r := range detect.Rules {
		fmt.Fprintf(tw, "%s\t%s\t%s\n", r.ID, r.Severity, r.Desc)
	}
	tw.Flush()
	fmt.Fprint(stdout, "\nFindings are leads, not verdicts: each one names the rows behind it (tat findings <case>, then the filter shown).\n")
	return nil
}

func cmdExport(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	out := fs.String("o", "", "output file (required; .pcap, or .pcapng when link types are mixed)")
	flowID := fs.Int("flow", 0, "one flow")
	pcapOverride := fs.String("pcap", "", "read bytes from this file instead of the ingested path")
	force := fs.Bool("force", false, "overwrite the output file")
	quiet := fs.Bool("quiet", false, "no progress output")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 1 || len(pos) > 2 || *out == "" || (len(pos) == 1 && *flowID == 0) {
		return usageError{"usage: tat export <case> '<filter>' -o out.pcap   or   tat export <case> --flow N -o out.pcap\n" +
			"  the filter can use flow.*, packet.*, dns.*, http.* or tls.* fields; matching rows export the packets of their flows"}
	}
	v, o := view.Flows, view.Options{}
	if len(pos) == 2 {
		c, err := query.Compile(pos[1], view.AllFields)
		if err != nil {
			return usageError{err.Error()}
		}
		if v, err = view.ForFilter(c.Prefixes); err != nil {
			return usageError{err.Error()}
		}
		o.Filter = pos[1]
	}
	if *flowID > 0 {
		v = view.Packets
		o.Extra = append(o.Extra, view.Cond("packet.flow == "+strconv.Itoa(*flowID)))
		if len(pos) == 2 {
			return usageError{"use a filter or --flow, not both"}
		}
	}
	r, _, argPcap, err := openCase(ctx, pos[0], *quiet, stderr)
	if err != nil {
		return err
	}
	defer r.Close()
	q, qargs, err := extract.PacketSQL(v, o)
	if err != nil {
		return usageError{err.Error()}
	}
	path, recorded := capturePath(r, argPcap, *pcapOverride)
	capf, err := frame.OpenCapture(r.DB, path, recorded)
	if err != nil {
		return err
	}
	defer capf.Close()
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if *force {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(*out, flags, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s exists (use --force to overwrite)", *out)
		}
		return err
	}
	n, err := extract.Packets(r.DB, capf, q, qargs, f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(*out)
		return err
	}
	abs, _ := filepath.Abs(*out)
	fmt.Fprintf(stdout, "wrote %d packets to %s\n", n, abs)
	return nil
}

func cmdCarve(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("carve", flag.ContinueOnError)
	out := fs.String("out", "", "folder for the files (default: tat-files-<case id>)")
	flowID := fs.Int("flow", 0, "bodies of one flow")
	httpID := fs.Int("http", 0, "bodies of one HTTP transaction (its id in tat http)")
	kind := fs.String("kind", "", "only these body types, comma separated (pe,elf,macho,zip,pdf,script,...); exe = pe,elf,macho")
	raw := fs.Bool("raw", false, "keep gzip/deflate Content-Encoding as sent")
	pcapOverride := fs.String("pcap", "", "read bytes from this file instead of the ingested path")
	quiet := fs.Bool("quiet", false, "no progress output")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError{"usage: tat carve <case> [--kind exe] [--flow N] [--http N] [--out DIR] [--raw]\n" +
			"  saves HTTP request and response bodies as files, with manifest.csv (sha256, source URL)"}
	}
	sel := extract.Selection{All: true, Decode: !*raw}
	if *flowID > 0 {
		sel.Flows = []uint64{uint64(*flowID)}
	}
	if *httpID > 0 {
		sel.HTTPIDs = []int64{int64(*httpID)}
	}
	for _, k := range strings.Split(*kind, ",") {
		switch k = strings.TrimSpace(strings.ToLower(k)); k {
		case "":
		case "exe":
			sel.Kinds = append(sel.Kinds, "pe", "elf", "macho")
		default:
			sel.Kinds = append(sel.Kinds, k)
		}
	}
	r, _, argPcap, err := openCase(ctx, pos[0], *quiet, stderr)
	if err != nil {
		return err
	}
	defer r.Close()
	path, recorded := capturePath(r, argPcap, *pcapOverride)
	capf, err := frame.OpenCapture(r.DB, path, recorded)
	if err != nil {
		return err
	}
	defer capf.Close()
	dir := *out
	if dir == "" {
		id := metaStr(r, "pcap_sha256")
		if len(id) > 16 {
			id = id[:16]
		}
		dir = "tat-files-" + id
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	mf, err := os.OpenFile(filepath.Join(dir, "manifest.csv"), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer mf.Close()
	st, _ := mf.Stat()
	cw := csv.NewWriter(mf)
	if st.Size() == 0 {
		cw.Write([]string{"file", "http_id", "flow", "frame", "side", "size", "sha256", "kind", "encoding", "decoded", "wire_sha256", "truncated", "url"})
	}
	n, skipped := 0, 0
	err = extract.Bodies(r.DB, capf, sel, func(f *extract.File) error {
		// O_EXCL: never overwrite, never follow a planted link.
		fh, err := os.OpenFile(filepath.Join(dir, f.Name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			skipped++
			return nil
		}
		if err != nil {
			return err
		}
		if _, err := fh.Write(f.Data); err != nil {
			fh.Close()
			return err
		}
		if err := fh.Close(); err != nil {
			return err
		}
		side := "response"
		if !f.Response {
			side = "request"
		}
		cw.Write([]string{f.Name, strconv.FormatInt(f.HTTPID, 10), strconv.FormatUint(f.Flow, 10), strconv.FormatUint(f.Frame, 10), side,
			strconv.Itoa(len(f.Data)), f.SHA256, f.Kind, f.Encoding, strconv.FormatBool(f.Decoded), f.WireSHA,
			strconv.FormatBool(f.Truncated), csvSafe(f.URL)})
		n++
		if !*quiet {
			fmt.Fprintf(stderr, "  %s  %s  %s\n", f.Name, human(int64(len(f.Data))), f.SHA256)
		}
		return nil
	})
	cw.Flush()
	if err != nil {
		return err
	}
	abs, _ := filepath.Abs(dir)
	fmt.Fprintf(stdout, "saved %d files to %s (manifest.csv lists them)\n", n, abs)
	if skipped > 0 {
		fmt.Fprintf(stdout, "  %d already there, not overwritten\n", skipped)
	}
	fmt.Fprintln(stdout, "  careful: these are files from the network and may be malware; do not open them outside a sandbox")
	return nil
}

func openNotes(ctx context.Context, arg string, stderr io.Writer) (*store.Reader, *sql.DB, error) {
	r, dir, _, err := openCase(ctx, arg, true, stderr)
	if err != nil {
		return nil, nil, err
	}
	db, err := notes.Open(casefs.DBPath(dir))
	if err != nil {
		r.Close()
		return nil, nil, err
	}
	return r, db, nil
}

func cmdNote(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("note", flag.ContinueOnError)
	del := fs.Int("delete", 0, "delete the note with this id")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if (*del == 0 && len(pos) < 3) || (*del > 0 && len(pos) != 1) {
		return usageError{"usage: tat note <case> <target> \"text\"   targets: flow:N host:IP frame:N finding:N http:N tls:N case\n" +
			"       tat note <case> --delete ID"}
	}
	r, db, err := openNotes(ctx, pos[0], stderr)
	if err != nil {
		return err
	}
	defer r.Close()
	defer db.Close()
	if *del > 0 {
		if err := notes.Delete(db, int64(*del)); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "deleted note %d\n", *del)
		return nil
	}
	id, err := notes.Add(db, pos[1], strings.Join(pos[2:], " "))
	if err != nil {
		return usageError{err.Error()}
	}
	fmt.Fprintf(stdout, "note %d added\n", id)
	return nil
}

func cmdTag(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("tag", flag.ContinueOnError)
	remove := fs.Bool("remove", false, "remove the tag")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 3 {
		return usageError{"usage: tat tag <case> <target> <tag> [--remove]   example: tat tag cap.pcap host:10.0.0.5 victim"}
	}
	r, db, err := openNotes(ctx, pos[0], stderr)
	if err != nil {
		return err
	}
	defer r.Close()
	defer db.Close()
	if err := notes.Tag(db, pos[1], pos[2], *remove); err != nil {
		return usageError{err.Error()}
	}
	if *remove {
		fmt.Fprintf(stdout, "removed tag %s\n", pos[2])
	} else {
		fmt.Fprintf(stdout, "tagged %s\n", pos[2])
	}
	return nil
}

func cmdNotes(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("notes", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "JSON output")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) < 1 || len(pos) > 2 {
		return usageError{"usage: tat notes <case> [target]"}
	}
	r, db, err := openNotes(ctx, pos[0], stderr)
	if err != nil {
		return err
	}
	defer r.Close()
	defer db.Close()
	target := ""
	if len(pos) == 2 {
		target = pos[1]
	}
	list, err := notes.List(db, target)
	if err != nil {
		return usageError{err.Error()}
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if list == nil {
			list = []notes.Note{}
		}
		return enc.Encode(list)
	}
	if len(list) == 0 {
		fmt.Fprintln(stdout, "no notes or tags")
		return nil
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tTIME\tTARGET\tNOTE / TAG")
	for _, n := range list {
		if n.Tag {
			fmt.Fprintf(tw, "-\t-\t%s\t#%s\n", n.Target, termSafe(n.Body))
		} else {
			fmt.Fprintf(tw, "%d\t%s\t%s\t%s\n", n.ID, time.Unix(0, n.TS).UTC().Format("2006-01-02 15:04"), n.Target,
				termSafe(strings.ReplaceAll(n.Body, "\n", " / ")))
		}
	}
	return tw.Flush()
}

func cmdDiff(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("diff", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "JSON output")
	all := fs.Bool("all", false, "list every item (default 20 per section)")
	quiet := fs.Bool("quiet", false, "no progress output")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return usageError{"usage: tat diff <baseline case> <new case> [--json] [--all]\n  shows what the second capture has that the first did not (and what is gone)"}
	}
	a, _, _, err := openCase(ctx, pos[0], *quiet || *asJSON, stderr)
	if err != nil {
		return err
	}
	defer a.Close()
	b, _, _, err := openCase(ctx, pos[1], *quiet || *asJSON, stderr)
	if err != nil {
		return err
	}
	defer b.Close()
	secs, err := diff.Compare(a.DB, b.DB)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		return enc.Encode(map[string]any{"baseline": metaStr(a, "pcap_name"), "new": metaStr(b, "pcap_name"), "sections": secs})
	}
	fmt.Fprintf(stdout, "BASELINE %s\nNEW      %s\n", termSafe(metaStr(a, "pcap_name")), termSafe(metaStr(b, "pcap_name")))
	n := 20
	if *all {
		n = diff.MaxItems
	}
	fmt.Fprint(stdout, diff.Text(secs, n, termSafe))
	return nil
}

// cmdMenu is the interactive start: pick a case, then what to do with it.
func cmdMenu(ctx context.Context, in io.Reader, stdout, stderr io.Writer) error {
	root, err := casefs.Root()
	if err != nil {
		return err
	}
	cases, err := casefs.List(root)
	if err != nil {
		return err
	}
	br := bufio.NewReader(in)
	ask := func(prompt string) (string, bool) {
		fmt.Fprint(stdout, prompt)
		line, err := br.ReadString('\n')
		if err != nil && line == "" {
			return "", false
		}
		return strings.TrimSpace(line), true
	}
	fmt.Fprintln(stdout, "tat: traffic analysis")
	var target string
	if len(cases) == 0 {
		fmt.Fprintln(stdout, "\nNo cases yet.")
	} else {
		fmt.Fprintln(stdout, "\nCases:")
		tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
		for i, c := range cases {
			fmt.Fprintf(tw, "  %d)\t%s\t%s\t%s\n", i+1, termSafe(c.PcapName), human(c.Size), c.Created)
		}
		tw.Flush()
	}
	ans, ok := ask("\nCase number, or the path of a capture to open (q to quit): ")
	if !ok || ans == "" || ans == "q" {
		return nil
	}
	if n, err := strconv.Atoi(ans); err == nil && n >= 1 && n <= len(cases) {
		target = filepath.Join(root, cases[n-1].ID)
	} else {
		target = ans
	}
	fmt.Fprint(stdout, `
  1) dashboard in the browser   (tat gui)
  2) offline HTML report        (tat report)
  3) summary in the terminal    (tat summary)
  4) findings                   (tat findings)
  5) save downloaded files      (tat carve)
`)
	choice, ok := ask("Choose 1-5: ")
	if !ok {
		return nil
	}
	switch choice {
	case "1", "":
		return cmdGUI(ctx, []string{target}, stdout, stderr)
	case "2":
		return cmdReport(ctx, []string{target}, stdout, stderr)
	case "3":
		return cmdSummary(ctx, []string{target}, stdout, stderr)
	case "4":
		return cmdList(ctx, "findings", []string{target}, stdout, stderr)
	case "5":
		return cmdCarve(ctx, []string{target}, stdout, stderr)
	}
	return usageError{"choose a number from 1 to 5"}
}
