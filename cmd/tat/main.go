// Command tat is a traffic analysis tool for pcap and pcapng files.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/ai"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/casefs"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/decode"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/dnsmsg"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/pcapio"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/query"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store"
)

// Exit codes.
const (
	exitOK       = 0
	exitUsage    = 64
	exitBadInput = 65
	exitError    = 70
	exitSignal   = 130
)

const usage = `tat: traffic analysis for pcap and pcapng files

Start:
  tat <file.pcap>                              open the dashboard for a capture
  tat                                          menu: pick a case and what to do
  tat gui                                      dashboard with the list of all cases

Look:
  tat summary  <case> [--json] [--top N]       overview
  tat findings <case> [flags] [--severity S]   detections, most severe first (tat rules lists them)
  tat hosts    <case> [flags]                  addresses with traffic totals and MACs
  tat flows    <case> [flags] [--proto P] [--state S] [--host IP|CIDR] [--port N]
  tat ports    <case> [flags] [--proto P] [--host IP|CIDR]
  tat dns      <case> [flags] [--qname REGEX] [--rcode NAME] [--host IP|CIDR]
  tat http     <case> [flags] [--host IP|CIDR] [--kind K]
  tat tls      <case> [flags] [--host IP|CIDR] [--sni REGEX]
  tat packets  <case> [flags] [--flow ID]
  tat show     <case> <frame> [--max N]        one packet: headers and hex dump
  tat search   <case> '<filter>' [flags]       filter any table (see tat fields)
  tat pivot    <case> ip <address>             everything about one host

Share and keep:
  tat report   <case> [-o file.html]           offline interactive HTML report
  tat gui      <case> [--port N] [--no-open]   live dashboard in your browser (127.0.0.1 only)
  tat export   <case> '<filter>' -o out.pcap   matching packets as a new capture
  tat carve    <case> [--kind exe] [--out DIR] save files sent over HTTP
  tat note     <case> <target> "text"          add a note (tat notes lists them)
  tat tag      <case> <target> <tag>           tag a host, flow, finding, ...
  tat diff     <baseline> <new>                what changed between two captures

AI (tat-ai builds):
  tat ai       <case> [--kind K] [--rerun]     names, requests, user agents and servers unlike the rest
  tat ai search <case> "what to look for"      search by meaning, e.g. "software update", "login page"

Other:
  tat ingest   <file.pcap> [--force]           parse a capture into a case
  tat fields                                   filter fields and examples
  tat rules                                    detection rules
  tat cases                                    list ingested cases
  tat version

<case> is a pcap path (ingested on first use), a case folder, or an ID prefix.

Listing flags:
  --filter, -f EXPR   filter expression        --from, --to TIME   14:02, "2026-01-01 14:02:00", +30s
  --sort KEY          sort key (--asc/--desc)   --limit N / --all   rows (default 50)
  --json / --csv      machine output (includes a Wireshark filter per row)
  --ws                add a Wireshark filter column to text output

Cases live in ~/.tat/cases (override with TAT_HOME).
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && (args[0] == "-h" || args[0] == "--help" || args[0] == "help") {
		fmt.Fprint(stdout, usage)
		return exitOK
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if len(args) == 0 {
		if !isTerminal(os.Stdin) {
			fmt.Fprint(stdout, usage)
			return exitOK
		}
		return exitCode(cmdMenu(ctx, os.Stdin, stdout, stderr), stderr)
	}
	if _, known := commands[args[0]]; !known {
		// tat capture.pcap: open the dashboard.
		if st, err := os.Stat(args[0]); err == nil && st.Mode().IsRegular() {
			return exitCode(cmdGUI(ctx, args, stdout, stderr), stderr)
		}
	}

	var err error
	switch args[0] {
	case "ingest":
		err = cmdIngest(ctx, args[1:], stdout, stderr)
	case "summary":
		err = cmdSummary(ctx, args[1:], stdout, stderr)
	case "hosts", "flows", "ports", "dns", "packets", "findings", "http", "tls":
		err = cmdList(ctx, args[0], args[1:], stdout, stderr)
	case "search":
		err = cmdSearch(ctx, args[1:], stdout, stderr)
	case "pivot":
		err = cmdPivot(ctx, args[1:], stdout, stderr)
	case "show":
		err = cmdShow(ctx, args[1:], stdout, stderr)
	case "report":
		err = cmdReport(ctx, args[1:], stdout, stderr)
	case "gui":
		err = cmdGUI(ctx, args[1:], stdout, stderr)
	case "fields":
		err = cmdFields(stdout)
	case "rules":
		err = cmdRules(stdout)
	case "export":
		err = cmdExport(ctx, args[1:], stdout, stderr)
	case "carve":
		err = cmdCarve(ctx, args[1:], stdout, stderr)
	case "note":
		err = cmdNote(ctx, args[1:], stdout, stderr)
	case "tag":
		err = cmdTag(ctx, args[1:], stdout, stderr)
	case "notes":
		err = cmdNotes(ctx, args[1:], stdout, stderr)
	case "diff":
		err = cmdDiff(ctx, args[1:], stdout, stderr)
	case "ai":
		err = cmdAI(ctx, args[1:], stdout, stderr)
	case "cases":
		err = cmdCases(stdout)
	case "version":
		if ai.Available() {
			fmt.Fprintln(stdout, "tat-ai", casefs.Version)
		} else {
			fmt.Fprintln(stdout, "tat", casefs.Version)
		}
	default:
		names := make([]string, 0, len(commands))
		for k := range commands {
			names = append(names, k)
		}
		if alt := query.Suggest(args[0], names); alt != "" {
			fmt.Fprintf(stderr, "tat: unknown command %q, did you mean %s? (tat help lists commands)\n", args[0], alt)
		} else {
			fmt.Fprintf(stderr, "tat: unknown command %q, and no such file (tat help lists commands)\n", args[0])
		}
		return exitUsage
	}
	return exitCode(err, stderr)
}

var commands = map[string]bool{"ingest": true, "summary": true, "hosts": true, "flows": true, "ports": true, "dns": true,
	"packets": true, "findings": true, "http": true, "tls": true, "search": true, "pivot": true, "show": true, "report": true,
	"gui": true, "fields": true, "rules": true, "export": true, "carve": true, "note": true, "tag": true, "notes": true,
	"diff": true, "cases": true, "version": true, "ai": true}

// isTerminal reports whether f is a character device (a terminal).
func isTerminal(f *os.File) bool {
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

type usageError struct{ msg string }

func (e usageError) Error() string { return e.msg }

func exitCode(err error, stderr io.Writer) int {
	if err == nil {
		return exitOK
	}
	fmt.Fprintln(stderr, "tat:", err)
	var ue usageError
	switch {
	case errors.As(err, &ue), errors.Is(err, flag.ErrHelp):
		return exitUsage
	case errors.Is(err, pcapio.ErrFormat):
		return exitBadInput
	case errors.Is(err, context.Canceled):
		return exitSignal
	}
	return exitError
}

// parse handles flags placed before or after the positional argument.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	fs.SetOutput(io.Discard)
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, usageError{err.Error()}
		}
		args = fs.Args()
		if len(args) == 0 {
			return pos, nil
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

func progressPrinter(stderr io.Writer, quiet bool) func(read, total int64) {
	if quiet {
		return nil
	}
	start := time.Now()
	var mu sync.Mutex
	done := false
	return func(read, total int64) {
		mu.Lock()
		defer mu.Unlock()
		if done {
			return
		}
		pct := 100.0
		if total > 0 {
			pct = float64(read) * 100 / float64(total)
		}
		el := time.Since(start).Seconds()
		rate := 0.0
		if el > 0 {
			rate = float64(read) / el / (1 << 20)
		}
		fmt.Fprintf(stderr, "\r  reading %5.1f%%  %s / %s  %.0f MB/s ", pct, human(read), human(total), rate)
		if read >= total {
			done = true
			fmt.Fprintln(stderr)
		}
	}
}

func ingestFile(ctx context.Context, path string, force, quiet bool, stderr io.Writer) (*casefs.Result, error) {
	aiLog = func(f string, a ...any) {
		if !quiet {
			fmt.Fprintf(stderr, f+"\n", a...)
		}
	}
	root, err := casefs.Root()
	if err != nil {
		return nil, err
	}
	t0 := time.Now()
	res, err := casefs.Ingest(ctx, root, path, force, progressPrinter(stderr, quiet))
	if err != nil {
		return nil, err
	}
	if !quiet {
		switch {
		case res.Dedup:
			fmt.Fprintf(stderr, "  same content as case %s (path recorded, next run uses the cache)\n", res.Info.ID)
		case res.Cached:
			fmt.Fprintf(stderr, "  using cached case %s\n", res.Info.ID)
		default:
			fmt.Fprintf(stderr, "  ingested %d packets, %d flows in %s\n",
				res.Stats.Packets, res.Stats.Flows, time.Since(t0).Round(time.Millisecond))
		}
	}
	if res.Stats != nil && res.Stats.ReadErr != "" {
		fmt.Fprintf(stderr, "  warning: %s\n", res.Stats.ReadErr)
	}
	return res, nil
}

func cmdIngest(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("ingest", flag.ContinueOnError)
	force := fs.Bool("force", false, "re-ingest even if cached")
	quiet := fs.Bool("quiet", false, "no progress output")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError{"usage: tat ingest <file.pcap> [--force] [--quiet]"}
	}
	res, err := ingestFile(ctx, pos[0], *force, *quiet, stderr)
	if err != nil {
		return err
	}
	fmt.Fprintf(stdout, "case %s\n  folder  %s\n  sha256  %s\n", res.Info.ID, res.Dir, res.Info.SHA256)
	return nil
}

func cmdCases(stdout io.Writer) error {
	root, err := casefs.Root()
	if err != nil {
		return err
	}
	cases, err := casefs.List(root)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tFILE\tSIZE\tINGESTED")
	for _, c := range cases {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", c.ID, c.PcapName, human(c.Size), c.Created)
	}
	return tw.Flush()
}

func cmdSummary(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("summary", flag.ContinueOnError)
	asJSON := fs.Bool("json", false, "JSON output")
	top := fs.Int("top", 10, "rows per top list")
	quiet := fs.Bool("quiet", false, "no progress output")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 || *top < 1 {
		return usageError{"usage: tat summary <file.pcap|case> [--json] [--top N]"}
	}
	r, _, _, err := openCase(ctx, pos[0], *quiet || *asJSON, stderr)
	if err != nil {
		return err
	}
	defer r.Close()
	s, err := r.Summary(*top)
	if err != nil {
		return err
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		return enc.Encode(s)
	}
	printSummary(stdout, s)
	return nil
}

func printSummary(w io.Writer, s *store.Summary) {
	m := s.Meta
	first, _ := strconv.ParseInt(m["first_ts"], 10, 64)
	last, _ := strconv.ParseInt(m["last_ts"], 10, 64)
	bytes, _ := strconv.ParseInt(m["bytes"], 10, 64)
	size, _ := strconv.ParseInt(m["pcap_size"], 10, 64)

	fmt.Fprintf(w, "CAPTURE  %s (%s, %s)\n", m["pcap_name"], m["format"], human(size))
	fmt.Fprintf(w, "  sha256    %s\n", m["pcap_sha256"])
	fmt.Fprintf(w, "  time      %s  ->  %s  (%s)\n", ts(first), ts(last), time.Duration(last-first).Round(time.Millisecond))
	fmt.Fprintf(w, "  packets   %s   bytes %s   flows %s   hosts %s   dns %s\n",
		m["packets"], human(bytes), m["flows"], m["hosts"], m["dns"])
	if m["truncated_pkts"] != "0" || m["unknown_link"] != "0" {
		fmt.Fprintf(w, "  decode    truncated %s   unknown link type %s\n", m["truncated_pkts"], m["unknown_link"])
	}
	fmt.Fprintf(w, "  tcp retransmissions  %d\n", s.Retrans)
	if m["read_error"] != "" {
		fmt.Fprintf(w, "  WARNING   %s\n", m["read_error"])
	}

	section(w, "PROTOCOLS")
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintln(tw, "LAYER\tNAME\tPACKETS\tBYTES\t")
	for _, p := range s.Protocols {
		fmt.Fprintf(tw, "%s\t%s\t%d\t%s\t\n", p.Layer, p.Name, p.Packets, human(p.Bytes))
	}
	tw.Flush()

	section(w, "TOP HOSTS (by bytes)")
	tw = tabwriter.NewWriter(w, 0, 4, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintln(tw, "IP\tSENT\tRECV\tPKTS OUT\tPKTS IN\tFLOWS OUT\tFLOWS IN\t")
	for _, h := range s.TopHosts {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%d\t%d\t%d\t\n", h.IP, human(h.BytesSent), human(h.BytesRecv),
			h.PktsSent, h.PktsRecv, h.FlowsOut, h.FlowsIn)
	}
	tw.Flush()

	section(w, "TOP FLOWS (by bytes)")
	tw = tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tPROTO\tCLIENT\tSERVER\tPKTS\tOUT\tIN\tRETX\tSTATE\tSTART")
	for _, f := range s.TopFlows {
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%d\t%s\t%s\t%d\t%s\t%s\n", f.ID, decode.ProtoName(uint8(f.Proto)),
			endpoint(f.Client, f.CPort, f.Proto), endpoint(f.Server, f.SPort, f.Proto),
			f.Pkts, human(f.BytesOut), human(f.BytesIn), f.Retrans, f.State, ts(f.FirstTS))
	}
	tw.Flush()

	section(w, "TOP SERVER PORTS (by flows)")
	tw = tabwriter.NewWriter(w, 0, 4, 2, ' ', tabwriter.AlignRight)
	fmt.Fprintln(tw, "PORT\tFLOWS\tBYTES\t")
	for _, p := range s.TopPorts {
		fmt.Fprintf(tw, "%d/%s\t%d\t%s\t\n", p.Port, strings.ToLower(decode.ProtoName(uint8(p.Proto))), p.Flows, human(p.Bytes))
	}
	tw.Flush()

	if len(s.TCPStates) > 0 {
		section(w, "TCP CONNECTION STATES")
		for _, c := range s.TCPStates {
			fmt.Fprintf(w, "  %-12s %d\n", c.Name, c.Count)
		}
	}
	if len(s.TopQNames) > 0 {
		section(w, "TOP DNS QUERIES")
		for _, c := range s.TopQNames {
			fmt.Fprintf(w, "  %6d  %s\n", c.Count, c.Name)
		}
	}
	if len(s.DNSRcodes) > 0 {
		section(w, "DNS RESPONSE CODES")
		for _, c := range s.DNSRcodes {
			code, _ := strconv.Atoi(c.Name)
			fmt.Fprintf(w, "  %-10s %d\n", dnsmsg.RCodeName(uint8(code)), c.Count)
		}
	}
}

func section(w io.Writer, title string) { fmt.Fprintf(w, "\n%s\n", title) }

func endpoint(ip string, port, proto int64) string {
	if proto != 6 && proto != 17 {
		return ip
	}
	if strings.Contains(ip, ":") {
		return "[" + ip + "]:" + strconv.FormatInt(port, 10)
	}
	return ip + ":" + strconv.FormatInt(port, 10)
}

func ts(ns int64) string {
	if ns == 0 {
		return "-"
	}
	return time.Unix(0, ns).UTC().Format("2006-01-02 15:04:05.000Z")
}

func human(n int64) string {
	const unit = 1024
	if n < unit {
		return strconv.FormatInt(n, 10) + " B"
	}
	div, exp := int64(unit), 0
	for m := n / unit; m >= unit; m /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", float64(n)/float64(div), "KMGTPE"[exp])
}
