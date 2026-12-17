package main

import (
	"context"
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

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/ai"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/casefs"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/decode"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/detect"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/dnsmsg"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/query"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/view"
)

// listFlags are shared by every listing command.
type listFlags struct {
	filter, from, to, sort string
	asc, desc, all         bool
	limit                  int
	asJSON, asCSV, ws      bool
	quiet                  bool
}

func (l *listFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&l.filter, "filter", "", "filter expression (see: tat fields)")
	fs.StringVar(&l.filter, "f", "", "short for --filter")
	fs.StringVar(&l.from, "from", "", "start time: 14:02, \"2026-01-01 14:02:00\", or +30s from capture start")
	fs.StringVar(&l.to, "to", "", "end time, same formats as --from")
	fs.StringVar(&l.sort, "sort", "", "sort key")
	fs.BoolVar(&l.asc, "asc", false, "ascending order")
	fs.BoolVar(&l.desc, "desc", false, "descending order")
	fs.IntVar(&l.limit, "limit", 50, "rows to show (0 = all)")
	fs.BoolVar(&l.all, "all", false, "show all rows")
	fs.BoolVar(&l.asJSON, "json", false, "JSON output")
	fs.BoolVar(&l.asCSV, "csv", false, "CSV output")
	fs.BoolVar(&l.ws, "ws", false, "add a Wireshark display filter column (always in JSON and CSV)")
	fs.BoolVar(&l.quiet, "quiet", false, "no progress output")
}

// openCase resolves arg to a case (ingesting a new pcap first) and opens
// it. pcap is the absolute path of arg when arg is a capture file, so
// commands that read packet bytes use the file the user named.
func openCase(ctx context.Context, arg string, quiet bool, stderr io.Writer) (r *store.Reader, dir, pcap string, err error) {
	root, err := casefs.Root()
	if err != nil {
		return nil, "", "", err
	}
	if st, serr := os.Stat(arg); serr == nil && st.Mode().IsRegular() {
		pcap, _ = filepath.Abs(arg)
	}
	dir, err = casefs.Resolve(root, arg)
	if err != nil {
		if pcap == "" {
			return nil, "", "", err
		}
		res, ierr := ingestFile(ctx, arg, false, quiet, stderr)
		if ierr != nil {
			return nil, "", "", ierr
		}
		dir = res.Dir
	}
	r, err = store.Open(casefs.DBPath(dir))
	if err == nil && ai.Available() && metaStr(r, "ai_model") == "" {
		// A case read without the model: analyse it once now.
		r.Close()
		if aerr := ensureAIDir(dir, quiet, stderr); aerr != nil {
			fmt.Fprintln(stderr, "  ai: skipped:", aerr)
		}
		r, err = store.Open(casefs.DBPath(dir))
	}
	if errors.Is(err, store.ErrOldSchema) {
		// Made by an older tat: read the capture again if it is still there.
		src, serr := casefs.Source(dir)
		if serr != nil {
			return nil, "", "", fmt.Errorf("%w; %v", err, serr)
		}
		if !quiet {
			fmt.Fprintln(stderr, "  this case was made by an older tat; reading the capture again")
		}
		res, ierr := ingestFile(ctx, src, true, quiet, stderr)
		if ierr != nil {
			return nil, "", "", ierr
		}
		dir = res.Dir
		r, err = store.Open(casefs.DBPath(dir))
	}
	return r, dir, pcap, err
}

func metaInt(r *store.Reader, key string) int64 {
	var v string
	r.DB.QueryRow("SELECT value FROM meta WHERE key = ?", key).Scan(&v)
	n, _ := strconv.ParseInt(v, 10, 64)
	return n
}

func metaStr(r *store.Reader, key string) string {
	var v string
	r.DB.QueryRow("SELECT value FROM meta WHERE key = ?", key).Scan(&v)
	return v
}

func (l *listFlags) options(r *store.Reader, extra []view.Cond) (view.Options, error) {
	if l.asJSON && l.asCSV {
		return view.Options{}, usageError{"choose --json or --csv, not both"}
	}
	o := view.Options{Filter: l.filter, Extra: extra, Sort: l.sort, Asc: l.asc, Desc: l.desc, Limit: l.limit}
	if l.all || l.limit < 0 {
		o.Limit = 0
	}
	start := metaInt(r, "first_ts")
	var err error
	if l.from != "" {
		if o.From, err = query.ParseBound(l.from, start); err != nil {
			return o, usageError{"--from: " + err.Error()}
		}
	}
	if l.to != "" {
		if o.To, err = query.ParseBound(l.to, start); err != nil {
			return o, usageError{"--to: " + err.Error()}
		}
	}
	return o, nil
}

// ---------- output ----------

func cell(c view.Col, v any) string {
	if v == nil {
		return ""
	}
	n, isNum := v.(int64)
	switch c.Kind {
	case view.CTime:
		if isNum {
			return ts(n)
		}
	case view.CBytes:
		if isNum {
			return human(n)
		}
	case view.CProto:
		if isNum {
			return decode.ProtoName(uint8(n))
		}
	case view.CFlags:
		if isNum {
			if n == 0 {
				return ""
			}
			return decode.FlagString(uint8(n))
		}
	case view.CDur:
		if isNum {
			return time.Duration(n).Round(time.Millisecond).String()
		}
	case view.CQType:
		if isNum {
			return dnsmsg.TypeName(uint16(n))
		}
	case view.CRCode:
		if isNum {
			return dnsmsg.RCodeName(uint8(n))
		}
	case view.CBool:
		if isNum {
			return strconv.FormatBool(n != 0)
		}
	}
	return fmt.Sprint(v)
}

func endpointStr(ip string, port int64, proto int64) string {
	if ip == "" {
		return "-"
	}
	return endpoint(ip, port, proto)
}

// textCols picks and merges columns for terminal output.
type textCol struct {
	head string
	get  func(r view.Row, cols map[string]view.Col) string
}

func plain(name, head string) textCol {
	return textCol{head, func(r view.Row, cols map[string]view.Col) string { return cell(cols[name], r[name]) }}
}

var textLayouts = map[string][]textCol{
	"flows": {
		plain("id", "ID"), plain("proto", "PROTO"),
		{"CLIENT", func(r view.Row, _ map[string]view.Col) string {
			return endpointStr(r.Str("client"), r.Int("cport"), r.Int("proto"))
		}},
		{"SERVER", func(r view.Row, _ map[string]view.Col) string {
			return endpointStr(r.Str("server"), r.Int("sport"), r.Int("proto"))
		}},
		plain("pkts", "PKTS"), plain("bytes_out", "OUT"), plain("bytes_in", "IN"), plain("retrans", "RETX"),
		plain("state", "STATE"), plain("start", "START"), plain("duration", "DURATION"),
	},
	"hosts": {
		plain("ip", "IP"), plain("bytes_sent", "SENT"), plain("bytes_recv", "RECV"), plain("pkts_sent", "PKTS OUT"),
		plain("pkts_recv", "PKTS IN"), plain("flows_out", "FLOWS OUT"), plain("flows_in", "FLOWS IN"), plain("macs", "MAC"),
	},
	"dns": {
		plain("frame", "FRAME"), plain("time", "TIME"), plain("src", "SRC"), plain("dst", "DST"),
		{"Q/R", func(r view.Row, _ map[string]view.Col) string {
			if r.Int("response") != 0 {
				return "resp"
			}
			return "query"
		}},
		plain("qtype", "TYPE"), plain("qname", "NAME"),
		{"RCODE", func(r view.Row, cols map[string]view.Col) string {
			if r.Int("response") == 0 {
				return ""
			}
			return cell(cols["rcode"], r["rcode"])
		}},
		plain("answers", "ANSWERS"),
	},
	"packets": {
		plain("frame", "FRAME"), plain("time", "TIME"),
		{"SOURCE", func(r view.Row, _ map[string]view.Col) string {
			return endpointStr(r.Str("src"), r.Int("sport"), r.Int("proto"))
		}},
		{"DESTINATION", func(r view.Row, _ map[string]view.Col) string {
			return endpointStr(r.Str("dst"), r.Int("dport"), r.Int("proto"))
		}},
		{"PROTO", func(r view.Row, cols map[string]view.Col) string {
			if r.Int("flow") == 0 {
				return "non-IP"
			}
			return cell(cols["proto"], r["proto"])
		}},
		plain("len", "LEN"), plain("flags", "FLAGS"), plain("flow", "FLOW"),
	},
	"findings": {
		plain("id", "ID"), {"SEVERITY", func(r view.Row, _ map[string]view.Col) string { return strings.ToUpper(r.Str("severity")) }},
		plain("title", "FINDING"), plain("count", "COUNT"), plain("first", "FIRST"),
	},
	"http": {
		plain("id", "ID"), plain("time", "TIME"), plain("client", "CLIENT"),
		{"SERVER", func(r view.Row, _ map[string]view.Col) string { return endpointStr(r.Str("server"), r.Int("port"), 6) }},
		plain("method", "METHOD"), plain("host", "HOST"), {"URI", func(r view.Row, _ map[string]view.Col) string { return clip(r.Str("uri"), 60) }},
		{"STATUS", func(r view.Row, _ map[string]view.Col) string {
			if r.Int("status") == 0 {
				return "-"
			}
			return strconv.FormatInt(r.Int("status"), 10)
		}},
		plain("kind", "TYPE"), plain("resp_len", "SIZE"), {"USER AGENT", func(r view.Row, _ map[string]view.Col) string { return clip(r.Str("user_agent"), 40) }},
	},
	"tls": {
		plain("id", "ID"), plain("time", "TIME"), plain("client", "CLIENT"),
		{"SERVER", func(r view.Row, _ map[string]view.Col) string { return endpointStr(r.Str("server"), r.Int("port"), 6) }},
		plain("sni", "SNI"), plain("version", "VERSION"), plain("ja4", "JA4"),
		{"CERTIFICATE", func(r view.Row, _ map[string]view.Col) string {
			s := clip(r.Str("cert_subject"), 40)
			if r.Int("self_signed") != 0 {
				s += " (self-signed)"
			}
			return s
		}},
	},
	"ai": {
		plain("kind", "KIND"), plain("score", "SCORE"), plain("count", "SEEN"),
		{"UNUSUAL", func(r view.Row, _ map[string]view.Col) string {
			if r.Int("unusual") != 0 {
				return "yes"
			}
			return ""
		}},
		{"ITEM", func(r view.Row, _ map[string]view.Col) string { return clip(r.Str("text"), 70) }}, plain("group_size", "GROUP"),
	},
	"ports": {
		{"PORT", func(r view.Row, _ map[string]view.Col) string {
			return strconv.FormatInt(r.Int("port"), 10) + "/" + strings.ToLower(decode.ProtoName(uint8(r.Int("proto"))))
		}},
		plain("flows", "FLOWS"), plain("clients", "CLIENTS"), plain("servers", "SERVERS"), plain("bytes", "BYTES"),
		plain("answered", "ANSWERED"), plain("rejected", "REJECTED"),
	},
}

func printResult(w, stderr io.Writer, res *view.Result, l *listFlags) error {
	switch {
	case l.asJSON:
		out := make([]map[string]any, 0, len(res.Rows))
		for _, r := range res.Rows {
			m := map[string]any{}
			for k, v := range r {
				m[k] = v
			}
			m["ws_filter"] = res.View.WS(r)
			out = append(out, m)
		}
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		return enc.Encode(out)
	case l.asCSV:
		cw := csv.NewWriter(w)
		head := []string{}
		for _, c := range res.Cols {
			head = append(head, c.Name)
		}
		cw.Write(append(head, "ws_filter"))
		for _, r := range res.Rows {
			rec := make([]string, 0, len(res.Cols)+1)
			for _, c := range res.Cols {
				if r[c.Name] == nil {
					rec = append(rec, "")
				} else {
					rec = append(rec, csvSafe(fmt.Sprint(r[c.Name])))
				}
			}
			cw.Write(append(rec, res.View.WS(r)))
		}
		cw.Flush()
		return cw.Error()
	}
	cols := map[string]view.Col{}
	for _, c := range res.Cols {
		cols[c.Name] = c
	}
	layout := textLayouts[res.View.Name]
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	var head []string
	for _, c := range layout {
		head = append(head, c.head)
	}
	if l.ws {
		head = append(head, "WIRESHARK FILTER")
	}
	fmt.Fprintln(tw, strings.Join(head, "\t"))
	for _, r := range res.Rows {
		var vals []string
		for _, c := range layout {
			vals = append(vals, termSafe(c.get(r, cols)))
		}
		if l.ws {
			vals = append(vals, res.View.WS(r))
		}
		fmt.Fprintln(tw, strings.Join(vals, "\t"))
	}
	tw.Flush()
	if int64(len(res.Rows)) < res.Total {
		fmt.Fprintf(stderr, "  showing %d of %d (use --limit N or --all)\n", len(res.Rows), res.Total)
	} else if res.Total == 0 {
		fmt.Fprintln(stderr, "  no matches")
	}
	return nil
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n-3] + "..."
	}
	return s
}

// termSafe strips control characters so captured data cannot move the
// cursor or change the terminal. Tabs would break the columns.
func termSafe(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return '?'
		}
		return r
	}, s)
}

// csvSafe stops spreadsheet formula injection from captured text.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		if _, err := strconv.ParseFloat(s, 64); err != nil {
			return "'" + s
		}
	}
	return s
}

// ---------- commands ----------

func cmdList(ctx context.Context, name string, args []string, stdout, stderr io.Writer) error {
	v := view.ByName[name]
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	var l listFlags
	l.register(fs)
	var proto, state, host, qname, rcode, severity, kind, sni string
	port, flowID := -1, 0
	switch name {
	case "flows":
		fs.StringVar(&proto, "proto", "", "tcp, udp, icmp, icmpv6 or a number")
		fs.StringVar(&state, "state", "", "closed, reset, rejected, no-reply, established, midstream, partial, bidir, oneway")
		fs.StringVar(&host, "host", "", "IP or CIDR on either side")
		fs.IntVar(&port, "port", -1, "port on either side")
	case "ports":
		fs.StringVar(&proto, "proto", "", "tcp or udp")
		fs.StringVar(&host, "host", "", "IP or CIDR on either side")
	case "dns":
		fs.StringVar(&qname, "qname", "", "query name (regular expression)")
		fs.StringVar(&rcode, "rcode", "", "NOERROR, NXDOMAIN, SERVFAIL, REFUSED or a number")
		fs.StringVar(&host, "host", "", "IP or CIDR as source or destination")
	case "packets":
		fs.IntVar(&flowID, "flow", 0, "only this flow ID")
	case "findings":
		fs.StringVar(&severity, "severity", "", "high, medium, low or info (and more severe)")
	case "http":
		fs.StringVar(&host, "host", "", "IP or CIDR as client or server")
		fs.StringVar(&kind, "kind", "", "response body type: pe, elf, zip, html, ...")
		fs.IntVar(&flowID, "flow", 0, "only this flow ID")
	case "tls":
		fs.StringVar(&host, "host", "", "IP or CIDR as client or server")
		fs.StringVar(&sni, "sni", "", "server name (regular expression)")
		fs.IntVar(&flowID, "flow", 0, "only this flow ID")
	}
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError{fmt.Sprintf("usage: tat %s <file.pcap|case> [flags]   (tat %s -h for flags)", name, name)}
	}
	var extra []view.Cond
	q := strconv.Quote
	if proto != "" {
		extra = append(extra, view.Cond("flow.proto == "+q(proto)))
	}
	if state != "" {
		extra = append(extra, view.Cond("flow.state == "+q(state)))
	}
	if host != "" {
		switch name {
		case "dns":
			extra = append(extra, view.Cond("(dns.src == "+q(host)+" or dns.dst == "+q(host)+")"))
		case "http", "tls":
			extra = append(extra, view.Cond(name+".ip == "+q(host)))
		default:
			extra = append(extra, view.Cond("flow.ip == "+q(host)))
		}
	}
	if severity != "" {
		var sev []string
		found := false
		for _, s := range detect.Severities {
			sev = append(sev, "finding.severity == "+q(s))
			if s == strings.ToLower(severity) {
				found = true
				break
			}
		}
		if !found {
			return usageError{"--severity: use high, medium, low or info"}
		}
		extra = append(extra, view.Cond("("+strings.Join(sev, " or ")+")"))
	}
	if kind != "" {
		extra = append(extra, view.Cond("http.kind == "+q(kind)))
	}
	if sni != "" {
		extra = append(extra, view.Cond("tls.sni ~ "+q(sni)))
	}
	if port >= 0 {
		extra = append(extra, view.Cond("flow.port == "+strconv.Itoa(port)))
	}
	if qname != "" {
		extra = append(extra, view.Cond("dns.qname ~ "+q(qname)))
	}
	if rcode != "" {
		extra = append(extra, view.Cond("dns.rcode == "+q(rcode)+" and dns.response == true"))
	}
	if flowID > 0 {
		pre := map[string]string{"packets": "packet", "http": "http", "tls": "tls"}[name]
		extra = append(extra, view.Cond(pre+".flow == "+strconv.Itoa(flowID)))
	}
	r, _, _, err := openCase(ctx, pos[0], l.quiet || l.asJSON || l.asCSV, stderr)
	if err != nil {
		return err
	}
	defer r.Close()
	o, err := l.options(r, extra)
	if err != nil {
		return err
	}
	res, err := v.Run(r.DB, o)
	if err != nil {
		return usageError{err.Error()}
	}
	return printResult(stdout, stderr, res, &l)
}

func cmdSearch(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("search", flag.ContinueOnError)
	var l listFlags
	l.register(fs)
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return usageError{`usage: tat search <file.pcap|case> '<filter>'   example: tat search cap.pcap 'flow.sport == 443 and flow.bytes > 1MB'`}
	}
	c, err := query.Compile(pos[1], view.AllFields)
	if err != nil {
		return usageError{err.Error()}
	}
	v, err := view.ForFilter(c.Prefixes)
	if err != nil {
		return usageError{err.Error()}
	}
	r, _, _, err := openCase(ctx, pos[0], l.quiet || l.asJSON || l.asCSV, stderr)
	if err != nil {
		return err
	}
	defer r.Close()
	o, err := l.options(r, []view.Cond{view.Cond(pos[1])})
	if err != nil {
		return err
	}
	res, err := v.Run(r.DB, o)
	if err != nil {
		return usageError{err.Error()}
	}
	if !l.asJSON && !l.asCSV {
		fmt.Fprintf(stdout, "%s matching: %s\n", strings.ToUpper(v.Name), termSafe(pos[1]))
	}
	return printResult(stdout, stderr, res, &l)
}

func cmdFields(stdout io.Writer) error {
	kinds := map[query.Kind]string{
		query.Num: "number", query.Port: "port", query.Bytes: "size (1500, 10KB, 1.5MB, 2GiB)",
		query.Dur: "duration (500ms, 5s, 2m)", query.Time: "time (\"2026-01-01 14:02:00\" UTC)",
		query.IP: "IP or CIDR", query.Str: "text (== exact, ~ regex)", query.Proto: "tcp, udp, icmp, icmpv6, number",
		query.Enum: "name", query.Code: "name or number", query.Bool: "true/false", query.Flag: "SYN ACK FIN RST PSH URG ECE CWR",
		query.MAC: "MAC address",
	}
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	last := ""
	for _, name := range view.Fields("finding", "flow", "host", "dns", "http", "tls", "packet", "ai") {
		if pre, _, _ := strings.Cut(name, "."); pre != last {
			if last != "" {
				fmt.Fprintln(tw, "\t\t")
			}
			fmt.Fprintf(tw, "%s\tVALUE\tMEANING\n", strings.ToUpper(pre)+" FIELDS")
			last = pre
		}
		f := view.AllFields[name]
		desc := kinds[f.Kind]
		if f.Kind == query.Enum {
			desc = strings.Join(f.Values, ", ")
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\n", name, desc, f.Help)
	}
	tw.Flush()
	fmt.Fprint(stdout, `
Operators: == != < <= > >= ~ (regex) !~    Logic: and or not ( )   also && || !
Examples:
  tat search cap.pcap 'flow.sport == 443 and flow.bytes > 1MB'
  tat search cap.pcap 'dns.qname ~ "\.xyz$" or dns.rcode == NXDOMAIN'
  tat search cap.pcap 'flow.ip == 10.0.0.0/8 and flow.state == rejected'
  tat search cap.pcap 'packet.flag == SYN and flow.sport == 22'
  tat search cap.pcap 'http.kind == pe or http.user_agent ~ "(?i)powershell"'
  tat search cap.pcap 'tls.self_signed == true and tls.ip != 10.0.0.0/8'
One search uses one table (flow, host, dns, http, tls, finding), or packet with flow.
`)
	return nil
}
