package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"text/tabwriter"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/frame"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/view"
)

type peer struct {
	IP    string `json:"ip"`
	Flows int64  `json:"flows"`
	Bytes int64  `json:"bytes"`
}

func cmdPivot(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("pivot", flag.ContinueOnError)
	limit := fs.Int("limit", 10, "rows per section")
	asJSON := fs.Bool("json", false, "JSON output")
	quiet := fs.Bool("quiet", false, "no progress output")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 3 || pos[1] != "ip" {
		return usageError{"usage: tat pivot <file.pcap|case> ip <address> [--limit N] [--json]"}
	}
	a, err := netip.ParseAddr(pos[2])
	if err != nil {
		return usageError{fmt.Sprintf("%q is not an IP address", pos[2])}
	}
	ip := a.Unmap().String()
	r, _, _, err := openCase(ctx, pos[0], *quiet || *asJSON, stderr)
	if err != nil {
		return err
	}
	defer r.Close()

	run := func(v *view.View, filter string) (*view.Result, error) {
		return v.Run(r.DB, view.Options{Filter: filter, Limit: *limit})
	}
	q := strconv.Quote(ip)
	host, err := run(view.Hosts, "host.ip == "+q)
	if err != nil {
		return err
	}
	if len(host.Rows) == 0 {
		return fmt.Errorf("%s does not appear in this capture", ip)
	}
	used, err := run(view.Ports, "flow.client == "+q)
	if err != nil {
		return err
	}
	offered, err := run(view.Ports, "flow.server == "+q)
	if err != nil {
		return err
	}
	flows, err := run(view.Flows, "flow.ip == "+q)
	if err != nil {
		return err
	}
	queries, err := run(view.DNS, "dns.src == "+q+" and dns.response == false")
	if err != nil {
		return err
	}
	// Responses whose answers contain this address: which names point here.
	ansRe := `(^|; )(A|AAAA) ` + regexp.QuoteMeta(ip) + `(;|$)`
	names, err := run(view.DNS, "dns.response == true and dns.answers ~ "+strconv.Quote(ansRe))
	if err != nil {
		return err
	}
	finds, err := run(view.Findings, "finding.host == "+q+" or finding.peer == "+q)
	if err != nil {
		return err
	}
	webs, err := run(view.HTTP, "http.ip == "+q)
	if err != nil {
		return err
	}
	tlss, err := run(view.TLS, "tls.ip == "+q)
	if err != nil {
		return err
	}
	var peers []peer
	rows, err := r.DB.Query(`SELECT peer, COUNT(*), SUM(b) FROM (
		SELECT server AS peer, bytes_out + bytes_in AS b FROM flows WHERE client = ?
		UNION ALL
		SELECT client AS peer, bytes_out + bytes_in AS b FROM flows WHERE server = ?)
		GROUP BY peer ORDER BY SUM(b) DESC, peer LIMIT ?`, ip, ip, *limit)
	if err != nil {
		return err
	}
	for rows.Next() {
		var p peer
		if err := rows.Scan(&p.IP, &p.Flows, &p.Bytes); err != nil {
			rows.Close()
			return err
		}
		peers = append(peers, p)
	}
	rows.Close()

	if *asJSON {
		js := func(res *view.Result) []view.Row {
			out := make([]view.Row, 0, len(res.Rows))
			for _, row := range res.Rows {
				m := view.Row{}
				for k, v := range row {
					m[k] = v
				}
				m["ws_filter"] = res.View.WS(row)
				out = append(out, m)
			}
			return out
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		return enc.Encode(map[string]any{
			"ip": ip, "host": js(host)[0], "peers": peers, "ports_used": js(used), "ports_offered": js(offered),
			"flows": js(flows), "flows_total": flows.Total, "dns_queries": js(queries), "dns_names": js(names),
			"findings": js(finds), "http": js(webs), "tls": js(tlss),
			"ws_filter": view.Hosts.WS(host.Rows[0]),
		})
	}

	l := &listFlags{}
	h := host.Rows[0]
	fmt.Fprintf(stdout, "HOST %s\n", ip)
	fmt.Fprintf(stdout, "  sent %s in %d packets, received %s in %d packets\n",
		human(h.Int("bytes_sent")), h.Int("pkts_sent"), human(h.Int("bytes_recv")), h.Int("pkts_recv"))
	fmt.Fprintf(stdout, "  started %d flows, answered %d flows\n", h.Int("flows_out"), h.Int("flows_in"))
	fmt.Fprintf(stdout, "  seen %s -> %s\n", ts(h.Int("first")), ts(h.Int("last")))
	if m := h.Str("macs"); m != "" {
		fmt.Fprintf(stdout, "  MAC %s\n", m)
	}
	fmt.Fprintf(stdout, "  wireshark: %s\n", view.Hosts.WS(h))

	section(stdout, "PEERS (by bytes)")
	tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "IP\tFLOWS\tBYTES")
	for _, p := range peers {
		fmt.Fprintf(tw, "%s\t%d\t%s\n", p.IP, p.Flows, human(p.Bytes))
	}
	tw.Flush()
	for _, s := range []struct {
		title string
		res   *view.Result
	}{
		{"FINDINGS", finds},
		{"PORTS IT CONNECTED TO", used}, {"PORTS IT ANSWERED ON", offered},
		{fmt.Sprintf("FLOWS (%d total, by bytes)", flows.Total), flows},
		{"DNS QUERIES IT SENT", queries}, {"DNS NAMES THAT RESOLVED TO IT", names},
		{"HTTP", webs}, {"TLS", tlss},
	} {
		if len(s.res.Rows) == 0 {
			continue
		}
		section(stdout, s.title)
		printResult(stdout, io.Discard, s.res, l)
	}
	return nil
}

// ---------- show ----------

func cmdShow(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("show", flag.ContinueOnError)
	pcapOverride := fs.String("pcap", "", "read bytes from this file instead of the ingested path")
	maxBytes := fs.Int("max", 2048, "bytes of hex dump to print (0 = all)")
	quiet := fs.Bool("quiet", false, "no progress output")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		return usageError{"usage: tat show <file.pcap|case> <frame number> [--max N] [--pcap PATH]"}
	}
	n, err := strconv.ParseInt(pos[1], 10, 64)
	if err != nil || n < 1 {
		return usageError{fmt.Sprintf("%q is not a frame number", pos[1])}
	}
	r, _, argPcap, err := openCase(ctx, pos[0], *quiet, stderr)
	if err != nil {
		return err
	}
	defer r.Close()

	// Read bytes from, in order: --pcap, the file named on the command
	// line, or the path recorded at ingest.
	path, recorded := metaStr(r, "pcap_path"), true
	if argPcap != "" {
		path, recorded = argPcap, false
	}
	if *pcapOverride != "" {
		path, recorded = *pcapOverride, false
	}
	d, err := frame.Load(r.DB, n, path, recorded)
	if err != nil {
		return err
	}
	if d.Warning != "" {
		fmt.Fprintln(stderr, "  warning:", d.Warning)
	}
	fmt.Fprintf(stdout, "FRAME %d  %s  %d bytes captured, %d on wire, link type %d\n", n, ts(d.TS), d.CapLen, d.OrigLen, d.Link)
	for _, l := range d.Lines {
		fmt.Fprintln(stdout, "  "+l)
	}
	if d.FlowID != 0 {
		fmt.Fprintf(stdout, "  flow %d\n", d.FlowID)
	}
	fmt.Fprintf(stdout, "  wireshark: frame.number==%d\n\n", n)
	dump := d.Data
	if *maxBytes > 0 && len(dump) > *maxBytes {
		dump = dump[:*maxBytes]
	}
	stdout.Write([]byte(hex.Dump(dump))) // hex.Dump prints only printable ASCII
	if len(dump) < len(d.Data) {
		fmt.Fprintf(stdout, "  ... %d more bytes (use --max 0)\n", len(d.Data)-len(dump))
	}
	return nil
}
