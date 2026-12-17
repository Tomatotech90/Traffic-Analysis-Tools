// Package detect runs the built-in detections over a loaded case and
// writes the findings table. Every rule is plain SQL plus a little Go
// arithmetic over the tables ingest wrote, with fixed thresholds listed
// below, so a result can always be traced back to the rows behind it:
// each finding names the tab and the tat filter that show its evidence,
// and a Wireshark display filter for the same traffic.
package detect

import (
	"database/sql"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Thresholds. Changing one changes what the rule reports, nothing else.
var (
	ScanPorts       = 20   // distinct ports one source tries on one target
	SweepHosts      = 20   // distinct targets one source tries on one port
	BeaconMin       = 8    // connections in a series
	BeaconMaxCV     = 0.15 // gap jitter (standard deviation / mean)
	BeaconMinGap    = 2 * time.Second
	TunnelNames     = 30          // distinct names under one domain
	TunnelAvgLen    = 20.0        // average length of the part left of the domain
	TunnelEntropy   = 4.0         // bits per character of that part
	LongLabel       = 45          // one DNS label this long is unusual
	NXMin           = 20          // NXDOMAIN answers to one client
	NXNames         = 10          // ... for at least this many names
	LongConn        = time.Hour   // TCP connection duration
	UploadBytes     = int64(10e6) // payload sent from a local to an internet host
	UploadRatio     = 3.0         // sent / received
	RetransShare    = 0.05        // retransmitted share of packets
	RetransMin      = 20          // retransmissions on one host pair
	MaxPerRule      = 50          // findings kept per rule
	ignoreBeaconOn  = map[int64]bool{53: true, 123: true, 137: true, 138: true, 67: true, 68: true, 5353: true, 1900: true, 5355: true}
	cleartextPorts  = map[int64]string{21: "FTP", 23: "Telnet", 110: "POP3", 143: "IMAP", 513: "rlogin", 514: "rsh", 512: "rexec"}
	suspiciousPorts = map[int64]string{4444: "Metasploit default", 1337: "", 31337: "Back Orifice", 6666: "IRC", 6667: "IRC",
		6668: "IRC", 6669: "IRC", 9001: "Tor", 9030: "Tor", 5555: "Android debug", 1080: "SOCKS proxy", 3389: "Remote Desktop",
		5900: "VNC", 2323: "Telnet (alternate)", 4445: "", 8888: ""}
	commonPorts = map[int64]bool{20: true, 21: true, 22: true, 25: true, 53: true, 80: true, 110: true, 123: true, 143: true,
		443: true, 465: true, 587: true, 853: true, 993: true, 995: true, 3478: true, 5222: true, 5223: true, 5228: true,
		8080: true, 8443: true, 1935: true, 19302: true, 3479: true, 3480: true, 3481: true, 5349: true, 4500: true, 500: true}
)

// Severities, most urgent first.
var Severities = []string{"high", "medium", "low", "info"}

// Finding is one row of the findings table.
type Finding struct {
	Rule     string
	Severity string
	Title    string
	Detail   string
	First    int64
	Last     int64
	Host     string
	Peer     string
	Tab      string
	Filter   string
	WS       string
	Search   string // plain text that finds the evidence where filters are not available
	Count    int64
}

// Rules lists every rule with a one-line description (tat rules).
var Rules = []struct{ ID, Severity, Desc string }{
	{"port-scan", "high", fmt.Sprintf("one source tries %d or more ports on one target, most of them refused or unanswered", ScanPorts)},
	{"host-sweep", "high", fmt.Sprintf("one source tries one port on %d or more targets, most of them refused or unanswered", SweepHosts)},
	{"beacon", "medium", fmt.Sprintf("%d or more connections to the same service at a steady interval (jitter under %.0f%%)", BeaconMin, BeaconMaxCV*100)},
	{"dns-tunnel", "high", fmt.Sprintf("%d or more distinct long or random-looking names under one domain", TunnelNames)},
	{"dns-long-name", "medium", fmt.Sprintf("a DNS label of %d characters or more", LongLabel)},
	{"nxdomain", "medium", fmt.Sprintf("one client gets %d or more NXDOMAIN answers for %d or more names (DGA malware or misconfiguration)", NXMin, NXNames)},
	{"exe-download", "high", "an executable (PE, ELF, Mach-O) or script downloaded over plain HTTP"},
	{"cleartext-auth", "medium", "HTTP Basic credentials, or an FTP, Telnet, POP3, IMAP or r-command session, in clear text"},
	{"large-upload", "medium", fmt.Sprintf("a local host sends %s or more to an internet host, %.0f times what it receives", human(UploadBytes), UploadRatio)},
	{"suspicious-port", "medium", "traffic to an internet host on a port known from malware, remote access or anonymizers"},
	{"tls-cert", "medium", "self-signed or expired certificate"},
	{"arp-conflict", "medium", "one local IP address seen with more than one MAC address (ARP spoofing or an address change)"},
	{"long-connection", "low", fmt.Sprintf("a TCP connection that lasts %s or longer", LongConn)},
	{"rare-port", "low", "answered traffic to an internet host on an uncommon port"},
	{"old-tls", "low", "TLS 1.1 or older negotiated"},
	{"http-bare-ip", "low", "HTTP request to an internet host by IP address instead of a name"},
	{"scripted-client", "low", "HTTP from a command-line or scripting tool (curl, wget, Python, PowerShell, Go)"},
	{"retransmissions", "info", fmt.Sprintf("a host pair loses %.0f%% or more of its packets (%d or more retransmissions)", RetransShare*100, RetransMin)},
}

type runner struct {
	db  *sql.DB
	out []Finding
}

// Run computes every rule and writes the findings table.
func Run(db *sql.DB) error {
	r := &runner{db: db}
	for _, fn := range []func() error{r.scan, r.sweep, r.beacon, r.dns, r.nxdomain, r.http, r.cleartext,
		r.upload, r.ports, r.tls, r.arp, r.long, r.retrans} {
		if err := fn(); err != nil {
			return err
		}
	}
	return Write(db, r.out)
}

// Write stores findings, most severe first.
func Write(db *sql.DB, fs []Finding) error {
	rank := map[string]int{}
	for i, s := range Severities {
		rank[s] = i
	}
	sort.SliceStable(fs, func(i, j int) bool {
		if rank[fs[i].Severity] != rank[fs[j].Severity] {
			return rank[fs[i].Severity] < rank[fs[j].Severity]
		}
		return fs[i].Count > fs[j].Count
	})
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	st, err := tx.Prepare(`INSERT INTO findings(rule,severity,title,detail,first_ts,last_ts,host,peer,tab,filter,ws_filter,search,count) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		tx.Rollback()
		return err
	}
	for _, f := range fs {
		if _, err := st.Exec(f.Rule, f.Severity, f.Title, f.Detail, f.First, f.Last, f.Host, f.Peer, f.Tab, f.Filter, f.WS, f.Search, f.Count); err != nil {
			st.Close()
			tx.Rollback()
			return err
		}
	}
	st.Close()
	return tx.Commit()
}

func (r *runner) add(f Finding) { r.out = append(r.out, f) }

// query runs q and calls fn for each row.
func (r *runner) query(q string, fn func(*sql.Rows) error, args ...any) error {
	rows, err := r.db.Query(q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := fn(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}

// ---------- helpers ----------

// IsLocal reports a private, loopback, link-local, CGNAT or multicast address.
func IsLocal(ip string) bool {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast() ||
		netip.MustParsePrefix("100.64.0.0/10").Contains(a) || a.IsUnspecified()
}

func wsIP(ip string) string {
	if strings.Contains(ip, ":") {
		return "ipv6.addr"
	}
	return "ip.addr"
}

func wsSrc(ip string) string {
	if strings.Contains(ip, ":") {
		return "ipv6.src==" + ip
	}
	return "ip.src==" + ip
}

func wsDst(ip string) string {
	if strings.Contains(ip, ":") {
		return "ipv6.dst==" + ip
	}
	return "ip.dst==" + ip
}

func q(s string) string { return strconv.Quote(s) }

func protoName(p int64) string {
	switch p {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	}
	return strconv.FormatInt(p, 10)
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

func dur(ns int64) string {
	d := time.Duration(ns)
	if d >= time.Minute {
		return d.Round(time.Second).String()
	}
	return d.Round(100 * time.Millisecond).String()
}

func plural(n int64, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return strconv.FormatInt(n, 10) + " " + many
}

func list(v []string, max int) string {
	if len(v) > max {
		return strings.Join(v[:max], ", ") + fmt.Sprintf(" and %d more", len(v)-max)
	}
	return strings.Join(v, ", ")
}

// ---------- rules ----------

const failed = "f.state IN ('rejected','no-reply','oneway')"

func (r *runner) scan() error {
	n := 0
	return r.query(`SELECT f.client, f.server, COUNT(DISTINCT f.sport), COUNT(*), SUM(CASE WHEN `+failed+` THEN 1 ELSE 0 END),
		MIN(f.first_ts), MAX(f.last_ts), GROUP_CONCAT(DISTINCT CASE WHEN f.state NOT IN ('rejected','no-reply','oneway') THEN f.sport END)
		FROM flows f WHERE f.proto IN (6, 17)
		GROUP BY f.client, f.server
		HAVING COUNT(DISTINCT f.sport) >= ? AND 2 * SUM(CASE WHEN `+failed+` THEN 1 ELSE 0 END) >= COUNT(*)
		ORDER BY COUNT(DISTINCT f.sport) DESC`, func(rows *sql.Rows) error {
		var c, s string
		var ports, flows, bad, first, last int64
		var open sql.NullString
		if err := rows.Scan(&c, &s, &ports, &flows, &bad, &first, &last, &open); err != nil {
			return err
		}
		if n++; n > MaxPerRule {
			return nil
		}
		d := fmt.Sprintf("%s refused or unanswered.", plural(bad, "probe", "probes"))
		if open.String != "" {
			op := strings.Split(open.String, ",")
			sort.Slice(op, func(i, j int) bool { a, _ := strconv.Atoi(op[i]); b, _ := strconv.Atoi(op[j]); return a < b })
			d += " Answered: " + list(op, 15) + "."
		}
		r.add(Finding{Rule: "port-scan", Severity: "high", Count: ports, First: first, Last: last, Host: c, Peer: s, Tab: "flows",
			Title:  fmt.Sprintf("Port scan: %s probed %d ports on %s", c, ports, s),
			Detail: d, Filter: "flow.client == " + q(c) + " and flow.server == " + q(s),
			WS: wsSrc(c) + " && " + wsDst(s)})
		return nil
	}, ScanPorts)
}

func (r *runner) sweep() error {
	n := 0
	return r.query(`SELECT f.client, f.proto, f.sport, COUNT(DISTINCT f.server), SUM(CASE WHEN `+failed+` THEN 1 ELSE 0 END),
		COUNT(*), MIN(f.first_ts), MAX(f.last_ts)
		FROM flows f WHERE f.proto IN (6, 17)
		GROUP BY f.client, f.proto, f.sport
		HAVING COUNT(DISTINCT f.server) >= ? AND 2 * SUM(CASE WHEN `+failed+` THEN 1 ELSE 0 END) >= COUNT(*)
		ORDER BY COUNT(DISTINCT f.server) DESC`, func(rows *sql.Rows) error {
		var c string
		var proto, port, hosts, bad, flows, first, last int64
		if err := rows.Scan(&c, &proto, &port, &hosts, &bad, &flows, &first, &last); err != nil {
			return err
		}
		if n++; n > MaxPerRule {
			return nil
		}
		pn := protoName(proto)
		r.add(Finding{Rule: "host-sweep", Severity: "high", Count: hosts, First: first, Last: last, Host: c, Tab: "flows",
			Title:  fmt.Sprintf("Host sweep: %s tried port %d/%s on %d hosts", c, port, pn, hosts),
			Detail: fmt.Sprintf("%s refused or unanswered out of %d.", plural(bad, "attempt", "attempts"), flows),
			Filter: fmt.Sprintf("flow.client == %s and flow.sport == %d and flow.proto == %s", q(c), port, pn),
			WS:     fmt.Sprintf("%s && %s.dstport==%d", wsSrc(c), pn, port)})
		return nil
	}, SweepHosts)
}

func (r *runner) beacon() error {
	type key struct {
		c, s        string
		port, proto int64
	}
	var cur key
	var starts []int64
	var found []Finding
	flush := func() {
		if len(starts) < BeaconMin || ignoreBeaconOn[cur.port] {
			return
		}
		gaps := make([]float64, 0, len(starts)-1)
		for i := 1; i < len(starts); i++ {
			gaps = append(gaps, float64(starts[i]-starts[i-1]))
		}
		sort.Float64s(gaps)
		// Drop the extreme 10% on each side: one missed or doubled beat
		// should not hide a steady series.
		cut := len(gaps) / 10
		g := gaps[cut : len(gaps)-cut]
		var sum float64
		for _, x := range g {
			sum += x
		}
		mean := sum / float64(len(g))
		var v float64
		for _, x := range g {
			v += (x - mean) * (x - mean)
		}
		sd := math.Sqrt(v / float64(len(g)))
		if mean < float64(BeaconMinGap) || sd/mean > BeaconMaxCV {
			return
		}
		pn := protoName(cur.proto)
		found = append(found, Finding{Rule: "beacon", Severity: "medium", Count: int64(len(starts)), First: starts[0],
			Last: starts[len(starts)-1], Host: cur.c, Peer: cur.s, Tab: "flows",
			Title: fmt.Sprintf("Beaconing: %s contacts %s:%d/%s every %s", cur.c, cur.s, cur.port, pn, dur(int64(mean))),
			Detail: fmt.Sprintf("%d connections, interval %s with %s jitter (%.0f%%). Malware check-ins look like this; so do some update and monitoring agents.",
				len(starts), dur(int64(mean)), dur(int64(sd)), 100*sd/mean),
			Filter: fmt.Sprintf("flow.client == %s and flow.server == %s and flow.sport == %d", q(cur.c), q(cur.s), cur.port),
			WS:     fmt.Sprintf("%s && %s && %s.port==%d", wsSrc(cur.c), wsDst(cur.s), pn, cur.port)})
	}
	err := r.query(`SELECT client, server, sport, proto, first_ts FROM flows WHERE proto IN (6, 17)
		ORDER BY client, server, sport, proto, first_ts`, func(rows *sql.Rows) error {
		var k key
		var ts int64
		if err := rows.Scan(&k.c, &k.s, &k.port, &k.proto, &ts); err != nil {
			return err
		}
		if k != cur {
			flush()
			cur, starts = k, starts[:0]
		}
		starts = append(starts, ts)
		return nil
	})
	if err != nil {
		return err
	}
	flush()
	sort.Slice(found, func(i, j int) bool { return found[i].Count > found[j].Count })
	for i, f := range found {
		if i < MaxPerRule {
			r.add(f)
		}
	}
	return nil
}

var twoLevel = map[string]bool{"co": true, "com": true, "net": true, "org": true, "gov": true, "edu": true, "ac": true, "ne": true, "or": true, "go": true}

// BaseDomain is the registered domain of a name, approximately: the last
// two labels, or three under a country code with a generic second level
// (example.co.uk).
func BaseDomain(name string) string {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	l := strings.Split(name, ".")
	if len(l) <= 2 {
		return name
	}
	if len(l[len(l)-1]) == 2 && twoLevel[l[len(l)-2]] {
		return strings.Join(l[len(l)-3:], ".")
	}
	return strings.Join(l[len(l)-2:], ".")
}

func entropy(s string) float64 {
	if s == "" {
		return 0
	}
	var n [256]int
	for i := 0; i < len(s); i++ {
		n[s[i]]++
	}
	var e float64
	for _, c := range n {
		if c > 0 {
			p := float64(c) / float64(len(s))
			e -= p * math.Log2(p)
		}
	}
	return e
}

func (r *runner) dns() error {
	type dom struct {
		names              map[string]bool
		subLen, maxLabel   int
		longName           string
		chars              strings.Builder
		first, last, count int64
		src                map[string]int64
	}
	doms := map[string]*dom{}
	err := r.query(`SELECT qname, src, ts FROM dns WHERE qr = 0 AND qname <> ''`, func(rows *sql.Rows) error {
		var name, src string
		var ts int64
		if err := rows.Scan(&name, &src, &ts); err != nil {
			return err
		}
		n := strings.TrimSuffix(strings.ToLower(name), ".")
		if strings.HasSuffix(n, ".arpa") || strings.HasSuffix(n, ".local") || !strings.Contains(n, ".") {
			return nil
		}
		base := BaseDomain(n)
		d := doms[base]
		if d == nil {
			d = &dom{names: map[string]bool{}, src: map[string]int64{}, first: ts}
			doms[base] = d
		}
		d.count++
		d.src[src]++
		if ts < d.first {
			d.first = ts
		}
		if ts > d.last {
			d.last = ts
		}
		for _, l := range strings.Split(n, ".") {
			if len(l) > d.maxLabel {
				d.maxLabel, d.longName = len(l), n
			}
		}
		if !d.names[n] && len(d.names) < 100000 {
			d.names[n] = true
			sub := strings.TrimSuffix(strings.TrimSuffix(n, base), ".")
			d.subLen += len(sub)
			if d.chars.Len() < 1<<20 {
				d.chars.WriteString(strings.ReplaceAll(sub, ".", ""))
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	var bases []string
	for b := range doms {
		bases = append(bases, b)
	}
	sort.Strings(bases)
	var hi, med []Finding
	for _, b := range bases {
		d := doms[b]
		top, topN := "", int64(0)
		for s, c := range d.src {
			if c > topN || (c == topN && s < top) {
				top, topN = s, c
			}
		}
		n := int64(len(d.names))
		avg := float64(d.subLen) / float64(n)
		ent := entropy(d.chars.String())
		filter := "dns.qname ~ " + q(`(^|\.)`+regexp.QuoteMeta(b)+`\.?$`)
		ws := `dns.qry.name contains "` + b + `"`
		switch {
		case n >= int64(TunnelNames) && (avg >= TunnelAvgLen || ent >= TunnelEntropy):
			hi = append(hi, Finding{Rule: "dns-tunnel", Severity: "high", Count: n, First: d.first, Last: d.last, Host: top, Tab: "dns",
				Title: fmt.Sprintf("Possible DNS tunnel: %d different names under %s", n, b),
				Detail: fmt.Sprintf("%s in total, mostly from %s. The part before %s averages %.0f characters with %.1f bits of entropy per character; data hidden in DNS looks like this.",
					plural(d.count, "query", "queries"), top, b, avg, ent),
				Filter: filter, WS: ws, Search: b})
		case d.maxLabel >= LongLabel:
			med = append(med, Finding{Rule: "dns-long-name", Severity: "medium", Count: d.count, First: d.first, Last: d.last, Host: top, Tab: "dns",
				Title:  fmt.Sprintf("Unusually long DNS name under %s", b),
				Detail: fmt.Sprintf("A label of %d characters, for example %s.", d.maxLabel, trim(d.longName, 120)),
				Filter: filter, WS: ws, Search: b})
		}
	}
	sort.SliceStable(hi, func(i, j int) bool { return hi[i].Count > hi[j].Count })
	for _, f := range append(capN(hi), capN(med)...) {
		r.add(f)
	}
	return nil
}

func capN(f []Finding) []Finding {
	if len(f) > MaxPerRule {
		return f[:MaxPerRule]
	}
	return f
}

func trim(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

func (r *runner) nxdomain() error {
	n := 0
	return r.query(`SELECT dst, COUNT(*), COUNT(DISTINCT qname), MIN(ts), MAX(ts) FROM dns
		WHERE qr = 1 AND rcode = 3 GROUP BY dst HAVING COUNT(*) >= ? AND COUNT(DISTINCT qname) >= ?
		ORDER BY COUNT(*) DESC`, func(rows *sql.Rows) error {
		var c string
		var cnt, names, first, last int64
		if err := rows.Scan(&c, &cnt, &names, &first, &last); err != nil {
			return err
		}
		if n++; n > MaxPerRule {
			return nil
		}
		r.add(Finding{Rule: "nxdomain", Severity: "medium", Count: cnt, First: first, Last: last, Host: c, Tab: "dns",
			Title:  fmt.Sprintf("%s got %d NXDOMAIN answers for %d names", c, cnt, names),
			Detail: "Malware that generates domain names (DGA) fails most lookups like this; a broken search domain or typo does too.",
			Filter: "dns.dst == " + q(c) + " and dns.rcode == NXDOMAIN and dns.response == true",
			WS:     wsDst(c) + " && dns.flags.rcode==3", Search: "NXDOMAIN"})
		return nil
	}, NXMin, NXNames)
}

var scriptUA = regexp.MustCompile(`(?i)^(curl|wget|python-requests|python-urllib|python/|go-http-client|powershell|windowspowershell|libwww-perl|java/|okhttp|axios|node-fetch|httpie|aria2|bitsadmin|certutil|microsoft bits)`)

func (r *runner) http() error {
	var execs, bare, scripted []Finding
	seenUA := map[string]*Finding{}
	seenIP := map[string]*Finding{}
	err := r.query(`SELECT id, flow_id, frame, ts, client, server, sport, method, host, uri, user_agent, status, resp_kind,
		resp_len, resp_sha256, filename, resp_type FROM http ORDER BY id`, func(rows *sql.Rows) error {
		var id, flow, frame, ts, sport, status, rlen int64
		var c, s, method, host, uri, ua, kind, sha, fname, rtype string
		if err := rows.Scan(&id, &flow, &frame, &ts, &c, &s, &sport, &method, &host, &uri, &ua, &status, &kind, &rlen, &sha, &fname, &rtype); err != nil {
			return err
		}
		name := fname
		if name == "" {
			name = uri
			if i := strings.IndexAny(name, "?#"); i >= 0 {
				name = name[:i]
			}
			name = name[strings.LastIndex(name, "/")+1:]
		}
		lower := strings.ToLower(name)
		isScript := kind == "script" || strings.HasSuffix(lower, ".ps1") || strings.HasSuffix(lower, ".vbs") ||
			strings.HasSuffix(lower, ".hta") || strings.HasSuffix(lower, ".bat")
		if status >= 200 && status < 300 && rlen > 0 && (kind == "pe" || kind == "elf" || kind == "macho" || isScript) {
			what := map[string]string{"pe": "Windows executable", "elf": "Linux executable", "macho": "macOS executable"}[kind]
			if what == "" {
				what = "script"
			}
			execs = append(execs, Finding{Rule: "exe-download", Severity: "high", Count: 1, First: ts, Last: ts, Host: c, Peer: s, Tab: "http",
				Title:  fmt.Sprintf("%s downloaded over HTTP: %s from %s", strings.ToUpper(what[:1])+what[1:], trim(name, 80), firstNonEmpty(host, s)),
				Detail: fmt.Sprintf("%s, %s, sha256 %s. Frame %d. Save it with: tat carve <case> --flow %d", what, human(rlen), sha, frame, flow),
				Filter: fmt.Sprintf("http.flow == %d", flow), WS: fmt.Sprintf("frame.number==%d", frame), Search: trim(name, 80)})
		}
		if method != "" && !IsLocal(s) && (host == "" || hostIsIP(host)) {
			k := c + "|" + s
			if f := seenIP[k]; f != nil {
				f.Count++
				f.Last = ts
			} else {
				bare = append(bare, Finding{Rule: "http-bare-ip", Severity: "low", Count: 1, First: ts, Last: ts, Host: c, Peer: s, Tab: "http",
					Title:  fmt.Sprintf("HTTP to a bare IP address: %s to %s", c, s),
					Detail: "Web traffic normally names a host. Malware and scanners often talk to an IP address directly.",
					Filter: "http.client == " + q(c) + " and http.server == " + q(s), WS: wsSrc(c) + " && " + wsDst(s) + " && http.request"})
				seenIP[k] = &bare[len(bare)-1]
			}
		}
		if m := scriptUA.FindString(ua); m != "" {
			k := c + "|" + strings.ToLower(m)
			if f := seenUA[k]; f != nil {
				f.Count++
				f.Last = ts
			} else {
				scripted = append(scripted, Finding{Rule: "scripted-client", Severity: "low", Count: 1, First: ts, Last: ts, Host: c, Tab: "http",
					Title:  fmt.Sprintf("Scripted HTTP client on %s: %s", c, trim(ua, 60)),
					Detail: "Command-line and scripting tools are common in attacks (download cradles); also in admin scripts and updaters.",
					Filter: "http.client == " + q(c) + " and http.user_agent ~ " + q("(?i)^"+regexp.QuoteMeta(m)),
					WS:     wsSrc(c) + ` && http.user_agent contains "` + m + `"`, Search: m})
				seenUA[k] = &scripted[len(scripted)-1]
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, set := range [][]Finding{execs, bare, scripted} {
		for _, f := range capN(set) {
			r.add(f)
		}
	}
	return nil
}

// hostIsIP reports a Host header that is an address, with or without a port.
func hostIsIP(h string) bool {
	if ap, err := netip.ParseAddrPort(h); err == nil && ap.IsValid() {
		return true
	}
	_, err := netip.ParseAddr(strings.Trim(h, "[]"))
	return err == nil
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func (r *runner) cleartext() error {
	err := r.query(`SELECT client, server, basic_user, COUNT(*), MIN(ts), MAX(ts), MIN(host) FROM http
		WHERE auth = 'Basic' OR auth = 'basic' GROUP BY client, server, basic_user ORDER BY COUNT(*) DESC LIMIT ?`, func(rows *sql.Rows) error {
		var c, s, user, host string
		var cnt, first, last int64
		if err := rows.Scan(&c, &s, &user, &cnt, &first, &last, &host); err != nil {
			return err
		}
		r.add(Finding{Rule: "cleartext-auth", Severity: "medium", Count: cnt, First: first, Last: last, Host: c, Peer: s, Tab: "http",
			Title:  fmt.Sprintf("Clear-text HTTP Basic login as %q to %s", user, firstNonEmpty(host, s)),
			Detail: "Anyone on the path can read the password (tat does not store it; open the request in Wireshark to see it).",
			Filter: "http.client == " + q(c) + " and http.server == " + q(s) + " and http.auth == Basic",
			WS:     wsSrc(c) + " && " + wsDst(s) + " && http.authorization", Search: "Basic"})
		return nil
	}, MaxPerRule)
	if err != nil {
		return err
	}
	var ports []string
	for p := range cleartextPorts {
		ports = append(ports, strconv.FormatInt(p, 10))
	}
	sort.Strings(ports)
	return r.query(`SELECT client, server, sport, COUNT(*), MIN(first_ts), MAX(last_ts), SUM(payload_out + payload_in) FROM flows
		WHERE proto = 6 AND sport IN (`+strings.Join(ports, ",")+`) AND payload_out > 0 AND payload_in > 0
		GROUP BY client, server, sport ORDER BY COUNT(*) DESC LIMIT ?`, func(rows *sql.Rows) error {
		var c, s string
		var port, cnt, first, last, pay int64
		if err := rows.Scan(&c, &s, &port, &cnt, &first, &last, &pay); err != nil {
			return err
		}
		name := cleartextPorts[port]
		r.add(Finding{Rule: "cleartext-auth", Severity: "medium", Count: cnt, First: first, Last: last, Host: c, Peer: s, Tab: "flows",
			Title:  fmt.Sprintf("Clear-text %s session: %s to %s", name, c, s),
			Detail: fmt.Sprintf("%s, %s of data. %s sends user names and passwords unencrypted.", plural(cnt, "connection", "connections"), human(pay), name),
			Filter: fmt.Sprintf("flow.client == %s and flow.server == %s and flow.sport == %d", q(c), q(s), port),
			WS:     fmt.Sprintf("%s && %s && tcp.port==%d", wsSrc(c), wsDst(s), port)})
		return nil
	}, MaxPerRule)
}

func (r *runner) upload() error {
	var out []Finding
	err := r.query(`SELECT client, server, SUM(payload_out), SUM(payload_in), COUNT(*), MIN(first_ts), MAX(last_ts) FROM flows
		GROUP BY client, server HAVING SUM(payload_out) >= ?`, func(rows *sql.Rows) error {
		var c, s string
		var out_, in, cnt, first, last int64
		if err := rows.Scan(&c, &s, &out_, &in, &cnt, &first, &last); err != nil {
			return err
		}
		if !IsLocal(c) || IsLocal(s) || float64(out_) < UploadRatio*float64(in) {
			return nil
		}
		out = append(out, Finding{Rule: "large-upload", Severity: "medium", Count: out_, First: first, Last: last, Host: c, Peer: s, Tab: "flows",
			Title:  fmt.Sprintf("Large upload: %s sent %s to %s", c, human(out_), s),
			Detail: fmt.Sprintf("It received %s back over %s. Data theft looks like this; so do backups and cloud sync.", human(in), plural(cnt, "flow", "flows")),
			Filter: "flow.client == " + q(c) + " and flow.server == " + q(s), WS: wsSrc(c) + " && " + wsDst(s)})
		return nil
	}, UploadBytes)
	if err != nil {
		return err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Count > out[j].Count })
	for _, f := range capN(out) {
		r.add(f)
	}
	return nil
}

func (r *runner) ports() error {
	var sus, rare []Finding
	err := r.query(`SELECT client, server, sport, proto, COUNT(*), MIN(first_ts), MAX(last_ts), SUM(payload_out + payload_in) FROM flows
		WHERE proto IN (6, 17) AND pkts_in > 0 AND payload_out + payload_in > 0
		GROUP BY client, server, sport, proto ORDER BY client, server, sport`, func(rows *sql.Rows) error {
		var c, s string
		var port, proto, cnt, first, last, pay int64
		if err := rows.Scan(&c, &s, &port, &proto, &cnt, &first, &last, &pay); err != nil {
			return err
		}
		if IsLocal(s) || commonPorts[port] || cleartextPorts[port] != "" {
			return nil
		}
		pn := protoName(proto)
		f := Finding{Count: cnt, First: first, Last: last, Host: c, Peer: s, Tab: "flows",
			Filter: fmt.Sprintf("flow.client == %s and flow.server == %s and flow.sport == %d", q(c), q(s), port),
			WS:     fmt.Sprintf("%s && %s && %s.port==%d", wsSrc(c), wsDst(s), pn, port)}
		if why, ok := suspiciousPorts[port]; ok {
			f.Rule, f.Severity = "suspicious-port", "medium"
			f.Title = fmt.Sprintf("Traffic on port %d/%s: %s to %s", port, pn, c, s)
			f.Detail = fmt.Sprintf("%s, %s of data.", plural(cnt, "flow", "flows"), human(pay))
			if why != "" {
				f.Detail += " Port " + strconv.FormatInt(port, 10) + " is the " + why + " port."
			} else {
				f.Detail += " The port is popular with backdoors and attack tools."
			}
			sus = append(sus, f)
			return nil
		}
		if port < 1024 || proto != 6 {
			return nil // low ports are services; UDP high ports are mostly media and games
		}
		f.Rule, f.Severity = "rare-port", "low"
		f.Title = fmt.Sprintf("Uncommon port %d/%s: %s to %s", port, pn, c, s)
		f.Detail = fmt.Sprintf("%s, %s of data.", plural(cnt, "flow", "flows"), human(pay))
		rare = append(rare, f)
		return nil
	})
	if err != nil {
		return err
	}
	sort.SliceStable(rare, func(i, j int) bool { return rare[i].Count > rare[j].Count })
	for _, f := range append(capN(sus), capN(rare)...) {
		r.add(f)
	}
	return nil
}

func (r *runner) tls() error {
	var cert, old []Finding
	seen := map[string]bool{}
	err := r.query(`SELECT client, server, sport, sni, version, cert_subject, cert_issuer, cert_not_before, cert_not_after,
		cert_self_signed, cert_sha256, ts, flow_id FROM tls ORDER BY id`, func(rows *sql.Rows) error {
		var c, s, sni, ver, subj, iss, csha string
		var port, nb, na, self, ts, flow int64
		if err := rows.Scan(&c, &s, &port, &sni, &ver, &subj, &iss, &nb, &na, &self, &csha, &ts, &flow); err != nil {
			return err
		}
		name := firstNonEmpty(sni, s)
		if csha != "" && !seen[csha+s] {
			var why string
			switch {
			case na != 0 && ts > na:
				why = "expired on " + time.Unix(0, na).UTC().Format("2006-01-02")
			case nb != 0 && ts < nb:
				why = "not valid until " + time.Unix(0, nb).UTC().Format("2006-01-02")
			case self != 0:
				why = "self-signed"
			}
			if why != "" {
				seen[csha+s] = true
				sev := "medium"
				if IsLocal(s) {
					sev = "low"
				}
				cert = append(cert, Finding{Rule: "tls-cert", Severity: sev, Count: 1, First: ts, Last: ts, Host: c, Peer: s, Tab: "tls",
					Title:  fmt.Sprintf("Certificate %s: %s (%s:%d)", why, name, s, port),
					Detail: fmt.Sprintf("Subject %s, issuer %s. Normal for lab gear; on the internet it can mean interception or a malicious server.", trim(subj, 120), trim(iss, 120)),
					Filter: "tls.server == " + q(s) + " and tls.cert_sha256 == " + q(csha),
					WS:     fmt.Sprintf("%s && tcp.port==%d && tls.handshake.type==11", wsIP(s)+"=="+s, port), Search: csha})
			}
		}
		if ver == "TLS 1.0" || ver == "TLS 1.1" || ver == "SSL 3.0" {
			k := c + s + ver
			if !seen[k] {
				seen[k] = true
				old = append(old, Finding{Rule: "old-tls", Severity: "low", Count: 1, First: ts, Last: ts, Host: c, Peer: s, Tab: "tls",
					Title:  fmt.Sprintf("Outdated %s with %s", ver, name),
					Detail: "Versions before TLS 1.2 have known weaknesses and are disabled by current browsers.",
					Filter: "tls.server == " + q(s) + " and tls.version == " + q(ver), WS: fmt.Sprintf("%s==%s && tls.handshake.type==2", wsIP(s), s), Search: ver})
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, f := range append(capN(cert), capN(old)...) {
		r.add(f)
	}
	return nil
}

func (r *runner) arp() error {
	return r.query(`SELECT hm.ip, COUNT(*), GROUP_CONCAT(hm.mac, ' '), COALESCE(MIN(h.first_ts), 0), COALESCE(MAX(h.last_ts), 0)
		FROM host_macs hm LEFT JOIN hosts h ON h.ip = hm.ip
		GROUP BY hm.ip HAVING COUNT(*) > 1 ORDER BY hm.ip LIMIT 1000`, func(rows *sql.Rows) error {
		var ip, macs string
		var n, first, last int64
		if err := rows.Scan(&ip, &n, &macs, &first, &last); err != nil {
			return err
		}
		a, err := netip.ParseAddr(ip)
		if err != nil || !(a.IsPrivate() || a.IsLinkLocalUnicast()) {
			return nil // addresses behind a router carry the router's MACs
		}
		r.add(Finding{Rule: "arp-conflict", Severity: "medium", Count: n, First: first, Last: last, Host: ip, Tab: "hosts",
			Title:  fmt.Sprintf("%s seen with %d MAC addresses", ip, n),
			Detail: "MACs: " + macs + ". ARP spoofing (a machine in the middle) looks like this; so does a device that changed network cards or a failover pair.",
			Filter: "host.ip == " + q(ip), WS: "arp.src.proto_ipv4==" + ip + " || " + wsIP(ip) + "==" + ip})
		return nil
	})
}

func (r *runner) long() error {
	return r.query(`SELECT client, server, sport, MAX(last_ts - first_ts), COUNT(*), MIN(first_ts), MAX(last_ts) FROM flows
		WHERE proto = 6 AND last_ts - first_ts >= ? GROUP BY client, server, sport
		ORDER BY MAX(last_ts - first_ts) DESC LIMIT ?`, func(rows *sql.Rows) error {
		var c, s string
		var port, d, cnt, first, last int64
		if err := rows.Scan(&c, &s, &port, &d, &cnt, &first, &last); err != nil {
			return err
		}
		r.add(Finding{Rule: "long-connection", Severity: "low", Count: cnt, First: first, Last: last, Host: c, Peer: s, Tab: "flows",
			Title:  fmt.Sprintf("Long connection: %s to %s:%d lasted %s", c, s, port, dur(d)),
			Detail: "Remote shells and tunnels stay open for a long time; so do chat apps, VPNs and push services.",
			Filter: fmt.Sprintf("flow.client == %s and flow.server == %s and flow.sport == %d and flow.duration >= %s", q(c), q(s), port, LongConn),
			WS:     fmt.Sprintf("%s && %s && tcp.port==%d", wsSrc(c), wsDst(s), port)})
		return nil
	}, int64(LongConn), MaxPerRule)
}

func (r *runner) retrans() error {
	return r.query(`SELECT client, server, SUM(retrans_out + retrans_in), SUM(pkts_out + pkts_in), MIN(first_ts), MAX(last_ts) FROM flows
		WHERE proto = 6 GROUP BY client, server
		HAVING SUM(retrans_out + retrans_in) >= ? AND SUM(retrans_out + retrans_in) >= ? * SUM(pkts_out + pkts_in)
		ORDER BY SUM(retrans_out + retrans_in) DESC LIMIT ?`, func(rows *sql.Rows) error {
		var c, s string
		var re, pk, first, last int64
		if err := rows.Scan(&c, &s, &re, &pk, &first, &last); err != nil {
			return err
		}
		r.add(Finding{Rule: "retransmissions", Severity: "info", Count: re, First: first, Last: last, Host: c, Peer: s, Tab: "flows",
			Title:  fmt.Sprintf("Packet loss between %s and %s", c, s),
			Detail: fmt.Sprintf("%d retransmissions in %d packets (%.1f%%). A network problem rather than an attack.", re, pk, 100*float64(re)/float64(pk)),
			Filter: "flow.client == " + q(c) + " and flow.server == " + q(s) + " and flow.retrans > 0",
			WS:     wsIP(c) + "==" + c + " && " + wsIP(s) + "==" + s + " && tcp.analysis.retransmission"})
		return nil
	}, RetransMin, RetransShare, MaxPerRule)
}
