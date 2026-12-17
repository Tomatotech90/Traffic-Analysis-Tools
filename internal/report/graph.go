package report

import (
	"database/sql"
	"net/netip"
	"sort"
	"strconv"
	"strings"
)

// Node is one host on the network map. Grouped nodes stand for every
// host of a subnet that did not make the cut.
type Node struct {
	ID    string `json:"id"`    // IP, or the subnet for a group
	Label string `json:"label"` // DNS name if the capture resolved one
	Bytes int64  `json:"bytes"`
	Flows int64  `json:"flows"`
	Local bool   `json:"local"` // private, loopback or link-local
	DNS   bool   `json:"dns"`   // answered DNS queries in this capture
	Anom  bool   `json:"anom"`  // takes part in a flow with an anomaly
	Group int    `json:"group"` // number of hosts folded into this node; 0 for a single host
	Peers int    `json:"peers"`
}

// Edge is all traffic between two nodes.
type Edge struct {
	A     string   `json:"a"`
	B     string   `json:"b"`
	Flows int64    `json:"flows"`
	Bytes int64    `json:"bytes"`
	Anom  int64    `json:"anom"`  // flows with an anomaly
	Ports []string `json:"ports"` // up to 6 server ports, like "443/tcp"
	First int64    `json:"first"` // unix microseconds
	Last  int64    `json:"last"`
	// Spans are the time intervals (unix microseconds) when this pair was
	// active, merged down to at most maxSpans, so a time range shows only
	// pairs that really talked inside it.
	Spans [][2]int64 `json:"spans"`
}

const maxSpans = 32

// mergeSpans sorts intervals and merges those closer than gap, doubling
// gap until at most maxSpans remain.
func mergeSpans(in [][2]int64, gap int64) [][2]int64 {
	sort.Slice(in, func(i, j int) bool { return in[i][0] < in[j][0] })
	if gap < 1 {
		gap = 1
	}
	for {
		var out [][2]int64
		for _, s := range in {
			if n := len(out); n > 0 && s[0] <= out[n-1][1]+gap {
				if s[1] > out[n-1][1] {
					out[n-1][1] = s[1]
				}
				continue
			}
			out = append(out, s)
		}
		if len(out) <= maxSpans {
			return out
		}
		in, gap = out, gap*2
	}
}

// Graph is the network map.
type Graph struct {
	Nodes      []*Node `json:"nodes"`
	Edges      []*Edge `json:"edges"`
	TotalHosts int     `json:"total_hosts"`
	TotalPairs int     `json:"total_pairs"`
}

func isLocal(a netip.Addr) bool {
	return a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsLinkLocalMulticast() || a.IsMulticast()
}

// subnet folds an address into its /24 (IPv4) or /64 (IPv6).
func subnet(ip string) string {
	a, err := netip.ParseAddr(ip)
	if err != nil {
		return "other"
	}
	bits := 24
	if a.Is6() {
		bits = 64
	}
	p, _ := a.Prefix(bits)
	return p.String()
}

// anomSQL marks a flow with an anomaly. It matches the report's rules.
const anomSQL = "(state IN ('reset','rejected','no-reply') OR retrans_out + retrans_in > 0)"

// BuildGraph aggregates every flow into host pairs, keeps the top maxHosts
// hosts by bytes, folds the rest into one node per subnet, and keeps the
// top maxEdges pairs.
func BuildGraph(db *sql.DB, maxHosts, maxEdges int) (*Graph, error) {
	type pair struct {
		a, b               string
		flows, bytes, anom int64
		first, last        int64
		ports              map[string]int64
	}
	rows, err := db.Query(`SELECT
		CASE WHEN client < server THEN client ELSE server END,
		CASE WHEN client < server THEN server ELSE client END,
		proto, sport, COUNT(*), SUM(bytes_out + bytes_in), SUM(` + anomSQL + `), MIN(first_ts), MAX(last_ts)
		FROM flows GROUP BY 1, 2, 3, 4`)
	if err != nil {
		return nil, err
	}
	pairs := map[[2]string]*pair{}
	for rows.Next() {
		var a, b string
		var proto, port, n, by, an, f, l int64
		if err := rows.Scan(&a, &b, &proto, &port, &n, &by, &an, &f, &l); err != nil {
			rows.Close()
			return nil, err
		}
		k := [2]string{a, b}
		p := pairs[k]
		if p == nil {
			p = &pair{a: a, b: b, first: f, last: l, ports: map[string]int64{}}
			pairs[k] = p
		}
		p.flows += n
		p.bytes += by
		p.anom += an
		if f < p.first {
			p.first = f
		}
		if l > p.last {
			p.last = l
		}
		if proto == 6 || proto == 17 {
			p.ports[strconv.FormatInt(port, 10)+"/"+map[int64]string{6: "tcp", 17: "udp"}[proto]] += n
		} else {
			p.ports[strings.ToLower(protoLabel(proto))] += n
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Per-host totals.
	hosts := map[string]*Node{}
	host := func(ip string) *Node {
		h := hosts[ip]
		if h == nil {
			a, _ := netip.ParseAddr(ip)
			h = &Node{ID: ip, Local: isLocal(a)}
			hosts[ip] = h
		}
		return h
	}
	for _, p := range pairs {
		for _, ip := range []string{p.a, p.b} {
			h := host(ip)
			h.Bytes += p.bytes
			h.Flows += p.flows
			h.Peers++
			if p.anom > 0 {
				h.Anom = true
			}
		}
	}
	g := &Graph{TotalHosts: len(hosts), TotalPairs: len(pairs)}

	// DNS servers and names from this capture.
	dr, err := db.Query(`SELECT DISTINCT dst FROM dns WHERE qr = 0`)
	if err != nil {
		return nil, err
	}
	for dr.Next() {
		var ip string
		dr.Scan(&ip)
		if h := hosts[ip]; h != nil {
			h.DNS = true
		}
	}
	dr.Close()
	nr, err := db.Query(`SELECT qname, answers FROM dns WHERE qr = 1 AND rcode = 0 AND answers <> '' ORDER BY pkt_idx`)
	if err != nil {
		return nil, err
	}
	for nr.Next() {
		var qname, ans string
		nr.Scan(&qname, &ans)
		for _, part := range strings.Split(ans, "; ") {
			f := strings.Fields(part)
			if len(f) == 2 && (f[0] == "A" || f[0] == "AAAA") {
				if h := hosts[f[1]]; h != nil && h.Label == "" {
					h.Label = qname
				}
			}
		}
	}
	nr.Close()

	// Keep the busiest hosts; fold the rest by subnet.
	all := make([]*Node, 0, len(hosts))
	for _, h := range hosts {
		all = append(all, h)
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].Bytes != all[j].Bytes {
			return all[i].Bytes > all[j].Bytes
		}
		return all[i].ID < all[j].ID
	})
	nodeOf := map[string]string{}
	groups := map[string]*Node{}
	for i, h := range all {
		if i < maxHosts {
			nodeOf[h.ID] = h.ID
			g.Nodes = append(g.Nodes, h)
			continue
		}
		sn := subnet(h.ID)
		grp := groups[sn]
		if grp == nil {
			grp = &Node{ID: sn, Local: h.Local}
			groups[sn] = grp
		}
		grp.Group++
		grp.Bytes += h.Bytes
		grp.Flows += h.Flows
		grp.Anom = grp.Anom || h.Anom
		nodeOf[h.ID] = sn
	}
	var gl []*Node
	for _, grp := range groups {
		grp.Label = strconv.Itoa(grp.Group) + " hosts"
		gl = append(gl, grp)
	}
	sort.Slice(gl, func(i, j int) bool { return gl[i].ID < gl[j].ID })
	g.Nodes = append(g.Nodes, gl...)

	// Merge pairs onto the drawn nodes.
	edges := map[[2]string]*Edge{}
	for _, p := range pairs {
		a, b := nodeOf[p.a], nodeOf[p.b]
		if a > b {
			a, b = b, a
		}
		k := [2]string{a, b}
		e := edges[k]
		if e == nil {
			e = &Edge{A: a, B: b, First: p.first / 1000, Last: p.last / 1000}
			edges[k] = e
		}
		e.Flows += p.flows
		e.Bytes += p.bytes
		e.Anom += p.anom
		if p.first/1000 < e.First {
			e.First = p.first / 1000
		}
		if p.last/1000 > e.Last {
			e.Last = p.last / 1000
		}
		e.Ports = mergePorts(e.Ports, p.ports)
	}
	// Activity spans per drawn edge, from every flow.
	var capFirst, capLast int64
	db.QueryRow("SELECT COALESCE(MIN(first_ts), 0) / 1000, COALESCE(MAX(last_ts), 0) / 1000 FROM flows").Scan(&capFirst, &capLast)
	raw := map[[2]string][][2]int64{}
	fr, err := db.Query("SELECT client, server, first_ts / 1000, last_ts / 1000 FROM flows")
	if err != nil {
		return nil, err
	}
	for fr.Next() {
		var c, sv string
		var f, l int64
		if err := fr.Scan(&c, &sv, &f, &l); err != nil {
			fr.Close()
			return nil, err
		}
		a, b := nodeOf[c], nodeOf[sv]
		if a > b {
			a, b = b, a
		}
		k := [2]string{a, b}
		raw[k] = append(raw[k], [2]int64{f, l})
	}
	fr.Close()
	for k, e := range edges {
		e.Spans = mergeSpans(raw[k], (capLast-capFirst)/500)
	}
	for _, e := range edges {
		if e.A == e.B {
			continue // traffic inside one folded subnet: no line to draw
		}
		g.Edges = append(g.Edges, e)
	}
	sort.Slice(g.Edges, func(i, j int) bool {
		if g.Edges[i].Bytes != g.Edges[j].Bytes {
			return g.Edges[i].Bytes > g.Edges[j].Bytes
		}
		return g.Edges[i].A+g.Edges[i].B < g.Edges[j].A+g.Edges[j].B
	})
	if len(g.Edges) > maxEdges {
		g.Edges = g.Edges[:maxEdges]
	}
	for _, n := range g.Nodes {
		n.Peers = 0
	}
	idx := map[string]*Node{}
	for _, n := range g.Nodes {
		idx[n.ID] = n
	}
	for _, e := range g.Edges {
		idx[e.A].Peers++
		idx[e.B].Peers++
	}
	return g, nil
}

// mergePorts keeps the 6 most used ports, most used first.
func mergePorts(have []string, add map[string]int64) []string {
	seen := map[string]bool{}
	for _, p := range have {
		seen[p] = true
	}
	type pc struct {
		p string
		n int64
	}
	var l []pc
	for p, n := range add {
		if !seen[p] {
			l = append(l, pc{p, n})
		}
	}
	sort.Slice(l, func(i, j int) bool {
		if l[i].n != l[j].n {
			return l[i].n > l[j].n
		}
		return l[i].p < l[j].p
	})
	for _, x := range l {
		if len(have) >= 6 {
			break
		}
		have = append(have, x.p)
	}
	return have
}

func protoLabel(p int64) string {
	switch p {
	case 1:
		return "ICMP"
	case 58:
		return "ICMPv6"
	}
	return "IP-" + strconv.FormatInt(p, 10)
}
