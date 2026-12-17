package view

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/query"
)

var tcpFlags = map[string]int64{"FIN": 1, "SYN": 2, "RST": 4, "PSH": 8, "ACK": 16, "URG": 32, "ECE": 64, "CWR": 128}

var qtypes = map[string]int64{"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28,
	"SRV": 33, "HTTPS": 65, "ANY": 255}

var rcodes = map[string]int64{"NOERROR": 0, "FORMERR": 1, "SERVFAIL": 2, "NXDOMAIN": 3, "NOTIMP": 4, "REFUSED": 5}

var flowStates = []string{"closed", "reset", "rejected", "no-reply", "established", "midstream", "partial", "bidir", "oneway"}

var severities = []string{"high", "medium", "low", "info"}

// f builds a field.
func f(sql string, k query.Kind, help string) query.Field {
	return query.Field{SQL: sql, Kind: k, Help: help}
}

// AllFields is the filter allowlist. Table aliases: f flows, h hosts,
// d dns, p packets, w http, t tls, x findings.
var AllFields = map[string]query.Field{
	"flow.id":          f("f.id", query.Num, "flow number (also shown in packets, dns, http and tls)"),
	"flow.proto":       f("f.proto", query.Proto, "IP protocol"),
	"flow.vlan":        f("f.vlan", query.Num, "first VLAN tag, 0 if none"),
	"flow.client":      f("f.client", query.IP, "side that started the conversation (sent the SYN, or spoke first)"),
	"flow.server":      f("f.server", query.IP, "side that was contacted"),
	"flow.ip":          {Kind: query.IP, Either: []string{"f.client", "f.server"}, Help: "client or server"},
	"flow.cport":       f("f.cport", query.Port, "client port"),
	"flow.sport":       f("f.sport", query.Port, "server port (the service)"),
	"flow.port":        {Kind: query.Port, Either: []string{"f.cport", "f.sport"}, Help: "client or server port"},
	"flow.start":       f("f.first_ts", query.Time, "first packet"),
	"flow.end":         f("f.last_ts", query.Time, "last packet"),
	"flow.duration":    f("(f.last_ts - f.first_ts)", query.Dur, "last packet minus first packet"),
	"flow.pkts":        f("(f.pkts_out + f.pkts_in)", query.Num, "packets both ways"),
	"flow.pkts_out":    f("f.pkts_out", query.Num, "packets client to server"),
	"flow.pkts_in":     f("f.pkts_in", query.Num, "packets server to client"),
	"flow.bytes":       f("(f.bytes_out + f.bytes_in)", query.Bytes, "bytes on the wire both ways"),
	"flow.bytes_out":   f("f.bytes_out", query.Bytes, "bytes on the wire client to server"),
	"flow.bytes_in":    f("f.bytes_in", query.Bytes, "bytes on the wire server to client"),
	"flow.payload_out": f("f.payload_out", query.Bytes, "application data client to server (no headers)"),
	"flow.payload_in":  f("f.payload_in", query.Bytes, "application data server to client (no headers)"),
	"flow.retrans":     f("(f.retrans_out + f.retrans_in)", query.Num, "TCP segments sent again (packet loss)"),
	"flow.state":       {SQL: "f.state", Kind: query.Enum, Values: flowStates, Help: "how the conversation went: rejected = refused (RST), no-reply = no answer, reset, closed, established, midstream = capture started inside it; UDP and others: bidir or oneway"},

	"host.ip":         f("h.ip", query.IP, "address"),
	"host.mac":        f("h.ip", query.MAC, "a MAC address seen for this IP"),
	"host.bytes":      f("(h.bytes_sent + h.bytes_recv)", query.Bytes, "bytes sent and received"),
	"host.bytes_sent": f("h.bytes_sent", query.Bytes, "bytes sent"),
	"host.bytes_recv": f("h.bytes_recv", query.Bytes, "bytes received"),
	"host.pkts_sent":  f("h.pkts_sent", query.Num, "packets sent"),
	"host.pkts_recv":  f("h.pkts_recv", query.Num, "packets received"),
	"host.flows_out":  f("h.flows_out", query.Num, "conversations this host started"),
	"host.flows_in":   f("h.flows_in", query.Num, "conversations other hosts started with it"),
	"host.first":      f("h.first_ts", query.Time, "first seen"),
	"host.last":       f("h.last_ts", query.Time, "last seen"),

	"dns.frame":    f("d.pkt_idx", query.Num, "frame number (Wireshark frame.number)"),
	"dns.time":     f("d.ts", query.Time, "time of the message"),
	"dns.src":      f("d.src", query.IP, "sender"),
	"dns.dst":      f("d.dst", query.IP, "receiver"),
	"dns.txid":     f("d.txid", query.Num, "transaction ID (pairs a query with its answer)"),
	"dns.response": f("d.qr", query.Bool, "true for answers, false for queries"),
	"dns.qname":    f("d.qname", query.Str, "name asked for"),
	"dns.qtype":    {SQL: "d.qtype", Kind: query.Code, Names: qtypes, Help: "record type asked for (A, AAAA, TXT, ...)"},
	"dns.rcode":    {SQL: "d.rcode", Kind: query.Code, Names: rcodes, Help: "answer status (NOERROR, NXDOMAIN = name does not exist, ...)"},
	"dns.answers":  f("d.answers", query.Str, "answer records as text"),
	"dns.flow":     f("d.flow_id", query.Num, "flow number"),

	"packet.frame": f("p.idx", query.Num, "frame number (Wireshark frame.number)"),
	"packet.time":  f("p.ts", query.Time, "capture time"),
	"packet.len":   f("p.origlen", query.Bytes, "length on the wire"),
	"packet.proto": f("p.proto", query.Proto, "IP protocol"),
	"packet.flag":  {SQL: "p.tcp_flags", Kind: query.Flag, Names: tcpFlags, Help: "TCP flag set (== SYN) or not set (!= RST)"},
	"packet.flow":  f("p.flow_id", query.Num, "flow number"),
	"packet.src":   f("(CASE WHEN p.dir = 1 THEN f.client ELSE f.server END)", query.IP, "sender"),
	"packet.dst":   f("(CASE WHEN p.dir = 1 THEN f.server ELSE f.client END)", query.IP, "receiver"),

	"http.id":         f("w.id", query.Num, "transaction number"),
	"http.flow":       f("w.flow_id", query.Num, "flow number"),
	"http.frame":      f("w.frame", query.Num, "first frame of the request"),
	"http.time":       f("w.ts", query.Time, "time of the request"),
	"http.client":     f("w.client", query.IP, "client"),
	"http.server":     f("w.server", query.IP, "server"),
	"http.ip":         {Kind: query.IP, Either: []string{"w.client", "w.server"}, Help: "client or server"},
	"http.port":       f("w.sport", query.Port, "server port"),
	"http.method":     f("w.method", query.Str, "GET, POST, ... (empty when only the response was captured)"),
	"http.host":       f("w.host", query.Str, "Host header"),
	"http.uri":        f("w.uri", query.Str, "path and query"),
	"http.user_agent": f("w.user_agent", query.Str, "User-Agent header"),
	"http.referer":    f("w.referer", query.Str, "Referer header"),
	"http.auth":       f("w.auth", query.Str, "Authorization scheme (Basic, Bearer, ...)"),
	"http.user":       f("w.basic_user", query.Str, "user name from Basic auth (passwords are never stored)"),
	"http.status":     f("w.status", query.Num, "response status, 0 if no response was seen"),
	"http.req_type":   f("w.req_type", query.Str, "request Content-Type"),
	"http.req_len":    f("w.req_len", query.Bytes, "request body size"),
	"http.resp_type":  f("w.resp_type", query.Str, "response Content-Type (what the server claims)"),
	"http.kind":       f("w.resp_kind", query.Str, "response body type from its first bytes: pe, elf, macho, zip, pdf, html, script, ..."),
	"http.resp_len":   f("w.resp_len", query.Bytes, "response body size (before decompression)"),
	"http.sha256":     {Kind: query.Str, Either: []string{"w.resp_sha256", "w.req_sha256"}, Help: "sha256 of the request or response body"},
	"http.filename":   f("w.filename", query.Str, "file name from Content-Disposition"),
	"http.server_sw":  f("w.server_sw", query.Str, "Server header"),
	"http.location":   f("w.location", query.Str, "Location header (redirects)"),
	"http.incomplete": f("w.incomplete", query.Bool, "true if packets were missing"),

	"tls.flow":           f("t.flow_id", query.Num, "flow number"),
	"tls.frame":          f("t.frame", query.Num, "ClientHello frame"),
	"tls.time":           f("t.ts", query.Time, "time of the ClientHello"),
	"tls.client":         f("t.client", query.IP, "client"),
	"tls.server":         f("t.server", query.IP, "server"),
	"tls.ip":             {Kind: query.IP, Either: []string{"t.client", "t.server"}, Help: "client or server"},
	"tls.port":           f("t.sport", query.Port, "server port"),
	"tls.version":        f("t.version", query.Str, "negotiated version (TLS 1.3, TLS 1.2, ...)"),
	"tls.client_version": f("t.client_version", query.Str, "highest version the client offered"),
	"tls.sni":            f("t.sni", query.Str, "server name the client asked for"),
	"tls.alpn":           f("t.alpn", query.Str, "application protocols offered (h2, http/1.1, ...)"),
	"tls.cipher":         f("t.cipher", query.Str, "cipher suite the server chose"),
	"tls.ja3":            f("t.ja3_hash", query.Str, "JA3 client fingerprint (md5)"),
	"tls.ja4":            f("t.ja4", query.Str, "JA4 client fingerprint"),
	"tls.ja3s":           f("t.ja3s_hash", query.Str, "JA3S server fingerprint (md5)"),
	"tls.cert_subject":   f("t.cert_subject", query.Str, "certificate subject (TLS 1.2 and older; TLS 1.3 encrypts it)"),
	"tls.cert_issuer":    f("t.cert_issuer", query.Str, "certificate issuer"),
	"tls.cert_sans":      f("t.cert_sans", query.Str, "names the certificate is valid for"),
	"tls.cert_sha256":    f("t.cert_sha256", query.Str, "sha256 of the certificate"),
	"tls.cert_expires":   f("t.cert_not_after", query.Time, "certificate end of validity"),
	"tls.self_signed":    f("t.cert_self_signed", query.Bool, "certificate signed by itself"),
	"tls.incomplete":     f("t.incomplete", query.Bool, "true if the handshake was cut off"),

	"ai.kind":       f("a.kind", query.Str, "dns, http, ua (user agent) or sni (TLS server name)"),
	"ai.text":       f("a.text", query.Str, "the name, request, user agent or server name"),
	"ai.count":      f("a.count", query.Num, "times seen in the capture"),
	"ai.unusual":    f("a.unusual", query.Bool, "true for the items least like the others of their kind"),
	"ai.group":      f("a.grp", query.Num, "group number: items with similar meaning share it"),
	"ai.group_size": f("a.grp_size", query.Num, "items in the same group"),

	"finding.severity": {SQL: "x.severity", Kind: query.Enum, Values: severities, Help: "high, medium, low or info"},
	"finding.rule":     f("x.rule", query.Str, "detection rule (tat rules lists them)"),
	"finding.host":     f("x.host", query.Str, "main address involved"),
	"finding.peer":     f("x.peer", query.Str, "second address, if any"),
	"finding.time":     f("x.first_ts", query.Time, "first event"),
	"finding.count":    f("x.count", query.Num, "events behind the finding"),
}

// colHelp explains columns that are not filter fields of the same name.
var colHelp = map[string]string{
	"flows.duration": "last packet minus first packet", "flows.bytes_out": "bytes on the wire client to server",
	"hosts.macs": "MAC addresses seen for this IP (more than one on a local address can mean ARP spoofing)",
	"ports.port": "server port", "ports.flows": "conversations to this port", "ports.clients": "distinct clients",
	"ports.servers": "distinct servers", "ports.bytes": "bytes both ways", "ports.answered": "conversations the server answered",
	"ports.rejected": "connections refused with RST (closed port)",
	"packets.flags":  "TCP flags: S SYN, F FIN, R RST, P PSH, U URG, . ACK", "packets.src": "sender",
	"packets.dst": "receiver", "packets.sport": "sender port", "packets.dport": "receiver port", "packets.len": "length on the wire",
	"packets.truncated": "the capture holds fewer bytes than were sent", "dns.type": "record type asked for",
	"http.time": "time of the request", "http.kind": "body type from its first bytes", "http.flow": "flow number",
	"tls.ja3": "JA3 client fingerprint (md5)", "tls.ja3s": "JA3S server fingerprint (md5)", "tls.cert_expires": "certificate end of validity",
	"findings.title": "what was found", "findings.detail": "why it matters and what else it could be", "findings.tab": "where the evidence is",
	"findings.filter": "tat filter that shows the evidence", "findings.ws_filter": "Wireshark display filter for the same traffic",
	"findings.first": "first event", "findings.last": "last event",
	"ai.score": "0 = like the others of its kind; higher = less like anything else in this capture (1 minus the mean similarity to its 5 nearest items)",
	"ai.first": "first seen", "ai.unusual": "among the least typical tenth of its kind",
}

// ColumnHelp returns a one-line explanation for each column of a view.
func ColumnHelp(v *View) map[string]string {
	out := map[string]string{}
	pre := map[string]string{"flows": "flow", "hosts": "host", "dns": "dns", "packets": "packet", "ports": "flow",
		"http": "http", "tls": "tls", "findings": "finding", "ai": "ai"}[v.Name]
	for _, c := range v.Cols {
		if h, ok := colHelp[v.Name+"."+c.Name]; ok {
			out[c.Name] = h
		} else if fd, ok := AllFields[pre+"."+c.Name]; ok {
			out[c.Name] = fd.Help
		}
	}
	return out
}

// Flows lists conversations.
var Flows = &View{
	Name: "flows",
	From: "flows f",
	Cols: []Col{
		{"id", "f.id", CInt}, {"proto", "f.proto", CProto}, {"client", "f.client", CStr}, {"cport", "f.cport", CInt},
		{"server", "f.server", CStr}, {"sport", "f.sport", CInt}, {"start", "f.first_ts", CTime},
		{"duration", "f.last_ts - f.first_ts", CDur}, {"pkts", "f.pkts_out + f.pkts_in", CInt},
		{"bytes_out", "f.bytes_out", CBytes}, {"bytes_in", "f.bytes_in", CBytes},
		{"retrans", "f.retrans_out + f.retrans_in", CInt}, {"state", "f.state", CStr}, {"vlan", "f.vlan", CInt},
	},
	Prefixes: []string{"flow"},
	TimeLo:   "f.first_ts", TimeHi: "f.last_ts",
	Sorts: map[string]Sort{
		"bytes": {"f.bytes_out + f.bytes_in", true}, "pkts": {"f.pkts_out + f.pkts_in", true},
		"start": {"f.first_ts", false}, "duration": {"f.last_ts - f.first_ts", true},
		"retrans": {"f.retrans_out + f.retrans_in", true}, "id": {"f.id", false},
	},
	Default: "bytes", Tie: "f.id",
	WS: flowWS, FlowSQL: "f.id",
}

// Hosts lists addresses.
var Hosts = &View{
	Name: "hosts",
	From: "hosts h",
	Cols: []Col{
		{"ip", "h.ip", CStr}, {"bytes_sent", "h.bytes_sent", CBytes}, {"bytes_recv", "h.bytes_recv", CBytes},
		{"pkts_sent", "h.pkts_sent", CInt}, {"pkts_recv", "h.pkts_recv", CInt},
		{"flows_out", "h.flows_out", CInt}, {"flows_in", "h.flows_in", CInt},
		{"first", "h.first_ts", CTime}, {"last", "h.last_ts", CTime},
		{"macs", "(SELECT COALESCE(group_concat(mac, ' '), '') FROM (SELECT mac FROM host_macs hm WHERE hm.ip = h.ip ORDER BY mac))", CStr},
	},
	Prefixes: []string{"host"},
	TimeLo:   "h.first_ts", TimeHi: "h.last_ts",
	Sorts: map[string]Sort{
		"bytes": {"h.bytes_sent + h.bytes_recv", true}, "sent": {"h.bytes_sent", true}, "recv": {"h.bytes_recv", true},
		"pkts": {"h.pkts_sent + h.pkts_recv", true}, "flows": {"h.flows_out + h.flows_in", true},
		"flows_out": {"h.flows_out", true}, "flows_in": {"h.flows_in", true}, "first": {"h.first_ts", false}, "ip": {"h.ip", false},
	},
	Default: "bytes", Tie: "h.ip",
	WS: func(r Row) string { return ipField(r.Str("ip")) + "==" + r.Str("ip") },
}

// DNS lists DNS messages.
var DNS = &View{
	Name: "dns",
	From: "dns d",
	Cols: []Col{
		{"frame", "d.pkt_idx", CInt}, {"time", "d.ts", CTime}, {"src", "d.src", CStr}, {"dst", "d.dst", CStr},
		{"txid", "d.txid", CInt}, {"response", "d.qr", CBool}, {"qname", "d.qname", CStr},
		{"qtype", "d.qtype", CQType}, {"rcode", "d.rcode", CRCode}, {"answers", "d.answers", CStr},
		{"flow", "d.flow_id", CInt},
	},
	Prefixes: []string{"dns"},
	TimeLo:   "d.ts", TimeHi: "d.ts",
	Sorts: map[string]Sort{
		"frame": {"d.pkt_idx", false}, "time": {"d.ts", false}, "qname": {"d.qname", false},
	},
	Default: "frame", Tie: "d.pkt_idx",
	WS:      func(r Row) string { return "frame.number==" + strconv.FormatInt(r.Int("frame"), 10) },
	FlowSQL: "d.flow_id",
}

// Packets lists frames, with addresses taken from their flow.
var Packets = &View{
	Name: "packets",
	From: "packets p LEFT JOIN flows f ON f.id = p.flow_id",
	Cols: []Col{
		{"frame", "p.idx", CInt}, {"time", "p.ts", CTime},
		{"src", "CASE WHEN p.flow_id = 0 THEN '' WHEN p.dir = 1 THEN f.client ELSE f.server END", CStr},
		{"sport", "CASE WHEN p.flow_id = 0 THEN 0 WHEN p.dir = 1 THEN f.cport ELSE f.sport END", CInt},
		{"dst", "CASE WHEN p.flow_id = 0 THEN '' WHEN p.dir = 1 THEN f.server ELSE f.client END", CStr},
		{"dport", "CASE WHEN p.flow_id = 0 THEN 0 WHEN p.dir = 1 THEN f.sport ELSE f.cport END", CInt},
		{"proto", "p.proto", CProto}, {"len", "p.origlen", CInt}, {"flags", "p.tcp_flags", CFlags},
		{"flow", "p.flow_id", CInt}, {"truncated", "p.truncated", CBool},
	},
	Prefixes: []string{"packet", "flow"},
	TimeLo:   "p.ts", TimeHi: "p.ts",
	Sorts: map[string]Sort{
		"frame": {"p.idx", false}, "time": {"p.ts", false}, "len": {"p.origlen", true},
	},
	Default: "frame", Tie: "p.idx",
	WS: func(r Row) string { return "frame.number==" + strconv.FormatInt(r.Int("frame"), 10) },
}

// Ports groups TCP and UDP flows by server port.
var Ports = &View{
	Name: "ports",
	From: "flows f",
	Cols: []Col{
		{"proto", "f.proto", CProto}, {"port", "f.sport", CInt}, {"flows", "COUNT(*)", CInt},
		{"clients", "COUNT(DISTINCT f.client)", CInt}, {"servers", "COUNT(DISTINCT f.server)", CInt},
		{"bytes", "SUM(f.bytes_out + f.bytes_in)", CBytes},
		{"answered", "SUM(CASE WHEN f.pkts_in > 0 THEN 1 ELSE 0 END)", CInt},
		{"rejected", "SUM(CASE WHEN f.state = 'rejected' THEN 1 ELSE 0 END)", CInt},
	},
	Prefixes: []string{"flow"},
	GroupBy:  "f.proto, f.sport",
	TimeLo:   "f.first_ts", TimeHi: "f.last_ts",
	Sorts: map[string]Sort{
		"flows": {"COUNT(*)", true}, "bytes": {"SUM(f.bytes_out + f.bytes_in)", true},
		"clients": {"COUNT(DISTINCT f.client)", true}, "port": {"f.sport", false},
	},
	Default: "flows", Tie: "f.proto, f.sport", FlowSQL: "f.id",
	WS: func(r Row) string {
		return strings.ToLower(protoWord(r.Int("proto"))) + ".port==" + strconv.FormatInt(r.Int("port"), 10)
	},
}

// HTTP lists HTTP/1.x transactions.
var HTTP = &View{
	Name: "http",
	From: "http w",
	Cols: []Col{
		{"id", "w.id", CInt}, {"frame", "w.frame", CInt}, {"time", "w.ts", CTime}, {"client", "w.client", CStr},
		{"server", "w.server", CStr}, {"port", "w.sport", CInt}, {"method", "w.method", CStr}, {"host", "w.host", CStr},
		{"uri", "w.uri", CStr}, {"status", "w.status", CInt}, {"resp_type", "w.resp_type", CStr}, {"kind", "w.resp_kind", CStr},
		{"resp_len", "w.resp_len", CBytes}, {"user_agent", "w.user_agent", CStr}, {"filename", "w.filename", CStr},
		{"auth", "w.auth", CStr}, {"user", "w.basic_user", CStr}, {"referer", "w.referer", CStr},
		{"req_type", "w.req_type", CStr}, {"req_len", "w.req_len", CBytes}, {"sha256", "w.resp_sha256", CStr},
		{"req_sha256", "w.req_sha256", CStr}, {"server_sw", "w.server_sw", CStr}, {"location", "w.location", CStr},
		{"encoding", "w.encoding", CStr}, {"resp_frame", "w.resp_frame", CInt}, {"flow", "w.flow_id", CInt},
		{"incomplete", "w.incomplete", CBool},
	},
	Prefixes: []string{"http"},
	TimeLo:   "w.ts", TimeHi: "w.ts",
	Sorts: map[string]Sort{
		"time": {"w.ts", false}, "id": {"w.id", false}, "size": {"w.resp_len", true}, "host": {"w.host", false},
	},
	Default: "time", Tie: "w.id", FlowSQL: "w.flow_id",
	WS: func(r Row) string {
		if r.Int("frame") == 0 {
			return "frame.number==" + strconv.FormatInt(r.Int("resp_frame"), 10)
		}
		return "frame.number==" + strconv.FormatInt(r.Int("frame"), 10)
	},
}

// TLS lists TLS handshakes.
var TLS = &View{
	Name: "tls",
	From: "tls t",
	Cols: []Col{
		{"id", "t.id", CInt}, {"frame", "t.frame", CInt}, {"time", "t.ts", CTime}, {"client", "t.client", CStr},
		{"server", "t.server", CStr}, {"port", "t.sport", CInt}, {"sni", "t.sni", CStr}, {"version", "t.version", CStr},
		{"alpn", "t.alpn", CStr}, {"alpn_chosen", "t.alpn_chosen", CStr}, {"cipher", "t.cipher", CStr},
		{"ja4", "t.ja4", CStr}, {"ja3", "t.ja3_hash", CStr}, {"ja3s", "t.ja3s_hash", CStr},
		{"cert_subject", "t.cert_subject", CStr}, {"cert_issuer", "t.cert_issuer", CStr}, {"cert_sans", "t.cert_sans", CStr},
		{"cert_expires", "t.cert_not_after", CTime}, {"self_signed", "t.cert_self_signed", CBool},
		{"cert_sha256", "t.cert_sha256", CStr}, {"client_version", "t.client_version", CStr},
		{"ja3_raw", "t.ja3", CStr}, {"ja3s_raw", "t.ja3s", CStr}, {"flow", "t.flow_id", CInt}, {"incomplete", "t.incomplete", CBool},
	},
	Prefixes: []string{"tls"},
	TimeLo:   "t.ts", TimeHi: "t.ts",
	Sorts: map[string]Sort{
		"time": {"t.ts", false}, "id": {"t.id", false}, "sni": {"t.sni", false},
	},
	Default: "time", Tie: "t.id", FlowSQL: "t.flow_id",
	WS: func(r Row) string { return "frame.number==" + strconv.FormatInt(r.Int("frame"), 10) },
}

const sevRank = "CASE x.severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 WHEN 'low' THEN 2 ELSE 3 END"

// Findings lists detections.
var Findings = &View{
	Name: "findings",
	From: "findings x",
	Cols: []Col{
		{"id", "x.id", CInt}, {"severity", "x.severity", CStr}, {"rule", "x.rule", CStr}, {"title", "x.title", CStr},
		{"host", "x.host", CStr}, {"peer", "x.peer", CStr}, {"count", "x.count", CInt}, {"first", "x.first_ts", CTime},
		{"last", "x.last_ts", CTime}, {"detail", "x.detail", CStr}, {"tab", "x.tab", CStr}, {"filter", "x.filter", CStr},
		{"ws_filter", "x.ws_filter", CStr}, {"search", "x.search", CStr},
	},
	Prefixes: []string{"finding"},
	TimeLo:   "x.first_ts", TimeHi: "x.last_ts",
	Sorts: map[string]Sort{
		"severity": {sevRank, false}, "time": {"x.first_ts", false}, "count": {"x.count", true}, "id": {"x.id", false},
	},
	Default: "severity", Tie: "x.id",
	WS: func(r Row) string { return r.Str("ws_filter") },
}

// AI lists what tat-ai embedded, most unusual first.
var AI = &View{
	Name: "ai",
	From: "ai_items a",
	Cols: []Col{
		{"id", "a.id", CInt}, {"kind", "a.kind", CStr}, {"text", "a.text", CStr}, {"count", "a.count", CInt},
		{"score", "ROUND(a.score, 3)", CStr}, {"unusual", "a.unusual", CBool}, {"group", "a.grp", CInt},
		{"group_size", "a.grp_size", CInt}, {"first", "a.first_ts", CTime}, {"tab", "a.tab", CStr}, {"filter", "a.filter", CStr},
	},
	Prefixes: []string{"ai"},
	TimeLo:   "a.first_ts", TimeHi: "a.first_ts",
	Sorts: map[string]Sort{
		"score": {"a.score", true}, "count": {"a.count", true}, "group": {"a.grp_size", true}, "first": {"a.first_ts", false},
	},
	Default: "score", Tie: "a.id",
	WS: func(r Row) string { return "" },
}

// ByName finds a view.
var ByName = map[string]*View{"flows": Flows, "hosts": Hosts, "dns": DNS, "packets": Packets, "ports": Ports,
	"http": HTTP, "tls": TLS, "findings": Findings, "ai": AI}

func ipField(ip string) string {
	if strings.Contains(ip, ":") {
		return "ipv6.addr"
	}
	return "ip.addr"
}

func protoWord(p int64) string {
	switch p {
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 1:
		return "icmp"
	case 58:
		return "icmpv6"
	}
	return ""
}

func flowWS(r Row) string {
	c, s := r.Str("client"), r.Str("server")
	f := ipField(c)
	var parts []string
	if c == s {
		parts = append(parts, f+"=="+c)
	} else {
		parts = append(parts, f+"=="+c, f+"=="+s)
	}
	p := protoWord(r.Int("proto"))
	switch p {
	case "tcp", "udp":
		cp, sp := r.Int("cport"), r.Int("sport")
		if cp == sp {
			parts = append(parts, fmt.Sprintf("%s.port==%d", p, cp))
		} else {
			parts = append(parts, fmt.Sprintf("%s.port==%d", p, cp), fmt.Sprintf("%s.port==%d", p, sp))
		}
	case "":
		if f == "ipv6.addr" {
			parts = append(parts, fmt.Sprintf("ipv6.nxt==%d", r.Int("proto")))
		} else {
			parts = append(parts, fmt.Sprintf("ip.proto==%d", r.Int("proto")))
		}
	default:
		parts = append(parts, p)
	}
	if v := r.Int("vlan"); v != 0 {
		parts = append(parts, fmt.Sprintf("vlan.id==%d", v))
	}
	return strings.Join(parts, " && ")
}

// ForFilter picks the view a search expression targets from the field
// prefixes it uses.
func ForFilter(prefixes map[string]bool) (*View, error) {
	switch {
	case prefixes["packet"]:
		for p := range prefixes {
			if p != "packet" && p != "flow" {
				return nil, fmt.Errorf("packet fields can only be combined with flow fields")
			}
		}
		return Packets, nil
	case len(prefixes) != 1:
		return nil, fmt.Errorf("a search uses one table: flow.*, host.*, dns.*, http.*, tls.*, finding.*, ai.* or packet.* (packet can add flow.*)")
	}
	for p := range prefixes {
		if v := ByName[map[string]string{"flow": "flows", "host": "hosts", "dns": "dns", "http": "http", "tls": "tls", "finding": "findings", "ai": "ai"}[p]]; v != nil {
			return v, nil
		}
	}
	return nil, fmt.Errorf("no fields in filter")
}
