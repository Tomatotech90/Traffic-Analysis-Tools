package store

import (
	"database/sql"
	"errors"
	"fmt"
)

// ErrOldSchema means the case was written by an older tat.
var ErrOldSchema = errors.New("case made by an older tat")

// Reader opens an existing case database for queries.
type Reader struct {
	DB *sql.DB
}

// Open opens path for reading and checks the schema version.
func Open(path string) (*Reader, error) {
	db, err := sql.Open(DriverName, path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec("PRAGMA query_only=1"); err != nil {
		db.Close()
		return nil, err
	}
	var v string
	if err := db.QueryRow("SELECT value FROM meta WHERE key='schema_version'").Scan(&v); err != nil {
		db.Close()
		return nil, fmt.Errorf("not a tat case database: %w", err)
	}
	if v != SchemaVersion {
		db.Close()
		return nil, fmt.Errorf("%w (schema %s, this tat reads %s): run tat ingest --force on the capture", ErrOldSchema, v, SchemaVersion)
	}
	return &Reader{DB: db}, nil
}

// Close closes the database.
func (r *Reader) Close() error { return r.DB.Close() }

// Summary is the overview of one case.
type Summary struct {
	Meta      map[string]string `json:"meta"`
	Protocols []ProtoRow        `json:"protocols"`
	TopHosts  []HostRow         `json:"top_hosts"`
	TopFlows  []FlowRow         `json:"top_flows"`
	TopPorts  []PortRow         `json:"top_ports"`
	TCPStates []CountRow        `json:"tcp_states"`
	TopQNames []CountRow        `json:"top_dns_queries"`
	DNSRcodes []CountRow        `json:"dns_rcodes"`
	Retrans   int64             `json:"tcp_retransmissions"`
	// Findings are the most severe detections; Severity counts all of them.
	Findings []FindingRow     `json:"findings"`
	Severity map[string]int64 `json:"severity"`
}

// FindingRow is one detection, for the overview.
type FindingRow struct {
	ID       int64  `json:"id"`
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	Host     string `json:"host"`
	Peer     string `json:"peer"`
	Tab      string `json:"tab"`
	Filter   string `json:"filter"`
	Search   string `json:"search"`
	Count    int64  `json:"count"`
}

// ProtoRow is one protocol_stats row.
type ProtoRow struct {
	Layer   string `json:"layer"`
	Name    string `json:"name"`
	Packets int64  `json:"packets"`
	Bytes   int64  `json:"bytes"`
}

// HostRow is one host.
type HostRow struct {
	IP        string `json:"ip"`
	PktsSent  int64  `json:"pkts_sent"`
	PktsRecv  int64  `json:"pkts_recv"`
	BytesSent int64  `json:"bytes_sent"`
	BytesRecv int64  `json:"bytes_recv"`
	FlowsOut  int64  `json:"flows_out"`
	FlowsIn   int64  `json:"flows_in"`
}

// FlowRow is one flow.
type FlowRow struct {
	ID       int64  `json:"id"`
	Proto    int64  `json:"proto"`
	Client   string `json:"client"`
	CPort    int64  `json:"cport"`
	Server   string `json:"server"`
	SPort    int64  `json:"sport"`
	FirstTS  int64  `json:"first_ts"`
	LastTS   int64  `json:"last_ts"`
	Pkts     int64  `json:"packets"`
	BytesOut int64  `json:"bytes_out"`
	BytesIn  int64  `json:"bytes_in"`
	Retrans  int64  `json:"retrans"`
	State    string `json:"state"`
}

// PortRow is a server port with traffic totals.
type PortRow struct {
	Proto int64 `json:"proto"`
	Port  int64 `json:"port"`
	Flows int64 `json:"flows"`
	Bytes int64 `json:"bytes"`
}

// CountRow is a label with a count.
type CountRow struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

// Queries used by Summary. Exported so tests can run them in other SQLite
// implementations.
const (
	QMeta      = `SELECT key, value FROM meta ORDER BY key`
	QProtocols = `SELECT layer, name, packets, bytes FROM proto_stats ORDER BY layer, packets DESC, name`
	QTopHosts  = `SELECT ip, pkts_sent, pkts_recv, bytes_sent, bytes_recv, flows_out, flows_in FROM hosts ORDER BY bytes_sent + bytes_recv DESC, ip LIMIT ?`
	QTopFlows  = `SELECT id, proto, client, cport, server, sport, first_ts, last_ts, pkts_out + pkts_in, bytes_out, bytes_in, retrans_out + retrans_in, state FROM flows ORDER BY bytes_out + bytes_in DESC, id LIMIT ?`
	QTopPorts  = `SELECT proto, sport, COUNT(*), SUM(bytes_out + bytes_in) FROM flows WHERE proto IN (6, 17) GROUP BY proto, sport ORDER BY COUNT(*) DESC, proto, sport LIMIT ?`
	QTCPStates = `SELECT state, COUNT(*) FROM flows WHERE proto = 6 GROUP BY state ORDER BY COUNT(*) DESC, state`
	QTopQNames = `SELECT qname, COUNT(*) FROM dns WHERE qr = 0 GROUP BY qname ORDER BY COUNT(*) DESC, qname LIMIT ?`
	QDNSRcodes = `SELECT rcode, COUNT(*) FROM dns WHERE qr = 1 GROUP BY rcode ORDER BY COUNT(*) DESC, rcode`
	QRetrans   = `SELECT COALESCE(SUM(retrans_out + retrans_in), 0) FROM flows`
	QFindings  = `SELECT id, rule, severity, title, host, peer, tab, filter, search, count FROM findings ORDER BY id LIMIT ?`
	QSeverity  = `SELECT severity, COUNT(*) FROM findings GROUP BY severity`
)

// Summary builds the overview. limit caps each top-N list.
func (r *Reader) Summary(limit int) (*Summary, error) {
	s := &Summary{Meta: map[string]string{}}
	rows, err := r.DB.Query(QMeta)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			rows.Close()
			return nil, err
		}
		s.Meta[k] = v
	}
	rows.Close()

	if err := scanAll(r.DB, QProtocols, nil, func(rs *sql.Rows) error {
		var p ProtoRow
		err := rs.Scan(&p.Layer, &p.Name, &p.Packets, &p.Bytes)
		s.Protocols = append(s.Protocols, p)
		return err
	}); err != nil {
		return nil, err
	}
	if err := scanAll(r.DB, QTopHosts, []any{limit}, func(rs *sql.Rows) error {
		var h HostRow
		err := rs.Scan(&h.IP, &h.PktsSent, &h.PktsRecv, &h.BytesSent, &h.BytesRecv, &h.FlowsOut, &h.FlowsIn)
		s.TopHosts = append(s.TopHosts, h)
		return err
	}); err != nil {
		return nil, err
	}
	if err := scanAll(r.DB, QTopFlows, []any{limit}, func(rs *sql.Rows) error {
		var f FlowRow
		err := rs.Scan(&f.ID, &f.Proto, &f.Client, &f.CPort, &f.Server, &f.SPort, &f.FirstTS, &f.LastTS,
			&f.Pkts, &f.BytesOut, &f.BytesIn, &f.Retrans, &f.State)
		s.TopFlows = append(s.TopFlows, f)
		return err
	}); err != nil {
		return nil, err
	}
	if err := scanAll(r.DB, QTopPorts, []any{limit}, func(rs *sql.Rows) error {
		var p PortRow
		err := rs.Scan(&p.Proto, &p.Port, &p.Flows, &p.Bytes)
		s.TopPorts = append(s.TopPorts, p)
		return err
	}); err != nil {
		return nil, err
	}
	for _, q := range []struct {
		sql  string
		args []any
		dst  *[]CountRow
	}{{QTCPStates, nil, &s.TCPStates}, {QTopQNames, []any{limit}, &s.TopQNames}, {QDNSRcodes, nil, &s.DNSRcodes}} {
		dst := q.dst
		if err := scanAll(r.DB, q.sql, q.args, func(rs *sql.Rows) error {
			var c CountRow
			err := rs.Scan(&c.Name, &c.Count)
			*dst = append(*dst, c)
			return err
		}); err != nil {
			return nil, err
		}
	}
	if err := r.DB.QueryRow(QRetrans).Scan(&s.Retrans); err != nil {
		return nil, err
	}
	s.Findings = []FindingRow{}
	if err := scanAll(r.DB, QFindings, []any{limit}, func(rs *sql.Rows) error {
		var f FindingRow
		err := rs.Scan(&f.ID, &f.Rule, &f.Severity, &f.Title, &f.Host, &f.Peer, &f.Tab, &f.Filter, &f.Search, &f.Count)
		s.Findings = append(s.Findings, f)
		return err
	}); err != nil {
		return nil, err
	}
	s.Severity = map[string]int64{}
	if err := scanAll(r.DB, QSeverity, nil, func(rs *sql.Rows) error {
		var k string
		var n int64
		err := rs.Scan(&k, &n)
		s.Severity[k] = n
		return err
	}); err != nil {
		return nil, err
	}
	return s, nil
}

func scanAll(db *sql.DB, q string, args []any, fn func(*sql.Rows) error) error {
	rows, err := db.Query(q, args...)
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
