// Package store writes and reads the case database (SQLite). Writes go
// through prepared statements inside large transactions; indexes are built
// after the load, which is much faster than maintaining them per insert.
package store

import (
	"database/sql"
	_ "embed"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/app"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/dnsmsg"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/flow"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/httpx"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/ingest"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/tlsx"
)

//go:embed schema.sql
var schema string

// SchemaVersion is stored in meta and checked on open.
const SchemaVersion = "3"

// DriverName is the database/sql driver. Tests swap it.
var DriverName = "sqlite"

const batchRows = 100_000

var indexes = []string{
	"CREATE INDEX packets_flow ON packets(flow_id)",
	"CREATE INDEX packets_ts ON packets(ts)",
	"CREATE INDEX flows_client ON flows(client)",
	"CREATE INDEX flows_server ON flows(server)",
	"CREATE INDEX flows_sport ON flows(proto, sport)",
	"CREATE INDEX flows_first ON flows(first_ts)",
	"CREATE INDEX dns_qname ON dns(qname)",
	"CREATE INDEX dns_ts ON dns(ts)",
	"CREATE INDEX http_flow ON http(flow_id)",
	"CREATE INDEX http_host ON http(host)",
	"CREATE INDEX tls_flow ON tls(flow_id)",
	"CREATE INDEX tls_sni ON tls(sni)",
}

const (
	sqlPacket = `INSERT INTO packets(idx,ts,file_off,caplen,origlen,linktype,flow_id,dir,proto,tcp_flags,truncated) VALUES(?,?,?,?,?,?,?,?,?,?,?)`
	sqlFlow   = `INSERT INTO flows(id,proto,vlan,client,cport,server,sport,first_ts,last_ts,pkts_out,pkts_in,bytes_out,bytes_in,payload_out,payload_in,flags_out,flags_in,syn,synack,rst,fin,retrans_out,retrans_in,state) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`
	sqlHost   = `INSERT INTO hosts(ip,pkts_sent,pkts_recv,bytes_sent,bytes_recv,flows_out,flows_in,first_ts,last_ts) VALUES(?,?,?,?,?,?,?,?,?)`
	sqlMAC    = `INSERT OR IGNORE INTO host_macs(ip,mac) VALUES(?,?)`
	sqlDNS    = `INSERT OR IGNORE INTO dns(pkt_idx,ts,flow_id,src,dst,txid,qr,rcode,qname,qtype,answers,error) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`
	sqlProto  = `INSERT INTO proto_stats(layer,name,packets,bytes) VALUES(?,?,?,?)`
	sqlMeta   = `INSERT OR REPLACE INTO meta(key,value) VALUES(?,?)`
	sqlAudit  = `INSERT INTO audit_log(ts,action,detail) VALUES(?,?,?)`
	sqlHTTP   = `INSERT INTO http(flow_id,frame,ts,client,server,sport,method,host,uri,version,user_agent,referer,req_type,auth,basic_user,cookie,req_len,req_sha256,status,resp_frame,resp_ts,resp_type,encoding,server_sw,location,filename,resp_len,resp_sha256,resp_kind,incomplete) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`
	sqlTLS    = `INSERT INTO tls(flow_id,frame,ts,client,server,sport,version,client_version,sni,alpn,alpn_chosen,cipher,ja3,ja3_hash,ja4,ja3s,ja3s_hash,cert_subject,cert_issuer,cert_sans,cert_not_before,cert_not_after,cert_self_signed,cert_sha256,incomplete) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`
)

// Writer is an ingest.Sink backed by a new database file.
type Writer struct {
	db      *sql.DB
	tx      *sql.Tx
	stmts   map[string]*sql.Stmt
	pending int
	meta    map[string]string
	// AfterLoad, if set, runs once all rows are in and indexed (the
	// detections use it to write findings).
	AfterLoad func(*sql.DB) error
}

// Create makes a new database at path. The file must not exist.
func Create(path string) (*Writer, error) {
	db, err := sql.Open(DriverName, path)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	w := &Writer{db: db, meta: map[string]string{}}
	for _, p := range []string{
		"PRAGMA journal_mode=WAL",
		"PRAGMA synchronous=OFF",
		"PRAGMA temp_store=MEMORY",
		"PRAGMA cache_size=-65536",
	} {
		if _, err := db.Exec(p); err != nil {
			db.Close()
			return nil, fmt.Errorf("%s: %w", p, err)
		}
	}
	for _, s := range splitSQL(schema) {
		if _, err := db.Exec(s); err != nil {
			db.Close()
			return nil, fmt.Errorf("schema: %w", err)
		}
	}
	if err := w.begin(); err != nil {
		db.Close()
		return nil, err
	}
	return w, nil
}

// splitSQL splits a script on statement-ending semicolons and drops
// comment-only chunks.
func splitSQL(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ";\n") {
		var keep []string
		for _, line := range strings.Split(part, "\n") {
			if t := strings.TrimSpace(line); t != "" && !strings.HasPrefix(t, "--") {
				keep = append(keep, line)
			}
		}
		if len(keep) > 0 {
			out = append(out, strings.Join(keep, "\n"))
		}
	}
	return out
}

func (w *Writer) begin() error {
	tx, err := w.db.Begin()
	if err != nil {
		return err
	}
	w.tx = tx
	w.stmts = map[string]*sql.Stmt{}
	for _, q := range []string{sqlPacket, sqlFlow, sqlHost, sqlMAC, sqlDNS, sqlProto, sqlMeta, sqlAudit, sqlHTTP, sqlTLS} {
		st, err := tx.Prepare(q)
		if err != nil {
			tx.Rollback()
			return fmt.Errorf("prepare: %w", err)
		}
		w.stmts[q] = st
	}
	return nil
}

func (w *Writer) commit() error {
	for _, st := range w.stmts {
		st.Close()
	}
	return w.tx.Commit()
}

func (w *Writer) exec(q string, args ...any) error {
	if _, err := w.stmts[q].Exec(args...); err != nil {
		return err
	}
	w.pending++
	if w.pending >= batchRows {
		w.pending = 0
		if err := w.commit(); err != nil {
			return err
		}
		return w.begin()
	}
	return nil
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}

// MAC formats a hardware address.
func MAC(m [6]byte) string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5])
}

// SetMeta records a key for the meta table; written on Finish.
func (w *Writer) SetMeta(k, v string) { w.meta[k] = v }

// Packet implements ingest.Sink.
func (w *Writer) Packet(r *ingest.PacketRow) error {
	return w.exec(sqlPacket, int64(r.Idx), r.TS, r.Offset, int64(r.CapLen), int64(r.OrigLen), int64(r.Link),
		int64(r.FlowID), b2i(r.Out), int64(r.Proto), int64(r.TCPFlags), b2i(r.Truncated))
}

// Flow implements ingest.Sink.
func (w *Writer) Flow(f *flow.Flow) error {
	return w.exec(sqlFlow, int64(f.ID), int64(f.Proto), int64(f.VLAN), f.Client.String(), int64(f.CPort),
		f.Server.String(), int64(f.SPort), f.First, f.Last,
		int64(f.Out.Pkts), int64(f.In.Pkts), int64(f.Out.Bytes), int64(f.In.Bytes),
		int64(f.Out.Payload), int64(f.In.Payload), int64(f.Out.Flags), int64(f.In.Flags),
		int64(f.SYN), int64(f.SYNACK), int64(f.RST), int64(f.FIN),
		int64(f.Out.Retrans), int64(f.In.Retrans), f.State())
}

// Host implements ingest.Sink.
func (w *Writer) Host(h *ingest.Host) error {
	ip := h.IP.String()
	if err := w.exec(sqlHost, ip, int64(h.PktsSent), int64(h.PktsRecv), int64(h.BytesSent), int64(h.BytesRecv),
		int64(h.FlowsOut), int64(h.FlowsIn), h.First, h.Last); err != nil {
		return err
	}
	for _, m := range h.MACs {
		if err := w.exec(sqlMAC, ip, MAC(m)); err != nil {
			return err
		}
	}
	return nil
}

// DNS implements ingest.Sink.
func (w *Writer) DNS(d *ingest.DNSRow) error {
	m := d.Msg
	var ans []string
	for _, a := range m.Answers {
		ans = append(ans, dnsmsg.TypeName(a.Type)+" "+a.Data)
	}
	return w.exec(sqlDNS, int64(d.PktIdx), d.TS, int64(d.FlowID), d.Src.String(), d.Dst.String(),
		int64(m.ID), b2i(m.QR), int64(m.RCode), m.QName, int64(m.QType), strings.Join(ans, "; "), d.Err)
}

// HTTP implements ingest.AppSink.
func (w *Writer) HTTP(r *app.HTTPRow) error {
	t := r.Txn
	return w.exec(sqlHTTP, int64(r.FlowID), int64(t.Frame), t.TS, r.Client.String(), r.Server.String(), int64(r.SPort),
		t.Method, t.Host, t.URI, t.Version, t.UserAgent, t.Referer, t.ReqType, t.AuthScheme, t.BasicUser, b2i(t.Cookie),
		t.ReqBody.Len, t.ReqBody.SHA256, int64(t.Status), int64(t.RespFrame), t.RespTS, t.RespType, t.Encoding,
		t.Server, t.Location, t.Filename, t.RespBody.Len, t.RespBody.SHA256, httpx.Sniff(t.RespBody.Head), b2i(t.Incomplete))
}

// TLS implements ingest.AppSink.
func (w *Writer) TLS(r *app.TLSRow) error {
	var (
		cver, sni, alpn, ja3, ja3h, ja4  string
		ver, chosen, cipher, ja3s, ja3sh string
		subj, iss, sans, csha            string
		self                             bool
	)
	if h := r.Hello; h != nil {
		cver, sni, alpn = tlsx.VersionName(h.MaxVersion), h.SNI, httpx.Clean(strings.Join(h.ALPN, ","), 256)
		ja3, ja3h, ja4 = h.JA3, h.JA3Hash, h.JA4
	}
	if s := r.ServerHi; s != nil {
		ver, chosen, cipher, ja3s, ja3sh = tlsx.VersionName(s.Version), httpx.Clean(s.ALPN, 64), app.CipherName(s.Cipher), s.JA3S, s.JA3SHash
	}
	if c := r.Cert; c != nil {
		subj, iss, sans, csha, self = c.Subject, c.Issuer, strings.Join(c.SANs, " "), c.SHA256, c.SelfSigned
	}
	nb, na := app.CertTimes(r.Cert)
	return w.exec(sqlTLS, int64(r.FlowID), int64(r.Frame), r.TS, r.Client.String(), r.Server.String(), int64(r.SPort),
		ver, cver, sni, alpn, chosen, cipher, ja3, ja3h, ja4, ja3s, ja3sh, subj, iss, sans, nb, na, b2i(self), csha, b2i(r.Incomplete))
}

// Finish implements ingest.Sink: writes meta and protocol stats, commits,
// builds indexes and leaves a single self-contained file.
func (w *Writer) Finish(st *ingest.Stats) error {
	for _, p := range st.Protos {
		if err := w.exec(sqlProto, p.Layer, p.Name, int64(p.Pkts), int64(p.Bytes)); err != nil {
			return err
		}
	}
	lt, _ := json.Marshal(st.LinkTypes)
	m := w.meta
	m["schema_version"] = SchemaVersion
	m["format"] = st.Format
	m["packets"] = strconv.FormatUint(st.Packets, 10)
	m["bytes"] = strconv.FormatUint(st.Bytes, 10)
	m["first_ts"] = strconv.FormatInt(st.First, 10)
	m["last_ts"] = strconv.FormatInt(st.Last, 10)
	m["flows"] = strconv.FormatUint(st.Flows, 10)
	m["hosts"] = strconv.FormatUint(st.Hosts, 10)
	m["dns"] = strconv.FormatUint(st.DNS, 10)
	m["http"] = strconv.FormatUint(st.HTTP, 10)
	m["tls"] = strconv.FormatUint(st.TLS, 10)
	m["truncated_pkts"] = strconv.FormatUint(st.TruncatedPkts, 10)
	m["unknown_link"] = strconv.FormatUint(st.UnknownLink, 10)
	m["non_ip"] = strconv.FormatUint(st.NonIP, 10)
	m["max_live_flows"] = strconv.Itoa(st.MaxLiveFlows)
	m["read_error"] = st.ReadErr
	m["linktypes"] = string(lt)
	m["ingest_finished"] = time.Now().UTC().Format(time.RFC3339)
	for k, v := range m {
		if err := w.exec(sqlMeta, k, v); err != nil {
			return err
		}
	}
	if err := w.exec(sqlAudit, time.Now().UnixNano(), "ingest",
		fmt.Sprintf("file=%s sha256=%s packets=%d", m["pcap_name"], m["pcap_sha256"], st.Packets)); err != nil {
		return err
	}
	if err := w.commit(); err != nil {
		return err
	}
	w.tx = nil
	for _, q := range indexes {
		if _, err := w.db.Exec(q); err != nil {
			return fmt.Errorf("index: %w", err)
		}
	}
	if w.AfterLoad != nil {
		if err := w.AfterLoad(w.db); err != nil {
			return fmt.Errorf("detections: %w", err)
		}
	}
	for _, p := range []string{"PRAGMA wal_checkpoint(TRUNCATE)", "PRAGMA journal_mode=DELETE", "ANALYZE"} {
		if _, err := w.db.Exec(p); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	return nil
}

// Close releases the database. After a failed run it rolls back.
func (w *Writer) Close() error {
	if w.tx != nil {
		for _, st := range w.stmts {
			st.Close()
		}
		w.tx.Rollback()
		w.tx = nil
	}
	return w.db.Close()
}
