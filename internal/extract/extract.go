// Package extract takes data back out of a case: matching packets as a new
// capture file (for Wireshark or another tool) and HTTP bodies as files.
// Both read the original capture through the offsets stored at ingest.
package extract

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/app"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/decode"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/frame"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/httpx"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/pcapio"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/view"
)

// Limits.
const (
	MaxExport  = 5_000_000 // packets in one export
	MaxBody    = 256 << 20 // bytes kept per carved body
	MaxDecoded = 512 << 20 // bytes after decompression
)

// PacketSQL selects the packets behind the rows of view v that match o:
// packets and flows directly, other tables through their flows. Hosts and
// findings are not tied to flows and are refused.
func PacketSQL(v *view.View, o view.Options) (string, []any, error) {
	o.Limit, o.Offset, o.Sort = 0, 0, ""
	w, args, err := v.Where(o)
	if err != nil {
		return "", nil, err
	}
	const cols = "SELECT p.idx, p.ts, p.file_off, p.caplen, p.origlen, p.linktype FROM packets p"
	switch {
	case v == view.Packets:
		return cols + " LEFT JOIN flows f ON f.id = p.flow_id" + w + " ORDER BY p.idx", args, nil
	case v.FlowSQL != "":
		// For ports the WHERE already limits the flows; grouping does not
		// change which flows belong.
		return cols + " WHERE p.flow_id IN (SELECT " + v.FlowSQL + " FROM " + v.From + w + ") ORDER BY p.idx", args, nil
	}
	return "", nil, fmt.Errorf("%s rows are not tied to packets; export from flows, packets, dns, http or tls", v.Name)
}

// Packets writes the packets selected by query to w as pcap (one link
// type) or pcapng (several). It returns the packet count.
func Packets(db *sql.DB, capture *frame.Capture, q string, args []any, w io.Writer) (int, error) {
	// Link types first, to choose the format.
	var links []int64
	rows, err := db.Query("SELECT DISTINCT linktype FROM ("+q+")", args...)
	if err != nil {
		return 0, err
	}
	for rows.Next() {
		var l int64
		rows.Scan(&l)
		links = append(links, l)
	}
	rows.Close()
	if len(links) == 0 {
		return 0, errors.New("no packets match")
	}
	var pw *pcapio.Writer
	if len(links) == 1 {
		pw, err = pcapio.NewWriter(w, uint16(links[0]))
	} else {
		pw, err = pcapio.NewNGWriter(w)
	}
	if err != nil {
		return 0, err
	}
	rows, err = db.Query(q, args...)
	if err != nil {
		return 0, err
	}
	type rec struct{ idx, ts, off, cap, orig, link int64 }
	var recs []rec
	for rows.Next() {
		var r rec
		if err := rows.Scan(&r.idx, &r.ts, &r.off, &r.cap, &r.orig, &r.link); err != nil {
			rows.Close()
			return 0, err
		}
		if len(recs) >= MaxExport {
			rows.Close()
			return 0, fmt.Errorf("more than %d packets match; narrow the selection", MaxExport)
		}
		recs = append(recs, r)
	}
	rows.Close()
	for _, r := range recs {
		data, err := capture.Read(r.off, r.cap)
		if err != nil {
			return pw.Count(), err
		}
		if err := pw.WritePacket(r.ts, uint16(r.link), data, uint32(r.orig)); err != nil {
			return pw.Count(), err
		}
	}
	return pw.Count(), pw.Flush()
}

// File is one carved HTTP body.
type File struct {
	HTTPID    int64
	Flow      uint64
	Frame     uint64 // frame of the request (or the response when no request was seen)
	Response  bool
	Name      string // safe file name
	URL       string
	Kind      string
	Encoding  string
	Decoded   bool   // Content-Encoding was undone
	SHA256    string // of Data
	WireSHA   string // of the body as transferred (matches the http table)
	Truncated bool
	Data      []byte
}

// Selection picks HTTP transactions to carve.
type Selection struct {
	HTTPIDs []int64
	Flows   []uint64
	Kinds   []string // resp_kind values, e.g. pe elf macho
	All     bool
	Decode  bool // undo gzip and deflate Content-Encoding
}

type txnInfo struct {
	id                            int64
	host, uri, filename, encoding string
	kind                          string
}

// Bodies re-reads the selected flows from the capture and calls fn for
// every non-empty request and response body.
func Bodies(db *sql.DB, capture *frame.Capture, sel Selection, fn func(*File) error) error {
	var where []string
	var args []any
	if len(sel.HTTPIDs) > 0 {
		where = append(where, "id IN ("+placeholders(len(sel.HTTPIDs))+")")
		for _, v := range sel.HTTPIDs {
			args = append(args, v)
		}
	}
	if len(sel.Flows) > 0 {
		where = append(where, "flow_id IN ("+placeholders(len(sel.Flows))+")")
		for _, v := range sel.Flows {
			args = append(args, int64(v))
		}
	}
	if len(sel.Kinds) > 0 {
		where = append(where, "resp_kind IN ("+placeholders(len(sel.Kinds))+")")
		for _, v := range sel.Kinds {
			args = append(args, v)
		}
	}
	if len(where) == 0 && !sel.All {
		return errors.New("choose what to carve")
	}
	q := "SELECT id, flow_id, frame, host, uri, filename, encoding, resp_kind FROM http"
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	rows, err := db.Query(q, args...)
	if err != nil {
		return err
	}
	want := map[[2]uint64]*txnInfo{}
	flows := map[uint64]bool{}
	for rows.Next() {
		var t txnInfo
		var flow, fr int64
		if err := rows.Scan(&t.id, &flow, &fr, &t.host, &t.uri, &t.filename, &t.encoding, &t.kind); err != nil {
			rows.Close()
			return err
		}
		want[[2]uint64{uint64(flow), uint64(fr)}] = &t
		flows[uint64(flow)] = true
	}
	rows.Close()
	if len(flows) == 0 {
		return errors.New("no HTTP transactions match")
	}
	ids := make([]any, 0, len(flows))
	for f := range flows {
		ids = append(ids, int64(f))
	}

	type buf struct {
		b         bytes.Buffer
		truncated bool
	}
	bodies := map[*httpx.Txn]*[2]buf{}
	tr := app.New()
	tr.Only = flows
	var cbErr error
	tr.OnBody = func(r *app.HTTPRow, resp bool, b []byte) {
		bb := bodies[r.Txn]
		if bb == nil {
			bb = &[2]buf{}
			bodies[r.Txn] = bb
		}
		side := 0
		if resp {
			side = 1
		}
		if room := MaxBody - bb[side].b.Len(); room < len(b) {
			b = b[:max(room, 0)]
			bb[side].truncated = true
		}
		bb[side].b.Write(b)
	}
	tr.OnHTTP = func(r *app.HTTPRow) {
		bb := bodies[r.Txn]
		delete(bodies, r.Txn)
		info := want[[2]uint64{r.FlowID, r.Frame}]
		if info == nil || bb == nil || cbErr != nil {
			return
		}
		for side := 0; side < 2; side++ {
			if bb[side].b.Len() == 0 {
				continue
			}
			f := &File{HTTPID: info.id, Flow: r.FlowID, Frame: r.Frame, Response: side == 1, URL: info.host + info.uri,
				Kind: info.kind, Data: bb[side].b.Bytes(), Truncated: bb[side].truncated}
			sum := sha256.Sum256(f.Data)
			f.WireSHA = hex.EncodeToString(sum[:])
			if side == 1 {
				f.Encoding = info.encoding
				if sel.Decode && f.Encoding != "" {
					if d, err := decodeBody(f.Encoding, f.Data); err == nil {
						f.Data, f.Decoded = d, true
						f.Kind = httpx.Sniff(d)
					}
				}
			} else {
				f.Kind = httpx.Sniff(f.Data)
			}
			sum = sha256.Sum256(f.Data)
			f.SHA256 = hex.EncodeToString(sum[:])
			f.Name = SafeName(info.id, side == 1, info.filename, info.uri, f.Kind)
			if err := fn(f); err != nil {
				cbErr = err
				return
			}
		}
	}

	pq := "SELECT idx, ts, file_off, caplen, linktype, flow_id FROM packets WHERE flow_id IN (" + placeholders(len(ids)) + ") ORDER BY idx"
	rows, err = db.Query(pq, ids...)
	if err != nil {
		return err
	}
	type rec struct{ idx, ts, off, cap, link, flow int64 }
	var recs []rec
	for rows.Next() {
		var r rec
		if err := rows.Scan(&r.idx, &r.ts, &r.off, &r.cap, &r.link, &r.flow); err != nil {
			rows.Close()
			return err
		}
		recs = append(recs, r)
	}
	rows.Close()
	var p decode.Packet
	for _, r := range recs {
		data, err := capture.Read(r.off, r.cap)
		if err != nil {
			return err
		}
		decode.Decode(uint16(r.link), data, &p)
		tr.Packet(uint64(r.flow), &p, uint64(r.idx), r.ts)
		if cbErr != nil {
			return cbErr
		}
	}
	tr.Flush()
	return cbErr
}

func placeholders(n int) string {
	return strings.TrimSuffix(strings.Repeat("?,", n), ",")
}

func decodeBody(enc string, b []byte) ([]byte, error) {
	var r io.Reader
	switch strings.ToLower(strings.TrimSpace(enc)) {
	case "gzip", "x-gzip":
		g, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return nil, err
		}
		r = g
	case "deflate":
		// Servers send either zlib-wrapped or raw deflate.
		if z, err := zlib.NewReader(bytes.NewReader(b)); err == nil {
			r = z
		} else {
			r = flate.NewReader(bytes.NewReader(b))
		}
	default:
		return nil, fmt.Errorf("encoding %q not supported", enc)
	}
	out, err := io.ReadAll(io.LimitReader(r, MaxDecoded+1))
	if err != nil {
		return nil, err
	}
	if len(out) > MaxDecoded {
		return nil, errors.New("decoded body too large")
	}
	return out, nil
}

var extFor = map[string]string{"pe": ".exe", "elf": ".elf", "macho": ".macho", "zip": ".zip", "pdf": ".pdf", "gzip": ".gz",
	"rar": ".rar", "7z": ".7z", "ole": ".ole", "png": ".png", "jpeg": ".jpg", "gif": ".gif", "html": ".html", "xml": ".xml",
	"json": ".json", "script": ".txt"}

// SafeName builds a file name that cannot leave the output folder or
// start with a dot: "<http id>-<name>" with only letters, digits, dot,
// dash and underscore. Request bodies get "-request".
func SafeName(id int64, resp bool, filename, uri, kind string) string {
	name := filename
	if name == "" {
		name = uri
		if i := strings.IndexAny(name, "?#"); i >= 0 {
			name = name[:i]
		}
		name = name[strings.LastIndex(name, "/")+1:]
	}
	var b strings.Builder
	for _, c := range name {
		if b.Len() >= 100 {
			break
		}
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '-', c == '_':
			b.WriteRune(c)
		default:
			b.WriteByte('_')
		}
	}
	n := strings.Trim(b.String(), ".")
	if n == "" {
		n = "body"
	}
	if !strings.Contains(n, ".") {
		n += extFor[kind]
	}
	side := ""
	if !resp {
		side = "-request"
	}
	return fmt.Sprintf("%d%s-%s", id, side, n)
}
