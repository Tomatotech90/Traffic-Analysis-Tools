// Package gui serves the live dashboard: the same page as tat report, with
// table rows, filters, packet bytes, notes, pcap export and carved files
// answered from the case database. One server can show every case: the
// start page lists them and each case lives under /c/<id>/.
//
// It listens on 127.0.0.1 only. Every request must carry the session
// token (once in the URL, then in an HttpOnly, SameSite=Strict cookie),
// a Host header naming the loopback address (stops DNS rebinding), and no
// cross-site Sec-Fetch-Site. Requests that change something (notes and
// tags) must be POST with a JSON body and an X-Tat-Request header, which
// another site cannot send without a preflight this server never allows.
package gui

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/ai"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/casefs"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/extract"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/frame"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/notes"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/query"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/report"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/view"
)

const (
	cookieName = "tat_session"
	maxPage    = 500
	maxHex     = 4096
	maxJSON    = 64 << 10
)

var caseID = regexp.MustCompile(`^[0-9a-f]{16}$`)

type caseView struct {
	id, dir, name string
	r             *store.Reader
	page          []byte
	pcap          string // capture to read packet bytes from
	recorded      bool   // pcap is the path stored at ingest
}

// Server is the dashboard.
type Server struct {
	root, version string
	token         string
	port          int
	mu            sync.Mutex
	cases         map[string]*caseView
	def           string
	// Reopen, if set, is used to open a case found on disk that was made by
	// an older tat; it should re-read the capture and return the new folder.
	Reopen func(dir string) (string, error)
}

// New prepares a dashboard for the cases under root.
func New(root, version string) (*Server, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return nil, err
	}
	return &Server{root: root, version: version, token: hex.EncodeToString(b[:]), cases: map[string]*caseView{}}, nil
}

// Add registers an open case. pcap is the capture to read packet bytes
// from; recorded says whether it is the path stored at ingest. The first
// case added is the default one.
func (s *Server) Add(dir string, r *store.Reader, pcap string, recorded bool) (string, error) {
	name := meta(r, "pcap_name")
	data, err := report.CollectLive(r, report.DefaultLimits, s.version)
	if err != nil {
		return "", err
	}
	if data.AI != nil {
		data.AI.Search = ai.Available()
	}
	page, err := report.Page(name, data)
	if err != nil {
		return "", err
	}
	id := meta(r, "pcap_sha256")
	if len(id) < 16 {
		return "", errors.New("case has no id")
	}
	id = id[:16]
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cases[id] = &caseView{id: id, dir: dir, name: name, r: r, page: page, pcap: pcap, recorded: recorded}
	if s.def == "" {
		s.def = id
	}
	return id, nil
}

func meta(r *store.Reader, k string) string {
	var v string
	r.DB.QueryRow("SELECT value FROM meta WHERE key = ?", k).Scan(&v)
	return v
}

// Close closes every case the server opened.
func (s *Server) Close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.cases {
		c.r.Close()
	}
	s.cases = map[string]*caseView{}
}

// get returns an open case, opening it from disk on first use.
func (s *Server) get(id string) (*caseView, error) {
	if !caseID.MatchString(id) {
		return nil, errNotFound
	}
	s.mu.Lock()
	c := s.cases[id]
	s.mu.Unlock()
	if c != nil {
		return c, nil
	}
	dir, err := casefs.Resolve(s.root, id)
	if err != nil {
		return nil, errNotFound
	}
	r, err := store.Open(casefs.DBPath(dir))
	if errors.Is(err, store.ErrOldSchema) && s.Reopen != nil {
		if dir, err = s.Reopen(dir); err == nil {
			r, err = store.Open(casefs.DBPath(dir))
		}
	}
	if err != nil {
		return nil, err
	}
	if _, err := s.Add(dir, r, meta(r, "pcap_path"), true); err != nil {
		r.Close()
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cases[id], nil
}

var errNotFound = errors.New("no such case")

// Listen binds 127.0.0.1 on port (0 picks a free one).
func (s *Server) Listen(port int) (net.Listener, error) {
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
	if err != nil {
		return nil, err
	}
	s.port = ln.Addr().(*net.TCPAddr).Port
	return ln, nil
}

// URL is the address to open, with the token.
func (s *Server) URL() string {
	return fmt.Sprintf("http://127.0.0.1:%d/?t=%s", s.port, s.token)
}

// Handler routes and guards every request.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", s.home)
	mux.HandleFunc("GET /cases", s.start)
	mux.HandleFunc("GET /c/{id}/{$}", s.withCase(s.index))
	mux.HandleFunc("GET /c/{id}/api/list", s.withCase(s.list))
	mux.HandleFunc("GET /c/{id}/api/packet", s.withCase(s.packet))
	mux.HandleFunc("GET /c/{id}/api/notes", s.withCase(s.notesList))
	mux.HandleFunc("POST /c/{id}/api/note", s.withCase(s.noteAdd))
	mux.HandleFunc("POST /c/{id}/api/note/delete", s.withCase(s.noteDelete))
	mux.HandleFunc("POST /c/{id}/api/tag", s.withCase(s.tag))
	mux.HandleFunc("GET /c/{id}/api/export", s.withCase(s.export))
	mux.HandleFunc("GET /c/{id}/api/file", s.withCase(s.file))
	mux.HandleFunc("GET /c/{id}/api/ai/search", s.withCase(s.aiSearch))
	return s.guard(mux)
}

func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		h.Set("X-Frame-Options", "DENY")
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		host := r.Host
		if host != fmt.Sprintf("127.0.0.1:%d", s.port) && host != fmt.Sprintf("localhost:%d", s.port) {
			http.Error(w, "bad host", http.StatusForbidden)
			return
		}
		if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" && site != "none" {
			http.Error(w, "cross-site request refused", http.StatusForbidden)
			return
		}
		// First visit: token in the URL becomes a cookie, then the URL is
		// cleaned so the token does not stay in history or bookmarks.
		if t := r.URL.Query().Get("t"); t != "" && r.URL.Path == "/" && r.Method == http.MethodGet {
			if !s.tokenOK(t) {
				http.Error(w, "bad token", http.StatusUnauthorized)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: cookieName, Value: s.token, Path: "/", HttpOnly: true,
				SameSite: http.SameSiteStrictMode})
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		c, err := r.Cookie(cookieName)
		if err != nil || !s.tokenOK(c.Value) {
			http.Error(w, "open the address tat printed (it carries the session token)", http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodPost {
			if r.Header.Get("X-Tat-Request") != "1" || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				http.Error(w, "refused", http.StatusForbidden)
				return
			}
			r.Body = http.MaxBytesReader(w, r.Body, maxJSON)
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) tokenOK(t string) bool {
	return subtle.ConstantTimeCompare([]byte(t), []byte(s.token)) == 1
}

func (s *Server) withCase(fn func(http.ResponseWriter, *http.Request, *caseView)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := s.get(r.PathValue("id"))
		if err != nil {
			if errors.Is(err, errNotFound) {
				fail(w, http.StatusNotFound, "no such case")
			} else {
				fail(w, http.StatusInternalServerError, err.Error())
			}
			return
		}
		fn(w, r, c)
	}
}

func (s *Server) home(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	def := s.def
	s.mu.Unlock()
	if def != "" {
		http.Redirect(w, r, "/c/"+def+"/", http.StatusSeeOther)
		return
	}
	s.start(w, r)
}

var startTmpl = template.Must(template.New("start").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="{{.CSP}}">
<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="referrer" content="no-referrer">
<title>tat: cases</title><style>{{.CSS}}</style></head><body>
<header class="top"><div class="brand">tat <span class="sub">traffic analysis</span></div><div class="file">all cases</div></header>
<main>
<div class="panel"><h2>Cases</h2><div class="body">
{{if .Cases}}<table class="t"><thead><tr><th>Capture</th><th class="num">Size</th><th>Read on</th><th>Case</th></tr></thead><tbody>
{{range .Cases}}<tr><td class="link"><a class="ip" href="/c/{{.ID}}/">{{.PcapName}}</a></td><td class="num">{{.SizeText}}</td><td>{{.Created}}</td><td class="mono">{{.ID}}</td></tr>
{{end}}</tbody></table>
{{else}}<div class="empty">No cases yet.</div>{{end}}
</div></div>
<div class="panel"><h2>Getting started</h2><div class="body">
<p>Open a capture from the terminal: <code>tat capture.pcap</code>. tat reads it once into a case (kept in {{.Root}}), then this page lists it.</p>
<p>In a case, start with <b>Look here first</b> on the Overview: the detections, most serious first. Click one to see the traffic behind it.
Every table has a search box: type any text, or a filter such as <code>flow.bytes &gt; 1MB</code> (all fields: <code>tat fields</code>).
Click a row for details and a Wireshark filter you can copy.</p>
<p>Red marks something worth a look, yellow is what you selected or searched for, blue is ordinary traffic.</p>
</div></div>
</main><footer class="foot">tat {{.Version}} · this page is served only to this machine</footer></body></html>`))

type caseRow struct {
	casefs.Info
	SizeText string
}

func (s *Server) start(w http.ResponseWriter, r *http.Request) {
	list, err := casefs.List(s.root)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	rows := make([]caseRow, 0, len(list))
	for _, c := range list {
		rows = append(rows, caseRow{Info: c, SizeText: human(c.Size)})
	}
	css := report.CSS()
	var b bytes.Buffer
	err = startTmpl.Execute(&b, map[string]any{
		"CSP":   template.HTMLAttr("default-src 'none'; style-src " + report.CSPHash(css) + "; base-uri 'none'; form-action 'none'"),
		"CSS":   template.CSS(css),
		"Cases": rows, "Root": s.root, "Version": s.version,
	})
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(b.Bytes())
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

func (s *Server) index(w http.ResponseWriter, r *http.Request, c *caseView) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Write(c.page)
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	enc.Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// looksLikeFilter tells a filter expression from plain search text.
var looksLikeFilter = regexp.MustCompile(`(?i)\b(flow|host|dns|packet|http|tls|finding)\.[a-z_0-9]+\b`)

// Conditions for the host, peer and flow selections, per table. Values are
// quoted and parsed by the filter language, never pasted into SQL.
func selection(tab, host, peer string, flow int64) ([]view.Cond, error) {
	var out []view.Cond
	q := strconv.Quote
	if host != "" {
		if _, err := netip.ParsePrefix(host); err != nil {
			if _, err := netip.ParseAddr(host); err != nil {
				return nil, fmt.Errorf("host %q is not an IP address or subnet", host)
			}
		}
	}
	if peer != "" {
		if _, err := netip.ParseAddr(peer); err != nil || host == "" {
			return nil, fmt.Errorf("peer %q needs a host and must be an IP address", peer)
		}
	}
	pair := func(f1, f2 string) view.Cond {
		a, b := q(host), q(peer)
		return view.Cond("((" + f1 + " == " + a + " and " + f2 + " == " + b + ") or (" + f1 + " == " + b + " and " + f2 + " == " + a + "))")
	}
	switch {
	case peer != "":
		switch tab {
		case "flows", "ports":
			out = append(out, pair("flow.client", "flow.server"))
		case "packets":
			out = append(out, pair("packet.src", "packet.dst"))
		case "dns":
			out = append(out, pair("dns.src", "dns.dst"))
		case "http":
			out = append(out, pair("http.client", "http.server"))
		case "tls":
			out = append(out, pair("tls.client", "tls.server"))
		case "hosts":
			out = append(out, view.Cond("(host.ip == "+q(host)+" or host.ip == "+q(peer)+")"))
		case "findings":
			out = append(out, view.Cond("((finding.host == "+q(host)+" and finding.peer == "+q(peer)+") or (finding.host == "+q(peer)+" and finding.peer == "+q(host)+"))"))
		}
	case host != "":
		h := q(host)
		switch tab {
		case "flows", "ports":
			out = append(out, view.Cond("flow.ip == "+h))
		case "packets":
			out = append(out, view.Cond("(packet.src == "+h+" or packet.dst == "+h+")"))
		case "dns":
			c := "(dns.src == " + h + " or dns.dst == " + h
			if !strings.Contains(host, "/") {
				c += " or dns.answers ~ " + q(`(^|; )(A|AAAA) `+regexp.QuoteMeta(host)+`(;|$)`)
			}
			out = append(out, view.Cond(c+")"))
		case "hosts":
			out = append(out, view.Cond("host.ip == "+h))
		case "http", "tls":
			out = append(out, view.Cond(tab+".ip == "+h))
		case "findings":
			if !strings.Contains(host, "/") {
				out = append(out, view.Cond("(finding.host == "+h+" or finding.peer == "+h+")"))
			}
		}
	}
	if flow > 0 {
		pre := map[string]string{"flows": "flow.id", "packets": "packet.flow", "dns": "dns.flow", "http": "http.flow", "tls": "tls.flow"}[tab]
		if pre != "" {
			out = append(out, view.Cond(pre+" == "+strconv.FormatInt(flow, 10)))
		}
	}
	return out, nil
}

// options turns request parameters into a listing for view v.
func options(v *view.View, p map[string][]string) (view.Options, error) {
	get := func(k string) string {
		if x := p[k]; len(x) > 0 {
			return x[0]
		}
		return ""
	}
	num := func(k string) int64 { n, _ := strconv.ParseInt(get(k), 10, 64); return n }
	conds, err := selection(v.Name, get("host"), get("peer"), num("flow"))
	if err != nil {
		return view.Options{}, err
	}
	o := view.Options{Extra: conds, Sort: get("sort"), Desc: get("desc") == "1", Asc: get("desc") == "0"}
	if from := num("from"); from > 0 {
		o.From = from * 1000 // page sends microseconds
	}
	if to := num("to"); to > 0 {
		o.To = to*1000 + 999
	}
	if qs := strings.TrimSpace(get("q")); qs != "" {
		if _, err := v.Compile(qs); err == nil {
			o.Filter = qs
		} else if looksLikeFilter.MatchString(qs) || strings.ContainsAny(qs, "=<>~") {
			if _, aerr := query.Compile(qs, view.AllFields); aerr == nil {
				return o, errors.New("these fields belong to another tab: " + err.Error())
			}
			return o, err
		} else {
			o.Text = qs
		}
	}
	return o, nil
}

func (s *Server) list(w http.ResponseWriter, r *http.Request, c *caseView) {
	p := r.URL.Query()
	v := view.ByName[p.Get("tab")]
	if v == nil {
		fail(w, http.StatusBadRequest, "unknown tab")
		return
	}
	o, err := options(v, p)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	size, _ := strconv.Atoi(p.Get("size"))
	if size <= 0 || size > maxPage {
		size = 100
	}
	page, _ := strconv.Atoi(p.Get("page"))
	o.Limit, o.Offset = size, max(page, 0)*size
	res, err := v.Run(c.r.DB, o)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	t := report.TableOf(res)
	writeJSON(w, http.StatusOK, map[string]any{"cols": t.Cols, "rows": t.Rows, "total": t.Total,
		"filter": o.Filter != "", "page": o.Offset / size, "size": size})
}

func (s *Server) packet(w http.ResponseWriter, r *http.Request, c *caseView) {
	n, err := strconv.ParseInt(r.URL.Query().Get("frame"), 10, 64)
	if err != nil || n < 1 {
		fail(w, http.StatusBadRequest, "frame must be a number")
		return
	}
	d, err := frame.Load(c.r.DB, n, c.pcap, c.recorded)
	if err != nil {
		code := http.StatusInternalServerError
		if errors.Is(err, frame.ErrNotFound) {
			code = http.StatusNotFound
		}
		fail(w, code, err.Error())
		return
	}
	dump := d.Data
	more := 0
	if len(dump) > maxHex {
		more, dump = len(dump)-maxHex, dump[:maxHex]
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"frame": d.Frame, "time": d.TS / 1000, "caplen": d.CapLen, "origlen": d.OrigLen, "flow": d.FlowID,
		"lines": d.Lines, "hex": hex.Dump(dump), "more": more, "warning": d.Warning,
	})
}

type noteJSON struct {
	ID     int64  `json:"id"`
	TS     int64  `json:"ts"` // microseconds
	Target string `json:"target"`
	Body   string `json:"body"`
	Tag    bool   `json:"tag"`
}

func (s *Server) notesList(w http.ResponseWriter, r *http.Request, c *caseView) {
	list, err := notes.List(c.r.DB, r.URL.Query().Get("target"))
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	out := make([]noteJSON, 0, len(list))
	for _, n := range list {
		out = append(out, noteJSON{ID: n.ID, TS: n.TS / 1000, Target: n.Target, Body: n.Body, Tag: n.Tag})
	}
	writeJSON(w, http.StatusOK, map[string]any{"notes": out})
}

// write runs fn with a writable connection to the case.
func (s *Server) write(w http.ResponseWriter, r *http.Request, c *caseView, in any, fn func(db *sql.DB) error) {
	if err := json.NewDecoder(io.LimitReader(r.Body, maxJSON)).Decode(in); err != nil {
		fail(w, http.StatusBadRequest, "bad request body")
		return
	}
	db, err := notes.Open(casefs.DBPath(c.dir))
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer db.Close()
	if err := fn(db); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) noteAdd(w http.ResponseWriter, r *http.Request, c *caseView) {
	var in struct{ Target, Body string }
	s.write(w, r, c, &in, func(db *sql.DB) error { _, err := notes.Add(db, in.Target, in.Body); return err })
}

func (s *Server) noteDelete(w http.ResponseWriter, r *http.Request, c *caseView) {
	var in struct{ ID int64 }
	s.write(w, r, c, &in, func(db *sql.DB) error { return notes.Delete(db, in.ID) })
}

func (s *Server) tag(w http.ResponseWriter, r *http.Request, c *caseView) {
	var in struct {
		Target, Tag string
		Remove      bool
	}
	s.write(w, r, c, &in, func(db *sql.DB) error { return notes.Tag(db, in.Target, in.Tag, in.Remove) })
}

func safeFile(s string) string {
	var b strings.Builder
	for _, c := range s {
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' {
			b.WriteRune(c)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), ".")
	if out == "" {
		return "capture"
	}
	return out
}

func (s *Server) export(w http.ResponseWriter, r *http.Request, c *caseView) {
	p := r.URL.Query()
	v := view.ByName[p.Get("tab")]
	if v == nil {
		fail(w, http.StatusBadRequest, "unknown tab")
		return
	}
	o, err := options(v, p)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	q, args, err := extract.PacketSQL(v, o)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	capf, err := frame.OpenCapture(c.r.DB, c.pcap, c.recorded)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer capf.Close()
	// Build in memory first so an error can still be reported as JSON.
	var buf bytes.Buffer
	if _, err := extract.Packets(c.r.DB, capf, q, args, &buf); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	base := strings.TrimSuffix(strings.TrimSuffix(c.name, ".pcapng"), ".pcap")
	ext := ".pcap"
	if bytes.HasPrefix(buf.Bytes(), []byte{0x0a, 0x0d, 0x0d, 0x0a}) {
		ext = ".pcapng"
	}
	w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
	w.Header().Set("Content-Disposition", `attachment; filename="`+safeFile(base+"-"+v.Name+"-"+time.Now().UTC().Format("150405"))+ext+`"`)
	w.Write(buf.Bytes())
}

func (s *Server) file(w http.ResponseWriter, r *http.Request, c *caseView) {
	id, err := strconv.ParseInt(r.URL.Query().Get("http"), 10, 64)
	if err != nil || id < 1 {
		fail(w, http.StatusBadRequest, "http must be a transaction id")
		return
	}
	wantResp := r.URL.Query().Get("side") != "request"
	capf, err := frame.OpenCapture(c.r.DB, c.pcap, c.recorded)
	if err != nil {
		fail(w, http.StatusInternalServerError, err.Error())
		return
	}
	defer capf.Close()
	var got *extract.File
	err = extract.Bodies(c.r.DB, capf, extract.Selection{HTTPIDs: []int64{id}, Decode: r.URL.Query().Get("raw") != "1"},
		func(f *extract.File) error {
			if f.Response == wantResp {
				got = f
			}
			return nil
		})
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if got == nil {
		fail(w, http.StatusNotFound, "that body is empty or was not captured")
		return
	}
	// Served as an opaque download: never rendered, never sniffed.
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", `attachment; filename="`+got.Name+`"`)
	h.Set("Content-Security-Policy", "sandbox; default-src 'none'")
	h.Set("X-Tat-SHA256", got.SHA256)
	w.Write(got.Data)
}

func (s *Server) aiSearch(w http.ResponseWriter, r *http.Request, c *caseView) {
	m, _, err := ai.Default()
	if err != nil {
		fail(w, http.StatusNotImplemented, err.Error())
		return
	}
	var kinds []string
	if k := r.URL.Query().Get("kind"); k != "" {
		kinds = []string{k}
	}
	res, err := ai.Search(c.r.DB, m, r.URL.Query().Get("q"), kinds, 50)
	if err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if res == nil {
		res = []ai.Item{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": res})
}
