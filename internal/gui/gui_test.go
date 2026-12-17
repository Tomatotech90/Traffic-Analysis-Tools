package gui_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/gui"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/ingest"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/pcapio"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/store/sqlitetest"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/testgen"
)

const testID = "00112233aabbccdd"

type env struct {
	srv  *gui.Server
	base string
	c    *http.Client
}

// start serves a case made of the web and scan scenarios (scan 10 s later).
func start(t *testing.T) *env {
	t.Helper()
	name, err := sqlitetest.Register()
	if err != nil {
		t.Skip("python3 not available")
	}
	store.DriverName = name
	dir := t.TempDir()
	pkts := testgen.WebScenario()
	for _, p := range testgen.ScanScenario() {
		p.TS += 10e9
		pkts = append(pkts, p)
	}
	var buf bytes.Buffer
	testgen.WritePcap(&buf, 1, false, binary.LittleEndian, pkts)
	pcap := filepath.Join(dir, "cap.pcap")
	os.WriteFile(pcap, buf.Bytes(), 0o644)
	db := filepath.Join(dir, "case.db")
	w, err := store.Create(db)
	if err != nil {
		t.Fatal(err)
	}
	w.SetMeta("pcap_name", "cap.pcap")
	w.SetMeta("pcap_sha256", testID+"00000000000000000000000000000000000000000000000000")
	w.SetMeta("pcap_size", strconv.Itoa(buf.Len()))
	if _, err := ingest.Run(context.Background(), bytes.NewReader(buf.Bytes()), w, ingest.Options{}); err != nil {
		t.Fatal(err)
	}
	w.Close()
	r, err := store.Open(db)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := gui.New(t.TempDir(), "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	if id, err := srv.Add(dir, r, pcap, false); err != nil || id != testID {
		t.Fatal(id, err)
	}
	ln, err := srv.Listen(0)
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: srv.Handler()}
	go hs.Serve(ln)
	t.Cleanup(func() { hs.Close() })
	jar, _ := cookiejar.New(nil)
	u, _ := url.Parse(srv.URL())
	return &env{srv: srv, base: "http://" + u.Host, c: &http.Client{Jar: jar}}
}

func (e *env) login(t *testing.T) {
	t.Helper()
	res, err := e.c.Get(e.srv.URL())
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("login: %v %v", res.StatusCode, err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.Request.URL.RawQuery != "" {
		t.Fatalf("token left in the URL: %s", res.Request.URL)
	}
	if !bytes.Contains(b, []byte(`{"mode":"live"`)) {
		t.Fatal("page is not in live mode")
	}
}

type listResp struct {
	Cols   []string `json:"cols"`
	Rows   [][]any  `json:"rows"`
	Total  int64    `json:"total"`
	Filter bool     `json:"filter"`
	Error  string   `json:"error"`
}

func (e *env) list(t *testing.T, params string) (int, listResp) {
	t.Helper()
	res, err := e.c.Get(e.base + "/c/" + testID + "/api/list?" + params)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var l listResp
	json.NewDecoder(res.Body).Decode(&l)
	return res.StatusCode, l
}

func TestAccessControl(t *testing.T) {
	e := start(t)
	plain := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, tc := range []struct {
		name string
		req  func() *http.Request
		want int
	}{
		{"no token", func() *http.Request { r, _ := http.NewRequest("GET", e.base+"/", nil); return r }, 401},
		{"api without cookie", func() *http.Request {
			r, _ := http.NewRequest("GET", e.base+"/c/"+testID+"/api/list?tab=flows", nil)
			return r
		}, 401},
		{"wrong token", func() *http.Request { r, _ := http.NewRequest("GET", e.base+"/?t=deadbeef", nil); return r }, 401},
		{"DNS rebinding host", func() *http.Request {
			r, _ := http.NewRequest("GET", e.srv.URL(), nil)
			r.Host = "evil.example:80"
			return r
		}, 403},
		{"cross-site", func() *http.Request {
			r, _ := http.NewRequest("GET", e.srv.URL(), nil)
			r.Header.Set("Sec-Fetch-Site", "cross-site")
			return r
		}, 403},
		{"PUT", func() *http.Request { r, _ := http.NewRequest("PUT", e.srv.URL(), nil); return r }, 405},
		{"POST without cookie", func() *http.Request { r, _ := http.NewRequest("POST", e.base+"/c/"+testID+"/api/note", nil); return r }, 401},
		{"good token", func() *http.Request { r, _ := http.NewRequest("GET", e.srv.URL(), nil); return r }, 303},
	} {
		res, err := plain.Do(tc.req())
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, res.StatusCode, tc.want)
		}
		if tc.want == 303 {
			ck := res.Header.Get("Set-Cookie")
			if !strings.Contains(ck, "HttpOnly") || !strings.Contains(ck, "SameSite=Strict") {
				t.Errorf("cookie flags: %s", ck)
			}
		}
		if res.Header.Get("X-Content-Type-Options") != "nosniff" || res.Header.Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s: security headers missing", tc.name)
		}
	}
}

func TestListAPI(t *testing.T) {
	e := start(t)
	e.login(t)
	for _, tc := range []struct {
		params string
		total  int64
		filter bool
	}{
		{"tab=flows", 211, false},
		{"tab=flows&q=10.0.0.5", 5, false},
		{"tab=flows&q=" + url.QueryEscape("flow.state == rejected"), 198, true},
		{"tab=flows&host=10.0.0.10", 205, false},
		{"tab=flows&host=" + url.QueryEscape("10.0.0.0/24"), 210, false},
		{"tab=flows&host=10.0.0.5&peer=93.184.216.34", 1, false},
		{"tab=packets&flow=2", 11, false},
		{"tab=packets&host=10.0.0.5&peer=93.184.216.34", 11, false},
		{"tab=dns&host=93.184.216.34", 1, false},
		{"tab=hosts&q=fe80", 2, false},
		{"tab=ports&host=10.0.0.10", 205, false},
		{"tab=flows&from=" + strconv.FormatInt((testgen.Base+9e9)/1000, 10), 205, false},
	} {
		code, l := e.list(t, tc.params)
		if code != 200 || l.Total != tc.total || l.Filter != tc.filter {
			t.Errorf("%s: code %d total %d filter %v err %q, want %d %v", tc.params, code, l.Total, l.Filter, l.Error, tc.total, tc.filter)
		}
	}
	// Paging and column sort.
	_, p0 := e.list(t, "tab=flows&sort=client&desc=1&size=10&page=0")
	_, p1 := e.list(t, "tab=flows&sort=client&desc=1&size=10&page=1")
	if len(p0.Rows) != 10 || len(p1.Rows) != 10 || p0.Rows[0][0] == p1.Rows[0][0] {
		t.Fatal("paging")
	}
	if p0.Cols[len(p0.Cols)-1] != "ws" {
		t.Fatal("ws column missing")
	}
	// Errors come back as 400 with a message, never as SQL.
	for params, want := range map[string]string{
		"tab=nope": "unknown tab",
		"tab=flows&q=" + url.QueryEscape("flow.nope == 1"):    "unknown field",
		"tab=flows&q=" + url.QueryEscape("dns.qname == x"):    "another tab",
		"tab=flows&host=" + url.QueryEscape(`1.2.3.4" or 1`):  "not an IP",
		"tab=flows&peer=1.2.3.4":                              "needs a host",
		"tab=flows&sort=" + url.QueryEscape("id; DROP TABLE"): "choose one of",
	} {
		code, l := e.list(t, params)
		if code != 400 || !strings.Contains(l.Error, want) {
			t.Errorf("%s: %d %q, want 400 with %q", params, code, l.Error, want)
		}
	}
	// The table is still there after the DROP attempt.
	if _, l := e.list(t, "tab=flows"); l.Total != 211 {
		t.Fatal("flows changed")
	}
}

func TestPacketAPI(t *testing.T) {
	e := start(t)
	e.login(t)
	get := func(q string) (int, map[string]any) {
		res, err := e.c.Get(e.base + "/c/" + testID + "/api/packet?" + q)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var m map[string]any
		json.NewDecoder(res.Body).Decode(&m)
		return res.StatusCode, m
	}
	code, m := get("frame=2")
	lines, _ := json.Marshal(m["lines"])
	if code != 200 || !strings.Contains(string(lines), "DNS       response NOERROR id 0x1111") ||
		!strings.Contains(m["hex"].(string), "|.......example.c|") {
		t.Fatalf("frame 2: %d %v", code, m)
	}
	if code, _ := get("frame=99999"); code != 404 {
		t.Fatalf("missing frame: %d", code)
	}
	if code, _ := get("frame=abc"); code != 400 {
		t.Fatalf("bad frame: %d", code)
	}
}

func (e *env) post(t *testing.T, path, body string, hdr bool) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("POST", e.base+"/c/"+testID+path, strings.NewReader(body))
	if hdr {
		req.Header.Set("X-Tat-Request", "1")
		req.Header.Set("Content-Type", "application/json")
	} else {
		req.Header.Set("Content-Type", "text/plain") // what a cross-site form could send
	}
	res, err := e.c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func (e *env) get(t *testing.T, path string) (*http.Response, []byte) {
	t.Helper()
	res, err := e.c.Get(e.base + path)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res, b
}

func TestNotesExportFiles(t *testing.T) {
	e := start(t)
	e.login(t)
	// Writes need the custom header and JSON.
	if code, _ := e.post(t, "/api/note", `{"target":"flow:2","body":"checked"}`, false); code != 403 {
		t.Fatalf("note without header: %d", code)
	}
	if code, b := e.post(t, "/api/note", `{"target":"flow:2","body":"checked <b>x</b>"}`, true); code != 200 {
		t.Fatalf("note: %d %s", code, b)
	}
	if code, b := e.post(t, "/api/note", `{"target":"nope:1","body":"x"}`, true); code != 400 || !strings.Contains(b, "target") {
		t.Fatalf("bad target: %d %s", code, b)
	}
	if code, _ := e.post(t, "/api/tag", `{"target":"host:10.0.0.5","tag":"victim"}`, true); code != 200 {
		t.Fatal("tag")
	}
	_, b := e.get(t, "/c/"+testID+"/api/notes")
	if !strings.Contains(string(b), `"body":"checked \u003cb\u003ex\u003c/b\u003e"`) || !strings.Contains(string(b), `"victim"`) {
		t.Fatalf("notes: %s", b)
	}
	if code, _ := e.post(t, "/api/note/delete", `{"id":1}`, true); code != 200 {
		t.Fatal("delete")
	}

	// Export the packets of the HTTP flow as a capture.
	res, body := e.get(t, "/c/"+testID+"/api/export?tab=flows&flow=2")
	if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Disposition"), "attachment;") ||
		!bytes.HasPrefix(body, []byte{0x4d, 0x3c, 0xb2, 0xa1}) {
		t.Fatalf("export: %d %q", res.StatusCode, body[:min(len(body), 40)])
	}
	rd, _ := pcapio.NewReader(bytes.NewReader(body))
	n := 0
	for {
		if _, err := rd.Next(); err != nil {
			break
		}
		n++
	}
	if n != 11 {
		t.Fatalf("exported %d packets", n)
	}
	if res, _ := e.get(t, "/c/"+testID+"/api/export?tab=hosts"); res.StatusCode != 400 {
		t.Fatal("hosts export")
	}

	// The HTTP response body, as an opaque download.
	res, body = e.get(t, "/c/"+testID+"/api/file?http=1")
	if res.StatusCode != 200 || string(body) != "hello" || res.Header.Get("Content-Type") != "application/octet-stream" ||
		!strings.Contains(res.Header.Get("Content-Security-Policy"), "sandbox") || res.Header.Get("Content-Disposition") != `attachment; filename="1-body"` {
		t.Fatalf("file: %d %q %v", res.StatusCode, body, res.Header)
	}

	// Start page and unknown cases.
	res, body = e.get(t, "/cases")
	if res.StatusCode != 200 || !strings.Contains(string(body), "No cases yet") {
		t.Fatalf("start: %d", res.StatusCode)
	}
	for _, p := range []string{"/c/ffffffffffffffff/", "/c/../../etc/passwd", "/c/ZZ/api/list?tab=flows"} {
		if res, _ := e.get(t, p); res.StatusCode != 404 {
			t.Errorf("%s: %d", p, res.StatusCode)
		}
	}
	// HTTP and TLS tabs work through the list API too.
	if code, l := e.list(t, "tab=http&q="+url.QueryEscape("http.status == 200")); code != 200 || l.Total != 1 {
		t.Fatalf("http tab: %d %+v", code, l)
	}
}
