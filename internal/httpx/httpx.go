// Package httpx follows HTTP/1.x requests and responses in a reassembled
// TCP connection. It pairs each request with its response, records the
// headers that matter for analysis and hashes each body as it streams by
// (bodies are not kept unless the caller asks with OnBody). Values from the
// wire are escaped before they are stored.
package httpx

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"hash"
	"strconv"
	"strings"
)

// Limits.
const (
	MaxHead  = 64 << 10 // request or response head
	MaxField = 2048     // stored header value
	MaxURI   = 4096
	MaxQueue = 256 // pipelined requests waiting for a response
)

// Body describes one message body as transferred (after removing chunked
// framing, before any Content-Encoding is undone).
type Body struct {
	Len    int64
	SHA256 string
	Head   []byte // first bytes, for type detection
	h      hash.Hash
}

func (b *Body) write(p []byte) {
	if b.h == nil {
		b.h = sha256.New()
	}
	b.h.Write(p)
	b.Len += int64(len(p))
	if len(b.Head) < 64 {
		b.Head = append(b.Head, p[:min(len(p), 64-len(b.Head))]...)
	}
}

func (b *Body) finish() {
	if b.h != nil && b.SHA256 == "" {
		b.SHA256 = hex.EncodeToString(b.h.Sum(nil))
		b.h = nil
	}
}

// Txn is one request with its response.
type Txn struct {
	Frame      uint64 // first frame of the request
	TS         int64
	Method     string
	URI        string
	Version    string
	Host       string
	UserAgent  string
	Referer    string
	ReqType    string
	AuthScheme string // Authorization scheme, e.g. Basic, Bearer
	BasicUser  string // user name from Basic auth (the password is never kept)
	Cookie     bool
	ReqBody    Body

	HasResp   bool
	RespFrame uint64
	RespTS    int64
	Status    int
	RespType  string
	Encoding  string // Content-Encoding
	Server    string
	Location  string
	Filename  string // from Content-Disposition
	RespBody  Body

	Incomplete bool // a gap or the end of the capture cut it short
}

type state int

const (
	stHead state = iota
	stBody
	stChunkSize
	stChunkData
	stChunkEnd
	stTrailer
	stUntilClose
	stDead
)

type half struct {
	resp   bool
	st     state
	head   []byte
	line   []byte // chunk size or trailer line
	remain int64
	txn    *Txn
	frame  uint64
	ts     int64
}

// Conn is one TCP connection carrying HTTP/1.x.
type Conn struct {
	req, resp half
	queue     []*Txn
	// Done receives each finished transaction, in request order.
	Done func(*Txn)
	// OnBody, if set, receives body bytes as they are decoded from the
	// transfer framing (resp says which side).
	OnBody func(t *Txn, resp bool, b []byte)
}

// NewConn makes a parser. done is required.
func NewConn(done func(*Txn)) *Conn {
	c := &Conn{Done: done}
	c.resp.resp = true
	return c
}

// LooksLikeRequest reports whether a stream starts with an HTTP request.
func LooksLikeRequest(b []byte) bool {
	i := bytes.IndexByte(b, ' ')
	if i < 3 || i > 16 {
		return false
	}
	for _, c := range b[:i] {
		if c < 'A' || c > 'Z' {
			return false
		}
	}
	switch string(b[:i]) {
	case "GET", "POST", "PUT", "HEAD", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE",
		"PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "REPORT", "SEARCH":
		return true
	}
	return false
}

// Feed gives in-order bytes from one side.
func (c *Conn) Feed(resp bool, b []byte, frame uint64, ts int64) {
	h := &c.req
	if resp {
		h = &c.resp
	}
	for len(b) > 0 && h.st != stDead {
		var n int
		switch h.st {
		case stHead:
			n = c.feedHead(h, b, frame, ts)
		case stBody, stChunkData, stUntilClose:
			n = len(b)
			if h.st != stUntilClose && int64(n) > h.remain {
				n = int(h.remain)
			}
			c.body(h, b[:n])
			if h.st != stUntilClose {
				h.remain -= int64(n)
				if h.remain == 0 {
					if h.st == stBody {
						c.endMessage(h)
					} else {
						h.st = stChunkEnd
					}
				}
			}
		case stChunkSize, stChunkEnd, stTrailer:
			n = c.feedLine(h, b)
		}
		b = b[n:]
	}
}

// Gap marks the message in progress on one side as incomplete and stops
// following that side.
func (c *Conn) Gap(resp bool) {
	h := &c.req
	if resp {
		h = &c.resp
	}
	if h.txn != nil {
		h.txn.Incomplete = true
	} else if !resp && len(c.queue) > 0 {
		c.queue[len(c.queue)-1].Incomplete = true
	} else if resp && len(c.queue) > 0 {
		c.queue[0].Incomplete = true
	}
	h.st = stDead
}

// Close ends the connection: a response read until close is complete, and
// every transaction still waiting is passed to Done.
func (c *Conn) Close() {
	if c.resp.st == stUntilClose && c.resp.txn != nil {
		c.endMessage(&c.resp)
	}
	for _, h := range []*half{&c.req, &c.resp} {
		if h.txn != nil && (h.st == stBody || h.st == stChunkData || h.st == stChunkSize || h.st == stChunkEnd || h.st == stTrailer) {
			h.txn.Incomplete = true
		}
		if h.st == stHead && len(bytes.TrimSpace(h.head)) > 0 && len(c.queue) > 0 {
			c.queue[len(c.queue)-1].Incomplete = c.queue[len(c.queue)-1].Incomplete || !h.resp
		}
	}
	for _, t := range c.queue {
		t.ReqBody.finish()
		t.RespBody.finish()
		c.Done(t)
	}
	c.queue = nil
	c.req.st, c.resp.st = stDead, stDead
}

func (c *Conn) body(h *half, b []byte) {
	if h.txn == nil {
		return
	}
	if h.resp {
		h.txn.RespBody.write(b)
	} else {
		h.txn.ReqBody.write(b)
	}
	if c.OnBody != nil {
		c.OnBody(h.txn, h.resp, b)
	}
}

func (c *Conn) feedHead(h *half, b []byte, frame uint64, ts int64) int {
	if len(h.head) == 0 {
		// Blank lines between messages are allowed.
		i := 0
		for i < len(b) && (b[i] == '\r' || b[i] == '\n') {
			i++
		}
		if i > 0 {
			return i
		}
		h.frame, h.ts = frame, ts
	}
	start := len(h.head)
	h.head = append(h.head, b...)
	// Search from a little before the new bytes for the blank line.
	from := max(0, start-3)
	end := -1
	if i := bytes.Index(h.head[from:], []byte("\r\n\r\n")); i >= 0 {
		end = from + i + 4
	}
	if i := bytes.Index(h.head[from:], []byte("\n\n")); i >= 0 && (end < 0 || from+i+2 < end) {
		end = from + i + 2
	}
	if end < 0 {
		if len(h.head) > MaxHead {
			h.st = stDead
		}
		return len(b)
	}
	used := end - start
	head := h.head[:end]
	h.head = nil
	if h.resp {
		c.respHead(h, head)
	} else {
		c.reqHead(h, head)
	}
	return used
}

func (c *Conn) feedLine(h *half, b []byte) int {
	i := bytes.IndexByte(b, '\n')
	if i < 0 {
		h.line = append(h.line, b...)
		if len(h.line) > 4096 {
			c.Gap(h.resp)
		}
		return len(b)
	}
	line := strings.TrimSpace(string(append(h.line, b[:i]...)))
	h.line = h.line[:0]
	switch h.st {
	case stChunkEnd:
		h.st = stChunkSize // the CRLF after chunk data
	case stChunkSize:
		if j := strings.IndexByte(line, ';'); j >= 0 {
			line = line[:j]
		}
		n, err := strconv.ParseInt(strings.TrimSpace(line), 16, 64)
		switch {
		case err != nil || n < 0:
			c.Gap(h.resp)
		case n == 0:
			h.st = stTrailer
		default:
			h.st, h.remain = stChunkData, n
		}
	case stTrailer:
		if line == "" {
			c.endMessage(h)
		}
	}
	return i + 1
}

type header struct {
	first string
	kv    map[string]string
}

func parseHead(b []byte) header {
	lines := strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n")
	h := header{first: lines[0], kv: map[string]string{}}
	for _, l := range lines[1:] {
		i := strings.IndexByte(l, ':')
		if i <= 0 {
			continue
		}
		k := strings.ToLower(strings.TrimSpace(l[:i]))
		if _, dup := h.kv[k]; !dup {
			h.kv[k] = strings.TrimSpace(l[i+1:])
		}
	}
	return h
}

// Clean escapes bytes outside printable ASCII as \xNN and caps the length.
func Clean(s string, max int) string {
	var b strings.Builder
	for i := 0; i < len(s) && b.Len() < max; i++ {
		c := s[i]
		if c >= 0x20 && c < 0x7f && c != '\\' {
			b.WriteByte(c)
		} else {
			b.WriteString(`\x` + hex.EncodeToString([]byte{c}))
		}
	}
	return b.String()
}

func (c *Conn) reqHead(h *half, b []byte) {
	hd := parseHead(b)
	parts := strings.Fields(hd.first)
	if len(parts) != 3 || !strings.HasPrefix(parts[2], "HTTP/1.") || !LooksLikeRequest([]byte(hd.first)) {
		h.st = stDead
		return
	}
	t := &Txn{Frame: h.frame, TS: h.ts, Method: parts[0], URI: Clean(parts[1], MaxURI), Version: Clean(parts[2], 16),
		Host: Clean(hd.kv["host"], MaxField), UserAgent: Clean(hd.kv["user-agent"], MaxField),
		Referer: Clean(hd.kv["referer"], MaxField), ReqType: Clean(hd.kv["content-type"], MaxField)}
	_, t.Cookie = hd.kv["cookie"]
	if a := hd.kv["authorization"]; a != "" {
		scheme, cred, _ := strings.Cut(a, " ")
		t.AuthScheme = Clean(scheme, 32)
		if strings.EqualFold(scheme, "basic") {
			if dec, err := base64.StdEncoding.DecodeString(strings.TrimSpace(cred)); err == nil {
				user, _, _ := strings.Cut(string(dec), ":")
				t.BasicUser = Clean(user, 256)
			}
		}
	}
	if len(c.queue) >= MaxQueue {
		h.st = stDead
		return
	}
	c.queue = append(c.queue, t)
	h.txn = t
	c.startBody(h, hd, false)
}

func (c *Conn) respHead(h *half, b []byte) {
	hd := parseHead(b)
	parts := strings.SplitN(hd.first, " ", 3)
	if len(parts) < 2 || !strings.HasPrefix(parts[0], "HTTP/1.") {
		h.st = stDead
		return
	}
	code, err := strconv.Atoi(parts[1])
	if err != nil || code < 100 || code > 999 {
		h.st = stDead
		return
	}
	if code >= 100 && code < 200 && code != 101 {
		return // interim response; the real one follows
	}
	var t *Txn
	if len(c.queue) > 0 && !c.queue[0].HasResp {
		t = c.queue[0]
	} else {
		t = &Txn{Frame: h.frame, TS: h.ts, Incomplete: true} // response without a request seen
		c.queue = append([]*Txn{t}, c.queue...)
	}
	t.HasResp, t.RespFrame, t.RespTS, t.Status = true, h.frame, h.ts, code
	t.RespType = Clean(hd.kv["content-type"], MaxField)
	t.Encoding = Clean(hd.kv["content-encoding"], 64)
	t.Server = Clean(hd.kv["server"], MaxField)
	t.Location = Clean(hd.kv["location"], MaxURI)
	t.Filename = Clean(dispositionName(hd.kv["content-disposition"]), 512)
	h.txn = t
	switch {
	case code == 101 || (t.Method == "CONNECT" && code < 300):
		c.endMessage(h)
		c.req.st, h.st = stDead, stDead // the connection becomes something else
		return
	case t.Method == "HEAD" || code == 204 || code == 304:
		c.endMessage(h)
		return
	}
	c.startBody(h, hd, true)
}

func dispositionName(v string) string {
	for _, p := range strings.Split(v, ";") {
		k, val, ok := strings.Cut(strings.TrimSpace(p), "=")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		val = strings.Trim(strings.TrimSpace(val), `"`)
		if k == "filename*" {
			if i := strings.Index(val, "''"); i >= 0 {
				val = val[i+2:]
			}
			return val
		}
		if k == "filename" {
			return val
		}
	}
	return ""
}

func (c *Conn) startBody(h *half, hd header, resp bool) {
	te := strings.ToLower(hd.kv["transfer-encoding"])
	switch {
	case strings.Contains(te, "chunked"):
		h.st = stChunkSize
	case hd.kv["content-length"] != "":
		n, err := strconv.ParseInt(strings.TrimSpace(hd.kv["content-length"]), 10, 64)
		if err != nil || n < 0 {
			c.Gap(h.resp)
			return
		}
		if n == 0 {
			c.endMessage(h)
			return
		}
		h.st, h.remain = stBody, n
	case resp:
		h.st = stUntilClose
	default:
		c.endMessage(h) // a request without a length has no body
	}
}

func (c *Conn) endMessage(h *half) {
	t := h.txn
	h.txn, h.st = nil, stHead
	if t == nil {
		return
	}
	if !h.resp {
		t.ReqBody.finish()
		return
	}
	t.RespBody.finish()
	// The response finishes its transaction (always the head of the queue).
	if len(c.queue) > 0 && c.queue[0] == t {
		c.queue = c.queue[1:]
		t.ReqBody.finish()
		c.Done(t)
	}
}

// Sniff names a body type from its first bytes.
func Sniff(b []byte) string {
	switch {
	case len(b) == 0:
		return ""
	case bytes.HasPrefix(b, []byte("MZ")):
		return "pe"
	case bytes.HasPrefix(b, []byte("\x7fELF")):
		return "elf"
	case bytes.HasPrefix(b, []byte{0xcf, 0xfa, 0xed, 0xfe}), bytes.HasPrefix(b, []byte{0xce, 0xfa, 0xed, 0xfe}),
		bytes.HasPrefix(b, []byte{0xca, 0xfe, 0xba, 0xbe}):
		return "macho"
	case bytes.HasPrefix(b, []byte("PK\x03\x04")):
		return "zip"
	case bytes.HasPrefix(b, []byte("%PDF")):
		return "pdf"
	case bytes.HasPrefix(b, []byte{0x1f, 0x8b}):
		return "gzip"
	case bytes.HasPrefix(b, []byte("Rar!")):
		return "rar"
	case bytes.HasPrefix(b, []byte("7z\xbc\xaf\x27\x1c")):
		return "7z"
	case bytes.HasPrefix(b, []byte{0xd0, 0xcf, 0x11, 0xe0}):
		return "ole"
	case bytes.HasPrefix(b, []byte("\x89PNG")):
		return "png"
	case bytes.HasPrefix(b, []byte{0xff, 0xd8, 0xff}):
		return "jpeg"
	case bytes.HasPrefix(b, []byte("GIF8")):
		return "gif"
	case bytes.HasPrefix(b, []byte("#!")):
		return "script"
	}
	t := bytes.ToLower(bytes.TrimSpace(b))
	switch {
	case bytes.HasPrefix(t, []byte("<!doctype html")), bytes.HasPrefix(t, []byte("<html")):
		return "html"
	case bytes.HasPrefix(t, []byte("<?xml")):
		return "xml"
	case bytes.HasPrefix(t, []byte("{")), bytes.HasPrefix(t, []byte("[")):
		return "json"
	}
	return "data"
}
