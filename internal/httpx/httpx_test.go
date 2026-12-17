package httpx

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func sha(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }

// feed splits each side into pieces of n bytes to test every boundary.
func run(t *testing.T, req, resp string, n int) []*Txn {
	t.Helper()
	var out []*Txn
	c := NewConn(func(x *Txn) { out = append(out, x) })
	for i := 0; i < len(req); i += n {
		c.Feed(false, []byte(req[i:min(i+n, len(req))]), uint64(1+i), 0)
	}
	for i := 0; i < len(resp); i += n {
		c.Feed(true, []byte(resp[i:min(i+n, len(resp))]), uint64(1000+i), 0)
	}
	c.Close()
	return out
}

func TestPipelinedChunkedHead(t *testing.T) {
	req := "GET /a HTTP/1.1\r\nHost: example.com\r\nUser-Agent: curl/8.0\r\nAuthorization: Basic YWRtaW46czNjcmV0\r\n\r\n" +
		"POST /up HTTP/1.1\r\nHost: example.com\r\nContent-Type: text/plain\r\nContent-Length: 11\r\nCookie: a=b\r\n\r\nhello world" +
		"HEAD /h HTTP/1.1\r\nHost: x\r\n\r\n" +
		"GET /dl HTTP/1.1\r\nHost: x\r\n\r\n"
	body := "MZ\x90\x00 this is a fake exe"
	resp := "HTTP/1.1 100 Continue\r\n\r\n" +
		"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nServer: nginx\r\n\r\nhello" +
		"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n4;ext=1\r\nabcd\r\n3\r\nefg\r\n0\r\nX-T: 1\r\n\r\n" +
		"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n" + // HEAD: no body despite the length
		"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"tool.exe\"\r\n\r\n" + body
	for _, n := range []int{1, 2, 3, 7, 64, 100000} {
		out := run(t, req, resp, n)
		if len(out) != 4 {
			t.Fatalf("n=%d: %d txns", n, len(out))
		}
		a, p, h, d := out[0], out[1], out[2], out[3]
		if a.Method != "GET" || a.URI != "/a" || a.Host != "example.com" || a.UserAgent != "curl/8.0" ||
			a.AuthScheme != "Basic" || a.BasicUser != "admin" || a.Status != 200 || a.RespBody.SHA256 != sha("hello") ||
			a.Server != "nginx" || a.Incomplete {
			t.Fatalf("n=%d a: %+v", n, a)
		}
		if p.ReqBody.Len != 11 || p.ReqBody.SHA256 != sha("hello world") || p.Status != 201 || p.RespBody.Len != 7 ||
			p.RespBody.SHA256 != sha("abcdefg") || !p.Cookie || p.ReqType != "text/plain" {
			t.Fatalf("n=%d p: %+v", n, p)
		}
		if h.Method != "HEAD" || h.Status != 200 || h.RespBody.Len != 0 {
			t.Fatalf("n=%d h: %+v", n, h)
		}
		if d.Filename != "tool.exe" || d.RespBody.Len != int64(len(body)) || Sniff(d.RespBody.Head) != "pe" || d.Incomplete {
			t.Fatalf("n=%d d: %+v", n, d)
		}
		if strings.Contains(a.BasicUser, "s3cret") {
			t.Fatal("password kept")
		}
	}
}

func TestGapAndNoResponse(t *testing.T) {
	var out []*Txn
	c := NewConn(func(x *Txn) { out = append(out, x) })
	c.Feed(false, []byte("GET /x HTTP/1.1\r\nHost: a\r\n\r\n"), 1, 0)
	c.Feed(true, []byte("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial"), 2, 0)
	c.Gap(true)
	c.Feed(false, []byte("GET /y HTTP/1.1\r\nHost: a\r\n\r\n"), 3, 0)
	c.Close()
	if len(out) != 2 || !out[0].Incomplete || out[0].RespBody.Len != 7 || out[1].HasResp || out[1].URI != "/y" {
		t.Fatalf("%+v %+v", out[0], out[1])
	}
}

func TestHostileValues(t *testing.T) {
	out := run(t, "GET /\x1b[31m<script> HTTP/1.1\r\nHost: a\x00b\r\n\r\n", "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n", 5)
	if len(out) != 1 || out[0].URI != `/\x1b[31m<script>` || out[0].Host != `a\x00b` || out[0].Status != 404 {
		t.Fatalf("%+v", out)
	}
	if LooksLikeRequest([]byte("HELLO world")) || !LooksLikeRequest([]byte("GET / HTTP/1.1")) {
		t.Fatal("LooksLikeRequest")
	}
}

func TestOnBodyAndUntilClose(t *testing.T) {
	var got bytes.Buffer
	var out []*Txn
	c := NewConn(func(x *Txn) { out = append(out, x) })
	c.OnBody = func(_ *Txn, resp bool, b []byte) {
		if resp {
			got.Write(b)
		}
	}
	c.Feed(false, []byte("GET / HTTP/1.0\r\n\r\n"), 1, 0)
	c.Feed(true, []byte("HTTP/1.0 200 OK\r\n\r\nall of "), 2, 0)
	c.Feed(true, []byte("this until close"), 3, 0)
	c.Close()
	if got.String() != "all of this until close" || len(out) != 1 || out[0].Incomplete || out[0].RespBody.Len != 23 {
		t.Fatalf("%q %+v", got.String(), out)
	}
}

func FuzzConn(f *testing.F) {
	f.Add([]byte("GET / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"), []byte("HTTP/1.1 200 OK\r\n\r\nx"))
	f.Fuzz(func(t *testing.T, a, b []byte) {
		c := NewConn(func(*Txn) {})
		for i := 0; i < len(a); i += 5 {
			c.Feed(false, a[i:min(i+5, len(a))], 1, 0)
			if i < len(b) {
				c.Feed(true, b[i:min(i+5, len(b))], 2, 0)
			}
		}
		c.Close()
	})
}
