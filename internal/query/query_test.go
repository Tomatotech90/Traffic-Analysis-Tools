package query_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/query"
)

var fields = map[string]query.Field{
	"flow.client": {SQL: "f.client", Kind: query.IP},
	"flow.ip":     {Kind: query.IP, Either: []string{"f.client", "f.server"}},
	"flow.sport":  {SQL: "f.sport", Kind: query.Port},
	"flow.bytes":  {SQL: "(f.bo + f.bi)", Kind: query.Bytes},
	"flow.dur":    {SQL: "(f.l - f.f)", Kind: query.Dur},
	"flow.proto":  {SQL: "f.proto", Kind: query.Proto},
	"flow.state":  {SQL: "f.state", Kind: query.Enum, Values: []string{"closed", "reset"}},
	"flow.start":  {SQL: "f.first_ts", Kind: query.Time},
	"dns.qname":   {SQL: "d.qname", Kind: query.Str},
	"dns.rcode":   {SQL: "d.rcode", Kind: query.Code, Names: map[string]int64{"NXDOMAIN": 3}},
	"dns.resp":    {SQL: "d.qr", Kind: query.Bool},
	"pkt.flag":    {SQL: "p.fl", Kind: query.Flag, Names: map[string]int64{"SYN": 2}},
	"host.mac":    {SQL: "h.ip", Kind: query.MAC},
}

func TestCompile(t *testing.T) {
	for _, tc := range []struct {
		in    string
		where string
		args  []any
	}{
		{`flow.sport == 443`, `f.sport = ?`, []any{int64(443)}},
		{`flow.sport=443`, `f.sport = ?`, []any{int64(443)}},
		{`flow.bytes > 1.5MB`, `(f.bo + f.bi) > ?`, []any{int64(1500000)}},
		{`flow.bytes >= 2KiB`, `(f.bo + f.bi) >= ?`, []any{int64(2048)}},
		{`flow.dur > 500ms`, `(f.l - f.f) > ?`, []any{int64(500e6)}},
		{`flow.proto == tcp`, `f.proto = ?`, []any{int64(6)}},
		{`flow.state != RESET`, `f.state <> ?`, []any{"reset"}},
		{`dns.rcode == nxdomain`, `d.rcode = ?`, []any{int64(3)}},
		{`dns.resp == false`, `d.qr = ?`, []any{int64(0)}},
		{`pkt.flag == SYN`, `(p.fl & ?) <> 0`, []any{int64(2)}},
		{`pkt.flag != syn`, `(p.fl & ?) = 0`, []any{int64(2)}},
		{`flow.client == 10.0.0.5`, `f.client = ?`, []any{"10.0.0.5"}},
		{`flow.client == ::ffff:10.0.0.5`, `f.client = ?`, []any{"10.0.0.5"}},
		{`flow.client == 10.1.2.3/8`, `tat_cidr(f.client, ?) = 1`, []any{"10.0.0.0/8"}},
		{`flow.client != 10.0.0.0/8`, `tat_cidr(f.client, ?) = 0`, []any{"10.0.0.0/8"}},
		{`flow.ip == 1.2.3.4`, `(f.client = ? OR f.server = ?)`, []any{"1.2.3.4", "1.2.3.4"}},
		{`flow.ip != 1.2.3.4`, `(f.client <> ? AND f.server <> ?)`, []any{"1.2.3.4", "1.2.3.4"}},
		{`dns.qname == "Example.COM"`, `d.qname = ? COLLATE NOCASE`, []any{"Example.COM"}},
		{`dns.qname ~ "\.xyz$"`, `d.qname REGEXP ?`, []any{`\.xyz$`}},
		{`dns.qname !~ 'a\'b'`, `NOT (d.qname REGEXP ?)`, []any{`a'b`}},
		{`flow.start > "2026-01-01 00:00:01"`, `f.first_ts > ?`, []any{int64(1767225601e9)}},
		{`host.mac == AA:BB:CC:DD:EE:FF`, `EXISTS (SELECT 1 FROM host_macs hm WHERE hm.ip = h.ip AND hm.mac = ?)`, []any{"aa:bb:cc:dd:ee:ff"}},
		// precedence: and binds tighter than or
		{`flow.sport == 1 or flow.sport == 2 and flow.sport == 3`,
			`(f.sport = ? OR (f.sport = ? AND f.sport = ?))`, []any{int64(1), int64(2), int64(3)}},
		{`(flow.sport == 1 || flow.sport == 2) && !flow.sport == 3`,
			`(((f.sport = ? OR f.sport = ?)) AND (NOT f.sport = ?))`, []any{int64(1), int64(2), int64(3)}},
		{`not (flow.sport == 1)`, `(NOT (f.sport = ?))`, []any{int64(1)}},
	} {
		c, err := query.Compile(tc.in, fields)
		if err != nil {
			t.Errorf("%s: %v", tc.in, err)
			continue
		}
		if c.Where != tc.where || !reflect.DeepEqual(c.Args, tc.args) {
			t.Errorf("%s\n got  %s %v\n want %s %v", tc.in, c.Where, c.Args, tc.where, tc.args)
		}
	}
}

func TestCompileErrors(t *testing.T) {
	for in, want := range map[string]string{
		``:                               "empty",
		`flow.nope == 1`:                 "unknown field",
		`flow.sport`:                     "operator",
		`flow.sport ==`:                  "value",
		`flow.sport == 70000`:            "port",
		`flow.sport == abc`:              "port",
		`flow.client > 10.0.0.1`:         "does not support",
		`flow.client == 999.1.1.1`:       "not an IP",
		`flow.client == 10.0.0.0/99`:     "CIDR",
		`flow.ip > 1.2.3.4`:              "only supports",
		`flow.state == open`:             "not one of",
		`flow.proto == gre2`:             "unknown protocol",
		`flow.bytes > lots`:              "not a size",
		`flow.dur > 5parsecs`:            "duration",
		`dns.qname ~ "(unclosed"`:        "regular expression",
		`dns.qname > "a"`:                "does not support",
		`dns.qname == "x`:                "unterminated",
		`(flow.sport == 1`:               "missing )",
		`flow.sport == 1 flow.sport`:     "unexpected",
		`flow.sport == 1 & 2`:            "&&",
		`pkt.flag == XYZ`:                "unknown flag",
		`host.mac == zz`:                 "MAC",
		`flow.start > yesterday`:         "not a time",
		`dns.resp == maybe`:              "true or false",
		strings.Repeat("(", 100) + "x":   "nested too deeply",
		strings.Repeat("a", 5000):        "longer than",
		`flow.sport == 1 ; DROP TABLE x`: "unexpected",
	} {
		_, err := query.Compile(in, fields)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%.40q: err %v, want %q", in, err, want)
		}
	}
}

func TestValuesNeverReachSQL(t *testing.T) {
	evil := `x' OR '1'='1"; DROP TABLE flows; --`
	c, err := query.Compile(`dns.qname == "`+strings.ReplaceAll(evil, `"`, `\"`)+`"`, fields)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(c.Where, "DROP") || strings.Contains(c.Where, "'") {
		t.Fatalf("value leaked into SQL: %s", c.Where)
	}
	if c.Args[0] != evil {
		t.Fatalf("arg %q", c.Args[0])
	}
}

func TestParseBound(t *testing.T) {
	start := int64(1767225600e9) + 123 // 2026-01-01 00:00:00 UTC
	for in, want := range map[string]int64{
		"+30s":                         start + 30e9,
		"+1m30s":                       start + 90e9,
		"00:01":                        1767225600e9 + 60e9,
		"00:00:02.5":                   1767225600e9 + 2.5e9,
		"2026-01-01 00:00:05":          1767225600e9 + 5e9,
		"2026-01-01T00:00:05Z":         1767225600e9 + 5e9,
		"2026-01-01T00:00:05.25+00:00": 1767225600e9 + 5.25e9,
	} {
		got, err := query.ParseBound(in, start)
		if err != nil || got != want {
			t.Errorf("%s: %d %v, want %d", in, got, err, want)
		}
	}
	if _, err := query.ParseBound("noon", start); err == nil {
		t.Error("bad bound accepted")
	}
}

func FuzzCompile(f *testing.F) {
	for _, s := range []string{`flow.sport == 443 and flow.bytes > 1MB`, `not (dns.qname ~ "a.*b" || dns.rcode == 3)`,
		`flow.ip == 10.0.0.0/8`, `"`, `((((`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		c, err := query.Compile(s, fields)
		if err != nil {
			return
		}
		if strings.Count(c.Where, "?") != len(c.Args) {
			t.Fatalf("placeholders %d args %d: %s", strings.Count(c.Where, "?"), len(c.Args), c.Where)
		}
		// Every string value must be a parameter, never SQL text.
		for _, a := range c.Args {
			if s, ok := a.(string); ok && len(s) > 3 && strings.Contains(c.Where, s) && !strings.Contains("tat_cidr REGEXP EXISTS SELECT", s) {
				t.Fatalf("arg %q appears in SQL %s", s, c.Where)
			}
		}
	})
}

func TestSuggest(t *testing.T) {
	_, err := query.Compile("flow.byte > 1MB", fields)
	if err == nil || !strings.Contains(err.Error(), "did you mean flow.bytes?") {
		t.Fatal(err)
	}
	if g := query.Suggest("bytes", []string{"flow.bytes", "flow.pkts"}); g != "flow.bytes" {
		t.Fatal(g)
	}
	if g := query.Suggest("zzzzzzzz", []string{"flow.bytes"}); g != "" {
		t.Fatal(g)
	}
	if g := query.Suggest("rejectd", []string{"closed", "rejected", "reset"}); g != "rejected" {
		t.Fatal(g)
	}
}
