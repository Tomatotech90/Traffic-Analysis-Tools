// Package query compiles the tat filter language into a parameterized SQL
// WHERE clause. Field names come from a fixed allowlist and every value is
// passed as a bind parameter, so user input never becomes SQL text.
//
// Grammar:
//
//	expr    = or
//	or      = and { ("or" | "||") and }
//	and     = unary { ("and" | "&&") unary }
//	unary   = ("not" | "!") unary | "(" expr ")" | compare
//	compare = field op value
//	op      = "==" | "=" | "!=" | "<" | "<=" | ">" | ">=" | "~" | "!~"
//	value   = "quoted string" | bareword | number[unit]
//
// "~" is a regular expression match (Go RE2 syntax, no backtracking).
// IP fields accept a CIDR with == and != (for example 10.0.0.0/8).
package query

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Kind decides which operators and values a field accepts.
type Kind int

const (
	Num   Kind = iota // plain integer
	Port              // 0..65535
	Bytes             // integer with optional KB/MB/GB/KiB/MiB/GiB suffix
	Dur               // nanoseconds; value like 500ms, 5s, 2m, 1h
	Time              // unix ns; value is a date/time
	IP                // text address; == and != also take CIDR
	Str               // text; == != ~ !~
	Proto             // IP protocol: tcp, udp, icmp, icmpv6 or number
	Enum              // text compared to a fixed set of names
	Code              // number with names (DNS type or rcode)
	Bool              // true/false
	Flag              // TCP flag bit test: == SYN, != RST
	MAC               // host MAC (EXISTS subquery)
)

// Field is one filterable name.
type Field struct {
	SQL    string // column expression
	Kind   Kind
	Either []string // if set, the field matches when any of these columns does
	Names  map[string]int64
	Values []string // allowed values for Enum
	Help   string   // one line for tat fields and tooltips
}

const (
	maxLen   = 4096
	maxDepth = 64
)

// Compiled is a WHERE clause with its parameters.
type Compiled struct {
	Where    string
	Args     []any
	Prefixes map[string]bool // which tables the expression touches
}

// Compile parses src using the given fields (key "prefix.name").
func Compile(src string, fields map[string]Field) (*Compiled, error) {
	if len(src) > maxLen {
		return nil, fmt.Errorf("filter is longer than %d characters", maxLen)
	}
	toks, err := lex(src)
	if err != nil {
		return nil, err
	}
	p := &parser{toks: toks, fields: fields, out: &Compiled{Prefixes: map[string]bool{}}}
	where, err := p.or(0)
	if err != nil {
		return nil, err
	}
	if p.i < len(p.toks) {
		return nil, fmt.Errorf("unexpected %q at position %d", p.toks[p.i].text, p.toks[p.i].pos+1)
	}
	p.out.Where = where
	return p.out, nil
}

// ---------- lexer ----------

type tokKind int

const (
	tWord tokKind = iota
	tString
	tOp
	tLParen
	tRParen
	tAnd
	tOr
	tNot
)

type token struct {
	kind tokKind
	text string
	pos  int
}

func isWordRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune("._:/-+*", r)
}

func lex(s string) ([]token, error) {
	var out []token
	rs := []rune(s)
	for i := 0; i < len(rs); {
		r := rs[i]
		switch {
		case unicode.IsSpace(r):
			i++
		case r == '(':
			out = append(out, token{tLParen, "(", i})
			i++
		case r == ')':
			out = append(out, token{tRParen, ")", i})
			i++
		case r == '"' || r == '\'':
			q := r
			var b strings.Builder
			j := i + 1
			for ; j < len(rs) && rs[j] != q; j++ {
				// Only the quote and the backslash itself are escapes, so
				// regex escapes like \. and \d pass through unchanged.
				if rs[j] == '\\' && j+1 < len(rs) && (rs[j+1] == q || rs[j+1] == '\\') {
					j++
				}
				b.WriteRune(rs[j])
			}
			if j >= len(rs) {
				return nil, fmt.Errorf("unterminated string starting at position %d", i+1)
			}
			out = append(out, token{tString, b.String(), i})
			i = j + 1
		case r == '&' || r == '|':
			if i+1 < len(rs) && rs[i+1] == r {
				k := tAnd
				if r == '|' {
					k = tOr
				}
				out = append(out, token{k, string([]rune{r, r}), i})
				i += 2
				continue
			}
			return nil, fmt.Errorf("unexpected %q at position %d (use && or ||)", r, i+1)
		case strings.ContainsRune("=!<>~", r):
			j := i + 1
			if j < len(rs) && (rs[j] == '=' || (r == '!' && rs[j] == '~')) {
				j++
			}
			op := string(rs[i:j])
			if op == "!" {
				out = append(out, token{tNot, op, i})
			} else {
				out = append(out, token{tOp, op, i})
			}
			i = j
		case isWordRune(r):
			j := i
			for j < len(rs) && isWordRune(rs[j]) {
				j++
			}
			w := string(rs[i:j])
			switch strings.ToLower(w) {
			case "and":
				out = append(out, token{tAnd, w, i})
			case "or":
				out = append(out, token{tOr, w, i})
			case "not":
				out = append(out, token{tNot, w, i})
			default:
				out = append(out, token{tWord, w, i})
			}
			i = j
		default:
			return nil, fmt.Errorf("unexpected %q at position %d", r, i+1)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("empty filter")
	}
	return out, nil
}

// ---------- parser ----------

type parser struct {
	toks   []token
	i      int
	fields map[string]Field
	out    *Compiled
}

func (p *parser) peek() *token {
	if p.i < len(p.toks) {
		return &p.toks[p.i]
	}
	return nil
}

func (p *parser) or(depth int) (string, error) {
	l, err := p.and(depth)
	if err != nil {
		return "", err
	}
	for t := p.peek(); t != nil && t.kind == tOr; t = p.peek() {
		p.i++
		r, err := p.and(depth)
		if err != nil {
			return "", err
		}
		l = "(" + l + " OR " + r + ")"
	}
	return l, nil
}

func (p *parser) and(depth int) (string, error) {
	l, err := p.unary(depth)
	if err != nil {
		return "", err
	}
	for t := p.peek(); t != nil && t.kind == tAnd; t = p.peek() {
		p.i++
		r, err := p.unary(depth)
		if err != nil {
			return "", err
		}
		l = "(" + l + " AND " + r + ")"
	}
	return l, nil
}

func (p *parser) unary(depth int) (string, error) {
	if depth > maxDepth {
		return "", errors.New("filter is nested too deeply")
	}
	t := p.peek()
	if t == nil {
		return "", errors.New("filter ends early: expected a condition")
	}
	switch t.kind {
	case tNot:
		p.i++
		s, err := p.unary(depth + 1)
		if err != nil {
			return "", err
		}
		return "(NOT " + s + ")", nil
	case tLParen:
		p.i++
		s, err := p.or(depth + 1)
		if err != nil {
			return "", err
		}
		if c := p.peek(); c == nil || c.kind != tRParen {
			return "", errors.New("missing )")
		}
		p.i++
		return "(" + s + ")", nil
	case tWord:
		return p.compare()
	}
	return "", fmt.Errorf("unexpected %q at position %d", t.text, t.pos+1)
}

func (p *parser) compare() (string, error) {
	ft := p.toks[p.i]
	name := strings.ToLower(ft.text)
	f, ok := p.fields[name]
	if !ok {
		if alt := Suggest(name, keys(p.fields)); alt != "" {
			return "", fmt.Errorf("unknown field %q, did you mean %s? (all fields: tat fields)", ft.text, alt)
		}
		return "", fmt.Errorf("unknown field %q (all fields: tat fields)", ft.text)
	}
	p.out.Prefixes[strings.SplitN(name, ".", 2)[0]] = true
	p.i++
	ot := p.peek()
	if ot == nil || ot.kind != tOp {
		return "", fmt.Errorf("expected an operator after %s", ft.text)
	}
	op := ot.text
	if op == "=" {
		op = "=="
	}
	p.i++
	vt := p.peek()
	if vt == nil || (vt.kind != tWord && vt.kind != tString) {
		return "", fmt.Errorf("expected a value after %s %s", ft.text, ot.text)
	}
	p.i++
	cols := f.Either
	if len(cols) == 0 {
		cols = []string{f.SQL}
	}
	if len(cols) > 1 && op != "==" && op != "!=" {
		return "", fmt.Errorf("%s only supports == and !=", ft.text)
	}
	var parts []string
	for _, col := range cols {
		s, args, err := cond(col, f, op, vt.text, name)
		if err != nil {
			return "", err
		}
		parts = append(parts, s)
		p.out.Args = append(p.out.Args, args...)
	}
	if len(parts) == 1 {
		return parts[0], nil
	}
	join := " OR "
	if op == "!=" {
		join = " AND "
	}
	return "(" + strings.Join(parts, join) + ")", nil
}

func keys(m map[string]Field) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// Suggest returns the closest candidate to s (edit distance at most 3, or
// a candidate that ends with the same name after the dot), or "".
func Suggest(s string, candidates []string) string {
	best, bestD := "", 4
	for _, c := range candidates {
		d := distance(s, c)
		if d < bestD || (d == bestD && c < best) {
			best, bestD = c, d
		}
	}
	if best != "" {
		return best
	}
	// "bytes" or "dns.bytes" -> the one field named bytes, if unique
	_, tail, ok := strings.Cut(s, ".")
	if !ok {
		tail = s
	}
	var hit []string
	for _, c := range candidates {
		if strings.HasSuffix(c, "."+tail) {
			hit = append(hit, c)
		}
	}
	if len(hit) == 1 {
		return hit[0]
	}
	return ""
}

// distance is the Levenshtein edit distance.
func distance(a, b string) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			c := 1
			if a[i-1] == b[j-1] {
				c = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+c)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

var sqlOps = map[string]string{"==": "=", "!=": "<>", "<": "<", "<=": "<=", ">": ">", ">=": ">="}

func cond(col string, f Field, op, v, name string) (string, []any, error) {
	bad := func() (string, []any, error) {
		return "", nil, fmt.Errorf("%s does not support %s", name, op)
	}
	ordered := func(n int64) (string, []any, error) {
		if op == "~" || op == "!~" {
			return bad()
		}
		return col + " " + sqlOps[op] + " ?", []any{n}, nil
	}
	switch f.Kind {
	case Num:
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return "", nil, fmt.Errorf("%s: %q is not a number", name, v)
		}
		return ordered(n)
	case Port:
		n, err := strconv.ParseUint(v, 10, 16)
		if err != nil {
			return "", nil, fmt.Errorf("%s: %q is not a port (0-65535)", name, v)
		}
		return ordered(int64(n))
	case Bytes:
		n, err := ParseBytes(v)
		if err != nil {
			return "", nil, fmt.Errorf("%s: %v", name, err)
		}
		return ordered(n)
	case Dur:
		d, err := time.ParseDuration(v)
		if err != nil {
			return "", nil, fmt.Errorf("%s: %q is not a duration (examples: 500ms, 5s, 2m)", name, v)
		}
		return ordered(int64(d))
	case Time:
		t, err := ParseTime(v)
		if err != nil {
			return "", nil, fmt.Errorf("%s: %v", name, err)
		}
		return ordered(t)
	case Proto:
		n, ok := protoNum(v)
		if !ok {
			return "", nil, fmt.Errorf("%s: unknown protocol %q (tcp, udp, icmp, icmpv6 or a number)", name, v)
		}
		if op != "==" && op != "!=" {
			return bad()
		}
		return ordered(n)
	case Code:
		n, ok := f.Names[strings.ToUpper(v)]
		if !ok {
			var err error
			if n, err = strconv.ParseInt(v, 10, 64); err != nil {
				return "", nil, fmt.Errorf("%s: unknown value %q", name, v)
			}
		}
		if op != "==" && op != "!=" {
			return bad()
		}
		return ordered(n)
	case Bool:
		var n int64
		switch strings.ToLower(v) {
		case "true", "yes", "1":
			n = 1
		case "false", "no", "0":
		default:
			return "", nil, fmt.Errorf("%s: use true or false", name)
		}
		if op != "==" && op != "!=" {
			return bad()
		}
		return ordered(n)
	case Flag:
		n, ok := f.Names[strings.ToUpper(v)]
		if !ok {
			return "", nil, fmt.Errorf("%s: unknown flag %q (SYN, ACK, FIN, RST, PSH, URG, ECE, CWR)", name, v)
		}
		switch op {
		case "==":
			return "(" + col + " & ?) <> 0", []any{n}, nil
		case "!=":
			return "(" + col + " & ?) = 0", []any{n}, nil
		}
		return bad()
	case IP:
		if strings.Contains(v, "/") {
			pfx, err := netip.ParsePrefix(v)
			if err != nil {
				return "", nil, fmt.Errorf("%s: %q is not a valid CIDR", name, v)
			}
			s := "tat_cidr(" + col + ", ?)"
			switch op {
			case "==":
				return s + " = 1", []any{pfx.Masked().String()}, nil
			case "!=":
				return s + " = 0", []any{pfx.Masked().String()}, nil
			}
			return bad()
		}
		switch op {
		case "==", "!=":
			a, err := netip.ParseAddr(v)
			if err != nil {
				return "", nil, fmt.Errorf("%s: %q is not an IP address", name, v)
			}
			return col + " " + sqlOps[op] + " ?", []any{a.Unmap().String()}, nil
		case "~", "!~":
			return regexCond(col, op, v, name)
		}
		return bad()
	case Str:
		switch op {
		case "==", "!=":
			return col + " " + sqlOps[op] + " ? COLLATE NOCASE", []any{v}, nil
		case "~", "!~":
			return regexCond(col, op, v, name)
		}
		return bad()
	case Enum:
		lv := strings.ToLower(v)
		found := false
		for _, a := range f.Values {
			if a == lv {
				found = true
			}
		}
		if !found {
			if alt := Suggest(lv, f.Values); alt != "" {
				return "", nil, fmt.Errorf("%s: %q is not one of %s; did you mean %s?", name, v, strings.Join(f.Values, ", "), alt)
			}
			return "", nil, fmt.Errorf("%s: %q is not one of %s", name, v, strings.Join(f.Values, ", "))
		}
		if op != "==" && op != "!=" {
			return bad()
		}
		return col + " " + sqlOps[op] + " ?", []any{lv}, nil
	case MAC:
		m := strings.ToLower(v)
		if !macRe.MatchString(m) {
			return "", nil, fmt.Errorf("%s: %q is not a MAC address (aa:bb:cc:dd:ee:ff)", name, v)
		}
		s := "EXISTS (SELECT 1 FROM host_macs hm WHERE hm.ip = " + col + " AND hm.mac = ?)"
		switch op {
		case "==":
			return s, []any{m}, nil
		case "!=":
			return "NOT " + s, []any{m}, nil
		}
		return bad()
	}
	return bad()
}

var macRe = regexp.MustCompile(`^([0-9a-f]{2}:){5}[0-9a-f]{2}$`)

func regexCond(col, op, v, name string) (string, []any, error) {
	if _, err := regexp.Compile(v); err != nil {
		return "", nil, fmt.Errorf("%s: bad regular expression: %v", name, err)
	}
	s := col + " REGEXP ?"
	if op == "!~" {
		s = "NOT (" + s + ")"
	}
	return s, []any{v}, nil
}

func protoNum(v string) (int64, bool) {
	switch strings.ToLower(v) {
	case "tcp":
		return 6, true
	case "udp":
		return 17, true
	case "icmp":
		return 1, true
	case "icmpv6":
		return 58, true
	}
	n, err := strconv.ParseUint(v, 10, 8)
	return int64(n), err == nil
}

// ParseBytes reads 1500, 10KB, 1.5MB, 2GiB. KB/MB/GB are powers of 1000,
// KiB/MiB/GiB powers of 1024.
func ParseBytes(v string) (int64, error) {
	s := strings.ToUpper(strings.TrimSpace(v))
	mult := 1.0
	for _, u := range []struct {
		suf string
		m   float64
	}{{"KIB", 1 << 10}, {"MIB", 1 << 20}, {"GIB", 1 << 30}, {"KB", 1e3}, {"MB", 1e6}, {"GB", 1e9}, {"K", 1e3}, {"M", 1e6}, {"G", 1e9}, {"B", 1}} {
		if strings.HasSuffix(s, u.suf) {
			s, mult = strings.TrimSuffix(s, u.suf), u.m
			break
		}
	}
	f, err := strconv.ParseFloat(s, 64)
	if err != nil || f < 0 || f*mult > 9e18 {
		return 0, fmt.Errorf("%q is not a size (examples: 1500, 10KB, 1.5MB)", v)
	}
	return int64(f * mult), nil
}

var timeLayouts = []string{
	time.RFC3339Nano,
	"2006-01-02 15:04:05.999999999",
	"2006-01-02T15:04:05.999999999",
	"2006-01-02 15:04",
	"2006-01-02",
}

// ParseTime reads an absolute UTC time.
func ParseTime(v string) (int64, error) {
	for _, l := range timeLayouts {
		if t, err := time.ParseInLocation(l, v, time.UTC); err == nil {
			return t.UnixNano(), nil
		}
	}
	return 0, fmt.Errorf("%q is not a time (example: \"2026-01-01 14:02:00\", UTC)", v)
}

// ParseBound reads a --from/--to value. Besides absolute times it accepts
// a time of day like 14:02 or 14:02:30.5 (on the capture's first day) and
// an offset from the capture start like +90s or +5m.
func ParseBound(v string, captureStart int64) (int64, error) {
	if strings.HasPrefix(v, "+") {
		d, err := time.ParseDuration(v[1:])
		if err != nil {
			return 0, fmt.Errorf("%q: offset must look like +30s or +5m", v)
		}
		return captureStart + int64(d), nil
	}
	if t, err := ParseTime(v); err == nil {
		return t, nil
	}
	for _, l := range []string{"15:04:05.999999999", "15:04"} {
		if t, err := time.ParseInLocation(l, v, time.UTC); err == nil {
			day := time.Unix(0, captureStart).UTC().Truncate(24 * time.Hour)
			return day.Add(time.Duration(t.Hour())*time.Hour + time.Duration(t.Minute())*time.Minute +
				time.Duration(t.Second())*time.Second + time.Duration(t.Nanosecond())).UnixNano(), nil
		}
	}
	return 0, fmt.Errorf("%q is not a time (examples: 14:02, \"2026-01-01 14:02:00\", +30s)", v)
}
