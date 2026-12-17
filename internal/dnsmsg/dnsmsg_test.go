package dnsmsg_test

import (
	"net/netip"
	"testing"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/dnsmsg"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/testgen"
)

func TestQueryAndCompressedAnswer(t *testing.T) {
	q, err := dnsmsg.Parse(testgen.DNSQuery(0xbeef, "www.example.com", 28))
	if err != nil || q.QR || q.ID != 0xbeef || q.QName != "www.example.com" || q.QType != 28 {
		t.Fatalf("query: %+v %v", q, err)
	}
	ips := []netip.Addr{netip.MustParseAddr("1.2.3.4"), netip.MustParseAddr("5.6.7.8")}
	a, err := dnsmsg.Parse(testgen.DNSAnswerA(7, "example.com", 0, ips...))
	if err != nil || !a.QR || len(a.Answers) != 2 {
		t.Fatalf("answer: %+v %v", a, err)
	}
	if a.Answers[0].Name != "example.com" || a.Answers[0].Data != "1.2.3.4" || a.Answers[1].Data != "5.6.7.8" || a.Answers[0].TTL != 3600 {
		t.Fatalf("records: %+v", a.Answers)
	}
	nx, _ := dnsmsg.Parse(testgen.DNSAnswerA(8, "bad.example", 3))
	if nx.RCode != 3 || dnsmsg.RCodeName(nx.RCode) != "NXDOMAIN" {
		t.Fatalf("rcode %d", nx.RCode)
	}
}

func TestCompressionLoopStops(t *testing.T) {
	b := make([]byte, 12)
	b[5] = 1                            // one question
	b = append(b, 0xc0, 12, 0, 1, 0, 1) // name points at itself
	if _, err := dnsmsg.Parse(b); err == nil {
		t.Fatal("pointer loop not detected")
	}
}

func TestControlCharsEscaped(t *testing.T) {
	b := make([]byte, 12)
	b[5] = 1
	b = append(b, 4, 'a', '\n', 0x1b, 'b', 0, 0, 1, 0, 1)
	m, err := dnsmsg.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if m.QName != `a\x0a\x1bb` {
		t.Fatalf("got %q", m.QName)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(testgen.DNSQuery(1, "a.b.c", 1))
	f.Add(testgen.DNSAnswerA(1, "a.b.c", 0, netip.MustParseAddr("1.1.1.1")))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, _ := dnsmsg.Parse(b)
		if m != nil && len(m.QName) > 4*255 {
			t.Fatal("name not bounded")
		}
	})
}
