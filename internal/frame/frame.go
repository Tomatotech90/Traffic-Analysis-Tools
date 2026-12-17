// Package frame reads one packet's bytes back from the original capture
// (using the offset stored at ingest) and describes its headers. Used by
// tat show and the dashboard's packet view.
package frame

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strconv"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/decode"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/dnsmsg"
)

// ErrNotFound means the case has no such frame.
var ErrNotFound = errors.New("frame not found")

// Detail is one decoded frame.
type Detail struct {
	Frame   int64    `json:"frame"`
	TS      int64    `json:"ts"` // unix ns
	CapLen  int64    `json:"caplen"`
	OrigLen int64    `json:"origlen"`
	Link    int64    `json:"linktype"`
	FlowID  int64    `json:"flow"`
	Lines   []string `json:"lines"` // one line per layer, already formatted
	Data    []byte   `json:"-"`
	Warning string   `json:"warning,omitempty"`
}

func meta(db *sql.DB, key string) string {
	var v string
	db.QueryRow("SELECT value FROM meta WHERE key = ?", key).Scan(&v)
	return v
}

// Capture is the original capture file, checked against the case.
type Capture struct {
	f       *os.File
	Warning string
}

// OpenCapture opens path for reading packet bytes. When recorded is true
// path is the one stored at ingest, and a changed modification time is
// reported as a warning. A file whose size differs from the ingested one
// is refused, because offsets would point at the wrong bytes.
func OpenCapture(db *sql.DB, path string, recorded bool) (*Capture, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("cannot open the capture (%v); if it moved, pass --pcap PATH", err)
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	if strconv.FormatInt(st.Size(), 10) != meta(db, "pcap_size") {
		f.Close()
		return nil, fmt.Errorf("%s is not the ingested file (size differs); pass --pcap with the original", path)
	}
	c := &Capture{f: f}
	if recorded && strconv.FormatInt(st.ModTime().UnixNano(), 10) != meta(db, "pcap_mtime") {
		c.Warning = "capture file modification time changed since ingest"
	}
	return c, nil
}

// Read returns n bytes at off.
func (c *Capture) Read(off, n int64) ([]byte, error) {
	b := make([]byte, n)
	if _, err := c.f.ReadAt(b, off); err != nil {
		return nil, fmt.Errorf("read frame bytes: %w", err)
	}
	return b, nil
}

// Close closes the file.
func (c *Capture) Close() error { return c.f.Close() }

// Load reads frame n (see OpenCapture for path and recorded).
func Load(db *sql.DB, n int64, path string, recorded bool) (*Detail, error) {
	d := &Detail{Frame: n}
	var off int64
	err := db.QueryRow("SELECT file_off, caplen, origlen, linktype, ts, flow_id FROM packets WHERE idx = ?", n).
		Scan(&off, &d.CapLen, &d.OrigLen, &d.Link, &d.TS, &d.FlowID)
	if err != nil {
		return nil, fmt.Errorf("%w: frame %d (capture has %s packets)", ErrNotFound, n, meta(db, "packets"))
	}
	c, err := OpenCapture(db, path, recorded)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	d.Warning = c.Warning
	if d.Data, err = c.Read(off, d.CapLen); err != nil {
		return nil, err
	}
	d.Lines = Describe(uint16(d.Link), d.Data)
	return d, nil
}

func macStr(m [6]byte) string {
	return fmt.Sprintf("%02x:%02x:%02x:%02x:%02x:%02x", m[0], m[1], m[2], m[3], m[4], m[5])
}

// Describe decodes a frame into one text line per layer.
func Describe(link uint16, data []byte) []string {
	var p decode.Packet
	decode.Decode(link, data, &p)
	var out []string
	add := func(f string, a ...any) { out = append(out, fmt.Sprintf(f, a...)) }
	if p.HasEth {
		vlan := ""
		if p.VLAN != 0 {
			vlan = fmt.Sprintf("  vlan %d", p.VLAN)
		}
		add("Ethernet  %s -> %s  type 0x%04x%s", macStr(p.SrcMAC), macStr(p.DstMAC), p.EtherType, vlan)
	}
	switch p.L3 {
	case decode.L3IPv4, decode.L3IPv6:
		v := "IPv4"
		if p.L3 == decode.L3IPv6 {
			v = "IPv6"
		}
		frag := ""
		if p.Frag {
			frag = "  fragment (no transport header)"
		} else if p.FragMF {
			frag = "  first fragment"
		}
		add("%s      %s -> %s  ttl %d  proto %s%s", v, p.Src, p.Dst, p.TTL, decode.ProtoName(p.Proto), frag)
	case decode.L3ARP:
		add("ARP       op %d  %s (%s) asks for %s", p.ArpOp, p.Src, macStr(p.ArpSHA), p.Dst)
	}
	if p.HasL4 {
		switch p.Proto {
		case decode.ProtoTCP:
			add("TCP       %d -> %d  flags %s  seq %d  ack %d  win %d  payload %d",
				p.SrcPort, p.DstPort, decode.FlagString(p.TCPFlags), p.Seq, p.Ack, p.Window, len(p.Payload))
		case decode.ProtoUDP:
			add("UDP       %d -> %d  payload %d", p.SrcPort, p.DstPort, len(p.Payload))
			if p.SrcPort == 53 || p.DstPort == 53 {
				if m, err := dnsmsg.Parse(p.Payload); m != nil {
					kind := "query"
					if m.QR {
						kind = "response " + dnsmsg.RCodeName(m.RCode)
					}
					add("DNS       %s id 0x%04x  %s %s", kind, m.ID, dnsmsg.TypeName(m.QType), m.QName)
					for _, a := range m.Answers {
						add("          %s %s %s ttl %d", a.Name, dnsmsg.TypeName(a.Type), a.Data, a.TTL)
					}
					if err != nil {
						add("          (%v)", err)
					}
				}
			}
		case decode.ProtoICMP, decode.ProtoICMPv6:
			add("ICMP      type %d code %d  payload %d", p.ICMPType, p.ICMPCode, len(p.Payload))
		}
	}
	if p.Truncated {
		add("note: frame is truncated (a header or length runs past the captured bytes)")
	}
	return out
}
