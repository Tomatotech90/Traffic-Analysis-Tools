// Package dnsmsg parses DNS messages from UDP payloads. Names are limited
// to 255 bytes and 16 compression jumps, and non-printable bytes are
// escaped as \xNN, so hostile packets cannot loop or inject control
// characters into reports.
package dnsmsg

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

var errShort = errors.New("dns: truncated")

const (
	maxAnswers = 32
	maxJumps   = 16
	maxName    = 255
)

// Msg is the useful subset of a DNS message.
type Msg struct {
	ID      uint16
	QR      bool // response
	Opcode  uint8
	RCode   uint8
	QDCount uint16
	ANCount uint16
	QName   string
	QType   uint16
	Answers []RR
}

// RR is one answer record.
type RR struct {
	Name string
	Type uint16
	TTL  uint32
	Data string
}

// Parse decodes b. On a truncated answer section it returns what was
// parsed so far together with the error.
func Parse(b []byte) (*Msg, error) {
	if len(b) < 12 {
		return nil, errShort
	}
	m := &Msg{
		ID:      binary.BigEndian.Uint16(b[0:2]),
		QR:      b[2]&0x80 != 0,
		Opcode:  (b[2] >> 3) & 0x0f,
		RCode:   b[3] & 0x0f,
		QDCount: binary.BigEndian.Uint16(b[4:6]),
		ANCount: binary.BigEndian.Uint16(b[6:8]),
	}
	off := 12
	for i := 0; i < int(m.QDCount); i++ {
		name, n, err := readName(b, off)
		if err != nil {
			return m, err
		}
		off = n
		if off+4 > len(b) {
			return m, errShort
		}
		if i == 0 {
			m.QName = name
			m.QType = binary.BigEndian.Uint16(b[off:])
		}
		off += 4
	}
	for i := 0; i < int(m.ANCount) && i < maxAnswers; i++ {
		name, n, err := readName(b, off)
		if err != nil {
			return m, err
		}
		off = n
		if off+10 > len(b) {
			return m, errShort
		}
		rr := RR{Name: name, Type: binary.BigEndian.Uint16(b[off:]), TTL: binary.BigEndian.Uint32(b[off+4:])}
		rdl := int(binary.BigEndian.Uint16(b[off+8:]))
		off += 10
		if off+rdl > len(b) {
			return m, errShort
		}
		rr.Data = rdata(b, off, rdl, rr.Type)
		off += rdl
		m.Answers = append(m.Answers, rr)
	}
	return m, nil
}

func readName(b []byte, off int) (string, int, error) {
	var sb strings.Builder
	end := -1
	jumps := 0
	for {
		if off >= len(b) {
			return "", 0, errShort
		}
		l := int(b[off])
		switch {
		case l == 0:
			if end < 0 {
				end = off + 1
			}
			if sb.Len() == 0 {
				return ".", end, nil
			}
			return sb.String(), end, nil
		case l&0xc0 == 0xc0:
			if off+1 >= len(b) {
				return "", 0, errShort
			}
			if jumps++; jumps > maxJumps {
				return "", 0, errors.New("dns: compression loop")
			}
			if end < 0 {
				end = off + 2
			}
			off = int(binary.BigEndian.Uint16(b[off:]) & 0x3fff)
		case l&0xc0 != 0:
			return "", 0, errors.New("dns: bad label type")
		default:
			if off+1+l > len(b) {
				return "", 0, errShort
			}
			if sb.Len()+l+1 > maxName {
				return "", 0, errors.New("dns: name too long")
			}
			if sb.Len() > 0 {
				sb.WriteByte('.')
			}
			writeSafe(&sb, b[off+1:off+1+l])
			off += 1 + l
		}
	}
}

func writeSafe(sb *strings.Builder, p []byte) {
	const hex = "0123456789abcdef"
	for _, c := range p {
		if c >= 0x21 && c <= 0x7e && c != '\\' {
			sb.WriteByte(c)
			continue
		}
		sb.WriteString(`\x`)
		sb.WriteByte(hex[c>>4])
		sb.WriteByte(hex[c&0x0f])
	}
}

func rdata(b []byte, off, n int, typ uint16) string {
	d := b[off : off+n]
	switch typ {
	case 1: // A
		if n == 4 {
			return netip.AddrFrom4([4]byte(d)).String()
		}
	case 28: // AAAA
		if n == 16 {
			return netip.AddrFrom16([16]byte(d)).String()
		}
	case 2, 5, 12: // NS, CNAME, PTR
		if s, _, err := readName(b, off); err == nil {
			return s
		}
	case 15: // MX
		if n > 2 {
			if s, _, err := readName(b, off+2); err == nil {
				return strconv.Itoa(int(binary.BigEndian.Uint16(d))) + " " + s
			}
		}
	case 16: // TXT
		var sb strings.Builder
		for i := 0; i < n; {
			l := int(d[i])
			i++
			if i+l > n {
				break
			}
			if sb.Len() > 0 {
				sb.WriteByte(' ')
			}
			writeSafe(&sb, d[i:i+l])
			i += l
			if sb.Len() > 1024 {
				break
			}
		}
		return sb.String()
	}
	return "len=" + strconv.Itoa(n)
}

// TypeName names common query types.
func TypeName(t uint16) string {
	switch t {
	case 1:
		return "A"
	case 2:
		return "NS"
	case 5:
		return "CNAME"
	case 6:
		return "SOA"
	case 12:
		return "PTR"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 28:
		return "AAAA"
	case 33:
		return "SRV"
	case 65:
		return "HTTPS"
	case 255:
		return "ANY"
	}
	return "TYPE" + strconv.Itoa(int(t))
}

// RCodeName names response codes.
func RCodeName(r uint8) string {
	switch r {
	case 0:
		return "NOERROR"
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 4:
		return "NOTIMP"
	case 5:
		return "REFUSED"
	}
	return "RCODE" + strconv.Itoa(int(r))
}
