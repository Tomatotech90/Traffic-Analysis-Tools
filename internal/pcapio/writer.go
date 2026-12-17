package pcapio

import (
	"bufio"
	"encoding/binary"
	"errors"
	"io"
)

// Writer writes a capture. With one link type it writes classic pcap with
// nanosecond timestamps; NewNGWriter writes pcapng, which allows a link
// type per interface.
type Writer struct {
	w      *bufio.Writer
	ng     bool
	link   uint16
	ifaces map[uint16]uint32
	n      int
}

// NewWriter starts a pcap file (nanosecond resolution) for one link type.
func NewWriter(w io.Writer, link uint16) (*Writer, error) {
	pw := &Writer{w: bufio.NewWriterSize(w, 1<<16), link: link}
	h := make([]byte, 24)
	binary.LittleEndian.PutUint32(h[0:], 0xa1b23c4d) // nanosecond magic
	binary.LittleEndian.PutUint16(h[4:], 2)
	binary.LittleEndian.PutUint16(h[6:], 4)
	binary.LittleEndian.PutUint32(h[16:], 262144)
	binary.LittleEndian.PutUint32(h[20:], uint32(link))
	_, err := pw.w.Write(h)
	return pw, err
}

// NewNGWriter starts a pcapng file; interfaces are added per link type.
func NewNGWriter(w io.Writer) (*Writer, error) {
	pw := &Writer{w: bufio.NewWriterSize(w, 1<<16), ng: true, ifaces: map[uint16]uint32{}}
	shb := make([]byte, 16)
	binary.LittleEndian.PutUint32(shb[0:], 0x1a2b3c4d)
	binary.LittleEndian.PutUint16(shb[4:], 1)
	binary.LittleEndian.PutUint64(shb[8:], ^uint64(0)) // section length unknown
	return pw, pw.block(0x0a0d0d0a, shb)
}

func (pw *Writer) block(typ uint32, body []byte) error {
	pad := (4 - len(body)%4) % 4
	total := uint32(12 + len(body) + pad)
	var h [8]byte
	binary.LittleEndian.PutUint32(h[0:], typ)
	binary.LittleEndian.PutUint32(h[4:], total)
	pw.w.Write(h[:])
	pw.w.Write(body)
	pw.w.Write(make([]byte, pad))
	var t [4]byte
	binary.LittleEndian.PutUint32(t[:], total)
	_, err := pw.w.Write(t[:])
	return err
}

// WritePacket adds one packet. ts is unix nanoseconds.
func (pw *Writer) WritePacket(ts int64, link uint16, data []byte, origLen uint32) error {
	if len(data) > MaxPacket {
		return errors.New("packet too large")
	}
	pw.n++
	if !pw.ng {
		if link != pw.link {
			return errors.New("pcap writer: mixed link types (use pcapng)")
		}
		var h [16]byte
		binary.LittleEndian.PutUint32(h[0:], uint32(ts/1e9))
		binary.LittleEndian.PutUint32(h[4:], uint32(ts%1e9))
		binary.LittleEndian.PutUint32(h[8:], uint32(len(data)))
		binary.LittleEndian.PutUint32(h[12:], origLen)
		pw.w.Write(h[:])
		_, err := pw.w.Write(data)
		return err
	}
	id, ok := pw.ifaces[link]
	if !ok {
		id = uint32(len(pw.ifaces))
		pw.ifaces[link] = id
		idb := make([]byte, 8, 20)
		binary.LittleEndian.PutUint16(idb[0:], link)
		binary.LittleEndian.PutUint32(idb[4:], 0) // no snap length limit
		idb = append(idb, 9, 0, 1, 0, 9, 0, 0, 0) // if_tsresol = 9 (nanoseconds)
		idb = append(idb, 0, 0, 0, 0)             // opt_endofopt
		if err := pw.block(1, idb); err != nil {
			return err
		}
	}
	body := make([]byte, 20, 20+len(data))
	binary.LittleEndian.PutUint32(body[0:], id)
	binary.LittleEndian.PutUint32(body[4:], uint32(uint64(ts)>>32))
	binary.LittleEndian.PutUint32(body[8:], uint32(uint64(ts)))
	binary.LittleEndian.PutUint32(body[12:], uint32(len(data)))
	binary.LittleEndian.PutUint32(body[16:], origLen)
	return pw.block(6, append(body, data...))
}

// Count is the number of packets written.
func (pw *Writer) Count() int { return pw.n }

// Flush writes buffered data.
func (pw *Writer) Flush() error { return pw.w.Flush() }
