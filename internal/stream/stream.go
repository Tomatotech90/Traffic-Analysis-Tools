// Package stream puts the payload of one TCP direction back in order.
// Retransmitted bytes are dropped, overlaps are trimmed, and segments that
// arrive early wait in a small bounded buffer. When the buffer is full, or
// the stream ends with a hole, the hole is reported as a gap.
package stream

// Limits for out-of-order data per direction.
const (
	MaxPending      = 64
	MaxPendingBytes = 256 << 10
)

// Chunk is in-order payload with the frame it came from.
type Chunk struct {
	Data  []byte
	Frame uint64
	TS    int64
}

type seg struct {
	seq   uint32
	data  []byte // owned copy
	frame uint64
	ts    int64
}

// Dir is one direction of a TCP connection.
type Dir struct {
	next    uint32
	started bool
	pend    []seg
	pbytes  int
	Gaps    int // holes skipped
}

func lt(a, b uint32) bool { return int32(a-b) < 0 }

// SYN records the initial sequence number.
func (d *Dir) SYN(seq uint32) {
	if !d.started {
		d.started, d.next = true, seq+1
	}
}

// Add takes one segment. emit gets in-order data; gap is called before
// data that follows a hole. data may be reused by the caller after Add
// returns; Add copies what it keeps.
func (d *Dir) Add(seq uint32, data []byte, frame uint64, ts int64, emit func(Chunk), gap func()) {
	if len(data) == 0 {
		return
	}
	if !d.started {
		d.started, d.next = true, seq
	}
	end := seq + uint32(len(data))
	if !lt(d.next, end) {
		return // all old: retransmission
	}
	if lt(seq, d.next) {
		data = data[d.next-seq:] // overlap with what was already delivered
		seq = d.next
	}
	if seq != d.next {
		d.hold(seq, data, frame, ts)
		if len(d.pend) > MaxPending || d.pbytes > MaxPendingBytes {
			d.skip(emit, gap)
		}
		return
	}
	emit(Chunk{Data: data, Frame: frame, TS: ts})
	d.next = end
	d.drain(emit)
}

func (d *Dir) hold(seq uint32, data []byte, frame uint64, ts int64) {
	for _, p := range d.pend {
		if p.seq == seq && len(p.data) >= len(data) {
			return // duplicate of a held segment
		}
	}
	c := make([]byte, len(data))
	copy(c, data)
	// keep sorted by seq
	i := len(d.pend)
	for i > 0 && lt(seq, d.pend[i-1].seq) {
		i--
	}
	d.pend = append(d.pend, seg{})
	copy(d.pend[i+1:], d.pend[i:])
	d.pend[i] = seg{seq: seq, data: c, frame: frame, ts: ts}
	d.pbytes += len(c)
}

// drain delivers held segments that are now in order.
func (d *Dir) drain(emit func(Chunk)) {
	for len(d.pend) > 0 {
		p := d.pend[0]
		end := p.seq + uint32(len(p.data))
		if lt(d.next, p.seq) {
			return
		}
		d.pend = d.pend[1:]
		d.pbytes -= len(p.data)
		if !lt(d.next, end) {
			continue
		}
		data := p.data[d.next-p.seq:]
		emit(Chunk{Data: data, Frame: p.frame, TS: p.ts})
		d.next = end
	}
}

// skip jumps over the hole before the first held segment.
func (d *Dir) skip(emit func(Chunk), gap func()) {
	if len(d.pend) == 0 {
		return
	}
	d.Gaps++
	if gap != nil {
		gap()
	}
	d.next = d.pend[0].seq
	d.drain(emit)
}

// Flush delivers whatever is held at the end of the stream, reporting
// each hole.
func (d *Dir) Flush(emit func(Chunk), gap func()) {
	for len(d.pend) > 0 {
		d.skip(emit, gap)
	}
}
