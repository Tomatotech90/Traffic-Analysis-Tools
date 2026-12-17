// Package flow groups packets into bidirectional conversations keyed by
// the 5-tuple, tracks per-direction counters and TCP state, and evicts
// idle or closed flows so memory stays bounded on large captures.
package flow

import (
	"net/netip"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/decode"
)

// Idle timeouts in nanoseconds of capture time.
var (
	TCPIdle   int64 = 300e9  // TCP without an answer from the other side
	TCPOpen   int64 = 3600e9 // TCP with traffic both ways and not closed (idle SSH, VPN, push channels)
	UDPIdle   int64 = 120e9
	OtherIdle int64 = 60e9
	ClosedTTL int64 = 5e9 // keep a closed TCP flow briefly for late ACKs and retransmissions
)

// Key is direction independent: A sorts before B.
type Key struct {
	A, B   netip.Addr
	PA, PB uint16
	Proto  uint8
	VLAN   uint16
}

// Dir holds counters for one direction.
type Dir struct {
	Pkts, Bytes, Payload uint64
	Flags                uint8 // OR of TCP flags
	Retrans              uint64
	nextSeq              uint32
	hasSeq               bool
	finSeen              bool
}

// Flow is one conversation. Client is the side that started it, as far
// as the capture shows (see orient).
type Flow struct {
	ID         uint64
	Proto      uint8
	VLAN       uint16
	Client     netip.Addr
	Server     netip.Addr
	CPort      uint16
	SPort      uint16
	First      int64
	Last       int64
	Out        Dir // client -> server
	In         Dir // server -> client
	SYN        uint32
	SYNACK     uint32
	RST        uint32
	FIN        uint32
	ClientMAC  [6]byte
	ServerMAC  [6]byte
	sawSYN     bool
	closedAt   int64
	evictedFor string
}

// State summarizes the TCP lifecycle seen in the capture.
func (f *Flow) State() string {
	if f.Proto != decode.ProtoTCP {
		if f.In.Pkts == 0 {
			return "oneway"
		}
		return "bidir"
	}
	switch {
	case f.RST > 0 && f.SYNACK == 0 && f.SYN > 0:
		return "rejected" // SYN answered by RST: closed port
	case f.SYN > 0 && f.SYNACK == 0 && f.In.Pkts == 0:
		return "no-reply" // SYN with no answer: filtered or dead host
	case f.RST > 0:
		return "reset"
	case f.Out.finSeen && f.In.finSeen:
		return "closed"
	case f.SYN > 0 && f.SYNACK > 0:
		return "established"
	case f.SYN == 0 && f.SYNACK == 0:
		return "midstream"
	}
	return "partial"
}

// Table tracks live flows. Done is called once per flow when it is
// evicted or flushed.
type Table struct {
	live   map[Key]*Flow
	nextID uint64
	Done   func(*Flow)
	lastSw int64
	order  []*Flow // flows in creation order, for deterministic flush
}

// NewTable returns an empty table.
func NewTable(done func(*Flow)) *Table {
	return &Table{live: make(map[Key]*Flow, 1<<16), Done: done}
}

// Len is the number of live flows.
func (t *Table) Len() int { return len(t.live) }

func makeKey(p *decode.Packet) (Key, bool) {
	k := Key{Proto: p.Proto, VLAN: p.VLAN}
	sp, dp := p.SrcPort, p.DstPort
	if !p.HasL4 {
		sp, dp = 0, 0
	}
	c := p.Src.Compare(p.Dst)
	if c < 0 || (c == 0 && sp <= dp) {
		k.A, k.B, k.PA, k.PB = p.Src, p.Dst, sp, dp
		return k, true
	}
	k.A, k.B, k.PA, k.PB = p.Dst, p.Src, dp, sp
	return k, false
}

// Add accounts one decoded IP packet and returns its flow and direction
// (true = client to server). wireLen is the original frame length.
func (t *Table) Add(p *decode.Packet, ts int64, wireLen uint32) (*Flow, bool) {
	if ts-t.lastSw > 10e9 {
		t.sweep(ts)
	}
	k, _ := makeKey(p)
	f := t.live[k]
	if f != nil && t.expired(f, p, ts) {
		t.finish(k, f)
		f = nil
	}
	if f == nil {
		t.nextID++
		f = &Flow{ID: t.nextID, Proto: p.Proto, VLAN: p.VLAN, First: ts}
		orient(f, p)
		t.live[k] = f
		t.order = append(t.order, f)
	}
	out := p.Src == f.Client && (p.SrcPort == f.CPort || !p.HasL4)
	if f.Client == f.Server { // same host both ends: use ports
		out = p.SrcPort == f.CPort
	}
	d := &f.In
	if out {
		d = &f.Out
		if p.HasEth {
			f.ClientMAC = p.SrcMAC
		}
	} else if p.HasEth {
		f.ServerMAC = p.SrcMAC
	}
	if ts > f.Last {
		f.Last = ts
	}
	if ts < f.First {
		f.First = ts
	}
	d.Pkts++
	d.Bytes += uint64(wireLen)
	d.Payload += uint64(len(p.Payload))
	if p.Proto == decode.ProtoTCP && p.HasL4 {
		t.tcp(f, d, p, ts)
	}
	return f, out
}

// orient decides who the client is.
//   - SYN without ACK: sender is the client.
//   - SYN+ACK: receiver is the client.
//   - otherwise, if the source port is a well-known port (<1024) and the
//     destination is not, the destination is the client (capture started
//     mid-conversation).
//   - otherwise the first sender is the client.
func orient(f *Flow, p *decode.Packet) {
	swap := false
	if p.Proto == decode.ProtoTCP && p.HasL4 && p.TCPFlags&decode.SYN != 0 {
		swap = p.TCPFlags&decode.ACK != 0
	} else if p.HasL4 && p.SrcPort < 1024 && p.DstPort >= 1024 {
		swap = true
	}
	if swap {
		f.Client, f.Server, f.CPort, f.SPort = p.Dst, p.Src, p.DstPort, p.SrcPort
	} else {
		f.Client, f.Server, f.CPort, f.SPort = p.Src, p.Dst, p.SrcPort, p.DstPort
	}
	if !p.HasL4 {
		f.CPort, f.SPort = 0, 0
	}
}

func (t *Table) expired(f *Flow, p *decode.Packet, ts int64) bool {
	if f.closedAt != 0 && ts-f.closedAt > ClosedTTL {
		return true
	}
	// A new SYN after the old connection closed is a new connection.
	if f.closedAt != 0 && p.Proto == decode.ProtoTCP && p.TCPFlags&(decode.SYN|decode.ACK) == decode.SYN {
		return true
	}
	return ts-f.Last > idle(f)
}

func idle(f *Flow) int64 {
	switch f.Proto {
	case decode.ProtoTCP:
		if f.Out.Pkts > 0 && f.In.Pkts > 0 && f.RST == 0 {
			return TCPOpen
		}
		return TCPIdle
	case decode.ProtoUDP:
		return UDPIdle
	}
	return OtherIdle
}

// seqLT is a < b in 32-bit sequence space.
func seqLT(a, b uint32) bool { return int32(a-b) < 0 }

func (t *Table) tcp(f *Flow, d *Dir, p *decode.Packet, ts int64) {
	fl := p.TCPFlags
	d.Flags |= fl
	if fl&decode.SYN != 0 {
		if fl&decode.ACK != 0 {
			f.SYNACK++
		} else {
			f.SYN++
		}
	}
	if fl&decode.RST != 0 {
		f.RST++
		if f.closedAt == 0 {
			f.closedAt = ts
		}
	}
	if fl&decode.FIN != 0 {
		f.FIN++
		d.finSeen = true
		if f.Out.finSeen && f.In.finSeen && f.closedAt == 0 {
			f.closedAt = ts
		}
	}
	// Sequence space used by this segment: payload plus SYN and FIN.
	n := uint32(len(p.Payload))
	if fl&decode.SYN != 0 {
		n++
	}
	if fl&decode.FIN != 0 {
		n++
	}
	if n == 0 {
		return
	}
	end := p.Seq + n
	if !d.hasSeq {
		d.hasSeq = true
		d.nextSeq = end
		return
	}
	// Retransmission: a segment that carries data entirely at or below
	// what this direction already sent. A 1-byte segment one below the
	// next sequence number is a keep-alive, not a retransmission.
	if !seqLT(d.nextSeq, end) {
		keepAlive := len(p.Payload) <= 1 && p.Seq == d.nextSeq-1 && fl&(decode.SYN|decode.FIN) == 0
		if !keepAlive {
			d.Retrans++
		}
		return
	}
	d.nextSeq = end
}

func (t *Table) sweep(now int64) {
	t.lastSw = now
	for k, f := range t.live {
		if (f.closedAt != 0 && now-f.closedAt > ClosedTTL) || now-f.Last > idle(f) {
			t.finish(k, f)
		}
	}
	// Compact the order slice so it does not grow without bound.
	if len(t.order) > 2*len(t.live)+1024 {
		kept := t.order[:0]
		for _, f := range t.order {
			if f.evictedFor == "" {
				kept = append(kept, f)
			}
		}
		for i := len(kept); i < len(t.order); i++ {
			t.order[i] = nil
		}
		t.order = kept
	}
}

func (t *Table) finish(k Key, f *Flow) {
	delete(t.live, k)
	f.evictedFor = "done"
	if t.Done != nil {
		t.Done(f)
	}
}

// Flush finishes every live flow in creation order.
func (t *Table) Flush() {
	for _, f := range t.order {
		if f.evictedFor != "" {
			continue
		}
		f.evictedFor = "flush"
		if t.Done != nil {
			t.Done(f)
		}
	}
	t.live = make(map[Key]*Flow)
	t.order = nil
}
