// Package ingest runs one pass over a capture: read, decode, track flows,
// parse DNS, aggregate hosts and protocols, and hand rows to a Sink.
package ingest

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/app"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/decode"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/dnsmsg"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/flow"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/pcapio"
)

// PacketRow is the per-packet index row. Packet bytes are not kept: Offset
// and CapLen locate them in the original file. Idx starts at 1 and matches
// Wireshark's frame number.
type PacketRow struct {
	Idx       uint64
	TS        int64
	Offset    int64
	CapLen    uint32
	OrigLen   uint32
	Link      uint16
	FlowID    uint64 // 0 for non-IP frames
	Out       bool   // client to server
	Proto     uint8
	TCPFlags  uint8
	Truncated bool
}

// DNSRow is one parsed DNS message.
type DNSRow struct {
	PktIdx uint64
	TS     int64
	FlowID uint64
	Src    netip.Addr
	Dst    netip.Addr
	Msg    *dnsmsg.Msg
	Err    string
}

// Host aggregates one address across all its flows.
type Host struct {
	IP                   netip.Addr
	PktsSent, PktsRecv   uint64
	BytesSent, BytesRecv uint64
	FlowsOut, FlowsIn    uint64
	First, Last          int64
	MACs                 [][6]byte
}

// ProtoStat counts packets and wire bytes for one protocol at one layer.
type ProtoStat struct {
	Layer string
	Name  string
	Pkts  uint64
	Bytes uint64
}

// Stats describes the whole capture.
type Stats struct {
	Format        string
	Packets       uint64
	Bytes         uint64 // original wire bytes
	First, Last   int64
	Flows         uint64
	DNS           uint64
	Hosts         uint64
	HTTP          uint64
	TLS           uint64
	TruncatedPkts uint64
	UnknownLink   uint64
	NonIP         uint64
	MaxLiveFlows  int
	ReadErr       string // set when the file is cut off or corrupt; data before it is valid
	LinkTypes     map[uint16]uint64
	Protos        []*ProtoStat
	protoIdx      map[[2]string]*ProtoStat
}

// Sink receives rows. Calls happen from one goroutine.
type Sink interface {
	Packet(*PacketRow) error
	Flow(*flow.Flow) error
	DNS(*DNSRow) error
	Host(*Host) error
	Finish(*Stats) error
}

// AppSink is implemented by sinks that store HTTP and TLS rows.
type AppSink interface {
	HTTP(*app.HTTPRow) error
	TLS(*app.TLSRow) error
}

// Options tunes a run.
type Options struct {
	// Progress, if set, is called about every 64k packets with the number
	// of packets read so far.
	Progress func(packets uint64)
	// BeforeFinish, if set, runs after the last packet and before
	// Sink.Finish (for example to finish hashing the input file).
	BeforeFinish func(*Stats)
}

const maxMACsPerHost = 8

type run struct {
	sink  Sink
	app   *app.Tracker
	stats *Stats
	hosts map[netip.Addr]*Host
	order []netip.Addr
	err   error
}

// Run ingests r into sink.
func Run(ctx context.Context, r io.Reader, sink Sink, opt Options) (*Stats, error) {
	rd, err := pcapio.NewReader(r)
	if err != nil {
		return nil, err
	}
	st := &Stats{Format: rd.Format(), LinkTypes: map[uint16]uint64{}, protoIdx: map[[2]string]*ProtoStat{}}
	ru := &run{sink: sink, stats: st, hosts: map[netip.Addr]*Host{}}
	if as, ok := sink.(AppSink); ok {
		ru.app = app.New()
		ru.app.OnHTTP = func(r *app.HTTPRow) {
			st.HTTP++
			if err := as.HTTP(r); err != nil && ru.err == nil {
				ru.err = fmt.Errorf("store http: %w", err)
			}
		}
		ru.app.OnTLS = func(r *app.TLSRow) {
			st.TLS++
			if err := as.TLS(r); err != nil && ru.err == nil {
				ru.err = fmt.Errorf("store tls: %w", err)
			}
		}
	}
	tbl := flow.NewTable(ru.flowDone)

	var p decode.Packet
	var row PacketRow
	var idx uint64
	for {
		rec, err := rd.Next()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				if errors.Is(err, io.ErrUnexpectedEOF) {
					st.ReadErr = "capture is truncated: the last record is incomplete"
				} else {
					st.ReadErr = err.Error()
				}
			}
			break
		}
		idx++
		if idx&0xfff == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if opt.Progress != nil && idx&0xffff == 0 {
				opt.Progress(idx)
			}
		}
		st.Packets++
		st.Bytes += uint64(rec.OrigLen)
		if st.First == 0 || (rec.TS != 0 && rec.TS < st.First) {
			st.First = rec.TS
		}
		if rec.TS > st.Last {
			st.Last = rec.TS
		}
		st.LinkTypes[rec.LinkType]++

		decode.Decode(rec.LinkType, rec.Data, &p)
		row = PacketRow{Idx: idx, TS: rec.TS, Offset: rec.Offset, CapLen: rec.CapLen, OrigLen: rec.OrigLen,
			Link: rec.LinkType, Proto: p.Proto, TCPFlags: p.TCPFlags, Truncated: p.Truncated}
		if p.Truncated {
			st.TruncatedPkts++
		}
		ru.countProto(&p, rec.OrigLen)

		switch {
		case p.BadLink:
			st.UnknownLink++
		case (p.L3 == decode.L3IPv4 || p.L3 == decode.L3IPv6) && p.Src.IsValid():
			f, out := tbl.Add(&p, rec.TS, rec.OrigLen)
			row.FlowID, row.Out = f.ID, out
			if p.Proto == decode.ProtoUDP && p.HasL4 && (p.SrcPort == 53 || p.DstPort == 53) {
				ru.dns(idx, rec.TS, f.ID, &p)
			}
			if ru.app != nil {
				ru.app.Packet(f.ID, &p, idx, rec.TS)
			}
		default:
			st.NonIP++
			if p.L3 == decode.L3ARP && p.Src.IsValid() {
				ru.addMAC(ru.host(p.Src), p.ArpSHA)
			}
		}
		if live := tbl.Len(); live > st.MaxLiveFlows {
			st.MaxLiveFlows = live
		}
		if err := sink.Packet(&row); err != nil {
			return nil, fmt.Errorf("store packet %d: %w", idx, err)
		}
		if ru.err != nil {
			return nil, ru.err
		}
	}
	tbl.Flush()
	if ru.app != nil {
		ru.app.Flush()
	}
	if ru.err != nil {
		return nil, ru.err
	}
	for _, ip := range ru.order {
		if err := sink.Host(ru.hosts[ip]); err != nil {
			return nil, fmt.Errorf("store host: %w", err)
		}
	}
	st.Hosts = uint64(len(ru.order))
	if opt.BeforeFinish != nil {
		opt.BeforeFinish(st)
	}
	if err := sink.Finish(st); err != nil {
		return nil, err
	}
	return st, nil
}

func (ru *run) countProto(p *decode.Packet, wire uint32) {
	var l3 string
	switch p.L3 {
	case decode.L3IPv4:
		l3 = "IPv4"
	case decode.L3IPv6:
		l3 = "IPv6"
	case decode.L3ARP:
		l3 = "ARP"
	case decode.L3Other:
		if p.EtherType == 0 {
			l3 = "LLC"
		} else {
			l3 = fmt.Sprintf("EtherType 0x%04x", p.EtherType)
		}
	default:
		l3 = "Unknown"
	}
	ru.bump("network", l3, wire)
	if p.L3 == decode.L3IPv4 || p.L3 == decode.L3IPv6 {
		ru.bump("transport", decode.ProtoName(p.Proto), wire)
	}
}

func (ru *run) bump(layer, name string, wire uint32) {
	k := [2]string{layer, name}
	s := ru.stats.protoIdx[k]
	if s == nil {
		s = &ProtoStat{Layer: layer, Name: name}
		ru.stats.protoIdx[k] = s
		ru.stats.Protos = append(ru.stats.Protos, s)
	}
	s.Pkts++
	s.Bytes += uint64(wire)
}

func (ru *run) host(ip netip.Addr) *Host {
	h := ru.hosts[ip]
	if h == nil {
		h = &Host{IP: ip}
		ru.hosts[ip] = h
		ru.order = append(ru.order, ip)
	}
	return h
}

func (ru *run) addMAC(h *Host, mac [6]byte) {
	if mac == ([6]byte{}) {
		return
	}
	for _, m := range h.MACs {
		if m == mac {
			return
		}
	}
	if len(h.MACs) < maxMACsPerHost {
		h.MACs = append(h.MACs, mac)
	}
}

func (ru *run) flowDone(f *flow.Flow) {
	if ru.err != nil {
		return
	}
	ru.stats.Flows++
	c, s := ru.host(f.Client), ru.host(f.Server)
	c.PktsSent += f.Out.Pkts
	c.BytesSent += f.Out.Bytes
	c.PktsRecv += f.In.Pkts
	c.BytesRecv += f.In.Bytes
	c.FlowsOut++
	s.PktsSent += f.In.Pkts
	s.BytesSent += f.In.Bytes
	s.PktsRecv += f.Out.Pkts
	s.BytesRecv += f.Out.Bytes
	s.FlowsIn++
	for _, h := range []*Host{c, s} {
		if h.First == 0 || f.First < h.First {
			h.First = f.First
		}
		if f.Last > h.Last {
			h.Last = f.Last
		}
	}
	if f.Out.Pkts > 0 {
		ru.addMAC(c, f.ClientMAC)
	}
	if f.In.Pkts > 0 {
		ru.addMAC(s, f.ServerMAC)
	}
	if err := ru.sink.Flow(f); err != nil {
		ru.err = fmt.Errorf("store flow %d: %w", f.ID, err)
	}
	if ru.app != nil {
		ru.app.End(f.ID)
	}
}

func (ru *run) dns(idx uint64, ts int64, flowID uint64, p *decode.Packet) {
	m, err := dnsmsg.Parse(p.Payload)
	if m == nil {
		return // not DNS-shaped at all
	}
	r := &DNSRow{PktIdx: idx, TS: ts, FlowID: flowID, Src: p.Src, Dst: p.Dst, Msg: m}
	if err != nil {
		r.Err = err.Error()
	}
	ru.stats.DNS++
	if e := ru.sink.DNS(r); e != nil && ru.err == nil {
		ru.err = fmt.Errorf("store dns: %w", e)
	}
}
