package stream

import (
	"bytes"
	"math/rand"
	"testing"
)

func collect(d *Dir) (*bytes.Buffer, *int, func(Chunk), func()) {
	var out bytes.Buffer
	gaps := 0
	return &out, &gaps, func(c Chunk) { out.Write(c.Data) }, func() { gaps++ }
}

func TestInOrderRetransOverlap(t *testing.T) {
	var d Dir
	out, gaps, emit, gap := collect(&d)
	d.SYN(99)
	d.Add(100, []byte("hello "), 1, 0, emit, gap)
	d.Add(100, []byte("hello "), 2, 0, emit, gap)   // retransmission
	d.Add(103, []byte("lo world"), 3, 0, emit, gap) // overlap
	d.Add(111, []byte("!"), 4, 0, emit, gap)
	if out.String() != "hello world!" || *gaps != 0 {
		t.Fatalf("%q %d", out, *gaps)
	}
}

func TestReorderAndWrap(t *testing.T) {
	// Random order, with duplicates, across the 32-bit sequence wrap.
	msg := bytes.Repeat([]byte("0123456789abcdef"), 200)
	start := uint32(0xffffff00)
	type s struct {
		seq  uint32
		data []byte
	}
	var segs []s
	for i := 0; i < len(msg); i += 37 {
		j := min(i+37, len(msg))
		segs = append(segs, s{start + uint32(i), msg[i:j]})
	}
	r := rand.New(rand.NewSource(1))
	for trial := 0; trial < 50; trial++ {
		var d Dir
		out, gaps, emit, gap := collect(&d)
		d.SYN(start - 1)
		// Shuffle within blocks of 6 so the bounded buffer is not exceeded.
		order := make([]int, len(segs))
		for k := range order {
			order[k] = k
		}
		for i := 0; i+6 <= len(order); i += 6 {
			r.Shuffle(6, func(a, b int) { order[i+a], order[i+b] = order[i+b], order[i+a] })
		}
		for _, k := range order {
			buf := append([]byte(nil), segs[k].data...)
			d.Add(segs[k].seq, buf, uint64(k), 0, emit, gap)
			for x := range buf {
				buf[x] = 'X' // caller reuses its buffer
			}
			if r.Intn(5) == 0 {
				d.Add(segs[k].seq, segs[k].data, 0, 0, emit, gap)
			}
		}
		d.Flush(emit, gap)
		if !bytes.Equal(out.Bytes(), msg) || *gaps != 0 {
			t.Fatalf("trial %d: %d bytes, %d gaps", trial, out.Len(), *gaps)
		}
	}
}

func TestGap(t *testing.T) {
	var d Dir
	out, gaps, emit, gap := collect(&d)
	d.Add(1000, []byte("AAAA"), 1, 0, emit, gap)
	d.Add(1010, []byte("CCCC"), 3, 0, emit, gap) // 1004..1009 lost
	if out.String() != "AAAA" {
		t.Fatal(out.String())
	}
	d.Flush(emit, gap)
	if out.String() != "AAAACCCC" || *gaps != 1 {
		t.Fatalf("%q %d", out, *gaps)
	}
	// Too much held data forces the gap early.
	var e Dir
	out, gaps, emit, gap = collect(&e)
	e.Add(0, []byte("x"), 1, 0, emit, gap)
	for i := 0; i <= MaxPending; i++ {
		e.Add(uint32(10+i), []byte("y"), 2, 0, emit, gap)
	}
	if *gaps != 1 || out.Len() != 1+MaxPending+1 {
		t.Fatalf("%d gaps, %d bytes", *gaps, out.Len())
	}
}
