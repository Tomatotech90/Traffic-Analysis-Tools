package ingest_test

import (
	"bytes"
	"context"
	"testing"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/app"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/flow"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/ingest"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/testgen"
)

type nullSink struct{}

func (nullSink) Packet(*ingest.PacketRow) error { return nil }
func (nullSink) Flow(*flow.Flow) error          { return nil }
func (nullSink) DNS(*ingest.DNSRow) error       { return nil }
func (nullSink) Host(*ingest.Host) error        { return nil }
func (nullSink) Finish(*ingest.Stats) error     { return nil }

func BenchmarkIngestNoStore(b *testing.B) {
	data := testgen.BenchCapture(20000)
	b.Logf("capture: %.1f MB", float64(len(data))/1e6)
	b.SetBytes(int64(len(data)))
	b.ReportAllocs()
	b.ResetTimer()
	var pkts uint64
	for i := 0; i < b.N; i++ {
		st, err := ingest.Run(context.Background(), bytes.NewReader(data), nullSink{}, ingest.Options{})
		if err != nil || st.Flows != 40000 {
			b.Fatalf("flows %v err %v", st, err)
		}
		pkts += st.Packets
	}
	b.ReportMetric(float64(pkts)/b.Elapsed().Seconds(), "pkts/s")
}

type nullAppSink struct{ nullSink }

func (nullAppSink) HTTP(*app.HTTPRow) error { return nil }
func (nullAppSink) TLS(*app.TLSRow) error   { return nil }

func BenchmarkIngestHTTP(b *testing.B) {
	data := testgen.BenchHTTPCapture(5000)
	b.Logf("capture: %.1f MB", float64(len(data))/1e6)
	for _, tc := range []struct {
		name string
		sink ingest.Sink
	}{{"without-app", nullSink{}}, {"with-app", nullAppSink{}}} {
		b.Run(tc.name, func(b *testing.B) {
			b.SetBytes(int64(len(data)))
			var pkts uint64
			for i := 0; i < b.N; i++ {
				st, err := ingest.Run(context.Background(), bytes.NewReader(data), tc.sink, ingest.Options{})
				if err != nil {
					b.Fatal(err)
				}
				if _, ok := tc.sink.(ingest.AppSink); ok && st.HTTP != 5000 {
					b.Fatalf("http rows %d", st.HTTP)
				}
				pkts += st.Packets
			}
			b.ReportMetric(float64(pkts)/b.Elapsed().Seconds(), "pkts/s")
		})
	}
}
