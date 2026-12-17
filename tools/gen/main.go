// Command gen writes the sample captures used by the tests, so results can
// be checked by hand in tat and in Wireshark.
//
//	go run ./tools/gen -o samples
package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/testgen"
)

func main() {
	out := flag.String("o", "samples", "output folder")
	flag.Parse()
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	files := []struct {
		name string
		ng   bool
		pkts []testgen.Pkt
	}{
		{"web.pcap", false, testgen.WebScenario()},
		{"web.pcapng", true, testgen.WebScenario()},
		{"scan.pcap", false, testgen.ScanScenario()},
		{"threats.pcap", false, testgen.ThreatScenario(0)},
	}
	for _, f := range files {
		var b bytes.Buffer
		var err error
		if f.ng {
			err = testgen.WritePcapNG(&b, binary.LittleEndian, []testgen.NgIface{{Link: 1}}, f.pkts, false)
		} else {
			err = testgen.WritePcap(&b, 1, false, binary.LittleEndian, f.pkts)
		}
		if err == nil {
			err = os.WriteFile(filepath.Join(*out, f.name), b.Bytes(), 0o644)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("%s  %d packets\n", filepath.Join(*out, f.name), len(f.pkts))
	}
}
