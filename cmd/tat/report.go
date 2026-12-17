package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/casefs"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/report"
)

func cmdReport(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	out := fs.String("o", "", "output file (default: <capture>-<case id>.html in the current folder)")
	quiet := fs.Bool("quiet", false, "no progress output")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		return usageError{"usage: tat report <file.pcap|case> [-o report.html]"}
	}
	r, _, _, err := openCase(ctx, pos[0], *quiet, stderr)
	if err != nil {
		return err
	}
	defer r.Close()
	data, err := report.Collect(r, report.DefaultLimits, casefs.Version)
	if err != nil {
		return err
	}
	name := metaStr(r, "pcap_name")
	page, err := report.Page(name, data)
	if err != nil {
		return err
	}
	path := *out
	if path == "" {
		base := strings.TrimSuffix(name, filepath.Ext(name))
		sha := metaStr(r, "pcap_sha256")
		if len(sha) > 8 {
			sha = sha[:8]
		}
		path = base + "-" + sha + ".html"
	}
	// 0600: a report holds client traffic details.
	if err := os.WriteFile(path, page, 0o600); err != nil {
		return err
	}
	abs, _ := filepath.Abs(path)
	fmt.Fprintf(stdout, "report %s (%s)\n", abs, human(int64(len(page))))
	return nil
}
