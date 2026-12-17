package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os/exec"
	"runtime"
	"time"

	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/casefs"
	"github.com/Tomatotech90/Traffic-Analysis-Tools/internal/gui"
)

func cmdGUI(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("gui", flag.ContinueOnError)
	port := fs.Int("port", 0, "port on 127.0.0.1 (0 = any free port)")
	noOpen := fs.Bool("no-open", false, "do not open the browser")
	quiet := fs.Bool("quiet", false, "no progress output")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) > 1 || *port < 0 || *port > 65535 {
		return usageError{"usage: tat gui [<file.pcap|case>] [--port N] [--no-open]   (no case: start page with every case)"}
	}
	root, err := casefs.Root()
	if err != nil {
		return err
	}
	srv, err := gui.New(root, casefs.Version)
	if err != nil {
		return err
	}
	defer srv.Close()
	srv.Reopen = func(dir string) (string, error) {
		src, err := casefs.Source(dir)
		if err != nil {
			return "", err
		}
		res, err := ingestFile(ctx, src, true, *quiet, stderr)
		if err != nil {
			return "", err
		}
		return res.Dir, nil
	}
	title := "all cases"
	if len(pos) == 1 {
		r, dir, argPcap, err := openCase(ctx, pos[0], *quiet, stderr)
		if err != nil {
			return err
		}
		path, recorded := capturePath(r, argPcap, "")
		if _, err := srv.Add(dir, r, path, recorded); err != nil {
			r.Close()
			return err
		}
		title = metaStr(r, "pcap_name")
	}
	ln, err := srv.Listen(*port)
	if err != nil {
		return err
	}
	hs := &http.Server{Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}
	errc := make(chan error, 1)
	go func() { errc <- hs.Serve(ln) }()

	fmt.Fprintf(stdout, "tat dashboard for %s\n  %s\n  (only this machine can open it; press Ctrl+C to stop)\n", termSafe(title), srv.URL())
	if !*noOpen {
		openBrowser(srv.URL())
	}
	select {
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		hs.Shutdown(sctx)
		fmt.Fprintln(stdout, "\n  stopped")
		return nil
	case err := <-errc:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	}
}

// openBrowser starts the system browser. The URL is passed as one argument,
// never through a shell.
func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	default:
		cmd = exec.Command("xdg-open", url)
	}
	if err := cmd.Start(); err == nil {
		go cmd.Wait()
	}
}
