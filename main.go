// header-scanner grades a site's HTTP security headers from A to F.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/zxndmxn/header-scanner/internal/scanner"
)

var version = "dev"

// isTTY reports whether w is a terminal. Tests replace it.
var isTTY = func(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// useColor: only on a terminal, never with --no-color, NO_COLOR (any non-empty value) or TERM=dumb.
func useColor(w io.Writer, noColorFlag bool) bool {
	return !noColorFlag && os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb" && isTTY(w)
}

type failure struct {
	URL   string `json:"url"`
	Error string `json:"error"`
}

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

// Exit codes: 0 all at or above --min-grade, 1 a grade below it, 2 usage or fetch error.
func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("header-scanner", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var (
		asJSON   = fs.Bool("json", false, "emit JSON")
		file     = fs.String("file", "", "read URLs from `path` (one per line, # comments), - for stdin")
		minGrade = fs.String("min-grade", "B", "lowest passing grade, A to F")
		timeout  = fs.Duration("timeout", 10*time.Second, "per-request timeout")
		follow   = fs.Bool("follow", true, "follow redirects; --follow=false grades the first response")
		noColor  = fs.Bool("no-color", false, "disable colour (also off when piped or NO_COLOR is set)")
		summary  = fs.Bool("summary", false, "one line per URL (grade, score, URL, worst failure), worst first")
		compare  = fs.String("compare", "", "compare against a saved --json run at `old.json` and show what improved or got worse")
		compl    = fs.String("completion", "", "print a shell completion script (bash)")
		ver      = fs.Bool("version", false, "print version")
	)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: header-scanner [flags] URL...\n\nOnly scan sites you own or are authorized to test.\n\nflags:")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if *compl != "" {
		if *compl != "bash" {
			fmt.Fprintf(stderr, "unsupported shell %q (only bash)\n", *compl)
			return 2
		}
		writeBashCompletion(stdout, fs)
		return 0
	}
	if *ver {
		fmt.Fprintln(stdout, "header-scanner", version)
		return 0
	}
	min := strings.ToUpper(*minGrade)
	if len(min) != 1 || !strings.Contains("ABCDF", min) {
		fmt.Fprintf(stderr, "invalid --min-grade %q\n", *minGrade)
		return 2
	}

	if *summary && *compare != "" {
		fmt.Fprintln(stderr, "--summary and --compare cannot be combined")
		return 2
	}
	var old []scanner.Report
	if *compare != "" {
		f, err := os.Open(*compare)
		if err == nil {
			old, err = scanner.LoadReports(f)
			f.Close()
		}
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 2
		}
	}

	urls := fs.Args()
	if *file != "" {
		more, err := readURLs(*file)
		if err != nil {
			fmt.Fprintln(stderr, "error:", err)
			return 2
		}
		urls = append(urls, more...)
	}
	if len(urls) == 0 {
		fs.Usage()
		return 2
	}

	color := useColor(stdout, *noColor)
	code := 0
	var reports []*scanner.Report
	var failures []failure
	for _, u := range urls {
		rep, err := scanner.Scan(context.Background(), u, *timeout, *follow)
		if err != nil {
			failures = append(failures, failure{u, err.Error()})
			if !*asJSON {
				fmt.Fprintf(stderr, "%s: error: %v\n", u, err)
			}
			code = 2
			continue
		}
		reports = append(reports, rep)
		if rep.Grade > min && code == 0 { // letters sort A<B<...<F
			code = 1
		}
		if !*asJSON && !*summary && *compare == "" {
			scanner.WriteText(stdout, rep, color)
		}
	}
	var diffs []scanner.Diff
	var dropped []string
	if *compare != "" {
		diffs, dropped = scanner.Compare(old, reports)
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		var v any
		switch {
		case *summary:
			v = map[string]any{"summary": scanner.Summarize(reports), "errors": failures}
		case *compare != "":
			v = map[string]any{"compare": diffs, "not_rescanned": dropped, "errors": failures}
		case len(urls) == 1 && len(reports) == 1:
			v = reports[0]
		case len(urls) == 1:
			v = failures[0]
		default:
			v = map[string]any{"reports": reports, "errors": failures}
		}
		enc.Encode(v)
	}
	if !*asJSON {
		switch {
		case *summary:
			scanner.WriteSummary(stdout, scanner.Summarize(reports), color)
		case *compare != "":
			scanner.WriteCompare(stdout, diffs, dropped, color)
		}
	}
	return code
}

func readURLs(path string) ([]string, error) {
	var r io.Reader = os.Stdin
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		r = f
	}
	var out []string
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out, sc.Err()
}
