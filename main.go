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
	"runtime/debug"
	"strings"
	"time"

	"github.com/zxndmxn/header-scanner/internal/scanner"
)

var version = "dev"

// maxLine is the longest line accepted from --file.
const maxLine = 8192

// buildVersion prefers the -ldflags value, then the module version that
// "go install ...@vX.Y.Z" and a tagged checkout record.
func buildVersion() string {
	if version == "dev" {
		if bi, ok := debug.ReadBuildInfo(); ok && bi.Main.Version != "" && bi.Main.Version != "(devel)" {
			return bi.Main.Version
		}
	}
	return version
}

// cleanWriter strips control characters from the flag package's messages,
// which quote arguments as given.
type cleanWriter struct{ w io.Writer }

func (c cleanWriter) Write(p []byte) (int, error) {
	lines := strings.Split(string(p), "\n")
	for i, l := range lines {
		lines[i] = scanner.Clean(strings.ReplaceAll(l, "\t", "    "), 2048)
	}
	_, err := io.WriteString(c.w, strings.Join(lines, "\n"))
	return len(p), err
}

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

func main() {
	out := &checkedWriter{w: os.Stdout}
	color := isTTY
	isTTY = func(w io.Writer) bool { return w == io.Writer(out) && color(os.Stdout) }
	code := run(os.Args[1:], out, os.Stderr)
	os.Exit(out.exit(code, os.Stderr))
}

// checkedWriter remembers the first write error, so a report that was never
// delivered does not exit as a pass.
type checkedWriter struct {
	w   io.Writer
	err error
}

func (c *checkedWriter) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	if err != nil && c.err == nil {
		c.err = err
	}
	return n, err
}

func (c *checkedWriter) exit(code int, stderr io.Writer) int {
	if c.err == nil {
		return code
	}
	fmt.Fprintln(stderr, "error: writing output:", scanner.CleanError(c.err.Error()))
	return 2
}

// Exit codes: 0 all at or above --min-grade, 1 a grade below it, 2 usage or fetch error.
func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("header-scanner", flag.ContinueOnError)
	fs.SetOutput(cleanWriter{stderr})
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
		fmt.Fprintln(stdout, "header-scanner", buildVersion())
		return 0
	}
	if *timeout < 0 {
		fmt.Fprintln(stderr, "--timeout cannot be negative")
		return 2
	}
	for _, a := range fs.Args() {
		if len(a) > 1 && a[0] == '-' {
			fmt.Fprintf(stderr, "flags go before URLs: %q\n", a)
			return 2
		}
	}
	scanner.Version = buildVersion()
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
			fmt.Fprintln(stderr, "error:", scanner.CleanError(err.Error()))
			return 2
		}
	}

	urls := fs.Args()
	failures := []failure{} // never null in JSON
	if *file != "" {
		more, skipped, err := readURLs(*file)
		if err != nil {
			fmt.Fprintln(stderr, "error:", scanner.CleanError(err.Error()))
			return 2
		}
		urls = append(urls, more...)
		failures = append(failures, skipped...)
	}
	total := len(urls) + len(failures)
	if total == 0 {
		fs.Usage()
		return 2
	}

	color := useColor(stdout, *noColor)
	code := 0
	var reports []*scanner.Report
	for _, f := range failures {
		code = 2
		if !*asJSON {
			fmt.Fprintf(stderr, "%s: error: %s\n", f.URL, f.Error)
		}
	}
	for _, u := range urls {
		rep, err := scanner.Scan(context.Background(), u, *timeout, *follow)
		if err != nil {
			f := failure{scanner.RedactURL(u), scanner.CleanError(err.Error())}
			failures = append(failures, f)
			if !*asJSON {
				fmt.Fprintf(stderr, "%s: error: %s\n", f.URL, f.Error)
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
		if diffs == nil {
			diffs = []scanner.Diff{}
		}
		if dropped == nil {
			dropped = []string{}
		}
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
		case total == 1 && len(reports) == 1:
			v = reports[0]
		case total == 1:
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

// readURLs reads one URL per line. A line over maxLine is reported by number
// and skipped, so it does not end the batch.
func readURLs(path string) (urls []string, skipped []failure, err error) {
	var r io.Reader = os.Stdin
	name := "stdin"
	if path != "-" {
		f, err := os.Open(path)
		if err != nil {
			return nil, nil, err
		}
		defer f.Close()
		r, name = f, scanner.Clean(path, 200)
	}
	br := bufio.NewReaderSize(r, maxLine)
	// Windows editors may start the file with a UTF-8 byte order mark.
	if b, _ := br.Peek(3); string(b) == "\ufeff" {
		br.Discard(3)
	}
	for n := 1; ; n++ {
		b, more, err := br.ReadLine()
		if err == io.EOF {
			return urls, skipped, nil
		}
		if err != nil {
			return nil, nil, err
		}
		if more {
			for more && err == nil {
				_, more, err = br.ReadLine()
			}
			skipped = append(skipped, failure{fmt.Sprintf("%s line %d", name, n), fmt.Sprintf("line longer than %d bytes, skipped", maxLine)})
			continue
		}
		line := strings.TrimSpace(string(b))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		urls = append(urls, line)
	}
}
