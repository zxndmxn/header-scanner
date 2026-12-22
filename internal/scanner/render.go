package scanner

import (
	"fmt"
	"io"
	"strings"
)

const (
	reset   = "\x1b[0m"
	blue    = "\x1b[38;2;135;175;215m"
	bold    = "\x1b[1m"
	boldOff = "\x1b[22m"
	green   = "\x1b[38;5;78m"
	amber   = "\x1b[38;5;214m"
	red     = "\x1b[38;5;203m"
	dimTxt  = "\x1b[38;5;245m"
)

// paint wraps s in an escape sequence when colour is on; otherwise s is returned unchanged.
func paint(on bool, code, s string) string {
	if !on {
		return s
	}
	return code + s + reset
}

// WriteText renders a human-readable report. color adds ANSI escapes only;
// the layout is byte-for-byte the same either way once escapes are stripped.
func WriteText(w io.Writer, r *Report, color bool) {
	fmt.Fprintf(w, "%s\n", paint(color, blue, r.URL))
	if r.FinalURL != r.URL {
		fmt.Fprintf(w, "%s\n", paint(color, blue, "  -> "+r.FinalURL))
	}
	line := fmt.Sprintf("Grade %s  (%d/100)  HTTP %d", r.Grade, r.Score, r.Status)
	if color {
		line = blue + "Grade " + bold + r.Grade + boldOff + fmt.Sprintf("  (%d/100)  HTTP %d", r.Score, r.Status) + reset
	}
	fmt.Fprintf(w, "%s\n\n", line)
	for _, c := range r.Results {
		tag := "[" + map[Status]string{Pass: "PASS", Warn: "WARN", Fail: "FAIL"}[c.Status] + "]"
		tag = paint(color, map[Status]string{Pass: green, Warn: amber, Fail: red}[c.Status], tag)
		if c.Max == 0 {
			fmt.Fprintf(w, "  %s %-34s %s\n", tag, c.Name, Clean(c.Value, maxShown))
		} else {
			fmt.Fprintf(w, "  %s %-34s %g/%d\n", tag, c.Name, c.Points, c.Max)
		}
		if c.Status != Pass {
			fmt.Fprintf(w, "         why: %s\n", c.Why)
			fmt.Fprintf(w, "%s\n", paint(color, dimTxt, "         fix: "+c.Fix))
		}
	}
	fmt.Fprintln(w, strings.Repeat("-", 8))
}
