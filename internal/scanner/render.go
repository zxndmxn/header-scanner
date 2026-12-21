package scanner

import (
	"fmt"
	"io"
	"strings"
)

// WriteText renders a human-readable report.
func WriteText(w io.Writer, r *Report) {
	fmt.Fprintf(w, "%s\n", r.URL)
	if r.FinalURL != r.URL {
		fmt.Fprintf(w, "  -> %s\n", r.FinalURL)
	}
	fmt.Fprintf(w, "Grade %s  (%d/100)  HTTP %d\n\n", r.Grade, r.Score, r.Status)
	for _, c := range r.Results {
		tag := map[Status]string{Pass: "PASS", Warn: "WARN", Fail: "FAIL"}[c.Status]
		if c.Max == 0 {
			fmt.Fprintf(w, "  [%s] %-34s %s\n", tag, c.Name, c.Value)
		} else {
			fmt.Fprintf(w, "  [%s] %-34s %g/%d\n", tag, c.Name, c.Points, c.Max)
		}
		if c.Status != Pass {
			fmt.Fprintf(w, "         why: %s\n", c.Why)
			fmt.Fprintf(w, "         fix: %s\n", c.Fix)
		}
	}
	fmt.Fprintln(w, strings.Repeat("-", 8))
}
