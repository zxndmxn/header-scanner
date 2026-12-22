package scanner

import (
	"encoding/json"
	"fmt"
	"io"
	"math"
)

// CheckChange is a per-check movement between two runs.
type CheckChange struct {
	Name string  `json:"name"`
	Was  float64 `json:"was"`
	Now  float64 `json:"now"`
}

// Diff compares one URL across two runs.
type Diff struct {
	URL      string        `json:"url"`
	Status   string        `json:"status"` // changed, unchanged, new
	WasGrade string        `json:"was_grade,omitempty"`
	NowGrade string        `json:"now_grade"`
	WasScore int           `json:"was_score"`
	NowScore int           `json:"now_score"`
	Improved []CheckChange `json:"improved,omitempty"`
	Worse    []CheckChange `json:"worse,omitempty"`
}

// LoadReports reads a saved --json run: a single report or a batch {"reports": [...]}.
func LoadReports(r io.Reader) ([]Report, error) {
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	var batch struct {
		Reports []Report `json:"reports"`
	}
	if err := json.Unmarshal(data, &batch); err != nil {
		return nil, fmt.Errorf("not a header-scanner --json file: %w", err)
	}
	if batch.Reports != nil {
		for i := range batch.Reports {
			batch.Reports[i].sanitize()
		}
		return batch.Reports, nil
	}
	var one Report
	if err := json.Unmarshal(data, &one); err != nil || one.URL == "" || one.Grade == "" {
		return nil, fmt.Errorf("not a header-scanner --json file")
	}
	one.sanitize()
	return []Report{one}, nil
}

// Compare diffs each new report against the old report for the same URL.
// It also returns the old URLs that were not rescanned.
func Compare(old []Report, now []*Report) (diffs []Diff, dropped []string) {
	idx := map[string]*Report{}
	for i := range old {
		idx[old[i].URL] = &old[i]
	}
	seen := map[string]bool{}
	for _, n := range now {
		o, ok := idx[n.URL]
		if !ok {
			diffs = append(diffs, Diff{URL: n.URL, Status: "new", NowGrade: n.Grade, NowScore: n.Score})
			continue
		}
		seen[n.URL] = true
		d := Diff{URL: n.URL, WasGrade: o.Grade, NowGrade: n.Grade, WasScore: o.Score, NowScore: n.Score}
		was := map[string]float64{}
		for _, r := range o.Results {
			if r.Max > 0 {
				was[r.Name] = r.Points
			}
		}
		for _, r := range n.Results {
			if r.Max == 0 {
				continue
			}
			w, had := was[r.Name]
			if !had {
				w = 0 // a check that did not apply before (for example cookies)
			}
			switch {
			case math.Abs(r.Points-w) < 1e-9:
			case r.Points > w:
				d.Improved = append(d.Improved, CheckChange{r.Name, w, r.Points})
			default:
				d.Worse = append(d.Worse, CheckChange{r.Name, w, r.Points})
			}
		}
		d.Status = "unchanged"
		if len(d.Improved)+len(d.Worse) > 0 || d.WasScore != d.NowScore || d.WasGrade != d.NowGrade {
			d.Status = "changed"
		}
		diffs = append(diffs, d)
	}
	for _, o := range old {
		if !seen[o.URL] {
			dropped = append(dropped, o.URL)
		}
	}
	return diffs, dropped
}

// WriteCompare renders the diffs.
func WriteCompare(w io.Writer, diffs []Diff, dropped []string, color bool) {
	for _, d := range diffs {
		switch d.Status {
		case "new":
			fmt.Fprintf(w, "%s\n  new, not in the old run: %s (%d/100)\n", paint(color, blue, d.URL), d.NowGrade, d.NowScore)
			continue
		case "unchanged":
			fmt.Fprintf(w, "%s\n  unchanged: %s (%d/100)\n", paint(color, blue, d.URL), d.NowGrade, d.NowScore)
			continue
		}
		fmt.Fprintf(w, "%s\n  %s (%d) -> %s (%d)  %+d\n", paint(color, blue, d.URL), d.WasGrade, d.WasScore, d.NowGrade, d.NowScore, d.NowScore-d.WasScore)
		for _, c := range d.Improved {
			fmt.Fprintf(w, "  %s %-34s %g -> %g\n", paint(color, green, "improved"), c.Name, c.Was, c.Now)
		}
		for _, c := range d.Worse {
			fmt.Fprintf(w, "  %s    %-34s %g -> %g\n", paint(color, red, "worse"), c.Name, c.Was, c.Now)
		}
	}
	for _, u := range dropped {
		fmt.Fprintf(w, "%s\n  in the old run, not scanned now\n", u)
	}
}
