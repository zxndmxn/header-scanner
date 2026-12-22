package scanner

import (
	"fmt"
	"io"
	"sort"
)

// SummaryRow is one line of a multi-URL summary.
type SummaryRow struct {
	URL     string `json:"url"`
	Grade   string `json:"grade"`
	Score   int    `json:"score"`
	Worst   string `json:"worst_failure"`
	Missing int    `json:"points_lost"`
}

// Worst returns the scored check that lost the most points, or "" when nothing was lost.
// Ties go to the check listed first.
func Worst(rs []Result) (name string, lost float64) {
	for _, r := range rs {
		if l := float64(r.Max) - r.Points; r.Max > 0 && l > lost {
			name, lost = r.Name, l
		}
	}
	return name, lost
}

// Summarize builds rows sorted worst first (lowest score, then URL).
func Summarize(reports []*Report) []SummaryRow {
	rows := make([]SummaryRow, 0, len(reports))
	for _, r := range reports {
		name, lost := Worst(r.Results)
		if name == "" {
			name = "none"
		}
		rows = append(rows, SummaryRow{URL: r.URL, Grade: r.Grade, Score: r.Score, Worst: name, Missing: int(lost + 0.5)})
	}
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].Score != rows[j].Score {
			return rows[i].Score < rows[j].Score
		}
		return rows[i].URL < rows[j].URL
	})
	return rows
}

// WriteSummary renders the rows as an aligned table.
func WriteSummary(w io.Writer, rows []SummaryRow, color bool) {
	width := 0
	for _, r := range rows {
		if len(r.URL) > width {
			width = len(r.URL)
		}
	}
	for _, r := range rows {
		grade := paint(color, gradeColor(r.Grade), r.Grade)
		worst := r.Worst
		if r.Missing > 0 {
			worst = fmt.Sprintf("%s (-%d)", r.Worst, r.Missing)
		}
		fmt.Fprintf(w, "%s  %3d  %-*s  %s\n", grade, r.Score, width, r.URL, worst)
	}
}

func gradeColor(g string) string {
	switch g {
	case "A", "B":
		return green
	case "C":
		return amber
	}
	return red
}
