package scanner

import (
	"strings"
	"testing"
)

func TestWorstTieAndNone(t *testing.T) {
	rs := []Result{{Name: "a", Max: 10, Points: 0}, {Name: "b", Max: 10, Points: 0}, {Name: "leak", Max: 0}}
	if n, l := Worst(rs); n != "a" || l != 10 {
		t.Errorf("%s %v", n, l)
	}
	if n, _ := Worst([]Result{{Name: "a", Max: 5, Points: 5}, {Name: "leak", Max: 0}}); n != "" {
		t.Errorf("nothing lost should be empty, got %q", n)
	}
}

func TestSummarizeOrderStable(t *testing.T) {
	mk := func(u string, s int) *Report { return &Report{URL: u, Score: s, Grade: Grade(s)} }
	rows := Summarize([]*Report{mk("https://b", 80), mk("https://z", 20), mk("https://a", 80), mk("https://m", 20)})
	var got []string
	for _, r := range rows {
		got = append(got, r.URL)
	}
	if strings.Join(got, " ") != "https://m https://z https://a https://b" {
		t.Errorf("%v", got)
	}
	if rows[0].Worst != "none" {
		t.Errorf("worst=%q", rows[0].Worst)
	}
}

func TestLoadReportsShapes(t *testing.T) {
	one := `{"url":"https://a","final_url":"https://a","status":200,"score":50,"grade":"D","results":[]}`
	if r, err := LoadReports(strings.NewReader(one)); err != nil || len(r) != 1 || r[0].Grade != "D" {
		t.Errorf("single: %v %+v", err, r)
	}
	batch := `{"reports":[` + one + `,` + one + `],"errors":[]}`
	if r, err := LoadReports(strings.NewReader(batch)); err != nil || len(r) != 2 {
		t.Errorf("batch: %v %+v", err, r)
	}
	for _, bad := range []string{``, `[]`, `{"x":1}`, `{"error":"e","url":"https://a"}`} {
		if _, err := LoadReports(strings.NewReader(bad)); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

func TestCompareNewChecksCountAsFromZero(t *testing.T) {
	old := []Report{{URL: "u", Grade: "A", Score: 100, Results: []Result{{Name: "x", Max: 10, Points: 10}}}}
	now := []*Report{{URL: "u", Grade: "A", Score: 95, Results: []Result{{Name: "x", Max: 10, Points: 10}, {Name: "Set-Cookie flags", Max: 10, Points: 5}}}}
	d, _ := Compare(old, now)
	if len(d) != 1 || len(d[0].Improved) != 1 || d[0].Status != "changed" {
		t.Errorf("%+v", d)
	}
}
