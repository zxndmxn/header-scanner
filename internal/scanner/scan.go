package scanner

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Report is the full grading of one URL.
type Report struct {
	URL      string   `json:"url"`
	FinalURL string   `json:"final_url"`
	Status   int      `json:"status"`
	Score    int      `json:"score"`
	Grade    string   `json:"grade"`
	Results  []Result `json:"results"`
}

// Version is reported in the User-Agent. The CLI sets it.
var Version = "dev"

// Grade converts a 0-100 score to a letter.
func Grade(score int) string {
	switch {
	case score >= 90:
		return "A"
	case score >= 80:
		return "B"
	case score >= 65:
		return "C"
	case score >= 50:
		return "D"
	}
	return "F"
}

// Evaluate grades a header set. https says whether the final URL used TLS.
func Evaluate(h http.Header, https bool) (int, string, []Result) {
	var total, max float64
	rs := make([]Result, 0, len(checks))
	for _, c := range checks {
		r := c(h, https)
		if r.Name == "" { // check not applicable
			continue
		}
		total += r.Points
		max += float64(r.Max)
		rs = append(rs, r)
	}
	score := int(total*100/max + 0.5)
	return score, Grade(score), rs
}

// schemeRe matches a scheme at the start. "://" later on, say in a query, is
// not one.
var schemeRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*://`)

// Normalize adds https:// when no scheme is given and rejects other schemes.
func Normalize(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("empty URL")
	}
	if !schemeRe.MatchString(raw) {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		if strings.Contains(raw, "@") { // the parse error would quote the password
			return "", errors.New("invalid URL")
		}
		return "", err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	if u.Host == "" {
		return "", errors.New("missing host")
	}
	return u.String(), nil
}

// Scan fetches raw and grades the final response, or the first one if follow is false.
func Scan(ctx context.Context, raw string, timeout time.Duration, follow bool) (*Report, error) {
	target, err := Normalize(raw)
	if err != nil {
		return nil, err
	}
	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if !follow {
				return http.ErrUseLastResponse
			}
			if len(via) >= 10 {
				return errors.New("stopped after 10 redirects")
			}
			return nil
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "header-scanner/"+Version+" (+https://github.com/zxndmxn/header-scanner)")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	resp.Body.Close() // headers only; the body is never read
	score, grade, rs := Evaluate(resp.Header, resp.Request.URL.Scheme == "https")
	rep := &Report{
		URL: target, FinalURL: resp.Request.URL.String(), Status: resp.StatusCode,
		Score: score, Grade: grade, Results: rs,
	}
	rep.sanitize()
	return rep, nil
}
