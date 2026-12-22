package scanner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func hdr(kv ...string) http.Header {
	h := http.Header{}
	for i := 0; i < len(kv); i += 2 {
		h.Add(kv[i], kv[i+1])
	}
	return h
}

func find(rs []Result, name string) Result {
	for _, r := range rs {
		if r.Name == name {
			return r
		}
	}
	return Result{}
}

func TestGradeBoundaries(t *testing.T) {
	for score, want := range map[int]string{100: "A", 90: "A", 89: "B", 80: "B", 79: "C", 65: "C", 64: "D", 50: "D", 49: "F", 0: "F"} {
		if got := Grade(score); got != want {
			t.Errorf("Grade(%d)=%s want %s", score, got, want)
		}
	}
}

func TestEmptyHeadersFail(t *testing.T) {
	score, grade, rs := Evaluate(http.Header{}, true)
	if score != 0 || grade != "F" {
		t.Fatalf("got %d %s", score, grade)
	}
	for _, r := range rs {
		if r.Status != Fail || r.Fix == "" {
			t.Errorf("%s: status=%s fix=%q", r.Name, r.Status, r.Fix)
		}
	}
}

func TestPerfectHeaders(t *testing.T) {
	h := hdr(
		"Strict-Transport-Security", "max-age=63072000; includeSubDomains",
		"Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'",
		"X-Content-Type-Options", "nosniff",
		"Referrer-Policy", "no-referrer",
		"Permissions-Policy", "camera=()",
		"Cross-Origin-Opener-Policy", "same-origin",
		"Cross-Origin-Resource-Policy", "same-origin",
	)
	score, grade, rs := Evaluate(h, true)
	if score != 100 || grade != "A" {
		t.Fatalf("got %d %s", score, grade)
	}
	for _, r := range rs {
		if r.Status != Pass || r.Fix != "" {
			t.Errorf("%s not clean pass: %+v", r.Name, r)
		}
	}
}

func TestHSTS(t *testing.T) {
	cases := []struct {
		v     string
		https bool
		want  Status
	}{
		{"max-age=31536000", true, Pass},
		{"max-age=3600", true, Fail},
		{"max-age=15552000", true, Warn},
		{"max-age=0", true, Fail},
		{"includeSubDomains", true, Fail},
		{"", true, Fail},
		{"max-age=31536000", false, Fail},
	}
	for _, c := range cases {
		h := http.Header{}
		if c.v != "" {
			h.Set("Strict-Transport-Security", c.v)
		}
		if got := checkHSTS(h, c.https).Status; got != c.want {
			t.Errorf("hsts %q https=%v: got %s want %s", c.v, c.https, got, c.want)
		}
	}
}

func TestCSP(t *testing.T) {
	cases := map[string]Status{
		"default-src 'self'":                             Pass,
		"script-src 'self' 'nonce-abc'":                  Pass,
		"default-src 'self'; script-src 'unsafe-inline'": Warn,
		"default-src *":                                  Warn,
		"img-src 'self'":                                 Warn,
		"default-src 'self' 'unsafe-eval'":               Warn,
	}
	for v, want := range cases {
		if got := checkCSP(hdr("Content-Security-Policy", v), true).Status; got != want {
			t.Errorf("csp %q: got %s want %s", v, got, want)
		}
	}
	if checkCSP(http.Header{}, true).Status != Fail {
		t.Error("missing CSP should fail")
	}
}

func TestFraming(t *testing.T) {
	cases := []struct {
		h    http.Header
		want Status
	}{
		{hdr("X-Frame-Options", "DENY"), Pass},
		{hdr("X-Frame-Options", "sameorigin"), Pass},
		{hdr("X-Frame-Options", "ALLOW-FROM https://a.example"), Fail},
		{hdr("Content-Security-Policy", "frame-ancestors 'self'"), Pass},
		{hdr("Content-Security-Policy", "frame-ancestors *"), Fail},
		{hdr("Content-Security-Policy", "default-src 'self'"), Fail},
		{http.Header{}, Fail},
	}
	for i, c := range cases {
		if got := checkFraming(c.h, true).Status; got != c.want {
			t.Errorf("case %d: got %s want %s", i, got, c.want)
		}
	}
}

func TestReferrerLastTokenWins(t *testing.T) {
	if got := checkReferrer(hdr("Referrer-Policy", "unsafe-url, no-referrer"), true).Status; got != Pass {
		t.Errorf("got %s", got)
	}
	if got := checkReferrer(hdr("Referrer-Policy", "no-referrer, unsafe-url"), true).Status; got != Fail {
		t.Errorf("got %s", got)
	}
	if got := checkReferrer(hdr("Referrer-Policy", "origin"), true).Status; got != Warn {
		t.Errorf("got %s", got)
	}
}

func TestCrossOrigin(t *testing.T) {
	if checkCOOP(hdr("Cross-Origin-Opener-Policy", "same-origin-allow-popups"), true).Status != Warn {
		t.Error("coop popups should warn")
	}
	if checkCORP(hdr("Cross-Origin-Resource-Policy", "same-site"), true).Status != Pass {
		t.Error("corp same-site should pass")
	}
	if checkCORP(hdr("Cross-Origin-Resource-Policy", "cross-origin"), true).Status != Warn {
		t.Error("corp cross-origin should warn")
	}
}

func TestNormalize(t *testing.T) {
	if got, err := Normalize("example.com/x"); err != nil || got != "https://example.com/x" {
		t.Errorf("got %q %v", got, err)
	}
	for _, bad := range []string{"", "ftp://x.example", "file:///etc/passwd", "https://"} {
		if _, err := Normalize(bad); err == nil {
			t.Errorf("Normalize(%q) should error", bad)
		}
	}
}

func TestScanFollowsRedirectAndGrades(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/start", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/final", http.StatusFound)
	})
	mux.HandleFunc("/final", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
	})
	srv := httptest.NewServer(mux) // plain HTTP, so HSTS must fail
	defer srv.Close()

	rep, err := Scan(context.Background(), srv.URL+"/start", 5*time.Second, true)
	if err != nil {
		t.Fatal(err)
	}
	if rep.FinalURL != srv.URL+"/final" || rep.Status != 200 {
		t.Errorf("final=%s status=%d", rep.FinalURL, rep.Status)
	}
	if rep.Score != 25 || rep.Grade != "F" {
		t.Errorf("score=%d grade=%s", rep.Score, rep.Grade)
	}
	if find(rep.Results, "Strict-Transport-Security").Status != Fail {
		t.Error("HSTS over http must fail")
	}
}

func TestScanTLSAndRedirectLoop(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	}))
	defer srv.Close()
	// The test server cert is untrusted, so the scan must error rather than skip verification.
	if _, err := Scan(context.Background(), srv.URL, 5*time.Second, true); err == nil {
		t.Error("expected TLS verification error")
	}

	loop := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/", http.StatusFound)
	}))
	defer loop.Close()
	if _, err := Scan(context.Background(), loop.URL, 5*time.Second, true); err == nil {
		t.Error("expected redirect loop error")
	}
}

func TestCookies(t *testing.T) {
	good := http.Header{}
	good.Add("Set-Cookie", "sid=1; Secure; HttpOnly; SameSite=Lax")
	r := checkCookies(good, true)
	if r.Status != Pass || r.Max != 10 {
		t.Errorf("good cookie: %+v", r)
	}

	bad := http.Header{}
	bad.Add("Set-Cookie", "sid=1; Secure; HttpOnly; SameSite=Strict")
	bad.Add("Set-Cookie", "track=2")
	r = checkCookies(bad, true)
	if r.Status != Warn || r.Points != 5 { // 1.0 and 0.0 average to half
		t.Errorf("mixed cookies: %+v", r)
	}
	if !strings.Contains(r.Why, "track (missing Secure, HttpOnly, SameSite") || strings.Contains(r.Why, "sid") {
		t.Errorf("why should name only the weak cookie: %s", r.Why)
	}

	// SameSite=None without Secure is rejected by browsers.
	none := http.Header{}
	none.Add("Set-Cookie", "a=1; HttpOnly; SameSite=None")
	if checkCookies(none, false).Status == Pass {
		t.Error("SameSite=None without Secure must not pass")
	}
	// A Secure cookie delivered over plain HTTP is still a miss.
	if checkCookies(good, false).Status == Pass {
		t.Error("cookie over http must not pass Secure")
	}
	if checkCookies(http.Header{}, true).Name != "" {
		t.Error("no cookies means check is not applicable")
	}
}

func TestCookieScoreIsNormalised(t *testing.T) {
	// With no cookies the maximum stays 100; a cookie check must not push a perfect site below A.
	h := hdr(
		"Strict-Transport-Security", "max-age=63072000",
		"Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'",
		"X-Content-Type-Options", "nosniff", "Referrer-Policy", "no-referrer",
		"Permissions-Policy", "camera=()", "Cross-Origin-Opener-Policy", "same-origin",
		"Cross-Origin-Resource-Policy", "same-origin",
	)
	h.Add("Set-Cookie", "sid=1; Secure; HttpOnly; SameSite=Lax")
	if score, grade, rs := Evaluate(h, true); score != 100 || grade != "A" || len(rs) != 9 {
		t.Errorf("score=%d grade=%s n=%d", score, grade, len(rs))
	}
	h.Set("Set-Cookie", "sid=1")
	if score, _, _ := Evaluate(h, true); score >= 100 {
		t.Errorf("weak cookie must cost points, got %d", score)
	}
}

func TestInfoLeakWarnsWithoutPoints(t *testing.T) {
	h := hdr("Server", "nginx/1.18.0", "X-Powered-By", "PHP/8.1.2")
	score0, _, _ := Evaluate(http.Header{}, true)
	score, _, rs := Evaluate(h, true)
	if score != score0 {
		t.Errorf("leaks must not change score: %d vs %d", score, score0)
	}
	s, p := find(rs, "Server version"), find(rs, "X-Powered-By version")
	if s.Status != Warn || s.Max != 0 || s.Fix == "" || p.Status != Warn || p.Max != 0 {
		t.Errorf("server=%+v powered=%+v", s, p)
	}
	for _, v := range []string{"nginx", "cloudflare", ""} {
		hh := http.Header{}
		if v != "" {
			hh.Set("Server", v)
		}
		if checkServerLeak(hh, true).Name != "" {
			t.Errorf("Server %q has no version and should not warn", v)
		}
	}
}

func TestCSPQuality(t *testing.T) {
	r := checkCSP(hdr("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline' https://*.cdn.example"), true)
	if r.Status != Warn || r.Points != 12.5 || !strings.Contains(r.Why, "script-src allows 'unsafe-inline'") {
		t.Errorf("unsafe-inline: %+v", r)
	}
	r = checkCSP(hdr("Content-Security-Policy", "default-src 'self'; script-src *"), true)
	if r.Status != Warn || !strings.Contains(r.Why, "any origin via *") {
		t.Errorf("wildcard: %+v", r)
	}
	r = checkCSP(hdr("Content-Security-Policy", "default-src 'unsafe-eval'"), true)
	if r.Status != Warn || !strings.Contains(r.Why, "default-src allows 'unsafe-eval'") || !strings.Contains(r.Fix, "nonces") && !strings.HasPrefix(r.Fix, "Fix:") {
		t.Errorf("default-src eval: %+v", r)
	}
	// style-src unsafe-inline is common and only a small deduction.
	r = checkCSP(hdr("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'"), true)
	if r.Status != Warn || r.Points != 18.75 {
		t.Errorf("style-src: %+v", r)
	}
	// scheme sources that are not wildcards stay clean
	if checkCSP(hdr("Content-Security-Policy", "default-src 'self'; img-src * data:"), true).Status != Pass {
		t.Error("wildcards outside script/style/object must not be penalised")
	}
}

func TestFollowFalseGradesFirstResponse(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		http.Redirect(w, r, "/b", http.StatusFound)
	})
	mux.HandleFunc("/b", func(w http.ResponseWriter, r *http.Request) {})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	first, err := Scan(context.Background(), srv.URL+"/a", 5*time.Second, false)
	if err != nil {
		t.Fatal(err)
	}
	if first.Status != http.StatusFound || first.FinalURL != srv.URL+"/a" {
		t.Errorf("status=%d final=%s", first.Status, first.FinalURL)
	}
	if find(first.Results, "X-Content-Type-Options").Status != Pass {
		t.Error("first response header should be graded")
	}
	followed, _ := Scan(context.Background(), srv.URL+"/a", 5*time.Second, true)
	if followed.FinalURL != srv.URL+"/b" || find(followed.Results, "X-Content-Type-Options").Status != Fail {
		t.Errorf("followed final=%s", followed.FinalURL)
	}
}
