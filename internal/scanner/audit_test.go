package scanner

import (
	"net/http"
	"strings"
	"testing"
)

func points(t *testing.T, name string, https bool, kv ...string) float64 {
	t.Helper()
	_, _, rs := Evaluate(hdr(kv...), https)
	for _, r := range rs {
		if r.Name == name {
			return r.Points
		}
	}
	t.Fatalf("no result %q", name)
	return 0
}

const (
	hsts  = "Strict-Transport-Security"
	csp   = "Content-Security-Policy"
	frame = "X-Frame-Options / frame-ancestors"
	perms = "Permissions-Policy"
)

// Item 2. RFC 6797 8.1: only the first STS header counts.
func TestDuplicateHeaders(t *testing.T) {
	year := "max-age=31536000"
	for _, c := range []struct {
		name  string
		check string
		want  float64
		kv    []string
	}{
		{"hsts identical", hsts, 20, []string{hsts, year, hsts, year}},
		{"hsts first wins good", hsts, 20, []string{hsts, year, hsts, "max-age=0"}},
		{"hsts first wins bad", hsts, 0, []string{hsts, "max-age=0", hsts, year}},
		{"nosniff identical", "X-Content-Type-Options", 10, []string{"X-Content-Type-Options", "nosniff", "X-Content-Type-Options", "nosniff"}},
		{"nosniff one line", "X-Content-Type-Options", 10, []string{"X-Content-Type-Options", "nosniff, nosniff"}},
		{"xfo identical", frame, 15, []string{"X-Frame-Options", "DENY", "X-Frame-Options", "DENY"}},
		{"xfo empty list", frame, 0, []string{"X-Frame-Options", ","}},
		// HTML and Fetch: a repeated COOP or CORP is ignored by browsers, so no points.
		{"coop repeated", "Cross-Origin-Opener-Policy", 0, []string{"Cross-Origin-Opener-Policy", "same-origin", "Cross-Origin-Opener-Policy", "same-origin"}},
		{"corp repeated", "Cross-Origin-Resource-Policy", 0, []string{"Cross-Origin-Resource-Policy", "same-origin", "Cross-Origin-Resource-Policy", "same-origin"}},
		// Each CSP policy is enforced on its own, so the strictest one decides.
		{"csp two policies", csp, 25, []string{csp, "default-src 'self'", csp, "default-src *"}},
		{"csp comma list", csp, 25, []string{csp, "default-src *, default-src 'self'"}},
		{"csp second adds scripts", csp, 25, []string{csp, "frame-ancestors 'none'", csp, "default-src 'self'"}},
		{"frame-ancestors in second policy", frame, 15, []string{csp, "default-src 'self'", csp, "frame-ancestors 'none'"}},
		{"frame-ancestors strictest", frame, 15, []string{csp, "frame-ancestors *", csp, "frame-ancestors 'self'"}},
	} {
		if got := points(t, c.check, true, c.kv...); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

// Item 3.
func TestWildcardFalsePasses(t *testing.T) {
	for _, p := range []string{
		"script-src https://*", "script-src http://*", "script-src https://*:*",
		"default-src 'self'; script-src-elem *", "default-src 'self'; script-src-elem 'unsafe-inline'",
	} {
		if got := points(t, csp, true, csp, p); got != 12.5 {
			t.Errorf("%q: got %v want 12.5", p, got)
		}
	}
	for _, p := range []string{"frame-ancestors https:", "frame-ancestors https://*", "frame-ancestors http:", "frame-ancestors 'self' *"} {
		if got := points(t, frame, true, csp, p); got != 0 {
			t.Errorf("%q: got %v want 0", p, got)
		}
	}
	if got := points(t, csp, true, csp, "script-src https://*.example.com"); got != 25 {
		t.Errorf("subdomain wildcard of one domain: got %v", got)
	}
}

// Item 4.
func TestNoFalsePenalties(t *testing.T) {
	for _, p := range []string{
		"script-src 'unsafe-inline' 'nonce-abc'",
		"script-src 'unsafe-inline' 'sha256-abc='",
		"script-src 'nonce-abc' 'strict-dynamic' 'unsafe-inline' https: http:",
		"default-src 'self'; style-src 'unsafe-inline' 'sha384-abc='",
	} {
		if got := points(t, csp, true, csp, p); got != 25 {
			t.Errorf("%q: got %v want 25", p, got)
		}
	}
	for p, want := range map[string]float64{
		"script-src 'unsafe-eval' 'nonce-abc'":                          12.5,
		"script-src https: 'nonce-abc'":                                 12.5, // no strict-dynamic
		"script-src 'self'; style-src 'unsafe-inline' 'strict-dynamic'": 18.75,
	} {
		if got := points(t, csp, true, csp, p); got != want {
			t.Errorf("%q: got %v want %v", p, got, want)
		}
	}
}

// Item 5: the README says a year for full marks, 180 days for half.
func TestHSTSThresholds(t *testing.T) {
	for v, want := range map[string]float64{
		"max-age=31536000": 20, "max-age=31535999": 10, "max-age=15552000": 10,
		"max-age=15551999": 0, "max-age=3600": 0,
	} {
		if got := points(t, hsts, true, hsts, v); got != want {
			t.Errorf("%s: got %v want %v", v, got, want)
		}
	}
}

// Item 7.
func TestPermissionsWildcardAndSameSiteNone(t *testing.T) {
	for _, v := range []string{"camera=*", "camera=(*)", "geolocation=(self *), microphone=()"} {
		if got := points(t, perms, true, perms, v); got != 5 {
			t.Errorf("%q: got %v want 5", v, got)
		}
	}
	if got := points(t, perms, true, perms, "camera=(), fullscreen=*"); got != 10 {
		t.Errorf("fullscreen=*: got %v want 10", got)
	}
	_, _, rs := Evaluate(hdr("Set-Cookie", "a=1; Secure; HttpOnly; SameSite=None"), true)
	r := find(rs, "Set-Cookie flags")
	if r.Status == Pass || !strings.Contains(r.Why, "SameSite") {
		t.Errorf("SameSite=None must not pass: %+v", r)
	}
}

var _ = http.Header{}

func TestReferrerLastRecognisedTokenWins(t *testing.T) {
	cases := []struct {
		value string
		want  Status
	}{
		{"no-referrer, some-future-policy", Pass},
		{"strict-origin-when-cross-origin, ", Pass},
		{"origin, some-future-policy", Warn},
		{"no-referrer, unsafe-url, some-future-policy", Fail},
		{"some-future-policy", Fail},
		{",", Fail},
	}
	for _, c := range cases {
		if got := checkReferrer(hdr("Referrer-Policy", c.value), true).Status; got != c.want {
			t.Errorf("%q: got %s want %s", c.value, got, c.want)
		}
	}
}
