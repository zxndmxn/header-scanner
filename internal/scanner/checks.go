// Package scanner fetches a URL and grades its HTTP security headers.
package scanner

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// Status of a single header check.
type Status string

const (
	Pass Status = "pass"
	Warn Status = "warn"
	Fail Status = "fail"
)

// Result is the outcome of one header check.
type Result struct {
	Name   string  `json:"name"`
	Status Status  `json:"status"`
	Points float64 `json:"points"`
	Max    int     `json:"max"`
	Value  string  `json:"value,omitempty"`
	Why    string  `json:"why"`
	Fix    string  `json:"fix,omitempty"`
}

type checkFn func(h http.Header, https bool) Result

// checks lists every graded header; weights sum to 100.
var checks = []checkFn{
	checkHSTS, checkCSP, checkFraming, checkNosniff,
	checkReferrer, checkPermissions, checkCOOP, checkCORP,
	checkCookies, checkServerLeak, checkPoweredBy,
}

func result(name string, max int, frac float64, value, why, fix string) Result {
	st := Fail
	switch {
	case frac >= 1:
		st, fix = Pass, ""
	case frac > 0:
		st = Warn
	}
	return Result{Name: name, Status: st, Points: float64(max) * frac, Max: max, Value: value, Why: why, Fix: fix}
}

func get(h http.Header, k string) string {
	return strings.TrimSpace(strings.Join(h.Values(k), ", "))
}

func checkHSTS(h http.Header, https bool) Result {
	const name = "Strict-Transport-Security"
	const fix = "Strict-Transport-Security: max-age=31536000; includeSubDomains"
	v := get(h, name)
	if !https {
		return result(name, 20, 0, v, "final URL is plain HTTP, so HSTS is ignored by browsers", "Serve the site over HTTPS and send: "+fix)
	}
	if v == "" {
		return result(name, 20, 0, v, "header missing; browsers may be downgraded to HTTP", "Add: "+fix)
	}
	age := int64(-1)
	for _, d := range strings.Split(v, ";") {
		d = strings.TrimSpace(d)
		if k, val, ok := strings.Cut(d, "="); ok && strings.EqualFold(k, "max-age") {
			if n, err := strconv.ParseInt(strings.Trim(val, `"`), 10, 64); err == nil {
				age = n
			}
		}
	}
	switch {
	case age < 0:
		return result(name, 20, 0, v, "no valid max-age directive", "Use: "+fix)
	case age == 0:
		return result(name, 20, 0, v, "max-age=0 switches HSTS off", "Use: "+fix)
	case age < 15552000:
		return result(name, 20, 0.5, v, "max-age is under 180 days", "Raise max-age to at least 31536000: "+fix)
	}
	return result(name, 20, 1, v, "HSTS enabled with a long max-age", "")
}

func parseCSP(v string) map[string][]string {
	m := map[string][]string{}
	for _, d := range strings.Split(v, ";") {
		f := strings.Fields(d)
		if len(f) == 0 {
			continue
		}
		name := strings.ToLower(f[0])
		if _, dup := m[name]; !dup { // first occurrence wins, as in browsers
			m[name] = f[1:]
		}
	}
	return m
}

func checkCSP(h http.Header, _ bool) Result {
	const name = "Content-Security-Policy"
	const fix = "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
	v := get(h, name)
	if v == "" {
		return result(name, 25, 0, v, "header missing; no browser-enforced limit on script and resource origins", "Add: "+fix)
	}
	d := parseCSP(v)
	def, hasDef := d["default-src"]
	script, hasScript := d["script-src"]
	if !hasScript {
		script, hasScript = def, hasDef
	}
	if !hasScript {
		return result(name, 25, 0.5, v, "policy sets neither default-src nor script-src", "Add default-src 'self' as a baseline: "+fix)
	}
	var scriptIssues, otherIssues, fixes []string
	flag := func(dir string, srcs []string, into *[]string) {
		for _, s := range srcs {
			switch l := strings.ToLower(s); l {
			case "'unsafe-inline'", "'unsafe-eval'":
				*into = append(*into, dir+" allows "+s)
				fixes = append(fixes, "remove "+s+" from "+dir+" (use nonces or hashes)")
			case "*", "http:", "https:", "data:":
				*into = append(*into, dir+" allows any origin via "+s)
				fixes = append(fixes, "replace "+s+" in "+dir+" with explicit origins or 'self'")
			}
		}
	}
	scriptDir := "script-src"
	if _, ok := d["script-src"]; !ok {
		scriptDir = "default-src"
	}
	flag(scriptDir, script, &scriptIssues)
	if st, ok := d["style-src"]; ok {
		flag("style-src", st, &otherIssues)
	}
	if ob, ok := d["object-src"]; ok {
		flag("object-src", ob, &otherIssues)
	}
	switch {
	case len(scriptIssues) > 0:
		return result(name, 25, 0.5, v, strings.Join(append(scriptIssues, otherIssues...), "; "), "Fix: "+strings.Join(fixes, "; "))
	case len(otherIssues) > 0:
		return result(name, 25, 0.75, v, strings.Join(otherIssues, "; "), "Fix: "+strings.Join(fixes, "; "))
	}
	return result(name, 25, 1, v, "policy restricts script sources", "")
}

func checkFraming(h http.Header, _ bool) Result {
	const name = "X-Frame-Options / frame-ancestors"
	const fix = "Content-Security-Policy: frame-ancestors 'self'   (or X-Frame-Options: SAMEORIGIN)"
	if fa, ok := parseCSP(get(h, "Content-Security-Policy"))["frame-ancestors"]; ok {
		for _, s := range fa {
			if s == "*" {
				return result(name, 15, 0, "frame-ancestors "+strings.Join(fa, " "), "frame-ancestors * lets any site frame this page", "Use: "+fix)
			}
		}
		return result(name, 15, 1, "frame-ancestors "+strings.Join(fa, " "), "framing restricted by CSP frame-ancestors", "")
	}
	v := get(h, "X-Frame-Options")
	switch strings.ToUpper(v) {
	case "DENY", "SAMEORIGIN":
		return result(name, 15, 1, v, "framing restricted by X-Frame-Options", "")
	case "":
		return result(name, 15, 0, v, "no clickjacking protection", "Add: "+fix)
	}
	return result(name, 15, 0, v, "unsupported X-Frame-Options value (ALLOW-FROM is obsolete)", "Use: "+fix)
}

func checkNosniff(h http.Header, _ bool) Result {
	const name = "X-Content-Type-Options"
	const fix = "X-Content-Type-Options: nosniff"
	v := get(h, name)
	if strings.EqualFold(v, "nosniff") {
		return result(name, 10, 1, v, "MIME sniffing disabled", "")
	}
	if v == "" {
		return result(name, 10, 0, v, "header missing; browsers may sniff content types", "Add: "+fix)
	}
	return result(name, 10, 0, v, "value is not nosniff", "Use: "+fix)
}

func checkReferrer(h http.Header, _ bool) Result {
	const name = "Referrer-Policy"
	const fix = "Referrer-Policy: strict-origin-when-cross-origin"
	v := get(h, name)
	if v == "" {
		return result(name, 10, 0, v, "header missing; relies on the browser default", "Add: "+fix)
	}
	// The last recognised token wins per the spec.
	toks := strings.Split(v, ",")
	last := strings.ToLower(strings.TrimSpace(toks[len(toks)-1]))
	switch last {
	case "no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin":
		return result(name, 10, 1, v, "limits referrer leakage", "")
	case "origin", "origin-when-cross-origin", "no-referrer-when-downgrade":
		return result(name, 10, 0.5, v, last+" still leaks the origin or full URL to other sites", "Use: "+fix)
	}
	return result(name, 10, 0, v, "policy "+last+" leaks full URLs or is not recognised", "Use: "+fix)
}

func checkPermissions(h http.Header, _ bool) Result {
	const name = "Permissions-Policy"
	const fix = "Permissions-Policy: camera=(), microphone=(), geolocation=()"
	v := get(h, name)
	if v == "" {
		return result(name, 10, 0, v, "header missing; powerful browser features are not restricted", "Add: "+fix)
	}
	return result(name, 10, 1, v, "browser features restricted", "")
}

func checkCOOP(h http.Header, _ bool) Result {
	const name = "Cross-Origin-Opener-Policy"
	const fix = "Cross-Origin-Opener-Policy: same-origin"
	v := get(h, name)
	switch strings.ToLower(v) {
	case "same-origin":
		return result(name, 5, 1, v, "window isolated from cross-origin openers", "")
	case "same-origin-allow-popups":
		return result(name, 5, 0.5, v, "isolated, but popups keep a link back", "Use: "+fix)
	case "":
		return result(name, 5, 0, v, "header missing; cross-origin windows can keep a reference to this one", "Add: "+fix)
	}
	return result(name, 5, 0, v, "unsafe-none gives no isolation", "Use: "+fix)
}

func checkCORP(h http.Header, _ bool) Result {
	const name = "Cross-Origin-Resource-Policy"
	const fix = "Cross-Origin-Resource-Policy: same-origin"
	v := get(h, name)
	switch strings.ToLower(v) {
	case "same-origin", "same-site":
		return result(name, 5, 1, v, "resources limited to same origin or site", "")
	case "cross-origin":
		return result(name, 5, 0.5, v, "explicitly allows any site to load these resources", "Use: "+fix+" unless the resource is meant to be public")
	case "":
		return result(name, 5, 0, v, "header missing; other sites may embed your resources", "Add: "+fix)
	}
	return result(name, 5, 0, v, "unrecognised value", "Use: "+fix)
}

// checkCookies grades Secure, HttpOnly and SameSite on every Set-Cookie.
// It only counts (10 points) when the response sets cookies.
func checkCookies(h http.Header, https bool) Result {
	const name = "Set-Cookie flags"
	cookies := (&http.Response{Header: h}).Cookies()
	if len(cookies) == 0 {
		return Result{} // not applicable
	}
	var frac float64
	var bad []string
	for _, c := range cookies {
		var miss []string
		if !c.Secure || !https {
			miss = append(miss, "Secure")
		}
		if !c.HttpOnly {
			miss = append(miss, "HttpOnly")
		}
		if c.SameSite == 0 || c.SameSite == http.SameSiteDefaultMode || (c.SameSite == http.SameSiteNoneMode && !c.Secure) {
			miss = append(miss, "SameSite=Lax|Strict")
		}
		frac += float64(3-len(miss)) / 3
		if len(miss) > 0 {
			bad = append(bad, c.Name+" (missing "+strings.Join(miss, ", ")+")")
		}
	}
	frac /= float64(len(cookies))
	if len(bad) == 0 {
		return result(name, 10, 1, "", "every cookie has Secure, HttpOnly and SameSite", "")
	}
	return result(name, 10, frac, "", "weak cookies: "+strings.Join(bad, "; "),
		"Set-Cookie: <name>=<value>; Secure; HttpOnly; SameSite=Lax   (drop HttpOnly only if scripts must read the cookie)")
}

var versionRe = regexp.MustCompile(`[0-9]+\.[0-9]+`)

func leak(h http.Header, name string) Result {
	v := get(h, name)
	if v == "" || !versionRe.MatchString(v) {
		return Result{}
	}
	fix := "Remove or genericise the " + name + " header at the web server or proxy"
	return Result{Name: name + " version", Status: Warn, Max: 0, Value: v,
		Why: "discloses software and version, which helps attackers pick exploits (no points)", Fix: fix}
}

func checkServerLeak(h http.Header, _ bool) Result { return leak(h, "Server") }
func checkPoweredBy(h http.Header, _ bool) Result  { return leak(h, "X-Powered-By") }
