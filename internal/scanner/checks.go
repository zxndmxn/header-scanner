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

// get joins the values of a header, dropping exact repeats.
func get(h http.Header, k string) string {
	var out []string
	seen := map[string]bool{}
	for _, v := range h.Values(k) {
		if v = strings.TrimSpace(v); !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	return strings.Join(out, ", ")
}

// raw joins every value, repeats included, the way a browser sees headers it
// parses as a single item.
func raw(h http.Header, k string) string {
	return strings.TrimSpace(strings.Join(h.Values(k), ", "))
}

func tokens(v string) []string {
	var out []string
	for _, t := range strings.Split(v, ",") {
		if t = strings.TrimSpace(t); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func checkHSTS(h http.Header, https bool) Result {
	const name = "Strict-Transport-Security"
	const fix = "Strict-Transport-Security: max-age=31536000; includeSubDomains"
	// RFC 6797 8.1: only the first STS header field is processed.
	v := strings.TrimSpace(h.Get(name))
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
		return result(name, 20, 0, v, "max-age is under 180 days", "Raise max-age to at least 31536000: "+fix)
	case age < 31536000:
		return result(name, 20, 0.5, v, "max-age is under 1 year", "Raise max-age to at least 31536000: "+fix)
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

// policies returns every enforced CSP policy. Each header, and each
// comma-separated part of one, is a separate policy.
func policies(h http.Header) []map[string][]string {
	var out []map[string][]string
	for _, v := range h.Values("Content-Security-Policy") {
		for _, p := range strings.Split(v, ",") {
			if m := parseCSP(p); len(m) > 0 {
				out = append(out, m)
			}
		}
	}
	return out
}

// wildcardRe matches a host source that allows every host, such as https://*.
var wildcardRe = regexp.MustCompile(`^([a-z][a-z0-9+.-]*://)?\*(:(\*|[0-9]+))?(/.*)?$`)

func isWildcard(src string) bool {
	src = strings.ToLower(src)
	return src == "http:" || src == "https:" || wildcardRe.MatchString(src)
}

func checkCSP(h http.Header, _ bool) Result {
	const name = "Content-Security-Policy"
	const fix = "Content-Security-Policy: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
	v := get(h, name)
	if v == "" {
		return result(name, 25, 0, v, "header missing; no browser-enforced limit on script and resource origins", "Add: "+fix)
	}
	// A resource must satisfy every policy, so the strictest one decides.
	best := result(name, 25, 0.5, v, "policy sets neither default-src nor script-src", "Add default-src 'self' as a baseline: "+fix)
	for i, d := range policies(h) {
		if r := gradePolicy(name, v, fix, d); i == 0 || r.Points > best.Points {
			best = r
		}
	}
	return best
}

func gradePolicy(name, v, fix string, d map[string][]string) Result {
	def, hasDef := d["default-src"]
	script, hasScript := d["script-src"]
	scriptDir := "script-src"
	if !hasScript {
		script, hasScript, scriptDir = def, hasDef, "default-src"
	}
	if !hasScript {
		return result(name, 25, 0.5, v, "policy sets neither default-src nor script-src", "Add default-src 'self' as a baseline: "+fix)
	}
	var scriptIssues, otherIssues, fixes []string
	flag := func(dir string, srcs []string, isScript bool, into *[]string) {
		var nonceOrHash, strict bool
		for _, s := range srcs {
			l := strings.ToLower(s)
			for _, p := range []string{"'nonce-", "'sha256-", "'sha384-", "'sha512-"} {
				nonceOrHash = nonceOrHash || strings.HasPrefix(l, p)
			}
			strict = strict || (isScript && l == "'strict-dynamic'")
		}
		for _, s := range srcs {
			switch l := strings.ToLower(s); {
			case l == "'unsafe-inline'" && (nonceOrHash || strict):
				// Browsers ignore it here.
			case l == "'unsafe-inline'" || l == "'unsafe-eval'":
				*into = append(*into, dir+" allows "+s)
				fixes = append(fixes, "remove "+s+" from "+dir+" (use nonces or hashes)")
			case !strict && (l == "data:" || isWildcard(l)):
				*into = append(*into, dir+" allows any origin via "+s)
				fixes = append(fixes, "replace "+s+" in "+dir+" with explicit origins or 'self'")
			}
		}
	}
	flag(scriptDir, script, true, &scriptIssues)
	if el, ok := d["script-src-elem"]; ok {
		flag("script-src-elem", el, true, &scriptIssues)
	}
	if st, ok := d["style-src"]; ok {
		flag("style-src", st, false, &otherIssues)
	}
	if ob, ok := d["object-src"]; ok {
		flag("object-src", ob, false, &otherIssues)
	}
	switch {
	case len(scriptIssues) > 0:
		return result(name, 25, 0.5, v, strings.Join(append(scriptIssues, otherIssues...), "; "), strings.Join(fixes, "; "))
	case len(otherIssues) > 0:
		return result(name, 25, 0.75, v, strings.Join(otherIssues, "; "), strings.Join(fixes, "; "))
	}
	return result(name, 25, 1, v, "policy restricts script sources", "")
}

func checkFraming(h http.Header, _ bool) Result {
	const name = "X-Frame-Options / frame-ancestors"
	const fix = "Content-Security-Policy: frame-ancestors 'self'   (or X-Frame-Options: SAMEORIGIN)"
	wildcard := ""
	for _, d := range policies(h) {
		fa, ok := d["frame-ancestors"]
		if !ok {
			continue
		}
		val := "frame-ancestors " + strings.Join(fa, " ")
		open := false
		for _, s := range fa {
			open = open || isWildcard(s)
		}
		if !open {
			return result(name, 15, 1, val, "framing restricted by CSP frame-ancestors", "")
		}
		wildcard = val
	}
	if wildcard != "" { // browsers ignore X-Frame-Options when frame-ancestors is set
		return result(name, 15, 0, wildcard, "frame-ancestors allows any site to frame this page", "Use: "+fix)
	}
	v := get(h, "X-Frame-Options")
	if v == "" {
		return result(name, 15, 0, v, "no clickjacking protection", "Add: "+fix)
	}
	values := tokens(v)
	valid := len(values) > 0
	for _, t := range values {
		u := strings.ToUpper(t)
		valid = valid && (u == "DENY" || u == "SAMEORIGIN")
	}
	if !valid {
		return result(name, 15, 0, v, "unsupported X-Frame-Options value (ALLOW-FROM is obsolete)", "Use: "+fix)
	}
	return result(name, 15, 1, v, "framing restricted by X-Frame-Options", "")
}

func checkNosniff(h http.Header, _ bool) Result {
	const name = "X-Content-Type-Options"
	const fix = "X-Content-Type-Options: nosniff"
	v := get(h, name)
	// Fetch: only the first value decides.
	if t := tokens(v); len(t) > 0 && strings.EqualFold(t[0], "nosniff") {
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
	// The last recognised token wins; browsers skip the ones they do not know.
	toks := tokens(v)
	for i := len(toks) - 1; i >= 0; i-- {
		switch t := strings.ToLower(toks[i]); t {
		case "no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin":
			return result(name, 10, 1, v, "limits referrer leakage", "")
		case "origin", "origin-when-cross-origin", "no-referrer-when-downgrade":
			return result(name, 10, 0.5, v, t+" still leaks the origin or full URL to other sites", "Use: "+fix)
		case "unsafe-url":
			return result(name, 10, 0, v, "policy unsafe-url leaks full URLs", "Use: "+fix)
		}
	}
	return result(name, 10, 0, v, "no recognised policy; relies on the browser default", "Use: "+fix)
}

func checkPermissions(h http.Header, _ bool) Result {
	const name = "Permissions-Policy"
	const fix = "Permissions-Policy: camera=(), microphone=(), geolocation=()"
	v := get(h, name)
	if v == "" {
		return result(name, 10, 0, v, "header missing; powerful browser features are not restricted", "Add: "+fix)
	}
	if !validPolicy(v) {
		return result(name, 10, 0, v, "not valid Permissions-Policy syntax, so browsers ignore the whole header", "Use: "+fix)
	}
	if open := openFeatures(v); len(open) > 0 {
		return result(name, 10, 0.5, v, "grants "+strings.Join(open, ", ")+" to every origin", "Use: "+fix)
	}
	return result(name, 10, 1, v, "browser features restricted", "")
}

// memberRe is one member of a structured dictionary: a key, then "=value",
// parameters or nothing.
var memberRe = regexp.MustCompile(`^[a-z*][a-z0-9_.*-]*([=;].*)?$`)

// validPolicy rejects headers browsers cannot parse, such as the old
// Feature-Policy form "camera 'none'".
func validPolicy(v string) bool {
	for _, d := range strings.Split(v, ",") {
		if !memberRe.MatchString(strings.TrimSpace(d)) {
			return false
		}
	}
	return true
}

var sensitiveFeatures = map[string]bool{
	"camera": true, "microphone": true, "geolocation": true, "payment": true, "usb": true,
	"serial": true, "bluetooth": true, "hid": true, "display-capture": true, "midi": true,
}

// openFeatures lists sensitive features whose allowlist contains *.
func openFeatures(v string) []string {
	var out []string
	for _, d := range strings.Split(v, ",") {
		name, list, ok := strings.Cut(strings.TrimSpace(d), "=")
		if !ok || !sensitiveFeatures[name] {
			continue
		}
		list, _, _ = strings.Cut(list, ";") // drop parameters
		for _, t := range strings.Fields(strings.Trim(strings.TrimSpace(list), "()")) {
			if t == "*" {
				out = append(out, name)
				break
			}
		}
	}
	return out
}

func checkCOOP(h http.Header, _ bool) Result {
	const name = "Cross-Origin-Opener-Policy"
	const fix = "Cross-Origin-Opener-Policy: same-origin"
	v := raw(h, name)
	if len(h.Values(name)) > 1 {
		return result(name, 5, 0, v, "header sent more than once, so browsers ignore it", "Send it once: "+fix)
	}
	// Parameters such as report-to do not change the policy.
	token, _, _ := strings.Cut(v, ";")
	switch strings.ToLower(strings.TrimSpace(token)) {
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
	v := raw(h, name)
	if len(h.Values(name)) > 1 {
		return result(name, 5, 0, v, "header sent more than once, so browsers ignore it", "Send it once: "+fix)
	}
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
		if c.SameSite != http.SameSiteLaxMode && c.SameSite != http.SameSiteStrictMode {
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
