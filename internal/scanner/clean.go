package scanner

import (
	"net/url"
	"regexp"
	"strings"
	"unicode"
)

// Length limits for untrusted strings, in characters.
const (
	maxURL   = 2048
	maxValue = 1000
	maxShown = 200 // terminal text
	maxText  = 500
)

// Clean makes an untrusted string safe to print: control characters (C0, DEL
// and C1), format characters such as bidi overrides, line separators and bad
// UTF-8 become "?", and anything past max characters is cut.
func Clean(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if r == unicode.ReplacementChar || unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) {
			return '?'
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	if r := []rune(s); len(r) > max {
		return string(r[:max-1]) + "…"
	}
	return s
}

// RedactURL hides the password in a URL, with or without a scheme. A string
// that cannot be parsed loses everything before its last "@".
func RedactURL(raw string) string {
	if !strings.Contains(raw, "@") {
		return Clean(raw, maxURL)
	}
	full, added := raw, false
	if !schemeRe.MatchString(strings.TrimSpace(full)) {
		full, added = "https://"+full, true
	}
	u, err := url.Parse(strings.TrimSpace(full))
	if err != nil {
		scheme, rest, _ := strings.Cut(full, "://")
		out := scheme + "://xxxxx@" + rest[strings.LastIndex(rest, "@")+1:]
		if added {
			out = strings.TrimPrefix(out, "https://")
		}
		return Clean(out, maxURL)
	}
	if _, has := u.User.Password(); !has {
		return Clean(raw, maxURL)
	}
	out := u.Redacted()
	if added {
		out = strings.TrimPrefix(out, "https://")
	}
	return Clean(out, maxURL)
}

var userinfoRe = regexp.MustCompile(`://[^/\s"]*:[^/\s"]*@`)

// CleanError prepares an error message, which may quote server data, for printing.
func CleanError(msg string) string {
	return Clean(userinfoRe.ReplaceAllString(msg, "://xxxxx@"), maxText)
}

// sanitize cleans every string in a report that came from outside.
func (r *Report) sanitize() {
	r.URL = RedactURL(r.URL)
	r.FinalURL = RedactURL(r.FinalURL)
	r.Grade = Clean(r.Grade, 8)
	for i := range r.Results {
		c := &r.Results[i]
		c.Name = Clean(c.Name, maxValue)
		c.Status = Status(Clean(string(c.Status), 8))
		c.Value = Clean(c.Value, maxValue)
		c.Why = Clean(c.Why, maxText)
		c.Fix = Clean(c.Fix, maxText)
	}
}
