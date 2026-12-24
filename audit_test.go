package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
)

// raw serves fixed header bytes, including ones net/http would not send.
func headerServer(t *testing.T, h map[string]string) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, v := range h {
			w.Header()[k] = []string{v}
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func dirty(s string) bool {
	for _, r := range s {
		if (unicode.IsControl(r) && r != '\n') || unicode.Is(unicode.Cf, r) || r == unicode.ReplacementChar {
			return true
		}
	}
	return false
}

// Item 6.
func TestPrintedStringsAreClean(t *testing.T) {
	evil := "nginx/1.2 \u009b2J\u202e\x7f" + strings.Repeat("A", 5000)
	s := headerServer(t, map[string]string{"Server": evil, "Set-Cookie": "a\u009b=1"})
	dir := t.TempDir()
	list := filepath.Join(dir, "l.txt")
	os.WriteFile(list, []byte(s.URL+"\nbad\x1b[2J\u009b://x\n"), 0o600)
	old := filepath.Join(dir, "old.json")
	os.WriteFile(old, []byte(`{"url":"https://\u001b[2Jx\u009b","grade":"\u001b]0;A","score":1,"results":[]}`), 0o600)

	for _, args := range [][]string{
		{"--file", list}, {"--json", "--file", list}, {"--summary", "--file", list},
		{"--compare", old, s.URL}, {"--compare", old, "--json", s.URL},
	} {
		_, out, errOut := do(args...)
		if dirty(out) || dirty(errOut) {
			t.Errorf("%v leaks control characters:\n%q\n%q", args[0], out, errOut)
		}
		if strings.Contains(out, strings.Repeat("A", 1000)) {
			t.Errorf("%v: long server value not truncated", args[0])
		}
	}
}

func TestPasswordsAreRedacted(t *testing.T) {
	s := headerServer(t, nil)
	u := strings.Replace(s.URL, "://", "://bob:hunter2@", 1)
	bare := strings.TrimPrefix(u, "http://")
	for _, args := range [][]string{
		{u}, {"--json", u}, {"--summary", u}, {"--summary", "--json", u},
		{"http://bob:hunter2@127.0.0.1:1/"}, {"--json", "http://bob:hunter2@127.0.0.1:1/"},
		{"ftp://bob:hunter2@x.example"}, {"http://bob:hunter2@[::1"}, {bare},
	} {
		_, out, errOut := do(args...)
		if strings.Contains(out+errOut, "hunter2") {
			t.Errorf("%v prints the password:\n%s%s", args, out, errOut)
		}
	}
}

// Item 8.
func TestUserAgentUsesVersion(t *testing.T) {
	old := version
	version = "v9.8.7"
	defer func() { version = old }()
	var ua string
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { ua = r.UserAgent() }))
	defer s.Close()
	do(s.URL)
	if !strings.HasPrefix(ua, "header-scanner/v9.8.7 ") {
		t.Errorf("user agent %q", ua)
	}
}

// Item 9.
func TestLongLineIsReportedAndSkipped(t *testing.T) {
	s := headerServer(t, nil)
	list := filepath.Join(t.TempDir(), "l.txt")
	os.WriteFile(list, []byte(s.URL+"\n"+strings.Repeat("a", 200_000)+"\n"+s.URL+"/two\n"), 0o600)
	c, out, errOut := do("--file", list)
	if c != 2 || !strings.Contains(errOut, "line 2") || !strings.Contains(out, s.URL+"/two") {
		t.Errorf("exit=%d err=%.200q", c, errOut)
	}
	_, js, _ := do("--json", "--file", list)
	var v struct {
		Reports []any     `json:"reports"`
		Errors  []failure `json:"errors"`
	}
	if err := json.Unmarshal([]byte(js), &v); err != nil || len(v.Reports) != 2 || len(v.Errors) != 1 {
		t.Errorf("%v %.300s", err, js)
	}
}

func TestFlagsAfterURLAndNegativeTimeout(t *testing.T) {
	s := headerServer(t, nil)
	for _, args := range [][]string{{s.URL, "--json"}, {s.URL, "-summary"}, {"--timeout", "-1s", s.URL}} {
		c, out, errOut := do(args...)
		if c != 2 || out != "" || errOut == "" {
			t.Errorf("%v: exit=%d out=%.80q err=%q", args[1:], c, out, errOut)
		}
	}
}

func TestByteOrderMarkInURLFile(t *testing.T) {
	const bom = "\ufeff"
	cases := map[string][]string{
		bom + "https://a.example\r\nhttps://b.example\r\n": {"https://a.example", "https://b.example"},
		bom + "# comment\nhttps://a.example\n":             {"https://a.example"},
		bom:                                                nil,
		"":                                                 nil,
		"x":                                                {"x"},
	}
	for in, want := range cases {
		p := filepath.Join(t.TempDir(), "urls.txt")
		if err := os.WriteFile(p, []byte(in), 0o600); err != nil {
			t.Fatal(err)
		}
		got, skipped, err := readURLs(p)
		if err != nil || len(skipped) != 0 || strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%q: got %q skipped %v err %v, want %q", in, got, skipped, err, want)
		}
	}
}
