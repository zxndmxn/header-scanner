package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func site(t *testing.T, good bool) *httptest.Server {
	t.Helper()
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if good {
			h := w.Header()
			h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("Referrer-Policy", "no-referrer")
			h.Set("Permissions-Policy", "camera=()")
			h.Set("Cross-Origin-Opener-Policy", "same-origin")
			h.Set("Cross-Origin-Resource-Policy", "same-origin")
			// HSTS omitted: plain-HTTP test server, so this tops out at 80 (B).
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func do(args ...string) (int, string, string) {
	var o, e bytes.Buffer
	c := run(args, &o, &e)
	return c, o.String(), e.String()
}

func TestExitCodeFollowsGrade(t *testing.T) {
	bad, good := site(t, false), site(t, true)
	if c, _, _ := do(bad.URL); c != 1 {
		t.Errorf("bad site exit=%d want 1", c)
	}
	if c, out, _ := do(good.URL); c != 0 {
		t.Errorf("good site exit=%d want 0\n%s", c, out)
	}
	if c, _, _ := do("--min-grade", "A", good.URL); c != 1 {
		t.Errorf("min-grade A exit=%d want 1", c)
	}
	if c, _, _ := do("--min-grade", "F", bad.URL); c != 0 {
		t.Errorf("min-grade F exit=%d want 0", c)
	}
}

func TestErrorsExit2(t *testing.T) {
	for _, args := range [][]string{{}, {"--min-grade", "Z", "x"}, {"ftp://x.example"}, {"--nope"}} {
		if c, _, _ := do(args...); c != 2 {
			t.Errorf("%v exit=%d want 2", args, c)
		}
	}
}

func TestJSONSingleAndBatch(t *testing.T) {
	bad, good := site(t, false), site(t, true)
	_, out, _ := do("--json", good.URL)
	var one struct {
		Grade   string `json:"grade"`
		Score   int    `json:"score"`
		Results []struct {
			Name string `json:"name"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(out), &one); err != nil {
		t.Fatal(err, out)
	}
	if one.Grade != "B" || one.Score != 80 || len(one.Results) != 8 {
		t.Errorf("%+v", one)
	}

	list := filepath.Join(t.TempDir(), "urls.txt")
	os.WriteFile(list, []byte("# mine\n"+bad.URL+"\n\n"+good.URL+"\n"), 0o600)
	c, out, _ := do("--json", "--file", list)
	var batch struct {
		Reports []struct{ Grade string } `json:"reports"`
	}
	if err := json.Unmarshal([]byte(out), &batch); err != nil {
		t.Fatal(err, out)
	}
	if len(batch.Reports) != 2 || batch.Reports[0].Grade != "F" || c != 1 {
		t.Errorf("exit=%d %+v", c, batch)
	}
}

func TestTextShowsFix(t *testing.T) {
	_, out, _ := do(site(t, false).URL)
	for _, want := range []string{"Grade F", "fix: Add: Content-Security-Policy", "fix: Add: X-Content-Type-Options: nosniff"} {
		if !bytes.Contains([]byte(out), []byte(want)) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
}

func TestFollowFlag(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/a", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/b", http.StatusFound) })
	mux.HandleFunc("/b", func(w http.ResponseWriter, r *http.Request) {})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	_, out, _ := do("--json", srv.URL+"/a")
	_, out2, _ := do("--json", "--follow=false", srv.URL+"/a")
	var a, b struct {
		Status   int    `json:"status"`
		FinalURL string `json:"final_url"`
	}
	json.Unmarshal([]byte(out), &a)
	json.Unmarshal([]byte(out2), &b)
	if a.Status != 200 || a.FinalURL != srv.URL+"/b" || b.Status != 302 || b.FinalURL != srv.URL+"/a" {
		t.Errorf("followed=%+v first=%+v", a, b)
	}
}
