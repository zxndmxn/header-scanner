package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestSummaryWorstFirst(t *testing.T) {
	bad, good := site(t, false), site(t, true)
	// listed best first on purpose
	c, out, _ := do("--summary", good.URL, bad.URL)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 2 || c != 1 {
		t.Fatalf("exit=%d\n%s", c, out)
	}
	if !strings.HasPrefix(lines[0], "F") || !strings.Contains(lines[0], bad.URL) || !strings.HasSuffix(lines[0], "Content-Security-Policy (-25)") {
		t.Errorf("worst line wrong: %q", lines[0])
	}
	if !strings.HasPrefix(lines[1], "B") || !strings.HasSuffix(lines[1], "Strict-Transport-Security (-20)") {
		t.Errorf("good line wrong: %q", lines[1])
	}
	if strings.Contains(out, "why:") {
		t.Error("summary must not print detail")
	}
}

func TestSummaryJSONAndErrors(t *testing.T) {
	bad, good := site(t, false), site(t, true)
	c, out, _ := do("--summary", "--json", good.URL, bad.URL, "ftp://x.example")
	var v struct {
		Summary []struct {
			URL   string `json:"url"`
			Score int    `json:"score"`
			Worst string `json:"worst_failure"`
		} `json:"summary"`
		Errors []failure `json:"errors"`
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatal(err, out)
	}
	if c != 2 || len(v.Summary) != 2 || v.Summary[0].URL != bad.URL || v.Summary[0].Score != 0 || len(v.Errors) != 1 {
		t.Errorf("exit=%d %+v", c, v)
	}
}

func TestCompareImprovedAndWorse(t *testing.T) {
	var strong atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		if strong.Load() {
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
		} else {
			h.Set("Referrer-Policy", "no-referrer")
		}
	}))
	defer srv.Close()

	_, saved, _ := do("--json", srv.URL)
	path := filepath.Join(t.TempDir(), "old.json")
	os.WriteFile(path, []byte(saved), 0o600)

	strong.Store(true)
	_, out, _ := do("--compare", path, srv.URL)
	for _, want := range []string{
		"improved Content-Security-Policy            0 -> 25",
		"improved X-Frame-Options / frame-ancestors  0 -> 15",
		"improved X-Content-Type-Options             0 -> 10",
		"worse    Referrer-Policy                    10 -> 0",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if !strings.Contains(out, "F (10) -> F (50)") && !strings.Contains(out, "F (10) -> D (50)") {
		t.Errorf("score line missing:\n%s", out)
	}

	// Unchanged run.
	strong.Store(false)
	_, out, _ = do("--compare", path, srv.URL)
	if !strings.Contains(out, "unchanged: F (10/100)") {
		t.Errorf("want unchanged:\n%s", out)
	}
}

func TestCompareBatchNewAndDropped(t *testing.T) {
	a, b, c := site(t, false), site(t, true), site(t, false)
	_, saved, _ := do("--json", a.URL, b.URL)
	path := filepath.Join(t.TempDir(), "old.json")
	os.WriteFile(path, []byte(saved), 0o600)

	_, out, _ := do("--compare", path, a.URL, c.URL)
	if !strings.Contains(out, c.URL+"\n  new, not in the old run") || !strings.Contains(out, b.URL+"\n  in the old run, not scanned now") {
		t.Errorf("\n%s", out)
	}

	_, js, _ := do("--compare", path, "--json", a.URL)
	var v struct {
		Compare      []struct{ Status string } `json:"compare"`
		NotRescanned []string                  `json:"not_rescanned"`
	}
	if err := json.Unmarshal([]byte(js), &v); err != nil || len(v.Compare) != 1 || v.Compare[0].Status != "unchanged" || len(v.NotRescanned) != 1 {
		t.Errorf("%v %+v\n%s", err, v, js)
	}
}

func TestCompareRejectsBadInput(t *testing.T) {
	dir := t.TempDir()
	junk := filepath.Join(dir, "junk.json")
	os.WriteFile(junk, []byte(`{"hello":1}`), 0o600)
	notjson := filepath.Join(dir, "x.json")
	os.WriteFile(notjson, []byte("nope"), 0o600)
	s := site(t, false)
	for _, args := range [][]string{
		{"--compare", junk, s.URL}, {"--compare", notjson, s.URL},
		{"--compare", filepath.Join(dir, "missing.json"), s.URL},
		{"--compare", junk, "--summary", s.URL},
	} {
		if c, _, _ := do(args...); c != 2 {
			t.Errorf("%v exit=%d want 2", args, c)
		}
	}
}

func TestCompletionBash(t *testing.T) {
	c, out, _ := do("--completion", "bash")
	if c != 0 {
		t.Fatalf("exit=%d", c)
	}
	for _, f := range []string{"--json", "--file", "--summary", "--compare", "--follow", "--no-color", "--min-grade", "--timeout", "--completion", "--version"} {
		if !strings.Contains(out, f) {
			t.Errorf("completion lacks %s", f)
		}
	}
	if c, _, _ := do("--completion", "zsh"); c != 2 {
		t.Errorf("zsh exit=%d want 2", c)
	}
	if _, err := exec.LookPath("bash"); err != nil {
		t.Skip("no bash")
	}
	script := filepath.Join(t.TempDir(), "c.bash")
	os.WriteFile(script, []byte(out), 0o600)
	probe := `source "` + script + `"; COMP_WORDS=(header-scanner --su); COMP_CWORD=1; _header_scanner; echo "${COMPREPLY[*]}"
COMP_WORDS=(header-scanner --min-grade ""); COMP_CWORD=2; _header_scanner; echo "${COMPREPLY[*]}"`
	var buf bytes.Buffer
	cmd := exec.Command("bash", "-c", probe)
	cmd.Stdout = &buf
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if got := buf.String(); got != "--summary\nA B C D F\n" {
		t.Errorf("completion probe: %q", got)
	}
}
