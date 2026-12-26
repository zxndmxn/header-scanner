package main

import (
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/zxndmxn/header-scanner/internal/scanner"
)

func TestSchemeInQueryIsNotAScheme(t *testing.T) {
	got, err := scanner.Normalize("127.0.0.1:8080/x?next=http://y")
	if err != nil || got != "https://127.0.0.1:8080/x?next=http://y" {
		t.Fatalf("Normalize = %q, %v", got, err)
	}
	if r := scanner.RedactURL("u:hunter2@host/?n=http://y"); strings.Contains(r, "hunter2") {
		t.Fatalf("password shown: %q", r)
	}
}

func TestHeaderSyntax(t *testing.T) {
	points := func(name, value string) float64 {
		h := http.Header{}
		h.Set(name, value)
		_, _, rs := scanner.Evaluate(h, true)
		for _, r := range rs {
			if r.Name == name {
				return r.Points
			}
		}
		t.Fatalf("no result for %s", name)
		return 0
	}
	if p := points("Cross-Origin-Opener-Policy", `same-origin; report-to="x"`); p != 5 {
		t.Errorf("COOP with report-to scored %g", p)
	}
	for value, want := range map[string]float64{
		"camera 'none'": 0, "camera=()": 10, "camera=(), geolocation=(self)": 10, "camera=*": 5,
	} {
		if p := points("Permissions-Policy", value); p != want {
			t.Errorf("Permissions-Policy %q scored %g, want %g", value, p, want)
		}
	}
}

type full struct{}

func (full) Write([]byte) (int, error) { return 0, errors.New("no space left") }

func TestLostOutputExits2(t *testing.T) {
	s := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer s.Close()
	var errs bytes.Buffer
	out := &checkedWriter{w: full{}}
	code := run([]string{"--json", "--min-grade", "F", s.URL}, out, &errs)
	if got := out.exit(code, &errs); got != 2 {
		t.Fatalf("exit %d, want 2", got)
	}
}
