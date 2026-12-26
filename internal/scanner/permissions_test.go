package scanner

import (
	"net/http"
	"testing"
)

func TestPermissionsPolicyAllowlists(t *testing.T) {
	tests := []struct {
		name   string
		fields []string
		points float64
	}{
		{"unterminated list", []string{"camera=("}, 0},
		{"trailing list separator", []string{"camera=(),"}, 0},
		{"extra close", []string{"camera=(self))"}, 0},
		{"unterminated string", []string{"camera=(\"https://example.org)"}, 0},
		{"empty list", []string{"camera=()"}, 10},
		{"origin and parameter", []string{"camera=(self \"https://example.org\");report-to=default"}, 10},
		{"quoted parameter with comma", []string{"camera=();other=\"first, second\""}, 10},
		{"bare wildcard", []string{"camera=*"}, 5},
		{"wildcard on a second field line", []string{"camera=()", "microphone=(self *)"}, 5},
		{"invalid second field line", []string{"camera=()", "microphone=("}, 0},
		{"bare boolean", []string{"camera"}, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := http.Header{"Permissions-Policy": tt.fields}
			got := checkPermissions(h, true)
			if got.Points != tt.points {
				t.Errorf("scored %g, want %g (%s)", got.Points, tt.points, got.Why)
			}
		})
	}
}
