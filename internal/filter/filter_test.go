package filter

import (
	"testing"

	"github.com/premisan/wiremora/internal/dissect"
)

func TestTimeRangeFilter(t *testing.T) {
	expr, err := Compile("time >= 1.5 && time < 3.0")
	if err != nil {
		t.Fatalf("Compile failed: %v", err)
	}

	cases := []struct {
		relSec float64
		want   bool
	}{
		{0.0, false},
		{1.499, false},
		{1.5, true},
		{2.25, true},
		{2.9999, true},
		{3.0, false},
		{4.2, false},
	}
	for _, tc := range cases {
		p := &dissect.Packet{RelTimeSec: tc.relSec}
		if got := expr.Match(p, Context{}); got != tc.want {
			t.Errorf("RelTimeSec=%v: got %v, want %v", tc.relSec, got, tc.want)
		}
	}

	exprAlias, err := Compile("frame.time_relative >= 1.5s && reltime <= 3s")
	if err != nil {
		t.Fatalf("Compile alias failed: %v", err)
	}
	if !exprAlias.Match(&dissect.Packet{RelTimeSec: 3.0}, Context{}) {
		t.Errorf("expected inclusive upper bound to match 3.0s")
	}
	if exprAlias.Match(&dissect.Packet{RelTimeSec: 3.1}, Context{}) {
		t.Errorf("expected 3.1s not to match <= 3s")
	}
}
