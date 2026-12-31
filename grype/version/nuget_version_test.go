package version

import (
	"testing"
)

func TestNugetVersion_Compare(t *testing.T) {
	tests := []struct {
		v1       string
		v2       string
		expected int
	}{
		{v1: "1.0.0-alpha", v2: "1.0.0-ALPHA", expected: 0},
		{v1: "1.0.0-RC", v2: "1.0.0-rc", expected: 0},
		{v1: "1.0.0-Beta.1", v2: "1.0.0-beta.1", expected: 0},
		{v1: "1.0.0-alpha", v2: "1.0.0-Beta", expected: -1},
		{v1: "1.0.0-Beta", v2: "1.0.0-rc", expected: -1},
		{v1: "1.0.0-RC", v2: "1.0.0-beta", expected: 1},
		{v1: "1.0.0-RC", v2: "1.0.0", expected: -1},
		{v1: "1.0.0", v2: "1.0.0-RC", expected: 1},
		{v1: "1.2.3", v2: "1.2.3", expected: 0},
		{v1: "1.2.3", v2: "1.2.4", expected: -1},
	}

	for _, test := range tests {
		t.Run(test.v1+"_vs_"+test.v2, func(t *testing.T) {
			v1 := New(test.v1, NugetFormat)
			v2 := New(test.v2, NugetFormat)

			actual, err := v1.Compare(v2)
			if err != nil {
				t.Fatalf("unexpected error comparing %s and %s: %v", test.v1, test.v2, err)
			}
			if actual != test.expected {
				t.Errorf("expected %d when comparing %s and %s, got %d", test.expected, test.v1, test.v2, actual)
			}
		})
	}
}
