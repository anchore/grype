package echo

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsBuild(t *testing.T) {
	tests := []struct {
		version  string
		want     bool
		frontier bool
	}{
		{version: "v0.55.0+echo.1", want: true},
		{version: "go1.24.1+echo.10", want: true},
		{version: "go1.24.1+incompatible+echo.1", want: true},
		{version: "1.0.0+echo.1.frntr.2", want: true, frontier: true},
		{version: "1.0.0+Echo.1", want: false},
		{version: "1.0.0+echo.1.Frntr.2", want: false},
		{version: "1.0.0+echo.1.frontier.2", want: false},
		{version: "1.0.0+echo.1.frntr", want: false},
		{version: "1.0.0+echo.1.frntr.two", want: false},
		{version: "1.0.0+echo.1.frntr.2.extra", want: false},
		{version: "1.0.0+echo.1.other.2", want: false},
		{version: "1.0.0", want: false},
		{version: "1.0.0+echo", want: false},
		{version: "1.0.0+echo.1foo", want: false},
		{version: "1.0.0+echo.1+", want: false},
		{version: "1.0.0+echo.1.", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			assert.Equal(t, tt.want, IsBuild(tt.version))
			assert.Equal(t, tt.frontier, IsFrontierBuild(tt.version))
		})
	}
}

func TestEcosystem(t *testing.T) {
	assert.Equal(t, "echo-npm", Ecosystem("npm"))
	assert.Equal(t, "echo-frontier-npm", FrontierEcosystem("npm"))
}

func TestBuildNumbers(t *testing.T) {
	tests := []struct {
		version string
		want    []string
		ok      bool
	}{
		{version: "1.0.0+echo.001", want: []string{"001"}, ok: true},
		{version: "1.0.0+echo.2.frntr.03", want: []string{"2", "03"}, ok: true},
		{version: "1.0.0+echo.2.other.3"},
	}

	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			got, ok := BuildNumbers(tt.version)
			assert.Equal(t, tt.want, got)
			assert.Equal(t, tt.ok, ok)
		})
	}
}

func TestBaseVersion(t *testing.T) {
	const baseVersion = "1.2.3"

	tests := []struct {
		version string
		base    string
		ok      bool
	}{
		{version: "1.2.3+echo.1", base: baseVersion, ok: true},
		{version: "1.2.3+echo.1.frntr.2", base: baseVersion, ok: true},
		{version: "v1.2.3+incompatible+echo.1", base: "v1.2.3+incompatible", ok: true},
		{version: "1.2.3+echo.1.other.2", base: "1.2.3+echo.1.other.2", ok: false},
		{version: "1.2.3+echo.1foo", base: "1.2.3+echo.1foo", ok: false},
		{version: baseVersion, base: baseVersion, ok: false},
	}

	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			base, ok := BaseVersion(tt.version)
			assert.Equal(t, tt.base, base)
			assert.Equal(t, tt.ok, ok)
		})
	}
}
