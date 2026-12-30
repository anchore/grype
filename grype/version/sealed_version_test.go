package version

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseSealed(t *testing.T) {
	tests := []struct {
		raw  string
		want sealedVersion
		ok   bool
	}{
		{"2.7.4+sp1", sealedVersion{upstream: "2.7.4", patch: 1}, true},
		{"2.7.4-sp10", sealedVersion{upstream: "2.7.4", patch: 10}, true},
		{"2.7.4-sp2p1", sealedVersion{upstream: "2.7.4", patch: 2, private: 1}, true},
		{"2.7.4.0.1.sp3", sealedVersion{upstream: "2.7.4.0.1", patch: 3}, true},
		{"v26.1.0-sp1+incompatible", sealedVersion{upstream: "v26.1.0+incompatible", patch: 1}, true},
		{"v0.0.0-20210224082022-3d97a244fca7-sp2", sealedVersion{upstream: "v0.0.0-20210224082022-3d97a244fca7", patch: 2}, true},
		{"2.7.4", sealedVersion{}, false},
		{"2.7.4-spec1", sealedVersion{}, false},
		{"sp1", sealedVersion{}, false},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			got, ok := parseSealed(tt.raw)
			assert.Equal(t, tt.ok, ok)
			assert.Equal(t, tt.want, got)
		})
	}
}

// TestSealedVersionConstraints evaluates constraints as matching does: the package's version in the format of
// its package type (unknown for npm, NuGet and Packagist packages) against a record's range in the record's
// format. Two sealed builds of one upstream version compare by sealed patch, numerically; any other pair
// compares as the format does.
func TestSealedVersionConstraints(t *testing.T) {
	tests := []struct {
		name          string
		packageFormat Format
		rangeFormat   string
		constraint    string
		version       string
		want          bool
	}{
		// a patch of two digits sorts above one of one digit, unlike as a string
		{"pypi sp10 above sp2", PythonFormat, "python", ">=4.2.8+sp0,<4.2.8+sp2", "4.2.8+sp10", false},
		{"npm sp10 above sp2", UnknownFormat, "semver", ">=1.12.4-sp0,<1.12.4-sp2", "1.12.4-sp10", false},
		{"npm sp10 above a private sp2p2", UnknownFormat, "semver", ">=1.12.4-sp2p2,<1.12.4-sq", "1.12.4-sp10", true},
		{"go sp10 above sp2", GolangFormat, "go", ">=0.26.0-sp0,<0.26.0-sp2", "v0.26.0-sp10", false},
		{"nuget sp10 above sp2", UnknownFormat, "semver", ">=2.0.0-sp0,<2.0.0-sp2", "2.0.0-sp10", false},
		{"maven sp10 above sp2", MavenFormat, "maven", ">=1.1+sp0,<1.1+sp2", "1.1+sp10", false},
		{"gem sp10 above sp2", GemFormat, "gem", ">=2.0.7.0.1.sp0,<2.0.7.0.1.sp2", "2.0.7.0.1.sp10", false},

		// a sealed patch semver would ignore as build metadata
		{"packagist before the fix", UnknownFormat, "semver", ">=3.0.23+sp0,<3.0.23+sp2", "3.0.23+sp1", true},
		{"packagist at the fix", UnknownFormat, "semver", ">=3.0.23+sp0,<3.0.23+sp2", "3.0.23+sp2", false},
		{"packagist upstream", UnknownFormat, "semver", ">=3.0.23+sp0,<3.0.23+sp2", "3.0.23", false},

		// private patches sort between public ones
		{"a private patch above its public patch", PythonFormat, "python", ">=2.8+sp0,<2.8+sp2", "2.8+sp2p1", false},
		{"a private patch below the next public patch", PythonFormat, "python", ">=2.8+sp0,<2.8+sp3", "2.8+sp2p1", true},

		// pseudo-versions, which are prereleases themselves
		{"go pseudo-version sp10", GolangFormat, "go",
			">=0.0.0-20210224082022-3d97a244fca7-sp0,<0.0.0-20210224082022-3d97a244fca7-sp2",
			"v0.0.0-20210224082022-3d97a244fca7-sp10", false},
		{"incompatible go", GolangFormat, "go", ">=26.1.0-sp1+incompatible,<26.1.0-sp3+incompatible", "v26.1.0-sp2+incompatible", true},

		// another pair compares as the format does
		{"a sealed build against another upstream version", UnknownFormat, "semver", "<3.5.0", "1.12.4-sp10", true},
		{"a sealed build against its upstream version", UnknownFormat, "semver", "<1.12.4", "1.12.4-sp10", true},
		{"sealed builds of other upstream versions", PythonFormat, "python", ">=2.8+sp0,<2.8+sp2", "2.9+sp1", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := GetConstraint(tt.constraint, ParseFormat(tt.rangeFormat))
			require.NoError(t, err)
			got, err := c.Satisfied(New(tt.version, tt.packageFormat))
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestSealedVersionIs(t *testing.T) {
	is, err := New("1.12.4-sp10", UnknownFormat).Is(GT, New("1.12.4-sp2", SemanticFormat))
	require.NoError(t, err)
	assert.True(t, is)
}
