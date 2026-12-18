//nolint:goconst // repeated versions make the comparison table easier to audit
package version

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestEchoVersion_Compare(t *testing.T) {
	const plainVersion = "1.0.0"

	tests := []struct {
		v1   string
		v2   string
		want int
	}{
		// SemVer ties broken by the +echo.N build number.
		{"3.1.9+echo.1", "3.1.9", 1},
		{"3.1.9+echo.0", "3.1.9", 1},
		{"3.1.9+echo.2", "3.1.9+echo.1", 1},
		{"3.1.9+echo.10", "3.1.9+echo.2", 1},
		{"3.1.9+echo.100000000000000000000", "3.1.9+echo.99999999999999999999", 1},
		{"3.1.9+echo.1", "3.1.9+echo.1", 0},
		// NuGet permits a fourth numeric version component.
		{"4.3.0.1+echo.2", "4.3.0.1+echo.1", 1},
		{"4.3.0.2+echo.1", "4.3.0.1+echo.99", 1},
		// Frontier metadata follows node-semver build ordering.
		{"3.1.9+echo.1.frntr.2", "3.1.9+echo.1", 1},
		{"3.1.9+echo.1.frntr.2", "3.1.9+echo.1.frntr.10", -1},
		{"3.1.9+echo.2.frntr.1", "3.1.9+echo.1.frntr.99", 1},
		// Go module versions carry the leading "v".
		{"v0.55.0+echo.1", "v0.55.0", 1},
		{"v0.55.0+echo.2", "v0.55.0+echo.1", 1},
		{"v0.55.0+echo.1", "v0.56.0", -1},
		// Go stdlib/toolchain versions use the "go" prefix.
		{"go1.24.1+echo.1", "go1.24.1", 1},
		{"go1.24.1+echo.2", "go1.24.1+echo.1", 1},
		{"go1.24.1+incompatible+echo.1", "go1.24.1+incompatible", 1},
		// base SemVer ordering is untouched
		{"3.1.10", "3.1.9+echo.99", 1},
		{"3.1.9+echo.1", "3.1.10", -1},
		{"1.0.0-rc.1", plainVersion, -1},
		// an echo build of a prerelease stays below the final release
		{"19.0.0-next.3+echo.1", "19.0.0-next.3", 1},
		{"19.0.0-next.3+echo.1", "19.0.0", -1},
		// non-echo versions behave exactly like the semantic comparator
		{"2.0.0", "1.9.9", 1},
		{plainVersion, plainVersion, 0},
		{"1.0.0+Echo.1", plainVersion, 0},
		{"1.0.0+echo.1foo", plainVersion, 0},
		{"1.0.0+echo.1.other.1", plainVersion, 0},
		{"1.0.0+build.echo.1", plainVersion, 0},
	}

	for _, tt := range tests {
		t.Run(tt.v1+" vs "+tt.v2, func(t *testing.T) {
			v1, err := newEchoVersion(tt.v1)
			require.NoError(t, err)

			got, err := v1.Compare(New(tt.v2, EchoFormat))
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestEchoConstraint_Satisfied(t *testing.T) {
	tests := []struct {
		version    string
		constraint string
		satisfied  bool
	}{
		// the NAK shape the Echo OSV strategy emits: ">= <fixed echo build>".
		// The still-vulnerable earlier build must NOT satisfy it (this is the
		// case SemVer alone cannot express: 3.1.9+echo.1 == 3.1.9+echo.2).
		{"3.1.9+echo.1", ">= 3.1.9+echo.2", false},
		{"3.1.9+echo.2", ">= 3.1.9+echo.2", true},
		{"3.1.9+echo.10", ">= 3.1.9+echo.2", true},
		{"3.1.10+echo.1", ">= 3.1.9+echo.2", true},
		{"3.1.9", ">= 3.1.9+echo.1", false},
		// NuGet four-part versions preserve both base-version and Echo-build ordering.
		{"4.3.0.1+echo.1", ">= 4.3.0.1+echo.2", false},
		{"4.3.0.1+echo.2", ">= 4.3.0.1+echo.2", true},
		{"4.3.0.2+echo.1", ">= 4.3.0.1+echo.2", true},
		// Go module versions use the same ordering with a leading "v".
		{"v0.55.0+echo.1", ">= v0.55.0+echo.2", false},
		{"v0.55.0+echo.2", ">= v0.55.0+echo.2", true},
		{"go1.24.1+echo.1", ">= go1.24.1+echo.1", true},
		{"go1.24.1", ">= go1.24.1+echo.1", false},
		// prerelease echo builds
		{"19.0.0-next.3+echo.1", ">= 19.0.0-next.3+echo.2", false},
		{"19.0.0-next.3+echo.2", ">= 19.0.0-next.3+echo.2", true},
		// metadata after echo.N is ordered, so Frontier-specific fixes do not
		// suppress an earlier non-Frontier or Frontier build.
		{"8.10.1+echo.1", ">= 8.10.1+echo.1.frntr.1", false},
		{"8.10.1+echo.1.frntr.1", ">= 8.10.1+echo.1.frntr.1", true},
		{"8.10.1+echo.1.frntr.2", ">= 8.10.1+echo.1.frntr.1", true},
		// range with an upper bound
		{"3.1.9+echo.1", ">= 3.1.9+echo.1, < 3.1.9+echo.2", true},
		{"3.1.9+echo.2", ">= 3.1.9+echo.1, < 3.1.9+echo.2", false},
	}

	for _, tt := range tests {
		t.Run(tt.version+" in "+tt.constraint, func(t *testing.T) {
			c, err := GetConstraint(tt.constraint, EchoFormat)
			require.NoError(t, err)

			satisfied, err := c.Satisfied(New(tt.version, EchoFormat))
			require.NoError(t, err)
			assert.Equal(t, tt.satisfied, satisfied)
		})
	}
}

func TestParseFormat_Echo(t *testing.T) {
	assert.Equal(t, EchoFormat, ParseFormat("echo"))
}
