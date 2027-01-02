package version

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestComposerVersion_Constraint(t *testing.T) {
	tests := []testCase{
		// Composer patch suffixes sort after the base release, not before it
		// as SemVer pre-releases would (2.3.2 < 2.3.2-p1 < 2.3.3)
		{version: "2.3.2", constraint: ">=2.3,<2.3.2-p1", satisfied: true},
		{version: "4.0.5", constraint: ">=4.0.0,<=4.0.5-p1", satisfied: true},
		{version: "2.3.2-p1", constraint: ">=2.3,<2.3.2-p1", satisfied: false},
		{version: "2.3.2-p1", constraint: "> 2.3.2", satisfied: true},
		{version: "2.3.2-p1", constraint: "< 2.3.3", satisfied: true},
		{version: "2.3.2-p1", constraint: "= 2.3.2-p1", satisfied: true},
		{version: "2.3.2-p2", constraint: "< 2.3.2-p10", satisfied: true},
		{version: "2.3.2-p10", constraint: "< 2.3.2-p2", satisfied: false},
		{version: "2.3.2-pl1", constraint: "= 2.3.2-p1", satisfied: true},
		{version: "2.3.2-patch1", constraint: "= 2.3.2-p1", satisfied: true},
		{version: "2.3-p1", constraint: "> 2.3, < 2.3.1", satisfied: true},
		// non-patch hyphenated suffixes remain pre-releases
		{version: "1.0.0-preview1", constraint: "< 1.0.0", satisfied: true},
		{version: "1.0.0-p", constraint: "< 1.0.0", satisfied: true},
		// ordinary versions and pre-releases keep semantic ordering
		{version: "1.0.0-alpha", constraint: "< 1.0.0", satisfied: true},
		{version: "1.2.3", constraint: ">= 1.0.0, < 2.0.0", satisfied: true},
		// versions or bounds that are not semver-like must not error (which
		// would drop the match); they fall back to the fuzzy comparison
		// Composer packages used before ComposerFormat existed
		{version: "2.8.RC1", constraint: ">=2.0.0,<3.2.19", satisfied: true},
		{version: "2.8.RC1", constraint: ">=3.2.19", satisfied: false},
		{version: "4.4.0_RC1", constraint: "<=6.4.0", satisfied: true},
		{version: "4.4.0_RC1", constraint: ">6.4.0", satisfied: false},
		{version: "v2024.91", constraint: "<=2024.92.x-dev", satisfied: true},
		{version: "v2024.93", constraint: "<=2024.92.x-dev", satisfied: false},
		{version: "1.x-dev", constraint: ">=1.0,<2.0", satisfied: true},
		{version: "1.x-dev", constraint: ">=2.0", satisfied: false},
		// a trailing letter is not a semver pre-release: 1.5.7c sorts
		// after 1.5.7 (as it did under fuzzy comparison), not before it
		{version: "v1.5.7", constraint: "<1.5.7c", satisfied: true},
		{version: "v1.5.7c", constraint: "<1.5.7", satisfied: false},
		{version: "v1.5.8", constraint: "<1.5.7c", satisfied: false},
	}

	for _, test := range tests {
		t.Run(test.tName(), func(t *testing.T) {
			constraint, err := GetConstraint(test.constraint, ComposerFormat)
			assert.NoError(t, err)

			test.assertVersionConstraint(t, ComposerFormat, constraint)
		})
	}
}

func TestComposerVersion_Compare_PatchSuffix(t *testing.T) {
	tests := []struct {
		name string
		a    string
		b    string
		want int
	}{
		{name: "base release sorts before -p1", a: "2.3.2", b: "2.3.2-p1", want: -1},
		{name: "-p1 sorts after base release", a: "2.3.2-p1", b: "2.3.2", want: 1},
		{name: "-p1 sorts before next patch release", a: "2.3.2-p1", b: "2.3.3", want: -1},
		{name: "-p2 sorts before -p10 numerically", a: "2.3.2-p2", b: "2.3.2-p10", want: -1},
		{name: "-pl1 equals -p1", a: "2.3.2-pl1", b: "2.3.2-p1", want: 0},
		{name: "-patch1 equals -p1", a: "2.3.2-patch1", b: "2.3.2-p1", want: 0},
		{name: "-preview1 stays semver prerelease before base", a: "1.0.0-preview1", b: "1.0.0", want: -1},
		// non-semver-like versions use the fuzzy fallback instead of erroring
		{name: "dotted RC sorts before later release", a: "2.8.RC1", b: "3.2.19", want: -1},
		{name: "dev branch sorts after its base version", a: "1.x-dev", b: "1.0", want: 1},
		{name: "trailing letter sorts after base release", a: "1.5.7c", b: "1.5.7", want: 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := New(tt.a, ComposerFormat).Compare(New(tt.b, ComposerFormat))
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}
