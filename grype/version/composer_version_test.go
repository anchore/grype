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
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := New(tt.a, ComposerFormat).Compare(New(tt.b, ComposerFormat))
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}
