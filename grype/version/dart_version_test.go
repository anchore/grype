package version

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestDartVersion_Compare checks the full pub_semver ordering: pre-releases sort before releases,
// build metadata sorts after no build metadata (unlike SemVer 2.0), and identifiers are compared
// numerically / lexicographically per pub_semver's rules.
func TestDartVersion_Compare(t *testing.T) {
	ordered := []string{
		"0.3.4",
		"0.3.5-0",
		"0.3.5-alpha",
		"0.3.5-alpha.1",
		"0.3.5-alpha.beta",
		"0.3.5-beta",
		"0.3.5-beta.2",
		"0.3.5-beta.11",
		"0.3.5-rc.1",
		"0.3.5",
		"0.3.5+1",
		"0.3.5+1.2",
		"0.3.5+2",
		"0.3.6",
	}

	for i, a := range ordered {
		for j, b := range ordered {
			got, err := New(a, DartFormat).Compare(New(b, DartFormat))
			require.NoError(t, err)

			want := 0
			if i < j {
				want = -1
			} else if i > j {
				want = 1
			}
			assert.Equal(t, want, got, "%s vs %s", a, b)
		}
	}
}

func TestDartVersion_Constraint(t *testing.T) {
	tests := []testCase{
		// GHSA-vm9r-h74p-hg97: <=0.3.5 must not match the fixed version 0.3.5+1, and 0.3.5 must
		// satisfy <0.3.5+1.
		{version: "0.3.5+1", constraint: "<=0.3.5", satisfied: false},
		{version: "0.3.5", constraint: "<0.3.5+1", satisfied: true},
		{version: "0.3.4", constraint: "<=0.3.5", satisfied: true},
		{version: "0.3.6", constraint: "<=0.3.5", satisfied: false},
		{version: "0.3.5+1", constraint: ">0.3.5", satisfied: true},
		{version: "0.3.5+1", constraint: "<=0.3.5+1", satisfied: true},
		{version: "0.3.5", constraint: "=0.3.5+1", satisfied: false},
		{version: "0.3.5+1", constraint: "=0.3.5+1", satisfied: true},
		{version: "1.0.0-beta.2", constraint: "<1.0.0-beta.11", satisfied: true},
		{version: "1.0.0-beta.11", constraint: "<1.0.0", satisfied: true},
		{version: "1.0.0", constraint: "<1.0.0+1", satisfied: true},
		{version: "1.0.0+1", constraint: "<1.0.0+2", satisfied: true},
		{version: "0.3.5", constraint: "", satisfied: true},
		{version: "0.3.5", constraint: ">0.3.0, <0.3.6 || =1.0.0", satisfied: true},
		{version: "0.3.5+1", constraint: ">0.3.0, <0.3.6 || =1.0.0", satisfied: true},
	}

	for _, test := range tests {
		t.Run(test.tName(), func(t *testing.T) {
			constraint, err := GetConstraint(test.constraint, DartFormat)
			require.NoError(t, err)
			test.assertVersionConstraint(t, DartFormat, constraint)
		})
	}
}

func TestDartVersion_Compare_Nil(t *testing.T) {
	_, err := New("0.3.5", DartFormat).Compare(nil)
	require.ErrorIs(t, err, ErrNoVersionProvided)
}

func TestDartVersion_Invalid(t *testing.T) {
	for _, raw := range []string{"", "0.3", "v0.3.5", "0.3.5-", "0.3.5+", "0.3.5-alpha..1"} {
		_, err := newDartVersion(raw)
		require.Error(t, err, "expected %q to be rejected", raw)
	}
}

// TestDartVersion_SemverFallback verifies that versions or ranges that pub_semver rejects keep
// the previous SemVer behavior instead of making the comparison fail and losing matches.
func TestDartVersion_SemverFallback(t *testing.T) {
	got, err := New("0.3", DartFormat).Compare(New("0.3.5", DartFormat))
	require.NoError(t, err)
	assert.Equal(t, -1, got)

	got, err = New("0.3.5", DartFormat).Compare(New("0.3", DartFormat))
	require.NoError(t, err)
	assert.Equal(t, 1, got)

	got, err = New("v0.3.5", DartFormat).Compare(New("0.3.5", DartFormat))
	require.NoError(t, err)
	assert.Equal(t, 0, got)

	constraint, err := GetConstraint("<=0.3.5", DartFormat)
	require.NoError(t, err)
	satisfied, err := constraint.Satisfied(New("0.3", DartFormat))
	require.NoError(t, err)
	assert.True(t, satisfied)

	_, err = New("not-a-version", DartFormat).Compare(New("0.3.5", DartFormat))
	require.Error(t, err)
}
