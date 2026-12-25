package version

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestNugetVersion_Constraint(t *testing.T) {
	tests := []testCase{
		// pre-release labels are compared case-insensitively, unlike semver
		// (https://github.com/anchore/grype/issues/4072)
		{version: "2.0.0-RC2", constraint: "< 2.0.0-rc1", satisfied: false},
		{version: "2.0.0-beta1", constraint: "< 2.0.0-RC1", satisfied: true},
		{version: "1.0.0-alpha", constraint: "= 1.0.0-Alpha", satisfied: true},
		{version: "1.0.0-ALPHA", constraint: "< 1.0.0-beta", satisfied: true},
		{version: "2.0.0-RC1", constraint: "< 2.0.0-rc2", satisfied: true},
		{version: "2.0.0-rc2", constraint: "> 2.0.0-RC1", satisfied: true},
		// ordinary ordering still applies
		{version: "1.0.0-rc.1", constraint: "< 1.0.0", satisfied: true},
		{version: "1.0.0", constraint: "> 1.0.0-RC1", satisfied: true},
		{version: "2.3.1", constraint: "= 2.3.1", satisfied: true},
		{version: "0.9.9", constraint: "< 1.0.0", satisfied: true},
	}

	for _, test := range tests {
		t.Run(test.tName(), func(t *testing.T) {
			constraint, err := GetConstraint(test.constraint, NugetFormat)
			assert.NoError(t, err)

			test.assertVersionConstraint(t, NugetFormat, constraint)
		})
	}
}

func TestNugetVersion_ParseFormat(t *testing.T) {
	assert.Equal(t, NugetFormat, ParseFormat("nuget"))
	// the semantic format shared with other ecosystems stays case-sensitive
	assert.Equal(t, SemanticFormat, ParseFormat("npm"))
}
