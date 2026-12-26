package version

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestGenericConstraint_String(t *testing.T) {
	tests := []struct {
		name       string
		constraint string
		format     Format
		expected   string
	}{
		{
			name:       "empty constraint",
			constraint: "",
			format:     SemanticFormat,
			expected:   "none (semantic)",
		},
		{
			name:       "simple constraint",
			constraint: "> 1.0.0",
			format:     SemanticFormat,
			expected:   "> 1.0.0 (semantic)",
		},
		{
			name:       "complex constraint",
			constraint: ">= 1.0.0, < 2.0.0",
			format:     MavenFormat,
			expected:   ">= 1.0.0, < 2.0.0 (maven)",
		},
		{
			name:       "jvm format name",
			constraint: "< 11",
			format:     JVMFormat,
			expected:   "< 11 (jvm)",
		},
		{
			name:       "go format name",
			constraint: "> v1.2.3",
			format:     GolangFormat,
			expected:   "> v1.2.3 (go)",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			constraint, err := newGenericConstraint(test.format, test.constraint)
			require.NoError(t, err)

			result := constraint.String()
			assert.Equal(t, test.expected, result)
		})
	}
}

func TestGenericConstraint_Satisfied_EmptyConstraint(t *testing.T) {
	constraint, err := newGenericConstraint(SemanticFormat, "")
	require.NoError(t, err)

	tests := []struct {
		name    string
		version *Version
	}{
		{
			name:    "with valid version",
			version: New("1.2.3", SemanticFormat),
		},
		{
			name:    "with nil version",
			version: nil,
		},
		{
			name:    "with different format version",
			version: New("1.2.3-r1", ApkFormat),
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			satisfied, err := constraint.Satisfied(test.version)
			assert.NoError(t, err)
			assert.True(t, satisfied, "empty constraint should always be satisfied")
		})
	}
}

func TestGenericConstraint_Satisfied_WithConstraint(t *testing.T) {
	tests := []struct {
		name        string
		constraint  string
		version     string
		satisfied   bool
		shouldError bool
	}{
		{
			name:       "simple greater than - satisfied",
			constraint: "> 1.0.0",
			version:    "1.2.3",
			satisfied:  true,
		},
		{
			name:       "simple greater than - not satisfied",
			constraint: "> 2.0.0",
			version:    "1.2.3",
			satisfied:  false,
		},
		{
			name:       "complex constraint - satisfied",
			constraint: ">= 1.0.0, < 2.0.0",
			version:    "1.5.0",
			satisfied:  true,
		},
		{
			name:       "complex constraint - not satisfied",
			constraint: ">= 1.0.0, < 2.0.0",
			version:    "2.5.0",
			satisfied:  false,
		},
		{
			name:       "equality constraint - satisfied",
			constraint: "= 1.2.3",
			version:    "1.2.3",
			satisfied:  true,
		},
		{
			name:       "equality constraint - not satisfied",
			constraint: "= 1.2.3",
			version:    "1.2.4",
			satisfied:  false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			constraint, err := newGenericConstraint(SemanticFormat, test.constraint)
			require.NoError(t, err)

			version := New(test.version, SemanticFormat)

			satisfied, err := constraint.Satisfied(version)
			if test.shouldError {
				require.Error(t, err)
			} else {
				assert.NoError(t, err)
				assert.Equal(t, test.satisfied, satisfied)
			}
		})
	}
}

func TestGenericConstraint_Invalid(t *testing.T) {
	tests := []struct {
		name       string
		constraint string
		gen        func(unit rangeUnit) (Comparator, error)
	}{
		{
			name:       "invalid operator",
			constraint: "~~ 1.0.0",
		},
		{
			name:       "malformed constraint",
			constraint: "> 1.0.0 < 2.0.0", // missing comma
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			_, err := newGenericConstraint(SemanticFormat, test.constraint)
			require.Error(t, err)
		})
	}
}

func TestGenericConstraint_Satisfied_UnknownFormatComparison(t *testing.T) {
	tests := []struct {
		name           string
		constraintFmt  Format
		constraint     string
		versionStr     string
		versionFmt     Format
		expectedResult bool
		wantErr        require.ErrorAssertionFunc
	}{
		{
			name:           "semantic constraint with unknown format version - satisfied",
			constraintFmt:  SemanticFormat,
			constraint:     "> 1.0.0",
			versionStr:     "1.2.3",
			versionFmt:     UnknownFormat,
			expectedResult: true,
		},
		{
			name:           "semantic constraint with unknown format version - not satisfied",
			constraintFmt:  SemanticFormat,
			constraint:     "> 2.0.0",
			versionStr:     "1.2.3",
			versionFmt:     UnknownFormat,
			expectedResult: false,
		},
		{
			name:           "maven constraint with unknown format version - satisfied",
			constraintFmt:  MavenFormat,
			constraint:     ">= 1.0.0",
			versionStr:     "1.5.0",
			versionFmt:     UnknownFormat,
			expectedResult: true,
		},
		{
			name:           "unparseable versions should error",
			constraintFmt:  SemanticFormat,
			constraint:     "> george1.0.0",
			versionStr:     "fred1.2.3-r1",
			versionFmt:     ApkFormat,
			expectedResult: false,
			wantErr:        require.Error,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.wantErr == nil {
				tt.wantErr = require.NoError
			}

			constraint, err := newGenericConstraint(tt.constraintFmt, tt.constraint)
			require.NoError(t, err)

			version := New(tt.versionStr, tt.versionFmt)

			satisfied, err := constraint.Satisfied(version)
			tt.wantErr(t, err)

			if err != nil {
				return
			}
			require.Equal(t, tt.expectedResult, satisfied)
		})
	}
}

// a configured MissingEpochStrategy must not take away the fallback to the constraint's format when the
// constraint cannot be parsed as the version's own format.
func TestGenericConstraint_Satisfied_CrossFormatWithMissingEpochStrategy(t *testing.T) {
	// neither parses as a semantic version
	const (
		rpmConstraint = "< 1:1.2.3-1.el9"
		debConstraint = "< 1:1.2.3-1"
	)

	tests := []struct {
		name       string
		constraint string
		format     Format
		strategy   MissingEpochStrategy
		satisfied  bool
	}{
		{name: "rpm, not configured", constraint: rpmConstraint, format: RpmFormat, satisfied: false},
		{name: "rpm, zero", constraint: rpmConstraint, format: RpmFormat, strategy: MissingEpochStrategyZero, satisfied: true},
		{name: "rpm, auto", constraint: rpmConstraint, format: RpmFormat, strategy: MissingEpochStrategyAuto, satisfied: false},
		{name: "deb, not configured", constraint: debConstraint, format: DebFormat, satisfied: true},
		{name: "deb, zero", constraint: debConstraint, format: DebFormat, strategy: MissingEpochStrategyZero, satisfied: true},
		{name: "deb, auto", constraint: debConstraint, format: DebFormat, strategy: MissingEpochStrategyAuto, satisfied: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c, err := GetConstraint(tt.constraint, tt.format)
			require.NoError(t, err)

			v := NewWithConfig("1.2.4", SemanticFormat, ComparisonConfig{MissingEpochStrategy: tt.strategy})
			satisfied, err := c.Satisfied(v)
			require.NoError(t, err)
			assert.Equal(t, tt.satisfied, satisfied)
		})
	}
}
