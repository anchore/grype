package version

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestJVMVersion_Constraint(t *testing.T) {
	tests := []testCase{
		// pre jep 223 versions
		{version: "1.7.0_80", constraint: "< 1.8.0", satisfied: true},
		{version: "1.8.0_131", constraint: "> 1.8.0", satisfied: true},
		{version: "1.8.0_131", constraint: "< 1.8.0_132", satisfied: true},
		{version: "1.8.0_131-b11", constraint: "< 1.8.0_132", satisfied: true},

		{version: "1.7.0_80", constraint: "> 1.8.0", satisfied: false},
		{version: "1.8.0_131", constraint: "< 1.8.0", satisfied: false},
		{version: "1.8.0_131", constraint: "> 1.8.0_132", satisfied: false},
		{version: "1.8.0_131-b11", constraint: "> 1.8.0_132", satisfied: false},

		{version: "1.7.0_80", constraint: "= 1.8.0", satisfied: false},
		{version: "1.8.0_131", constraint: "= 1.8.0", satisfied: false},
		{version: "1.8.0_131", constraint: "= 1.8.0_132", satisfied: false},
		{version: "1.8.0_131-b11", constraint: "= 1.8.0_132", satisfied: false},

		{version: "1.8.0_80", constraint: "= 1.8.0_80", satisfied: true},
		{version: "1.8.0_131", constraint: ">= 1.8.0_131", satisfied: true},
		{version: "1.8.0_131", constraint: "= 1.8.0_131-b001", satisfied: true}, // builds should not matter
		{version: "1.8.0_131-ea-b11", constraint: "= 1.8.0_131-ea", satisfied: true},

		// jep 223 versions
		{version: "8.0.4", constraint: "> 8.0.3", satisfied: true},
		{version: "8.0.4", constraint: "< 8.0.5", satisfied: true},
		{version: "9.0.0", constraint: "> 8.0.5", satisfied: true},
		{version: "9.0.0", constraint: "< 9.1.0", satisfied: true},
		{version: "11.0.4", constraint: "<= 11.0.4", satisfied: true},
		{version: "11.0.5", constraint: "> 11.0.4", satisfied: true},

		{version: "8.0.4", constraint: "< 8.0.3", satisfied: false},
		{version: "8.0.4", constraint: "> 8.0.5", satisfied: false},
		{version: "9.0.0", constraint: "< 8.0.5", satisfied: false},
		{version: "9.0.0", constraint: "> 9.1.0", satisfied: false},
		{version: "11.0.4", constraint: "> 11.0.4", satisfied: false},
		{version: "11.0.5", constraint: "< 11.0.4", satisfied: false},

		// mixed versions
		{version: "1.8.0_131", constraint: "< 9.0.0", satisfied: true}, // 1.8.0_131 -> 8.0.131
		{version: "9.0.0", constraint: "> 1.8.0_131", satisfied: true}, // 1.8.0_131 -> 8.0.131
		{version: "1.8.0_131", constraint: "<= 8.0.131", satisfied: true},
		{version: "1.8.0_131", constraint: "> 7.0.79", satisfied: true},
		{version: "1.8.0_131", constraint: "= 8.0.131", satisfied: true},
		{version: "1.8.0_131", constraint: ">= 9.0.0", satisfied: false},
		{version: "9.0.1", constraint: "< 8.0.131", satisfied: false},

		// pre-release versions
		{version: "1.8.0_131-ea", constraint: "< 1.8.0_131", satisfied: true},
		{version: "1.8.0_131", constraint: "> 1.8.0_131-ea", satisfied: true},
		{version: "9.0.0-ea", constraint: "< 9.0.0", satisfied: true},
		{version: "9.0.0-ea", constraint: "> 1.8.0_131", satisfied: true},
		{version: "21.0.13-beta", constraint: "< 21.0.13", satisfied: true},
		{version: "21.0.13-beta+1-ea", constraint: "< 21.0.13", satisfied: true},
		{version: "21.0.13-beta+1-ea", constraint: "< 21.0.13.1", satisfied: true},
		{version: "21.0.13-beta+1-ea", constraint: ">= 21.0.12", satisfied: true},
		{version: "1.8.0_131-beta-b11", constraint: "< 1.8.0_131", satisfied: true},

		// shorthand "u" update versions
		{version: "6u141", constraint: "< 6u142", satisfied: true},
		{version: "6u141", constraint: "= 1.6.0_141", satisfied: true},
		{version: "6u141", constraint: "> 1.6.0", satisfied: true},
		{version: "1.6.0_141", constraint: "<= 6u141", satisfied: true},
		{version: "6u141", constraint: "> 6u142", satisfied: false},

		// more than three dot-separated version components
		{version: "27.0.1.1+4", constraint: "> 27.0.1", satisfied: true},
		{version: "25.0.5.0.3", constraint: "> 25.0.5.0.2", satisfied: true},
		{version: "25.0.5.0.1", constraint: "<= 25.0.5", satisfied: false},
		{version: "25.0.5", constraint: "<= 25.0.5.0", satisfied: true},
	}

	for _, test := range tests {
		t.Run(test.version+"_constraint_"+test.constraint, func(t *testing.T) {
			constraint, err := GetConstraint(test.constraint, JVMFormat)
			require.NoError(t, err)
			test.assertVersionConstraint(t, JVMFormat, constraint)
		})
	}
}

func TestJVMVersion_Compare(t *testing.T) {
	tests := []struct {
		v1       string
		v2       string
		expected int
	}{
		// pre jep223 versions
		{"1.8", "1.8.0", 0},
		{"1.8.0", "1.8.0_0", 0},
		{"1.8.0", "1.8.0", 0},
		{"1.7.0", "1.8.0", -1},
		{"1.8.0_131", "1.8.0_131", 0},
		{"1.8.0_131", "1.8.0_132", -1},

		// builds should not matter
		{"1.8.0_131", "1.8.0_130", 1},
		{"1.8.0_131", "1.8.0_132-b11", -1},
		{"1.8.0_131-b11", "1.8.0_132-b11", -1},
		{"1.8.0_131-b11", "1.8.0_131-b12", 0},
		{"1.8.0_131-b11", "1.8.0_131-b10", 0},
		{"1.8.0_131-b11", "1.8.0_131", 0},
		{"1.8.0_131-b11", "1.8.0_131-b11", 0},

		// jep223 versions (semver)
		{"8.0.4", "8.0.4", 0},
		{"8.0.4", "8.0.5", -1},
		{"8.0.4", "8.0.3", 1},
		{"8.0.4", "8.0.4+b1", 0},

		// mix comparison
		{"1.8.0_131", "8.0.4", 1},           // 1.8.0_131 --> 8.0.131
		{"8.0.4", "1.8.0_131", -1},          // doesn't matter which side the comparison is on
		{"1.8.0_131-b002", "8.0.131+b2", 0}, // builds should not matter
		{"1.8.0_131-b002", "8.0.131+b1", 0}, // builds should not matter
		{"1.6.0", "8.0.1", -1},              // 1.6.0 --> 6.0.0

		// prerelease
		{"1.8.0_13-ea-b002", "1.8.0_13-ea-b001", 0},
		{"1.8.0_13-ea", "1.8.0_13-ea-b001", 0},
		{"1.8.0_13-ea-b002", "8.0.13-ea+b2", 0},
		{"1.8.0_13-ea-b002", "8.0.13+b2", -1},
		{"1.8.0_13-b002", "8.0.13-ea+b2", 1},

		// pre 1.8 (when the jep 223 was introduced)
		{"1.7.0", "7.0.0", 0}, // there is no v7 of the JVM, but we want to honor this comparison since it may be someone mistakenly using the wrong version format

		// invalid but we should work with these
		{"1.8.0_131", "1.8.0-update131-b02", 0},
		{"1.8.0_131", "1.8.0-update_131-b02", 0},

		// the "u" update shorthand (e.g. 1.6.0u141) is equivalent to the underscore form
		{"1.6.0u141", "1.6.0_141", 0},
		{"1.6.0u141", "6.0.141", 0},
		{"1.6.0u141", "1.6.0u142", -1},
		{"1.6.0u141", "1.6.0", 1},
		{"1.8.0u131-b11", "1.8.0_131", 0},

		// shorthand "u" update form without a minor version (e.g. 6u141), which should be
		// equivalent to the 1.<major>.0_<update> and <major>.0.<update> forms
		{"6u141", "1.6.0_141", 0},
		{"6u141", "1.6.0u141", 0},
		{"6u141", "6.0.141", 0},
		{"1.6u141", "6u141", 0},
		{"1.6u141", "1.6.0_141", 0},
		{"6u141", "6u142", -1},
		{"6u141", "6u140", 1},
		{"6u141", "1.6.0", 1},
		{"6u141", "6", 1},
		{"6u141", "1.6", 1},
		{"6u141", "7", -1},
		{"8u302-b08", "1.8.0_302", 0},
		{"8u302", "8.0.302", 0},

		// More than 3 dot-separated version components
		{"27.0.1.1+4", "27.0.1+4", 1},
		{"25.0.5.0.3", "25.0.5.0.2", 1},
		{"25.0.5.0.3", "25.0.5", 1},
		{"25.0.5.0.3", "25.0.6", -1},
		{"25.0.5", "25.0.5.0", 0},
		// Multi-zero components
		{"25.0.00.0.3", "25.0.0.0.1", 1},
		{"25.0.00.0.3", "25.0.0.0.3", 0},
		{"00.1.0", "0.1.0", 0},
	}

	for _, test := range tests {
		name := test.v1 + "_vs_" + test.v2
		t.Run(name, func(t *testing.T) {
			v1 := New(test.v1, JVMFormat)
			require.NotNil(t, v1)

			v2 := New(test.v2, JVMFormat)
			require.NotNil(t, v2)

			actual, err := v1.Compare(v2)
			require.NoError(t, err)
			require.Equal(t, test.expected, actual)
		})
	}
}

func TestJVMVersion_ConvertNonCompliantSemver(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{
			name:     "simple update",
			input:    "8.0-update302",
			expected: "8.0.302",
		},
		{
			name:     "update with build",
			input:    "8.0-update302-b08",
			expected: "8.0.302+8",
		},
		{
			name:     "update with underscore and build",
			input:    "8.0-update_302-b08",
			expected: "8.0.302+8",
		},
		{
			name:     "version without patch and prerelease",
			input:    "8.0.0",
			expected: "8.0.0",
		},
		{
			name:     "version with patch, no update",
			input:    "8.0.100",
			expected: "8.0.100",
		},
		{
			name:     "version with patch and prerelease",
			input:    "8.0.0-rc1",
			expected: "8.0.0-rc1",
		},
		{
			name:     "invalid update format, no update keyword",
			input:    "8.0-foo302",
			expected: "8.0-foo302",
		},
		{
			name:     "shorthand u update without minor",
			input:    "6u141",
			expected: "6.0.141",
		},
		{
			name:     "shorthand u update without minor, with build",
			input:    "8u302-b08",
			expected: "8.0.302+8",
		},
		{
			name:     "shorthand u update with minor",
			input:    "8.0u302",
			expected: "8.0.302",
		},
		{
			name:     "multi-zero patch with extra segments",
			input:    "25.0.00.0.3",
			expected: "25.0.0.0.3",
		},
		{
			name:     "multi-zero major",
			input:    "00.1.0",
			expected: "0.1.0",
		},
		{
			name:     "multi-zero build",
			input:    "8.0-update302-b00",
			expected: "8.0.302+0",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := convertNonCompliantSemver(tt.input)
			require.Equal(t, tt.expected, result)
		})
	}
}

func TestJVMVersion_Invalid(t *testing.T) {
	tests := []struct {
		name    string
		version string
		wantErr require.ErrorAssertionFunc
	}{
		{
			name:    "invalid version",
			version: "1.a",
			wantErr: require.Error,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.wantErr == nil {
				tt.wantErr = require.NoError
			}
			_, err := newJvmVersion(tt.version)
			tt.wantErr(t, err)
		})
	}
}

func TestJvmVersion_Compare_Formats(t *testing.T) {
	tests := []struct {
		name           string
		thisVersion    string
		otherVersion   string
		otherFormat    Format
		expectError    bool
		errorSubstring string
	}{
		{
			name:         "same format successful comparison",
			thisVersion:  "1.8.0_275",
			otherVersion: "1.8.0_281",
			otherFormat:  JVMFormat,
			expectError:  false,
		},
		{
			name:         "semantic format successful comparison",
			thisVersion:  "1.8.0_275",
			otherVersion: "1.8.1",
			otherFormat:  SemanticFormat,
			expectError:  false,
		},
		{
			name:         "unknown format attempts upgrade to JVM - valid",
			thisVersion:  "1.8.0_275",
			otherVersion: "1.8.0_281",
			otherFormat:  UnknownFormat,
			expectError:  false,
		},
		{
			name:         "unknown format attempts upgrade to Semantic - valid",
			thisVersion:  "1.8.0_275",
			otherVersion: "1.9.0",
			otherFormat:  UnknownFormat,
			expectError:  false,
		},
		{
			name:           "unknown format fails all upgrades - invalid",
			thisVersion:    "1.8.0_275",
			otherVersion:   "not-valid-jvm-or-semver",
			otherFormat:    UnknownFormat,
			expectError:    true,
			errorSubstring: "invalid",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			thisVer, err := newJvmVersion(test.thisVersion)
			require.NoError(t, err)

			otherVer := New(test.otherVersion, test.otherFormat)

			result, err := thisVer.Compare(otherVer)

			if test.expectError {
				require.Error(t, err)
				if test.errorSubstring != "" {
					require.ErrorContains(t, err, test.errorSubstring)
				}
			} else {
				require.NoError(t, err)
				require.Contains(t, []int{-1, 0, 1}, result, "Expected comparison result to be -1, 0, or 1")
			}
		})
	}
}

func TestJvmVersion_Compare_EdgeCases(t *testing.T) {
	tests := []struct {
		name           string
		setupFunc      func(testing.TB) (*Version, *Version)
		expectError    bool
		errorSubstring string
	}{
		{
			name: "nil version object",
			setupFunc: func(t testing.TB) (*Version, *Version) {
				thisVer := New("1.8.0_275", JVMFormat)
				return thisVer, nil
			},
			expectError:    true,
			errorSubstring: "no version provided for comparison",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			thisVer, otherVer := test.setupFunc(t)

			_, err := thisVer.Compare(otherVer)

			require.Error(t, err)
			if test.errorSubstring != "" {
				require.True(t, strings.Contains(err.Error(), test.errorSubstring),
					"Expected error to contain '%s', got: %v", test.errorSubstring, err)
			}
		})
	}
}
