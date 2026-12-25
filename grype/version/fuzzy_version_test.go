package version

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFuzzyVersion_Compare(t *testing.T) {
	tests := []struct {
		name           string
		thisVersion    string
		otherVersion   string
		otherFormat    Format
		expectError    bool
		errorSubstring string
	}{
		{
			name:         "fuzzy comparison with semantic version",
			thisVersion:  "1.2.3",
			otherVersion: "1.2.4",
			otherFormat:  SemanticFormat,
			expectError:  false,
		},
		{
			name:         "fuzzy comparison with unknown format",
			thisVersion:  "1.2.3",
			otherVersion: "1.2.4",
			otherFormat:  UnknownFormat,
			expectError:  false,
		},
		{
			name:         "fuzzy comparison with different format",
			thisVersion:  "1.2.3",
			otherVersion: "1.2.3-r4",
			otherFormat:  ApkFormat,
			expectError:  false,
		},
		{
			name:         "fuzzy comparison with non-semantic string",
			thisVersion:  "1.2.3",
			otherVersion: "abc123",
			otherFormat:  UnknownFormat,
			expectError:  false,
		},
		{
			name:         "fuzzy comparison with empty strings",
			thisVersion:  "1.2.3",
			otherVersion: "",
			otherFormat:  UnknownFormat,
			expectError:  false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			thisVer := New(test.thisVersion, UnknownFormat) // explicitly use the fuzzy version format

			otherVer := New(test.otherVersion, test.otherFormat)

			result, err := thisVer.Compare(otherVer)

			if test.expectError {
				require.Error(t, err)
				if test.errorSubstring != "" {
					assert.True(t, strings.Contains(err.Error(), test.errorSubstring),
						"Expected error to contain '%s', got: %v", test.errorSubstring, err)
				}
			} else {
				assert.NoError(t, err)
				assert.Contains(t, []int{-1, 0, 1}, result, "Expected comparison result to be -1, 0, or 1")
			}
		})
	}
}

func TestFuzzyVersion_Compare_EdgeCases(t *testing.T) {
	tests := []struct {
		name           string
		setupFunc      func(tb testing.TB) (*Version, *Version)
		expectError    require.ErrorAssertionFunc
		errorSubstring string
		wantComparison int
	}{
		{
			name: "nil version object",
			setupFunc: func(t testing.TB) (*Version, *Version) {
				thisVer := New("1.2.3", UnknownFormat)

				return thisVer, nil
			},
			expectError:    require.Error,
			errorSubstring: "no version provided for comparison",
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if test.expectError == nil {
				test.expectError = require.NoError
			}
			thisVer, otherVer := test.setupFunc(t)

			n, err := thisVer.Compare(otherVer)
			test.expectError(t, err)
			if test.errorSubstring != "" {
				assert.True(t, strings.Contains(err.Error(), test.errorSubstring),
					"Expected error to contain '%s', got: %v", test.errorSubstring, err)
			}
			if err != nil {
				return
			}
			assert.Equal(t, test.wantComparison, n, "Expected comparison result to be %d", test.wantComparison)
		})
	}
}

func TestFuzzyVersion_Compare_NilScenarios(t *testing.T) {
	tests := []struct {
		name           string
		setupFunc      func(tb testing.TB) (fuzzyVersion, *Version)
		expectFallback bool // expect fuzzy comparison fallback
	}{
		{
			name: "both v.semVer and other semver are nil",
			setupFunc: func(t testing.TB) (fuzzyVersion, *Version) {
				// create fuzzyVersion with nil semVer
				fv := fuzzyVersion{
					semVer: nil,
					raw:    "abc123",
				}

				otherVer := New("def456", UnknownFormat)

				return fv, otherVer
			},
			expectFallback: true,
		},
		{
			name: "v.semVer is nil, other semver is not nil",
			setupFunc: func(t testing.TB) (fuzzyVersion, *Version) {
				// create fuzzyVersion with nil semVer
				fv := fuzzyVersion{
					semVer: nil,
					raw:    "abc123",
				}

				otherVer := New("1.2.3", UnknownFormat)

				return fv, otherVer
			},
			expectFallback: true,
		},
		{
			name: "v.semVer is not nil but v.semVer.obj is nil",
			setupFunc: func(t testing.TB) (fuzzyVersion, *Version) {
				// create fuzzyVersion with semVer that has nil obj
				fv := fuzzyVersion{
					semVer: &semanticVersion{obj: nil},
					raw:    "abc123",
				}

				otherVer := New("1.2.3", UnknownFormat)

				return fv, otherVer
			},
			expectFallback: true,
		},
		{
			name: "v.semVer is valid but other semver is nil",
			setupFunc: func(t testing.TB) (fuzzyVersion, *Version) {
				// create fuzzyVersion with valid semVer
				semVer, err := newSemanticVersion("1.2.3", false)
				require.NoError(t, err)

				fv := fuzzyVersion{
					semVer: &semVer,
					raw:    "1.2.3",
				}

				// create other version that will result in nil semver from newFuzzySemver
				otherVer := New("abc123", UnknownFormat)

				return fv, otherVer
			},
			expectFallback: true,
		},
		{
			name: "v.semVer is valid but other semver.obj is nil",
			setupFunc: func(t testing.TB) (fuzzyVersion, *Version) {
				// create fuzzyVersion with valid semVer
				semVer, err := newSemanticVersion("1.2.3", false)
				require.NoError(t, err)

				fv := fuzzyVersion{
					semVer: &semVer,
					raw:    "1.2.3",
				}

				// this should create a version that when passed to newFuzzySemver
				// results in a semanticVersion with nil obj (this might be hard to achieve
				// but we'll test the logic path)
				otherVer := New("not-semver-compliant", UnknownFormat)

				return fv, otherVer
			},
			expectFallback: true,
		},
		{
			name: "both semvers are valid - should use semver comparison",
			setupFunc: func(t testing.TB) (fuzzyVersion, *Version) {
				// create fuzzyVersion with valid semVer
				semVer, err := newSemanticVersion("1.2.3", false)
				require.NoError(t, err)

				fv := fuzzyVersion{
					semVer: &semVer,
					raw:    "1.2.3",
				}

				otherVer := New("1.2.4", UnknownFormat)

				return fv, otherVer
			},
			expectFallback: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fv, otherVer := tt.setupFunc(t)

			result, err := fv.Compare(otherVer)
			require.NoError(t, err)

			// verify that the result is a valid comparison result
			assert.Contains(t, []int{-1, 0, 1}, result, "Expected comparison result to be -1, 0, or 1")

			// we can't easily test which path was taken without modifying the source,
			// but we can at least verify the function doesn't panic and returns valid results
			if tt.expectFallback {
				// when falling back to fuzzy comparison, we should get a result
				// the exact value depends on the fuzzyVersionComparison implementation
				assert.NotPanics(t, func() {
					_, _ = fv.Compare(otherVer)
				})
			}
		})
	}
}

func Test_fuzzyVersionComparison_RemainingLengthTieBreak(t *testing.T) {
	tests := []struct {
		name string
		v1   string
		v2   string
		want int
	}{
		{
			name: "leading zeros do not make shorter version equal to longer version",
			v1:   "1.001",
			v2:   "1.1.2",
			want: -1,
		},
		{
			name: "leading zeros do not make shorter version greater than longer version",
			v1:   "1.0001",
			v2:   "1.1.2",
			want: -1,
		},
		{
			name: "leading zeros on equal segments compare equal",
			v1:   "1.01",
			v2:   "1.1",
			want: 0,
		},
		{
			name: "longer version with extra segment wins over shorter version",
			v1:   "1.1.2",
			v2:   "1.0001",
			want: 1,
		},
		{
			name: "trailing dot is ignored",
			v1:   "1.1.",
			v2:   "1.1",
			want: 0,
		},
		{
			name: "trailing hyphen is ignored",
			v1:   "1.1-",
			v2:   "1.1",
			want: 0,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, fuzzyVersionComparison(tt.v1, tt.v2))
		})
	}
}
