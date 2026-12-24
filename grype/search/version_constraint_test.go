package search

import (
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/go-logger"
	"github.com/anchore/go-logger/adapter/discard"
	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/grype/internal/log"
)

func Test_ByVersion(t *testing.T) {
	tests := []struct {
		name    string
		version string
		input   vulnerability.Vulnerability
		wantErr require.ErrorAssertionFunc
		matches bool
		reason  string
	}{
		{
			name:    "match",
			version: "1.0",
			input: vulnerability.Vulnerability{
				Constraint: version.MustGetConstraint("< 2.0", version.SemanticFormat),
			},
			matches: true,
		},
		{
			name:    "not match",
			version: "2.0",
			input: vulnerability.Vulnerability{
				Constraint: version.MustGetConstraint("< 2.0", version.SemanticFormat),
			},
			matches: false,
			reason:  "", // we don't expect a reason to be raised up at this level
		},
		{
			name:    "version parser failure does not return error",
			version: "badverison-1&170",
			input: vulnerability.Vulnerability{
				Constraint: version.MustGetConstraint("< 2.0", version.SemanticFormat),
			},
			matches: false,
			reason:  "version check error",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := version.New(tt.version, version.SemanticFormat)
			constraint := ByVersion(*v)
			matches, reason, err := constraint.MatchesVulnerability(tt.input)
			wantErr := require.NoError
			if tt.wantErr != nil {
				wantErr = tt.wantErr
			}
			wantErr(t, err)
			assert.Equal(t, tt.matches, matches)
			assert.Equal(t, tt.reason, reason)
		})
	}
}

func Test_ByConstraintFunc(t *testing.T) {
	tests := []struct {
		name           string
		constraintFunc func(version.Constraint) (bool, error)
		input          vulnerability.Vulnerability
		wantErr        require.ErrorAssertionFunc
		matches        bool
		reason         string
	}{
		{
			name: "match",
			constraintFunc: func(version.Constraint) (bool, error) {
				return true, nil
			},
			input: vulnerability.Vulnerability{
				Constraint: version.MustGetConstraint("< 2.0", version.SemanticFormat),
			},
			matches: true,
		},
		{
			name: "not match",
			constraintFunc: func(version.Constraint) (bool, error) {
				return false, nil
			},
			input: vulnerability.Vulnerability{
				Constraint: version.MustGetConstraint("< 2.0", version.SemanticFormat),
			},
			matches: false,
			reason:  "", // we don't expect a reason to be raised up at this level
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			constraint := ByConstraintFunc(tt.constraintFunc)
			matches, reason, err := constraint.MatchesVulnerability(tt.input)
			wantErr := require.NoError
			if tt.wantErr != nil {
				wantErr = tt.wantErr
			}
			wantErr(t, err)
			assert.Equal(t, tt.matches, matches)
			assert.Equal(t, tt.reason, reason)
		})
	}
}

func Test_ByFixedVersion(t *testing.T) {
	tests := []struct {
		name    string
		version string
		input   vulnerability.Vulnerability
		matches bool
	}{
		{
			name:    "fixed version is lower",
			version: "1.1.0",
			input: vulnerability.Vulnerability{
				Fix: vulnerability.Fix{
					Versions: []string{"1.0.0"},
					State:    vulnerability.FixStateFixed,
				},
			},
			matches: true,
		},
		{
			name:    "fixed version is equal",
			version: "1.1.0",
			input: vulnerability.Vulnerability{
				Fix: vulnerability.Fix{
					Versions: []string{"1.1.0"},
					State:    vulnerability.FixStateFixed,
				},
			},
			matches: true,
		},
		{
			name:    "one of multiple fix versions matches",
			version: "1.1.0",
			input: vulnerability.Vulnerability{
				Fix: vulnerability.Fix{
					Versions: []string{"1.0.0", "1.2.0"},
					State:    vulnerability.FixStateFixed,
				},
			},
			matches: true,
		},
		{
			name:    "fixed version is higher",
			version: "1.1.0",
			input: vulnerability.Vulnerability{
				Fix: vulnerability.Fix{
					Versions: []string{"1.2.0"},
					State:    vulnerability.FixStateFixed,
				},
			},
			matches: false,
		},
		{
			name:    "no fix versions",
			version: "1.1.0",
			input: vulnerability.Vulnerability{
				Fix: vulnerability.Fix{
					Versions: []string{},
					State:    vulnerability.FixStateWontFix,
				},
			},
			matches: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v := version.New(tt.version, version.SemanticFormat)
			constraint := ByFixedVersion(*v)
			matches, reason, err := constraint.MatchesVulnerability(tt.input)
			require.NoError(t, err)
			assert.Equal(t, tt.matches, matches)
			if matches {
				assert.NotEmpty(t, reason)
			} else {
				assert.Empty(t, reason)
			}
		})
	}
}

// comparisonWarningLogger captures only warning-level messages, so a debug-only
// diagnostic cannot satisfy the regression test.
type comparisonWarningLogger struct {
	logger.Logger
	warnings *[]comparisonWarning
}

func (l comparisonWarningLogger) WithFields(fields ...any) logger.MessageLogger {
	return comparisonWarningFields{MessageLogger: l.Logger, fields: fields, warnings: l.warnings}
}

type comparisonWarning struct {
	message string
	fields  map[string]string
}

type comparisonWarningFields struct {
	logger.MessageLogger
	fields   []any
	warnings *[]comparisonWarning
}

func (l comparisonWarningFields) Warn(args ...any) {
	entry := comparisonWarning{message: fmt.Sprint(args...), fields: map[string]string{}}
	for i := 0; i+1 < len(l.fields); i += 2 {
		entry.fields[fmt.Sprint(l.fields[i])] = fmt.Sprint(l.fields[i+1])
	}
	*l.warnings = append(*l.warnings, entry)
}

func Test_ByVersion_ComparisonWarning(t *testing.T) {
	tests := []struct {
		name      string
		installed string
		matches   bool
		warn      bool
	}{
		{name: "invalid version", installed: "0.7.11p2", warn: true},
		{name: "affected version", installed: "0.7.11", matches: true},
		{name: "unaffected version", installed: "2.0.0"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var warnings []comparisonWarning
			prev := log.Get()
			log.Set(comparisonWarningLogger{Logger: discard.New(), warnings: &warnings})
			t.Cleanup(func() { log.Set(prev) })

			v := vulnerability.Vulnerability{
				Reference:   vulnerability.Reference{ID: "GHSA-g86p-hgx5-2pfh", Namespace: "github:language:python"},
				PackageName: "buildbot",
				Constraint:  version.MustGetConstraint("<1.8.2", version.PythonFormat),
			}
			matched, reason, err := ByVersion(*version.New(tt.installed, version.PythonFormat)).MatchesVulnerability(v)
			require.NoError(t, err)
			assert.Equal(t, tt.matches, matched)
			if tt.warn {
				assert.Equal(t, "version check error", reason)
				require.Len(t, warnings, 1)
				assert.Equal(t, "unable to compare version constraint", warnings[0].message)
				assert.Equal(t, v.ID, warnings[0].fields["vulnerability"])
				assert.Equal(t, v.PackageName, warnings[0].fields["target"])
				assert.Contains(t, warnings[0].fields["error"], tt.installed)
				assert.Contains(t, warnings[0].fields["constraint"], "1.8.2")
			} else {
				assert.Empty(t, reason)
				assert.Empty(t, warnings)
			}
		})
	}
}
