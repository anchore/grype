package vulnids

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/vulnerability"
)

func TestMatchVulnerabilityIDs(t *testing.T) {
	tests := []struct {
		name  string
		match *match.Match
		want  []string
	}{
		{
			name: "own ID only",
			match: &match.Match{
				Vulnerability: vulnerability.Vulnerability{
					Reference: vulnerability.Reference{ID: "GHSA-1234"},
				},
			},
			want: []string{"GHSA-1234"},
		},
		{
			name: "single related ID is a fallback",
			match: &match.Match{
				Vulnerability: vulnerability.Vulnerability{
					Reference: vulnerability.Reference{ID: "GHSA-1234"},
					RelatedVulnerabilities: []vulnerability.Reference{
						{ID: "CVE-2024-1234"},
					},
				},
			},
			want: []string{"GHSA-1234", "CVE-2024-1234"},
		},
		{
			name: "do not fall back with multiple related IDs",
			match: &match.Match{
				Vulnerability: vulnerability.Vulnerability{
					Reference: vulnerability.Reference{ID: "GHSA-1234"},
					RelatedVulnerabilities: []vulnerability.Reference{
						{ID: "CVE-2024-1234"},
						{ID: "CVE-2024-5678"},
					},
				},
			},
			want: []string{"GHSA-1234"},
		},
		{
			name: "duplicate related IDs count as one",
			match: &match.Match{
				Vulnerability: vulnerability.Vulnerability{
					Reference: vulnerability.Reference{ID: "GHSA-1234"},
					RelatedVulnerabilities: []vulnerability.Reference{
						{ID: "CVE-2024-1234"},
						{ID: "CVE-2024-1234"},
					},
				},
			},
			want: []string{"GHSA-1234", "CVE-2024-1234"},
		},
		{
			name: "related ID equal to own ID is not added twice",
			match: &match.Match{
				Vulnerability: vulnerability.Vulnerability{
					Reference: vulnerability.Reference{ID: "CVE-2024-1234"},
					RelatedVulnerabilities: []vulnerability.Reference{
						{ID: "CVE-2024-1234"},
					},
				},
			},
			want: []string{"CVE-2024-1234"},
		},
		{
			name: "nil match",
			want: nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.Equal(t, tt.want, MatchVulnerabilityIDs(tt.match))
		})
	}
}
