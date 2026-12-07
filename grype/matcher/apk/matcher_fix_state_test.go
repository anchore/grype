package apk

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/matcher/internal/result"
	"github.com/anchore/grype/grype/vulnerability"
)

// resolveFix decides the fix of one finding made by several records (one package, one vulnerability),
// e.g. several Chainguard OSV advisories the package is vulnerable to at its version.
func TestResolveFix(t *testing.T) {
	jan := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	fixed := func(v string, available ...vulnerability.FixAvailable) vulnerability.Fix {
		return vulnerability.Fix{State: vulnerability.FixStateFixed, Versions: []string{v}, Available: available}
	}
	state := func(s vulnerability.FixState) vulnerability.Fix { return vulnerability.Fix{State: s} }

	tests := []struct {
		name    string
		fixes   []vulnerability.Fix
		want    vulnerability.Fix
		changed bool
	}{
		{name: "one record is left alone", fixes: []vulnerability.Fix{fixed("1.0-r1")}},
		{name: "agreeing records are left alone", fixes: []vulnerability.Fix{state(vulnerability.FixStateWontFix), state(vulnerability.FixStateWontFix)}},
		{
			name:    "open beats fixed, and offers no fixed version",
			fixes:   []vulnerability.Fix{fixed("1.0-r5"), state(vulnerability.FixStateNotFixed)},
			want:    state(vulnerability.FixStateNotFixed),
			changed: true,
		},
		{
			name:    "open wont-fix beats fixed",
			fixes:   []vulnerability.Fix{state(vulnerability.FixStateWontFix), fixed("1.0-r5")},
			want:    state(vulnerability.FixStateWontFix),
			changed: true,
		},
		{
			name:    "wont-fix only when every open record is wont-fix: one pending fix keeps it not fixed",
			fixes:   []vulnerability.Fix{state(vulnerability.FixStateWontFix), state(vulnerability.FixStateNotFixed)},
			want:    state(vulnerability.FixStateNotFixed),
			changed: true,
		},
		{
			name:    "wont-fix only when every open record is wont-fix: one detection (no state) keeps it not fixed",
			fixes:   []vulnerability.Fix{state(vulnerability.FixStateWontFix), {}},
			want:    state(vulnerability.FixStateNotFixed),
			changed: true,
		},
		{
			name:    "only fixed records: the highest fix, with its availability",
			fixes:   []vulnerability.Fix{fixed("1.0-r10", vulnerability.FixAvailable{Version: "1.0-r10", Date: jan, Kind: "first-observed"}), fixed("1.0-r9")},
			want:    fixed("1.0-r10", vulnerability.FixAvailable{Version: "1.0-r10", Date: jan, Kind: "first-observed"}),
			changed: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, changed := resolveFix(tt.fixes)
			assert.Equal(t, tt.changed, changed)
			if tt.changed {
				assert.Equal(t, tt.want, got)
			}
		})
	}
}

// The fix-state step applies only to results found in Chainguard's OSV rows (searched at label "cga"): a
// group of records of one vulnerability from any other apk feed (alpine's secdb, say, or Chainguard's own
// secdb rows at "rolling") keeps each record's fix.
func TestResolveChainguardOSVFixStates_OnlyChainguardOSVRows(t *testing.T) {
	assert.Equal(t, db.CGALabelVersion, chainguardOSVLabel, "the matcher must recognize the label the DB writes")

	open := vulnerability.Fix{State: vulnerability.FixStateNotFixed}
	fixed := vulnerability.Fix{State: vulnerability.FixStateFixed, Versions: []string{"1.0-r5"}}
	searchedAt := func(distroType, version string) match.Details {
		return match.Details{{
			Type:       match.ExactDirectMatch,
			SearchedBy: match.DistroParameters{Distro: match.DistroIdentification{Type: distroType, Version: version}},
		}}
	}
	set := func(details match.Details) result.Set {
		vuln := func(fix vulnerability.Fix) vulnerability.Vulnerability {
			return vulnerability.Vulnerability{Reference: vulnerability.Reference{ID: "CVE-2026-0001", Namespace: "ns"}, Fix: fix}
		}
		return result.Set{"CVE-2026-0001": {
			{ID: "CVE-2026-0001", Vulnerabilities: []vulnerability.Vulnerability{vuln(open)}, Details: details},
			{ID: "CVE-2026-0001", Vulnerabilities: []vulnerability.Vulnerability{vuln(fixed)}, Details: details},
		}}
	}
	fixes := func(s result.Set) []vulnerability.Fix {
		var out []vulnerability.Fix
		for _, r := range s["CVE-2026-0001"] {
			for _, v := range r.Vulnerabilities {
				out = append(out, v.Fix)
			}
		}
		return out
	}

	for _, tc := range []struct {
		name    string
		details match.Details
		want    []vulnerability.Fix
	}{
		{"chainguard OSV rows resolve to one fix", searchedAt("chainguard", "cga"), []vulnerability.Fix{open, open}},
		{"wolfi OSV rows resolve to one fix", searchedAt("wolfi", "cga"), []vulnerability.Fix{open, open}},
		{"chainguard secdb rows are left alone", searchedAt("chainguard", ""), []vulnerability.Fix{open, fixed}},
		{"alpine rows are left alone", searchedAt("alpine", "3.18"), []vulnerability.Fix{open, fixed}},
		{"results without a distro search are left alone", nil, []vulnerability.Fix{open, fixed}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, fixes(resolveChainguardOSVFixStates(set(tc.details))))
		})
	}
}
