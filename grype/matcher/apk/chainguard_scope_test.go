package apk

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/internal/ignorereasons"
	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/grype/grype/vulnerability/mock"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// The Chainguard rules (chainguard.go) apply only to Chainguard and Wolfi. Given the same records, a NAK
// that shares an alias with an open entry still produces an ignore on other apk distros, as it did before
// Chainguard's OSV feed, and produces none on Wolfi and Chainguard.
func TestMatcherApk_VulnerableWinsOverNAKOnlyForChainguard(t *testing.T) {
	tests := []struct {
		name          string
		distro        *distro.Distro
		namespace     string
		wantNAKIgnore bool
	}{
		{name: "alpine", distro: distro.New(distro.Alpine, "3.20", ""), namespace: "alpine:distro:alpine:3.20", wantNAKIgnore: true},
		{name: "wolfi", distro: distro.New(distro.Wolfi, "", "rolling"), namespace: "wolfi:distro:wolfi:rolling"},
		{name: "chainguard", distro: distro.New(distro.Chainguard, "", "rolling"), namespace: "chainguard:distro:chainguard:rolling"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			open := vulnerability.Vulnerability{
				Reference:              vulnerability.Reference{ID: "CVE-2099-0001", Namespace: tt.namespace},
				PackageName:            "foo",
				Constraint:             version.MustGetConstraint("< 1.0.1-r0", version.ApkFormat),
				RelatedVulnerabilities: []vulnerability.Reference{{ID: "GHSA-aaaa-bbbb-cccc", Namespace: tt.namespace}},
			}
			nak := vulnerability.Vulnerability{
				Reference:   vulnerability.Reference{ID: "GHSA-aaaa-bbbb-cccc", Namespace: tt.namespace},
				PackageName: "foo",
				Constraint:  version.MustGetConstraint("< 0", version.ApkFormat),
			}
			p := pkg.Package{ID: pkg.ID("foo"), Name: "foo", Version: "1.0.0-r0", Type: syftPkg.ApkPkg, Distro: tt.distro}

			m := Matcher{}
			matches, ignores, err := m.Match(mock.VulnerabilityProvider(open, nak), p)
			require.NoError(t, err)

			require.Len(t, matches, 1)
			assert.Equal(t, "CVE-2099-0001", matches[0].Vulnerability.ID)

			var nakIgnored []string
			for _, ig := range ignores {
				if r, ok := ig.(match.IgnoreRelatedPackage); ok && r.Reason == ignorereasons.DistroNAK {
					nakIgnored = append(nakIgnored, r.VulnerabilityID)
				}
			}
			if tt.wantNAKIgnore {
				assert.Equal(t, []string{"GHSA-aaaa-bbbb-cccc"}, nakIgnored)
			} else {
				assert.Empty(t, nakIgnored)
			}
		})
	}
}
