package golang

import (
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/grype/vulnerability"
	vulnMock "github.com/anchore/grype/grype/vulnerability/mock"
	"github.com/anchore/grype/internal/dbtest"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

func TestIsUnknownBasePseudoVersion(t *testing.T) {
	tests := []struct {
		version string
		want    bool
	}{
		{version: "v0.0.0-20220308185742-91533d04e894", want: true},
		{version: "v1.0.0-20220308185742-91533d04e894", want: true},
		{version: "v0.0.0-20220308185742-91533d04e894+dirty", want: true},
		{version: "v1.9.2-0.20260112093125-e4796b1de358", want: false},
		{version: "v1.2.3-0.20220308185742-91533d04e894", want: false},
		{version: "v0.0.0-pre.0.20220308185742-91533d04e894", want: false},
		{version: "v1.11.7", want: false},
		{version: "1.11.7", want: false},
		{version: "(devel)", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.version, func(t *testing.T) {
			assert.Equal(t, tt.want, isUnknownBasePseudoVersion(tt.version))
		})
	}
}

// TestMatcher_UnknownBasePseudoVersion covers the false positive in issue #972: a module pinned to a
// pseudo-version with no base version (istio.io/istio v0.0.0-...) is reported against every advisory
// whose affected range is written in release versions, because every release sorts above v0.0.0-.
func TestMatcher_UnknownBasePseudoVersion(t *testing.T) {
	const (
		module = "istio.io/istio"
		pinned = "v0.0.0-20220308185742-91533d04e894"
	)

	releaseSpace := vulnerability.Vulnerability{
		Reference:   vulnerability.Reference{ID: "GHSA-release-space", Namespace: "github:language:go"},
		PackageName: module,
		Constraint:  version.MustGetConstraint("< 1.11.7", version.GolangFormat),
		Fix:         vulnerability.Fix{State: vulnerability.FixStateFixed, Versions: []string{"1.11.7"}},
	}
	pseudoSpace := vulnerability.Vulnerability{
		Reference:   vulnerability.Reference{ID: "GHSA-pseudo-space", Namespace: "github:language:go"},
		PackageName: module,
		Constraint:  version.MustGetConstraint("< 0.0.0-20260410004459-189832a289c1", version.GolangFormat),
		Fix:         vulnerability.Fix{State: vulnerability.FixStateFixed, Versions: []string{"0.0.0-20260410004459-189832a289c1"}},
	}
	emptyFix := vulnerability.Vulnerability{
		Reference:   vulnerability.Reference{ID: "GHSA-empty-fix", Namespace: "github:language:go"},
		PackageName: module,
		Constraint:  version.MustGetConstraint("< 1.0.0", version.GolangFormat),
		Fix:         vulnerability.Fix{State: vulnerability.FixStateFixed, Versions: []string{""}},
	}
	noFix := vulnerability.Vulnerability{
		Reference:   vulnerability.Reference{ID: "GHSA-no-fix", Namespace: "github:language:go"},
		PackageName: module,
		Constraint:  version.MustGetConstraint("< 1.0.0", version.GolangFormat),
		Fix:         vulnerability.Fix{State: vulnerability.FixStateNotFixed},
	}

	provider := vulnMock.VulnerabilityProvider(releaseSpace, pseudoSpace, noFix, emptyFix)
	p := dbtest.NewPackage(module, pinned, syftPkg.GoModulePkg).
		WithLanguage(syftPkg.Go).
		WithMetadata(pkg.GolangBinMetadata{}).
		Build()

	matchedIDs := func(t *testing.T, cfg MatcherConfig) []string {
		t.Helper()
		matches, _, err := NewGolangMatcher(cfg).Match(provider, p)
		require.NoError(t, err)
		var ids []string
		for _, m := range matches {
			ids = append(ids, m.Vulnerability.ID)
		}
		sort.Strings(ids)
		return ids
	}

	t.Run("default config compares release-space ranges (current false positive)", func(t *testing.T) {
		assert.Equal(t, []string{"GHSA-empty-fix", "GHSA-no-fix", "GHSA-pseudo-space", "GHSA-release-space"}, matchedIDs(t, MatcherConfig{}))
	})

	t.Run("release-space ranges are skipped, untagged-commit ranges are kept", func(t *testing.T) {
		assert.Equal(t, []string{"GHSA-empty-fix", "GHSA-no-fix", "GHSA-pseudo-space"}, matchedIDs(t, MatcherConfig{
			IgnoreReleaseRangesForUnknownBasePseudoVersions: true,
		}))
	})

	t.Run("other pseudo-version forms keep their release-space comparisons", func(t *testing.T) {
		// v1.9.2-0.2026... is a commit after the v1.9.1 tag, so release-space ranges still apply to it
		withBase := dbtest.NewPackage(module, "v1.9.2-0.20260112093125-e4796b1de358", syftPkg.GoModulePkg).
			WithLanguage(syftPkg.Go).
			WithMetadata(pkg.GolangBinMetadata{}).
			Build()
		matches, _, err := NewGolangMatcher(MatcherConfig{IgnoreReleaseRangesForUnknownBasePseudoVersions: true}).Match(provider, withBase)
		require.NoError(t, err)
		var ids []string
		for _, m := range matches {
			ids = append(ids, m.Vulnerability.ID)
		}
		sort.Strings(ids)
		assert.Contains(t, ids, "GHSA-release-space")
	})
}

// TestMatcher_UnknownBasePseudoVersionKeepsDatabaseMatches runs the same package through a real grype
// database fixture, where the fix version and range come from the database rather than a hand-built
// record: the advisory fixed in untagged-commit space must survive the release-space filter.
func TestMatcher_UnknownBasePseudoVersionKeepsDatabaseMatches(t *testing.T) {
	dbtest.DBs(t, "istio-and-stdlib").
		SelectOnly("github:go/GHSA-fgw5-hp8f-xfhc").
		Run(func(t *testing.T, db *dbtest.DB) {
			p := dbtest.NewPackage("istio.io/istio", "v0.0.0-20220606222826-f59ce19ec6b6", syftPkg.GoModulePkg).
				WithLanguage(syftPkg.Go).
				WithMetadata(pkg.GolangBinMetadata{}).
				Build()
			db.Match(t, NewGolangMatcher(MatcherConfig{IgnoreReleaseRangesForUnknownBasePseudoVersions: true}), p).
				SelectMatch("GHSA-fgw5-hp8f-xfhc").
				SelectDetailByType(match.ExactDirectMatch).
				AsEcosystemSearch()
		})
}
