package internal

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/search"
	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/syft/syft/cpe"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

const (
	gnuTarName = "tar"
	gnuTarGHSA = "GHSA-3jfq-g458-7qm9"
	gnuTarCVE  = "CVE-2023-39804"
)

// nameOrCPEProvider returns language-ecosystem records when the search is by
// name/ecosystem, and NVD records when the search is by CPE. Unaffected (NAK)
// lookups return nothing, so a disclosure found by name is not cancelled out.
type nameOrCPEProvider struct {
	byName []vulnerability.Vulnerability
	byCPE  []vulnerability.Vulnerability

	nameSearches int
	cpeSearches  int
}

func (s *nameOrCPEProvider) Close() error { return nil }

func (s *nameOrCPEProvider) PackageSearchNames(p pkg.Package) []string {
	return []string{p.Name}
}

func (s *nameOrCPEProvider) VulnerabilityMetadata(vulnerability.Reference) (*vulnerability.Metadata, error) {
	return nil, nil
}

func (s *nameOrCPEProvider) FindVulnerabilities(criteria ...vulnerability.Criteria) ([]vulnerability.Vulnerability, error) {
	for _, row := range search.CriteriaIterator(criteria) {
		unaffected := false
		byCPE := false
		byName := false
		for _, c := range row {
			switch c.(type) {
			case *search.UnaffectedCriteria:
				unaffected = true
			case *search.CPECriteria:
				byCPE = true
			case *search.EcosystemCriteria:
				byName = true
			}
		}
		if byCPE {
			s.cpeSearches++
		}
		if byName && !unaffected {
			s.nameSearches++
		}
		if unaffected {
			continue
		}
		if byCPE {
			return s.byCPE, nil
		}
		if byName {
			return s.byName, nil
		}
	}
	return nil, nil
}

func gnuTarStore() *nameOrCPEProvider {
	gnuTarCPE := cpe.Must("cpe:2.3:a:gnu:tar:1.35:*:*:*:*:*:*:*", cpe.DeclaredSource)
	return &nameOrCPEProvider{
		byName: []vulnerability.Vulnerability{
			{
				Reference: vulnerability.Reference{
					ID:        gnuTarGHSA,
					Namespace: "github:language:javascript",
				},
				PackageName: gnuTarName,
				Constraint:  version.MustGetConstraint("< 7.5.3", version.SemanticFormat),
			},
		},
		byCPE: []vulnerability.Vulnerability{
			{
				Reference: vulnerability.Reference{
					ID:        gnuTarCVE,
					Namespace: "nvd:cpe",
				},
				PackageName: gnuTarName,
				Constraint:  version.MustGetConstraint("< 1.36", version.UnknownFormat),
				CPEs:        []cpe.CPE{gnuTarCPE},
			},
		},
	}
}

func matchIDs(matches []match.Match) []string {
	var ids []string
	for _, m := range matches {
		ids = append(ids, m.Vulnerability.ID)
	}
	return ids
}

func TestMatchPackageByEcosystemAndCPEs_CPEOnlySkipsLanguageNameLookup(t *testing.T) {
	gnuTarCPE := cpe.Must("cpe:2.3:a:gnu:tar:1.35:*:*:*:*:*:*:*", cpe.DeclaredSource)
	store := gnuTarStore()

	p := pkg.Package{
		Name:     gnuTarName,
		Version:  "1.35",
		Language: "",
		Type:     "",
		CPEs:     []cpe.CPE{gnuTarCPE},
	}

	matches, _, err := MatchPackageByEcosystemAndCPEs(store, p, match.StockMatcher, true)
	require.NoError(t, err)

	ids := matchIDs(matches)
	assert.NotContains(t, ids, gnuTarGHSA, "npm tar advisories must not be exact-direct matches for a GNU tar CPE")
	assert.Contains(t, ids, gnuTarCVE, "CPE matching against GNU tar records must still run")
	assert.Zero(t, store.nameSearches, "language search should be skipped for a CPE-only package")
}

func TestMatchPackageByEcosystemAndCPEs_LanguageSearchConditions(t *testing.T) {
	gnuTarCPE := cpe.Must("cpe:2.3:a:gnu:tar:1.35:*:*:*:*:*:*:*", cpe.DeclaredSource)

	tests := []struct {
		name           string
		pkg            pkg.Package
		includeCPEs    bool
		wantNameSearch bool
	}{
		{
			name:           "no ecosystem, CPEs present, CPE search enabled: skip",
			pkg:            pkg.Package{Name: gnuTarName, Version: "1.35", CPEs: []cpe.CPE{gnuTarCPE}},
			includeCPEs:    true,
			wantNameSearch: false,
		},
		{
			name:           "no ecosystem, no CPEs: keep language search",
			pkg:            pkg.Package{Name: "curl", Version: "8.0.0"},
			includeCPEs:    true,
			wantNameSearch: true,
		},
		{
			name:           "no ecosystem, CPEs present, CPE search disabled: keep language search",
			pkg:            pkg.Package{Name: gnuTarName, Version: "1.35", CPEs: []cpe.CPE{gnuTarCPE}},
			includeCPEs:    false,
			wantNameSearch: true,
		},
		{
			name:           "language set, CPEs present: keep language search",
			pkg:            pkg.Package{Name: gnuTarName, Version: "1.35", Language: syftPkg.JavaScript, CPEs: []cpe.CPE{gnuTarCPE}},
			includeCPEs:    true,
			wantNameSearch: true,
		},
		{
			name:           "language package type without language, CPEs present: keep language search",
			pkg:            pkg.Package{Name: gnuTarName, Version: "1.35", Type: syftPkg.NpmPkg, CPEs: []cpe.CPE{gnuTarCPE}},
			includeCPEs:    true,
			wantNameSearch: true,
		},
		{
			name:           "non-language package type, CPEs present: skip",
			pkg:            pkg.Package{Name: gnuTarName, Version: "1.35", Type: syftPkg.BinaryPkg, CPEs: []cpe.CPE{gnuTarCPE}},
			includeCPEs:    true,
			wantNameSearch: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := gnuTarStore()
			_, _, err := MatchPackageByEcosystemAndCPEs(store, tt.pkg, match.StockMatcher, tt.includeCPEs)
			require.NoError(t, err)
			if tt.wantNameSearch {
				assert.Positive(t, store.nameSearches)
			} else {
				assert.Zero(t, store.nameSearches)
			}
		})
	}
}

func TestHasLanguageEcosystem(t *testing.T) {
	assert.False(t, hasLanguageEcosystem(pkg.Package{}))
	assert.False(t, hasLanguageEcosystem(pkg.Package{Language: syftPkg.UnknownLanguage}))
	assert.False(t, hasLanguageEcosystem(pkg.Package{Type: syftPkg.BinaryPkg}))
	assert.True(t, hasLanguageEcosystem(pkg.Package{Language: syftPkg.JavaScript}))
	assert.True(t, hasLanguageEcosystem(pkg.Package{Type: syftPkg.NpmPkg}))
}
