package internal

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/pkg/qualifier"
	"github.com/anchore/grype/grype/pkg/qualifier/exactname"
	"github.com/anchore/grype/grype/vulnerability"
)

type originalNameQualifier string

func (q originalNameQualifier) Satisfied(p pkg.Package) (bool, error) {
	return p.Name == string(q), nil
}

func TestOnlyQualifiedPackagesForSearchIsolatesResolvedName(t *testing.T) {
	const (
		originalName = "artifact"
		searchedName = "example.org:artifact"
	)
	vuln := vulnerability.Vulnerability{
		PackageQualifiers: []qualifier.Qualifier{
			exactname.New(searchedName),
			originalNameQualifier(originalName),
		},
	}

	matched, _, err := OnlyQualifiedPackagesForSearch(
		pkg.Package{Name: originalName},
		searchedName,
	).MatchesVulnerability(vuln)
	require.NoError(t, err)
	require.True(t, matched, "only ExactName should receive the resolved search name")

	matched, _, err = OnlyQualifiedPackages(pkg.Package{Name: originalName}).MatchesVulnerability(vuln)
	require.NoError(t, err)
	require.False(t, matched, "the regular qualifier path must retain the cataloged package name")
}
