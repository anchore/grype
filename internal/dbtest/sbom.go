package dbtest

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/pkg"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// PackageFromSBOM decodes the SBOM file at path through grype's production
// package provider (the same path `grype sbom:<path>` takes) and returns its one
// package of type typ. Decoding through the real provider keeps the name syft
// derives from the SBOM's shape (e.g. a CycloneDX group joined to the name),
// which is what matcher tests of SBOM shapes exercise. Fails the test unless
// the SBOM holds exactly one package of that type.
func PackageFromSBOM(t testing.TB, path string, typ syftPkg.Type) pkg.Package {
	t.Helper()

	pkgs, _, _, err := pkg.Provide("sbom:"+path, pkg.ProviderConfig{})
	require.NoErrorf(t, err, "decoding sbom %q", path)

	var found []pkg.Package
	for _, p := range pkgs {
		if p.Type == typ {
			found = append(found, p)
		}
	}
	require.Lenf(t, found, 1, "expected exactly one %s package in %s", typ, path)
	return found[0]
}
