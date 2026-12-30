package python

import (
	"testing"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/grype/internal/dbtest"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// TestMatcher_SealSealedPackages: a Seal Security build of a package (a sealed package), renamed
// (seal-requests) or upstream-named with a sealed version (requests 2.31.0+sp2), is searched by Seal's
// records in place of the upstream records. The GHSA reports every sealed build of requests 2.31.0
// vulnerable to CVE-2024-47081, which Seal fixed in 2.31.0+sp2.
func TestMatcher_SealSealedPackages(t *testing.T) {
	const (
		ghsa           = "GHSA-9hjg-9r4m-mvj7"
		sealedFixedCVE = "CVE-2024-47081" // fixed in 2.31.0+sp2
		sealedOpenCVE  = "CVE-2026-25645" // fixed in 2.31.0+sp5
		sealNamespace  = "seal:language:python-seal"
	)

	dbtest.DBs(t, "seal").Run(func(t *testing.T, db *dbtest.DB) {
		matcher := NewPythonMatcher(MatcherConfig{})
		pkgAt := func(name, version string) pkg.Package {
			return dbtest.NewPackage(name, version, syftPkg.PythonPkg).WithLanguage(syftPkg.Python).Build()
		}

		t.Run("an upstream build matches the GHSA", func(t *testing.T) {
			p := pkgAt("requests", "2.31.0")
			db.Match(t, matcher, p).
				SelectMatch(ghsa).
				SelectDetailByType(match.ExactDirectMatch).
				AsEcosystemSearch()
		})

		t.Run("a sealed build before Seal's fix matches Seal's records alone", func(t *testing.T) {
			p := pkgAt("requests", "2.31.0+sp1")
			findings := db.Match(t, matcher, p)
			findings.SelectMatch(sealedFixedCVE).
				InNamespace(sealNamespace).
				HasFix(vulnerability.FixStateFixed).
				SelectDetailByType(match.ExactDirectMatch).
				AsEcosystemSearch()
			findings.SelectMatch(sealedOpenCVE).
				InNamespace(sealNamespace).
				HasFix(vulnerability.FixStateFixed, "2.31.0+sp5").
				SelectDetailByType(match.ExactDirectMatch).
				AsEcosystemSearch()
		})

		t.Run("a sealed build with Seal's fix does not match the GHSA", func(t *testing.T) {
			p := pkgAt("requests", "2.31.0+sp2")
			db.Match(t, matcher, p).
				SelectMatch(sealedOpenCVE).
				InNamespace(sealNamespace).
				SelectDetailByType(match.ExactDirectMatch).
				AsEcosystemSearch()
		})

		t.Run("a renamed sealed build matches Seal's records alone", func(t *testing.T) {
			p := pkgAt("seal-requests", "2.31.0+sp2")
			db.Match(t, matcher, p).
				SelectMatch(sealedOpenCVE).
				InNamespace(sealNamespace).
				SelectDetailByType(match.ExactDirectMatch).
				AsEcosystemSearch()
		})

		t.Run("a sealed build with every Seal fix is clean", func(t *testing.T) {
			p := pkgAt("requests", "2.31.0+sp5")
			db.Match(t, matcher, p).IsEmpty()
		})
	})
}
