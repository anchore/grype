package javascript

import (
	"testing"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/internal/dbtest"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// TestMatcher_SealSealedPackages: Seal's records of an upstream-named npm package are stored with the upstream
// records, as Chainguard Libraries' statements are, since a sealed version (jquery 1.12.4-sp2p2) can be
// another publisher's version. The package's own search finds both, and Seal's fix of a vulnerability is an
// unaffected record of the sealed builds from the fix on, which denies the upstream records of it. The GHSA
// reports every sealed build of jquery 1.12.4 vulnerable to CVE-2020-11022, which Seal fixed in
// 1.12.4-sp2p2. A renamed package (@seal-security/jquery) is searched by Seal's records alone.
func TestMatcher_SealSealedPackages(t *testing.T) {
	const (
		ghsa             = "GHSA-gxr4-xjj5-5px2"
		cve202011022     = "CVE-2020-11022" // fixed in 1.12.4-sp2p2
		cve201610707     = "CVE-2016-10707" // fixed in 1.12.4-sp3p3
		unaffected       = "UnaffectedPackageEntry"
		sealNamespace    = "seal:language:javascript"
		renamedNamespace = "seal:language:npm-seal"
	)

	dbtest.DBs(t, "seal").Run(func(t *testing.T, db *dbtest.DB) {
		matcher := NewJavascriptMatcher(MatcherConfig{})
		pkgAt := func(name, version string) pkg.Package {
			return dbtest.NewPackage(name, version, syftPkg.NpmPkg).WithLanguage(syftPkg.JavaScript).Build()
		}

		t.Run("an upstream build matches the GHSA", func(t *testing.T) {
			db.Match(t, matcher, pkgAt("jquery", "1.12.4")).
				SelectMatch(ghsa).
				SelectDetailByType(match.ExactDirectMatch).
				AsEcosystemSearch()
		})

		t.Run("a sealed build before Seal's fixes matches Seal's records and the GHSA", func(t *testing.T) {
			findings := db.Match(t, matcher, pkgAt("jquery", "1.12.4-sp1"))
			findings.SelectMatch(ghsa).
				SelectDetailByType(match.ExactDirectMatch).
				AsEcosystemSearch()
			findings.SelectMatch(cve202011022).
				InNamespace(sealNamespace).
				SelectDetailByType(match.ExactDirectMatch).
				AsEcosystemSearch()
			findings.SelectMatch(cve201610707).
				InNamespace(sealNamespace).
				SelectDetailByType(match.ExactDirectMatch).
				AsEcosystemSearch()
		})

		t.Run("Seal's fix denies the GHSA", func(t *testing.T) {
			const version = "1.12.4-sp2p2"
			findings := db.Match(t, matcher, pkgAt("jquery", version))
			findings.SelectMatch(cve201610707).
				InNamespace(sealNamespace).
				SelectDetailByType(match.ExactDirectMatch).
				AsEcosystemSearch()
			findings.Ignores().
				SelectIgnoreRule(unaffected, cve202011022).
				ForPackage("jquery", version).
				IncludesAliases()
		})

		t.Run("a sealed build with every Seal fix is clean", func(t *testing.T) {
			const version = "1.12.4-sp3p3"
			ignores := db.Match(t, matcher, pkgAt("jquery", version)).Ignores()
			ignores.SelectIgnoreRule(unaffected, cve202011022).ForPackage("jquery", version).IncludesAliases()
			ignores.SelectIgnoreRule(unaffected, cve201610707).ForPackage("jquery", version).IncludesAliases()
		})

		t.Run("another publisher's build with a sealed-looking version finds no Seal record", func(t *testing.T) {
			db.Match(t, matcher, pkgAt("jquery", "1.12.5-sp1")).
				SelectMatch(ghsa).
				SelectDetailByType(match.ExactDirectMatch).
				AsEcosystemSearch()
		})

		t.Run("a renamed sealed build matches Seal's records alone", func(t *testing.T) {
			db.Match(t, matcher, pkgAt("@seal-security/jquery", "1.12.4-sp2p2")).
				SelectMatch(cve201610707).
				InNamespace(renamedNamespace).
				SelectDetailByType(match.ExactDirectMatch).
				AsEcosystemSearch()
		})
	})
}
