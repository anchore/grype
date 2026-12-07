package apk

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/internal/ignorereasons"
	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/internal/dbtest"
	"github.com/anchore/syft/syft/artifact"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// Requirement 5 of the switch from Chainguard's secdb feed to its OSV feed: a new client still searches
// NVD by CPE for Chainguard and Wolfi packages.
//
// Nothing drops it: the built-in rules (db.KnownSearchRules, grype/db/v6/data.go) drop the CPE search only
// for rapidfort-alpine, and the redirect rule (db.ChainguardOSVSearchRules) has no CPE replacement, so for a
// CPE search searchParts.cpeRuleSearch reports no change and the rule leaves the search as it is
// (grype/db/v6/search_rewrite.go, rewrite and cpeRuleSearch). TestChainguardOSV_SearchRewrites covers that
// rewrite on its own; this test runs the apk matcher on a built DB.
//
// The chainguard-osv-cpe fixture has NVD CVE-2026-64001..64003 on cpe:2.3:a:cpepkg:cpepkg, a Chainguard
// record (with a Wolfi twin) fixing CVE-2026-64002 at 1.0.0-r1 for cpepkg x86_64, and one marking
// CVE-2026-64003 a false positive.
func TestChainguardOSVSwitch_Req5_NVDCPESearchedWithRedirectActive(t *testing.T) {
	for _, d := range []*distro.Distro{dbtest.ChainguardRolling, dbtest.WolfiRolling} {
		t.Run(string(d.Type), func(t *testing.T) {
			dbtest.DBs(t, "chainguard-osv-cpe").Run(func(t *testing.T, db *dbtest.DB) {
				dbtest.AssertChainguardOSVLayout(t, db)
				redirected := map[string]bool{}
				for _, r := range db.SearchRules(t) {
					if r.ReplacementDistroLabelVersion != nil && *r.ReplacementDistroLabelVersion == "cga" {
						redirected[r.MatchDistroName] = true
					}
				}
				require.True(t, redirected[string(d.Type)], "the redirect rule is active for %s", d.Type)

				id := pkg.ID("cpepkg-" + string(d.Type))
				p := dbtest.NewPackage("cpepkg", "1.0.0-r2", syftPkg.ApkPkg).
					WithID(id).
					WithDistro(d).
					WithArchitecture("x86_64").
					WithCPE("cpe:2.3:a:cpepkg:cpepkg:1.0.0:*:*:*:*:*:*:*").
					Build()

				findings := db.Match(t, &Matcher{}, p)

				// unsettled: no Chainguard record, the NVD CPE finding is reported
				findings.SelectMatch("CVE-2026-64001").
					SelectDetailByType(match.CPEMatch).
					AsCPESearch()

				// settled: the Chainguard fix and false positive keep their NVD results from being reported
				findings.DoesNotHaveAnyVulnerabilities("CVE-2026-64002", "CVE-2026-64003")
				ignores := findings.Ignores()
				ignores.SelectRelatedPackageIgnores(ignorereasons.DistroFixed, "CVE-2026-64002", "CVE-2026-64003").
					ForPackage(id).
					WithRelationshipType(artifact.OwnershipByFileOverlapRelationship)
				ignores.SelectRelatedPackageIgnore(ignorereasons.DistroNAK, "CVE-2026-64003").
					ForPackage(id).
					WithRelationshipType(artifact.OwnershipByFileOverlapRelationship)
			})
		})
	}
}

// control: without the Chainguard records, all three NVD records are found by CPE (so the settled ones
// above were found and then settled, not missed)
func TestChainguardOSVSwitch_Req5_ControlNVDFindsAllThreeByCPE(t *testing.T) {
	dbtest.DBs(t, "chainguard-osv-cpe").
		SelectOnly("2026/cve-2026-64001", "2026/cve-2026-64002", "2026/cve-2026-64003").
		Run(func(t *testing.T, db *dbtest.DB) {
			p := dbtest.NewPackage("cpepkg", "1.0.0-r2", syftPkg.ApkPkg).
				WithDistro(dbtest.ChainguardRolling).
				WithArchitecture("x86_64").
				WithCPE("cpe:2.3:a:cpepkg:cpepkg:1.0.0:*:*:*:*:*:*:*").
				Build()
			findings := db.Match(t, &Matcher{}, p)
			for _, cve := range []string{"CVE-2026-64001", "CVE-2026-64002", "CVE-2026-64003"} {
				findings.SelectMatch(cve).SelectDetailByType(match.CPEMatch).AsCPESearch()
			}
		})
}
