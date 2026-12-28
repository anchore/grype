package javascript

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/internal/dbtest"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// TestMatcher_SBOMShapesOfScopedPackages scans SBOMs that each describe a scoped npm package
// (PURL pkg:npm/%40<scope>/<name>): hand-written SBOMs in shapes that lose the scope; the Mend
// file-name shape is modelled on grype#3757.
//
// Records:
//   - GHSA-67hx-6x53-jw92 (CVE-2023-45133) affects @babel/traverse < 7.23.2
//   - GHSA-rmvr-2pp2-xj38 (CVE-2025-25290) affects @octokit/request >= 1.0.0, < 8.4.1
//   - GHSA-7xfp-9c55-5vqj (CVE-2017-16026) affects the unscoped request >= 2.2.6, < 2.47.0 and
//     >= 2.49.0, < 2.68.0
func TestMatcher_SBOMShapesOfScopedPackages(t *testing.T) {
	type expected struct {
		vulnID     string
		searchedBy string
	}
	cases := []struct {
		sbom    string
		pkgName string // as syft decodes it
		expect  []expected
	}{
		{sbom: "babel-cdx-group-at.cdx.json", pkgName: "@babel/traverse", expect: []expected{{"GHSA-67hx-6x53-jw92", "@babel/traverse"}}},
		{sbom: "babel-cdx-name-scoped.cdx.json", pkgName: "@babel/traverse", expect: []expected{{"GHSA-67hx-6x53-jw92", "@babel/traverse"}}},
		{sbom: "babel-cdx-group-without-at.cdx.json", pkgName: "babel/traverse", expect: []expected{{"GHSA-67hx-6x53-jw92", "@babel/traverse"}}},
		{sbom: "babel-cdx-name-bare.cdx.json", pkgName: "traverse", expect: []expected{{"GHSA-67hx-6x53-jw92", "@babel/traverse"}}},
		{sbom: "babel-cdx-mend-tgz.cdx.json", pkgName: "@babel/traverse-7.23.0.tgz", expect: []expected{{"GHSA-67hx-6x53-jw92", "@babel/traverse"}}},
		{sbom: "babel-spdx-name-scoped.spdx.json", pkgName: "@babel/traverse", expect: []expected{{"GHSA-67hx-6x53-jw92", "@babel/traverse"}}},
		{sbom: "babel-spdx-name-bare.spdx.json", pkgName: "traverse", expect: []expected{{"GHSA-67hx-6x53-jw92", "@babel/traverse"}}},
		{sbom: "octokit-cdx-name-bare.cdx.json", pkgName: "request", expect: []expected{{"GHSA-rmvr-2pp2-xj38", "@octokit/request"}}},
		{sbom: "octokit-spdx-name-bare.spdx.json", pkgName: "request", expect: []expected{{"GHSA-rmvr-2pp2-xj38", "@octokit/request"}}},
		{
			// @octokit/request 2.4.2 named "request": 2.4.2 is also in the unscoped request's range
			sbom:    "octokit-2.4.2-in-request-range-cdx-name-bare.cdx.json",
			pkgName: "request",
			expect: []expected{
				{"GHSA-rmvr-2pp2-xj38", "@octokit/request"},
				// known FP (advisory is for unscoped request); kept because the package's own name is
				// still searched
				{"GHSA-7xfp-9c55-5vqj", "request"},
			},
		},
		{
			// name and PURL agree, so one search
			sbom:    "request-unscoped-control.cdx.json",
			pkgName: "request",
			expect:  []expected{{"GHSA-7xfp-9c55-5vqj", "request"}},
		},
	}

	for _, c := range cases {
		t.Run(c.sbom, func(t *testing.T) {
			p := dbtest.PackageFromSBOM(t, filepath.Join("testdata", "sbom-shapes", c.sbom), syftPkg.NpmPkg)
			require.Equal(t, c.pkgName, p.Name, "unexpected name decoded from the SBOM")

			dbtest.DBs(t, "npm-scope-handling").
				SelectOnly(
					"github:npm/GHSA-67hx-6x53-jw92",
					"github:npm/GHSA-rmvr-2pp2-xj38",
					"github:npm/GHSA-7xfp-9c55-5vqj",
				).
				Run(func(t *testing.T, db *dbtest.DB) {
					matcher := NewJavascriptMatcher(MatcherConfig{})
					findings := db.Match(t, matcher, p)
					for _, e := range c.expect {
						findings.SelectMatch(e.vulnID).
							SelectDetailByType(match.ExactDirectMatch).
							AsEcosystemSearch().
							SearchedByName(e.searchedBy)
					}
				})
		})
	}
}
