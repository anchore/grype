package python

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/internal/dbtest"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// pyjwt2130Advisories are the GHSA records in the mend-purl-names fixture whose ranges cover PyJWT
// 2.13.0. The fixture's other 9 PyJWT records do not cover it.
var pyjwt2130Advisories = []string{
	"GHSA-2gx3-rcp4-g85q",
	"GHSA-42vr-xj54-vc7v",
	"GHSA-8wjv-2p76-3863",
	"GHSA-9j54-fg26-wv3r",
	"GHSA-9v7f-9g4p-ffgj",
	"GHSA-ffc3-869f-jxw9",
	"GHSA-gvp8-978c-rx2q",
	"GHSA-hxm8-2xgr-2p9m",
	"GHSA-jwrc-g2q2-pq5p",
	"GHSA-p4g4-x82p-q773",
	"GHSA-pxh4-856f-4h89",
	"GHSA-r6x4-923q-g947",
	"GHSA-w2cx-738m-mc7w",
	"GHSA-w6j9-cwv2-h6wq",
	"GHSA-x33g-cr3x-6449",
}

// TestMatcher_MendSBOM is grype#3757. mend-pyjwt.cdx.json holds, verbatim, the component a Mend
// CycloneDX SBOM gave PyJWT 2.13.0 there. syft joins its group and name into a name that names no
// PyPI project; only its PURL names pyjwt.
func TestMatcher_MendSBOM(t *testing.T) {
	cases := []struct {
		sbom       string
		pkgName    string // as syft decodes it
		searchedBy string
	}{
		{sbom: "mend-pyjwt.cdx.json", pkgName: "PyJWT/pyjwt-2.13.0-py3-none-any.whl", searchedBy: "pyjwt"},
		{sbom: "pyjwt-plain-name.cdx.json", pkgName: "PyJWT", searchedBy: "PyJWT"},
	}

	for _, c := range cases {
		t.Run(c.sbom, func(t *testing.T) {
			p := dbtest.PackageFromSBOM(t, filepath.Join("testdata", "sbom", c.sbom), syftPkg.PythonPkg)
			require.Equal(t, c.pkgName, p.Name, "unexpected name decoded from the SBOM")

			dbtest.DBs(t, "mend-purl-names").Run(func(t *testing.T, db *dbtest.DB) {
				findings := db.Match(t, NewPythonMatcher(MatcherConfig{}), p)
				for _, id := range pyjwt2130Advisories {
					findings.SelectMatch(id).
						SelectDetailByType(match.ExactDirectMatch).
						AsEcosystemSearch().
						SearchedByName(c.searchedBy)
				}
			})
		})
	}
}
