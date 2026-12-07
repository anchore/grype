package apk

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/internal/dbtest"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// Vulnerable wins: a fixed or false-positive entry must not clear a package while an open entry shares
// its identifier or an alias.
//
// The chainguard-osv-vulnerable-wins fixture, all on vw/vwa x86_64:
//   - CVE-2026-63001: CGA-vwin-0000-0001 open, CGA-vwin-0000-0002 false positive
//   - CVE-2026-63002: CGA-vwin-0000-0003 open, CGA-vwin-0000-0004 fixed at 1.0.0-r1
//   - alias variant on vwa: CGA-vwin-0000-0005 a false positive listing only GHSA-vwin-vwin-vwin (named
//     after it), CGA-vwin-0000-0006 open listing CVE-2026-63003 and that GHSA (named after the CVE)
//   - NVD CVE-2026-63001, -63002 on cpe:2.3:a:vw:vw and CVE-2026-63003 on cpe:2.3:a:vwa:vwa

func vwPackage(name, version string, id pkg.ID) pkg.Package {
	return dbtest.NewPackage(name, version, syftPkg.ApkPkg).
		WithID(id).
		WithDistro(dbtest.ChainguardRolling).
		WithArchitecture("x86_64").
		WithCPE("cpe:2.3:a:" + name + ":" + name + ":1.0.0:*:*:*:*:*:*:*").
		Build()
}

// The chainguard-resolved-and-open fixture is built and searched in the OSV layout.
func TestChainguardOSVSwitch_Req4_Ported3798FixtureUsesOSVLayout(t *testing.T) {
	dbtest.DBs(t, "chainguard-resolved-and-open").Run(func(t *testing.T, d *dbtest.DB) {
		assert.NotEmpty(t, dbtest.AssertChainguardOSVLayout(t, d))
		assert.True(t, hasOSVRedirect(t, d))
		assert.Empty(t, dbtest.RowsAtLabel(t, d, "rolling"), "an OSV-only fixture has no secdb rows")
	})
}

// Two CGAs for the same CVE, package and arch stay two rows under the CVE handle, each with its own CGA.
func TestChainguardOSVSwitch_Req4_RecordsStaySeparateRowsUnderTheCVE(t *testing.T) {
	dbtest.DBs(t, "chainguard-osv-vulnerable-wins").
		SelectOnly("CGA-vwin-0000-0001", "CGA-vwin-0000-0002", "CGA-vwin-0000-0003", "CGA-vwin-0000-0004").
		Run(func(t *testing.T, d *dbtest.DB) {
			got := map[string][]string{} // CVE -> each row's own CGA
			for _, r := range dbtest.AssertChainguardOSVLayout(t, d) {
				require.Equal(t, "apk/vw", r.Package)
				require.Equal(t, "affected", r.Table)
				var blob db.PackageBlob
				require.NoError(t, json.Unmarshal([]byte(r.PackageBlob), &blob))
				require.Len(t, blob.CVEs, 2, "%s: a row carries the CVE and its own CGA only", r.Vulnerability)
				require.Equal(t, r.Vulnerability, blob.CVEs[0])
				got[r.Vulnerability] = append(got[r.Vulnerability], blob.CVEs[1])
			}
			for cve := range got {
				slices.Sort(got[cve])
			}
			assert.Equal(t, map[string][]string{
				"CVE-2026-63001": {"CGA-vwin-0000-0001", "CGA-vwin-0000-0002"},
				"CVE-2026-63002": {"CGA-vwin-0000-0003", "CGA-vwin-0000-0004"},
			}, got)
		})
}

// With an open entry the CVE is reported, the false positive or fix beside it produces no ignore, and the
// NVD result is folded into the Chainguard finding.
func TestChainguardOSVSwitch_Req4_OpenEntryNotClearedAtMatchTime(t *testing.T) {
	dbtest.DBs(t, "chainguard-osv-vulnerable-wins").
		SelectOnly("CGA-vwin-0000-0001", "CGA-vwin-0000-0002", "CGA-vwin-0000-0003", "CGA-vwin-0000-0004",
			"2026/cve-2026-63001", "2026/cve-2026-63002").
		Run(func(t *testing.T, d *dbtest.DB) {
			m := Matcher{}
			findings := d.Match(t, &m, vwPackage("vw", "1.0.0-r2", pkg.ID("vw")))
			for _, cve := range []string{"CVE-2026-63001", "CVE-2026-63002"} {
				findings.SelectMatch(cve).
					SelectDetailByDistro("chainguard", db.CGALabelVersion).
					HasMatchType(match.ExactDirectMatch)
			}
			findings.Ignores().IsEmpty()
		})
}

// control: the NVD records match vw by CPE on their own
func TestChainguardOSVSwitch_Req4_ControlNVDMatchesByCPE(t *testing.T) {
	dbtest.DBs(t, "chainguard-osv-vulnerable-wins").
		SelectOnly("2026/cve-2026-63001", "2026/cve-2026-63002").
		Run(func(t *testing.T, d *dbtest.DB) {
			m := Matcher{}
			findings := d.Match(t, &m, vwPackage("vw", "1.0.0-r2", pkg.ID("vw")))
			for _, cve := range []string{"CVE-2026-63001", "CVE-2026-63002"} {
				findings.SelectMatch(cve).SelectDetailByType(match.CPEMatch).AsCPESearch()
			}
		})
}
