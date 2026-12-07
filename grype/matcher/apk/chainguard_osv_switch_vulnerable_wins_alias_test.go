package apk

import (
	"testing"

	"github.com/stretchr/testify/require"

	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/internal/dbtest"
)

// Alias variant: the false positive is named after a GHSA that the open record (named after the CVE) also
// lists. The names differ, so the build does not roll them up; the rule holds at match time, where
// nakIgnores (matcher.go) drops any NAK sharing an identifier or alias with a vulnerable distro result.
func TestChainguardOSVSwitch_Req4_OpenEntryNotClearedByFalsePositiveUnderAlias(t *testing.T) {
	dbtest.DBs(t, "chainguard-osv-vulnerable-wins").
		SelectOnly("CGA-vwin-0000-0005", "CGA-vwin-0000-0006", "2026/cve-2026-63003").
		Run(func(t *testing.T, d *dbtest.DB) {
			byName := map[string]string{}
			for _, r := range dbtest.AssertChainguardOSVLayout(t, d) {
				byName[r.Vulnerability] = r.PackageBlob
			}
			require.Len(t, byName, 2, "one row per name: GHSA (false positive) and CVE (open)")

			m := Matcher{}
			findings := d.Match(t, &m, vwPackage("vwa", "1.0.0-r2", pkg.ID("vwa")))
			findings.SelectMatch("CVE-2026-63003").
				SelectDetailByDistro("chainguard", db.CGALabelVersion).
				HasMatchType(match.ExactDirectMatch)
			// the rule: no ignore while the open entry shares the false positive's identifier
			findings.Ignores().IsEmpty()
		})
}
