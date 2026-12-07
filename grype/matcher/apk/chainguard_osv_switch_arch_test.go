package apk

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/internal/ignorereasons"
	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/grype/internal/dbtest"
	"github.com/anchore/syft/syft/artifact"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// A new client tells architecture-specific fixed versions apart. The chainguard-osv-arch fixture has, for
// CVE-2026-61001, archpkg fixed at 1.0.0-r2 (A) on x86_64 and at 1.0.0-r5 (B) on aarch64. For CVE-2026-61002,
// rollpkg has two records per arch (x86_64: fixed at A and a false positive; aarch64: fixed at B and at 1.0.0-r1).

const (
	archFixA = "1.0.0-r2"
	archFixB = "1.0.0-r5"
	// between A and B: fixed on x86_64, still vulnerable on aarch64
	archBetween = "1.0.0-r3"
	// below A: vulnerable on both
	archBelow = "1.0.0-r1"
)

func archPackage(name, version, arch string, id pkg.ID) pkg.Package {
	b := dbtest.NewPackage(name, version, syftPkg.ApkPkg).
		WithID(id).
		WithDistro(dbtest.ChainguardRolling)
	if arch != "" {
		b = b.WithArchitecture(arch)
	}
	return b.Build()
}

// assertPerArchFixes runs the between-A-and-B and below-A cases. alsoIgnoredBy names ignore reasons
// expected beside the fixed one on x86_64 between A and B.
func assertPerArchFixes(t *testing.T, d *dbtest.DB, name, cve string, alsoIgnoredBy ...string) {
	t.Helper()
	m := Matcher{}

	t.Run("between A and B on x86_64: fixed, no finding", func(t *testing.T) {
		id := pkg.ID(name + "-x86")
		findings := d.Match(t, &m, archPackage(name, archBetween, "x86_64", id))
		findings.DoesNotHaveAnyVulnerabilities(cve)
		ignores := findings.Ignores()
		for _, reason := range append([]string{ignorereasons.DistroFixed}, alsoIgnoredBy...) {
			ignores.SelectRelatedPackageIgnore(reason, cve).
				ForPackage(id).
				WithRelationshipType(artifact.OwnershipByFileOverlapRelationship)
		}
	})

	t.Run("between A and B on aarch64: vulnerable, fix B", func(t *testing.T) {
		findings := d.Match(t, &m, archPackage(name, archBetween, "aarch64", pkg.ID(name+"-arm")))
		f := findings.SelectMatch(cve).HasFix(vulnerability.FixStateFixed, archFixB)
		f.SelectDetailByDistro("chainguard", db.CGALabelVersion, "< "+archFixB+" (apk)").HasMatchType(match.ExactDirectMatch)
		findings.Ignores().IsEmpty()
	})

	t.Run("below A on x86_64: vulnerable, fix A", func(t *testing.T) {
		findings := d.Match(t, &m, archPackage(name, archBelow, "x86_64", pkg.ID(name+"-x86-old")))
		f := findings.SelectMatch(cve).HasFix(vulnerability.FixStateFixed, archFixA)
		f.SelectDetailByDistro("chainguard", db.CGALabelVersion, "< "+archFixA+" (apk)").HasMatchType(match.ExactDirectMatch)
		findings.Ignores().IsEmpty()
	})

	t.Run("below A on aarch64: vulnerable, fix B", func(t *testing.T) {
		findings := d.Match(t, &m, archPackage(name, archBelow, "aarch64", pkg.ID(name+"-arm-old")))
		f := findings.SelectMatch(cve).HasFix(vulnerability.FixStateFixed, archFixB)
		f.SelectDetailByDistro("chainguard", db.CGALabelVersion, "< "+archFixB+" (apk)").HasMatchType(match.ExactDirectMatch)
		findings.Ignores().IsEmpty()
	})
}

func TestChainguardOSVSwitch_Req2_ArchSpecificFixedVersions(t *testing.T) {
	dbtest.DBs(t, "chainguard-osv-arch").
		SelectOnly("CGA-arch-0000-0001", "CGA-arch-0000-0002").
		Run(func(t *testing.T, d *dbtest.DB) {
			dbtest.AssertChainguardOSVLayout(t, d)
			assertPerArchFixes(t, d, "archpkg", "CVE-2026-61001")
		})
}

// Each record keeps its own row with its own arch and CGA, and each arch is settled separately.
func TestChainguardOSVSwitch_Req2_ArchRowsStayPerRecord(t *testing.T) {
	dbtest.DBs(t, "chainguard-osv-arch").
		SelectOnly("CGA-arch-0000-0003", "CGA-arch-0000-0004", "CGA-arch-0000-0005", "CGA-arch-0000-0006").
		Run(func(t *testing.T, d *dbtest.DB) {
			got := map[string]string{} // CGA -> arch and constraint
			for _, r := range dbtest.AssertChainguardOSVLayout(t, d) {
				require.Equal(t, "apk/rollpkg", r.Package)
				require.Equal(t, "CVE-2026-61002", r.Vulnerability)
				var blob db.PackageBlob
				require.NoError(t, json.Unmarshal([]byte(r.PackageBlob), &blob))
				require.NotNil(t, blob.Qualifiers)
				require.NotNil(t, blob.Qualifiers.Architecture)
				require.Len(t, blob.Ranges, 1)
				require.Len(t, blob.CVEs, 2, "the CVE and the row's own CGA, not the other records'")
				require.Equal(t, "CVE-2026-61002", blob.CVEs[0])
				got[blob.CVEs[1]] = *blob.Qualifiers.Architecture + " " + blob.Ranges[0].Version.Constraint
			}
			assert.Equal(t, map[string]string{
				"CGA-arch-0000-0003": "x86_64 < " + archFixA,
				"CGA-arch-0000-0004": "x86_64 < 0", // the false positive
				"CGA-arch-0000-0005": "aarch64 < " + archFixB,
				"CGA-arch-0000-0006": "aarch64 < 1.0.0-r1",
			}, got)

			// the x86_64 false positive also clears the files rollpkg owns there
			assertPerArchFixes(t, d, "rollpkg", "CVE-2026-61002", ignorereasons.DistroNAK)
		})
}

// A package with no arch satisfies every arch qualifier, so both rows apply and vulnerable wins: between A
// and B it is reported vulnerable with fix B. This is the conservative answer when the arch is unknown.
func TestChainguardOSVSwitch_Req2_NoArchPackageGetsBothRowsVulnerableWithLaterFix(t *testing.T) {
	dbtest.DBs(t, "chainguard-osv-arch").
		SelectOnly("CGA-arch-0000-0001", "CGA-arch-0000-0002").
		Run(func(t *testing.T, d *dbtest.DB) {
			m := Matcher{}
			findings := d.Match(t, &m, archPackage("archpkg", archBetween, "", pkg.ID("archpkg-noarch")))
			findings.SelectMatch("CVE-2026-61001").
				HasFix(vulnerability.FixStateFixed, archFixB).
				SelectDetailByDistro("chainguard", db.CGALabelVersion, "< "+archFixB+" (apk)").
				HasMatchType(match.ExactDirectMatch)
			findings.Ignores().IsEmpty()
		})
}
