package apk

import (
	"testing"

	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/internal/ignorereasons"
	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/grype/internal/dbtest"
	"github.com/anchore/syft/syft/artifact"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// Requirement 2 of the switch from Chainguard's secdb feed to its OSV feed: a new client tells
// architecture-specific fixed versions apart.
//
// The chainguard-osv-arch fixture has, for CVE-2026-61001, a Chainguard OSV record for archpkg on x86_64
// fixed at 1.0.0-r2 (A) and one on aarch64 fixed at 1.0.0-r5 (B). Both are renamed to the CVE at build
// time. For CVE-2026-61002, rollpkg has two records per arch (x86_64: fixed at A and a false positive;
// aarch64: fixed at B and fixed at 1.0.0-r1), each kept as its own row and settled at match time.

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

// assertPerArchFixes runs the version-between-A-and-B and version-below-A cases for one package and CVE.
// alsoIgnoredBy names ignore reasons expected beside the fixed one on x86_64 between A and B (e.g. a
// false positive there adds a NAK ignore).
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

// A package with no arch (e.g. from an SBOM without one) satisfies every arch qualifier (the qualifier is
// inert when the package has no arch, grype/pkg/qualifier/architecture), so both rows apply. Current
// behavior, pinned here: between A and B the version is still vulnerable to the aarch64 row and fixed by
// the x86_64 row; a row the version is vulnerable to wins over a fixed one for the same vulnerability
// (internal.SplitVulnerable), so the package is reported vulnerable with B, the later fix, and gets no
// fixed ignore. This is the conservative answer for a package whose arch is unknown.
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
