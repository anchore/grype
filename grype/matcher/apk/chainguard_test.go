package apk

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/clio"
	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/internal/ignorereasons"
	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/matcher/internal/result"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/presenter/models"
	"github.com/anchore/grype/grype/search"
	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/grype/grype/vulnerability/mock"
	"github.com/anchore/grype/internal/dbtest"
	"github.com/anchore/syft/syft/artifact"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// === which distros take the Chainguard path ===

// The Chainguard rules (chainguard.go) apply only to Chainguard and Wolfi. Given the same records, a NAK
// that shares an alias with an open entry still produces an ignore on other apk distros, as it did before
// Chainguard's OSV feed, and produces none on Wolfi and Chainguard.
func TestChainguardMatching_VulnerableWinsOverNAKOnlyOnChainguardAndWolfi(t *testing.T) {
	tests := []struct {
		name          string
		distro        *distro.Distro
		namespace     string
		wantNAKIgnore bool
	}{
		{name: "alpine", distro: distro.New(distro.Alpine, "3.20", ""), namespace: "alpine:distro:alpine:3.20", wantNAKIgnore: true},
		{name: "wolfi", distro: distro.New(distro.Wolfi, "", "rolling"), namespace: "wolfi:distro:wolfi:rolling"},
		{name: "chainguard", distro: distro.New(distro.Chainguard, "", "rolling"), namespace: "chainguard:distro:chainguard:rolling"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			open := vulnerability.Vulnerability{
				Reference:              vulnerability.Reference{ID: "CVE-2099-0001", Namespace: tt.namespace},
				PackageName:            "foo",
				Constraint:             version.MustGetConstraint("< 1.0.1-r0", version.ApkFormat),
				RelatedVulnerabilities: []vulnerability.Reference{{ID: "GHSA-aaaa-bbbb-cccc", Namespace: tt.namespace}},
			}
			nak := vulnerability.Vulnerability{
				Reference:   vulnerability.Reference{ID: "GHSA-aaaa-bbbb-cccc", Namespace: tt.namespace},
				PackageName: "foo",
				Constraint:  version.MustGetConstraint("< 0", version.ApkFormat),
			}
			p := pkg.Package{ID: pkg.ID("foo"), Name: "foo", Version: "1.0.0-r0", Type: syftPkg.ApkPkg, Distro: tt.distro}

			m := Matcher{}
			matches, ignores, err := m.Match(mock.VulnerabilityProvider(open, nak), p)
			require.NoError(t, err)

			require.Len(t, matches, 1)
			assert.Equal(t, "CVE-2099-0001", matches[0].Vulnerability.ID)

			var nakIgnored []string
			for _, ig := range ignores {
				if r, ok := ig.(match.IgnoreRelatedPackage); ok && r.Reason == ignorereasons.DistroNAK {
					nakIgnored = append(nakIgnored, r.VulnerabilityID)
				}
			}
			if tt.wantNAKIgnore {
				assert.Equal(t, []string{"GHSA-aaaa-bbbb-cccc"}, nakIgnored)
			} else {
				assert.Empty(t, nakIgnored)
			}
		})
	}
}

// === one fix state per finding ===

func TestResolveFix(t *testing.T) {
	jan := time.Date(2026, time.January, 1, 0, 0, 0, 0, time.UTC)
	fixed := func(v string, available ...vulnerability.FixAvailable) vulnerability.Fix {
		return vulnerability.Fix{State: vulnerability.FixStateFixed, Versions: []string{v}, Available: available}
	}
	state := func(s vulnerability.FixState) vulnerability.Fix { return vulnerability.Fix{State: s} }

	tests := []struct {
		name    string
		fixes   []vulnerability.Fix
		want    vulnerability.Fix
		changed bool
	}{
		{name: "one record is left alone", fixes: []vulnerability.Fix{fixed("1.0-r1")}},
		{name: "agreeing records are left alone", fixes: []vulnerability.Fix{state(vulnerability.FixStateWontFix), state(vulnerability.FixStateWontFix)}},
		{
			name:    "open beats fixed, and offers no fixed version",
			fixes:   []vulnerability.Fix{fixed("1.0-r5"), state(vulnerability.FixStateNotFixed)},
			want:    state(vulnerability.FixStateNotFixed),
			changed: true,
		},
		{
			name:    "open wont-fix beats fixed",
			fixes:   []vulnerability.Fix{state(vulnerability.FixStateWontFix), fixed("1.0-r5")},
			want:    state(vulnerability.FixStateWontFix),
			changed: true,
		},
		{
			name:    "wont-fix only when every open record is wont-fix: one pending fix keeps it not fixed",
			fixes:   []vulnerability.Fix{state(vulnerability.FixStateWontFix), state(vulnerability.FixStateNotFixed)},
			want:    state(vulnerability.FixStateNotFixed),
			changed: true,
		},
		{
			name:    "wont-fix only when every open record is wont-fix: one detection (no state) keeps it not fixed",
			fixes:   []vulnerability.Fix{state(vulnerability.FixStateWontFix), {}},
			want:    state(vulnerability.FixStateNotFixed),
			changed: true,
		},
		{
			name:    "only fixed records: the highest fix, with its availability",
			fixes:   []vulnerability.Fix{fixed("1.0-r10", vulnerability.FixAvailable{Version: "1.0-r10", Date: jan, Kind: "first-observed"}), fixed("1.0-r9")},
			want:    fixed("1.0-r10", vulnerability.FixAvailable{Version: "1.0-r10", Date: jan, Kind: "first-observed"}),
			changed: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, changed := resolveFix(tt.fixes)
			assert.Equal(t, tt.changed, changed)
			if tt.changed {
				assert.Equal(t, tt.want, got)
			}
		})
	}
}

// Other apk feeds, including Chainguard's secdb rows, keep each record's fix.
func TestResolveChainguardOSVFixStates_OnlyOSVRows(t *testing.T) {
	assert.Equal(t, db.CGALabelVersion, chainguardOSVLabel, "the matcher must recognize the label the DB writes")

	open := vulnerability.Fix{State: vulnerability.FixStateNotFixed}
	fixed := vulnerability.Fix{State: vulnerability.FixStateFixed, Versions: []string{"1.0-r5"}}
	searchedAt := func(distroType, version string) match.Details {
		return match.Details{{
			Type:       match.ExactDirectMatch,
			SearchedBy: match.DistroParameters{Distro: match.DistroIdentification{Type: distroType, Version: version}},
		}}
	}
	set := func(details match.Details) result.Set {
		vuln := func(fix vulnerability.Fix) vulnerability.Vulnerability {
			return vulnerability.Vulnerability{Reference: vulnerability.Reference{ID: "CVE-2026-0001", Namespace: "ns"}, Fix: fix}
		}
		return result.Set{"CVE-2026-0001": {
			{ID: "CVE-2026-0001", Vulnerabilities: []vulnerability.Vulnerability{vuln(open)}, Details: details},
			{ID: "CVE-2026-0001", Vulnerabilities: []vulnerability.Vulnerability{vuln(fixed)}, Details: details},
		}}
	}
	fixes := func(s result.Set) []vulnerability.Fix {
		var out []vulnerability.Fix
		for _, r := range s["CVE-2026-0001"] {
			for _, v := range r.Vulnerabilities {
				out = append(out, v.Fix)
			}
		}
		return out
	}

	for _, tc := range []struct {
		name    string
		details match.Details
		want    []vulnerability.Fix
	}{
		{"chainguard OSV rows resolve to one fix", searchedAt("chainguard", "cga"), []vulnerability.Fix{open, open}},
		{"wolfi OSV rows resolve to one fix", searchedAt("wolfi", "cga"), []vulnerability.Fix{open, open}},
		{"chainguard secdb rows are left alone", searchedAt("chainguard", ""), []vulnerability.Fix{open, fixed}},
		{"alpine rows are left alone", searchedAt("alpine", "3.18"), []vulnerability.Fix{open, fixed}},
		{"results without a distro search are left alone", nil, []vulnerability.Fix{open, fixed}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, fixes(resolveChainguardOSVFixStates(set(tc.details))))
		})
	}
}

// === open advisories win over fixes and false positives ===

// The chainguard-resolved-and-open fixture gives the package "bar" a resolved entry (a false positive or a
// fix) about one of its files and an open entry about another, for the same vulnerability.

func barPackage(id pkg.ID) pkg.Package {
	return dbtest.NewPackage("bar", "1.0.0-r2", syftPkg.ApkPkg).
		WithID(id).
		WithDistro(dbtest.ChainguardRolling).
		WithArchitecture("x86_64").
		Build()
}

// an open entry keeps the findings on owned files over a false positive for the same vulnerability
func TestChainguardMatching_OpenAdvisoryKeepsOwnedFindingsOverFalsePositive(t *testing.T) {
	dbtest.DBs(t, "chainguard-resolved-and-open").
		SelectOnly("chainguard:rolling/CGA-res0-0000-0001", "chainguard:rolling/CGA-res0-0000-0002").
		Run(func(t *testing.T, db *dbtest.DB) {
			matcher := Matcher{}
			findings := db.Match(t, &matcher, barPackage(pkg.ID("bar-fp-and-open")))
			findings.SelectMatch("CVE-2026-42001").
				SelectDetailByType(match.ExactDirectMatch).
				AsDistroSearch()
			findings.Ignores().IsEmpty()
		})
}

// an open entry keeps the findings on owned files over a fix for the same vulnerability
func TestChainguardMatching_OpenAdvisoryKeepsOwnedFindingsOverFix(t *testing.T) {
	dbtest.DBs(t, "chainguard-resolved-and-open").
		SelectOnly("chainguard:rolling/CGA-res0-0000-0004", "chainguard:rolling/CGA-res0-0000-0005").
		Run(func(t *testing.T, db *dbtest.DB) {
			matcher := Matcher{}
			findings := db.Match(t, &matcher, barPackage(pkg.ID("bar-fixed-and-open")))
			findings.SelectMatch("CVE-2026-42004").
				SelectDetailByType(match.ExactDirectMatch).
				AsDistroSearch()
			findings.Ignores().IsEmpty()
		})
}

// with no open entry for the vulnerability, a false positive still clears the files the package owns
func TestChainguardMatching_FalsePositiveAloneSuppressesOwnedFindings(t *testing.T) {
	dbtest.DBs(t, "chainguard-resolved-and-open").
		SelectOnly("chainguard:rolling/CGA-res0-0000-0003").
		Run(func(t *testing.T, db *dbtest.DB) {
			matcher := Matcher{}
			pkgID := pkg.ID("bar-fp-only")
			findings := db.Match(t, &matcher, barPackage(pkgID))
			findings.DoesNotHaveAnyVulnerabilities("CGA-res0-0000-0003", "CVE-2026-42003")
			ignores := findings.Ignores()
			ignores.SelectRelatedPackageIgnores(ignorereasons.DistroNAK, "CVE-2026-42003").
				ForPackage(pkgID).
				WithRelationshipType(artifact.OwnershipByFileOverlapRelationship)
			ignores.SelectRelatedPackageIgnores(ignorereasons.DistroFixed, "CVE-2026-42003").
				ForPackage(pkgID).
				WithRelationshipType(artifact.OwnershipByFileOverlapRelationship)
		})
}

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
func TestChainguardMatching_ResolvedAndOpenFixtureIsOSVOnly(t *testing.T) {
	dbtest.DBs(t, "chainguard-resolved-and-open").Run(func(t *testing.T, d *dbtest.DB) {
		assert.NotEmpty(t, dbtest.AssertChainguardOSVLayout(t, d))
		assert.True(t, hasChainguardOSVSearchRules(t, d))
		assert.Empty(t, dbtest.RowsAtLabel(t, d, "rolling"), "an OSV-only fixture has no secdb rows")
	})
}

// Two CGAs for the same CVE, package and arch stay two rows under the CVE handle, each with its own CGA.
func TestChainguardMatching_AdvisoriesForOneCVEStaySeparateRows(t *testing.T) {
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
func TestChainguardMatching_OpenAdvisoryWinsOverFixAndFalsePositive(t *testing.T) {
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
func TestChainguardMatching_NVDAloneMatchesOpenAdvisoryPackageByCPE(t *testing.T) {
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

// The false positive is named after a GHSA that the open record (named after the CVE) also lists.
func TestChainguardMatching_OpenAdvisoryWinsOverFalsePositiveNamedByAlias(t *testing.T) {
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
			// no ignore while the open entry shares the false positive's identifier
			findings.Ignores().IsEmpty()
		})
}

// One CVE, two CGAs: one "detection" (unknown), one "fix_not_planned" (wont-fix). The merged finding
// must not be wont-fix, or `--ignore-states wont-fix` would drop the detection.
func TestChainguardMatching_NotWontFixWhileAnyAdvisoryIsUndecided(t *testing.T) {
	dbtest.DBs(t, "chainguard-split-state").Run(func(t *testing.T, db *dbtest.DB) {
		matcher := Matcher{}
		p := dbtest.NewPackage("splitpkg", "1.0.0-r0", syftPkg.ApkPkg).
			WithDistro(dbtest.ChainguardRolling).
			WithArchitecture("x86_64").
			Build()

		findings := db.Match(t, &matcher, p)

		findings.SelectMatch("CVE-2026-39901").
			SelectDetailByType(match.ExactDirectMatch).
			AsDistroSearch()
		for _, m := range findings.Matches() {
			require.NotEqual(t, vulnerability.FixStateWontFix, m.Vulnerability.Fix.State,
				"one CGA is still in triage, so the merged finding must not be ignorable as wont-fix")
		}
	})
}

// === fixed versions per architecture ===

// With the search rules, architecture-specific fixed versions are told apart. The chainguard-osv-arch fixture has, for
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

func TestChainguardMatching_FixedVersionPerArchitecture(t *testing.T) {
	dbtest.DBs(t, "chainguard-osv-arch").
		SelectOnly("CGA-arch-0000-0001", "CGA-arch-0000-0002").
		Run(func(t *testing.T, d *dbtest.DB) {
			dbtest.AssertChainguardOSVLayout(t, d)
			assertPerArchFixes(t, d, "archpkg", "CVE-2026-61001")
		})
}

// Each record keeps its own row with its own arch and CGA, and each arch is settled separately.
func TestChainguardMatching_EachArchitectureSettledByItsOwnAdvisories(t *testing.T) {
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
func TestChainguardMatching_PackageWithoutArchitectureGetsLaterFix(t *testing.T) {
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

// CGA-sub0-0000-0003 in the chainguard-subpackages fixture is a false positive for "foo" on x86_64 only.

// an x86_64 false positive does not clear an aarch64 package
func TestChainguardMatching_NAKDoesNotApplyToOtherArchitecture(t *testing.T) {
	dbtest.DBs(t, "chainguard-subpackages").
		SelectOnly("CGA-sub0-0000-0003").
		Run(func(t *testing.T, db *dbtest.DB) {
			matcher := Matcher{}
			p := dbtest.NewPackage("foo", "1.2.3-r0", syftPkg.ApkPkg).
				WithDistro(dbtest.ChainguardRolling).
				WithArchitecture("aarch64").
				Build()

			findings := db.Match(t, &matcher, p)
			findings.IsEmpty()
			findings.Ignores().IsEmpty()
		})
}

// === origin packages are not searched ===

// With the search rules, a subpackage does not get the findings of its origin package's records.
//
// The chainguard-osv-origin fixture has the origin "ori" and its subpackage "ori-sub":
//   - CGA-orig-0000-0001: ori x86_64, open, CVE-2026-62001
//   - CGA-orig-0000-0002: ori-sub x86_64, open, CVE-2026-62002
//   - CGA-orig-0000-0003: ori x86_64, fixed at 1.0.0-r2, CVE-2026-62003
//   - CGA-orig-0000-0004: ori, open, CVE-2026-62004, with no arch (not a shape the feed has)
//   - chainguard:rolling/CVE-2026-62001: secdb record, ori fixed at 1.0.0-r9
//   - NVD CVE-2026-62001 and CVE-2026-62003 on cpe:2.3:a:ori:ori

func oriSub(version string) *dbtest.PackageBuilder {
	return dbtest.NewPackage("ori-sub", version, syftPkg.ApkPkg).
		WithDistro(dbtest.ChainguardRolling).
		WithArchitecture("x86_64").
		WithUpstream("ori", "")
}

// hasChainguardOSVSearchRules is true when the DB holds chainguard's replace and origin-drop search rules.
func hasChainguardOSVSearchRules(t *testing.T, d *dbtest.DB) bool {
	t.Helper()
	var replace, drop bool
	for _, r := range d.SearchRules(t) {
		if r.MatchDistroName != "chainguard" {
			continue
		}
		replace = replace || r.ReplacementDistroLabelVersion != nil && *r.ReplacementDistroLabelVersion == db.CGALabelVersion
		drop = drop || r.Action == db.SearchRuleDrop
	}
	return replace && drop
}

// searchLog records the searches a matcher runs on the DB, after the DB's search rules rewrite them.
type searchLog struct {
	*dbtest.DB
	searches [][]vulnerability.Criteria
}

func (l *searchLog) FindVulnerabilities(cs ...vulnerability.Criteria) ([]vulnerability.Vulnerability, error) {
	l.searches = append(l.searches, cs)
	return l.DB.FindVulnerabilities(cs...)
}

// distroSearchesFor are the distro searches run under the package name name.
func (l *searchLog) distroSearchesFor(name string) int {
	n := 0
	for _, cs := range l.searches {
		var named, byDistro bool
		for _, c := range cs {
			switch c := c.(type) {
			case *search.PackageNameCriteria:
				named = c.PackageName == name
			case *search.DistroCriteria:
				byDistro = true
			}
		}
		if named && byDistro {
			n++
		}
	}
	return n
}

func (l *searchLog) match(t *testing.T, p pkg.Package) *dbtest.FindingsAssertion {
	t.Helper()
	matches, ignores, err := (&Matcher{}).Match(l, p)
	require.NoError(t, err)
	return dbtest.AssertFindingsAndIgnores(t, matches, ignores, p)
}

func TestChainguardMatching_OriginNotSearched(t *testing.T) {
	t.Run("origin open and fixed records", func(t *testing.T) {
		dbtest.DBs(t, "chainguard-osv-origin").
			SelectOnly("CGA-orig-0000-0001", "CGA-orig-0000-0002", "CGA-orig-0000-0003", "CGA-orig-0000-0004").
			Run(func(t *testing.T, d *dbtest.DB) {
				require.True(t, hasChainguardOSVSearchRules(t, d))
				l := &searchLog{DB: d}

				// the origin's CGA-orig-0000-0003 is fixed at this version; searched, it would be a fixed ignore
				findings := l.match(t, oriSub("1.0.0-r3").Build())
				findings.SelectMatch("CVE-2026-62002").
					HasOnlyMatchTypes(match.ExactDirectMatch).
					SelectDetailByDistro("chainguard", db.CGALabelVersion)
				findings.Ignores().IsEmpty()

				assert.Zero(t, l.distroSearchesFor("ori"), "no distro search of the origin")
				assert.NotZero(t, l.distroSearchesFor("ori-sub"), "the subpackage itself is searched")
			})
	})

	t.Run("origin NAK", func(t *testing.T) {
		// chainguard-subpackages: CGA-sub0-0000-0003 is a false positive on the origin foo, x86_64
		dbtest.DBs(t, "chainguard-subpackages").
			SelectOnly("CGA-sub0-0000-0003").
			Run(func(t *testing.T, d *dbtest.DB) {
				require.True(t, hasChainguardOSVSearchRules(t, d))
				l := &searchLog{DB: d}

				findings := l.match(t, subpackage("foo-docs", "1.2.3-r0", "foo").Build())
				findings.IsEmpty()
				findings.Ignores().IsEmpty()
				assert.Zero(t, l.distroSearchesFor("foo"), "no distro or NAK search of the origin")
			})
	})

	// control: the origin's records still match the origin
	dbtest.DBs(t, "chainguard-osv-origin").
		SelectOnly("CGA-orig-0000-0001").
		Run(func(t *testing.T, d *dbtest.DB) {
			ori := dbtest.NewPackage("ori", "1.0.0-r1", syftPkg.ApkPkg).
				WithDistro(dbtest.ChainguardRolling).
				WithArchitecture("x86_64").
				Build()
			d.Match(t, &Matcher{}, ori).
				SelectMatch("CVE-2026-62001").
				SelectDetailByDistro("chainguard", db.CGALabelVersion).
				HasMatchType(match.ExactDirectMatch)
		})
}

// Architecture scoping alone would let an archless origin row reach every subpackage.
func TestChainguardMatching_OriginAdvisoryWithoutArchitectureDoesNotReachSubpackage(t *testing.T) {
	dbtest.DBs(t, "chainguard-osv-origin").
		SelectOnly("CGA-orig-0000-0004").
		Run(func(t *testing.T, d *dbtest.DB) {
			require.True(t, hasChainguardOSVSearchRules(t, d))
			findings := d.Match(t, &Matcher{}, oriSub("1.0.0-r1").Build())
			findings.IsEmpty()
			findings.Ignores().IsEmpty()
		})
}

// Without the rule (secdb-only DB, or a client before the schema gate) the origin's secdb row is reported
// as an indirect match.
func TestChainguardMatching_WithoutSearchRulesOriginRecordsReachSubpackage(t *testing.T) {
	m := Matcher{}

	t.Run("secdb-only DB: no rule, origin's secdb row reaches the subpackage", func(t *testing.T) {
		dbtest.DBs(t, "chainguard-osv-origin").
			SelectOnly("chainguard:rolling/CVE-2026-62001").
			Run(func(t *testing.T, d *dbtest.DB) {
				require.False(t, hasChainguardOSVSearchRules(t, d))
				l := &searchLog{DB: d}
				l.match(t, oriSub("1.0.0-r1").Build()).
					SelectMatch("CVE-2026-62001").
					SelectDetailByDistro("chainguard", "").
					HasMatchType(match.ExactIndirectMatch)
				assert.NotZero(t, l.distroSearchesFor("ori"), "the origin is searched")
			})
	})

	dbtest.DBs(t, "chainguard-osv-origin").
		SelectOnly("chainguard:rolling/CVE-2026-62001", "CGA-orig-0000-0001", "CGA-orig-0000-0002").
		Run(func(t *testing.T, d *dbtest.DB) {
			require.True(t, hasChainguardOSVSearchRules(t, d))

			t.Run("following the rule: only the subpackage's own record", func(t *testing.T) {
				findings := d.Match(t, &m, oriSub("1.0.0-r1").Build())
				findings.SelectMatch("CVE-2026-62002").
					SelectDetailByDistro("chainguard", db.CGALabelVersion).
					HasMatchType(match.ExactDirectMatch)
				findings.Ignores().IsEmpty()
			})

			t.Run("ignoring the rule: the origin's secdb row, as today", func(t *testing.T) {
				d.MatchWithoutSearchRules(t, &m, oriSub("1.0.0-r1").Build()).
					SelectMatch("CVE-2026-62001").
					SelectDetailByDistro("chainguard", "").
					HasMatchType(match.ExactIndirectMatch)
			})
		})
}

// NVD is still searched by the origin's CPEs; such a result is settled only by the subpackage's own records.
func TestChainguardMatching_SubpackageNVDFindingsSettledOnlyByItsOwnAdvisories(t *testing.T) {
	m := Matcher{}
	withCPE := func(version string) pkg.Package {
		return oriSub(version).WithCPE("cpe:2.3:a:ori:ori-sub:1.0.0:*:*:*:*:*:*:*").Build()
	}

	t.Run("origin record open: only the NVD finding", func(t *testing.T) {
		dbtest.DBs(t, "chainguard-osv-origin").
			SelectOnly("CGA-orig-0000-0001", "2026/cve-2026-62001").
			Run(func(t *testing.T, d *dbtest.DB) {
				require.True(t, hasChainguardOSVSearchRules(t, d))
				findings := d.Match(t, &m, withCPE("1.0.0-r1"))
				findings.SelectMatch("CVE-2026-62001").
					HasOnlyMatchTypes(match.CPEMatch).
					SelectDetailByType(match.CPEMatch).
					AsCPESearch()
				findings.Ignores().IsEmpty()
			})
	})

	t.Run("origin record fixed: the NVD finding is reported, not settled", func(t *testing.T) {
		dbtest.DBs(t, "chainguard-osv-origin").
			SelectOnly("CGA-orig-0000-0003", "2026/cve-2026-62003").
			Run(func(t *testing.T, d *dbtest.DB) {
				require.True(t, hasChainguardOSVSearchRules(t, d))
				findings := d.Match(t, &m, withCPE("1.0.0-r3"))
				findings.SelectMatch("CVE-2026-62003").
					HasOnlyMatchTypes(match.CPEMatch).
					SelectDetailByType(match.CPEMatch).
					AsCPESearch()
				findings.Ignores().IsEmpty()
			})
	})
}

// The chainguard-subpackages fixture holds Chainguard OSV entries for the origin package "foo", one for
// "bar", and one filed on the subpackage "foo-docs". Every entry carries an architecture, as every
// Chainguard OSV entry does. Some set applies_to_subpackages=false, which grype does not read: the search
// rule dropping origin searches keeps an origin's entries off its subpackages. NVD describes the "foo" CPE.

func subpackage(name, version, origin string) *dbtest.PackageBuilder {
	return dbtest.NewPackage(name, version, syftPkg.ApkPkg).
		WithDistro(dbtest.ChainguardRolling).
		WithArchitecture("x86_64").
		WithUpstream(origin, "")
}

// an open entry scoped to the origin package does not reach a subpackage that names it as origin
func TestChainguardMatching_OriginOpenAdvisoryDoesNotReachSubpackage(t *testing.T) {
	dbtest.DBs(t, "chainguard-subpackages").
		SelectOnly("CGA-sub0-0000-0001").
		Run(func(t *testing.T, db *dbtest.DB) {
			matcher := Matcher{}
			p := subpackage("foo-docs", "1.2.3-r0", "foo").Build()

			findings := db.Match(t, &matcher, p)
			findings.IsEmpty()
			findings.Ignores().IsEmpty()
		})
}

// the same entry still matches the origin package it names
func TestChainguardMatching_OriginOpenAdvisoryMatchesOrigin(t *testing.T) {
	dbtest.DBs(t, "chainguard-subpackages").
		SelectOnly("CGA-sub0-0000-0001").
		Run(func(t *testing.T, db *dbtest.DB) {
			matcher := Matcher{}
			p := dbtest.NewPackage("foo", "1.2.3-r0", syftPkg.ApkPkg).
				WithDistro(dbtest.ChainguardRolling).
				WithArchitecture("x86_64").
				Build()

			db.Match(t, &matcher, p).
				SelectMatch("CVE-2026-41001").
				SelectDetailByType(match.ExactDirectMatch).
				AsDistroSearch()
		})
}

// every Chainguard OSV entry names one binary apk, so even one without applies_to_subpackages stays
// with that apk
func TestChainguardMatching_AdvisoryWithoutSubpackageFlagDoesNotReachSubpackage(t *testing.T) {
	dbtest.DBs(t, "chainguard-subpackages").
		SelectOnly("CGA-sub0-0000-0004").
		Run(func(t *testing.T, db *dbtest.DB) {
			matcher := Matcher{}
			p := subpackage("bar-docs", "1.2.3-r0", "bar").Build()

			findings := db.Match(t, &matcher, p)
			findings.IsEmpty()
			findings.Ignores().IsEmpty()
		})
}

// a fixed entry scoped to the origin package does not clear files the subpackage owns
func TestChainguardMatching_OriginFixDoesNotSuppressSubpackageFindings(t *testing.T) {
	dbtest.DBs(t, "chainguard-subpackages").
		SelectOnly("CGA-sub0-0000-0007").
		Run(func(t *testing.T, db *dbtest.DB) {
			matcher := Matcher{}
			p := subpackage("foo-docs", "1.2.3-r2", "foo").Build()

			findings := db.Match(t, &matcher, p)
			findings.IsEmpty()
			findings.Ignores().IsEmpty()
		})
}

// the same fixed entry still clears the files the origin package owns
func TestChainguardMatching_OriginFixSuppressesOriginFindings(t *testing.T) {
	dbtest.DBs(t, "chainguard-subpackages").
		SelectOnly("CGA-sub0-0000-0007").
		Run(func(t *testing.T, db *dbtest.DB) {
			matcher := Matcher{}
			pkgID := pkg.ID("foo-past-fix")
			p := dbtest.NewPackage("foo", "1.2.3-r2", syftPkg.ApkPkg).
				WithID(pkgID).
				WithDistro(dbtest.ChainguardRolling).
				WithArchitecture("x86_64").
				Build()

			db.Match(t, &matcher, p).Ignores().
				SelectRelatedPackageIgnores(ignorereasons.DistroFixed, "CVE-2026-41007").
				ForPackage(pkgID).
				WithRelationshipType(artifact.OwnershipByFileOverlapRelationship)
		})
}

// a false-positive entry scoped to the origin package produces no NAK ignore on the subpackage
func TestChainguardMatching_OriginNAKDoesNotSuppressSubpackageFindings(t *testing.T) {
	dbtest.DBs(t, "chainguard-subpackages").
		SelectOnly("CGA-sub0-0000-0003").
		Run(func(t *testing.T, db *dbtest.DB) {
			matcher := Matcher{}
			p := subpackage("foo-docs", "1.2.3-r0", "foo").Build()

			findings := db.Match(t, &matcher, p)
			findings.IsEmpty()
			findings.Ignores().IsEmpty()
		})
}

// NVD is still searched by the origin package's name: with no Chainguard entry, the match is reported
func TestChainguardMatching_NVDSearchedByOriginCPE(t *testing.T) {
	dbtest.DBs(t, "chainguard-subpackages").
		SelectOnly("CVE-2026-41006").
		Run(func(t *testing.T, db *dbtest.DB) {
			matcher := Matcher{}
			p := subpackage("foo-docs", "1.2.3-r0", "foo").
				WithCPE("cpe:2.3:a:foo:foo-docs:1.2.3:*:*:*:*:*:*:*").
				Build()

			db.Match(t, &matcher, p).
				SelectMatch("CVE-2026-41006").
				SelectDetailByType(match.CPEMatch).
				AsCPESearch()
		})
}

// the origin package's fix does not settle the subpackage's NVD match; only its own entries do
func TestChainguardMatching_OriginFixDoesNotSettleSubpackageNVDFinding(t *testing.T) {
	dbtest.DBs(t, "chainguard-subpackages").
		SelectOnly("CGA-sub0-0000-0002", "CVE-2026-41002").
		Run(func(t *testing.T, db *dbtest.DB) {
			matcher := Matcher{}
			p := subpackage("foo-docs", "1.2.3-r2", "foo").
				WithCPE("cpe:2.3:a:foo:foo-docs:1.2.3:*:*:*:*:*:*:*").
				Build()

			findings := db.Match(t, &matcher, p)
			findings.SelectMatch("CVE-2026-41002").
				HasOnlyMatchTypes(match.CPEMatch).
				SelectDetailByType(match.CPEMatch).
				AsCPESearch()
			findings.Ignores().IsEmpty()
		})
}

// likewise the origin package's false positive does not settle the subpackage's NVD match
func TestChainguardMatching_OriginNAKDoesNotSettleSubpackageNVDFinding(t *testing.T) {
	dbtest.DBs(t, "chainguard-subpackages").
		SelectOnly("CGA-sub0-0000-0003", "CVE-2026-41003").
		Run(func(t *testing.T, db *dbtest.DB) {
			require.True(t, hasChainguardOSVSearchRules(t, db))
			matcher := Matcher{}
			p := subpackage("foo-docs", "1.2.3-r0", "foo").
				WithCPE("cpe:2.3:a:foo:foo-docs:1.2.3:*:*:*:*:*:*:*").
				Build()

			findings := db.Match(t, &matcher, p)
			findings.SelectMatch("CVE-2026-41003").
				HasOnlyMatchTypes(match.CPEMatch).
				SelectDetailByType(match.CPEMatch).
				AsCPESearch()
			findings.Ignores().IsEmpty()
		})
}

// the subpackage's own fixed entry settles the NVD match and clears the files the subpackage owns
func TestChainguardMatching_SubpackageFixSettlesItsNVDFinding(t *testing.T) {
	dbtest.DBs(t, "chainguard-subpackages").
		SelectOnly("CGA-sub0-0000-0005", "CVE-2026-41005").
		Run(func(t *testing.T, db *dbtest.DB) {
			require.True(t, hasChainguardOSVSearchRules(t, db))
			matcher := Matcher{}
			pkgID := pkg.ID("foo-docs-own-fix")
			p := subpackage("foo-docs", "1.2.3-r2", "foo").
				WithID(pkgID).
				WithCPE("cpe:2.3:a:foo:foo-docs:1.2.3:*:*:*:*:*:*:*").
				Build()

			findings := db.Match(t, &matcher, p)
			findings.DoesNotHaveAnyVulnerabilities("CVE-2026-41005", "CGA-sub0-0000-0005")
			findings.Ignores().
				SelectRelatedPackageIgnores(ignorereasons.DistroFixed, "CVE-2026-41005").
				ForPackage(pkgID).
				WithRelationshipType(artifact.OwnershipByFileOverlapRelationship)
		})
}

// === NVD is still searched by CPE ===

// With the search rules, NVD is still searched by CPE for Chainguard and Wolfi packages. The chainguard-osv-cpe fixture
// has NVD CVE-2026-64001..64003 on cpe:2.3:a:cpepkg:cpepkg, a Chainguard record fixing CVE-2026-64002 at
// 1.0.0-r1, and one marking CVE-2026-64003 a false positive.
func TestChainguardMatching_NVDStillSearchedByCPE(t *testing.T) {
	for _, d := range []*distro.Distro{dbtest.ChainguardRolling, dbtest.WolfiRolling} {
		t.Run(string(d.Type), func(t *testing.T) {
			dbtest.DBs(t, "chainguard-osv-cpe").Run(func(t *testing.T, db *dbtest.DB) {
				dbtest.AssertChainguardOSVLayout(t, db)
				replaced := map[string]bool{}
				for _, r := range db.SearchRules(t) {
					if r.ReplacementDistroLabelVersion != nil && *r.ReplacementDistroLabelVersion == "cga" {
						replaced[r.MatchDistroName] = true
					}
				}
				require.True(t, replaced[string(d.Type)], "the replace rule is active for %s", d.Type)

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

				// settled by the Chainguard fix and false positive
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

// control: without the Chainguard records, all three NVD records are found by CPE
func TestChainguardMatching_NVDAloneMatchesByCPE(t *testing.T) {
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

// === Chainguard's sample advisories ===

// Chainguard's sample vulnerabilities for the OSV migration, on unedited records from the feed:
//   - go-1.25 x86_64, CVE-2026-97030: ten CGAs. Two are open (fix_not_planned): CGA-h4wr-wh7j-3f34 on the
//     APK itself and CGA-9rx8-x8g9-2jc3 on the Go stdlib in the cover tool. Eight are false positives on
//     the stdlib in the other Go binaries.
//   - libxslt x86_64: CGA-j6x2-xhvh-29pw (CVE-2025-7425) and CGA-9hjr-hrh5-323f (CVE-2025-10911), both
//     open (pending_upstream_fix).
//   - binutils, CVE-2025-11840: CGA-7hrx-fpr7-mvvm fixed at 2.45.1-r0 on x86_64, CGA-fqr2-68mp-57xv fixed at
//     2.45.1-r1 on aarch64.

var (
	go125FalsePositiveCGAs = []string{
		"CGA-2rcp-8wqf-cw9j", "CGA-c3p2-3whv-546v", "CGA-cq46-mj4x-grgj", "CGA-j4qx-qwv4-9fx8",
		"CGA-q484-f24g-795j", "CGA-q6fm-px2g-5h95", "CGA-r4fg-c9vf-8pj8", "CGA-w6p9-m5m5-w4mh",
	}
	go125OpenCGAs = []string{"CGA-h4wr-wh7j-3f34", "CGA-9rx8-x8g9-2jc3"}
)

func examplePackage(name, version, arch string, id pkg.ID) pkg.Package {
	return dbtest.NewPackage(name, version, syftPkg.ApkPkg).
		WithID(id).
		WithDistro(dbtest.WolfiRolling).
		WithArchitecture(arch).
		Build()
}

// go-1.25: the ten rows of CVE-2026-97030 make one wont-fix finding relating only the open rows' CGAs.
//
// Open question to Chainguard: since open rows exist, the false positives build no ownership ignore, so
// Go stdlib findings on every binary go-1.25 owns stay reported. This pins that until they answer.
func TestChainguardMatching_ManyAdvisoriesMakeOneWontFixFinding(t *testing.T) {
	dbtest.DBs(t, "chainguard-osv-examples").
		SelectOnly(append(append([]string{}, go125OpenCGAs...), go125FalsePositiveCGAs...)...).
		Run(func(t *testing.T, d *dbtest.DB) {
			m := Matcher{}
			findings := d.Match(t, &m, examplePackage("go-1.25", "1.25.12-r1", "x86_64", pkg.ID("go-1.25")))
			f := findings.SelectMatch("CVE-2026-97030").
				InNamespace("wolfi:distro:wolfi:rolling").
				HasFix(vulnerability.FixStateWontFix).
				HasNoFixVersions().
				HasRelatedVulnerabilities("CVE-2026-97030", "GHSA-22jx-p735-qcpm", "GO-2026-6600",
					"CGA-h4wr-wh7j-3f34", "CGA-9rx8-x8g9-2jc3")
			f.SelectDetailByType(match.ExactDirectMatch).AsDistroSearch()
			// no ignores: see the open question above
			findings.Ignores().IsEmpty()
		})
}

// control: the false positives alone build ownership ignores for the CVE and its aliases, not the CGA ids.
func TestChainguardMatching_ManyFalsePositivesAloneSuppressOwnedFindings(t *testing.T) {
	dbtest.DBs(t, "chainguard-osv-examples").
		SelectOnly(go125FalsePositiveCGAs...).
		Run(func(t *testing.T, d *dbtest.DB) {
			m := Matcher{}
			id := pkg.ID("go-1.25-fp-only")
			findings := d.Match(t, &m, examplePackage("go-1.25", "1.25.12-r1", "x86_64", id))
			ignores := findings.Ignores()
			for _, reason := range []string{ignorereasons.DistroNAK, ignorereasons.DistroFixed} {
				ignores.SelectRelatedPackageIgnores(reason, "CVE-2026-97030", "GHSA-22jx-p735-qcpm", "GO-2026-6600").
					ForPackage(id).
					WithRelationshipType(artifact.OwnershipByFileOverlapRelationship)
			}
		})
}

// libxslt: both open advisories are reported with the search rules; the secdb rows have no entry for them, so a
// client not following the search rules reports nothing.
func TestChainguardMatching_AdvisoriesOnlyInOSVNeedSearchRules(t *testing.T) {
	dbtest.DBs(t, "chainguard-osv-examples").
		SelectOnly("CGA-j6x2-xhvh-29pw", "CGA-9hjr-hrh5-323f").
		Run(func(t *testing.T, d *dbtest.DB) {
			m := Matcher{}
			p := examplePackage("libxslt", "1.1.45-r5", "x86_64", pkg.ID("libxslt"))

			t.Run("with search rules", func(t *testing.T) {
				findings := d.Match(t, &m, p)
				findings.SelectMatch("CVE-2025-7425").
					HasFix(vulnerability.FixStateNotFixed).
					HasNoFixVersions().
					HasRelatedVulnerabilities("CVE-2025-7425", "GHSA-8c4w-j52q-j4jq", "CGA-j6x2-xhvh-29pw").
					SelectDetailByType(match.ExactDirectMatch).AsDistroSearch()
				findings.SelectMatch("CVE-2025-10911").
					HasFix(vulnerability.FixStateNotFixed).
					HasNoFixVersions().
					HasRelatedVulnerabilities("CVE-2025-10911", "GHSA-g23f-vwrr-7m5p", "CGA-9hjr-hrh5-323f").
					SelectDetailByType(match.ExactDirectMatch).AsDistroSearch()
			})

			t.Run("without search rules, as released clients (pinned to rolling)", func(t *testing.T) {
				d.MatchWithoutSearchRules(t, &m, p).IsEmpty()
			})
		})
}

// binutils 2.45.1-r0: fixed on x86_64, still vulnerable on aarch64, relating only that arch's CGA.
func TestChainguardMatching_FixedOnOneArchitectureVulnerableOnOther(t *testing.T) {
	dbtest.DBs(t, "chainguard-osv-examples").
		SelectOnly("CGA-7hrx-fpr7-mvvm", "CGA-fqr2-68mp-57xv").
		Run(func(t *testing.T, d *dbtest.DB) {
			m := Matcher{}

			t.Run("x86_64: fixed", func(t *testing.T) {
				id := pkg.ID("binutils-x86")
				findings := d.Match(t, &m, examplePackage("binutils", "2.45.1-r0", "x86_64", id))
				findings.DoesNotHaveAnyVulnerabilities("CVE-2025-11840")
				findings.Ignores().
					SelectRelatedPackageIgnores(ignorereasons.DistroFixed, "CVE-2025-11840", "GHSA-jp92-pqpq-f69p").
					ForPackage(id).
					WithRelationshipType(artifact.OwnershipByFileOverlapRelationship)
			})

			t.Run("aarch64: vulnerable, fixed at r1", func(t *testing.T) {
				findings := d.Match(t, &m, examplePackage("binutils", "2.45.1-r0", "aarch64", pkg.ID("binutils-arm")))
				findings.SelectMatch("CVE-2025-11840").
					HasFix(vulnerability.FixStateFixed, "2.45.1-r1").
					HasRelatedVulnerabilities("CVE-2025-11840", "GHSA-jp92-pqpq-f69p", "CGA-fqr2-68mp-57xv").
					SelectDetailByDistro("wolfi", "cga", "< 2.45.1-r1 (apk)").HasMatchType(match.ExactDirectMatch)
			})
		})
}

// In JSON output a finding relates only the CGAs of the rows that made it, each linked to its page.
func TestChainguardMatching_RelatedAdvisoriesLinkedInJSON(t *testing.T) {
	type related struct {
		ID         string   `json:"id"`
		DataSource string   `json:"dataSource"`
		Namespace  string   `json:"namespace"`
		URLs       []string `json:"urls"`
	}

	jsonRelated := func(t *testing.T, d *dbtest.DB, p pkg.Package) map[string]related {
		t.Helper()
		m := Matcher{}
		ms, _, err := m.Match(d, p)
		require.NoError(t, err)
		require.Len(t, ms, 1)

		doc, err := models.NewDocument(clio.Identification{}, []pkg.Package{p}, pkg.Context{}, match.NewMatches(ms...),
			nil, d, nil, nil, models.SortByPackage, false, nil)
		require.NoError(t, err)
		require.Len(t, doc.Matches, 1)

		raw, err := json.Marshal(doc.Matches[0])
		require.NoError(t, err)
		var out struct {
			RelatedVulnerabilities []related `json:"relatedVulnerabilities"`
		}
		require.NoError(t, json.Unmarshal(raw, &out))
		byID := map[string]related{}
		for _, r := range out.RelatedVulnerabilities {
			byID[r.ID] = r
		}
		return byID
	}

	dbtest.DBs(t, "chainguard-osv-examples").
		SelectOnly(append(append([]string{"CGA-j6x2-xhvh-29pw"}, go125OpenCGAs...), go125FalsePositiveCGAs...)...).
		Run(func(t *testing.T, d *dbtest.DB) {
			t.Run("go-1.25: the open rows' CGAs, none of the false positives'", func(t *testing.T) {
				got := jsonRelated(t, d, examplePackage("go-1.25", "1.25.12-r1", "x86_64", pkg.ID("go-1.25")))
				for _, cga := range go125OpenCGAs {
					url := "https://images.chainguard.dev/security/" + cga
					assert.Equal(t, related{ID: cga, DataSource: url, Namespace: "wolfi:distro:wolfi:rolling", URLs: []string{url}}, got[cga])
				}
				for _, cga := range go125FalsePositiveCGAs {
					assert.NotContains(t, got, cga, "a false positive's CGA did not make the finding")
				}
				assert.Contains(t, got, "CVE-2026-97030")
			})

			t.Run("libxslt", func(t *testing.T) {
				got := jsonRelated(t, d, examplePackage("libxslt", "1.1.45-r5", "x86_64", pkg.ID("libxslt")))
				url := "https://images.chainguard.dev/security/CGA-j6x2-xhvh-29pw"
				assert.Equal(t, related{ID: "CGA-j6x2-xhvh-29pw", DataSource: url, Namespace: "wolfi:distro:wolfi:rolling", URLs: []string{url}},
					got["CGA-j6x2-xhvh-29pw"])
			})
		})
}
