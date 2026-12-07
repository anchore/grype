package apk

import (
	"encoding/json"
	"testing"

	"github.com/anchore/clio"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/internal/ignorereasons"
	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/presenter/models"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/grype/internal/dbtest"
	"github.com/anchore/syft/syft/artifact"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// Chainguard's own examples of the OSV switch (the "Sample vulnerabilities to validate OSV migration"
// SBOMs they sent), on real records from the Chainguard OSV feed. The chainguard-osv-examples fixture
// holds, unedited:
//   - go-1.25 x86_64, CVE-2026-97030: ten CGAs. Two are open (fix_not_planned): CGA-h4wr-wh7j-3f34 on the
//     APK itself (/.PKGINFO) and CGA-9rx8-x8g9-2jc3 on the Go standard library in the cover tool. Eight are
//     false positives ("< 0") on the standard library in the other Go binaries go-1.25 ships.
//   - libxslt x86_64: CGA-j6x2-xhvh-29pw (CVE-2025-7425) and CGA-9hjr-hrh5-323f (CVE-2025-10911), both
//     open (pending_upstream_fix), with no fixed version.
//   - binutils, CVE-2025-11840: CGA-7hrx-fpr7-mvvm fixed at 2.45.1-r0 on x86_64, CGA-fqr2-68mp-57xv fixed at
//     2.45.1-r1 on aarch64.
//
// Each record names both distros (chainguard and wolfi); the merge renames it to its CVE, and each of its
// package rows carries the CVE, its GHSA/GO aliases and its own CGA.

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

// go-1.25 1.25.12-r1 on x86_64: the ten rows of CVE-2026-97030 make one finding. Both open rows are
// fix_not_planned, so it is wont-fix with no fixed version; it relates the two open rows' CGAs and none
// of the eight false positives'.
//
// PENDING (question to Chainguard): because open rows exist for the CVE on go-1.25, the false positives
// build no ownership ignore (vulnerable wins, anchore/grype#3798), so a Go stdlib finding for this CVE on
// every Go binary go-1.25 owns stays reported, not only on the cover tool's. This pins that current
// behaviour (no ignores) until Chainguard answers whether the per-binary false positives should clear
// the other binaries.
func TestChainguardOSVSwitch_Go125_MultiCGAOneFindingWontFix_OwnedBinariesStillReportedPendingChainguard(t *testing.T) {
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
			// no ignores: see PENDING above
			findings.Ignores().IsEmpty()
		})
}

// control: the eight false positives alone build ownership ignores for the CVE and its aliases (never
// for a CGA id, which no finding is reported under), and no finding.
func TestChainguardOSVSwitch_Go125_FalsePositivesAloneClearOwnedFiles(t *testing.T) {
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

// libxslt 1.1.45-r5: both open advisories are reported as not fixed on a new client, each relating its own
// CGA; a client that does not follow the search rules (released clients) is pinned to the secdb rows
// ("rolling"), which have no entry for an open advisory, so it reports nothing.
func TestChainguardOSVSwitch_Libxslt_OpenAdvisoriesNewClientOnly(t *testing.T) {
	dbtest.DBs(t, "chainguard-osv-examples").
		SelectOnly("CGA-j6x2-xhvh-29pw", "CGA-9hjr-hrh5-323f").
		Run(func(t *testing.T, d *dbtest.DB) {
			m := Matcher{}
			p := examplePackage("libxslt", "1.1.45-r5", "x86_64", pkg.ID("libxslt"))

			t.Run("new client", func(t *testing.T) {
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

			t.Run("old client (pinned to rolling)", func(t *testing.T) {
				d.MatchWithoutSearchRules(t, &m, p).IsEmpty()
			})
		})
}

// binutils 2.45.1-r0, CVE-2025-11840: fixed on x86_64 (fixed at 2.45.1-r0), still vulnerable on aarch64
// (fixed at 2.45.1-r1), relating only that arch's CGA.
func TestChainguardOSVSwitch_Binutils_ArchSplitFix(t *testing.T) {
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

// Presenter level: in grype's JSON output a Chainguard OSV finding lists, under relatedVulnerabilities,
// the CGAs of the rows that made it, each linked to its page on images.chainguard.dev, and not the CGAs
// of rows that did not (the go-1.25 false positives).
func TestChainguardOSVSwitch_JSONRelatedVulnerabilitiesLinkTheFindingsCGAs(t *testing.T) {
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
