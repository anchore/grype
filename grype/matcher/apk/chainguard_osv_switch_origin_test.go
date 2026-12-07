package apk

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/internal/ignorereasons"
	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/search"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/grype/internal/dbtest"
	"github.com/anchore/syft/syft/artifact"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// Requirement 3 of the switch from Chainguard's secdb feed to its OSV feed: a new client does not give a
// Wolfi or Chainguard subpackage the findings of its origin package's records.
//
// The chainguard-osv-origin fixture has the origin "ori" and its subpackage "ori-sub":
//   - CGA-orig-0000-0001: ori x86_64, open, CVE-2026-62001
//   - CGA-orig-0000-0002: ori-sub x86_64, open, CVE-2026-62002 (filed on the subpackage itself)
//   - CGA-orig-0000-0003: ori x86_64, fixed at 1.0.0-r2, CVE-2026-62003
//   - CGA-orig-0000-0004: ori, open, CVE-2026-62004, with no arch in its purl (not a shape the feed has)
//   - chainguard:rolling/CVE-2026-62001: today's secdb record, ori fixed at 1.0.0-r9
//   - NVD CVE-2026-62001 and CVE-2026-62003 on cpe:2.3:a:ori:ori
//
// The origin goes unsearched: the DB's drop rule for chainguard and wolfi (db.ChainguardOSVSearchRules,
// match_architecture = "src") drops every distro search for an apk's origin, so none of the origin's
// rows, whatever their arch, reaches the subpackage as a match, a fixed ignore or a NAK ignore. The drop
// excludes CPE searches, so NVD is still searched by the origin's CPEs; an NVD result reached that way
// is settled only by the subpackage's own records. On a DB without the rules (no OSV rows) the origin
// is searched, as today.

func oriSub(version string) *dbtest.PackageBuilder {
	return dbtest.NewPackage("ori-sub", version, syftPkg.ApkPkg).
		WithDistro(dbtest.ChainguardRolling).
		WithArchitecture("x86_64").
		WithUpstream("ori", "")
}

// hasOSVRedirect is true when the DB holds chainguard's redirect and origin drop rules.
func hasOSVRedirect(t *testing.T, d *dbtest.DB) bool {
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

// With the rules active, the origin is not searched in the distro feed at all: the subpackage gets only
// the record filed on itself, no indirect match, and no fixed or NAK ignore from the origin's records.
func TestChainguardOSVSwitch_Req3_OriginNotSearchedWithRule(t *testing.T) {
	t.Run("origin open and fixed records", func(t *testing.T) {
		dbtest.DBs(t, "chainguard-osv-origin").
			SelectOnly("CGA-orig-0000-0001", "CGA-orig-0000-0002", "CGA-orig-0000-0003", "CGA-orig-0000-0004").
			Run(func(t *testing.T, d *dbtest.DB) {
				require.True(t, hasOSVRedirect(t, d))
				l := &searchLog{DB: d}

				// at 1.0.0-r3 the origin's CGA-orig-0000-0003 is fixed: searched, it would be a fixed ignore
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
				require.True(t, hasOSVRedirect(t, d))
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

// An OSV row on the origin with no arch (not a shape the feed has) no longer reaches the subpackage.
// When the origin copy was marked arch "src" to keep arch-qualified rows off subpackages, a row with no
// arch passed that check and reached every subpackage; with the origin unsearched, nothing does.
func TestChainguardOSVSwitch_Req3_ArchlessOriginOSVRowDoesNotReachSubpackage(t *testing.T) {
	dbtest.DBs(t, "chainguard-osv-origin").
		SelectOnly("CGA-orig-0000-0004").
		Run(func(t *testing.T, d *dbtest.DB) {
			require.True(t, hasOSVRedirect(t, d))
			findings := d.Match(t, &Matcher{}, oriSub("1.0.0-r1").Build())
			findings.IsEmpty()
			findings.Ignores().IsEmpty()
		})
}

// Contrast: today's secdb-only DB has no rules, so the subpackage's origin is searched and its secdb row
// is reported as an indirect match. Same DB with the OSV records added: a client
// following the rule gets only the subpackage's own OSV record; one ignoring the rule (a client before
// the rule's schema gate) still gets the origin's secdb row. The rule is what changes the result.
func TestChainguardOSVSwitch_Req3_WithoutRuleOriginSearchStillReachesSubpackage(t *testing.T) {
	m := Matcher{}

	t.Run("secdb-only DB: no rule, origin's secdb row reaches the subpackage", func(t *testing.T) {
		dbtest.DBs(t, "chainguard-osv-origin").
			SelectOnly("chainguard:rolling/CVE-2026-62001").
			Run(func(t *testing.T, d *dbtest.DB) {
				require.False(t, hasOSVRedirect(t, d))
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
			require.True(t, hasOSVRedirect(t, d))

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

// NVD discloses against the origin's name, and the matcher still searches NVD by the origin's CPEs (the
// drop rule excludes CPE searches). With the origin unsearched in the distro feed, an NVD result reached
// that way is settled only by the subpackage's own Chainguard records: the origin's fixed or NAK'd
// record no longer settles it, and the NVD finding is reported.
func TestChainguardOSVSwitch_Req3_NVDViaOriginSettledOnlyBySubpackageRecords(t *testing.T) {
	m := Matcher{}
	withCPE := func(version string) pkg.Package {
		return oriSub(version).WithCPE("cpe:2.3:a:ori:ori-sub:1.0.0:*:*:*:*:*:*:*").Build()
	}

	t.Run("origin record open: only the NVD finding", func(t *testing.T) {
		dbtest.DBs(t, "chainguard-osv-origin").
			SelectOnly("CGA-orig-0000-0001", "2026/cve-2026-62001").
			Run(func(t *testing.T, d *dbtest.DB) {
				require.True(t, hasOSVRedirect(t, d))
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
				require.True(t, hasOSVRedirect(t, d))
				findings := d.Match(t, &m, withCPE("1.0.0-r3"))
				findings.SelectMatch("CVE-2026-62003").
					HasOnlyMatchTypes(match.CPEMatch).
					SelectDetailByType(match.CPEMatch).
					AsCPESearch()
				findings.Ignores().IsEmpty()
			})
	})

	t.Run("origin record NAK: the NVD finding is reported, not settled", func(t *testing.T) {
		// chainguard-subpackages: CGA-sub0-0000-0003 is a false positive on the origin foo for
		// CVE-2026-41003, which NVD discloses on cpe:2.3:a:foo:foo
		dbtest.DBs(t, "chainguard-subpackages").
			SelectOnly("CGA-sub0-0000-0003", "CVE-2026-41003").
			Run(func(t *testing.T, d *dbtest.DB) {
				require.True(t, hasOSVRedirect(t, d))
				p := subpackage("foo-docs", "1.2.3-r0", "foo").
					WithCPE("cpe:2.3:a:foo:foo-docs:1.2.3:*:*:*:*:*:*:*").
					Build()
				findings := d.Match(t, &m, p)
				findings.SelectMatch("CVE-2026-41003").
					HasOnlyMatchTypes(match.CPEMatch).
					SelectDetailByType(match.CPEMatch).
					AsCPESearch()
				findings.Ignores().IsEmpty()
			})
	})

	t.Run("the subpackage's own fixed record settles it", func(t *testing.T) {
		// chainguard-subpackages: CGA-sub0-0000-0005 fixes CVE-2026-41005 on foo-docs itself
		dbtest.DBs(t, "chainguard-subpackages").
			SelectOnly("CGA-sub0-0000-0005", "CVE-2026-41005").
			Run(func(t *testing.T, d *dbtest.DB) {
				require.True(t, hasOSVRedirect(t, d))
				pkgID := pkg.ID("foo-docs-own-fix")
				p := subpackage("foo-docs", "1.2.3-r2", "foo").
					WithID(pkgID).
					WithCPE("cpe:2.3:a:foo:foo-docs:1.2.3:*:*:*:*:*:*:*").
					Build()
				findings := d.Match(t, &m, p)
				findings.DoesNotHaveAnyVulnerabilities("CVE-2026-41005")
				findings.Ignores().
					SelectRelatedPackageIgnores(ignorereasons.DistroFixed, "CVE-2026-41005").
					ForPackage(pkgID).
					WithRelationshipType(artifact.OwnershipByFileOverlapRelationship)
			})
	})
}
