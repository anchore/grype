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

// A new client does not give a subpackage the findings of its origin package's records.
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

func TestChainguardOSVSwitch_Req3_OriginNotSearchedWithRule(t *testing.T) {
	t.Run("origin open and fixed records", func(t *testing.T) {
		dbtest.DBs(t, "chainguard-osv-origin").
			SelectOnly("CGA-orig-0000-0001", "CGA-orig-0000-0002", "CGA-orig-0000-0003", "CGA-orig-0000-0004").
			Run(func(t *testing.T, d *dbtest.DB) {
				require.True(t, hasOSVRedirect(t, d))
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

// Architecture scoping alone would let an archless origin row reach every subpackage.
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

// Without the rule (secdb-only DB, or a client before the schema gate) the origin's secdb row is reported
// as an indirect match.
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

// NVD is still searched by the origin's CPEs; such a result is settled only by the subpackage's own records.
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
