package v6

import (
	"fmt"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/db/internal/provider/unmarshal"
	"github.com/anchore/grype/grype/db/provider"
	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/build/transformers"
	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/internal/architecture"
	"github.com/anchore/grype/grype/matcher/apk"
	"github.com/anchore/grype/grype/pkg"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

const secdbCVE = "CVE-2026-0099"

// secdbEntry is a chainguard secdb row as the os transformer writes it: under the chainguard OS, with
// no qualifiers.
func secdbEntry(cve, pkgName string) transformers.RelatedEntries {
	state := providerState("chainguard")
	return transformers.RelatedEntries{
		VulnerabilityHandle: &db.VulnerabilityHandle{
			Name:       cve,
			ProviderID: state.Provider,
			Provider:   provider.Model(state),
			BlobValue:  &db.VulnerabilityBlob{ID: cve},
		},
		Provider: provider.Model(state),
		Related: []any{db.AffectedPackageHandle{
			Package:         &db.Package{Name: pkgName, Ecosystem: "apk"},
			OperatingSystem: &db.OperatingSystem{Name: "chainguard", ReleaseID: "chainguard", LabelVersion: "rolling"},
			BlobValue: &db.PackageBlob{
				CVEs:   []string{cve},
				Ranges: []db.Range{{Version: db.Version{Type: "apk", Constraint: "< 1.0.0-r1"}}},
			},
		}},
	}
}

func searchRules(t *testing.T, dir string) []db.SearchRule {
	t.Helper()
	reader, err := db.NewReader(db.Config{DBDirPath: dir})
	require.NoError(t, err)
	t.Cleanup(func() { _ = reader.Close() })
	return reader.GetSearchRules()
}

// redirectsIn describes the Chainguard OSV rules: the replace rule as "distro->distro@cga", the drop of
// origin searches as "distro origin dropped". Other distros' rules (RapidFort's built-in drops of source
// searches) are left out.
func redirectsIn(rules []db.SearchRule) []string {
	var out []string
	for _, r := range rules {
		switch {
		case r.MatchDistroName != "chainguard" && r.MatchDistroName != "wolfi":
		case r.ReplacementDistroLabelVersion != nil && *r.ReplacementDistroLabelVersion == db.CGALabelVersion:
			out = append(out, r.MatchDistroName+"->"+*r.ReplacementDistroName+"@"+*r.ReplacementDistroLabelVersion)
		case r.Action == db.SearchRuleDrop && r.MatchArchitecture == architecture.ArchSource:
			out = append(out, r.MatchDistroName+" origin dropped")
		}
	}
	sort.Strings(out)
	return out
}

// The writer emits a distro's rules only when it wrote Chainguard OSV rows for it: a rule pointing at a
// label with no rows would blank that distro for every client following it.
func TestWriter_ChainguardOSVRulesOnlyWithCGARows(t *testing.T) {
	wolfiRecord := cgRecord("CGA-3333-3333-3333", "baz", cveA)
	wolfiRecord.Affected[0].Package.Ecosystem = "Wolfi"
	wolfiRecord.Affected[0].Package.Purl = "pkg:apk/wolfi/baz?arch=x86_64"

	tests := []struct {
		name    string
		entries []transformers.RelatedEntries
		want    []string
	}{
		{
			name:    "today's secdb-only DB: no rules",
			entries: []transformers.RelatedEntries{secdbEntry(secdbCVE, "foo")},
		},
		{
			name:    "chainguard OSV rows: chainguard rules only",
			entries: append([]transformers.RelatedEntries{secdbEntry(secdbCVE, "foo")}, cgEntries(t, cgRecord("CGA-1111-1111-1111", "foo", cveA))...),
			want:    []string{"chainguard origin dropped", "chainguard->chainguard@cga"},
		},
		{
			name:    "chainguard and wolfi OSV rows: both distros' rules",
			entries: cgEntries(t, cgRecord("CGA-1111-1111-1111", "foo", cveA), wolfiRecord),
			want:    []string{"chainguard origin dropped", "chainguard->chainguard@cga", "wolfi origin dropped", "wolfi->wolfi@cga"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rules := searchRules(t, buildDB(t, tt.entries...))
			assert.Equal(t, tt.want, redirectsIn(rules))
			var distros []string
			for _, w := range tt.want {
				if d, ok := strings.CutSuffix(w, " origin dropped"); ok {
					distros = append(distros, d)
				}
			}
			// exactly the pair of each distro, as db.ChainguardOSVSearchRules defines it
			var want, got []db.SearchRule
			for _, d := range distros {
				want = append(want, db.ChainguardOSVSearchRules()[d]...)
			}
			for _, r := range rules {
				if r.MatchDistroName == "chainguard" || r.MatchDistroName == "wolfi" {
					got = append(got, r)
				}
			}
			assert.ElementsMatch(t, want, got)
			// the built-in rules are written to every DB, as before
			for _, known := range db.KnownSearchRules() {
				assert.Contains(t, rules, known)
			}
			for _, r := range rules {
				if r.ReplacementDistroLabelVersion != nil && *r.ReplacementDistroLabelVersion == db.CGALabelVersion {
					require.NotNil(t, r.ReplacementDistroName, "the rule names its distro, so the search is exact")
					assert.Equal(t, r.MatchDistroName, *r.ReplacementDistroName, "each distro is searched in its own rows")
				}
			}
		})
	}
}

// End to end through the real writer and the apk matcher: a DB holding chainguard's secdb rows and
// its OSV rows. This client follows the DB's rules, so it reports only the OSV rows, under the rolling
// namespace. On a secdb-only DB there are no rules, and it reports the secdb rows as today.
func TestWriter_ChainguardOSVApkMatcher(t *testing.T) {
	p := pkg.Package{
		ID:      pkg.ID("foo"),
		Name:    "foo",
		Version: "0.9.0-r0",
		Type:    syftPkg.ApkPkg,
		Distro:  distro.New(distro.Chainguard, "20230214", ""),
	}

	tests := []struct {
		name    string
		entries []transformers.RelatedEntries
		want    map[string]string
	}{
		{
			name:    "secdb-only DB: secdb rows, as today",
			entries: []transformers.RelatedEntries{secdbEntry(secdbCVE, "foo")},
			want:    map[string]string{secdbCVE: "chainguard:distro:chainguard:rolling"},
		},
		{
			name:    "secdb and OSV rows: OSV rows only",
			entries: append([]transformers.RelatedEntries{secdbEntry(secdbCVE, "foo")}, cgEntries(t, cgRecord("CGA-1111-1111-1111", "foo", cveA))...),
			want:    map[string]string{cveA: "chainguard:distro:chainguard:rolling"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vp := openProvider(t, buildDB(t, tt.entries...))
			matches, _, err := (&apk.Matcher{}).Match(vp, p)
			require.NoError(t, err)
			got := map[string]string{}
			for _, m := range matches {
				got[m.Vulnerability.ID] = m.Vulnerability.Namespace
			}
			assert.Equal(t, tt.want, got)
		})
	}
}

// The secdb and OSV records of one CVE come from the same provider ("chainguard"), and the OSV
// transformer renames CGAs to their CVE, so both handles have the same name and provider. The secdb
// row under chainguard must still read exactly what a secdb-only build gives it (released clients read
// it), whichever record arrives first; vunnel's results put the OSV records first (CGA- < CVE-).
//
// The store keys a handle on name, provider and blob, not dates. So:
//   - blobs differ (the real feeds: OSV carries a description, references, severities): two handles.
//   - blobs are identical: one handle. The name merger holds OSV entries until Close, so the secdb
//     handle is always written first and is the one kept: the secdb row is unchanged, and the OSV row
//     shares the secdb handle (losing only the OSV published date, which no matcher reads).
func TestWriter_ChainguardOSVSameCVEUnderOneProvider(t *testing.T) {
	published := time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC)
	osvRecord := func(details string) unmarshal.OSVVulnerability {
		r := cgRecord("CGA-1111-1111-1111", "foo", cveA)
		r.Details = details
		r.Published = published
		return r
	}

	for _, details := range []string{"an OSV description", ""} {
		for _, osvFirst := range []bool{true, false} {
			name := fmt.Sprintf("osv details %q, OSV first %v", details, osvFirst)
			t.Run(name, func(t *testing.T) {
				entries := []transformers.RelatedEntries{secdbEntry(cveA, "foo")}
				osvEntries := cgEntries(t, osvRecord(details))
				if osvFirst {
					entries = append(osvEntries, entries...)
				} else {
					entries = append(entries, osvEntries...)
				}

				reader, err := db.NewReader(db.Config{DBDirPath: buildDB(t, entries...)})
				require.NoError(t, err)
				t.Cleanup(func() { _ = reader.Close() })

				rowsUnder := func(label string) []db.AffectedPackageHandle {
					rows, err := reader.GetAffectedPackages(&db.PackageSpecifier{Name: "foo"}, &db.GetPackageOptions{
						PreloadOS:            true,
						PreloadVulnerability: true,
						PreloadBlob:          true,
						// exact, as the rule searches: the override would pin any label to "rolling"
						OSs: db.OSSpecifiers{{Name: "chainguard", LabelVersion: label, DisableAliasing: true}},
					})
					require.NoError(t, err)
					return rows
				}

				sec := rowsUnder("rolling")
				require.Len(t, sec, 1, "only the secdb row is at chainguard@rolling")
				require.NotNil(t, sec[0].Vulnerability)
				assert.Equal(t, cveA, sec[0].Vulnerability.Name)
				assert.Equal(t, &db.VulnerabilityBlob{ID: cveA}, sec[0].Vulnerability.BlobValue, "the secdb row keeps the secdb blob")
				assert.Nil(t, sec[0].Vulnerability.PublishedDate, "the secdb row keeps the secdb handle's dates")
				assert.Nil(t, sec[0].BlobValue.Qualifiers, "the secdb row is unqualified, as secdb writes it")

				osvRows := rowsUnder(db.CGALabelVersion)
				require.Len(t, osvRows, 1, "the OSV row is at chainguard@cga")
				require.NotNil(t, osvRows[0].Vulnerability)
				assert.Equal(t, cveA, osvRows[0].Vulnerability.Name)
				if details == "" {
					assert.Equal(t, sec[0].Vulnerability.ID, osvRows[0].Vulnerability.ID, "identical blobs share the secdb handle")
					return
				}
				assert.NotEqual(t, sec[0].Vulnerability.ID, osvRows[0].Vulnerability.ID, "the two feeds' records are separate handles")
				assert.Equal(t, details, osvRows[0].Vulnerability.BlobValue.Description)
				require.NotNil(t, osvRows[0].Vulnerability.PublishedDate)
				assert.True(t, published.Equal(*osvRows[0].Vulnerability.PublishedDate))
			})
		}
	}
}
