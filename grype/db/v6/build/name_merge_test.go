package v6

import (
	"fmt"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/build/transformers"
)

func timePtr(t time.Time) *time.Time { return &t }

// mergeableEntry builds the shape the chainguard transformer emits.
func mergeableEntry(name, provider, cga string, published, modified time.Time, aliases []string, refs []db.Reference, sevs []db.Severity) transformers.RelatedEntries {
	return transformers.RelatedEntries{
		MergeByName: true,
		VulnerabilityHandle: &db.VulnerabilityHandle{
			Name:          name,
			Status:        db.VulnerabilityActive,
			ProviderID:    provider,
			PublishedDate: timePtr(published),
			ModifiedDate:  timePtr(modified),
			BlobValue: &db.VulnerabilityBlob{
				ID:         name,
				Aliases:    aliases,
				References: refs,
				Severities: sevs,
			},
		},
		Related: []any{
			db.AffectedPackageHandle{
				Package:   &db.Package{Name: "demo", Ecosystem: "Chainguard"},
				BlobValue: &db.PackageBlob{CVEs: []string{name, cga}},
			},
		},
	}
}

func TestNameMerger_FoldsRecordsSharingAName(t *testing.T) {
	m := newNameMerger()

	jan := time.Date(2026, time.January, 10, 0, 0, 0, 0, time.UTC)
	mar := time.Date(2026, time.March, 2, 0, 0, 0, 0, time.UTC)
	jun := time.Date(2026, time.June, 20, 0, 0, 0, 0, time.UTC)
	sep := time.Date(2026, time.September, 1, 0, 0, 0, 0, time.UTC)

	// deliberately out of order: the merged window must not depend on arrival order
	require.True(t, m.hold(mergeableEntry("CVE-2026-1", "chainguard", "CGA-aaa", mar, jun, []string{"GHSA-x"}, nil, nil)))
	require.True(t, m.hold(mergeableEntry("CVE-2026-1", "chainguard", "CGA-bbb", jan, mar, []string{"GHSA-x"}, nil, nil)))
	require.True(t, m.hold(mergeableEntry("CVE-2026-1", "chainguard", "CGA-ccc", jun, sep, []string{"GO-2026-1"}, nil, nil)))

	out := m.reconcile()
	require.Len(t, out, 1, "three records describing one CVE become one handle")

	got := out[0]
	require.Equal(t, "CVE-2026-1", got.VulnerabilityHandle.Name)
	require.Equal(t, jan, *got.VulnerabilityHandle.PublishedDate, "published is the earliest across the group")
	require.Equal(t, sep, *got.VulnerabilityHandle.ModifiedDate, "modified is the latest across the group")
	require.Equal(t, []string{"GHSA-x", "GO-2026-1"}, got.VulnerabilityHandle.BlobValue.Aliases,
		"aliases are unioned, in first-seen order, without duplicates")

	require.Len(t, got.Related, 3, "every record's package rows survive the merge")
	var cgas []string
	for _, rel := range got.Related {
		aph := rel.(db.AffectedPackageHandle)
		require.Len(t, aph.BlobValue.CVEs, 2, "a row carries the CVE and its own CGA, never another record's CGA")
		cgas = append(cgas, aph.BlobValue.CVEs[len(aph.BlobValue.CVEs)-1])
	}
	require.Equal(t, []string{"CGA-aaa", "CGA-bbb", "CGA-ccc"}, cgas,
		"each package row keeps its own originating CGA rather than the union")
}

func TestNameMerger_KeepsProvidersApart(t *testing.T) {
	m := newNameMerger()
	now := time.Now().UTC()

	require.True(t, m.hold(mergeableEntry("CVE-2026-1", "chainguard", "CGA-aaa", now, now, nil, nil, nil)))
	require.True(t, m.hold(mergeableEntry("CVE-2026-1", "wolfi", "CGA-bbb", now, now, nil, nil, nil)))

	out := m.reconcile()
	require.Len(t, out, 2)
	require.Equal(t, "chainguard", out[0].VulnerabilityHandle.ProviderID)
	require.Equal(t, "wolfi", out[1].VulnerabilityHandle.ProviderID)
}

// A merger stricter than the store's cacheKey would let two entries collide at write time.
func TestNameMerger_KeyIsCaseInsensitive(t *testing.T) {
	m := newNameMerger()
	now := time.Now().UTC()

	require.True(t, m.hold(mergeableEntry("CVE-2026-1", "chainguard", "CGA-aaa", now, now, nil, nil, nil)))
	require.True(t, m.hold(mergeableEntry("cve-2026-1", "Chainguard", "CGA-bbb", now, now, nil, nil, nil)))

	out := m.reconcile()
	require.Len(t, out, 1)
	require.Equal(t, "CVE-2026-1", out[0].VulnerabilityHandle.Name, "the first spelling seen wins")
}

func TestNameMerger_UnionsReferencesAndSeverities(t *testing.T) {
	m := newNameMerger()
	now := time.Now().UTC()

	shared := db.Reference{URL: "https://example.com/a", Tags: []string{"ADVISORY"}}
	other := db.Reference{URL: "https://example.com/b", Tags: []string{"FIX"}}
	sevA := db.Severity{Scheme: db.SeveritySchemeCVSS, Value: db.CVSSSeverity{Vector: "CVSS:3.1/AV:N", Version: "3.1"}}
	sevB := db.Severity{Scheme: db.SeveritySchemeCVSS, Value: db.CVSSSeverity{Vector: "CVSS:3.1/AV:L", Version: "3.1"}}

	require.True(t, m.hold(mergeableEntry("CVE-2026-1", "chainguard", "CGA-aaa", now, now, nil,
		[]db.Reference{shared}, []db.Severity{sevA})))
	require.True(t, m.hold(mergeableEntry("CVE-2026-1", "chainguard", "CGA-bbb", now, now, nil,
		[]db.Reference{shared, other}, []db.Severity{sevA, sevB})))

	out := m.reconcile()
	require.Len(t, out, 1)
	blob := out[0].VulnerabilityHandle.BlobValue
	require.Equal(t, []db.Reference{shared, other}, blob.References, "the shared reference is not duplicated")
	require.Equal(t, []db.Severity{sevB, sevA}, blob.Severities,
		"disagreeing severities are unioned, not resolved arbitrarily, and sorted so Severities[0] is stable")
}

func TestNameMerger_SeverityOrderIsArrivalOrderIndependent(t *testing.T) {
	now := time.Now().UTC()
	critical := []db.Severity{{Scheme: db.SeveritySchemeCHML, Value: "critical"}}
	low := []db.Severity{{Scheme: db.SeveritySchemeCHML, Value: "low"}}

	merge := func(first, second []db.Severity) []db.Severity {
		m := newNameMerger()
		m.hold(mergeableEntry("CVE-2026-1", "chainguard", "CGA-aaa", now, now, nil, nil, first))
		m.hold(mergeableEntry("CVE-2026-1", "chainguard", "CGA-bbb", now, now, nil, nil, second))
		out := m.reconcile()
		require.Len(t, out, 1)
		return out[0].VulnerabilityHandle.BlobValue.Severities
	}

	require.Equal(t, merge(critical, low), merge(low, critical))
}

// Some CGAs carry a CVSS 3.1 vector only, others 3.1 plus 4.0; the newest version is shown, whatever
// its score and whatever order the records arrive in.
func TestNameMerger_SeveritySortPutsNewestCVSSVersionFirst(t *testing.T) {
	now := time.Now().UTC()
	// 3.1 scores 8.8 (high); 4.0 scores lower, so a score-first sort would get this wrong
	v31 := db.Severity{Scheme: db.SeveritySchemeCVSS, Value: db.CVSSSeverity{Vector: "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", Version: "3.1"}}
	v40 := db.Severity{Scheme: db.SeveritySchemeCVSS, Value: db.CVSSSeverity{Vector: "CVSS:4.0/AV:N/AC:H/AT:N/PR:H/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", Version: "4.0"}}

	for _, records := range [][][]db.Severity{
		{{v31}, {v31, v40}},
		{{v40, v31}, {v31}},
	} {
		m := newNameMerger()
		m.hold(mergeableEntry("CVE-2026-40217", "chainguard", "CGA-aaa", now, now, nil, nil, records[0]))
		m.hold(mergeableEntry("CVE-2026-40217", "chainguard", "CGA-bbb", now, now, nil, nil, records[1]))
		require.Equal(t, []db.Severity{v40, v31}, m.reconcile()[0].VulnerabilityHandle.BlobValue.Severities)
	}
}

// Within one CVSS version the most severe vector is shown, in either arrival order.
func TestNameMerger_SeveritySortPutsMostSevereFirstWithinVersion(t *testing.T) {
	now := time.Now().UTC()
	medium := db.Severity{Scheme: db.SeveritySchemeCVSS, Value: db.CVSSSeverity{Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", Version: "3.1"}}   // 5.3
	critical := db.Severity{Scheme: db.SeveritySchemeCVSS, Value: db.CVSSSeverity{Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", Version: "3.1"}} // 9.8
	low40 := db.Severity{Scheme: db.SeveritySchemeCVSS, Value: db.CVSSSeverity{Vector: "CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:A/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N", Version: "4.0"}}
	high40 := db.Severity{Scheme: db.SeveritySchemeCVSS, Value: db.CVSSSeverity{Vector: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N", Version: "4.0"}}

	for _, records := range [][][]db.Severity{
		{{medium, low40}, {critical, high40}},
		{{critical, high40}, {medium, low40}},
	} {
		m := newNameMerger()
		m.hold(mergeableEntry("CVE-2026-1", "chainguard", "CGA-aaa", now, now, nil, nil, records[0]))
		m.hold(mergeableEntry("CVE-2026-1", "chainguard", "CGA-bbb", now, now, nil, nil, records[1]))
		require.Equal(t, []db.Severity{high40, low40, critical, medium}, m.reconcile()[0].VulnerabilityHandle.BlobValue.Severities)
	}
}

func TestNameMerger_DescriptionIsArrivalOrderIndependent(t *testing.T) {
	now := time.Now().UTC()

	merge := func(descriptions ...string) string {
		m := newNameMerger()
		for i, d := range descriptions {
			e := mergeableEntry("CVE-2026-1", "chainguard", fmt.Sprintf("CGA-%d", i), now, now, nil, nil, nil)
			e.VulnerabilityHandle.BlobValue.Description = d
			m.hold(e)
		}
		return m.reconcile()[0].VulnerabilityHandle.BlobValue.Description
	}

	require.Equal(t, merge("one", "two"), merge("two", "one"))
	require.Equal(t, "two", merge("", "two"), "an empty description never wins")
}

// A held entry with no blob must not discard the blob of a record folded into it.
func TestNameMerger_AdoptsBlobWhenFirstHasNone(t *testing.T) {
	m := newNameMerger()
	now := time.Now().UTC()

	first := mergeableEntry("CVE-2026-0004", "chainguard", "CGA-aaa", now, now, nil, nil, nil)
	first.VulnerabilityHandle.BlobValue = nil
	require.True(t, m.hold(first))
	sev := db.Severity{Scheme: db.SeveritySchemeCHML, Value: "high"}
	require.True(t, m.hold(mergeableEntry("CVE-2026-0004", "chainguard", "CGA-bbb", now, now, nil, nil, []db.Severity{sev})))
	require.True(t, m.hold(mergeableEntry("CVE-2026-0004", "chainguard", "CGA-ccc", now, now, nil, nil, []db.Severity{sev})))

	out := m.reconcile()
	require.Len(t, out, 1)
	blob := out[0].VulnerabilityHandle.BlobValue
	require.NotNil(t, blob, "the second entry's blob was discarded")
	require.Equal(t, []db.Severity{sev}, blob.Severities, "the adopted blob seeds the seen-sets, so later folds do not duplicate")
	require.Len(t, out[0].Related, 3, "every record's package rows survive")
}

func TestNameMerger_IgnoresUnmarkedEntries(t *testing.T) {
	m := newNameMerger()
	now := time.Now().UTC()

	plain := mergeableEntry("CVE-2026-1", "nvd", "CGA-aaa", now, now, nil, nil, nil)
	plain.MergeByName = false
	require.False(t, m.hold(plain), "unmarked entries stream through")

	require.False(t, m.hold(transformers.RelatedEntries{MergeByName: true}),
		"an entry with no vulnerability handle has nothing to key on")

	require.Nil(t, m.reconcile())
}

func TestNameMerger_ReconcileResets(t *testing.T) {
	m := newNameMerger()
	now := time.Now().UTC()

	require.True(t, m.hold(mergeableEntry("CVE-2026-1", "chainguard", "CGA-aaa", now, now, nil, nil, nil)))
	require.Len(t, m.reconcile(), 1)
	require.Nil(t, m.reconcile())
}

// Fails if the two hold calls in writeEntry are reversed.
func TestWriterPrefersNameMergeOverGoMerge(t *testing.T) {
	w := &writer{
		goMerge:   newGoVulnDBMerger(),
		nameMerge: newNameMerger(),
	}

	now := time.Now().UTC()
	entry := mergeableEntry("GO-2026-4945", "chainguard", "CGA-aaa", now, now, nil, nil, nil)
	require.Equal(t, "Chainguard", entry.Related[0].(db.AffectedPackageHandle).Package.Ecosystem,
		"guard: this entry describes an apk package, not a Go module")

	require.NoError(t, w.writeEntry(entry))

	require.Empty(t, w.goMerge.govulndbEntries,
		"a GO-named chainguard record must not be held by the govulndb reconciler")
	require.Len(t, w.nameMerge.reconcile(), 1,
		"it must be held by the name merger instead")
}

// archRow builds a row with an arch qualifier; no fixed version means affected at every version.
func archRow(pkgName, arch, fixedVersion string) db.AffectedPackageHandle {
	var ranges []db.Range
	if fixedVersion != "" {
		ranges = []db.Range{{
			Version: db.Version{Type: "apk", Constraint: "< " + fixedVersion},
			Fix:     &db.Fix{Version: fixedVersion, State: db.FixedStatus},
		}}
	}
	a := arch
	return db.AffectedPackageHandle{
		OperatingSystem: &db.OperatingSystem{Name: "chainguard", ReleaseID: "chainguard", LabelVersion: "rolling"},
		Package:         &db.Package{Name: pkgName, Ecosystem: "Chainguard"},
		BlobValue: &db.PackageBlob{
			Qualifiers: &db.PackageQualifiers{Architecture: &a},
			Ranges:     ranges,
		},
	}
}

// From the feed: rook/CVE-2026-27140 is fixed on x86_64 but has no range on aarch64. Related rows must
// not be deduplicated by (os, package).
func TestNameMerger_PreservesPerRowQualifiersAndRanges(t *testing.T) {
	m := newNameMerger()
	now := time.Now().UTC()

	x86 := mergeableEntry("CVE-2026-27140", "chainguard", "CGA-x86", now, now, nil, nil, nil)
	x86.Related = []any{archRow("rook", "x86_64", "1.19.4-r0")}

	arm := mergeableEntry("CVE-2026-27140", "chainguard", "CGA-arm", now, now, nil, nil, nil)
	arm.Related = []any{archRow("rook", "aarch64", "")} // no ranges: affected at every version

	require.True(t, m.hold(x86))
	require.True(t, m.hold(arm))

	out := m.reconcile()
	require.Len(t, out, 1, "both records describe one vulnerability")
	require.Len(t, out[0].Related, 2, "one row per architecture must survive the fold")

	byArch := map[string]db.AffectedPackageHandle{}
	for _, rel := range out[0].Related {
		aph := rel.(db.AffectedPackageHandle)
		require.NotNil(t, aph.BlobValue.Qualifiers, "every row keeps its qualifiers")
		require.NotNil(t, aph.BlobValue.Qualifiers.Architecture, "every row keeps its architecture")
		byArch[*aph.BlobValue.Qualifiers.Architecture] = aph
	}
	require.ElementsMatch(t, []string{"x86_64", "aarch64"}, keysOf(byArch),
		"the two architectures must remain separately addressable under the merged handle")

	require.Equal(t, "< 1.19.4-r0", byArch["x86_64"].BlobValue.Ranges[0].Version.Constraint)
	require.Equal(t, db.FixedStatus, byArch["x86_64"].BlobValue.Ranges[0].Fix.State)

	require.Empty(t, byArch["aarch64"].BlobValue.Ranges,
		"the aarch64 row is affected at every version; inheriting the x86_64 fix would silently drop a real finding")
}

func keysOf(m map[string]db.AffectedPackageHandle) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}
