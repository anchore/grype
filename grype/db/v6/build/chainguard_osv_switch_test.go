package v6_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/internal/dbtest"
)

// Requirement 1 of the switch from Chainguard's secdb feed to its OSV feed: released grype clients get
// the same results from a DB that also carries the OSV rows. Released binaries can't run here, so these
// tests pin the DB invariants that result depends on; they are a fast guard, not the end-to-end proof
// (that compares scans by released binaries on real DBs).
//
// The chainguard-osv-switch fixture is shaped like vunnel's chainguard provider with include_secdb: one
// provider, "chainguard", writing the OSV records (CGA-*) and today's secdb records (CVE-*, GHSA-*), plus
// the wolfi provider's own secdb records.
const switchFixture = "chainguard-osv-switch"

// secdbIdentifiers are the fixture's records that are not OSV records: everything a secdb-only build of
// today's providers would write.
func secdbIdentifiers(t *testing.T) []string {
	t.Helper()
	var ids []string
	root := filepath.Join("testdata", switchFixture)
	require.NoError(t, filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".json" || filepath.Base(path) == "metadata.json" {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		var rec struct {
			Identifier string `json:"identifier"`
		}
		if err := json.Unmarshal(raw, &rec); err != nil {
			return err
		}
		if !strings.HasPrefix(rec.Identifier[strings.LastIndex(rec.Identifier, "/")+1:], "CGA-") {
			ids = append(ids, rec.Identifier)
		}
		return nil
	}))
	require.NotEmpty(t, ids)
	return ids
}

func buildOne(t *testing.T, b *dbtest.Builder) *dbtest.DB {
	t.Helper()
	dbs := b.Build()
	require.Len(t, dbs, 1)
	return dbs[0]
}

// The rows a pinned client reads (label "rolling") are the same, row for row and blob for blob, whether
// or not the build also holds the OSV records.
func TestChainguardOSVSwitch_Req1_RollingRowsIdenticalWithAndWithoutOSV(t *testing.T) {
	withOSV := buildOne(t, dbtest.DBs(t, switchFixture))
	secdbOnly := buildOne(t, dbtest.DBs(t, switchFixture).SelectOnly(secdbIdentifiers(t)...))

	want := dbtest.RowsAtLabel(t, secdbOnly, "rolling")
	got := dbtest.RowsAtLabel(t, withOSV, "rolling")

	// non-vacuous: the secdb-only build has the rows of both providers and both distros
	var oss []string
	for _, r := range want {
		oss = append(oss, r.OS+" "+r.Provider)
	}
	assert.Subset(t, oss, []string{"chainguard@rolling chainguard", "wolfi@rolling wolfi"})
	assert.Len(t, want, 6, "chainguard: foo and baz (CVE-60001), foo (CVE-60002), qux (GHSA); wolfi: foo (CVE-60001), bar (CVE-60003)")

	require.Equal(t, len(want), len(got), "row count at label rolling")
	for i := range want {
		assert.Equal(t, want[i], got[i])
	}

	// and the OSV records did land somewhere: at label cga
	assert.NotEmpty(t, dbtest.RowsAtLabel(t, withOSV, db.CGALabelVersion))
	assert.Empty(t, dbtest.RowsAtLabel(t, secdbOnly, db.CGALabelVersion))
}

// One ungated override per distro, pinned to "rolling"; label "cga" holds Chainguard OSV rows only.
func TestChainguardOSVSwitch_Req1_OverridesPinnedAndOSVLabelHoldsOnlyChainguardOSV(t *testing.T) {
	t.Run("secdb and OSV records", func(t *testing.T) {
		d := buildOne(t, dbtest.DBs(t, switchFixture))
		osvRows := dbtest.AssertChainguardOSVLayout(t, d)

		var oss []string
		for _, r := range osvRows {
			oss = append(oss, r.OS)
		}
		assert.Contains(t, oss, "chainguard@cga")
		assert.Contains(t, oss, "wolfi@cga", "the CGA records' Wolfi twins")

		// the rules a new client follows exist for both distros: the redirect of its own
		// searches and the drop of its origin searches
		dbtest.AssertOSVRedirectRules(t, d.SearchRules(t), "chainguard", "wolfi")
	})

	t.Run("secdb records only", func(t *testing.T) {
		d := buildOne(t, dbtest.DBs(t, switchFixture).SelectOnly(secdbIdentifiers(t)...))
		assert.Empty(t, dbtest.AssertChainguardOSVLayout(t, d))
		dbtest.AssertOSVRedirectRules(t, d.SearchRules(t))
	})
}

// recordingT is a dbtest.TestingT that records failures instead of failing the test.
type recordingT struct {
	*testing.T
	errors []string
}

func (r *recordingT) Errorf(format string, args ...any) {
	r.errors = append(r.errors, fmt.Sprintf(format, args...))
}
func (r *recordingT) Fatalf(format string, args ...any) { r.Errorf(format, args...) }
func (r *recordingT) FailNow()                          {}

// Negative control: the invariant catches the bug where wolfi-provider rows reached wolfi@cga (a client
// following the redirect would read them in place of the Chainguard OSV rows).
func TestChainguardOSVSwitch_Req1_LayoutAssertionRejectsOtherProvidersAtOSVLabel(t *testing.T) {
	d := buildOne(t, dbtest.DBs(t, switchFixture+"-misrouted"))
	rt := &recordingT{T: t}
	osvRows := dbtest.AssertChainguardOSVLayout(rt, d)
	require.Len(t, osvRows, 1)
	assert.Equal(t, "wolfi@cga", osvRows[0].OS)
	assert.Equal(t, "wolfi", osvRows[0].Provider)
	require.Len(t, rt.errors, 1, "%v", rt.errors)
	assert.Contains(t, rt.errors[0], "row at label cga from another provider")
}
