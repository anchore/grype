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

// Released clients must get the same results from a DB that also carries the OSV rows. The fixture is
// vunnel's chainguard provider with include_secdb (OSV CGA-* and secdb records) plus the wolfi provider.
const switchFixture = "chainguard-osv-switch"

// secdbIdentifiers are the fixture's records that are not OSV records.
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

// The rows at label "rolling" are identical whether or not the build holds the OSV records.
func TestChainguardOSVSwitch_Req1_RollingRowsIdenticalWithAndWithoutOSV(t *testing.T) {
	withOSV := buildOne(t, dbtest.DBs(t, switchFixture))
	secdbOnly := buildOne(t, dbtest.DBs(t, switchFixture).SelectOnly(secdbIdentifiers(t)...))

	want := dbtest.RowsAtLabel(t, secdbOnly, "rolling")
	got := dbtest.RowsAtLabel(t, withOSV, "rolling")

	// non-vacuous: both providers and both distros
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

// Negative control: the layout check rejects wolfi-provider rows at wolfi@cga.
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
