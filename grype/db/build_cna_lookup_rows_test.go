package db_test

import (
	"os"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/db"
	v6 "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/testdb"
	"github.com/anchore/grype/grype/matcher/python"
	"github.com/anchore/grype/internal/dbtest"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// lookupInputs are unmodified vunnel results for CVE-2020-25659, from nvd and github workspaces run on 2026-11-18 and
// a cve5 workspace run on 2026-12-09. Red Hat's CNA entry for it has no usable versions, and the build refuses a cve5
// input with no CNA data at all, so the zlib CVE 5 record from the end-to-end inputs (testdata/cna) is included only
// to make the index non-empty. NVD's only configuration is `cpe:2.3:a:cryptography.io:cryptography:3.2:...`,
// which the curated CPE-to-package lookup turns into a `cryptography` python row with `= 3.2`.
// GHSA-hggm-jpg3-v476 names the same package with `< 3.2`, so it says nothing about 3.2.
//
// pyca's changelog for 3.2 says the fix is partial: "Due to limitations imposed by our API, we cannot completely
// mitigate this vulnerability" (https://github.com/pyca/cryptography/blob/main/CHANGELOG.rst).
const lookupInputs = "v6/build/testdata/cna-lookup"

func buildLookup(t *testing.T, reconcile bool) string {
	t.Helper()
	in := t.TempDir()
	// building writes provider state beside the results
	require.NoError(t, os.CopyFS(in, os.DirFS(lookupInputs)))
	out := newOutputDir(t)
	testdb.BuildFromFlatFileDirWithConfig(t, cnaBuildTime, out, in, func(cfg *db.BuildConfig) {
		cfg.ReconcileCNA = reconcile
	}, allResults)
	return out
}

func pythonMatchIDs(t *testing.T, dir, name, version string) []string {
	t.Helper()
	reader, err := v6.NewReader(v6.Config{DBDirPath: dir})
	require.NoError(t, err)
	t.Cleanup(func() { _ = reader.Close() })

	p := dbtest.NewPackage(name, version, syftPkg.PythonPkg).WithLanguage(syftPkg.Python).Build()

	// python matching does not search by CPE by default
	matches, _, err := python.NewPythonMatcher(python.MatcherConfig{}).Match(v6.NewVulnerabilityProvider(reader), p)
	require.NoError(t, err)

	var ids []string
	for _, m := range matches {
		ids = append(ids, m.Vulnerability.ID)
	}
	sort.Strings(ids)
	return ids
}

// The nvd package merge drops an nvd row whenever an unscoped GHSA row names the same package, without comparing
// ranges. A curated lookup row whose range the GHSA doesn't state is not covered by it, and reconciling CNA data
// should not remove it.
func TestBuild_reconcileCNAKeepsLookupRowTheGHSADoesNotCover(t *testing.T) {
	for _, reconcile := range []bool{false, true} {
		name := "reconcile-cna off"
		if reconcile {
			name = "reconcile-cna on"
		}
		t.Run(name, func(t *testing.T) {
			out := buildLookup(t, reconcile)

			rows := packageRowsOf(t, openBuilt(t, out), "CVE-2020-25659", "nvd")
			if assert.Len(t, rows, 1, "the lookup row for cryptography") {
				assert.Equal(t, []string{"= 3.2"}, constraints(rows[0]))
			}

			assert.Equal(t, []string{"CVE-2020-25659"}, pythonMatchIDs(t, out, "cryptography", "3.2"))
		})
	}
}
