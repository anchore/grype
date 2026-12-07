package apk

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/grype/internal/dbtest"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// One CVE, two CGAs: one "detection" (unknown), one "fix_not_planned" (wont-fix). The merged finding
// must not be wont-fix, or `--ignore-states wont-fix` would drop the detection.
func TestMatcherApk_SplitComponentStatusDoesNotPromoteToWontFix(t *testing.T) {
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
