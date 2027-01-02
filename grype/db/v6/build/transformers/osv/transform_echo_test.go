//nolint:goconst // explicit ecosystem fixture literals keep the table-driven cases readable
package osv

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/db/internal/provider/unmarshal/osvmodel"
	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/build/transformers"
	"github.com/anchore/grype/grype/version"
	"github.com/anchore/syft/syft/pkg"
)

// TestEchoTransform exercises the Echo language ecosystems supported by the
// strategy: PyPI, npm, Maven, NuGet, and Go. Echo-patched builds use a "+echo.N"
// suffix; regular fixes are emitted into both complete release-line tracks,
// while Frontier-only fixes remain in the Frontier track. Maven and Go NAKs
// retain an exact-case package-name qualifier.
//
//nolint:funlen // the table intentionally verifies the complete ecosystem contract in one place
func TestEchoTransform(t *testing.T) {
	tests := []struct {
		name               string
		fixturePath        string
		pkgType            pkg.Type
		expectedPkgName    string
		expectedCVE        string
		expectedFixVersion string
		expectedRangeType  string
		expectExactName    bool
	}{
		{
			name:               "Echo PyPI package",
			fixturePath:        "testdata/ECHO-pypi-0001.json",
			pkgType:            pkg.PythonPkg,
			expectedPkgName:    "requests",
			expectedCVE:        "CVE-2023-32681",
			expectedFixVersion: "2.14.2+echo.1",
			expectedRangeType:  "python",
		},
		{
			name:               "Echo npm package",
			fixturePath:        "testdata/ECHO-npm-0001.json",
			pkgType:            pkg.NpmPkg,
			expectedPkgName:    "ejs",
			expectedCVE:        "CVE-2022-29078",
			expectedFixVersion: "3.1.10+echo.1",
			expectedRangeType:  "echo",
		},
		{
			name: "Echo Maven package",
			// JavaResolver.Normalize leaves groupId:artifactId verbatim.
			fixturePath:        "testdata/ECHO-maven-0001.json",
			pkgType:            pkg.JavaPkg,
			expectedPkgName:    "org.springframework:spring-web",
			expectedCVE:        "CVE-2024-22259",
			expectedFixVersion: "5.3.32+echo.1",
			expectedRangeType:  "maven",
			expectExactName:    true,
		},
		{
			name:               "Echo NuGet package",
			fixturePath:        "testdata/ECHO-nuget-0001.json",
			pkgType:            pkg.DotnetPkg,
			expectedPkgName:    "Newtonsoft.Json",
			expectedCVE:        "CVE-2026-46601",
			expectedFixVersion: "13.0.3+echo.1",
			expectedRangeType:  "echo",
		},
		{
			name:               "Echo Go module",
			fixturePath:        "testdata/ECHO-go-0001.json",
			pkgType:            pkg.GoModulePkg,
			expectedPkgName:    "golang.org/x/net",
			expectedCVE:        "CVE-2026-46600",
			expectedFixVersion: "v0.55.0+echo.1",
			expectedRangeType:  "echo",
			expectExactName:    true,
		},
	}

	for _, testToRun := range tests {
		test := testToRun
		t.Run(test.name, func(tt *testing.T) {
			vulns := loadFixture(tt, test.fixturePath)
			require.Len(tt, vulns, 1, "fixture should contain exactly one vulnerability")

			vuln := vulns[0]
			require.True(tt, echoStrategy{}.Matches(vuln.ID), "ID prefix should match the echo strategy")

			entries, err := Transform(vuln, inputProviderState())
			require.NoError(tt, err)
			require.Len(tt, entries, 1, "one RelatedEntries wrapping the vuln + unaffected handle")

			rel, ok := entries[0].Data.(transformers.RelatedEntries)
			require.True(tt, ok, "entry data should be RelatedEntries")

			require.NotNil(tt, rel.VulnerabilityHandle)
			require.Equal(tt, "osv", rel.VulnerabilityHandle.ProviderID)
			require.NotNil(tt, rel.VulnerabilityHandle.BlobValue)
			require.Contains(tt, rel.VulnerabilityHandle.BlobValue.Aliases, test.expectedCVE)

			require.Len(tt, rel.Related, 2, "a regular Echo fix is emitted for regular and Frontier tracks")
			expectedEcosystems := map[string]bool{
				"echo-" + test.pkgType.String():          false,
				"echo-frontier-" + test.pkgType.String(): false,
			}
			for _, related := range rel.Related {
				uph, ok := related.(db.UnaffectedPackageHandle)
				require.True(tt, ok, "related entry must be UnaffectedPackageHandle (NAK), not AffectedPackageHandle")

				require.NotNil(tt, uph.Package)
				require.Equal(tt, test.expectedPkgName, uph.Package.Name)
				_, expected := expectedEcosystems[uph.Package.Ecosystem]
				require.True(tt, expected, "unexpected private Echo ecosystem")
				expectedEcosystems[uph.Package.Ecosystem] = true
				require.Nil(tt, uph.OperatingSystem, "language packages carry no OS metadata")

				require.NotNil(tt, uph.BlobValue)
				require.Contains(tt, uph.BlobValue.CVEs, test.expectedCVE)
				if test.expectExactName {
					require.NotNil(tt, uph.BlobValue.Qualifiers)
					require.Equal(tt, test.expectedPkgName, *uph.BlobValue.Qualifiers.ExactName)
				} else {
					require.Nil(tt, uph.BlobValue.Qualifiers)
				}

				require.Len(tt, uph.BlobValue.Ranges, 1)
				require.Equal(tt, test.expectedRangeType, uph.BlobValue.Ranges[0].Version.Type)
				constraint := uph.BlobValue.Ranges[0].Version.Constraint
				require.Contains(tt, constraint, ">=", "unaffected range constraint must use >= (versions at/above the echo fix are safe)")
				require.Contains(tt, constraint, test.expectedFixVersion)
			}
			for ecosystem, found := range expectedEcosystems {
				require.True(tt, found, "missing expected ecosystem %s", ecosystem)
			}
		})
	}
}

//nolint:funlen // the table keeps all rejected OSV shapes visible together
func TestEchoUnaffectedPackages_RejectsUnsafeRanges(t *testing.T) {
	tests := []struct {
		name string
		edit func(*osvmodel.Vulnerability)
		want int
	}{
		{
			name: "supported ecosystem range",
			edit: func(*osvmodel.Vulnerability) {},
			want: 2,
		},
		{
			name: "supported semver range is stored as ecosystem",
			edit: func(v *osvmodel.Vulnerability) {
				v.Affected[0].Ranges[0].Type = osvmodel.RangeSemVer
			},
			want: 2,
		},
		{
			name: "missing range",
			edit: func(v *osvmodel.Vulnerability) {
				v.Affected[0].Ranges = nil
			},
		},
		{
			name: "missing fix",
			edit: func(v *osvmodel.Vulnerability) {
				v.Affected[0].Ranges[0].Events = v.Affected[0].Ranges[0].Events[:1]
			},
		},
		{
			name: "explicit versions list",
			edit: func(v *osvmodel.Vulnerability) {
				v.Affected[0].Versions = []string{"v0.55.0+echo.1"}
			},
		},
		{
			name: "plain upstream fixed version is supported",
			edit: func(v *osvmodel.Vulnerability) {
				v.Affected[0].Ranges[0].Events[1].Fixed = "v0.55.0"
			},
			want: 2,
		},
		{
			name: "invalid fixed version",
			edit: func(v *osvmodel.Vulnerability) {
				v.Affected[0].Ranges[0].Events[1].Fixed = "not-a-version"
			},
		},
		{
			name: "unknown Echo metadata suffix",
			edit: func(v *osvmodel.Vulnerability) {
				v.Affected[0].Ranges[0].Events[1].Fixed = "v0.55.0+echo.1.other.1"
			},
		},
		{
			name: "introduced version cannot contain a constraint",
			edit: func(v *osvmodel.Vulnerability) {
				v.Affected[0].Ranges[0].Events[0].Introduced = ">= v0.50.0"
			},
		},
		{
			name: "fixed version cannot contain a constraint",
			edit: func(v *osvmodel.Vulnerability) {
				v.Affected[0].Ranges[0].Events[1].Fixed = "v0.55.0 || >=0+echo.1"
			},
		},
		{
			name: "last affected is not a safe open ended NAK",
			edit: func(v *osvmodel.Vulnerability) {
				v.Affected[0].Ranges[0].Events[1] = osvmodel.Event{LastAffected: "v0.55.0"}
			},
		},
		{
			name: "reintroduced vulnerability window",
			edit: func(v *osvmodel.Vulnerability) {
				v.Affected[0].Ranges[0].Events = append(
					v.Affected[0].Ranges[0].Events,
					osvmodel.Event{Introduced: "v0.55.1"},
				)
			},
		},
		{
			name: "duplicate ranges are harmless",
			edit: func(v *osvmodel.Vulnerability) {
				v.Affected[0].Ranges = append(v.Affected[0].Ranges, v.Affected[0].Ranges[0])
			},
			want: 2,
		},
		{
			name: "duplicate package entries are merged",
			edit: func(v *osvmodel.Vulnerability) {
				v.Affected = append(v.Affected, v.Affected[0])
			},
			want: 2,
		},
		{
			name: "git range",
			edit: func(v *osvmodel.Vulnerability) {
				v.Affected[0].Ranges[0].Type = osvmodel.RangeGit
			},
		},
		{
			name: "noncanonical Maven name",
			edit: func(v *osvmodel.Vulnerability) {
				v.Affected[0].Package.Ecosystem = "Echo:Maven"
				v.Affected[0].Package.Name = "artifact"
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vulns := loadFixture(t, "testdata/ECHO-go-0001.json")
			require.Len(t, vulns, 1)
			vuln := &vulns[0]
			tt.edit(vuln)

			got := echoUnaffectedPackages(*vuln, vuln.Aliases)
			require.Len(t, got, tt.want)
			if tt.want > 0 {
				for _, handle := range got {
					require.Len(t, handle.BlobValue.Ranges, 1)
					require.Equal(t, "echo", handle.BlobValue.Ranges[0].Version.Type)
				}
			}
		})
	}
}

func TestEchoUnaffectedPackages_MultipleAffectedWindows(t *testing.T) {
	tests := []struct {
		name        string
		fixturePath string
		format      version.Format
		rangeType   string
		starts      []string
		ends        []string
	}{
		{
			name:        "Go",
			fixturePath: "testdata/ECHO-go-0001.json",
			format:      version.EchoFormat,
			rangeType:   "echo",
			starts:      []string{"v0.50.0+echo.1", "v0.51.0+echo.2", "v0.52.1", "v0.54.0+echo.1"},
			ends:        []string{"v0.51.0", "v0.52.0", "v0.53.0"},
		},
		{
			name:        "PyPI",
			fixturePath: "testdata/ECHO-pypi-0001.json",
			format:      version.PythonFormat,
			rangeType:   pythonRangeType,
			starts:      []string{"2.10.0+echo.1", "2.11.0+echo.2", "2.12.1", "2.14.0+echo.1"},
			ends:        []string{"2.11.0", "2.12.0", "2.13.0"},
		},
		{
			name:        "Maven",
			fixturePath: "testdata/ECHO-maven-0001.json",
			format:      version.MavenFormat,
			rangeType:   mavenRangeType,
			starts:      []string{"5.0.0+echo.1", "5.1.0+echo.2", "5.2.1", "5.4.0+echo.1"},
			ends:        []string{"5.1.0", "5.2.0", "5.3.0"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vulns := loadFixture(t, tt.fixturePath)
			require.Len(t, vulns, 1)
			vuln := vulns[0]
			vuln.Affected[0].Ranges = echoAffectedWindows(tt.starts, tt.ends)
			first := vuln.Affected[0]
			second := vuln.Affected[0]
			first.Ranges = first.Ranges[:2]
			second.Ranges = second.Ranges[2:]
			vuln.Affected = []osvmodel.Affected{first, second}

			got := echoUnaffectedPackages(vuln, vuln.Aliases)
			require.Len(t, got, 2)
			for _, handle := range got {
				require.Len(t, handle.BlobValue.Ranges, len(tt.starts))

				for i, gotRange := range handle.BlobValue.Ranges {
					require.Equal(t, tt.rangeType, gotRange.Version.Type)
					require.Equal(t, normalizeFix(tt.starts[i], nil), gotRange.Fix)

					constraint, err := version.GetConstraint(gotRange.Version.Constraint, tt.format)
					require.NoError(t, err, "generated constraint must hydrate")
					satisfied, err := constraint.Satisfied(version.New(tt.starts[i], tt.format))
					require.NoError(t, err)
					require.True(t, satisfied, "safe range must include its lower boundary")

					if i < len(tt.ends) {
						satisfied, err = constraint.Satisfied(version.New(tt.ends[i], tt.format))
						require.NoError(t, err)
						require.False(t, satisfied, "safe range must exclude its upper boundary")
					}
				}
			}
		})
	}
}

func echoAffectedWindows(starts, ends []string) []osvmodel.Range {
	ranges := make([]osvmodel.Range, 0, len(starts))
	for i, fixed := range starts {
		introduced := "0"
		if i > 0 {
			introduced = ends[i-1]
		}
		ranges = append(ranges, osvmodel.Range{
			Type: osvmodel.RangeEcosystem,
			Events: []osvmodel.Event{
				{Introduced: introduced},
				{Fixed: fixed},
			},
		})
	}
	return ranges
}

func TestEchoTransform_DoesNotTreatRelatedVulnerabilitiesAsAliases(t *testing.T) {
	vulns := loadFixture(t, "testdata/ECHO-go-0001.json")
	require.Len(t, vulns, 1)
	vulns[0].Related = []string{"CVE-2026-related-but-distinct"}

	entries, err := Transform(vulns[0], inputProviderState())
	require.NoError(t, err)
	require.Len(t, entries, 1)

	related := entries[0].Data.(transformers.RelatedEntries)
	require.Contains(t, related.VulnerabilityHandle.BlobValue.Aliases, "CVE-2026-46600")
	require.NotContains(t, related.VulnerabilityHandle.BlobValue.Aliases, "CVE-2026-related-but-distinct")

	require.Len(t, related.Related, 2)
	for _, entry := range related.Related {
		unaffected := entry.(db.UnaffectedPackageHandle)
		require.Contains(t, unaffected.BlobValue.CVEs, "CVE-2026-46600")
		require.NotContains(t, unaffected.BlobValue.CVEs, "CVE-2026-related-but-distinct")
	}
}

func TestEchoTransform_WithdrawnRecordIsRejectedWithoutNAKs(t *testing.T) {
	vulns := loadFixture(t, "testdata/ECHO-go-0001.json")
	require.Len(t, vulns, 1)
	vulns[0].Withdrawn = time.Date(2026, time.November, 19, 13, 0, 0, 0, time.UTC)

	entries, err := Transform(vulns[0], inputProviderState())
	require.NoError(t, err)
	require.Len(t, entries, 1)

	related := entries[0].Data.(transformers.RelatedEntries)
	require.Equal(t, db.VulnerabilityRejected, related.VulnerabilityHandle.Status)
	require.Equal(t, &vulns[0].Withdrawn, related.VulnerabilityHandle.WithdrawnDate)
	require.Empty(t, related.Related)
}

func TestEchoTransform_UnmarkedRecordCannotCreateNAKs(t *testing.T) {
	vulns := loadFixture(t, "testdata/ECHO-go-0001.json")
	require.Len(t, vulns, 1)
	delete(vulns[0].DatabaseSpecific, "anchore")

	entries, err := Transform(vulns[0], inputProviderState())
	require.NoError(t, err)
	require.Len(t, entries, 1)

	related := entries[0].Data.(transformers.RelatedEntries)
	require.NotNil(t, related.VulnerabilityHandle)
	require.Empty(t, related.Related, "an unmarked record must not suppress upstream findings")
}

func TestEchoUnaffectedPackages_SplitsRegularAndFrontierFixes(t *testing.T) {
	vulns := loadFixture(t, "testdata/ECHO-npm-0001.json")
	require.Len(t, vulns, 1)
	affected := &vulns[0].Affected[0]
	affected.Ranges = []osvmodel.Range{{
		Type: osvmodel.RangeEcosystem,
		Events: []osvmodel.Event{
			{Introduced: "0"},
			{Fixed: "8.10.1+echo.2"},
			{Introduced: "0"},
			{Fixed: "8.10.1+echo.1.frntr.1"},
		},
	}}

	got := echoUnaffectedPackages(vulns[0], vulns[0].Aliases)
	require.Len(t, got, 2)

	byEcosystem := make(map[string]db.UnaffectedPackageHandle, len(got))
	for _, handle := range got {
		byEcosystem[handle.Package.Ecosystem] = handle
	}
	regular := byEcosystem["echo-npm"]
	frontier := byEcosystem["echo-frontier-npm"]
	require.NotNil(t, regular.Package)
	require.NotNil(t, frontier.Package)
	require.Len(t, regular.BlobValue.Ranges, 1)
	require.Len(t, frontier.BlobValue.Ranges, 1)

	assertSatisfied := func(t *testing.T, handle db.UnaffectedPackageHandle, rawVersion string, want bool) {
		t.Helper()
		constraint, err := version.GetConstraint(handle.BlobValue.Ranges[0].Version.Constraint, version.EchoFormat)
		require.NoError(t, err)
		satisfied, err := constraint.Satisfied(version.New(rawVersion, version.EchoFormat))
		require.NoError(t, err)
		require.Equal(t, want, satisfied)
	}

	assertSatisfied(t, regular, "8.10.1+echo.1.frntr.1", false)
	assertSatisfied(t, regular, "8.10.1+echo.2", true)
	assertSatisfied(t, regular, "8.10.1+echo.2.frntr.1", true)
	assertSatisfied(t, frontier, "8.10.1+echo.1", false)
	assertSatisfied(t, frontier, "8.10.1+echo.1.frntr.1", true)
	assertSatisfied(t, frontier, "8.10.1+echo.2.frntr.1", true)
}

func TestEchoUnaffectedPackages_RegularFixAppliesBeforeLaterFrontierFix(t *testing.T) {
	vulns := loadFixture(t, "testdata/ECHO-npm-0001.json")
	require.Len(t, vulns, 1)
	vulns[0].Affected[0].Ranges = []osvmodel.Range{{
		Type: osvmodel.RangeEcosystem,
		Events: []osvmodel.Event{
			{Introduced: "0"},
			{Fixed: "8.10.1+echo.1"},
			{Introduced: "0"},
			{Fixed: "8.10.1+echo.2.frntr.1"},
		},
	}}

	got := echoUnaffectedPackages(vulns[0], vulns[0].Aliases)
	require.Len(t, got, 2)

	var frontier db.UnaffectedPackageHandle
	for _, handle := range got {
		if handle.Package.Ecosystem == "echo-frontier-npm" {
			frontier = handle
			break
		}
	}
	require.NotNil(t, frontier.Package)
	require.Len(t, frontier.BlobValue.Ranges, 1)

	constraint, err := version.GetConstraint(frontier.BlobValue.Ranges[0].Version.Constraint, version.EchoFormat)
	require.NoError(t, err)
	satisfied, err := constraint.Satisfied(version.New("8.10.1+echo.1.frntr.1", version.EchoFormat))
	require.NoError(t, err)
	require.True(t, satisfied, "a regular fix applies to Frontier without waiting for a later Frontier-only fix")
}

func TestEchoUnaffectedPackages_FrontierOnlyFixHasNoRegularNAK(t *testing.T) {
	vulns := loadFixture(t, "testdata/ECHO-maven-0001.json")
	require.Len(t, vulns, 1)
	vulns[0].Affected[0].Ranges[0].Events[1].Fixed = "5.3.32+echo.1.frntr.1"

	got := echoUnaffectedPackages(vulns[0], vulns[0].Aliases)
	require.Len(t, got, 1)
	require.Equal(t, "echo-frontier-java-archive", got[0].Package.Ecosystem)
	require.Equal(t, "5.3.32+echo.1.frntr.1", got[0].BlobValue.Ranges[0].Fix.Version)
}

//nolint:funlen // the table keeps both release-line reintroduction directions together
func TestEchoUnaffectedPackages_ReleaseLineReintroductionsBoundSafeRanges(t *testing.T) {
	tests := []struct {
		name         string
		ranges       []osvmodel.Range
		expectSafe   []string
		expectUnsafe []string
	}{
		{
			name: "regular reintroduction supersedes an earlier Frontier fix",
			ranges: []osvmodel.Range{
				{
					Type:   osvmodel.RangeEcosystem,
					Events: []osvmodel.Event{{Introduced: "0"}, {Fixed: "1.0.0+echo.1.frntr.1"}},
				},
				{
					Type:   osvmodel.RangeEcosystem,
					Events: []osvmodel.Event{{Introduced: "1.1.0"}, {Fixed: "1.1.0+echo.1"}},
				},
			},
			expectSafe:   []string{"1.0.0+echo.1.frntr.1", "1.1.0+echo.1.frntr.1"},
			expectUnsafe: []string{"1.1.0+echo.0.frntr.1"},
		},
		{
			name: "Frontier reintroduction supersedes an earlier regular fix",
			ranges: []osvmodel.Range{
				{
					Type:   osvmodel.RangeEcosystem,
					Events: []osvmodel.Event{{Introduced: "0"}, {Fixed: "1.0.0+echo.1"}},
				},
				{
					Type:   osvmodel.RangeEcosystem,
					Events: []osvmodel.Event{{Introduced: "1.1.0"}, {Fixed: "1.1.0+echo.1.frntr.1"}},
				},
			},
			expectSafe:   []string{"1.0.0+echo.1.frntr.1", "1.1.0+echo.1.frntr.1"},
			expectUnsafe: []string{"1.1.0+echo.0.frntr.1"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vulns := loadFixture(t, "testdata/ECHO-npm-0001.json")
			require.Len(t, vulns, 1)
			vulns[0].Affected[0].Ranges = tt.ranges

			got := echoUnaffectedPackages(vulns[0], vulns[0].Aliases)
			var frontier db.UnaffectedPackageHandle
			for _, handle := range got {
				if handle.Package.Ecosystem == "echo-frontier-npm" {
					frontier = handle
				}
			}
			require.NotNil(t, frontier.Package)
			require.Len(t, frontier.BlobValue.Ranges, 2)

			safe := func(rawVersion string) bool {
				for _, affectedRange := range frontier.BlobValue.Ranges {
					constraint, err := version.GetConstraint(affectedRange.Version.Constraint, version.EchoFormat)
					require.NoError(t, err)
					satisfied, err := constraint.Satisfied(version.New(rawVersion, version.EchoFormat))
					require.NoError(t, err)
					if satisfied {
						return true
					}
				}
				return false
			}
			for _, rawVersion := range tt.expectSafe {
				require.True(t, safe(rawVersion), "expected %s to be safe", rawVersion)
			}
			for _, rawVersion := range tt.expectUnsafe {
				require.False(t, safe(rawVersion), "expected %s to remain affected", rawVersion)
			}
		})
	}
}

func TestEchoUnaffectedPackages_UndiciFrontierShape(t *testing.T) {
	vulns := loadFixture(t, "testdata/ECHO-npm-0001.json")
	require.Len(t, vulns, 1)
	vulns[0].Affected[0].Package.Name = "undici"
	vulns[0].Affected[0].Ranges = []osvmodel.Range{
		{
			Type: osvmodel.RangeEcosystem,
			Events: []osvmodel.Event{
				{Introduced: "7.0.0"},
				{Fixed: "7.29.1"},
			},
		},
		{
			Type: osvmodel.RangeEcosystem,
			Events: []osvmodel.Event{
				{Introduced: "8.0.0"},
				{Fixed: "8.10.1+echo.2"},
			},
		},
		{
			Type: osvmodel.RangeEcosystem,
			Events: []osvmodel.Event{
				{Introduced: "8.10.1"},
				{Fixed: "8.10.1+echo.1.frntr.1"},
			},
		},
	}

	got := echoUnaffectedPackages(vulns[0], vulns[0].Aliases)
	require.Len(t, got, 2)
	byEcosystem := make(map[string]db.UnaffectedPackageHandle, len(got))
	for _, handle := range got {
		byEcosystem[handle.Package.Ecosystem] = handle
	}

	safe := func(t *testing.T, ecosystem, rawVersion string) bool {
		t.Helper()
		for _, affectedRange := range byEcosystem[ecosystem].BlobValue.Ranges {
			constraint, err := version.GetConstraint(affectedRange.Version.Constraint, version.EchoFormat)
			require.NoError(t, err)
			satisfied, err := constraint.Satisfied(version.New(rawVersion, version.EchoFormat))
			require.NoError(t, err)
			if satisfied {
				return true
			}
		}
		return false
	}

	require.True(t, safe(t, "echo-npm", "7.29.1"))
	require.False(t, safe(t, "echo-npm", "8.0.0"))
	require.False(t, safe(t, "echo-npm", "8.10.1+echo.1"))
	require.True(t, safe(t, "echo-npm", "8.10.1+echo.2"))
	require.False(t, safe(t, "echo-frontier-npm", "8.10.1+echo.1"))
	require.True(t, safe(t, "echo-frontier-npm", "8.10.1+echo.1.frntr.1"))
}

func TestEchoUnaffectedPackages_RejectsOverflowingMavenNumericIdentifiers(t *testing.T) {
	tests := []struct {
		name       string
		introduced string
		fixed      string
	}{
		{
			name:  "Echo build number",
			fixed: "5.3.32+echo.100000000000000000000",
		},
		{
			name:  "base version",
			fixed: "100000000000000000000.0+echo.1",
		},
		{
			name:       "introduced boundary",
			introduced: "100000000000000000000.0",
		},
		{
			name:  "qualifier",
			fixed: "5.3.32-alpha100000000000000000000+echo.1",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vulns := loadFixture(t, "testdata/ECHO-maven-0001.json")
			require.Len(t, vulns, 1)
			if tt.introduced != "" {
				vulns[0].Affected[0].Ranges[0].Events[0].Introduced = tt.introduced
			}
			if tt.fixed != "" {
				vulns[0].Affected[0].Ranges[0].Events[1].Fixed = tt.fixed
			}

			require.Empty(t, echoUnaffectedPackages(vulns[0], vulns[0].Aliases))
		})
	}
}

func TestEchoUnaffectedPackages_RejectsNonCanonicalMarkers(t *testing.T) {
	for _, fixed := range []string{
		"5.3.32+Echo.1",
		"5.3.32+ECHO.1",
		"5.3.32+eChO.1.frntr.1",
		"5.3.32+echo.1.FrNtr.1",
		"5.3.32+echo1",
		"5.3.32+echo",
		"5.3.32-echo.1",
		"5.3.32+someecho.1",
	} {
		t.Run(fixed, func(t *testing.T) {
			vulns := loadFixture(t, "testdata/ECHO-maven-0001.json")
			require.Len(t, vulns, 1)
			vulns[0].Affected[0].Ranges[0].Events[1].Fixed = fixed

			require.Empty(t, echoUnaffectedPackages(vulns[0], vulns[0].Aliases))
		})
	}
}

func TestEchoUnaffectedPackages_PreservesCaseSensitivePackageIdentity(t *testing.T) {
	vulns := loadFixture(t, "testdata/ECHO-maven-0001.json")
	require.Len(t, vulns, 1)

	second := vulns[0].Affected[0]
	second.Package.Name = "org.springframework:Spring-Web"
	second.Ranges = []osvmodel.Range{{
		Type: osvmodel.RangeEcosystem,
		Events: []osvmodel.Event{
			{Introduced: "5.3.33"},
			{Fixed: "5.3.34+echo.1"},
		},
	}}
	vulns[0].Affected = append(vulns[0].Affected, second)

	got := echoUnaffectedPackages(vulns[0], vulns[0].Aliases)
	require.Len(t, got, 4, "each case-sensitive Maven coordinate must retain both release-line tracks")
	seen := make(map[string]bool)
	for _, handle := range got {
		key := handle.Package.Ecosystem + "\x00" + *handle.BlobValue.Qualifiers.ExactName
		seen[key] = true
		require.Len(t, handle.BlobValue.Ranges, 1)
	}
	for _, ecosystem := range []string{"echo-java-archive", "echo-frontier-java-archive"} {
		require.True(t, seen[ecosystem+"\x00org.springframework:spring-web"])
		require.True(t, seen[ecosystem+"\x00org.springframework:Spring-Web"])
	}
}

func TestEchoUnaffectedPackages_PreservesCaseDistinctGoModules(t *testing.T) {
	vulns := loadFixture(t, "testdata/ECHO-go-0001.json")
	require.Len(t, vulns, 1)

	vulns[0].Affected[0].Package.Name = "github.com/Sirupsen/logrus"
	second := vulns[0].Affected[0]
	second.Package.Name = "github.com/sirupsen/logrus"
	second.Ranges = []osvmodel.Range{{
		Type: osvmodel.RangeEcosystem,
		Events: []osvmodel.Event{
			{Introduced: "v1.9.3"},
			{Fixed: "v1.9.3+echo.2"},
		},
	}}
	vulns[0].Affected = append(vulns[0].Affected, second)

	got := echoUnaffectedPackages(vulns[0], vulns[0].Aliases)
	require.Len(t, got, 4, "case-distinct Go modules must retain independent regular and Frontier tracks")
	seen := make(map[string]bool)
	for _, handle := range got {
		require.NotNil(t, handle.BlobValue.Qualifiers)
		require.NotNil(t, handle.BlobValue.Qualifiers.ExactName)
		key := handle.Package.Ecosystem + "\x00" + *handle.BlobValue.Qualifiers.ExactName
		seen[key] = true
		require.Len(t, handle.BlobValue.Ranges, 1)
	}
	for _, ecosystem := range []string{"echo-go-module", "echo-frontier-go-module"} {
		require.True(t, seen[ecosystem+"\x00github.com/Sirupsen/logrus"])
		require.True(t, seen[ecosystem+"\x00github.com/sirupsen/logrus"])
	}
}

func TestEchoPackage_UsesPrivateEcosystemWithoutChangingName(t *testing.T) {
	got := echoPackage(osvmodel.Package{
		Ecosystem: "Echo:Maven",
		Name:      "echo:artifact",
	}, pkg.JavaPkg, echoRegularLine)

	require.NotNil(t, got)
	require.Equal(t, "echo:artifact", got.Name)
	require.Equal(t, "echo-java-archive", got.Ecosystem)

	frontier := echoPackage(osvmodel.Package{
		Ecosystem: "Echo:Maven",
		Name:      "echo:artifact",
	}, pkg.JavaPkg, echoFrontierLine)
	require.NotNil(t, frontier)
	require.Equal(t, "echo-frontier-java-archive", frontier.Ecosystem)

	require.Nil(t, echoPackage(osvmodel.Package{
		Ecosystem: "Echo:Maven",
		Name:      "artifact",
	}, pkg.JavaPkg, echoRegularLine))
}
