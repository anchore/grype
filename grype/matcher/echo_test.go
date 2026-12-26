package matcher_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/matcher/dotnet"
	"github.com/anchore/grype/grype/matcher/golang"
	"github.com/anchore/grype/grype/matcher/java"
	"github.com/anchore/grype/grype/matcher/javascript"
	"github.com/anchore/grype/grype/matcher/python"
	grypePkg "github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/internal/dbtest"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

const (
	echoMatchingAdvisory  = "GHSA-1111-2222-3333"
	echoUnrelatedAdvisory = "GHSA-4444-5555-6666"
	echoAdvisory          = "ECHO-1111-2222-3333"
	echoMatchingCVE       = "CVE-2026-9001"
)

//nolint:funlen,gocognit // one table drives the same clean DB-to-matcher contract for all five ecosystems
func TestEchoLanguageMatchingEndToEnd(t *testing.T) {
	tests := []struct {
		name        string
		packageName string
		baseVersion string
		regularFix  string
		frontierFix string
		pkgType     syftPkg.Type
		language    syftPkg.Language
		matcher     dbtest.Matcher
	}{
		{
			name:        "PyPI",
			packageName: "requests",
			baseVersion: "2.32.0",
			regularFix:  "2.32.0+echo.3",
			frontierFix: "2.32.0+echo.1.frntr.1",
			pkgType:     syftPkg.PythonPkg,
			language:    syftPkg.Python,
			matcher:     python.NewPythonMatcher(python.MatcherConfig{}),
		},
		{
			name:        "npm",
			packageName: "ejs",
			baseVersion: "3.1.9",
			regularFix:  "3.1.9+echo.3",
			frontierFix: "3.1.9+echo.1.frntr.1",
			pkgType:     syftPkg.NpmPkg,
			language:    syftPkg.JavaScript,
			matcher:     javascript.NewJavascriptMatcher(javascript.MatcherConfig{}),
		},
		{
			name:        "Maven",
			packageName: "org.springframework:spring-web",
			baseVersion: "5.3.39",
			regularFix:  "5.3.39+echo.3",
			frontierFix: "5.3.39+echo.1.frntr.1",
			pkgType:     syftPkg.JavaPkg,
			language:    syftPkg.Java,
			matcher:     java.NewJavaMatcher(java.MatcherConfig{}),
		},
		{
			name: "NuGet",
			// The DB fixtures use "Newtonsoft.Json"; NuGet identity must remain
			// case-insensitive when the scanned package uses different casing.
			packageName: "newtonsoft.json",
			baseVersion: "13.0.3",
			regularFix:  "13.0.3+echo.3",
			frontierFix: "13.0.3+echo.1.frntr.1",
			pkgType:     syftPkg.DotnetPkg,
			language:    syftPkg.Dotnet,
			matcher:     dotnet.NewDotnetMatcher(dotnet.MatcherConfig{}),
		},
		{
			name:        "Go",
			packageName: "golang.org/x/net",
			baseVersion: "v0.55.0",
			regularFix:  "v0.55.0+echo.3",
			frontierFix: "v0.55.0+echo.1.frntr.1",
			pkgType:     syftPkg.GoModulePkg,
			language:    syftPkg.Go,
			matcher:     golang.NewGolangMatcher(golang.MatcherConfig{}),
		},
	}

	dbtest.SharedDBs(t, "echo-language").Run(func(t *testing.T, db *dbtest.DB) {
		for _, test := range tests {
			t.Run(test.name, func(t *testing.T) {
				scan := func(t *testing.T, rawVersion string) ([]string, []string) {
					t.Helper()
					builder := dbtest.NewPackage(test.packageName, rawVersion, test.pkgType).
						WithLanguage(test.language)
					if test.pkgType == syftPkg.JavaPkg {
						groupID, artifactID, ok := strings.Cut(test.packageName, ":")
						require.True(t, ok)
						builder = dbtest.NewPackage(artifactID, rawVersion, test.pkgType).
							WithLanguage(test.language).
							WithMetadata(grypePkg.JavaMetadata{
								PomGroupID:    groupID,
								PomArtifactID: artifactID,
							})
					}
					p := builder.Build()

					matches, ignores, err := test.matcher.Match(db, p)
					require.NoError(t, err)

					var found []string
					for _, finding := range matches {
						found = append(found, finding.Vulnerability.ID)
					}
					slices.Sort(found)

					var ignored []string
					for _, ignore := range ignores {
						rule, ok := ignore.(match.IgnoreRule)
						require.True(t, ok, "Echo language NAKs must produce IgnoreRule filters")
						require.Equal(t, "UnaffectedPackageEntry", rule.Reason)
						require.Equal(t, p.Name, rule.Package.Name)
						require.Equal(t, rawVersion, rule.Package.Version)
						require.True(t, rule.IncludeAliases)
						ignored = append(ignored, rule.Vulnerability)
					}
					slices.Sort(ignored)
					return found, ignored
				}

				found, ignored := scan(t, test.baseVersion)
				require.Equal(t, []string{echoMatchingAdvisory, echoUnrelatedAdvisory}, found,
					"a plain upstream package must not receive Echo NAKs")
				require.Empty(t, ignored)

				beforeFix := test.baseVersion + "+echo.1"
				if test.pkgType == syftPkg.GoModulePkg {
					beforeFix = "v0.55.0+echo.1"
				}
				found, ignored = scan(t, beforeFix)
				require.Equal(t, []string{echoMatchingAdvisory, echoUnrelatedAdvisory}, found,
					"an Echo build before the fix must retain upstream findings")
				require.Empty(t, ignored)

				frontierBeforeFix := test.baseVersion + "+echo.1.frntr.0"
				if test.pkgType == syftPkg.GoModulePkg {
					frontierBeforeFix = "v0.55.0+echo.1.frntr.0"
				}
				found, ignored = scan(t, frontierBeforeFix)
				require.Equal(t, []string{echoMatchingAdvisory, echoUnrelatedAdvisory}, found,
					"a Frontier build before its fix must retain upstream findings")
				require.Empty(t, ignored)

				regularAfterFrontierFix := test.baseVersion + "+echo.2"
				frontierAfterFrontierFix := test.baseVersion + "+echo.2.frntr.1"
				if test.pkgType == syftPkg.GoModulePkg {
					regularAfterFrontierFix = "v0.55.0+echo.2"
					frontierAfterFrontierFix = "v0.55.0+echo.2.frntr.1"
				}
				found, ignored = scan(t, regularAfterFrontierFix)
				require.Equal(t, []string{echoMatchingAdvisory, echoUnrelatedAdvisory}, found,
					"a Frontier-only fix must not suppress a later regular Echo build")
				require.Empty(t, ignored)

				for _, fixed := range []string{
					test.frontierFix,
					frontierAfterFrontierFix,
					test.regularFix,
					test.regularFix + ".frntr.1",
				} {
					found, ignored = scan(t, fixed)
					require.Equal(t, []string{echoUnrelatedAdvisory}, found,
						"a fix on the applicable release line must suppress only the matching advisory")
					require.Equal(t, []string{echoMatchingCVE, echoAdvisory}, ignored)
				}
			})
		}
	})
}
