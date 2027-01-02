package java

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/internal/dbtest"
	"github.com/anchore/syft/syft/cpe"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// springPackage builds a Java package fixture for org.springframework:
// spring-webmvc 5.3.20 with the supplied PomArtifactID/PomGroupID. Both
// 5.3-range GHSAs in the spring-webmvc fixture cover this version.
func springPackage(metadata pkg.JavaMetadata) pkg.Package {
	return dbtest.NewPackage("org.springframework.spring-webmvc", "5.3.20", syftPkg.JavaPkg).
		WithLanguage(syftPkg.Java).
		WithMetadata(metadata).
		Build()
}

func TestMatcherJava_DeclaredCPEs(t *testing.T) {
	const opensslCPE = "cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*"

	tests := []struct {
		name          string
		source        cpe.Source
		useCPEs       bool
		expectMatches bool
	}{
		{
			name:          "declared CPE is honored by default",
			source:        cpe.DeclaredSource,
			expectMatches: true,
		},
		{
			name:   "generated CPE remains disabled by default",
			source: cpe.GeneratedSource,
		},
		{
			name:          "generated CPE is honored when CPE matching is enabled",
			source:        cpe.GeneratedSource,
			useCPEs:       true,
			expectMatches: true,
		},
	}

	dbtest.SharedDBs(t, "all").
		SelectOnly("CVE-2024-0727").
		Run(func(t *testing.T, db *dbtest.DB) {
			for _, test := range tests {
				t.Run(test.name, func(t *testing.T) {
					p := dbtest.NewPackage("org.openssl.openssl", "1.1.1k", syftPkg.JavaPkg).
						WithLanguage(syftPkg.Java).
						WithPURL("pkg:maven/org.openssl/openssl@1.1.1k").
						WithMetadata(pkg.JavaMetadata{
							PomArtifactID: "openssl",
							PomGroupID:    "org.openssl",
						}).
						Build()
					p.CPEs = []cpe.CPE{cpe.Must(opensslCPE, test.source)}

					findings := db.Match(t, NewJavaMatcher(MatcherConfig{UseCPEs: test.useCPEs}), p)
					if !test.expectMatches {
						findings.IsEmpty()
						return
					}
					findings.
						SelectMatch("CVE-2024-0727").
						SelectDetailByType(match.CPEMatch).
						AsCPESearch()
				})
			}
		})
}

// TestMatcherJava_matchUpstreamMavenPackage exercises the
// SearchMavenUpstream branch of the matcher. The maven HTTP adapter is
// mocked (mockMavenSearcher) because the test suite must not hit
// search.maven.org; the live-API equivalent lives in
// matcher_integration_test.go behind the api_limits build tag. The
// vulnerability data is real, sourced from the spring-webmvc fixture.
func TestMatcherJava_matchUpstreamMavenPackage(t *testing.T) {
	newMatcher := func(searcher MavenSearcher) *Matcher {
		return &Matcher{
			cfg: MatcherConfig{
				ExternalSearchConfig: ExternalSearchConfig{
					SearchMavenUpstream: true,
				},
			},
			MavenSearcher: searcher,
		}
	}

	cases := []struct {
		name string
		// the package the SBOM claims to have
		input pkg.Package
		// what the (mocked) Maven search would return for the same SHA;
		// for cases that don't trigger a Maven lookup this is unused.
		mavenLookup pkg.Package
		// real-data behavior: when a Java package has neither pom
		// metadata nor a PURL, name.JavaResolver yields no search names
		// and the v6 DB cannot resolve a match. The original mock-based
		// test silently fell back to the literal pkg.Name field, masking
		// this. The migrated test surfaces it.
		expectMatches bool
	}{
		{
			name: "do not search maven - metadata present",
			input: springPackage(pkg.JavaMetadata{
				PomArtifactID: "spring-webmvc",
				PomGroupID:    "org.springframework",
				ArchiveDigests: []pkg.Digest{
					{Algorithm: "sha1", Value: "236e3bfdbdc6c86629237a74f0f11414adb4e211"},
				},
			}),
			expectMatches: true,
		},
		{
			name: "search maven - missing pom metadata, sha1 present",
			input: springPackage(pkg.JavaMetadata{
				ArchiveDigests: []pkg.Digest{
					{Algorithm: "sha1", Value: "236e3bfdbdc6c86629237a74f0f11414adb4e211"},
				},
			}),
			// search.maven.org returns the resolved package, which we
			// simulate as the same spring-webmvc 5.3.20 record so the
			// downstream match path is independent of the network.
			mavenLookup: springPackage(pkg.JavaMetadata{
				PomArtifactID: "spring-webmvc",
				PomGroupID:    "org.springframework",
			}),
			expectMatches: true,
		},
		{
			name: "search maven flagged but no sha1 - direct match has no resolvable identifier",
			input: springPackage(pkg.JavaMetadata{
				ArchiveDigests: []pkg.Digest{
					{Algorithm: "sha1", Value: ""},
				},
			}),
			expectMatches: false,
		},
	}

	dbtest.DBs(t, "spring-webmvc").
		Run(func(t *testing.T, db *dbtest.DB) {
			for _, c := range cases {
				t.Run(c.name, func(t *testing.T) {
					searcher := mockMavenSearcher{pkg: c.mavenLookup}
					matcher := newMatcher(searcher)

					actual, _, err := matcher.matchUpstreamMavenPackages(db, c.input)
					require.NoError(t, err)

					if !c.expectMatches {
						assert.Empty(t, actual, "expected no matches when no resolvable identifier is available")
						return
					}

					require.Len(t, actual, 2, "expected 2 spring-webmvc GHSAs to match")
					seenIDs := make(map[string]bool)
					for _, m := range actual {
						seenIDs[m.Vulnerability.ID] = true
						require.NotEmpty(t, m.Details)
						for _, d := range m.Details {
							assert.Equal(t, match.ExactIndirectMatch, d.Type, "indirect match expected")
							assert.Equal(t, matcher.Type(), d.Matcher, "matcher type recorded")
						}
						assert.Equal(t, c.input.Name, m.Package.Name, "match should reference the SBOM package")
					}
					for _, id := range []string{"GHSA-7phw-cxx7-q9vq", "GHSA-r936-gwx5-v52f"} {
						assert.True(t, seenIDs[id], "expected GHSA %q in matches", id)
					}
				})
			}
		})

	t.Run("rate-limit error is surfaced", func(t *testing.T) {
		// only the cases that trigger an actual Maven lookup can produce
		// the rate-limit error; "metadata present" returns before the
		// network adapter is touched.
		input := springPackage(pkg.JavaMetadata{
			ArchiveDigests: []pkg.Digest{
				{Algorithm: "sha1", Value: "236e3bfdbdc6c86629237a74f0f11414adb4e211"},
			},
		})
		matcher := newMatcher(mockMavenSearcher{simulateRateLimiting: true})
		dbtest.DBs(t, "spring-webmvc").
			Run(func(t *testing.T, db *dbtest.DB) {
				_, _, err := matcher.matchUpstreamMavenPackages(db, input)
				require.Error(t, err, "expected rate-limit error")
			})
	})
}

// TestMatcherJava_ChainguardLibrariesSuppressesUpstreamGhsa exercises
// the chainguard-libraries (annotated-openvex) suppression flow for
// maven packages. CGA-3mj7-wxw9-qjx2 declares
// pkg:maven/org.springframework.security/spring-security-web@5.8.16-0.cgr.1
// status=fixed for the upstream GHSA-mf92-479x-3373 (CVE-2026-22732).
// The v6 build pipeline must record the unaffected handle under the
// same "groupId:artifactId" name that the github advisory transformer
// uses for Java packages, otherwise the matcher's name-keyed search
// would silently miss the VEX statement and the upstream GHSA would
// still fire on the rebuilt artifact. This test pins both halves of
// that contract:
//
//   - vanilla spring-security-web 5.8.16 still matches the upstream
//     GHSA (no chainguard rebuild involved).
//   - the chainguard rebuild 5.8.16-0.cgr.1 emits no matches and
//     surfaces three UnaffectedPackageEntry IgnoreRules - one per
//     alias on the CGA (CGA-3mj7-wxw9-qjx2, CVE-2026-22732,
//     GHSA-mf92-479x-3373) - all keyed to the scanned package
//     coordinates so consumers can carry the suppression forward.
//   - past the upstream fix (7.0.4) the package is clean.
//
// The sample SBOMs in /Users/williammurphy/work/tools/sample-material
// drive the same scenario with a Spring Boot 3 / spring-security 6.4.x
// app: the cgr-rebuilt jar (6.4.13-0.cgr.1) only suppresses upstream
// findings if the chainguard-libraries provider has published a CGA
// for that exact rebuild, which it has not yet at the time of writing
// for the 6.4 line. The 5.8.16-0.cgr.1 pairing here is used because
// it is the cleanest currently-published example.
func TestMatcherJava_ChainguardLibrariesSuppressesUpstreamGhsa(t *testing.T) {
	const (
		chainguardCGA  = "CGA-3mj7-wxw9-qjx2"
		upstreamCVE    = "CVE-2026-22732"
		upstreamGHSA   = "GHSA-mf92-479x-3373"
		unaffectedRule = "UnaffectedPackageEntry"
	)

	mk := func(version string) pkg.Package {
		return dbtest.NewPackage("org.springframework.security.spring-security-web", version, syftPkg.JavaPkg).
			WithLanguage(syftPkg.Java).
			WithMetadata(pkg.JavaMetadata{
				PomArtifactID: "spring-security-web",
				PomGroupID:    "org.springframework.security",
			}).
			Build()
	}

	dbtest.DBs(t, "spring-security-and-vex").
		Run(func(t *testing.T, db *dbtest.DB) {
			matcher := NewJavaMatcher(MatcherConfig{})

			t.Run("vanilla 5.8.16 still matches the upstream GHSA", func(t *testing.T) {
				db.Match(t, matcher, mk("5.8.16")).
					SelectMatch(upstreamGHSA).
					SelectDetailByType(match.ExactDirectMatch).
					AsEcosystemSearch()
			})

			t.Run("chainguard rebuild 5.8.16-0.cgr.1 drops the GHSA and emits VEX-style ignore rules", func(t *testing.T) {
				const cgrVersion = "5.8.16-0.cgr.1"
				findings := db.Match(t, matcher, mk(cgrVersion))
				ignores := findings.Ignores()
				ignores.SelectIgnoreRule(unaffectedRule, chainguardCGA).
					ForPackage("org.springframework.security.spring-security-web", cgrVersion).
					IncludesAliases()
				ignores.SelectIgnoreRule(unaffectedRule, upstreamCVE).
					ForPackage("org.springframework.security.spring-security-web", cgrVersion).
					IncludesAliases()
				ignores.SelectIgnoreRule(unaffectedRule, upstreamGHSA).
					ForPackage("org.springframework.security.spring-security-web", cgrVersion).
					IncludesAliases()
			})

			t.Run("spring-security-web past upstream fix is clean - no match, no ignore", func(t *testing.T) {
				db.Match(t, matcher, mk("7.0.4")).IsEmpty()
			})
		})
}

// TestMatcherJava_ChainguardLibrariesSuppressesH2MultiCVE is the strongest
// real-data exercise of the openvex name-resolution contract. The h2
// 1.4.200-0.cgr.3 rebuild sits inside the vulnerable range of *three*
// independent upstream GHSAs, each backported by Chainguard:
//
//   - CVE-2022-23221 / GHSA-45hx-wfhj-473x  (range "< 2.1.210")          via CGA-3xh4-h5vj-xr3v
//   - CVE-2021-42392 / GHSA-h376-j262-vhq6  (range ">= 1.1.100 < 2.0.206") via CGA-8vm3-q87f-pm4w
//   - CVE-2022-45868 / GHSA-22wj-vf5f-wrvj  (range ">= 1.4.198 < 2.2.220") via CGA-94pc-5gc9-pxrj
//
// Unlike the spring-security 5.8.16-0.cgr.1 fixture - where the upstream
// GHSA closes at 5.8.16 and the cgr suffix lifts the rebuild past the
// upper bound under the masahiro331/go-mvn-version comparator, so the
// GHSA range alone clears the package - all three h2 ranges are
// open-ended on the upper side. The cgr suffix cannot accidentally save
// the package; only a correctly-keyed openvex unaffected handle can.
// That makes this test the canonical regression for the
// packageNameFromPURL change: revert it to plain purl.Name and the
// openvex side stores "h2" while the github side stores
// "com.h2database:h2", the ignore rules vanish, and all three CVEs fire
// on the rebuilt artifact.
func TestMatcherJava_ChainguardLibrariesSuppressesH2MultiCVE(t *testing.T) {
	const unaffectedRule = "UnaffectedPackageEntry"
	type cgaCase struct {
		cga, cve, ghsa string
	}
	cases := []cgaCase{
		{"CGA-3xh4-h5vj-xr3v", "CVE-2022-23221", "GHSA-45hx-wfhj-473x"},
		{"CGA-8vm3-q87f-pm4w", "CVE-2021-42392", "GHSA-h376-j262-vhq6"},
		{"CGA-94pc-5gc9-pxrj", "CVE-2022-45868", "GHSA-22wj-vf5f-wrvj"},
	}

	mk := func(version string) pkg.Package {
		return dbtest.NewPackage("com.h2database.h2", version, syftPkg.JavaPkg).
			WithLanguage(syftPkg.Java).
			WithMetadata(pkg.JavaMetadata{
				PomArtifactID: "h2",
				PomGroupID:    "com.h2database",
			}).
			Build()
	}

	dbtest.DBs(t, "h2-and-vex").
		Run(func(t *testing.T, db *dbtest.DB) {
			matcher := NewJavaMatcher(MatcherConfig{})

			t.Run("vanilla 1.4.200 fires on all three upstream GHSAs", func(t *testing.T) {
				findings := db.Match(t, matcher, mk("1.4.200"))
				for _, c := range cases {
					findings.SelectMatch(c.ghsa).
						SelectDetailByType(match.ExactDirectMatch).
						AsEcosystemSearch()
				}
			})

			t.Run("chainguard rebuild 1.4.200-0.cgr.3 drops all three GHSAs and emits VEX-style ignore rules", func(t *testing.T) {
				const cgrVersion = "1.4.200-0.cgr.3"
				findings := db.Match(t, matcher, mk(cgrVersion))
				ignores := findings.Ignores()
				for _, c := range cases {
					for _, id := range []string{c.cga, c.cve, c.ghsa} {
						ignores.SelectIgnoreRule(unaffectedRule, id).
							ForPackage("com.h2database.h2", cgrVersion).
							IncludesAliases()
					}
				}
			})

			t.Run("h2 past all three upstream fixes is clean - no match, no ignore", func(t *testing.T) {
				// 2.2.220 is past every upper bound in the fixture
				// (>= 2.1.210, >= 2.0.206, >= 2.2.220).
				db.Match(t, matcher, mk("2.2.220")).IsEmpty()
			})
		})
}

// TestMatcherJava_ChainguardLibrariesSuppressesSpringCore covers a
// recent (2025) Spring CVE that lives mid-range on the 5.3 LTS line:
// CVE-2025-41249 / GHSA-jmp9-x22r-554x has range ">= 5.3.0 <= 5.3.44"
// and Chainguard backported the fix into 5.3.39-0.cgr.4 (CGA-fq9v-559q-9mxv).
// Both 5.3.39 (vanilla) and 5.3.39-0.cgr.4 (rebuild) are inside the
// upstream range, so the GHSA alone can not clear the rebuild - the
// openvex unaffected handle must be keyed under
// "org.springframework:spring-core" to suppress it. This complements
// the h2 multi-CVE case with a single-CVE Spring scenario on a more
// recent advisory.
func TestMatcherJava_ChainguardLibrariesSuppressesSpringCore(t *testing.T) {
	const (
		chainguardCGA  = "CGA-fq9v-559q-9mxv"
		upstreamCVE    = "CVE-2025-41249"
		upstreamGHSA   = "GHSA-jmp9-x22r-554x"
		unaffectedRule = "UnaffectedPackageEntry"
	)

	mk := func(version string) pkg.Package {
		return dbtest.NewPackage("org.springframework.spring-core", version, syftPkg.JavaPkg).
			WithLanguage(syftPkg.Java).
			WithMetadata(pkg.JavaMetadata{
				PomArtifactID: "spring-core",
				PomGroupID:    "org.springframework",
			}).
			Build()
	}

	dbtest.DBs(t, "spring-core-and-vex").
		Run(func(t *testing.T, db *dbtest.DB) {
			matcher := NewJavaMatcher(MatcherConfig{})

			t.Run("vanilla 5.3.39 still matches the upstream GHSA", func(t *testing.T) {
				db.Match(t, matcher, mk("5.3.39")).
					SelectMatch(upstreamGHSA).
					SelectDetailByType(match.ExactDirectMatch).
					AsEcosystemSearch()
			})

			t.Run("chainguard rebuild 5.3.39-0.cgr.4 drops the GHSA and emits VEX-style ignore rules", func(t *testing.T) {
				const cgrVersion = "5.3.39-0.cgr.4"
				findings := db.Match(t, matcher, mk(cgrVersion))
				ignores := findings.Ignores()
				ignores.SelectIgnoreRule(unaffectedRule, chainguardCGA).
					ForPackage("org.springframework.spring-core", cgrVersion).
					IncludesAliases()
				ignores.SelectIgnoreRule(unaffectedRule, upstreamCVE).
					ForPackage("org.springframework.spring-core", cgrVersion).
					IncludesAliases()
				ignores.SelectIgnoreRule(unaffectedRule, upstreamGHSA).
					ForPackage("org.springframework.spring-core", cgrVersion).
					IncludesAliases()
			})

			t.Run("spring-core past upstream fix is clean - no match, no ignore", func(t *testing.T) {
				db.Match(t, matcher, mk("5.3.45")).IsEmpty()
			})
		})
}

// TestMatcherJava_shouldSearchMavenBySha is a pure helper test - it does
// not invoke the matcher and never touches a vulnerability provider, so
// no fixture or mock is involved.
func TestMatcherJava_shouldSearchMavenBySha(t *testing.T) {
	cases := []struct {
		name        string
		metadata    pkg.JavaMetadata
		expectQuery bool
	}{
		{
			name: "do not search maven - metadata present",
			metadata: pkg.JavaMetadata{
				PomArtifactID: "spring-webmvc",
				PomGroupID:    "org.springframework",
				ArchiveDigests: []pkg.Digest{
					{Algorithm: "sha1", Value: "236e3bfdbdc6c86629237a74f0f11414adb4e211"},
				},
			},
			expectQuery: false,
		},
		{
			name: "search maven - missing pom metadata",
			metadata: pkg.JavaMetadata{
				ArchiveDigests: []pkg.Digest{
					{Algorithm: "sha1", Value: "236e3bfdbdc6c86629237a74f0f11414adb4e211"},
				},
			},
			expectQuery: true,
		},
		{
			name: "search maven - missing artifactId only",
			metadata: pkg.JavaMetadata{
				PomGroupID: "org.springframework",
				ArchiveDigests: []pkg.Digest{
					{Algorithm: "sha1", Value: "236e3bfdbdc6c86629237a74f0f11414adb4e211"},
				},
			},
			expectQuery: true,
		},
		{
			name: "do not search maven - missing sha1",
			metadata: pkg.JavaMetadata{
				ArchiveDigests: []pkg.Digest{
					{Algorithm: "sha1", Value: ""},
				},
			},
			expectQuery: false,
		},
	}

	matcher := &Matcher{cfg: MatcherConfig{ExternalSearchConfig: ExternalSearchConfig{SearchMavenUpstream: true}}}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := springPackage(c.metadata)
			shouldSearch, digests := matcher.shouldSearchMavenBySha(p)
			assert.Equal(t, c.expectQuery, shouldSearch, "decision to query maven")
			if c.expectQuery {
				assert.NotEmpty(t, digests, "expected digests when search is signalled")
			}
		})
	}
}

// namelessJavaPackage mirrors a jar catalogued by a syft version before anchore/syft#2132: no name, no
// version, a pkg:maven/ PURL that names nothing, and no POM fields, only an archive SHA-1.
func namelessJavaPackage() *dbtest.PackageBuilder {
	return dbtest.NewPackage("", "", syftPkg.JavaPkg).
		WithLanguage(syftPkg.Java).
		WithPURL("pkg:maven/").
		WithMetadata(pkg.JavaMetadata{
			ArchiveDigests: []pkg.Digest{
				{Algorithm: "sha1", Value: "236e3bfdbdc6c86629237a74f0f11414adb4e211"},
			},
		})
}

// a package with an empty name has nothing to search the DB by, so the name search must find nothing,
// however many records the DB holds for the empty name's would-be neighbors.
func TestMatcherJava_NamelessPackageHasNoNameMatches(t *testing.T) {
	dbtest.DBs(t, "spring-webmvc").
		Run(func(t *testing.T, db *dbtest.DB) {
			p := namelessJavaPackage().Build()
			matcher := &Matcher{cfg: MatcherConfig{}}

			db.Match(t, matcher, p).IsEmpty()
		})
}

// matchIDsAndDetailTypes returns each match's vulnerability ID mapped to its detail types. The dbtest
// FindingsAssertion cannot be used for a package with an empty name, because it asserts that such a
// package has no matches at all.
func matchIDsAndDetailTypes(t *testing.T, matches []match.Match) map[string][]match.Type {
	t.Helper()
	out := make(map[string][]match.Type)
	for _, m := range matches {
		require.NotEmpty(t, m.Details, "match %s has no details", m.Vulnerability.ID)
		for _, d := range m.Details {
			out[m.Vulnerability.ID] = append(out[m.Vulnerability.ID], d.Type)
		}
	}
	return out
}

// a nameless jar whose SHA-1 resolves through Maven still matches, by the name Maven reports.
func TestMatcherJava_NamelessPackageMatchesThroughMavenSha(t *testing.T) {
	dbtest.DBs(t, "spring-webmvc").
		Run(func(t *testing.T, db *dbtest.DB) {
			p := namelessJavaPackage().Build()
			resolved := springPackage(pkg.JavaMetadata{
				PomArtifactID: "spring-webmvc",
				PomGroupID:    "org.springframework",
			})
			matcher := &Matcher{
				cfg:           MatcherConfig{ExternalSearchConfig: ExternalSearchConfig{SearchMavenUpstream: true}},
				MavenSearcher: mockMavenSearcher{pkg: resolved},
			}

			matches, _, err := matcher.Match(db, p)
			require.NoError(t, err)

			assert.Equal(t, map[string][]match.Type{
				"GHSA-7phw-cxx7-q9vq": {match.ExactIndirectMatch},
				"GHSA-r936-gwx5-v52f": {match.ExactIndirectMatch},
			}, matchIDsAndDetailTypes(t, matches))
		})
}

// a nameless package carrying a CPE is still found by the CPE search, which has no name criterion.
func TestMatcherJava_NamelessPackageMatchesByCPE(t *testing.T) {
	dbtest.SharedDBs(t, "all").
		Run(func(t *testing.T, db *dbtest.DB) {
			p := namelessJavaPackage().
				WithCPE("cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*").
				Build()
			matcher := &Matcher{cfg: MatcherConfig{UseCPEs: true}}

			matches, _, err := matcher.Match(db, p)
			require.NoError(t, err)

			assert.Equal(t, map[string][]match.Type{
				"CVE-2022-0778": {match.CPEMatch},
				"CVE-2023-0286": {match.CPEMatch},
				"CVE-2024-0727": {match.CPEMatch},
			}, matchIDsAndDetailTypes(t, matches))
			for _, m := range matches {
				assert.Equal(t, "nvd:cpe", m.Vulnerability.Namespace, m.Vulnerability.ID)
			}
		})
}
