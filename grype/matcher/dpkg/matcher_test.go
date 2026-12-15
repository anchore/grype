package dpkg

import (
	"testing"

	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/internal/ignorereasons"
	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/internal/dbtest"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

func TestMatcherDpkg_DirectMatch(t *testing.T) {
	// openssl is built from the openssl source package, so dpkg records no Source for it. With no
	// architecture it is only searched directly; with one, it is also searched as a source package of
	// its own name, but only for records that specify an architecture. Either way the record, which
	// has no architecture, is reported once, by the direct search.
	for _, arch := range []string{"", "amd64"} {
		t.Run("arch="+arch, func(t *testing.T) {
			dbtest.SharedDBs(t, "all").
				SelectOnly("debian:11/CVE-2024-0727").
				Run(func(t *testing.T, db *dbtest.DB) {
					matcher := Matcher{}

					p := dbtest.NewPackage("openssl", "1.1.1k-1", syftPkg.DebPkg). // vulnerable (< 1.1.1w-0+deb11u2)
													WithArchitecture(arch).
													WithDistro(dbtest.Debian11).
													Build()

					db.Match(t, &matcher, p).
						SelectMatch("CVE-2024-0727").
						HasDetailCount(1).
						SelectDetailByType(match.ExactDirectMatch).
						AsDistroSearch()
				})
		})
	}
}

func TestMatcherDpkg_DirectMatch_DHI(t *testing.T) {
	dbtest.DBs(t, "dhi-13").Run(func(t *testing.T, db *dbtest.DB) {
		matcher := Matcher{}

		t.Run("affected DHI package matches", func(t *testing.T) {
			p := dbtest.NewPackage("coreutils", "9.7-3+dhi3", syftPkg.DebPkg).
				WithDistro(dbtest.DHI13).
				WithPURL("pkg:deb/dhi/coreutils@9.7-3%2Bdhi3?arch=arm64&distro=dhi-13").
				Build()

			db.Match(t, &matcher, p).
				SelectMatch("DHI-CVE-2017-18018-coreutils").
				SelectDetailByType(match.ExactDirectMatch).
				AsDistroSearch()
		})

		t.Run("affected DHI package matches when the release has a VERSION_CODENAME", func(t *testing.T) {
			// DHI Debian images carry the Debian codename in /etc/os-release, but DHI records are
			// published by release number only and carry no codename
			p := dbtest.NewPackage("coreutils", "9.7-3+dhi3", syftPkg.DebPkg).
				WithDistro(distro.New(distro.DHI, "13", "trixie")).
				Build()

			db.Match(t, &matcher, p).
				SelectMatch("DHI-CVE-2017-18018-coreutils").
				SelectDetailByType(match.ExactDirectMatch).
				AsDistroSearch()
		})

		t.Run("different DHI release with a VERSION_CODENAME is isolated", func(t *testing.T) {
			p := dbtest.NewPackage("coreutils", "9.7-3+dhi3", syftPkg.DebPkg).
				WithDistro(distro.New(distro.DHI, "14", "forky")).
				Build()
			db.Match(t, &matcher, p).IsEmpty()
		})

		t.Run("fixed DHI package does not match", func(t *testing.T) {
			p := dbtest.NewPackage("coreutils", "9.7-3+dhi4", syftPkg.DebPkg).
				WithDistro(dbtest.DHI13).
				Build()
			db.Match(t, &matcher, p).Ignores().
				SelectRelatedPackageIgnores(ignorereasons.DistroFixed,
					"DHI-CVE-2017-18018-coreutils", "CVE-2017-18018")
		})

		t.Run("different DHI release is isolated", func(t *testing.T) {
			p := dbtest.NewPackage("coreutils", "9.7-3+dhi3", syftPkg.DebPkg).
				WithDistro(dbtest.DHI14).
				Build()
			db.Match(t, &matcher, p).IsEmpty()
		})

		t.Run("ordinary Debian is isolated", func(t *testing.T) {
			p := dbtest.NewPackage("coreutils", "9.7-3+dhi3", syftPkg.DebPkg).
				WithDistro(distro.New(distro.Debian, "13", "")).
				Build()
			db.Match(t, &matcher, p).IsEmpty()
		})
	})
}

func TestMatcherDpkg_IndirectMatch(t *testing.T) {
	dbtest.SharedDBs(t, "all").
		SelectOnly("debian:11/CVE-2024-0727").
		Run(func(t *testing.T, db *dbtest.DB) {
			matcher := Matcher{}

			// binary package libssl3 with upstream openssl
			p := dbtest.NewPackage("libssl3", "1.1.1k-1", syftPkg.DebPkg). // vulnerable
											WithDistro(dbtest.Debian11).
											WithUpstream("openssl", "").
											Build()

			db.Match(t, &matcher, p).
				SelectMatch("CVE-2024-0727").
				SelectDetailByType(match.ExactIndirectMatch).
				AsDistroSearch()
		})
}

func TestMatcherDpkg_CPEFallbackWhenEOL(t *testing.T) {
	p := dbtest.NewPackage("openssl", "1.1.1k", syftPkg.DebPkg). // vulnerable
									WithDistro(dbtest.Debian8).
									WithCPE("cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*").
									Build()

	tests := []struct {
		name             string
		useCPEsForEOL    bool
		expectCPEMatches bool
	}{
		{
			name:             "CPE fallback enabled and distro is EOL",
			useCPEsForEOL:    true,
			expectCPEMatches: true,
		},
		{
			name:             "CPE fallback disabled and distro is EOL",
			useCPEsForEOL:    false,
			expectCPEMatches: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// use the local EOL fixture that has Debian 8 EOL date set
			dbtest.DBs(t, "eol-debian8").Run(func(t *testing.T, db *dbtest.DB) {
				matcher := NewDpkgMatcher(MatcherConfig{
					UseCPEsForEOL: tt.useCPEsForEOL,
				})

				findings := db.Match(t, matcher, p)

				if tt.expectCPEMatches {
					findings.
						ContainsVulnerabilities("CVE-2024-0727").
						SelectMatch("CVE-2024-0727").
						SelectDetailByType(match.CPEMatch).
						AsCPESearch().
						FoundCPEs("cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*")
				} else {
					findings.IsEmpty()
				}
			})
		})
	}
}

func TestMatcherDpkg_CPEMatchingWhenEnabled(t *testing.T) {
	// a package from a third-party apt repository: the distro feed has no record for it, only NVD does
	p := dbtest.NewPackage("vendor-openssl", "1.1.1k", syftPkg.DebPkg). // vulnerable
										WithDistro(dbtest.Debian12).
										WithCPE("cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*").
										Build()

	tests := []struct {
		name             string
		useCPEs          bool
		expectCPEMatches bool
	}{
		{
			name:             "CPE matching enabled and distro is not EOL",
			useCPEs:          true,
			expectCPEMatches: true,
		},
		{
			name:             "CPE matching disabled and distro is not EOL",
			useCPEs:          false,
			expectCPEMatches: false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dbtest.SharedDBs(t, "all").
				SelectOnly("CVE-2024-0727").
				Run(func(t *testing.T, db *dbtest.DB) {
					matcher := NewDpkgMatcher(MatcherConfig{
						UseCPEs: tt.useCPEs,
					})

					findings := db.Match(t, matcher, p)

					if tt.expectCPEMatches {
						findings.
							ContainsVulnerabilities("CVE-2024-0727").
							SelectMatch("CVE-2024-0727").
							SelectDetailByType(match.CPEMatch).
							AsCPESearch().
							FoundCPEs("cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*")
					} else {
						findings.IsEmpty()
					}
				})
		})
	}
}

// a package with an empty name has nothing to search the DB by, so it matches no Debian 11 record.
func TestMatcherDpkg_NamelessPackageHasNoMatches(t *testing.T) {
	dbtest.SharedDBs(t, "all").
		Run(func(t *testing.T, db *dbtest.DB) {
			matcher := Matcher{}

			p := dbtest.NewPackage("", "1.1.1k-1", syftPkg.DebPkg).
				WithDistro(dbtest.Debian11).
				Build()

			db.Match(t, &matcher, p).IsEmpty()
		})
}
