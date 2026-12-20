package osv

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/build/transformers"
	"github.com/anchore/syft/syft/pkg"
)

func sealProviderModel() *db.Provider {
	p := expectedProvider()
	p.ID = sealProvider
	return p
}

// sealVulnerability is the handle of a Seal record, which carries no description, references, aliases or
// severities.
func sealVulnerability(id string, published, modified time.Time) *db.VulnerabilityHandle {
	return &db.VulnerabilityHandle{
		Name:          id,
		Status:        db.VulnerabilityActive,
		ProviderID:    sealProvider,
		Provider:      sealProviderModel(),
		PublishedDate: timeRef(published),
		ModifiedDate:  timeRef(modified),
		BlobValue:     &db.VulnerabilityBlob{ID: id},
	}
}

func sealPackage(ecosystem, name string, cves []string, rangeType, constraint string, fix *db.Fix) db.AffectedPackageHandle {
	return db.AffectedPackageHandle{
		Package: &db.Package{Ecosystem: ecosystem, Name: name},
		BlobValue: &db.PackageBlob{
			CVEs:   cves,
			Ranges: []db.Range{{Version: db.Version{Type: rangeType, Constraint: constraint}, Fix: fix}},
		},
	}
}

var sealNotFixed = &db.Fix{State: db.NotFixedStatus}

const (
	firstObserved = "first-observed"
	goNet         = "golang.org/x/net"
)

// TestSealTransform exercises the seal strategy against records of Seal's feed, each merging the record of
// the upstream-named feed with that of the renamed feed.
//
//   - CVE-2019-10906: a PyPI package of each naming scheme with no sealed fix (patch 999), stored unfixed;
//     the record's Red Hat packages are not stored.
//   - CVE-2005-3745: a Maven package fixed by a sealed patch (`+sp2p2`), with its fix date, and a renamed
//     one whose version is the upstream version.
//   - CVE-2019-16782: RubyGems packages; the upstream-named one is stored with the upstream records.
//   - GHSA-2464-fhr4-w9xw: a record named by a GHSA ID, which names no CVE; npm packages.
//   - CVE-2021-31525: Go packages of a pseudo-version, with a sealed fix, which is also stored as an
//     unaffected record of the upstream-named package.
//   - CVE-2023-49316: a Packagist package, which Seal does not rename.
//   - CVE-2026-44302: a NuGet package, which Seal does not rename.
func TestSealTransform(t *testing.T) { //nolint:funlen // one case per record shape
	cve201910906 := []string{"CVE-2019-10906"}
	cve20053745 := []string{"CVE-2005-3745"}
	cve201916782 := []string{"CVE-2019-16782"}
	cve202131525 := []string{"CVE-2021-31525"}
	netFix := &db.Fix{
		Version: "0.0.0-20210224082022-3d97a244fca7-sp2",
		State:   db.FixedStatus,
		Detail: &db.FixDetail{Available: &db.FixAvailability{
			Date: timeRef(time.Date(2026, time.December, 20, 0, 0, 0, 0, time.UTC)),
			Kind: firstObserved,
		}},
	}

	tests := []transformCase{
		{
			name:        "PyPI packages with no sealed fix",
			fixturePath: "testdata/seal-CVE-2019-10906.json",
			provider:    sealProvider,
			want: []transformers.RelatedEntries{{
				VulnerabilityHandle: sealVulnerability("CVE-2019-10906",
					time.Date(2019, time.April, 6, 0, 0, 0, 0, time.UTC),
					time.Date(2026, time.October, 6, 8, 40, 19, 224267000, time.UTC)),
				Related: affectedPkgSlice(
					sealPackage("python-seal", "jinja2", cve201910906, "python", ">=2.8+sp0,<2.8+sp999", sealNotFixed),
					sealPackage("python-seal", "seal-jinja2", cve201910906, "python", ">=2.8+sp1,<2.8+sp999", sealNotFixed),
				),
			}},
		},
		{
			name:        "Maven packages",
			fixturePath: "testdata/seal-CVE-2005-3745.json",
			provider:    sealProvider,
			want: []transformers.RelatedEntries{{
				VulnerabilityHandle: sealVulnerability("CVE-2005-3745",
					time.Date(2005, time.November, 22, 0, 0, 0, 0, time.UTC),
					time.Date(2026, time.March, 23, 7, 48, 5, 543141000, time.UTC)),
				Related: affectedPkgSlice(
					sealPackage("java-archive-seal", "seal.sp1p1.struts:struts", cve20053745, "maven", ">=1.1,<1.1+sp999", sealNotFixed),
					sealPackage("java-archive-seal", "struts:struts", cve20053745, "maven", ">=1.1+sp0,<1.1+sp2p2", &db.Fix{
						Version: "1.1+sp2p2",
						State:   db.FixedStatus,
						Detail: &db.FixDetail{Available: &db.FixAvailability{
							Date: timeRef(time.Date(2026, time.December, 20, 0, 0, 0, 0, time.UTC)),
							Kind: firstObserved,
						}},
					}),
				),
			}},
		},
		{
			name:        "RubyGems packages",
			fixturePath: "testdata/seal-CVE-2019-16782.json",
			provider:    sealProvider,
			want: []transformers.RelatedEntries{{
				VulnerabilityHandle: sealVulnerability("CVE-2019-16782",
					time.Date(2019, time.December, 18, 0, 0, 0, 0, time.UTC),
					time.Date(2026, time.January, 13, 9, 56, 16, 341925000, time.UTC)),
				Related: affectedPkgSlice(
					sealPackage("gem", "rack", cve201916782, "gem", ">=2.0.7.0.1.sp0,<2.0.7.0.1.sp999", sealNotFixed),
					sealPackage("gem-seal", "seal-rack", cve201916782, "gem", ">=2.0.7.0.1.sp1,<2.0.7.0.1.sp999", sealNotFixed),
				),
			}},
		},
		{
			name:        "npm packages of a record named by a GHSA",
			fixturePath: "testdata/seal-GHSA-2464-fhr4-w9xw.json",
			provider:    sealProvider,
			want: []transformers.RelatedEntries{{
				VulnerabilityHandle: sealVulnerability("GHSA-2464-fhr4-w9xw",
					time.Date(2026, time.October, 22, 0, 0, 0, 0, time.UTC),
					time.Date(2026, time.October, 22, 17, 15, 35, 418468000, time.UTC)),
				Related: affectedPkgSlice(
					sealPackage("npm-seal", "@seal-security/next", nil, "semver", ">=16.0.6-sp1,<16.0.6-sp999", sealNotFixed),
					sealPackage("npm", "next", nil, "semver", ">=16.0.6-sp0,<16.0.6-sp999", sealNotFixed),
				),
			}},
		},
		{
			name:        "Go packages of a pseudo-version, with a sealed fix",
			fixturePath: "testdata/seal-CVE-2021-31525.json",
			provider:    sealProvider,
			want: []transformers.RelatedEntries{{
				VulnerabilityHandle: sealVulnerability("CVE-2021-31525",
					time.Date(2022, time.July, 15, 0, 0, 0, 0, time.UTC),
					time.Date(2026, time.July, 20, 11, 4, 51, 868482000, time.UTC)),
				Related: append(
					affectedPkgSlice(
						sealPackage(string(pkg.GoModulePkg), goNet, cve202131525, "go",
							">=0.0.0-20210224082022-3d97a244fca7-sp0,<0.0.0-20210224082022-3d97a244fca7-sp2", netFix),
						sealPackage("go-module-seal", "sealsecurity.io/golang.org/x/net", cve202131525, "go",
							">=0.0.0-20210224082022-3d97a244fca7-sp1,<0.0.0-20210224082022-3d97a244fca7-sp2", netFix),
					),
					// the sealed builds from the fix on, which sort above the pseudo-version they seal
					unaffectedPkgSlice(db.UnaffectedPackageHandle{
						Package: &db.Package{Ecosystem: string(pkg.GoModulePkg), Name: goNet},
						BlobValue: &db.PackageBlob{CVEs: cve202131525, Ranges: []db.Range{{
							Version: db.Version{Type: "go",
								Constraint: ">=0.0.0-20210224082022-3d97a244fca7-sp2,<0.0.0-20210224082022-3d97a244fca7-sq"},
							Fix: netFix,
						}}},
					})...,
				),
			}},
		},
		{
			name:        "Packagist packages",
			fixturePath: "testdata/seal-CVE-2023-49316.json",
			provider:    sealProvider,
			want: []transformers.RelatedEntries{{
				VulnerabilityHandle: sealVulnerability("CVE-2023-49316",
					time.Date(2023, time.November, 27, 0, 0, 0, 0, time.UTC),
					time.Date(2026, time.September, 28, 10, 9, 33, 935986000, time.UTC)),
				Related: affectedPkgSlice(
					sealPackage("php-composer-seal", "phpseclib/phpseclib", []string{"CVE-2023-49316"}, "semver",
						">=3.0.23+sp0,<3.0.23+sp999", sealNotFixed),
				),
			}},
		},
		{
			name:        "NuGet packages",
			fixturePath: "testdata/seal-CVE-2026-44302.json",
			provider:    sealProvider,
			want: []transformers.RelatedEntries{{
				VulnerabilityHandle: sealVulnerability("CVE-2026-44302",
					time.Date(2026, time.May, 6, 0, 0, 0, 0, time.UTC),
					time.Date(2026, time.May, 14, 0, 2, 30, 12572000, time.UTC)),
				Related: affectedPkgSlice(
					sealPackage("dotnet", "snappier", []string{"CVE-2026-44302"}, "semver", ">=1.1.0-sp0,<1.1.0-sp999", sealNotFixed),
				),
			}},
		},
	}
	runTransformCases(t, tests)
}

// TestSealTransform_DispatchesByProvider: a Seal record is named by the upstream vulnerability, so the
// provider, not the ID, selects the strategy. Another provider's record of that ID is not Seal's.
func TestSealTransform_DispatchesByProvider(t *testing.T) {
	vuln := loadFixture(t, "testdata/seal-CVE-2005-3745.json")[0]

	entries, err := Transform(vuln, inputProviderState())
	assert.NoError(t, err)
	assert.Empty(t, entries)
}

func TestSealNoFix(t *testing.T) {
	for version, want := range map[string]bool{
		"2.8+sp999":                   true,
		"1.12.1-sp999":                true,
		"2.0.7.0.1.sp999":             true,
		"26.1.0-sp999+incompatible":   true,
		"1.1+sp2p2":                   false,
		"1.1+sp9999":                  false,
		"0.0.0-20210224082022-sp999a": false,
	} {
		assert.Equal(t, want, sealNoFix.MatchString(version), version)
	}
}

func TestSealEcosystem_SealedBuildsFrom(t *testing.T) {
	tests := []struct {
		ecosystem, fix, want string
	}{
		{"Seal:npm", "1.12.4-sp2p2", ">=1.12.4-sp2p2,<1.12.4-sq"},
		{"Seal:Go", "0.26.0-sp2", ">=0.26.0-sp2,<0.26.0-sq"},
		{"Seal:Go", "26.1.0-sp2+incompatible", ">=26.1.0-sp2+incompatible,<26.1.0-sq+incompatible"},
		{"Seal:RubyGems", "2.0.7.0.1.sp2", ">=2.0.7.0.1.sp2,<2.0.7.0.1.sq"},
		{"Seal:NuGet", "2.0.0-sp3", ">=2.0.0-sp3,<2.0.0-sq"},
		{"Seal:npm", "1.2.3", ""},
	}
	for _, tt := range tests {
		t.Run(tt.ecosystem+" "+tt.fix, func(t *testing.T) {
			assert.Equal(t, tt.want, sealEcosystems[tt.ecosystem].sealedBuildsFrom(tt.fix))
		})
	}
}
