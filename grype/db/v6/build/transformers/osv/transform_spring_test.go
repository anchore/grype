package osv

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/build/transformers"
	"github.com/anchore/grype/grype/version"
)

func springFixed(constraint, fix string) db.Range {
	return db.Range{
		Version: db.Version{Type: "maven", Constraint: constraint},
		Fix: &db.Fix{
			Version: fix,
			State:   db.FixedStatus,
			Detail: &db.FixDetail{Available: &db.FixAvailability{
				Date: timeRef(time.Date(2025, time.April, 7, 0, 0, 0, 0, time.UTC)),
				Kind: "advisory",
			}},
		},
	}
}

// TestSpringTransform runs a real record from the vunnel spring provider.
// SPRING-CVE-2025-22232 covers both range endings the provider writes: lines
// with their own fix (fixed + advisory fix date) and old lines whose only fix
// is on a later line (last_affected, no fix), including .RELEASE versions.
func TestSpringTransform(t *testing.T) {
	runTransformCases(t, []transformCase{{
		name:        "Spring Cloud Config 2025-22232",
		fixturePath: "testdata/SPRING-CVE-2025-22232.json",
		want: []transformers.RelatedEntries{{
			VulnerabilityHandle: &db.VulnerabilityHandle{
				Name:          "SPRING-CVE-2025-22232",
				Status:        db.VulnerabilityActive,
				ProviderID:    "osv",
				Provider:      expectedProvider(),
				ModifiedDate:  timeRef(time.Date(2025, time.April, 7, 0, 0, 0, 0, time.UTC)),
				PublishedDate: timeRef(time.Date(2025, time.April, 7, 0, 0, 0, 0, time.UTC)),
				BlobValue: &db.VulnerabilityBlob{
					ID:          "SPRING-CVE-2025-22232",
					Description: loadFixture(t, "testdata/SPRING-CVE-2025-22232.json")[0].Details,
					References: []db.Reference{{
						URL:  "https://spring.io/security/cve-2025-22232",
						Tags: []string{"ADVISORY"},
					}},
					Aliases: []string{"CVE-2025-22232"},
					Severities: []db.Severity{{
						Scheme: db.SeveritySchemeCVSS,
						Value: db.CVSSSeverity{
							Vector:  "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
							Version: "3.1",
						},
					}},
				},
			},
			Related: affectedPkgSlice(db.AffectedPackageHandle{
				Package: &db.Package{
					Name:      "org.springframework.cloud:spring-cloud-config-server",
					Ecosystem: "java-archive",
				},
				BlobValue: &db.PackageBlob{
					CVEs: []string{"CVE-2025-22232"},
					Ranges: []db.Range{
						springFixed(">=4.2.0,<4.2.2", "4.2.2"),
						springFixed(">=4.1.0,<4.1.6", "4.1.6"),
						springFixed(">=4.0.0,<4.0.10", "4.0.10"),
						springFixed(">=3.1.0,<3.1.10", "3.1.10"),
						{Version: db.Version{Type: "maven", Constraint: ">=3.0.0,<=3.0.7"}},
						{Version: db.Version{Type: "maven", Constraint: ">=2.2.1.RELEASE,<=2.2.8.RELEASE"}},
					},
				},
			}),
		}},
	}})
}

// TestSpringConstraintsMatchMavenVersions proves the stored (comma-joined) constraints mean what
// Spring's advisory says once grype evaluates them in the maven format, including
// enterprise-only fix versions (7.0.5.1) and .RELEASE versions.
func TestSpringConstraintsMatchMavenVersions(t *testing.T) {
	tests := []struct {
		constraint string
		version    string
		want       bool
	}{
		{">=7.0.0,<7.0.5.1", "7.0.5", true},
		{">=7.0.0,<7.0.5.1", "7.0.5.1", false},
		{">=7.0.0,<7.0.5.1", "7.0.6", false},
		{">=7.0.0,<7.0.5.1", "6.5.11", false},
		{">=2.2.1.RELEASE,<=2.2.8.RELEASE", "2.2.8.RELEASE", true},
		{">=2.2.1.RELEASE,<=2.2.8.RELEASE", "2.2.9.RELEASE", false},
		{">=2.2.1.RELEASE,<=2.2.8.RELEASE", "2.2.0.RELEASE", false},
		{">=3.0.0,<=3.0.7", "3.0.7", true},
		{">=3.0.0,<=3.0.7", "3.1.0", false},
	}
	for _, tt := range tests {
		t.Run(tt.constraint+" "+tt.version, func(t *testing.T) {
			c, err := version.GetConstraint(tt.constraint, version.MavenFormat)
			require.NoError(t, err)
			got, err := c.Satisfied(version.New(tt.version, version.MavenFormat))
			require.NoError(t, err)
			require.Equal(t, tt.want, got)
		})
	}
}
