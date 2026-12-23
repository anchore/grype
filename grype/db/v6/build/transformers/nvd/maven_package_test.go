package nvd

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/db/internal/provider/unmarshal"
	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/syft/syft/cpe"
)

func TestAffectedApplicationPackage_maven(t *testing.T) {
	tests := []struct {
		name         string
		cpe          string
		platformCPEs []string
		wantPackages []string
		wantCPE      bool
	}{
		{
			name:         "maven coordinate replaces the CPE",
			cpe:          "cpe:2.3:a:org.springframework.security:spring-security-core:*:*:*:*:*:maven:*:*",
			wantPackages: []string{"org.springframework.security:spring-security-core"},
		},
		{
			name:         "not specific to any group ID",
			cpe:          "cpe:2.3:a:com.example:some.artifact_2.13:*:*:*:*:*:maven:*:*",
			wantPackages: []string{"com.example:some.artifact_2.13"},
		},
		{
			name:         "escaped characters are not part of the package name",
			cpe:          `cpe:2.3:a:com.example\-corp:some\-artifact:*:*:*:*:*:maven:*:*`,
			wantPackages: []string{"com.example-corp:some-artifact"},
		},
		{
			name:         "maven coordinate in the curated lookup",
			cpe:          "cpe:2.3:a:com.atlassian.jira:jira-core:*:*:*:*:*:maven:*:*",
			wantPackages: []string{"com.atlassian.jira:jira-core"},
		},
		{
			name:         "curated lookup for a non-coordinate keeps the CPE",
			cpe:          "cpe:2.3:a:apache:tomcat-coyote:*:*:*:*:*:maven:*:*",
			wantPackages: []string{"org.apache.tomcat:tomcat-coyote", "org.apache.tomcat:coyote"},
			wantCPE:      true,
		},
		{
			name:    "vendor is not a group ID",
			cpe:     "cpe:2.3:a:vmware:spring_framework:*:*:*:*:*:maven:*:*",
			wantCPE: true,
		},
		{
			name:    "target software is not maven",
			cpe:     "cpe:2.3:a:org.springframework:spring-beans:*:*:*:*:*:*:*:*",
			wantCPE: true,
		},
		{
			name:    "wildcard product",
			cpe:     "cpe:2.3:a:org.springframework:*:*:*:*:*:*:maven:*:*",
			wantCPE: true,
		},
		{
			name:         "platform constraint can not be expressed on a package",
			cpe:          "cpe:2.3:a:org.springframework:spring-beans:*:*:*:*:*:maven:*:*",
			platformCPEs: []string{"cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*"},
			wantCPE:      true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			attrs, err := cpe.NewAttributes(tt.cpe)
			require.NoError(t, err)

			candidate := affectedPackageCandidate{
				VulnerableCPE: attrs,
				Ranges:        newAffectedRanges(affectedCPERange{VersionStartIncluding: "1.0.0", VersionEndExcluding: "1.2.3"}),
			}
			for _, p := range tt.platformCPEs {
				platform, err := cpe.NewAttributes(p)
				require.NoError(t, err)
				candidate.PlatformCPEs = append(candidate.PlatformCPEs, platform)
			}

			cpes, packages := affectedApplicationPackage(defaultConfig(), unmarshal.NVDVulnerability{ID: "CVE-2026-0001"}, candidate)

			if tt.wantCPE {
				require.Len(t, cpes, 1)
			} else {
				require.Empty(t, cpes)
			}

			var names []string
			for _, p := range packages {
				names = append(names, p.Package.Name)
				require.Equal(t, "java-archive", p.Package.Ecosystem)
				require.Equal(t, []db.Cpe{*getCPEFromAttributes(attrs)}, p.Package.CPEs)
				require.Equal(t, []string{"CVE-2026-0001"}, p.BlobValue.CVEs)
				require.Equal(t, []db.Range{{
					Version: db.Version{Type: "maven", Constraint: ">= 1.0.0, < 1.2.3"},
					Fix:     &db.Fix{Version: "1.2.3", State: db.FixedStatus},
				}}, p.BlobValue.Ranges)
			}
			require.ElementsMatch(t, tt.wantPackages, names)
		})
	}
}
