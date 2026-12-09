package v6

import (
	"testing"

	"github.com/stretchr/testify/assert"

	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/build/transformers"
)

// The rows below are copied from the published grype DB of 2026-12-08 (CVE-2026-25854 and GHSA-9m3c-qcxr-9x87,
// unscoped rows for org.apache.tomcat:tomcat-catalina). The nvd row comes from the curated CPE-to-package lookup,
// which main writes today, and it states the range ">= 10.0.0-M1, < 10.1.53". The GHSA states no range for
// Tomcat 10.0.x, so dropping the nvd row removes the only row that reaches 10.0.x.
func TestNVDPackageMerge_keepsLookupRowWithARangeTheGHSADoesNotState(t *testing.T) {
	const pkgName = "org.apache.tomcat:tomcat-catalina"
	ecosystem := "java-archive"

	nvdEntry := transformers.RelatedEntries{
		VulnerabilityHandle: &db.VulnerabilityHandle{
			Name:       "CVE-2026-25854",
			ProviderID: "nvd",
			BlobValue:  &db.VulnerabilityBlob{ID: "CVE-2026-25854"},
		},
		Related: []any{
			db.AffectedPackageHandle{
				Package: &db.Package{Ecosystem: ecosystem, Name: pkgName},
				BlobValue: &db.PackageBlob{
					CVEs: []string{"CVE-2026-25854"},
					Ranges: []db.Range{
						{Version: db.Version{Type: "maven", Constraint: ">= 10.0.0-M1, < 10.1.53"}, Fix: &db.Fix{Version: "10.1.53", State: db.FixedStatus}},
						{Version: db.Version{Type: "maven", Constraint: ">= 11.0.0-M1, < 11.0.20"}, Fix: &db.Fix{Version: "11.0.20", State: db.FixedStatus}},
						{Version: db.Version{Type: "maven", Constraint: ">= 8.5.30, <= 8.5.100"}},
						{Version: db.Version{Type: "maven", Constraint: ">= 9.0.0-M23, < 9.0.116"}, Fix: &db.Fix{Version: "9.0.116", State: db.FixedStatus}},
					},
				},
			},
		},
	}

	ghsaRow := func(constraint, fix string) db.AffectedPackageHandle {
		return db.AffectedPackageHandle{
			Package: &db.Package{Ecosystem: ecosystem, Name: pkgName},
			BlobValue: &db.PackageBlob{
				CVEs:   []string{"CVE-2026-25854"},
				Ranges: []db.Range{{Version: db.Version{Type: "java", Constraint: constraint}, Fix: &db.Fix{Version: fix, State: db.FixedStatus}}},
			},
		}
	}
	ghsaEntry := transformers.RelatedEntries{
		VulnerabilityHandle: &db.VulnerabilityHandle{
			Name:       "GHSA-9m3c-qcxr-9x87",
			ProviderID: "github",
			Status:     db.VulnerabilityActive,
			BlobValue:  &db.VulnerabilityBlob{ID: "GHSA-9m3c-qcxr-9x87", Aliases: []string{"CVE-2026-25854"}},
		},
		Related: []any{
			ghsaRow(">=10.1.0-M1,<10.1.53", "10.1.53"),
			ghsaRow(">=11.0.0-M1,<11.0.20", "11.0.20"),
			ghsaRow(">=8.5.30,<9.0.116", "9.0.116"),
		},
	}

	out := mergeFor(nvdEntry, ghsaEntry)
	var nvdOut *transformers.RelatedEntries
	for i := range out {
		if out[i].VulnerabilityHandle.ProviderID == "nvd" {
			nvdOut = &out[i]
		}
	}
	if !assert.NotNil(t, nvdOut, "the nvd entry is written") {
		return
	}
	assert.Equal(t, []string{pkgName}, packageNames(*nvdOut),
		"the lookup row states >= 10.0.0-M1 for Tomcat 10.0.x, which no GHSA range covers, so it should be kept")
}
