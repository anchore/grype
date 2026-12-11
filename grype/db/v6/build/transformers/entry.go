package transformers

import (
	"fmt"
	"strings"

	"github.com/anchore/grype/grype/db/data"
	db "github.com/anchore/grype/grype/db/v6"
)

type RelatedEntries struct {
	VulnerabilityHandle *db.VulnerabilityHandle
	Provider            *db.Provider
	Related             []any
}

// CNAAffectedPackage wraps an affected package the nvd transformer built from CNA data (a CVE 5 record's affected[]
// entries, or a CPE lookup row from the CNA's cpeApplicability), so the nvd package merge can tell it from the lookup
// rows NVD's configurations or the `anchoreadp` cpeApplicability produce. Only these rows are dropped when another
// provider covers the package; the writer writes the handle unchanged.
type CNAAffectedPackage struct {
	Handle db.AffectedPackageHandle
	// Restated holds the CPE lookup rows for the same package the transformer dropped because the CNA states their
	// ranges. The merge writes them back when it drops this row, so the drop never removes a lookup row built from
	// NVD's configurations or the `anchoreadp` cpeApplicability.
	Restated []db.AffectedPackageHandle
}

// GoVulnDBAffectedPackage wraps an affected package emitted by the govulndb transformer with
// ranges and PseudoVersion fixes(see the goVulnDBMerger's handleEntry).
type GoVulnDBAffectedPackage struct {
	Handle db.AffectedPackageHandle

	// PseudoVersionFix is the fixed version of the record's single standard range, when it is a
	// Go pseudo-version and the record carries exactly one custom range describing the same fix
	// in the module's real (tag) versioning. An aliased GHSA range pinned to this exact
	// pseudo-version can be replaced with CustomRanges.
	PseudoVersionFix string

	// CustomRanges is the ecosystem_specific.custom_ranges in the module's
	// real (tag) versioning; the replacement payload for a GHSA range still pinned to
	// PseudoVersionFix.
	CustomRanges []db.Range
}

func NewEntries(models ...any) []data.Entry {
	var entry RelatedEntries

	for i := range models {
		model := models[i]
		switch m := model.(type) {
		case db.VulnerabilityHandle:
			entry.VulnerabilityHandle = &m
		case db.AffectedPackageHandle, db.UnaffectedPackageHandle, db.AffectedCPEHandle,
			db.UnaffectedCPEHandle, db.KnownExploitedVulnerabilityHandle, db.EpssHandle, db.CWEHandle,
			db.SsvcHandle, db.OperatingSystemEOLHandle, GoVulnDBAffectedPackage, CNAAffectedPackage:
			entry.Related = append(entry.Related, m)
		case db.Provider:
			entry.Provider = &m
		default:
			panic(fmt.Sprintf("unsupported model type: %T", m))
		}
	}

	return []data.Entry{
		{
			DBSchemaVersion: db.ModelVersion,
			Data:            entry,
		},
	}
}

func (re RelatedEntries) String() string {
	var pkgs []string
	for _, r := range re.Related {
		switch v := r.(type) {
		case db.AffectedPackageHandle:
			pkgs = append(pkgs, v.Package.String())
		case GoVulnDBAffectedPackage:
			pkgs = append(pkgs, v.Handle.Package.String())
		case CNAAffectedPackage:
			pkgs = append(pkgs, v.Handle.Package.String())
		case db.AffectedCPEHandle:
			pkgs = append(pkgs, fmt.Sprintf("%s/%s", v.CPE.Vendor, v.CPE.Product))
		case db.KnownExploitedVulnerabilityHandle:
			pkgs = append(pkgs, "kev="+v.Cve)
		}
	}
	var fields []string
	if re.VulnerabilityHandle != nil {
		fields = append(fields, fmt.Sprintf("vuln=%q", re.VulnerabilityHandle.Name))
		fields = append(fields, fmt.Sprintf("provider=%q", re.VulnerabilityHandle.ProviderID))
	} else if re.Provider != nil {
		fields = append(fields, fmt.Sprintf("provider=%q", re.Provider.ID))
	}

	fields = append(fields, fmt.Sprintf("entries=%d", len(re.Related)))

	return fmt.Sprintf("%s: %s", strings.Join(fields, " "), strings.Join(pkgs, ", "))
}
