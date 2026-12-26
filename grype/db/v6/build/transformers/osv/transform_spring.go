package osv

import (
	"fmt"
	"sort"
	"strings"

	"github.com/anchore/grype/grype/db/data"
	"github.com/anchore/grype/grype/db/internal/provider/unmarshal"
	"github.com/anchore/grype/grype/db/internal/provider/unmarshal/osvmodel"
	"github.com/anchore/grype/grype/db/provider"
	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/build/transformers"
	"github.com/anchore/grype/grype/db/v6/build/transformers/internal"
	"github.com/anchore/grype/grype/db/v6/name"
	"github.com/anchore/syft/syft/pkg"
)

// springStrategy handles SPRING-* records from the vunnel spring provider, which
// converts Spring's security advisories (https://spring.io/security) to OSV.
// Spring publishes advisories days to weeks before NVD or GHSA cover them.
//
// Spring-specific decisions:
//   - CVEs are in `aliases` directly; the id is SPRING-<CVE> so it can't collide
//     with the NVD or GHSA record for the same CVE.
//   - Ecosystem is always "Maven" and the name is "group:artifact". Both are
//     stored the way the github transformer stores Maven packages (java-archive
//     type, normalized name) so the java matcher finds them with no changes.
//   - ECOSYSTEM ranges use the maven version format, which orders Spring's
//     5.2.x.RELEASE and 7.0.5.1 style versions correctly.
type springStrategy struct{}

func (springStrategy) Matches(id string) bool {
	return strings.HasPrefix(id, "SPRING-")
}

func (springStrategy) Transform(vuln unmarshal.OSVVulnerability, state provider.State) ([]data.Entry, error) {
	severities, err := getSeverities(vuln)
	if err != nil {
		return nil, fmt.Errorf("unable to obtain severities: %w", err)
	}

	in := []any{
		db.VulnerabilityHandle{
			Name:          vuln.ID,
			ProviderID:    state.Provider,
			Provider:      provider.Model(state),
			Status:        db.VulnerabilityActive,
			ModifiedDate:  &vuln.Modified,
			PublishedDate: &vuln.Published,
			BlobValue: &db.VulnerabilityBlob{
				ID:          vuln.ID,
				Description: vuln.Details,
				References:  springReferences(vuln),
				Aliases:     vuln.Aliases,
				Severities:  severities,
			},
		},
	}

	for _, aph := range springAffectedPackages(vuln) {
		in = append(in, aph)
	}
	return transformers.NewEntries(in...), nil
}

func springReferences(vuln unmarshal.OSVVulnerability) []db.Reference {
	var refs []db.Reference
	for _, ref := range vuln.References {
		refs = append(refs, db.Reference{
			URL:  ref.URL,
			Tags: []string{string(ref.Type)},
		})
	}
	return refs
}

func springAffectedPackages(vuln unmarshal.OSVVulnerability) []db.AffectedPackageHandle {
	var aphs []db.AffectedPackageHandle
	for _, affected := range vuln.Affected {
		var ranges []db.Range
		for _, r := range affected.Ranges {
			ranges = append(ranges, getGrypeRangesFromRange(r, springRangeType(r.Type))...)
		}
		aphs = append(aphs, db.AffectedPackageHandle{
			Package: &db.Package{
				Ecosystem: string(pkg.JavaPkg),
				Name:      name.Normalize(affected.Package.Name, pkg.JavaPkg),
			},
			BlobValue: &db.PackageBlob{
				CVEs:   vuln.Aliases,
				Ranges: ranges,
			},
		})
	}
	sort.Sort(internal.ByAffectedPackage(aphs))
	return aphs
}

// springRangeType maps an OSV range type to the grype version format. The
// provider only writes ECOSYSTEM ranges, which are Maven versions.
func springRangeType(t osvmodel.RangeType) string {
	if t == osvmodel.RangeEcosystem {
		return "maven"
	}
	return defaultRangeType(t)
}
