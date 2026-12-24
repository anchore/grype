package osv

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/anchore/grype/grype/db/data"
	"github.com/anchore/grype/grype/db/internal/provider/unmarshal"
	"github.com/anchore/grype/grype/db/provider"
	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/build/transformers"
	"github.com/anchore/grype/grype/db/v6/build/transformers/internal"
	"github.com/anchore/grype/grype/db/v6/name"
	"github.com/anchore/grype/internal/log"
	"github.com/anchore/syft/syft/pkg"
)

const (
	sealProvider = "seal"

	// sealSemverRange is the range type of the ecosystems whose versions are semver (npm, NuGet, Packagist)
	sealSemverRange = "semver"
)

// sealEcosystem is how a Seal OSV ecosystem is stored: the package type its packages are cataloged as, and
// the grype version format of its ranges.
type sealEcosystem struct {
	packageType pkg.Type
	rangeType   string

	// renamedPrefix and sealedPatch are set for an ecosystem whose upstream-named packages are stored with
	// the upstream records (see sealStrategy): renamedPrefix starts the names of Seal's renamed packages,
	// and sealedPatch matches the sealed patch a fixed version ends with.
	renamedPrefix string
	sealedPatch   *regexp.Regexp
}

// sealEcosystems are the Seal OSV ecosystems stored. The feed's OS packages are not.
var sealEcosystems = map[string]sealEcosystem{
	"Seal:PyPI":  {packageType: pkg.PythonPkg, rangeType: "python"},
	"Seal:Maven": {packageType: pkg.JavaPkg, rangeType: "maven"},
	// Seal publishes no renamed Packagist packages
	"Seal:Packagist": {packageType: pkg.PhpComposerPkg, rangeType: sealSemverRange},
	"Seal:npm": {packageType: pkg.NpmPkg, rangeType: sealSemverRange,
		renamedPrefix: "@seal-security/", sealedPatch: regexp.MustCompile(`(-)sp\d+(?:p\d+)?$`)},
	"Seal:Go": {packageType: pkg.GoModulePkg, rangeType: "go",
		renamedPrefix: "sealsecurity.io/", sealedPatch: regexp.MustCompile(`(-)sp\d+(?:p\d+)?(\+incompatible)?$`)},
	"Seal:RubyGems": {packageType: pkg.GemPkg, rangeType: "gem",
		renamedPrefix: "seal-", sealedPatch: regexp.MustCompile(`(\.)sp\d+(?:p\d+)?$`)},
	// Seal publishes no renamed NuGet packages
	"Seal:NuGet": {packageType: pkg.DotnetPkg, rangeType: sealSemverRange, sealedPatch: regexp.MustCompile(`(-)sp\d+(?:p\d+)?$`)},
}

// storedWithUpstream is true for a package whose rows are stored with the upstream records: an
// upstream-named package of an ecosystem whose sealed version can be another publisher's version.
func (e sealEcosystem) storedWithUpstream(name string) bool {
	return e.sealedPatch != nil && (e.renamedPrefix == "" || !strings.HasPrefix(name, e.renamedPrefix))
}

// sealedBuildsFrom is the range of the sealed builds of a version from its sealed fix on: from the fix to
// the least version above every sealed patch of the version (patch `sq`, e.g. `1.12.4-sq` for
// `1.12.4-sp2p2`), which excludes the upstream version: it sorts below a sealed build when it is itself
// a prerelease (a Go pseudo-version) and above one otherwise. Empty for a fix with no sealed patch.
func (e sealEcosystem) sealedBuildsFrom(fix string) string {
	if !e.sealedPatch.MatchString(fix) {
		return ""
	}
	return normalizeConstraint(fmt.Sprintf(">= %s < %s", fix, e.sealedPatch.ReplaceAllString(fix, "${1}sq${2}")), e.rangeType)
}

// sealNoFix is Seal's fixed version for a vulnerability no sealed build of the version fixes yet (patch
// 999, e.g. `2.8+sp999`, `1.12.1-sp999`, `v26.1.0-sp999+incompatible`)
var sealNoFix = regexp.MustCompile(`[.+-]sp999(?:\+incompatible)?$`)

// sealStrategy handles the records of Seal Security's feed (the vunnel "seal" provider), which states which
// of Seal's builds of an open source package (its sealed packages) each vulnerability affects.
//
// Seal-specific decisions:
//   - Records are named by the upstream vulnerability (CVE-*, GHSA-*), so the strategy is chosen by
//     provider rather than by ID prefix.
//   - An affected range covers Seal's builds of one upstream version: `>= 4.2.8+sp0, < 4.2.8+sp2` reports
//     builds before the second sealed patch vulnerable. A fix of patch 999 is Seal's marker for no sealed
//     fix yet, so that range is stored unfixed.
//   - A PyPI, Maven or Packagist package, or a renamed package, is stored under the Seal ecosystem of its package type
//     (see v6.SealEcosystem), so only the searches of sealed packages, which the search rules send there,
//     find it in place of the upstream records.
//   - An upstream-named npm, Go, gem or NuGet package, whose sealed version (e.g. `1.12.4-sp2p2`) can also be
//     another publisher's version, is stored with the upstream records instead, as Chainguard Libraries'
//     statements are: the package's own search finds Seal's records beside the upstream ones, and each
//     sealed fix is also stored as an unaffected record of the sealed builds from the fix on, which denies
//     the upstream records of that vulnerability (by ID or alias). A package of another publisher finds
//     no Seal record, and a vulnerability Seal has no record of is reported by the upstream records.
type sealStrategy struct{}

// Matches claims every record of the seal provider (see providerStrategies)
func (sealStrategy) Matches(string) bool {
	return true
}

func (sealStrategy) Transform(vuln unmarshal.OSVVulnerability, state provider.State) ([]data.Entry, error) {
	severities, err := getSeverities(vuln)
	if err != nil {
		return nil, fmt.Errorf("unable to obtain severities: %w", err)
	}

	status := db.VulnerabilityActive
	var withdrawnDate *time.Time
	if !vuln.Withdrawn.IsZero() {
		status = db.VulnerabilityRejected
		withdrawnDate = &vuln.Withdrawn
	}

	in := []any{db.VulnerabilityHandle{
		Name:          vuln.ID,
		Status:        status,
		PublishedDate: &vuln.Published,
		ModifiedDate:  &vuln.Modified,
		WithdrawnDate: withdrawnDate,
		ProviderID:    state.Provider,
		Provider:      provider.Model(state),
		BlobValue: &db.VulnerabilityBlob{
			ID:          vuln.ID,
			Description: vuln.Details,
			References:  cgReferences(vuln),
			Aliases:     vuln.Aliases,
			Severities:  severities,
		},
	}}

	aphs, uphs := sealPackages(vuln)
	for _, aph := range aphs {
		in = append(in, aph)
	}
	for _, uph := range uphs {
		in = append(in, uph)
	}
	return transformers.NewEntries(in...), nil
}

func sealPackages(vuln unmarshal.OSVVulnerability) ([]db.AffectedPackageHandle, []db.UnaffectedPackageHandle) {
	cves := sealCVEs(vuln)
	var aphs []db.AffectedPackageHandle
	var uphs []db.UnaffectedPackageHandle
	for _, affected := range vuln.Affected {
		eco, ok := sealEcosystems[affected.Package.Ecosystem]
		if !ok {
			log.WithFields("id", vuln.ID, "ecosystem", affected.Package.Ecosystem, "package", affected.Package.Name).
				Trace("skipping Seal affected package of an ecosystem no search rule routes to")
			continue
		}
		var ranges []db.Range
		for _, r := range affected.Ranges {
			for _, rng := range getGrypeRangesFromRange(r, eco.rangeType) {
				if rng.Fix != nil && sealNoFix.MatchString(rng.Fix.Version) {
					rng.Fix = &db.Fix{State: db.NotFixedStatus}
				}
				ranges = append(ranges, rng)
			}
		}
		if len(ranges) == 0 {
			// a handle with no ranges would match every version
			log.WithFields("id", vuln.ID, "package", affected.Package.Name).Warn("skipping Seal affected package with no ranges")
			continue
		}
		p := &db.Package{
			Ecosystem: db.SealEcosystem(eco.packageType),
			Name:      name.Normalize(affected.Package.Name, eco.packageType),
		}
		if eco.storedWithUpstream(affected.Package.Name) {
			p.Ecosystem = string(eco.packageType)
			if unaffected := sealUnaffectedRanges(eco, ranges); len(unaffected) > 0 {
				uphs = append(uphs, db.UnaffectedPackageHandle{
					Package:   p,
					BlobValue: &db.PackageBlob{CVEs: cves, Ranges: unaffected},
				})
			}
		}
		aphs = append(aphs, db.AffectedPackageHandle{
			Package:   p,
			BlobValue: &db.PackageBlob{CVEs: cves, Ranges: ranges},
		})
	}
	sort.Sort(internal.ByAffectedPackage(aphs))
	sort.Sort(internal.ByUnaffectedPackage(uphs))
	return aphs, uphs
}

// sealUnaffectedRanges are the sealed builds the fixes of ranges fix: from each fix on (see
// sealedBuildsFrom)
func sealUnaffectedRanges(eco sealEcosystem, ranges []db.Range) []db.Range {
	var out []db.Range
	for _, r := range ranges {
		if r.Fix == nil || r.Fix.State != db.FixedStatus {
			continue
		}
		constraint := eco.sealedBuildsFrom(r.Fix.Version)
		if constraint == "" {
			log.WithFields("version", r.Fix.Version).Trace("skipping Seal fix with no sealed patch")
			continue
		}
		out = append(out, db.Range{
			Version: db.Version{Type: r.Version.Type, Constraint: constraint},
			Fix:     r.Fix,
		})
	}
	return out
}

// sealCVEs are the CVEs a record describes: its own ID when that is a CVE, and its CVE aliases
func sealCVEs(vuln unmarshal.OSVVulnerability) []string {
	var cves []string
	for _, id := range append([]string{vuln.ID}, vuln.Aliases...) {
		if strings.HasPrefix(id, "CVE-") && !slices.Contains(cves, id) {
			cves = append(cves, id)
		}
	}
	return cves
}
