package osv

import (
	"fmt"
	"regexp"
	"slices"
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
	"github.com/anchore/grype/internal/log"
	"github.com/anchore/packageurl-go"
	"github.com/anchore/syft/syft/pkg"
)

type chainguardStrategy struct{}

// Matches identifies CG OSV records by their "CGA-" prefix
func (chainguardStrategy) Matches(id string) bool {
	return strings.HasPrefix(id, "CGA-")
}

// strict on purpose: the feed carries ids like "cve36" and CVEs typed with U+2011 hyphens
var cveIDPattern = regexp.MustCompile(`^CVE-\d{4}-\d{4,}$`)

// cgNames picks the vulnerability name(s) from `upstream`: every CVE, else the smallest GHSA, else
// the smallest GO id, else the smallest CGP id (Chainguard's id for a finding with no public id yet),
// else the CGA. Chainguard mints one CGA per package, arch and bundled component,
// so naming findings by CGA would hide the CVE and multiply findings. Taking the smallest id keeps
// the name independent of the order ids are listed in.
func cgNames(vuln unmarshal.OSVVulnerability) []string {
	var cves, ghsas, gos, cgps []string
	for _, id := range vuln.Upstream {
		switch {
		case cveIDPattern.MatchString(id):
			cves = append(cves, id)
		case strings.HasPrefix(id, "GHSA-"):
			ghsas = append(ghsas, id)
		case strings.HasPrefix(id, "GO-"):
			gos = append(gos, id)
		case strings.HasPrefix(id, "CGP-"):
			cgps = append(cgps, id)
		}
	}

	switch {
	case len(cves) > 0:
		return cves
	case len(ghsas) > 0:
		return []string{slices.Min(ghsas)}
	case len(gos) > 0:
		return []string{slices.Min(gos)}
	case len(cgps) > 0:
		return []string{slices.Min(cgps)}
	}

	log.WithFields("id", vuln.ID, "upstream", vuln.Upstream).
		Warn("chainguard record carries no usable upstream identifier; keeping the CGA as the vulnerability name")
	return []string{vuln.ID}
}

// Transform CG OSV records into grype DB entries. CG OSV records specify the range of vulnerable versions
// for a given vulnerability. Entries are marked MergeByName so records sharing a name become one handle.
func (chainguardStrategy) Transform(vuln unmarshal.OSVVulnerability, state provider.State) ([]data.Entry, error) {
	severities, err := getSeverities(vuln)
	if err != nil {
		return nil, fmt.Errorf("unable to obtain severities: %w", err)
	}

	// The record's ids go on its own package rows, not the shared handle's Aliases: `upstream` lists
	// what the CGA derives from, not ids of one vulnerability, so on the merged handle a record listing
	// [CVE-A, CVE-B] would make every CVE-A finding claim CVE-B too. `related` means "different", so
	// it is ignored.
	packageCVEs := dedupeIDs(slices.Concat(vuln.Aliases, vuln.Upstream, []string{vuln.ID}))

	var entries []data.Entry
	for _, vulnName := range cgNames(vuln) {
		in := []any{
			db.VulnerabilityHandle{
				Name:          vulnName,
				Status:        db.VulnerabilityActive,
				PublishedDate: &vuln.Published,
				ModifiedDate:  &vuln.Modified,
				WithdrawnDate: nil,
				ProviderID:    state.Provider,
				Provider:      provider.Model(state),
				BlobValue: &db.VulnerabilityBlob{
					// must track Name: a per-record CGA here would keep every blob digest distinct
					ID:          vulnName,
					Assigners:   nil,
					Description: vuln.Details,
					References:  cgReferences(vuln),
					Severities:  append([]db.Severity{}, severities...),
				},
			},
		}

		for _, uph := range cgAffectedPackages(vuln, packageCVEs) {
			in = append(in, uph)
		}
		entries = append(entries, transformers.NewMergeableEntries(in...)...)
	}
	return entries, nil
}

// dedupeIDs preserves feed order, so blob digests are reproducible.
func dedupeIDs(ids []string) []string {
	if len(ids) < 2 {
		return ids
	}
	seen := make(map[string]struct{}, len(ids))
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		out = append(out, id)
	}
	return out
}

// cgReferences convert OSV references into grype DB references. Reference.ID is left empty: ADVISORY
// refs include third-party URLs (e.g. Red Hat errata), and a per-record CGA would defeat the merge.
func cgReferences(vuln unmarshal.OSVVulnerability) []db.Reference {
	var refs []db.Reference
	for _, ref := range vuln.References {
		refs = append(refs, db.Reference{
			URL:  ref.URL,
			Tags: []string{string(ref.Type)},
		})
	}
	return refs
}

// cgAffectedPackages converts OSV affected packages into grype DB affected package handles. CG OSV records
// specify the range of vulnerable versions for a given vulnerability, so we convert those ranges into grype
// DB ranges and attach them to the affected package handle blob.
func cgAffectedPackages(vuln unmarshal.OSVVulnerability, cves []string) []db.AffectedPackageHandle {
	if len(vuln.Affected) == 0 {
		return nil
	}
	var aphs []db.AffectedPackageHandle
	for _, affected := range vuln.Affected {
		var ranges []db.Range
		for _, r := range affected.Ranges {
			ranges = append(ranges, getGrypeRangesFromRange(r, cgRangeType(r.Type))...)
		}
		ranges = cgWithUnfixedState(ranges, affected)
		purlType := pkg.TypeFromPURL(affected.Package.Purl)
		aphs = append(aphs, db.AffectedPackageHandle{
			OperatingSystem: cgOperatingSystem(affected.Package.Ecosystem),
			Package: &db.Package{
				// the OSV ecosystem names the distro, which is
				// the row's OS, ecosystem here is the package type
				Ecosystem: purlType.String(),
				Name:      name.Normalize(affected.Package.Name, purlType),
			},
			BlobValue: &db.PackageBlob{
				CVEs:       cves,
				Ranges:     ranges,
				Qualifiers: cgGetQualifiers(affected),
			},
		})
	}
	sort.Sort(internal.ByAffectedPackage(aphs))
	return aphs
}

// values of affected[].ecosystem_specific.components[].latest_event_status. The other two, "fixed" and
// "false_positive_determination" (a NAK), already reach grype through the range.
const (
	cgStatusFixNotPlanned   = "fix_not_planned"
	cgStatusPendingUpstream = "pending_upstream_fix"
	cgStatusTruePositive    = "true_positive_determination"
	cgStatusDetection       = "detection"
)

// cgLatestEventStatus returns the status all components agree on, or "" (a component with no
// status counts as disagreeing). No entry in the feed disagrees today.
func cgLatestEventStatus(affected osvmodel.Affected) string {
	components, ok := affected.EcosystemSpecific["components"].([]any)
	if !ok {
		return ""
	}
	var status string
	for i, component := range components {
		fields, _ := component.(map[string]any)
		value, _ := fields["latest_event_status"].(string)
		switch {
		case i == 0:
			status = value
		case status != value:
			log.WithFields("package", affected.Package.Name, "statuses", []string{status, value}).
				Warn("chainguard affected entry has components with disagreeing latest_event_status; leaving the fix state unknown")
			return ""
		}
	}
	return status
}

// "detection" means triage is unfinished, not "affected, no fix", so it stays unknown.
func cgUnfixedFixStatus(affected osvmodel.Affected) db.FixStatus {
	switch cgLatestEventStatus(affected) {
	case cgStatusFixNotPlanned:
		return db.WontFixStatus
	case cgStatusPendingUpstream, cgStatusTruePositive:
		return db.NotFixedStatus
	case cgStatusDetection:
		return db.UnknownFixStatus
	}
	return db.UnknownFixStatus
}

// cgWithUnfixedState gives an entry with no range (only `introduced: "0"`) a versionless range to
// carry its fix state; an empty constraint leaves matching unchanged.
func cgWithUnfixedState(ranges []db.Range, affected osvmodel.Affected) []db.Range {
	if len(ranges) > 0 {
		return ranges
	}
	state := cgUnfixedFixStatus(affected)
	if state == db.UnknownFixStatus {
		return ranges
	}
	return []db.Range{{Fix: &db.Fix{State: state}}}
}

// cgRangeType maps an OSV range type to the grype version-format string.
// ECOSYSTEM ranges describe APK versions ("apk" format); all other range
// types fall back to the default mapping. CG OSV records should all use
// ECOSYSTEM, but the fallback is here so unexpected shapes don't silently
// become "unknown".
func cgRangeType(t osvmodel.RangeType) string {
	if t == osvmodel.RangeEcosystem {
		// ECOSYSTEM ranges carry versions in the ecosystem's native scheme; for
		// Chainguard/Wolfi that is apk versioning (e.g. "2.4.63-r1"). Store the apk
		// format explicitly — the default "ecosystem" string parses to UnknownFormat,
		// whose fuzzy comparison mis-orders apk pkgrels (e.g. it would call
		// 2.4.63-r10 vulnerable against "< 2.4.63-r9").
		return pkg.ApkPkg.String()
	}
	return defaultRangeType(t)
}

// cgGetQualifiers extracts qualifiers from the affected package's PURL. CG OSV records
// may specify an "arch" qualifier in the PURL, which we extract and store in the grype
// DB PackageQualifiers. If the PURL is malformed, empty, or carries no "arch" qualifier,
// returns nil.
func cgGetQualifiers(affected osvmodel.Affected) *db.PackageQualifiers {
	if affected.Package.Purl == "" {
		return nil
	}
	purl, err := packageurl.FromString(affected.Package.Purl)
	if err != nil {
		return nil
	}
	for _, q := range purl.Qualifiers {
		// if we have a purl with an "arch" qualifier, we want to pull that out and
		// store it in the qualifiers for this affected package
		if q.Key == "arch" && q.Value != "" {
			arch := q.Value
			return &db.PackageQualifiers{
				Architecture: &arch,
			}
		}
	}
	return nil
}

// cgOperatingSystem maps the OSV ecosystem string to a grype DB OperatingSystem row.
// CG OSV advisories can carry affected entries across multiple apk-based distros
// (Chainguard, Wolfi). Each becomes its own OS row so apk-distro matchers can find
// them via the operating_systems table + operating_system_specifier_overrides.
// Returns nil if the ecosystem is not a known apk distro — caller skips that entry.
func cgOperatingSystem(ecosystem string) *db.OperatingSystem {
	lower := strings.ToLower(ecosystem)
	switch lower {
	case "chainguard", "wolfi":
		return &db.OperatingSystem{
			Name:         lower,
			ReleaseID:    lower,
			LabelVersion: db.CGALabelVersion, // apart from the secdb rows at "rolling"
		}
	}
	return nil
}
