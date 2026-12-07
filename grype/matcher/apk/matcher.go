package apk

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/scylladb/go-set/strset"

	"github.com/anchore/grype/grype/internal/ignorereasons"
	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/matcher/internal"
	"github.com/anchore/grype/grype/matcher/internal/result"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/search"
	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/grype/vulnerability"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

var (
	nakVersionString = version.MustGetConstraint("< 0", version.ApkFormat).String()

	nakConstraint = search.ByConstraintFunc(func(c version.Constraint) (bool, error) {
		return c.String() == nakVersionString, nil
	})
)

type Matcher struct{}

func (m *Matcher) PackageTypes() []syftPkg.Type {
	return []syftPkg.Type{syftPkg.ApkPkg}
}

func (m *Matcher) Type() match.MatcherType {
	return match.ApkMatcher
}

// Match collects vulnerability matches and ignore filters for an APK package from three sources: the
// authoritative distro security feed, explicit NAK entries, and upstream NVD (CPE) data reconciled
// against the feed. Each source covers the package and its upstream/origin packages.
//
// Everything is reconciled in result.Set space by vulnerability identity -- ID plus aliases -- so
// records naming the same vulnerability under different IDs (a CGA and its CVE, say) are deduplicated
// correctly.
//
// A nil distro is not an error: the distro-feed and NAK paths simply contribute nothing, and the
// package is still matched against NVD.
func (m *Matcher) Match(vp vulnerability.Provider, p pkg.Package) ([]match.Match, []match.IgnoreFilter, error) {
	// the distro feed is the authority for an apk. What it considers this version vulnerable to
	// becomes matches; the rest -- already fixed at this version, explicitly unaffected, or NAK'd --
	// is what the other sources reconcile against, and becomes ignores for packages overlapping this
	// one by file.
	vulnerable, allFixed, err := m.distroResults(vp, p)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to find distro matches for apk pkg=%q: %w", p.Name, err)
	}
	vulnerable = resolveChainguardOSVFixStates(vulnerable)

	// NVD counts only where the feed is silent: a record the feed considers vulnerable is already
	// reported as the authoritative distro match, and one the feed has settled needs no second opinion.
	cpeVulnerable, cpeIgnores, err := m.cpeResults(vp, p)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to find nvd matches for apk pkg=%q: %w", p.Name, err)
	}
	distroVulnerable := vulnerable
	vulnerable = vulnerable.Merge(cpeVulnerable.Remove(vulnerable).Remove(allFixed))

	// NAK entries never produce matches of their own, only ignores
	nakIgnores, err := m.nakIgnores(vp, p, distroVulnerable)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to find naks for apk pkg=%q: %w", p.Name, err)
	}

	ignores := slices.Concat(
		cpeIgnores,
		nakIgnores,
		internal.OwnershipIgnores(p, ignorereasons.DistroFixed, withoutAdvisoryRefs(allFixed.Vulnerabilities())...),
	)

	return vulnerable.ToMatches(p), ignores, nil
}

// distroResults searches the authoritative distro feed for the package and each of its upstream/origin
// packages, and partitions what it finds: records this version is vulnerable to, and the rest.
//
// allFixed is broader than its name: alongside records already fixed at this version it holds the ones
// the feed calls unaffected, and apk "< 0" NAKs, which are vulnerable at no version and so land here
// too. That is what makes it the right thing to reconcile other sources against.
func (m *Matcher) distroResults(vp vulnerability.Provider, p pkg.Package) (vulnerable, allFixed result.Set, err error) {
	// APK has no epochs, so no comparison config
	return internal.FindResultsByDistroAcrossUpstreams(vp, p, nil, internal.UpstreamPackages(vp, p), m.Type(), nil)
}

// nakIgnores collects explicit NAK ("< 0") entries for the package and its upstreams and returns them
// as ignore filters. NAK entries never produce matches; they only allow later rules to suppress the
// same vulnerability on packages that overlap this one by location.
//
// A NAK that shares a vulnerability identifier or alias with an entry the feed still considers vulnerable
// for this package (vulnerable) produces no ignore, the same way FindResultsByDistro drops a fixed entry
// that overlaps a vulnerable one. A feed that publishes one entry per advisory (Chainguard's OSV feed) can
// carry, for one package, a false positive about one of its files and an open advisory about another file;
// the open advisory must keep its findings.
func (m *Matcher) nakIgnores(vp vulnerability.Provider, p pkg.Package, vulnerable result.Set) ([]match.IgnoreFilter, error) {
	if p.Distro == nil {
		return nil, nil
	}

	provider := result.NewProvider(vp, p, m.Type())

	naks, err := provider.FindResults(
		search.ByDistro(*p.Distro),
		search.ByPackageName(p.Name),
		search.ByArchitecture(p.Arch),
		nakConstraint,
	)
	if err != nil {
		return nil, err
	}

	for _, upstreamPkg := range internal.UpstreamPackages(vp, p) {
		if upstreamPkg.Distro == nil {
			continue
		}
		upstreamNaks, err := provider.FindResults(
			search.ByDistro(*upstreamPkg.Distro),
			search.ByPackageName(upstreamPkg.Name),
			// p's own source only adds records that specify an architecture; p's own search already
			// finds those that don't
			search.ByArchitecture(upstreamPkg.Arch).WithRequired(internal.IsSameUpstream(upstreamPkg, p)),
			nakConstraint,
			search.WithPackage(upstreamPkg),
		)
		if err != nil {
			return nil, err
		}
		naks = naks.Merge(upstreamNaks)
	}

	return internal.OwnershipIgnores(p, ignorereasons.DistroNAK, withoutAdvisoryRefs(naks.Remove(vulnerable).Vulnerabilities())...), nil
}

// cpeResults finds NVD (CPE-indexed) results for the package itself and for each of its
// upstream/origin packages, the latter recorded against the SBOM package. Searching the origin is what
// surfaces, for example, an openssl CVE for a libssl3 APK whose origin is openssl.
func (m *Matcher) cpeResults(provider vulnerability.Provider, p pkg.Package) (result.Set, []match.IgnoreFilter, error) {
	disclosures, ignores, err := m.cpeDisclosures(provider, p)
	if err != nil {
		return nil, nil, err
	}

	for _, upstreamPkg := range pkg.UpstreamPackages(p) {
		upstreamDisclosures, upstreamIgnores, err := m.cpeDisclosures(provider, upstreamPkg)
		if err != nil {
			return nil, nil, err
		}
		disclosures = disclosures.Merge(upstreamDisclosures)
		ignores = append(ignores, upstreamIgnores...)
	}

	return disclosures, ignores, nil
}

func (m *Matcher) cpeDisclosures(provider vulnerability.Provider, searchPkg pkg.Package) (result.Set, []match.IgnoreFilter, error) {
	cpeSet, ignores, err := internal.FindResultsByCPEs(provider, searchPkg, m.Type())
	if err != nil {
		if !errors.Is(err, internal.ErrEmptyCPEMatch) {
			return nil, nil, err
		}
		return result.Set{}, ignores, nil
	}

	if len(cpeSet) == 0 {
		return cpeSet, ignores, nil
	}

	if searchPkg.Distro == nil {
		// no distro feed, so no authority to defer to: NVD's fix is the only information there is
		return cpeSet, ignores, nil
	}

	// NVD cannot know when the distro will ship a fix, and an inferred NVD fix is an upstream release
	// number rather than an apk version, so no record leaves here carrying one (see #2162)
	return stripFixState(cpeSet), ignores, nil
}

func stripFixState(s result.Set) result.Set {
	return s.Map(func(r *result.Result) {
		vulns := make([]vulnerability.Vulnerability, len(r.Vulnerabilities))
		for i, v := range r.Vulnerabilities {
			if len(v.Fix.Versions) > 0 {
				v.Fix = vulnerability.Fix{State: vulnerability.FixStateUnknown}
			}
			vulns[i] = v
		}
		r.Vulnerabilities = vulns
	})
}

// withoutAdvisoryRefs drops related Chainguard advisory (CGA) ids from records about to become ownership
// ignores. A Chainguard OSV row relates its own CGA so a finding can show which advisories made it, but no
// record is found under a CGA id it only relates (a record without an upstream id is named after its CGA,
// and its ID is kept), so an ignore for one would never apply.
func withoutAdvisoryRefs(vulns []vulnerability.Vulnerability) []vulnerability.Vulnerability {
	out := make([]vulnerability.Vulnerability, len(vulns))
	for i, v := range vulns {
		if slices.ContainsFunc(v.RelatedVulnerabilities, isAdvisoryRef) {
			v.RelatedVulnerabilities = slices.DeleteFunc(slices.Clone(v.RelatedVulnerabilities), isAdvisoryRef)
		}
		out[i] = v
	}
	return out
}

func isAdvisoryRef(r vulnerability.Reference) bool {
	return len(r.ID) > len("CGA-") && strings.EqualFold(r.ID[:len("CGA-")], "CGA-")
}

// chainguardOSVLabel is the OS label version of Chainguard's OSV rows (db.CGALabelVersion), which a
// client reaches only through the DB's search rule for chainguard and wolfi: a result found there was
// searched at that label.
const chainguardOSVLabel = "cga"

// isChainguardOSVResult reports whether r was found in Chainguard's OSV rows (see chainguardOSVLabel).
func isChainguardOSVResult(r result.Result) bool {
	for _, d := range r.Details {
		if params, ok := d.SearchedBy.(match.DistroParameters); ok && strings.EqualFold(params.Distro.Version, chainguardOSVLabel) {
			return true
		}
	}
	return false
}

// resolveChainguardOSVFixStates gives every record of one finding the same fix, so the match they fold into
// reports the state of the package rather than whichever record ranked first. It applies only to results
// found in Chainguard's OSV rows (see isChainguardOSVResult); every other apk feed's results are left as
// they are.
//
// Chainguard's OSV feed publishes one advisory per bundled component and keeps each as its own row, and a
// package can be vulnerable to more than one of them at its version. They become one finding
// (match.Matches folds them by fingerprint), whose fix must be the package's:
//   - an open entry (no fixed version) beats a fixed one: upgrading to the fixed version does not
//     clear the open advisory, so the finding offers no fixed version;
//   - among open entries, wont-fix only when every one is wont-fix (one detection or pending fix keeps
//     the finding not fixed), and unknown only when every one is unknown;
//   - with only fixed entries, the highest fixed version, the one that clears all of them.
//
// Records are grouped as matches are fingerprinted (vulnerability ID and namespace, the package being
// fixed). A group holding one fix is left as it is.
func resolveChainguardOSVFixStates(s result.Set) result.Set {
	type groupKey struct{ id, namespace string }
	groups := map[groupKey][]vulnerability.Fix{}
	for _, results := range s {
		for _, r := range results {
			if !isChainguardOSVResult(r) {
				continue
			}
			for _, v := range r.Vulnerabilities {
				k := groupKey{v.ID, v.Namespace}
				groups[k] = append(groups[k], v.Fix)
			}
		}
	}

	resolved := map[groupKey]vulnerability.Fix{}
	for k, fixes := range groups {
		if fix, ok := resolveFix(fixes); ok {
			resolved[k] = fix
		}
	}
	if len(resolved) == 0 {
		return s
	}

	return s.Map(func(r *result.Result) {
		if !isChainguardOSVResult(*r) {
			return
		}
		vulns := make([]vulnerability.Vulnerability, len(r.Vulnerabilities))
		for i, v := range r.Vulnerabilities {
			if fix, ok := resolved[groupKey{v.ID, v.Namespace}]; ok {
				v.Fix = fix
			}
			vulns[i] = v
		}
		r.Vulnerabilities = vulns
	})
}

// resolveFix returns the one fix for a group of records of one finding (see resolveChainguardOSVFixStates),
// and false when the records already agree.
func resolveFix(fixes []vulnerability.Fix) (vulnerability.Fix, bool) {
	if len(fixes) < 2 {
		return vulnerability.Fix{}, false
	}

	var open []vulnerability.FixState
	var fixed []vulnerability.Fix
	distinct := strset.New()
	for _, f := range fixes {
		distinct.Add(fmt.Sprintf("%s|%v", f.State, f.Versions))
		if f.State == vulnerability.FixStateFixed && len(f.Versions) > 0 {
			fixed = append(fixed, f)
			continue
		}
		open = append(open, f.State)
	}
	if distinct.Size() < 2 {
		return vulnerability.Fix{}, false
	}

	if len(open) > 0 {
		return vulnerability.Fix{State: openFixState(open)}, true
	}
	return highestFix(fixed), true
}

func openFixState(states []vulnerability.FixState) vulnerability.FixState {
	allWontFix, allUnknown := true, true
	for _, st := range states {
		if st != vulnerability.FixStateWontFix {
			allWontFix = false
		}
		if st != "" && st != vulnerability.FixStateUnknown {
			allUnknown = false
		}
	}
	switch {
	case allWontFix:
		return vulnerability.FixStateWontFix
	case allUnknown:
		return vulnerability.FixStateUnknown
	}
	return vulnerability.FixStateNotFixed
}

// highestFix keeps the highest fixed version across the records, with its availability.
func highestFix(fixes []vulnerability.Fix) vulnerability.Fix {
	var best string
	var bestV *version.Version
	for _, f := range fixes {
		for _, raw := range f.Versions {
			v := version.New(raw, version.ApkFormat)
			if bestV == nil {
				best, bestV = raw, v
				continue
			}
			if c, err := v.Compare(bestV); err == nil && c > 0 {
				best, bestV = raw, v
			}
		}
	}

	out := vulnerability.Fix{State: vulnerability.FixStateFixed, Versions: []string{best}}
	for _, f := range fixes {
		for _, a := range f.Available {
			if a.Version == best && !slices.Contains(out.Available, a) {
				out.Available = append(out.Available, a)
			}
		}
	}
	return out
}
