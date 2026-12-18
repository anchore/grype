package apk

import (
	"fmt"
	"slices"
	"strings"

	"github.com/scylladb/go-set/strset"

	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/internal/ignorereasons"
	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/matcher/internal"
	"github.com/anchore/grype/grype/matcher/internal/result"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/grype/vulnerability"
)

// shouldUseChainguardMatching reports whether p's distro is Chainguard or Wolfi. Their apks may be matched
// against Chainguard's OSV feed (rows at label "cga", reached through DB search rules), which needs the
// rules in this file. Other apk distros never reach them.
func shouldUseChainguardMatching(d *distro.Distro) bool {
	return d != nil && (d.Type == distro.Chainguard || d.Type == distro.Wolfi)
}

// matchChainguard matches a Chainguard or Wolfi apk like Match does, with three differences for Chainguard's
// OSV feed, which has one advisory (CGA) per package, architecture and bundled component:
//   - the records of one finding get one fix state (see resolveChainguardOSVFixStates);
//   - a NAK sharing an id or alias with a vulnerable entry produces no ignore: the feed can NAK one file of
//     a package and keep an open advisory on another, which must keep its findings;
//   - related CGA ids are dropped from ownership ignores (see withoutAdvisoryRefs).
//
// Which rows are searched (secdb at "rolling", or OSV at "cga" without the origin) is decided by the DB's
// search rules, not here.
func (m *Matcher) matchChainguard(vp vulnerability.Provider, p pkg.Package) ([]match.Match, []match.IgnoreFilter, error) {
	vulnerable, allFixed, err := m.distroResults(vp, p)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to find distro matches for apk pkg=%q: %w", p.Name, err)
	}
	vulnerable = resolveChainguardOSVFixStates(vulnerable)
	distroVulnerable := vulnerable

	cpeVulnerable, cpeIgnores, err := m.cpeResults(vp, p)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to find nvd matches for apk pkg=%q: %w", p.Name, err)
	}
	vulnerable = vulnerable.Merge(cpeVulnerable.Remove(vulnerable).Remove(allFixed))

	naks, err := m.naks(vp, p)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to find naks for apk pkg=%q: %w", p.Name, err)
	}

	ignores := slices.Concat(
		cpeIgnores,
		internal.OwnershipIgnores(p, ignorereasons.DistroNAK, withoutAdvisoryRefs(naks.Remove(distroVulnerable).Vulnerabilities())...),
		internal.OwnershipIgnores(p, ignorereasons.DistroFixed, withoutAdvisoryRefs(allFixed.Vulnerabilities())...),
	)

	return vulnerable.ToMatches(p), ignores, nil
}

// withoutAdvisoryRefs drops related CGA ids from records about to become ownership ignores: no record is
// found under a CGA id it only relates, so such an ignore would never apply.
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

// chainguardOSVLabel is the OS label version of Chainguard's OSV rows (db.CGALabelVersion).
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

// resolveChainguardOSVFixStates gives every Chainguard OSV record of one finding (same ID and namespace)
// the same fix. The feed has one record per bundled component, and a package can match several, which
// fold into one match:
//   - an open entry beats a fixed one, since upgrading does not clear the open advisory;
//   - among open entries, wont-fix only if all are wont-fix, unknown only if all are unknown, else not fixed;
//   - with only fixed entries, the highest fixed version.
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

// resolveFix returns the fix for one finding's records, and false when they already agree.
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
