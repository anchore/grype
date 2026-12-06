package internal

import (
	"math"
	"slices"

	internalecho "github.com/anchore/grype/grype/internal/echo"
	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/matcher/internal/result"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/search"
	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/grype/internal/log"
)

// SplitVulnerable partitions the set into records reporting the searched version vulnerable and
// everything else. No vulnerability appears in both.
//
//   - A record's affected ranges are hydrated as separate vulnerabilities; only ranges covering the
//     version are kept.
//   - When searches disagree (e.g. a base distro's rows and a rebuild's channel a search rule selected,
//     or the channels of two rules), the highest-ranked search with a covering range decides (see
//     result.Rank).
//   - Unaffected records (NAKs) deny a candidate ranked at or below their own rank. A NAK from a
//     lower-ranked search (e.g. a base distro a search rule falls back to, or an upstream package's NAK
//     against a direct match) does not deny, and is dropped rather than reported as not vulnerable.
//
// v is the fallback for records whose details do not carry the searched version.
func SplitVulnerable(s result.Set, v *version.Version) (vulnerable, notVulnerable result.Set) {
	affected, unaffected := splitUnaffected(s)

	unaffected = filterByVersion(unaffected, v, matchesUnaffectedVersionConstraints)

	// Echo advisories compare the complete vendor build, while upstream
	// disclosures compare the upstream base version. Normalize each result's
	// searched version, not only the fallback: real matcher results carry the
	// full package version themselves. This keeps <= ranges in ecosystems such
	// as Maven from dropping an Echo rebuild of the same release.
	candidates := filterByBaseVersion(affected, v, matchesVersionConstraints)

	// matching one range of a record sets aside its other ranges (same ID, namespace and package)
	notVulnerable = affected.Filter(removeExactVulnerabilitiesByNamespace(candidates))

	// both checks use each record's own searched version, like the range check above
	notVulnerable = filterByBaseVersion(notVulnerable, v, outsideConstraints)

	// TODO: only fixed records are kept; other not-vulnerable states (e.g. not-affected) are not kept here
	notVulnerable = filterByBaseVersion(notVulnerable, v, fixedAt)

	candidates = keepMoreSpecificCandidates(candidates, notVulnerable)

	vulnerable = removeDenied(candidates, unaffected)

	// an unaffected record whose ranges miss this version is in neither result, nor is one a surviving
	// candidate outranks
	removals := vulnerable.Index()
	return vulnerable, removeByIDAndAlias(affected, removals).Merge(removeByIDAndAlias(unaffected, removals))
}

// removeDenied drops the candidates an unaffected record denies: one sharing an ID or alias with the
// candidate, ranked at or above the candidate (see result.Rank). At equal priority the match type
// decides, so a source package's NAK does not deny its binary's direct record, but a binary's NAK
// denies its source package's record.
func removeDenied(candidates, unaffected result.Set) result.Set {
	unaffectedIndex := unaffected.Index()
	out := result.Set{}
	for id, results := range candidates {
		if !denied(results, unaffectedIndex) {
			out[id] = results
		}
	}
	return out
}

// denied reports whether an unaffected record sharing an ID or alias with one of results ranks at or
// above the highest of them.
func denied(results []result.Result, naks result.Index) bool {
	var maxRank result.Rank
	for i, r := range results {
		if i == 0 || r.Rank.Compare(maxRank) > 0 {
			maxRank = r.Rank
		}
	}
	for _, r := range results {
		for identifier := range r.Identifiers() {
			for _, nak := range naks[identifier] {
				// deny if the nak is equal or greater rank
				if nak.Rank.Compare(maxRank) >= 0 {
					return true
				}
			}
		}
	}
	return false
}

func removeExactVulnerabilitiesByNamespace(candidates result.Set) vulnerability.Criteria {
	return search.ByFunc(func(incoming vulnerability.Vulnerability) (bool, string, error) {
		vulnerable := candidates[incoming.ID]
		for _, v := range vulnerable {
			for _, v := range v.Vulnerabilities {
				// a record with several affected ranges (e.g. GHSA) is hydrated as one vulnerability per range.
				// The package name keeps a source package's record from setting aside its binary's own
				// record in the same namespace, which ranking has to weigh
				if v.ID == incoming.ID && v.Namespace == incoming.Namespace && v.PackageName == incoming.PackageName {
					return false, "same vulnerability ID", nil
				}
			}
		}
		return true, "", nil
	})
}

// outsideConstraints tests that v falls outside a record's affected range; with no version nothing matches.
func outsideConstraints(v *version.Version) vulnerability.Criteria {
	if v == nil || v.Raw == "" {
		return search.ByFunc(func(vulnerability.Vulnerability) (bool, string, error) {
			return false, "", nil
		})
	}
	return search.ByFunc(func(vuln vulnerability.Vulnerability) (bool, string, error) {
		matches, err := vuln.Constraint.Satisfied(v)
		if err != nil {
			return false, err.Error(), err
		}
		return !matches, "", nil
	})
}

// fixedAt tests that a record has a fix at or below v; with no version nothing is fixed.
func fixedAt(v *version.Version) vulnerability.Criteria {
	if v == nil || v.Raw == "" {
		return search.ByFunc(func(vulnerability.Vulnerability) (bool, string, error) {
			return false, "", nil
		})
	}
	return search.ByFixedVersion(*v)
}

// removeByIDAndAlias drops from s every record whose ID is an ID or alias of a removal, and every
// record sharing an alias with a higher-ranked removal. A record sharing only an alias with an equal
// or lower-ranked removal is a separate advisory (e.g. another release line's) and is kept. It reuses
// s's slices, so s must not be used afterward.
//
//nolint:gocognit
func removeByIDAndAlias(s result.Set, removals result.Index) result.Set {
	out := result.Set{}
	for id, results := range s {
		if len(removals[id]) > 0 {
			continue
		}
		results = slices.DeleteFunc(results, func(r result.Result) bool {
			for _, v := range r.Vulnerabilities {
				for _, alias := range v.RelatedVulnerabilities {
					for _, removed := range removals[alias.ID] {
						if r.Rank.Compare(removed.Rank) <= 0 {
							return true
						}
					}
				}
			}
			return false
		})
		if len(results) == 0 {
			continue
		}
		out[id] = results
	}
	return out
}

// keepMoreSpecificCandidates drops candidates outranked by a not-vulnerable record carrying their ID (as
// its own or an alias) or by another candidate, moving their details onto the survivors.
func keepMoreSpecificCandidates(candidates, notVulnerable result.Set) result.Set {
	fixed := notVulnerable.Index()
	out := result.Set{}
	for id, results := range candidates {
		maxRank := result.Rank{Priority: math.MinInt}
		var droppedDetails match.Details
		results = slices.DeleteFunc(results, func(candidate result.Result) bool {
			if candidate.Rank.Compare(maxRank) > 0 {
				maxRank = candidate.Rank
			}
			for _, f := range fixed[id] {
				if candidate.Rank.Compare(f.Rank) < 0 {
					droppedDetails = append(droppedDetails, candidate.Details...)
					vulnerability.LogDropped(id, "SplitVulnerable", "the most specific stream describing this package reports the version fixed", nil)
					return true
				}
			}

			return false
		})

		if len(results) == 0 {
			log.WithFields("vulnerability", id).Trace("dropping vulnerability due to less specific vulnerable record")
			continue
		}

		// TODO: keep every vulnerability found as evidence for a match; the data model does not support this today; this drops lower ranked duplicates
		results = slices.DeleteFunc(results, func(candidate result.Result) bool {
			if candidate.Rank.Compare(maxRank) < 0 {
				droppedDetails = append(droppedDetails, candidate.Details...)
				return true
			}
			return false
		})

		// clone not necessary: Details is shared with the source set
		if len(droppedDetails) > 0 {
			for i := range results {
				results[i].Details = slices.Concat(results[i].Details, droppedDetails)
			}
		}
		out[id] = results
	}
	return out
}

func splitUnaffected(s result.Set) (affected, unaffected result.Set) {
	affected, unaffected = result.Set{}, result.Set{}
	for id, results := range s {
		for _, r := range results {
			a, u := splitVulns(r.Vulnerabilities)
			if len(a) > 0 {
				affected[id] = append(affected[id], withVulns(r, a))
			}
			if len(u) > 0 {
				unaffected[id] = append(unaffected[id], withVulns(r, u))
			}
		}
	}
	return affected, unaffected
}

func splitVulns(vulns []vulnerability.Vulnerability) (affected, unaffected []vulnerability.Vulnerability) {
	for _, v := range vulns {
		if v.Unaffected {
			unaffected = append(unaffected, v)
		} else {
			affected = append(affected, v)
		}
	}
	return affected, unaffected
}

func withVulns(r result.Result, vulns []vulnerability.Vulnerability) result.Result {
	out := r
	out.Vulnerabilities = vulns
	return out
}

// filterByVersion tests each result against the version its own search used, falling back to v.
func filterByVersion(s result.Set, v *version.Version, criteria func(*version.Version) vulnerability.Criteria) result.Set {
	return filterBySearchedVersion(s, func(r result.Result) *version.Version {
		return searchedVersion(r, v)
	}, criteria)
}

func filterByBaseVersion(
	s result.Set,
	v *version.Version,
	criteria func(*version.Version) vulnerability.Criteria,
) result.Set {
	return filterBySearchedVersion(s, func(r result.Result) *version.Version {
		candidate := searchedVersion(r, v)
		if candidate == nil {
			return nil
		}
		// The +echo.N convention is language-specific. Do not reinterpret a
		// distro or unrelated package that happens to use the same text in its
		// native version.
		if r.Package == nil || !internalecho.IsLanguagePackageType(r.Package.Type) {
			return candidate
		}
		if base, ok := internalecho.BaseVersion(candidate.Raw); ok {
			return version.NewWithConfig(base, candidate.Format, candidate.Config)
		}
		return candidate
	}, criteria)
}

func filterBySearchedVersion(
	s result.Set,
	searched func(result.Result) *version.Version,
	criteria func(*version.Version) vulnerability.Criteria,
) result.Set {
	out := result.Set{}
	for id, results := range s {
		var row []result.Result
		for _, r := range results {
			// filterVulns logs each dropped vulnerability
			if filtered, ok := r.Filter(criteria(searched(r))); ok {
				row = append(row, filtered)
			}
		}
		if len(row) > 0 {
			out[id] = row
		}
	}
	return out
}

// searchedVersion returns the version of the package r's search was for, falling back to v. This lets
// one split span a package and its upstreams, whose versions differ (e.g. rpm source packages have no
// epoch, a subpackage or binNMU is versioned apart from its source). The version keeps v's format and
// comparison config.
func searchedVersion(r result.Result, v *version.Version) *version.Version {
	if r.Package == nil || r.Package.Version == "" {
		return v
	}
	raw := r.Package.Version

	switch {
	case v != nil && raw == v.Raw:
		return v
	case v != nil:
		return version.NewWithConfig(raw, v.Format, v.Config)
	}
	return version.New(raw, pkg.VersionFormat(*r.Package))
}
