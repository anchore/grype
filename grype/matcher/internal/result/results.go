package result

import (
	"iter"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/search"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/grype/internal/log"
)

// Result represents a prototype match of a package used to search, a set of vulnerabilities discovered from the search,
// and match details that describe the search itself. Note that all vulnerabilities in a Result share the same
// vulnerability ID (in the ID field and `.Vulnerabilities[].ID` fields -- it is invalid to mix vulnerabilities into
// a Result that have different IDs.
type Result struct {
	// ID is the vulnerability ID; all vulnerabilities in this Result share the same ID.
	ID string

	// Vulnerabilities is a set of vulnerabilities that were discovered from the search.
	Vulnerabilities []vulnerability.Vulnerability

	// Details is a set of match details that describe the search itself
	Details match.Details

	// Package is the package the search was for, at the version it compared against: the matched
	// package, or a related one such as an upstream (see search.WithPackage). Matches are attributed
	// separately (see Set.ToMatches).
	Package *pkg.Package

	Rank Rank
}

func (r Result) Derive() Result {
	return Result{ID: r.ID, Package: r.Package, Rank: r.Rank}
}

type Set map[string][]Result

// ToMatches converts the set into matches against target, one per finding. A result's own Package is
// the package its search was for, which may be a related package (e.g. an upstream) rather than target.
//
// Each record contributes a match carrying only the details that describe *that* record. Records
// that turn out to be the same finding -- same vulnerability, same source, same package -- are then
// folded together by match.Matches, which unions their fixed-in versions and details. Attaching the
// whole set's details to every match instead would make each duplicate claim the others' evidence.
func (s Set) ToMatches(target pkg.Package) []match.Match {
	out := match.NewMatches()

	for _, results := range s {
		for _, r := range results {
			for _, v := range r.Vulnerabilities {
				out.Add(match.Match{
					Vulnerability: v,
					Package:       target,
					Details:       r.Details,
				})
			}
		}
	}

	// deterministic output order (map iteration above is not ordered)
	return out.Sorted()
}

// Vulnerabilities returns a flattened slice of all vulnerabilities in the set
func (s Set) Vulnerabilities() []vulnerability.Vulnerability {
	var out []vulnerability.Vulnerability
	for _, results := range s {
		for _, r := range results {
			out = append(out, r.Vulnerabilities...)
		}
	}
	return out
}

// Remove will prune elements from the current set that have any ids/aliases in common with the incoming set.
// For example:
//
// set 1:
//
//	Entry A: GHSA-g4mx-q9vg-27p4  (alias CVE-2023-45803)
//
// set 2:
//
//	Entry B: CGA-7qjw-ggh3-pp9f (alias CVE-2023-45803)
//
// We want to be able to remove Entry A from set 1 because it has the same alias as Entry B in set 2.
// This is because the vulnerability IDs are different, but they refer to the same underlying vulnerability.
func (s Set) Remove(incoming Set) Set {
	index := incoming.Index()
	out := Set{}
	for id, results := range s {
		if !index.Overlaps(results) {
			out[id] = results
		}
	}
	return out
}

// Index finds a set's records by ID or alias.
type Index map[string][]*Result

// Index maps each ID and alias in the set to the records carrying it. Build it once and reuse it for
// every lookup against the set; it refers to the set's records, so the set must not change afterward.
func (s Set) Index() Index {
	index := Index{}
	for _, results := range s {
		for i := range results {
			r := &results[i]
			for identifier := range r.Identifiers() {
				// a record's identifiers are visited together, so a repeat is the last record appended
				if rs := index[identifier]; len(rs) == 0 || rs[len(rs)-1] != r {
					index[identifier] = append(rs, r)
				}
			}
		}
	}
	return index
}

// Overlaps reports whether an indexed record shares an ID or alias with one of results.
func (x Index) Overlaps(results []Result) bool {
	for _, r := range results {
		for identifier := range r.Identifiers() {
			if len(x[identifier]) > 0 {
				return true
			}
		}
	}
	return false
}

// Identifiers yields the record's ID and the aliases of its vulnerabilities. An identifier may repeat.
func (r Result) Identifiers() iter.Seq[string] {
	return func(yield func(string) bool) {
		if !yield(r.ID) {
			return
		}
		for _, v := range r.Vulnerabilities {
			for _, alias := range v.RelatedVulnerabilities {
				if !yield(alias.ID) {
					return
				}
			}
		}
	}
}

func unionResults(existing, incoming []Result) (n []Result) {
	n = append(n, existing...)
	n = append(n, incoming...)
	return n
}

func (s Set) Merge(incoming Set, mergeFuncs ...func(existing, incoming []Result) []Result) Set {
	out := Set{}
	if len(mergeFuncs) == 0 {
		// with no other merge functions specified, append all vulnerability results and details
		mergeFuncs = []func(existing, incoming []Result) []Result{
			unionResults,
		}
	}

	// det all unique IDs from both sets
	allIDs := make(map[string]struct{})
	for id := range s {
		allIDs[id] = struct{}{}
	}
	for id := range incoming {
		allIDs[id] = struct{}{}
	}

	// process each ID, applying all merge functions
	for id := range allIDs {
		existingResults := s[id]
		incomingResults := incoming[id]

		mergedResults := append([]Result(nil), existingResults...)
		for _, mergeFunc := range mergeFuncs {
			mergedResults = mergeFunc(mergedResults, incomingResults)
		}

		if len(mergedResults) > 0 {
			// filter out any results with empty vulnerabilities
			for _, result := range mergedResults {
				if result.ID != "" && len(result.Vulnerabilities) > 0 {
					out[result.ID] = append(out[result.ID], result)
				}
			}
		}
	}

	return out
}

func (s Set) Contains(id string) bool {
	results, ok := s[id]
	return ok && len(results) > 0
}

func (s Set) ContainsAny(ids ...string) bool {
	for _, id := range ids {
		results, ok := s[id]
		if ok && len(results) > 0 {
			return true
		}
	}
	return false
}

// Map returns a new Set with fn applied to a copy of every result. Because the copy is shallow, fn
// must not mutate the elements of a slice field (e.g. Vulnerabilities, Details) in place — replace the
// whole slice instead — otherwise it will corrupt the source set's shared backing arrays.
func (s Set) Map(fn func(r *Result)) Set {
	out := make(Set, len(s))
	for id, results := range s {
		updated := make([]Result, len(results))
		for i, r := range results {
			fn(&r)
			updated[i] = r
		}
		out[id] = updated
	}
	return out
}

// Filter keeps the records matching every criteria. To split by version, use internal.SplitVulnerable.
func (s Set) Filter(criteria ...vulnerability.Criteria) Set {
	out := Set{}
	for id, results := range s {
		var filteredResults []Result
		for _, result := range results {
			if filtered, ok := result.Filter(criteria...); ok {
				filteredResults = append(filteredResults, filtered)
			}
		}

		if len(filteredResults) > 0 {
			out[id] = filteredResults
		} else if len(results) > 0 {
			vulnerability.LogDropped(id, "filterVulns", "no vulnerabilities matched criteria", criteria)
		}
	}
	return out
}

// Filter returns r with only the vulnerabilities matching every criterion, and false when none do.
func (r Result) Filter(criteria ...vulnerability.Criteria) (Result, bool) {
	vulns, details, err := filterVulns(r.Vulnerabilities, r.Details, criteria)
	if err != nil {
		log.WithFields("vulnerability", r.ID, "error", err).Debug("failed to filter vulns")
		// if there was an error filtering vulnerabilities, keep them all
		vulns = r.Vulnerabilities
	}
	if len(vulns) == 0 {
		return Result{}, false
	}
	r.Vulnerabilities = vulns
	r.Details = details
	return r, true
}

func filterVulns(vulnerabilities []vulnerability.Vulnerability, details match.Details, criteria []vulnerability.Criteria) ([]vulnerability.Vulnerability, match.Details, error) {
	var out []vulnerability.Vulnerability // copied from vulnerabilities on the first drop
	dropped := false
nextVulnerability:
	for i, v := range vulnerabilities {
		for _, c := range criteria {
			matches, dropReason, err := c.MatchesVulnerability(v)
			if err != nil {
				return nil, details, err
			}
			if !matches {
				vulnerability.LogDropped(v.ID, "filterVulns", dropReason, c)
				if !dropped {
					dropped = true
					out = append(make([]vulnerability.Vulnerability, 0, len(vulnerabilities)-1), vulnerabilities[:i]...)
				}
				continue nextVulnerability
			}

			if versionCriteria, ok := c.(*search.VersionCriteria); ok {
				// version info needs to be captured when applicable, until there is a better audit mechanism
				details = patchDetailVersion(details, versionCriteria.Version.Raw)
			}
		}
		if dropped {
			out = append(out, v)
		}
	}
	if !dropped {
		return vulnerabilities[:len(vulnerabilities):len(vulnerabilities)], details, nil
	}
	return out, details, nil
}

// patchDetailVersion fills in the searched-by package version on match details that are missing it.
func patchDetailVersion(details match.Details, version string) match.Details {
	for i := range details {
		d := &details[i]
		switch sb := d.SearchedBy.(type) {
		case match.DistroParameters:
			if sb.Package.Version == "" {
				sb.Package.Version = version
				d.SearchedBy = sb
			}
		case match.EcosystemParameters:
			if sb.Package.Version == "" {
				sb.Package.Version = version
				d.SearchedBy = sb
			}
		case match.CPEParameters:
			if sb.Package.Version == "" {
				sb.Package.Version = version
				d.SearchedBy = sb
			}
		}
	}
	return details
}
