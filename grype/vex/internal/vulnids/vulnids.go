// Package vulnids contains helpers shared by the VEX processors for matching
// match vulnerability IDs against VEX statements.
package vulnids

import "github.com/anchore/grype/grype/match"

// MatchVulnerabilityIDs returns the match's own vulnerability ID followed by
// its related vulnerability ID when exactly one distinct related ID exists.
// A related ID is only a fallback: when a match has several related
// vulnerabilities, a statement for one of them must not suppress a match whose
// other related vulnerabilities may not be covered by the VEX document.
func MatchVulnerabilityIDs(m *match.Match) []string {
	if m == nil {
		return nil
	}

	ids := make([]string, 0, 2)
	seen := make(map[string]struct{})
	add := func(id string) {
		if id == "" {
			return
		}
		if _, ok := seen[id]; ok {
			return
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}

	add(m.Vulnerability.ID)

	relatedID := ""
	relatedCount := 0
	relatedSeen := make(map[string]struct{})
	for _, related := range m.Vulnerability.RelatedVulnerabilities {
		if related.ID == "" || related.ID == m.Vulnerability.ID {
			continue
		}
		if _, ok := relatedSeen[related.ID]; ok {
			continue
		}
		relatedSeen[related.ID] = struct{}{}
		relatedID = related.ID
		relatedCount++
	}
	if relatedCount == 1 {
		add(relatedID)
	}

	return ids
}
