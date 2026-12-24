package v6

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/scylladb/go-set/strset"

	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/build/transformers"
	"github.com/anchore/grype/internal/cvss"
	"github.com/anchore/grype/internal/log"
)

// This file merges entries that describe one vulnerability across many source records into a
// single VulnerabilityHandle; transformers opt in with RelatedEntries.MergeByName. The store's
// write-once dedup keeps only the first of differing blobs, losing dates; merging unions the facts
// so the result does not depend on arrival order (except the order of references).
//
// Once merged, every record's package rows point at the one handle, so handle-level facts (e.g.
// Aliases) must hold for the name across all records. Per-record facts, such as a record's own
// CGA, belong on that record's package rows.

// mergeKey includes the provider because two providers may publish the same CVE. Both parts are
// lowercased to match the store's cacheKey.
type mergeKey struct {
	provider string
	name     string
}

// heldEntry keeps seen-sets alongside the entry so folding ~1M chainguard records is not quadratic.
type heldEntry struct {
	entry    transformers.RelatedEntries
	aliases  *strset.Set
	refs     *strset.Set
	severity *strset.Set
}

// nameMerger folds entries marked MergeByName into the first entry seen for their (provider, name).
type nameMerger struct {
	held   map[mergeKey]*heldEntry
	order  []mergeKey
	folded int
}

func newNameMerger() *nameMerger {
	return &nameMerger{held: make(map[mergeKey]*heldEntry)}
}

// hold returns true when it took the entry, which must then not be written yet.
func (m *nameMerger) hold(entry transformers.RelatedEntries) bool {
	if !entry.MergeByName || entry.VulnerabilityHandle == nil {
		return false
	}

	key := mergeKey{
		provider: strings.ToLower(entry.VulnerabilityHandle.ProviderID),
		name:     strings.ToLower(entry.VulnerabilityHandle.Name),
	}

	existing, ok := m.held[key]
	if !ok {
		m.held[key] = newHeldEntry(entry)
		m.order = append(m.order, key)
		return true
	}

	existing.fold(entry)
	m.folded++
	return true
}

func newHeldEntry(entry transformers.RelatedEntries) *heldEntry {
	h := &heldEntry{
		entry:    entry,
		aliases:  strset.New(),
		refs:     strset.New(),
		severity: strset.New(),
	}
	h.seed(entry.VulnerabilityHandle.BlobValue)
	return h
}

// seed records what blob already holds, so fold only appends facts it has not seen.
func (h *heldEntry) seed(blob *db.VulnerabilityBlob) {
	if blob == nil {
		return
	}
	h.aliases.Add(blob.Aliases...)
	for _, ref := range blob.References {
		h.refs.Add(referenceKey(ref))
	}
	for _, sev := range blob.Severities {
		h.severity.Add(severityKey(sev))
	}
}

// fold merges src into the held entry. Related rows are appended, not deduplicated: each carries its
// own CGA, so a package can have one row per CGA, and the apk matcher decides between them.
func (h *heldEntry) fold(src transformers.RelatedEntries) {
	dst, s := h.entry.VulnerabilityHandle, src.VulnerabilityHandle

	if s.PublishedDate != nil && (dst.PublishedDate == nil || s.PublishedDate.Before(*dst.PublishedDate)) {
		dst.PublishedDate = s.PublishedDate
	}
	if s.ModifiedDate != nil && (dst.ModifiedDate == nil || s.ModifiedDate.After(*dst.ModifiedDate)) {
		dst.ModifiedDate = s.ModifiedDate
	}
	if s.WithdrawnDate != nil && (dst.WithdrawnDate == nil || s.WithdrawnDate.After(*dst.WithdrawnDate)) {
		dst.WithdrawnDate = s.WithdrawnDate
	}

	h.entry.Related = append(h.entry.Related, src.Related...)

	switch {
	case s.BlobValue == nil:
		return
	case dst.BlobValue == nil:
		dst.BlobValue = s.BlobValue
		h.seed(dst.BlobValue)
		return
	}

	// the smallest non-empty description, so the choice does not depend on arrival order
	if d := s.BlobValue.Description; d != "" && (dst.BlobValue.Description == "" || d < dst.BlobValue.Description) {
		dst.BlobValue.Description = d
	}
	for _, alias := range s.BlobValue.Aliases {
		if h.aliases.Has(alias) {
			continue
		}
		h.aliases.Add(alias)
		dst.BlobValue.Aliases = append(dst.BlobValue.Aliases, alias)
	}
	for _, ref := range s.BlobValue.References {
		key := referenceKey(ref)
		if h.refs.Has(key) {
			continue
		}
		h.refs.Add(key)
		dst.BlobValue.References = append(dst.BlobValue.References, ref)
	}
	for _, sev := range s.BlobValue.Severities {
		key := severityKey(sev)
		if h.severity.Has(key) {
			continue
		}
		h.severity.Add(key)
		dst.BlobValue.Severities = append(dst.BlobValue.Severities, sev)
	}
}

// db.Reference and db.Severity are not comparable, so they are keyed by string.
func referenceKey(ref db.Reference) string {
	return ref.ID + "\x00" + ref.URL + "\x00" + strings.Join(ref.Tags, "\x00")
}

func severityKey(sev db.Severity) string {
	return fmt.Sprintf("%s\x00%v", sev.Scheme, sev.Value)
}

// reconcile returns the merged entries in first-appearance order and resets.
func (m *nameMerger) reconcile() []transformers.RelatedEntries {
	if len(m.order) == 0 {
		return nil
	}

	out := make([]transformers.RelatedEntries, 0, len(m.order))
	for _, key := range m.order {
		entry := m.held[key].entry
		sortSeverities(entry.VulnerabilityHandle.BlobValue)
		out = append(out, entry)
	}

	log.WithFields(
		"handles", len(m.order),
		"records", len(m.order)+m.folded,
	).Info("merged vulnerability records sharing a name")

	m.held = make(map[mergeKey]*heldEntry)
	m.order = nil
	m.folded = 0

	return out
}

// sortSeverities picks the shown severity (Severities[0]) for a merged handle: the newest CVSS
// version first, and within one version the highest base score. Non-CVSS severities and vectors that
// do not parse go last. Remaining ties fall back to severityKey so the order does not depend on
// arrival order. References are left in arrival order: the first is shown as the data source, and
// sorting would put e.g. Red Hat errata ahead of the NVD page.
func sortSeverities(blob *db.VulnerabilityBlob) {
	if blob == nil || len(blob.Severities) < 2 {
		return
	}
	type ranked struct {
		sev     db.Severity
		version float64
		score   float64
		key     string
	}
	rs := make([]ranked, len(blob.Severities))
	for i, sev := range blob.Severities {
		rs[i] = ranked{sev: sev, version: -1, score: -1, key: severityKey(sev)}
		c, ok := sev.Value.(db.CVSSSeverity)
		if !ok {
			continue
		}
		if v, err := strconv.ParseFloat(c.Version, 64); err == nil {
			rs[i].version = v
		}
		if m, err := cvss.ParseMetricsFromVector(c.Vector); err == nil && m != nil {
			rs[i].score = m.BaseScore
		}
	}
	sort.SliceStable(rs, func(i, j int) bool {
		a, b := rs[i], rs[j]
		if a.version != b.version {
			return a.version > b.version
		}
		if a.score != b.score {
			return a.score > b.score
		}
		return a.key < b.key
	})
	for i := range rs {
		blob.Severities[i] = rs[i].sev
	}
}
