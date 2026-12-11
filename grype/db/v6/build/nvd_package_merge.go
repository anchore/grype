package v6

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/build/transformers"
)

// this file drops the package rows an `nvd` entry gets from CNA data when an advisory provider (github, bitnami or
// govulndb) already has a row for the same package, so a CVE and a GHSA that alias it do not both report the same
// package. GHSA records are the usual other side: they name the same packages and carry reviewed ranges.
//
// Only rows built from the CNA's data are dropped (transformers.CNAAffectedPackage): the CVE 5 record's affected[]
// entries, and the CPE lookup rows built from the CNA's cpeApplicability. The rows the curated CPE lookup makes from
// NVD's configurations or the `anchoreadp` cpeApplicability are always kept: the package name alone does not show that
// a GHSA covers them, since NVD can state versions the GHSA does not (NVD says "= 3.2" for cryptography in
// CVE-2020-25659, where GHSA-hggm-jpg3-v476 says "< 3.2"), and dropping such a row removes the only row that reaches
// those versions. The transformer drops a lookup row whose ranges the CNA restates and carries it on the CNA row, so
// when the merge drops the CNA row it writes the lookup row back.
//
// the decision is made in Close, after every entry has been seen, so the result does not depend on the order in which
// providers are processed:
//   - observe records each package handle with no operating system from those providers as (CVE ID, package type,
//     name), for each CVE ID the handle's vulnerability names or aliases. A distro-scoped row or another provider's
//     row (a VEX statement about one version, say) does not cover every release, so it is not recorded. It runs
//     before the govulndb merge holds Go entries, and unwraps the govulndb handle wrapper for the read only.
//   - hold keeps back every nvd entry that has package handles. The entry itself is held unchanged, so the govulndb
//     merge still sees the entries it sees today.
//   - reconcile removes the held entries' CNA package handles that were observed, writes back the lookup rows they
//     carry, unwraps the rest, and records each drop on the vulnerability's modifications. Vulnerability and CPE
//     handles are always kept.

// nvdPackageKey identifies a package of a CVE. All fields are lowercase, matching how packages are compared at
// match time (collate nocase).
type nvdPackageKey struct {
	cve       string
	ecosystem string
	name      string
}

type nvdPackageMerger struct {
	// covered maps each observed package to the lowest ID of a non-nvd vulnerability that names it, so the
	// modification a drop records does not depend on arrival order.
	covered map[nvdPackageKey]string

	held []*transformers.RelatedEntries
}

func newNVDPackageMerger() *nvdPackageMerger {
	return &nvdPackageMerger{covered: make(map[nvdPackageKey]string)}
}

// nvdCoveringProviders are the providers whose unscoped package rows stand in for an nvd package row.
var nvdCoveringProviders = []string{"github", "bitnami", "govulndb"}

func isNVD(h *db.VulnerabilityHandle) bool {
	return strings.EqualFold(h.ProviderID, "nvd")
}

// observe records the unscoped packages of an entry from a covering provider. The entry is not changed.
func (m *nvdPackageMerger) observe(entry transformers.RelatedEntries) {
	h := entry.VulnerabilityHandle
	// a withdrawn advisory never matches, so its rows cannot stand in for the CNA's (see goVulnDBMerger)
	if h == nil || !slices.Contains(nvdCoveringProviders, strings.ToLower(h.ProviderID)) || h.Status == db.VulnerabilityRejected {
		return
	}

	for _, rel := range entry.Related {
		var aph db.AffectedPackageHandle
		switch r := rel.(type) {
		case db.AffectedPackageHandle:
			aph = r
		case transformers.GoVulnDBAffectedPackage:
			aph = r.Handle
		default:
			continue
		}
		if aph.Package == nil || aph.OperatingSystem != nil {
			continue
		}

		m.cover(h.Name, aph.Package, h.Name)
		if h.BlobValue != nil {
			for _, alias := range h.BlobValue.Aliases {
				m.cover(alias, aph.Package, h.Name)
			}
		}
		if aph.BlobValue != nil {
			for _, cve := range aph.BlobValue.CVEs {
				m.cover(cve, aph.Package, h.Name)
			}
		}
	}
}

func (m *nvdPackageMerger) cover(id string, pkg *db.Package, by string) {
	id = strings.ToLower(id)
	// only CVE entries are held, so no other ID can match
	if !strings.HasPrefix(id, "cve-") {
		return
	}
	key := nvdPackageKey{cve: id, ecosystem: strings.ToLower(pkg.Ecosystem), name: strings.ToLower(pkg.Name)}
	if current, ok := m.covered[key]; !ok || by < current {
		m.covered[key] = by
	}
}

// hold keeps back an nvd entry that has package handles until reconcile, returning true when it did.
func (m *nvdPackageMerger) hold(entry transformers.RelatedEntries) bool {
	if entry.VulnerabilityHandle == nil || !isNVD(entry.VulnerabilityHandle) {
		return false
	}
	for _, rel := range entry.Related {
		switch rel.(type) {
		case db.AffectedPackageHandle, transformers.CNAAffectedPackage:
			m.held = append(m.held, &entry)
			return true
		}
	}
	return false
}

// reconcile returns the held entries, in arrival order, without the CNA package handles another provider covers and
// with the other CNA package handles unwrapped. The merger's state is reset before returning.
func (m *nvdPackageMerger) reconcile() []transformers.RelatedEntries {
	out := make([]transformers.RelatedEntries, 0, len(m.held))
	for _, entry := range m.held {
		m.dropCovered(entry)
		out = append(out, *entry)
	}

	m.held = nil
	m.covered = make(map[nvdPackageKey]string)
	return out
}

func (m *nvdPackageMerger) dropCovered(entry *transformers.RelatedEntries) {
	handle := entry.VulnerabilityHandle
	cve := strings.ToLower(handle.Name)

	kept := make([]any, 0, len(entry.Related))
	changesBy := make(map[string][]string)
	var restored []string
	for _, rel := range entry.Related {
		wrapped, ok := rel.(transformers.CNAAffectedPackage)
		if !ok {
			kept = append(kept, rel)
			continue
		}
		aph := wrapped.Handle
		if aph.Package != nil {
			key := nvdPackageKey{cve: cve, ecosystem: strings.ToLower(aph.Package.Ecosystem), name: strings.ToLower(aph.Package.Name)}
			if by, covered := m.covered[key]; covered {
				changesBy[by] = append(changesBy[by], fmt.Sprintf("dropped %s:%s: covered by %s", aph.Package.Ecosystem, aph.Package.Name, by))
				for _, r := range wrapped.Restated {
					label := r.Package.Ecosystem + ":" + r.Package.Name
					kept = append(kept, r)
					restored = append(restored, label)
					changesBy[by] = append(changesBy[by], "kept CPE lookup package "+label)
				}
				continue
			}
		}
		kept = append(kept, aph)
	}
	entry.Related = kept

	if len(changesBy) == 0 || handle.BlobValue == nil {
		return
	}
	byIDs := make([]string, 0, len(changesBy))
	for by := range changesBy {
		byIDs = append(byIDs, by)
	}
	sort.Strings(byIDs)
	if len(restored) > 0 {
		handle.BlobValue.Modifications = withoutLookupDrops(handle.BlobValue.Modifications, restored)
	}
	for _, by := range byIDs {
		handle.BlobValue.Modifications = append(handle.BlobValue.Modifications, db.Modification{URL: advisoryURL(by), Changes: changesBy[by]})
	}
}

// withoutLookupDrops returns mods without the nvd transformer's "dropped CPE lookup package" lines for the given
// <ecosystem>:<name> labels, so a record whose lookup row the merge wrote back does not also say it was dropped. A
// modification left with no lines is removed. mods is not changed.
func withoutLookupDrops(mods []db.Modification, labels []string) []db.Modification {
	var out []db.Modification
	for _, m := range mods {
		var changes []string
		for _, c := range m.Changes {
			if !slices.ContainsFunc(labels, func(l string) bool { return strings.HasPrefix(c, "dropped CPE lookup package "+l+": ") }) {
				changes = append(changes, c)
			}
		}
		if len(changes) > 0 {
			m.Changes = changes
			out = append(out, m)
		}
	}
	return out
}

// advisoryURL returns the page of an advisory ID for the modification record. An ID in no known form (a bitnami
// advisory, say) is returned as it is.
func advisoryURL(id string) string {
	switch {
	case strings.HasPrefix(strings.ToUpper(id), "GHSA-"):
		return "https://github.com/advisories/" + id
	case strings.HasPrefix(strings.ToUpper(id), "GO-"):
		return goVulnDBAdvisoryURL(id)
	}
	return id
}
