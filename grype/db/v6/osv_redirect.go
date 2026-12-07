package v6

import (
	"strings"

	"github.com/anchore/grype/grype/internal/architecture"
)

// Chainguard OSV routing: Chainguard publishes its advisories as a secdb feed and as an OSV feed. Released
// grype mishandles the OSV rows on subpackages (it applies an origin's per-binary rows to every
// subpackage), so the DB keeps today's secdb rows under the chainguard and wolfi OSs at label "rolling",
// unchanged, and the OSV transformer puts the OSV rows under the same OSs at label "cga"
// (CGALabelVersion).
//
// A label alone hides nothing: an OS lookup with no label returns every label. What keeps clients on
// "rolling" is the one OS override per distro in KnownOperatingSystemSpecifierOverrides (data.go), which
// pins every chainguard and wolfi lookup to label "rolling". It is ungated: every v6 client honours
// replacement_label_version, and with one row per alias no client depends on row order (no released
// client orders the override query).
//
// A client that reads search rules follows two rules from the DB per distro, both limited to apk
// searches. One replaces its searches for the package itself with a search of the same distro at label
// "cga"; it names the distro, so the search is exact, and an exact search skips OS overrides: the pin
// does not apply to it. The other drops its distro searches for the package's origin (upstream) package,
// which a matcher searches by the source architecture (architecture.ArchSource). Chainguard OSV files one
// record per binary apk, so an origin's records are about the origin's binary, not its subpackages: a
// subpackage gets only the records filed on itself.
//
// A CPE search carries the package's distro, ecosystem and architecture too (see splitSearch), so both
// rules exclude every CPE product: NVD is still searched by the package's CPEs and by its origin's.
//
// The rules are not built in (they are not in KnownSearchRules, which is also the fallback for a DB
// without a search_rules table): the DB writer emits a distro's rules only for a distro it wrote "cga"
// rows to (see ChainguardOSVSearchRules). A DB without those rows has no rule, and the pin sends every
// client to the secdb rows, origin search included.
const (
	chainguardDistro = "chainguard"
	wolfiDistro      = "wolfi"

	// CGALabelVersion is the label version of the OS rows holding a distro's Chainguard OSV (CGA) rows,
	// as the Chainguard OSV transformer (transform_cg.go) writes them.
	CGALabelVersion = "cga"

	// secdbLabelVersion is the label version of today's secdb rows, which every client's lookup is pinned to.
	secdbLabelVersion = "rolling"

	// ChainguardOSVClientDBSchemas is the client schema constraint on the Chainguard/Wolfi search rules.
	// Every field they use exists from 6.1.11, which introduced search rules, but reading the OSV rows
	// correctly also needs the apk matcher fixes 6.1.12 marks (an open entry keeps its findings over a
	// NAK under a shared alias; records of one vulnerability resolve to one fix state). A 6.1.11 client
	// lacks them, so it ignores the rules and stays on the secdb rows through the pin.
	ChainguardOSVClientDBSchemas = ">= 6.1.12"

	// anyCPEProduct matches every CPE product; as an Exclude* pattern it passes only searches by no CPE.
	anyCPEProduct = ".+"
)

// chainguardOSVDistros are the distros whose apk OSV rows live at label CGALabelVersion.
var chainguardOSVDistros = []string{chainguardDistro, wolfiDistro}

// IsChainguardOSVOS reports whether os holds a distro's Chainguard OSV rows, e.g. chainguard at label "cga",
// and returns the lower-cased distro name.
func IsChainguardOSVOS(os *OperatingSystem) (string, bool) {
	if os == nil || !strings.EqualFold(os.LabelVersion, CGALabelVersion) {
		return "", false
	}
	lower := strings.ToLower(os.Name)
	for _, d := range chainguardOSVDistros {
		if lower == d {
			return d, true
		}
	}
	return "", false
}

// ChainguardOSVSearchRules are the search rules that send apk searches of a distro to its Chainguard OSV
// rows, keyed by distro. They are NOT built in: the DB writer emits a distro's rules only when it wrote
// rows at label "cga" for it, so a client on a DB without those rows searches the secdb rows as before.
// Every rule is gated to ChainguardOSVClientDBSchemas.
//
// Each distro has two rules, which no search matches both of (one excludes the source architecture, the
// other requires it):
//   - replace, for searches of the package itself: the same distro at label "cga" (version ""). Naming the
//     distro makes the search exact, so the distro's override (pinned to "rolling") is skipped.
//   - drop, for distro searches of the package's origin, searched by the source architecture: the
//     origin's records do not apply to its subpackages.
//
// Both exclude CPE searches (see anyCPEProduct): a CPE search states the package's distro, so the replace
// rule would confine an NVD search to the distro's rows, and the drop rule would drop the NVD search by
// the origin's CPEs.
func ChainguardOSVSearchRules() map[string][]SearchRule {
	out := make(map[string][]SearchRule, len(chainguardOSVDistros))
	for _, d := range chainguardOSVDistros {
		out[d] = []SearchRule{
			{
				Action:                        SearchRuleReplace,
				ApplicableClientDBSchemas:     ChainguardOSVClientDBSchemas,
				MatchDistroName:               d,
				MatchEcosystem:                apkEcosystem,
				ExcludeArchitecture:           architecture.ArchSource,
				ExcludeCPEProduct:             anyCPEProduct,
				ReplacementDistroName:         ptr(d),
				ReplacementDistroVersion:      ptr(""),
				ReplacementDistroLabelVersion: ptr(CGALabelVersion),
			},
			{
				Action:                    SearchRuleDrop,
				ApplicableClientDBSchemas: ChainguardOSVClientDBSchemas,
				MatchDistroName:           d,
				MatchEcosystem:            apkEcosystem,
				MatchArchitecture:         architecture.ArchSource,
				ExcludeCPEProduct:         anyCPEProduct,
			},
		}
	}
	return out
}

// chainguardAdvisoryURLPrefix is where Chainguard publishes a page for each of its advisories (CGA ids).
const chainguardAdvisoryURLPrefix = "https://images.chainguard.dev/security/"

// IsChainguardAdvisoryID reports whether id is a Chainguard advisory id, e.g. CGA-2wwv-p7x3-r95f.
func IsChainguardAdvisoryID(id string) bool {
	return len(id) > len("CGA-") && strings.EqualFold(id[:len("CGA-")], "CGA-")
}

// ChainguardAdvisoryURL returns the page for a Chainguard advisory id, or "" for any other id.
func ChainguardAdvisoryURL(id string) string {
	if !IsChainguardAdvisoryID(id) {
		return ""
	}
	return chainguardAdvisoryURLPrefix + id
}
