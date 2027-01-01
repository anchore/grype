package v6

import (
	"strings"

	"github.com/anchore/grype/grype/internal/architecture"
)

// Chainguard OSV routing. Released grype applies an origin's per-binary OSV rows to every subpackage, so
// the DB keeps the secdb rows for chainguard and wolfi at label "rolling" and writes the OSV rows at label
// "cga". The OS override in KnownOperatingSystemSpecifierOverrides (data.go) pins every client's lookup
// to "rolling"; every v6 client honours replacement_label_version.
//
// Clients that read search rules (ChainguardOSVSearchRules) replace apk searches of the package with an
// exact search at label "cga" (exact searches skip the pin), and drop searches of the origin package
// (architecture.ArchSource). Chainguard OSV files one record per binary apk, so an origin's records do
// not apply to its subpackages. CPE searches are excluded from both rules so NVD is still searched.
//
// The rules are not built in: the DB writer emits them only for a distro it wrote "cga" rows for.
const (
	chainguardDistro = "chainguard"
	wolfiDistro      = "wolfi"

	// CGALabelVersion is the label version of the OS rows holding Chainguard OSV (CGA) rows.
	CGALabelVersion = "cga"

	// secdbLabelVersion is the label version of the secdb rows, which every client's lookup is pinned to.
	secdbLabelVersion = "rolling"

	// ChainguardOSVClientDBSchemas is the client schema constraint on the Chainguard/Wolfi search rules.
	// Search rules exist from 6.1.11, but reading the OSV rows correctly also needs the apk matcher fixes
	// that ship with 6.1.12, so 6.1.11 clients ignore the rules and stay on the secdb rows.
	ChainguardOSVClientDBSchemas = ">= 6.1.12"

	// anyCPEProduct matches every CPE product, so as an exclude pattern it skips every CPE search.
	anyCPEProduct = ".+"
)

// chainguardOSVDistros are the distros whose apk OSV rows live at label CGALabelVersion.
var chainguardOSVDistros = []string{chainguardDistro, wolfiDistro}

// IsChainguardOSVOS reports whether os holds Chainguard OSV rows (e.g. chainguard at label "cga") and
// returns the lower-cased distro name.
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

// ChainguardOSVSearchRules returns, per distro, the search rules that send apk searches to the distro's
// Chainguard OSV rows: replace searches of the package with its distro at label "cga", and drop searches
// of the origin (source architecture). Both skip CPE searches, which carry the package's distro, so that
// NVD is still searched by the package's and the origin's CPEs.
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
