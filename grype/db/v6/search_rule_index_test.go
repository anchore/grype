package v6

import (
	"regexp"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/search"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/syft/syft/cpe"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// Sharing nodes must not change which rules match or what they capture.
func TestSearchIndex_MatchesUnshared(t *testing.T) { //nolint:funlen // one fixture rule set plus the package shapes it has to cover
	rows := append(KnownSearchRules(),
		// regex distro name, filed under its ecosystem
		SearchRule{Action: SearchRuleAdd, MatchDistroName: `rapidfort-.*`, MatchEcosystem: "rpm", MatchPackageName: `.*`, ReplacementPackageName: "rf-${package_name}"},
		// distro version pattern with no distro name
		SearchRule{Action: SearchRuleAdd, MatchEcosystem: "rpm", MatchDistroVersion: `9.*`, MatchPackageName: `.*`, ReplacementPackageName: "byver-${package_name}"},
		// shares the pattern nodes of the rule above
		SearchRule{Action: SearchRuleAdd, MatchEcosystem: "rpm", MatchDistroVersion: `9.*`, MatchPackageName: `.*`, ExcludePackageName: `openssl`, ReplacementPackageName: "byver2-${package_name}"},
		// uppercase distro name
		SearchRule{Action: SearchRuleAdd, MatchDistroName: "RapidFort-RedHat", MatchPackageName: `upper-.*`, ReplacementChannel: ptr("upper"), Priority: 99},
		// several exact package names under one distro, filed under the package name
		SearchRule{Action: SearchRuleAdd, MatchDistroName: "debian", MatchPackageName: `curl`, ReplacementPackageName: "curl-exact"},
		SearchRule{Action: SearchRuleAdd, MatchDistroName: "debian", MatchPackageName: `curl`, ReplacementPackageName: "curl-also"},
		// ecosystem-scoped with an exact name
		SearchRule{Action: SearchRuleAdd, MatchEcosystem: "apk", MatchPackageName: `busybox`, ReplacementPackageName: "busybox-alt"},
		// exact CPE vendor and product, filed under both
		SearchRule{Action: SearchRuleDrop, MatchCPEVendor: "Apache", MatchCPEProduct: "log4j"},
		// exact CPE product under a regex vendor
		SearchRule{Action: SearchRuleDrop, MatchCPEVendor: `apache|jboss`, MatchCPEProduct: "log4j"},
		// exact CPE vendor alone
		SearchRule{Action: SearchRuleDrop, MatchCPEVendor: "apache"},
	)
	requireAllValid(t, rows)
	idx := newSearchIndex(rows)

	debian := distro.New(distro.Debian, "11", "")
	rfRedhat := distro.New(distro.RapidFortRedHat, "9", "")
	rfRedhatEUS := distro.New(distro.RapidFortRedHat, "9", "")
	rfRedhatEUS.Channels = []string{"eus"}

	subjects := map[string]testSearch{
		"no OS at all": {
			name:    "curl",
			version: "1.2.3-4",
		},
		"one OS": {
			name:    "curl",
			version: "1.2.3-4",
			distro:  debian,
		},
		"a distro carrying a channel": {
			name:    "curl",
			version: "7.78.0-3.fc43",
			distro:  rfRedhatEUS,
		},
		"uppercase rule reached by a lowercase distro name": {
			name:    "upper-thing",
			version: "1.0-1",
			distro:  rfRedhat,
		},
		"an unknown distro type no rule speaks for": {
			name:    "curl",
			version: "1.0-1",
			distro:  distro.New(distro.Type("not-a-real-distro"), "1", ""),
		},
		"ecosystem only": {
			name:      "busybox",
			version:   "1.36.1-r15",
			ecosystem: string(syftPkg.ApkPkg),
		},
		"ecosystem and OS together": {
			name:      "openssl",
			version:   "1.1.1n-0+deb11u4.echo1",
			ecosystem: string(syftPkg.DebPkg),
			distro:    debian,
		},
		"no package name": {
			version: "7.78.0-3.fc43",
			distro:  rfRedhat,
		},
		"a regex distro name": {
			name:      "openssl",
			version:   "3.0.7-1",
			ecosystem: string(syftPkg.RpmPkg),
			distro:    rfRedhat,
		},
		"a CPE": {
			name:       "log4j",
			version:    "2.14.1",
			cpeVendor:  "apache",
			cpeProduct: "log4j",
		},
		"a CPE no exact rule names": {
			name:       "log4j",
			version:    "2.14.1",
			cpeVendor:  "jboss",
			cpeProduct: "log4j",
		},
		"no version": {
			name:   "rf-scanner",
			distro: rfRedhat,
		},
	}

	matchedAny := false
	for name, s := range subjects {
		t.Run(name, func(t *testing.T) {
			want := unsharedMatches(rows, s)
			matchedAny = matchedAny || len(want) > 0
			assert.Equal(t, want, matchedOrders(rows, idx.matchingRules(s)),
				"the shared index matched different rules or captures than each rule alone")
		})
	}
	assert.True(t, matchedAny, "the fixture must exercise some matches")
}

func TestSearchIndex_SkipsRulesWithNoAction(t *testing.T) {
	rf := distro.New(distro.RapidFortRedHat, "9", "")
	s := testSearch{name: "curl", ecosystem: "rpm", distro: rf}
	rule := SearchRule{MatchDistroName: "rapidfort-redhat", MatchEcosystem: "rpm", ReplacementChannel: ptr("rf")}
	assert.Empty(t, newSearchIndex([]SearchRule{rule}).matchingRules(s))

	rule.Action = SearchRuleAdd
	assert.Len(t, newSearchIndex([]SearchRule{rule}).matchingRules(s), 1)
}

// Rules with the same pattern at the same place share its node, which runs once.
func TestSearchIndex_SharesNodes(t *testing.T) {
	rows := []SearchRule{
		{Action: SearchRuleAdd, MatchDistroName: "debian", MatchPackageVersion: `.*\+rf.*`, ReplacementChannel: ptr("a")},
		{Action: SearchRuleAdd, MatchDistroName: "debian", MatchPackageVersion: `.*\+rf.*`, ExcludePackageName: "curl", ReplacementChannel: ptr("b")},
		{Action: SearchRuleAdd, MatchDistroName: "debian", MatchPackageVersion: `.*\+echo.*`, ReplacementChannel: ptr("c")},
	}
	idx := newSearchIndex(rows)
	debian := idx.exactChild(distroName, "debian")
	require.NotNil(t, debian)
	assert.Equal(t, []nodeTest{
		{nodeType: packageVersion, value: patternOf(t, `.*\+rf.*`)},
		{nodeType: packageVersion, value: patternOf(t, `.*\+echo.*`)},
	}, testsOf(debian.children), "one node per distinct version pattern")

	rf := debian.children[0]
	assert.Len(t, rf.rules, 1, "the rule ending at the shared pattern")
	assert.Equal(t, []nodeTest{{nodeType: excludePackageName, value: patternOf(t, "curl")}}, testsOf(rf.children), "the exclude follows the shared pattern")

	matched := idx.matchingRules(testSearch{name: "curl", version: "1.0-1+rf1", distro: distro.New(distro.Debian, "12", "")})
	assert.Equal(t, []orderCaptures{{0, nil}}, matchedOrders(rows, matched),
		"the exclude after the shared pattern rejects only its own rule")
}

// Architectures are tested before patterns, so rules excluding the same one share its node and a search
// it rejects runs none of their patterns.
func TestSearchIndex_TestsArchitectureBeforePatterns(t *testing.T) {
	rows := []SearchRule{
		{Action: SearchRuleDrop, MatchDistroName: "debian", MatchEcosystem: "deb", MatchArchitecture: "src"},
		{Action: SearchRuleAdd, MatchDistroName: "debian", MatchEcosystem: "deb", MatchPackageVersion: `.*\+rf.*`, ExcludeArchitecture: "src", ReplacementChannel: ptr("a")},
		{Action: SearchRuleAdd, MatchDistroName: "debian", MatchEcosystem: "deb", MatchPackageVersion: `.*\+echo.*`, ExcludeArchitecture: "src", ReplacementChannel: ptr("b")},
	}
	idx := newSearchIndex(rows)
	debian := idx.exactChild(distroName, "debian")
	require.NotNil(t, debian)
	deb := debian.exactChild(ecosystem, "deb")
	require.NotNil(t, deb)
	assert.Equal(t, []nodeTest{
		{nodeType: arch, value: "src"},
		{nodeType: excludeArch, value: "src"},
	}, testsOf(deb.children))
	assert.Len(t, deb.children[0].rules, 1, "the drop rule ends at its architecture")
	assert.Len(t, deb.children[1].children, 2, "the patterns follow the shared architecture")

	d := distro.New(distro.Debian, "12", "")
	upstream := testSearch{name: "curl", version: "1.0-1+rf1", ecosystem: "deb", distro: d, arch: "src"}
	assert.Equal(t, []orderCaptures{{0, nil}}, matchedOrders(rows, idx.matchingRules(upstream)))
	binary := upstream
	binary.arch = "amd64"
	assert.Equal(t, []orderCaptures{{1, nil}}, matchedOrders(rows, idx.matchingRules(binary)))
}

func TestSearchIndex_ExactOrRegexPatterns(t *testing.T) {
	rfUbuntu := distro.New(distro.RapidFortUbuntu, "20.04", "")

	tests := []struct {
		name    string
		row     SearchRule
		subject testSearch
		want    bool
	}{
		{
			name:    "an exact distro name and ecosystem ignore case",
			row:     SearchRule{Action: SearchRuleAdd, MatchDistroName: "RapidFort-Ubuntu", MatchEcosystem: "DEB", ReplacementChannel: ptr("rf")},
			subject: testSearch{name: "curl", ecosystem: "deb", distro: rfUbuntu},
			want:    true,
		},
		{
			name:    "a regex distro name ignores case",
			row:     SearchRule{Action: SearchRuleAdd, MatchDistroName: `RAPIDFORT-.*`, MatchEcosystem: "deb", ReplacementDistroName: ptr("x")},
			subject: testSearch{name: "curl", ecosystem: "deb", distro: rfUbuntu},
			want:    true,
		},
		{
			name:    "a regex distro name is anchored",
			row:     SearchRule{Action: SearchRuleAdd, MatchDistroName: `rapidfort`, MatchEcosystem: "deb", ReplacementDistroName: ptr("x")},
			subject: testSearch{name: "curl", ecosystem: "deb", distro: rfUbuntu},
			want:    false,
		},
		{
			name:    "an exact package name ignores case",
			row:     SearchRule{Action: SearchRuleAdd, MatchPackageName: "Curl", ReplacementPackageName: "x"},
			subject: testSearch{name: "curl", ecosystem: "deb"},
			want:    true,
		},
		{
			name:    "a regex package name ignores case",
			row:     SearchRule{Action: SearchRuleAdd, MatchPackageName: `LIB.*`, MatchEcosystem: "deb", ReplacementPackageName: "x"},
			subject: testSearch{name: "libcurl", ecosystem: "deb"},
			want:    true,
		},
		{
			name:    "an exact exclude package name ignores case",
			row:     SearchRule{Action: SearchRuleAdd, MatchPackageName: `.*`, ExcludePackageName: "CURL", MatchEcosystem: "deb", ReplacementPackageName: "x"},
			subject: testSearch{name: "curl", ecosystem: "deb"},
			want:    false,
		},
		{
			name:    "an exact package version",
			row:     SearchRule{Action: SearchRuleAdd, MatchEcosystem: "deb", MatchPackageVersion: "7.68.0-1", ReplacementPackageName: "x", MatchPackageName: "curl"},
			subject: testSearch{name: "curl", version: "7.68.0-1", ecosystem: "deb"},
			want:    true,
		},
		{
			name:    "an exact exclude rejects only its value",
			row:     SearchRule{Action: SearchRuleAdd, MatchPackageName: `.*`, ExcludePackageName: "curl", MatchEcosystem: "deb", ReplacementPackageName: "x"},
			subject: testSearch{name: "curl2", ecosystem: "deb"},
			want:    true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			requireAllValid(t, []SearchRule{tt.row})
			assert.Equal(t, tt.want, len(newSearchIndex([]SearchRule{tt.row}).matchingRules(tt.subject)) == 1)
		})
	}
}

// An exact CPE vendor and product file a rule under both, so no regex runs for it.
func TestSearchIndex_FilesExactCPE(t *testing.T) {
	idx := newSearchIndex([]SearchRule{{Action: SearchRuleDrop, MatchCPEVendor: "Apache", MatchCPEProduct: "log4j"}})
	vendor := idx.exactChild(cpeVendor, "apache")
	require.NotNil(t, vendor)
	product := vendor.exactChild(cpeProduct, "log4j")
	require.NotNil(t, product)
	assert.Equal(t, []nodeTest{{nodeType: cpeVendor}}, testsOf(idx.children))
	assert.Empty(t, product.children, "no pattern runs for it")
	assert.Len(t, product.rules, 1)

	assert.Len(t, idx.matchingRules(testSearch{cpeVendor: "apache", cpeProduct: "log4j"}), 1)
	assert.Empty(t, idx.matchingRules(testSearch{cpeVendor: "apache", cpeProduct: "log4j-core"}))
	assert.Empty(t, idx.matchingRules(testSearch{name: "log4j"}), "a search by no CPE does not reach it")
}

type orderCaptures struct {
	order    int
	captures []capture
}

// matchedOrders returns the position in rows of each matched rule, with what it captured, by position.
func matchedOrders(rows []SearchRule, matched []matchedRule) []orderCaptures {
	var out []orderCaptures
	for _, m := range matched {
		out = append(out, orderCaptures{slices.Index(rows, *m.rule), m.captures})
	}
	slices.SortStableFunc(out, func(a, b orderCaptures) int { return a.order - b.order })
	return out
}

// unsharedMatches is the reference the index must agree with: each rule matched in an index of its
// own, so no rule shares a node with another.
func unsharedMatches(rows []SearchRule, s testSearch) []orderCaptures {
	var out []orderCaptures
	for i, row := range rows {
		for _, m := range newSearchIndex([]SearchRule{row}).matchingRules(s) {
			out = append(out, orderCaptures{i, m.captures})
		}
	}
	return out
}

// exactChild returns the node n's child lookup of t finds for value, or nil.
func (n *ruleNode) exactChild(t nodeType, value string) *ruleNode {
	for _, c := range n.children {
		if lookup, ok := c.value.(map[string]*ruleNode); ok && c.nodeType == t {
			return lookup[value]
		}
	}
	return nil
}

// nodeTest is what a node tests, as a test compares it: its pattern or architecture, if any.
type nodeTest struct {
	nodeType
	value string
}

func testsOf(nodes []*ruleNode) []nodeTest {
	out := make([]nodeTest, 0, len(nodes))
	for _, n := range nodes {
		nt := nodeTest{nodeType: n.nodeType}
		switch v := n.value.(type) {
		case *regexp.Regexp:
			nt.value = v.String()
		case string:
			nt.value = v
		}
		out = append(out, nt)
	}
	return out
}

// patternOf is pattern as its node holds it.
func patternOf(t *testing.T, pattern string) string {
	t.Helper()
	re, _, err := compilePattern(pattern)
	require.NoError(t, err)
	return re.String()
}

// rulesOf returns the rules on and below n.
func rulesOf(n *ruleNode) []SearchRule {
	rules := slices.Clone(n.rules)
	if lookup, ok := n.value.(map[string]*ruleNode); ok {
		for _, found := range lookup {
			rules = append(rules, rulesOf(found)...)
		}
	}
	for _, c := range n.children {
		rules = append(rules, rulesOf(c)...)
	}
	return rules
}

// matchingRules returns the rules s matches.
func (n *ruleNode) matchingRules(s testSearch) []matchedRule {
	return n.walk(s.parts(), nil, nil)
}

// testSearch is a search by name in its OS, or by CPE, of a package with these values.
type testSearch struct {
	name, version, ecosystem string
	distro                   *distro.Distro
	cpeVendor, cpeProduct    string
	arch                     string
}

func (ts testSearch) parts() *searchParts {
	var cs []vulnerability.Criteria
	switch {
	case ts.cpeVendor != "" || ts.cpeProduct != "":
		cs = append(cs, search.ByCPE(cpe.CPE{Attributes: cpe.Attributes{Part: "a", Vendor: ts.cpeVendor, Product: ts.cpeProduct}}))
	default:
		if ts.name != "" {
			cs = append(cs, search.ByPackageName(ts.name))
		}
		if ts.distro != nil {
			cs = append(cs, search.ByDistro(*ts.distro))
		}
	}
	sp := splitSearch(cs, pkg.Package{Name: ts.name, Version: ts.version, Type: syftPkg.Type(ts.ecosystem), Distro: ts.distro, Arch: ts.arch})
	return &sp
}
