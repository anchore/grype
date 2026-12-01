package v6

import (
	"errors"
	"fmt"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
)

// SearchRuleProvider is implemented by providers that evaluate search rules.
type SearchRuleProvider interface {
	// SearchRewrites returns the searches to run in place of cs, one per distinct search, where each
	// search a rule added carries a search.RuleCriteria. It is false when no rule applies, and cs is
	// searched as is. p is the package the rules are evaluated against unless cs has a
	// search.WithPackage criteria.
	SearchRewrites(p pkg.Package, cs []vulnerability.Criteria) ([][]vulnerability.Criteria, bool)
}

func (o SearchRule) Validate() error {
	_, err := compileSearchRule(o)
	return err
}

// isOSLessSearch is true for an empty, non-NULL ReplacementDistroName, which searches the rows of no
// OS.
func (o SearchRule) isOSLessSearch() bool {
	return o.ReplacementDistroName != nil && *o.ReplacementDistroName == ""
}

// String describes the rule by its action, the columns it sets and its priority, for logging.
func (o SearchRule) String() string {
	var sb strings.Builder
	sb.WriteString(string(o.Action))
	for _, c := range []struct {
		column string
		value  *string // nil for a column the rule does not set
	}{
		{"match_distro_name", setString(o.MatchDistroName)},
		{"match_distro_version", setString(o.MatchDistroVersion)},
		{"match_distro_channel", setString(o.MatchDistroChannel)},
		{"match_ecosystem", setString(o.MatchEcosystem)},
		{"match_package_name", setString(o.MatchPackageName)},
		{"exclude_package_name", setString(o.ExcludePackageName)},
		{"match_package_version", setString(o.MatchPackageVersion)},
		{"exclude_package_version", setString(o.ExcludePackageVersion)},
		{"match_cpe_vendor", setString(o.MatchCPEVendor)},
		{"exclude_cpe_vendor", setString(o.ExcludeCPEVendor)},
		{"match_cpe_product", setString(o.MatchCPEProduct)},
		{"exclude_cpe_product", setString(o.ExcludeCPEProduct)},
		{"match_architecture", setString(o.MatchArchitecture)},
		{"exclude_architecture", setString(o.ExcludeArchitecture)},
		{"replacement_channel", o.ReplacementChannel},
		{"replacement_distro_name", o.ReplacementDistroName},
		{"replacement_distro_version", o.ReplacementDistroVersion},
		{"replacement_distro_label_version", o.ReplacementDistroLabelVersion},
		{"replacement_package_name", setString(o.ReplacementPackageName)},
		{"replacement_ecosystem", setString(o.ReplacementEcosystem)},
		{"replacement_cpe_vendor", setString(o.ReplacementCPEVendor)},
		{"replacement_cpe_product", setString(o.ReplacementCPEProduct)},
		{"applicable_client_db_schemas", setString(o.ApplicableClientDBSchemas)},
	} {
		if c.value == nil {
			continue
		}
		value := *c.value
		if value == "" {
			value = `""`
		}
		sb.WriteString(" " + c.column + "=" + value)
	}
	if o.Priority != 0 {
		sb.WriteString(" priority=" + strconv.Itoa(o.Priority))
	}
	return sb.String()
}

// setString is s, or nil for an empty column.
func setString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// hasCPEReplacement is true for a rule that searches another CPE vendor and/or product.
func (o SearchRule) hasCPEReplacement() bool {
	return o.ReplacementCPEVendor != "" || o.ReplacementCPEProduct != ""
}

// hasPackageSearchReplacement is true for a rule that searches another package name, ecosystem and/or
// OS.
func (o SearchRule) hasPackageSearchReplacement() bool {
	return o.ReplacementChannel != nil || o.ReplacementDistroName != nil || o.ReplacementDistroVersion != nil ||
		o.ReplacementDistroLabelVersion != nil || o.ReplacementPackageName != "" || o.ReplacementEcosystem != ""
}

// nodeType is the Match*/Exclude* column a node of the index tests, and so which of the search's values
// it reads (see ruleNode). A match captures the matched value under its name (e.g. ${package_name}),
// which no pattern may define a group of.
type nodeType string

const (
	distroName            nodeType = "distro_name"
	distroVersion         nodeType = "distro_version"
	distroChannel         nodeType = "distro_channel"
	ecosystem             nodeType = "ecosystem"
	packageName           nodeType = "package_name"
	excludePackageName    nodeType = "exclude_package_name"
	packageVersion        nodeType = "package_version"
	excludePackageVersion nodeType = "exclude_package_version"
	cpeVendor             nodeType = "cpe_vendor"
	excludeCPEVendor      nodeType = "exclude_cpe_vendor"
	cpeProduct            nodeType = "cpe_product"
	excludeCPEProduct     nodeType = "exclude_cpe_product"
	arch                  nodeType = "architecture"
	excludeArch           nodeType = "exclude_architecture"
)

// isExclude is true for the match type of an Exclude* column, which a search passes by not matching.
func (t nodeType) isExclude() bool {
	switch t {
	case excludePackageName, excludePackageVersion, excludeCPEVendor, excludeCPEProduct, excludeArch:
		return true
	}
	return false
}

// values calls fn with each of the search's values of t in order, none empty or repeated (ignoring
// case); with none when the search does not state them (see searchParts). The OS values are those of
// its OS release (see searchParts.distro): its name, its release version then version label (as
// OSSpecifier.matchesVersionPattern tries them), or its channels.
func (sp *searchParts) values(t nodeType, fn func(value string)) {
	switch t {
	case distroName, distroVersion, distroChannel:
		if sp.distro != nil {
			distroValues(t, sp.distro, fn)
		}
	case ecosystem:
		nonEmpty(sp.ecosystem, fn)
	case packageName, excludePackageName:
		nonEmpty(sp.name, fn)
	case packageVersion, excludePackageVersion:
		nonEmpty(sp.version, fn)
	case cpeVendor, excludeCPEVendor:
		nonEmpty(sp.cpeVendor, fn)
	case cpeProduct, excludeCPEProduct:
		nonEmpty(sp.cpeProduct, fn)
	case arch, excludeArch:
		nonEmpty(sp.arch, fn)
	}
}

func nonEmpty(v string, fn func(value string)) {
	if v != "" {
		fn(v)
	}
}

func distroValues(t nodeType, d *distro.Distro, fn func(value string)) {
	switch t {
	case distroName:
		nonEmpty(d.Name(), fn)
	case distroVersion:
		nonEmpty(d.Version, fn)
		if label := d.LabelVersion(); !strings.EqualFold(label, d.Version) {
			nonEmpty(label, fn)
		}
	case distroChannel:
		for i, c := range d.Channels {
			if !slices.ContainsFunc(d.Channels[:i], func(earlier string) bool { return strings.EqualFold(earlier, c) }) {
				nonEmpty(c, fn)
			}
		}
	}
}

// firstValue is the search's first value of t (see values); empty for none.
func (sp *searchParts) firstValue(t nodeType) string {
	var first string
	sp.values(t, func(v string) {
		if first == "" {
			first = v
		}
	})
	return first
}

// isValid is true for a field a replacement may reference.
func (t nodeType) isValid() bool {
	switch t {
	case distroName, distroVersion, distroChannel, ecosystem, packageName, packageVersion, cpeVendor, cpeProduct:
		return true
	}
	return false
}

// compileSearchRule returns the path of nodes the rule is placed along, the last holding it (see
// newSearchIndex): its exact values in this order, then its architectures, then its patterns, excludes
// last. Cheap tests come first, so a search failing one skips the patterns below it, and rules differing
// only by an exclude share the nodes before it.
func compileSearchRule(row SearchRule) ([]*ruleNode, error) {
	// the names a replacement may reference: matched fields and the named groups of match patterns
	names := map[string]struct{}{}

	var path, patterns []*ruleNode
	var exact []nodeType
	for _, p := range row.columns() {
		if p.pattern == "" {
			continue
		}
		re, literal, err := compilePattern(p.pattern)
		if err != nil {
			return nil, err
		}
		if !p.isExclude() {
			names[string(p.nodeType)] = struct{}{}
			if err := addGroupNames(names, re); err != nil {
				return nil, err
			}
			if literal != "" {
				// a lookup of the one value
				exact = append(exact, p.nodeType)
				path = append(path, &ruleNode{nodeType: p.nodeType, value: map[string]*ruleNode{strings.ToLower(literal): {}}})
				continue
			}
		}
		patterns = append(patterns, &ruleNode{nodeType: p.nodeType, value: re})
	}
	if row.MatchArchitecture != "" {
		path = append(path, &ruleNode{nodeType: arch, value: row.MatchArchitecture})
	}
	if row.ExcludeArchitecture != "" {
		path = append(path, &ruleNode{nodeType: excludeArch, value: row.ExcludeArchitecture})
	}
	path = append(path, patterns...)

	if err := validateSearchRule(row, exact); err != nil {
		return nil, err
	}
	if err := validateTemplates(row, names); err != nil {
		return nil, err
	}
	return path, nil
}

// column is one of a rule's Match*/Exclude* patterns but the architecture ones, with the node type that
// tests it.
type column struct {
	nodeType
	pattern string
}

// columns are the rule's Match* patterns, in the order its exact values are looked up (see
// compileSearchRule), then its Exclude* patterns.
func (o *SearchRule) columns() [12]column {
	return [12]column{
		{packageName, o.MatchPackageName},
		{distroName, o.MatchDistroName},
		{ecosystem, o.MatchEcosystem},
		{cpeVendor, o.MatchCPEVendor},
		{cpeProduct, o.MatchCPEProduct},
		{distroVersion, o.MatchDistroVersion},
		{distroChannel, o.MatchDistroChannel},
		{packageVersion, o.MatchPackageVersion},
		{excludePackageName, o.ExcludePackageName},
		{excludePackageVersion, o.ExcludePackageVersion},
		{excludeCPEVendor, o.ExcludeCPEVendor},
		{excludeCPEProduct, o.ExcludeCPEProduct},
	}
}

// validateTemplates rejects a replacement referencing a name that is not in names.
func validateTemplates(row SearchRule, names map[string]struct{}) error {
	for _, t := range []struct {
		column string
		value  *string
	}{
		{"replacement channel", row.ReplacementChannel},
		{"replacement distro name", row.ReplacementDistroName},
		{"replacement distro version", row.ReplacementDistroVersion},
		{"replacement distro label version", row.ReplacementDistroLabelVersion},
		{"replacement package name", &row.ReplacementPackageName},
		{"replacement ecosystem", &row.ReplacementEcosystem},
		{"replacement CPE vendor", &row.ReplacementCPEVendor},
		{"replacement CPE product", &row.ReplacementCPEProduct},
	} {
		if t.value == nil {
			continue
		}
		if err := validateTemplate(*t.value, names); err != nil {
			return fmt.Errorf("search rule %s %q: %w", t.column, *t.value, err)
		}
	}
	return nil
}

// validateSearchRule checks the rule, whose exact (non-regex) patterns are those of the exact fields.
func validateSearchRule(row SearchRule, exact []nodeType) error {
	hasReplacement := row.hasPackageSearchReplacement() || row.hasCPEReplacement()
	indexed := slices.ContainsFunc(exact, func(f nodeType) bool {
		return f == packageName || f == distroName || f == ecosystem || f == cpeVendor || f == cpeProduct
	})
	switch {
	case !indexed:
		return fmt.Errorf("search rule must have an exact (non-regex) package name, distro name, ecosystem, CPE vendor or CPE product")
	case row.MatchEcosystem == "" && row.MatchPackageName == "" && row.MatchPackageVersion == "" &&
		row.MatchCPEVendor == "" && row.MatchCPEProduct == "":
		return fmt.Errorf("search rule must match an ecosystem, package name, package version or CPE")
	}
	switch row.Action {
	case SearchRuleAdd, SearchRuleReplace:
		if !hasReplacement {
			return fmt.Errorf("search rule with action %q must have a replacement", row.Action)
		}
	case SearchRuleDrop:
		if hasReplacement {
			return fmt.Errorf("search rule with action %q cannot have a replacement", row.Action)
		}
		return nil
	case "":
		return errors.New("search rule must have an action")
	default:
		return fmt.Errorf("search rule has an unknown action %q (want %q, %q or %q)", row.Action, SearchRuleAdd, SearchRuleReplace, SearchRuleDrop)
	}
	return validateReplacements(row, slices.Contains(exact, distroName))
}

// validateReplacements rejects replacements the rule's patterns do not scope, or that cannot apply
// together.
func validateReplacements(row SearchRule, exactDistroName bool) error {
	switch {
	case row.ReplacementPackageName != "" && row.MatchPackageName == "":
		return fmt.Errorf("search rule with a replacement package name must have a package name pattern")
	case row.ReplacementEcosystem != "" && row.MatchEcosystem == "":
		return fmt.Errorf("search rule with a replacement ecosystem must have an ecosystem pattern")
	case row.ReplacementChannel != nil && !exactDistroName:
		return fmt.Errorf("search rule with a channel substitution must have an exact distro name")
	case row.ReplacementDistroVersion != nil && row.ReplacementDistroName == nil && !exactDistroName:
		return fmt.Errorf("search rule with a distro version substitution must have a distro name substitution or an exact distro name")
	case row.isOSLessSearch() && row.ReplacementChannel != nil:
		return fmt.Errorf("search rule searching no OS cannot have a channel substitution")
	case row.ReplacementDistroLabelVersion != nil && row.ReplacementDistroName == nil && !exactDistroName:
		return fmt.Errorf("search rule with a distro label version substitution must have a distro name substitution or an exact distro name")
	case row.isOSLessSearch() && row.ReplacementDistroVersion != nil:
		return fmt.Errorf("search rule searching no OS cannot have a distro version substitution")
	case row.isOSLessSearch() && row.ReplacementDistroLabelVersion != nil:
		return fmt.Errorf("search rule searching no OS cannot have a distro label version substitution")
	case row.hasCPEReplacement() && row.MatchCPEVendor == "" && row.MatchCPEProduct == "":
		return fmt.Errorf("search rule with a CPE substitution must have a CPE vendor or product pattern")
	}
	return nil
}

// compilePattern returns the pattern as an anchored, case-insensitive regex, and its value when it has
// no regex syntax. The anchoring group is non-capturing, so a top-level `|` is anchored on every branch.
// Patterns come from the DB, so a bad one is an error, never a panic.
func compilePattern(pattern string) (re *regexp.Regexp, literal string, err error) {
	if c, ok := compiledPatterns.Load(pattern); ok {
		c := c.(compiledPattern)
		return c.re, c.literal, c.err
	}
	var c compiledPattern
	c.re, c.literal, c.err = compileUncachedPattern(pattern)
	compiledPatterns.Store(pattern, c)
	return c.re, c.literal, c.err
}

// compiledPatterns caches compilePattern by pattern: a DB's rules share patterns, and a rule compiles
// once to validate it and again to index it.
// ponytail: unbounded, but it holds only the patterns of the DBs a process loads.
var compiledPatterns sync.Map

type compiledPattern struct {
	re      *regexp.Regexp
	literal string
	err     error
}

func compileUncachedPattern(pattern string) (*regexp.Regexp, string, error) {
	// the pattern must parse on its own, or it could close the anchoring group (`a)|(?:b`)
	parsed, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		return nil, "", invalidPatternError(pattern, err)
	}
	re, err := regexp.Compile("(?i)^(?:" + pattern + ")$")
	if err != nil {
		return nil, "", invalidPatternError(pattern, err)
	}
	var literal string
	if parsed.Op == syntax.OpLiteral && parsed.Flags&syntax.FoldCase == 0 {
		literal = string(parsed.Rune)
	}
	return re, literal, nil
}

// invalidPatternError abbreviates the pattern, which regexp errors repeat whole, as it is logged.
func invalidPatternError(pattern string, err error) error {
	var serr *syntax.Error
	if errors.As(err, &serr) {
		err = &syntax.Error{Code: serr.Code, Expr: abbreviate(serr.Expr)}
	}
	return fmt.Errorf("search rule has an invalid pattern %q: %w", abbreviate(pattern), err)
}

func abbreviate(s string) string {
	const maxLen = 80
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "..."
}

// addGroupNames adds re's named groups to names, rejecting one that shadows a match type or that
// another pattern defines. A name may repeat within one pattern, across alternation branches.
func addGroupNames(names map[string]struct{}, re *regexp.Regexp) error {
	own := map[string]struct{}{}
	for _, n := range re.SubexpNames() {
		if _, ok := own[n]; ok || n == "" {
			continue
		}
		own[n] = struct{}{}
		if nodeType(n).isValid() {
			return fmt.Errorf("search rule group %q shadows the field of that name", n)
		}
		if _, ok := names[n]; ok {
			return fmt.Errorf("search rule defines group %q in more than one pattern", n)
		}
		names[n] = struct{}{}
	}
	return nil
}

// capture is what a named group of a rule's match pattern captured.
type capture struct {
	name, value string
}

// matchedRule is a rule a search reached, with what the named groups of its patterns captured.
type matchedRule struct {
	rule     *SearchRule
	captures []capture
}

// expand expands the replacement t for the search sp: a reference to a named group resolves to what it
// captured, and one to a matched field to the search's first value of it.
func (m matchedRule) expand(t string, sp *searchParts) string {
	return expandTemplate(t, func(name string) string {
		for _, c := range m.captures {
			if c.name == name {
				return c.value
			}
		}
		if t := nodeType(name); t.isValid() {
			return sp.firstValue(t)
		}
		return ""
	})
}

// osReplacement is a rule's OS name, version, label version and/or channel, expanded for a search, which
// it searches the search's OS release under (see overlay).
type osReplacement struct {
	name, version, label, channel string

	// the rule replaces the version, label version or channel; an empty name keeps the release's
	hasVersion, hasLabel, hasChannel bool

	exact bool // searched without aliasing
}

// osReplacement returns the OS the rule searches in place of the search's. ok is false to keep the
// search's, and osLess is true for a rule searching the rows of no OS.
func (m matchedRule) osReplacement(sp *searchParts) (o osReplacement, ok, osLess bool) {
	row := m.rule
	if row.isOSLessSearch() {
		return o, false, true
	}
	if row.ReplacementChannel == nil && row.ReplacementDistroName == nil && row.ReplacementDistroVersion == nil &&
		row.ReplacementDistroLabelVersion == nil {
		return o, false, false
	}
	if row.ReplacementDistroName != nil {
		// a template whose groups matched empty names no OS
		if o.name = m.expand(*row.ReplacementDistroName, sp); o.name == "" {
			return o, false, false
		}
	}
	if o.hasVersion = row.ReplacementDistroVersion != nil; o.hasVersion {
		o.version = m.expand(*row.ReplacementDistroVersion, sp)
	}
	if o.hasLabel = row.ReplacementDistroLabelVersion != nil; o.hasLabel {
		o.label = m.expand(*row.ReplacementDistroLabelVersion, sp)
	}
	if o.hasChannel = row.ReplacementChannel != nil; o.hasChannel {
		o.channel = m.expand(*row.ReplacementChannel, sp)
	}
	// an OS the rule names is searched as named, not under its alias (e.g. almalinux's own rows rather
	// than rhel's); a channel of the searched OS keeps the search's aliasing
	o.exact = row.ReplacementDistroName != nil || sp.exact

	// with no OS to modify, only an OS the rule names is searched
	return o, sp.distro != nil || o.name != "", false
}

// overlay returns the OS release searched in place of d: d with o's channel, version and/or label
// version, and/or o's OS name.
func (o *osReplacement) overlay(d *distro.Distro) distro.Distro {
	var out distro.Distro
	switch {
	case o.hasVersion:
		// an empty expansion selects the version-less rows
		t := d.Type
		if o.name != "" {
			t = distro.TypeFromID(o.name)
		}
		out = *distro.New(t, o.version, "")
	case o.name != "":
		out = *distro.New(distro.TypeFromID(o.name), d.Version, "")
	default:
		out = *d
		out.Channels = nil
	}
	if o.hasLabel {
		// an empty expansion searches by the OS version alone
		out.Codename = o.label
	}
	// an empty expansion selects the channel-less rows
	if o.hasChannel && o.channel != "" {
		out.Channels = []string{o.channel}
	}
	return out
}

// templateParts calls part with each literal and reference of the replacement s in order, parsed as
// regexp.Regexp.Expand does: `$name` or `${name}` references a group, where a name is a run of letters,
// digits and underscores (so `$ax` is the group named "ax"; write `${a}x`), and `$$` is a literal `$`. A
// `$` that starts no reference is literal.
func templateParts(s string, part func(text string, ref bool)) {
	for len(s) > 0 {
		i := strings.IndexByte(s, '$')
		if i < 0 {
			part(s, false)
			return
		}
		if i > 0 {
			part(s[:i], false)
		}
		s = s[i:]
		if len(s) > 1 && s[1] == '$' {
			part("$", false)
			s = s[2:]
			continue
		}
		ref, rest, ok := extractRef(s)
		if !ok {
			part("$", false)
			s = s[1:]
			continue
		}
		part(ref, true)
		s = rest
	}
}

// extractRef parses the reference at the start of s, which begins with `$`.
func extractRef(s string) (ref, rest string, ok bool) {
	s = s[1:]
	braced := len(s) > 0 && s[0] == '{'
	if braced {
		s = s[1:]
	}
	i := 0
	for i < len(s) && isRefByte(s[i]) {
		i++
	}
	if i == 0 {
		return "", "", false
	}
	ref, rest = s[:i], s[i:]
	if braced {
		if len(rest) == 0 || rest[0] != '}' {
			return "", "", false
		}
		rest = rest[1:]
	}
	return ref, rest, true
}

func isRefByte(b byte) bool {
	return b == '_' || b >= '0' && b <= '9' || b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z'
}

// validateTemplate rejects references of the replacement s that can never resolve: positional ones,
// and names that are neither a matched field nor a named group of a match pattern.
func validateTemplate(s string, names map[string]struct{}) error {
	var err error
	templateParts(s, func(text string, ref bool) {
		switch {
		case !ref || err != nil:
		case isPositional(text):
			err = fmt.Errorf("positional reference $%s is not supported; use a named group", text)
		default:
			if _, ok := names[text]; !ok {
				err = fmt.Errorf("reference ${%s} names no group of a match pattern nor a matched field", text)
			}
		}
	})
	return err
}

func isPositional(ref string) bool {
	_, err := strconv.Atoi(ref)
	return err == nil
}

// expandTemplate expands the replacement s, resolving its references with lookup. A replacement with no
// reference, or that is one reference, is expanded without building a string.
func expandTemplate(s string, lookup func(name string) string) string {
	if strings.IndexByte(s, '$') < 0 {
		return s
	}
	if ref, rest, ok := extractRef(s); ok && rest == "" {
		return lookup(ref)
	}
	var sb strings.Builder
	templateParts(s, func(text string, ref bool) {
		if ref {
			text = lookup(text)
		}
		sb.WriteString(text)
	})
	return sb.String()
}
