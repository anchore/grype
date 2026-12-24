package match

import (
	"regexp"
	"slices"

	"github.com/bmatcuk/doublestar/v2"

	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/grype/internal/log"
	"github.com/anchore/syft/syft/artifact"
)

// IgnoreFilter implementations are used to filter matches, returning all applicable IgnoreRule(s) that applied,
// these could include an IgnoreRule with only a Reason value filled in for synthetically generated rules
type IgnoreFilter interface {
	IgnoreMatch(match Match) []IgnoreRule
}

// An IgnoredMatch is a vulnerability Match that has been ignored because one or more IgnoreRules applied to the match.
type IgnoredMatch struct {
	Match

	// AppliedIgnoreRules are the rules that were applied to the match that caused Grype to ignore it.
	AppliedIgnoreRules []IgnoreRule
}

// An IgnoreRule specifies criteria for a vulnerability match to meet in order
// to be ignored. Not all criteria (fields) need to be specified, but all
// specified criteria must be met by the vulnerability match in order for the
// rule to apply.
type IgnoreRule struct {
	Vulnerability    string            `yaml:"vulnerability" json:"vulnerability" mapstructure:"vulnerability"`
	IncludeAliases   bool              `yaml:"include-aliases" json:"include-aliases" mapstructure:"include-aliases"`
	Reason           string            `yaml:"reason" json:"reason" mapstructure:"reason"`
	Namespace        string            `yaml:"namespace" json:"namespace" mapstructure:"namespace"`
	FixState         string            `yaml:"fix-state" json:"fix-state" mapstructure:"fix-state"`
	Package          IgnoreRulePackage `yaml:"package" json:"package" mapstructure:"package"`
	VexStatus        string            `yaml:"vex-status" json:"vex-status" mapstructure:"vex-status"`
	VexJustification string            `yaml:"vex-justification" json:"vex-justification" mapstructure:"vex-justification"`
	MatchType        Type              `yaml:"match-type" json:"match-type" mapstructure:"match-type"`
}

// IgnoreRulePackage describes the Package-specific fields that comprise the IgnoreRule.
type IgnoreRulePackage struct {
	Name         string `yaml:"name" json:"name" mapstructure:"name"`
	Version      string `yaml:"version" json:"version" mapstructure:"version"`
	Language     string `yaml:"language" json:"language" mapstructure:"language"`
	Type         string `yaml:"type" json:"type" mapstructure:"type"`
	Location     string `yaml:"location" json:"location" mapstructure:"location"`
	UpstreamName string `yaml:"upstream-name" json:"upstream-name" mapstructure:"upstream-name"`
}

// IgnoreRelatedPackage is an IgnoreFilter that looks at package relationships to drop vulnerabilities on specific packages
// that meet the specified relationship rules
type IgnoreRelatedPackage struct {
	Reason           string
	RelationshipType artifact.RelationshipType `yaml:"relationship-type" json:"relationship-type" mapstructure:"relationship-type"`
	VulnerabilityID  string                    `yaml:"vulnerability" json:"vulnerability" mapstructure:"vulnerability"`
	RelatedPackageID pkg.ID                    `yaml:"related-package" json:"related-package" mapstructure:"related-package"`
}

func (i IgnoreRelatedPackage) IgnoreMatch(m Match) []IgnoreRule {
	if m.Vulnerability.ID != i.VulnerabilityID {
		matches := false
		for _, related := range m.Vulnerability.RelatedVulnerabilities {
			if related.ID == i.VulnerabilityID {
				matches = true
				break
			}
		}
		if !matches {
			return nil
		}
	}
	relatedPackages := m.Package.RelatedPackages[i.RelationshipType]
	if relatedPackages == nil {
		return nil
	}
	// any findings for packages with files that this package owns by should be filtered out
	overlaps := false
	for _, ownerPkg := range relatedPackages {
		if ownerPkg.ID == i.RelatedPackageID {
			overlaps = true
			break
		}
	}
	if !overlaps {
		return nil
	}
	return []IgnoreRule{
		{
			// details about why the vulnerability is being ignored
			Vulnerability:  i.VulnerabilityID,
			IncludeAliases: true,
			Reason:         i.Reason,
		},
	}
}

// ApplyIgnoreRules iterates through the provided matches and, for each match,
// determines if the match should be ignored, by evaluating if any of the
// provided IgnoreRules apply to the match. If any rules apply to the match, all
// applicable rules are attached to the Match to form an IgnoredMatch.
// ApplyIgnoreRules returns two collections: the matches that are not being
// ignored, and the matches that are being ignored. The applicable rules attached
// to an IgnoredMatch keep the order in which they were provided.
func ApplyIgnoreRules(matches Matches, rules []IgnoreRule) (Matches, []IgnoredMatch) {
	// index the rules so each match is only tested against the rules that could apply to it; testing every
	// match against every rule is quadratic when a large exclusion set is in play
	matched, ignored := ApplyIgnoreFilters(matches.Sorted(), newIgnoreRuleIndex(rules))
	return NewMatches(matched...), ignored
}

// ApplyIgnoreFilters applies all the IgnoreFilter(s) to the provided set of matches,
// splitting the results into a set of matched matches and ignored matches
func ApplyIgnoreFilters[T IgnoreFilter](matches []Match, filters ...T) ([]Match, []IgnoredMatch) {
	var out []Match
	var ignoredMatches []IgnoredMatch

	for _, match := range matches {
		var applicableRules []IgnoreRule

		for _, filter := range filters {
			applicableRules = append(applicableRules, filter.IgnoreMatch(match)...)
		}

		if len(applicableRules) > 0 {
			ignoredMatches = append(ignoredMatches, IgnoredMatch{
				Match:              match,
				AppliedIgnoreRules: applicableRules,
			})

			continue
		}

		out = append(out, match)
	}

	return out, ignoredMatches
}

func (r IgnoreRule) IgnoreMatch(match Match) []IgnoreRule {
	if conditionsApply(match, r.matchConditions()) {
		return []IgnoreRule{r}
	}
	return nil
}

// matchConditions returns the conditions a match must meet for the rule to apply, or nil if the rule never
// applies to a match. The conditions depend only on the rule, so callers that test one rule against many
// matches can build them once.
func (r IgnoreRule) matchConditions() []ignoreCondition {
	// VEX rules are handled by the vex processor
	if r.VexStatus != "" {
		return nil
	}
	return getIgnoreConditionsForRule(r)
}

// conditionsApply reports whether a rule with the given conditions, from matchConditions, applies to the match.
func conditionsApply(match Match, ignoreConditions []ignoreCondition) bool {
	if len(ignoreConditions) == 0 {
		// this rule specifies no criteria (or is a VEX rule), so it doesn't apply to the Match
		return false
	}

	for _, condition := range ignoreConditions {
		if !condition(match) {
			// as soon as one rule criterion doesn't apply, we know this rule doesn't apply to the Match
			return false
		}
	}

	// all criteria specified in the rule apply to this Match
	return true
}

// HasConditions returns true if the ignore rule has conditions
// that can cause a match to be ignored
func (r IgnoreRule) HasConditions() bool {
	return len(getIgnoreConditionsForRule(r)) == 0
}

// ignoreFilters implements match.IgnoreFilter on a slice of objects that implement the same interface
type ignoreFilters[T IgnoreFilter] []T

func (r ignoreFilters[T]) IgnoreMatch(match Match) []IgnoreRule {
	for _, rule := range r {
		ignores := rule.IgnoreMatch(match)
		if len(ignores) > 0 {
			return ignores
		}
	}
	return nil
}

var _ IgnoreFilter = (*ignoreFilters[IgnoreRule])(nil)

// An ignoreCondition is a function that returns a boolean indicating whether
// the given Match should be ignored.
type ignoreCondition func(match Match) bool

func getIgnoreConditionsForRule(rule IgnoreRule) []ignoreCondition {
	var ignoreConditions []ignoreCondition

	if v := rule.Vulnerability; v != "" {
		ignoreConditions = append(ignoreConditions, ifVulnerabilityApplies(v, rule.IncludeAliases))
	}

	if ns := rule.Namespace; ns != "" {
		ignoreConditions = append(ignoreConditions, ifNamespaceApplies(ns))
	}

	if n := rule.Package.Name; n != "" {
		ignoreConditions = append(ignoreConditions, ifPackageNameApplies(n))
	}

	if v := rule.Package.Version; v != "" {
		ignoreConditions = append(ignoreConditions, ifPackageVersionApplies(v))
	}

	if l := rule.Package.Language; l != "" {
		ignoreConditions = append(ignoreConditions, ifPackageLanguageApplies(l))
	}

	if t := rule.Package.Type; t != "" {
		ignoreConditions = append(ignoreConditions, ifPackageTypeApplies(t))
	}

	if l := rule.Package.Location; l != "" {
		ignoreConditions = append(ignoreConditions, ifPackageLocationApplies(l))
	}

	if fs := rule.FixState; fs != "" {
		ignoreConditions = append(ignoreConditions, ifFixStateApplies(fs))
	}

	if upstreamName := rule.Package.UpstreamName; upstreamName != "" {
		ignoreConditions = append(ignoreConditions, ifUpstreamPackageNameApplies(upstreamName))
	}

	if matchType := rule.MatchType; matchType != "" {
		ignoreConditions = append(ignoreConditions, ifMatchTypeApplies(matchType))
	}
	return ignoreConditions
}

func ifFixStateApplies(fs string) ignoreCondition {
	return func(match Match) bool {
		if fs == string(vulnerability.FixStateUnknown) &&
			match.Vulnerability.Fix.State == "" { // no fix state specified is effectively "unknown"
			return true
		}
		return fs == string(match.Vulnerability.Fix.State)
	}
}

func ifVulnerabilityApplies(vulnerability string, includeAliases bool) ignoreCondition {
	return func(match Match) bool {
		found := false
		eachMatchVulnerabilityID(&match, includeAliases, func(id string) bool {
			found = id == vulnerability
			return !found
		})
		return found
	}
}

// eachMatchVulnerabilityID calls fn with each ID a rule's vulnerability is compared against: the match's own ID
// and, with includeAliases, the IDs of its related vulnerabilities. It stops when fn returns false. The
// comparison is exact, and ignoreRuleIndex relies on that to look rules up by these IDs, so any change to how
// IDs are compared has to go through here.
func eachMatchVulnerabilityID(match *Match, includeAliases bool, fn func(id string) bool) {
	if !fn(match.Vulnerability.ID) || !includeAliases {
		return
	}
	for _, related := range match.Vulnerability.RelatedVulnerabilities {
		if !fn(related.ID) {
			return
		}
	}
}

func ifNamespaceApplies(namespace string) ignoreCondition {
	return func(match Match) bool {
		return namespace == match.Vulnerability.Namespace
	}
}

// packageNameRegex compiles a package name expression that must match the whole name. The expression is wrapped
// in a non-capturing group before anchoring, so that an alternation like "foo|bar" matches only "foo" or "bar"
// and not every name that starts with "foo" or ends with "bar". Anchors the user already wrote are harmless.
func packageNameRegex(packageName string) (*regexp.Regexp, error) {
	// compile the expression on its own first, so that unbalanced parentheses (e.g. "foo)|(bar") are rejected
	// instead of closing the group and escaping the anchors
	if _, err := regexp.Compile(packageName); err != nil {
		return nil, err
	}
	return regexp.Compile("^(?:" + packageName + ")$")
}

func ifPackageNameApplies(name string) ignoreCondition {
	// with enough ignore rules, we could end up needlessly creating a lot of regexes, which is not ideal.
	// instead lets detect if the input string is a regex or not, and if it is, then compile it...
	// otherwise, we can just do a simple string comparison
	if isLikelyARegex(name) {
		pattern, err := packageNameRegex(name)
		if err != nil || pattern == nil {
			return func(Match) bool { return false }
		}

		return func(match Match) bool {
			return pattern.MatchString(match.Package.Name)
		}
	}
	return func(match Match) bool {
		return name == match.Package.Name
	}
}

func ifPackageVersionApplies(version string) ignoreCondition {
	// TODO I think we will might need to add the metadata compare logic here
	return func(match Match) bool {
		return version == match.Package.Version
	}
}

func ifPackageLanguageApplies(language string) ignoreCondition {
	return func(match Match) bool {
		return language == string(match.Package.Language)
	}
}

func ifPackageTypeApplies(t string) ignoreCondition {
	return func(match Match) bool {
		return t == string(match.Package.Type)
	}
}

func ifPackageLocationApplies(location string) ignoreCondition {
	return func(match Match) bool {
		return ruleLocationAppliesToMatch(location, match)
	}
}

func ifUpstreamPackageNameApplies(name string) ignoreCondition {
	// with enough ignore rules, we could end up needlessly creating a lot of regexes, which is not ideal.
	// instead lets detect if the input string is a regex or not, and if it is, then compile it...
	// otherwise, we can just do a simple string comparison
	if isLikelyARegex(name) {
		pattern, err := packageNameRegex(name)
		if err != nil {
			log.WithFields("name", name, "error", err).Debug("unable to parse name expression")
			return func(Match) bool { return false }
		}
		return func(match Match) bool {
			for _, upstream := range match.Package.Upstreams {
				if pattern.MatchString(upstream.Name) {
					return true
				}
			}
			return false
		}
	}
	return func(match Match) bool {
		for _, upstream := range match.Package.Upstreams {
			if name == upstream.Name {
				return true
			}
		}
		return false
	}
}

// isRegexPattern is a compiled regex that matches common regex characters. We intentionally leave out
// the '.' character, as it is a common character in package names and versions, and we do not want to
// treat it as a regex unless there is other evidence that it is a regex.
var isRegexPattern = regexp.MustCompile(`[\^\$\*\+\?\[\]\(\)\{\}\|\\]|\\[dDwWsSnrtfv]`)

func isLikelyARegex(s string) bool {
	return isRegexPattern.MatchString(s)
}

func ifMatchTypeApplies(matchType Type) ignoreCondition {
	return func(match Match) bool {
		return slices.Contains(match.Details.Types(), matchType)
	}
}

func ruleLocationAppliesToMatch(location string, match Match) bool {
	for _, packageLocation := range match.Package.Locations.ToSlice() {
		if ruleLocationAppliesToPath(location, packageLocation.RealPath) {
			return true
		}

		if ruleLocationAppliesToPath(location, packageLocation.AccessPath) {
			return true
		}
	}

	return false
}

func ruleLocationAppliesToPath(location, path string) bool {
	doesMatch, err := doublestar.Match(location, path)
	if err != nil {
		return false
	}

	return doesMatch
}
