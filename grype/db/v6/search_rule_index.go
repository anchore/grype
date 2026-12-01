package v6

import (
	"regexp"
	"slices"
	"strings"

	"github.com/anchore/grype/grype/internal/architecture"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/grype/internal/log"
)

// ruleNode is a node of the search rule index. Its type is the search value it compares, and its value,
// by its Go type, what it compares that value with:
//   - map[string]*ruleNode: exact values, each leading to the node a search with that value goes on to
//   - *regexp.Regexp: a pattern a value must match, or for an exclude, none may match
//   - string: an architecture the search must be by, or for an exclude, must not be by
//
// A search that a node passes (or a lookup leads to) matches its rules and goes on to its children.
// Among a node's children, the nodes comparing the same thing are one node, so a comparison runs once for
// all the rules below it. Each rule is on one node, so a search matches it at most once.
type ruleNode struct {
	nodeType
	value    any
	children []*ruleNode
	rules    []SearchRule
}

// newSearchIndex returns the root of the index, whose children are its top level and which compares
// nothing itself. It skips invalid rows with a debug log; GetSearchRules has already skipped them with
// a warning.
func newSearchIndex(rows []SearchRule) *ruleNode {
	root := &ruleNode{}
	for _, row := range rows {
		path, err := compileSearchRule(row)
		if err != nil {
			log.WithFields("error", err, "distro", row.MatchDistroName, "ecosystem", row.MatchEcosystem).Debug("skipping invalid search rule")
			continue
		}
		n := root
		for _, step := range path {
			n = n.add(step)
		}
		n.rules = append(n.rules, row)
	}
	return root
}

// rewrite returns the searches to run in place of cs, or false when no rule applies and cs is searched
// as is (see SearchRuleProvider.SearchRewrites). A search no rule applies to allocates nothing.
//
// Every matching add or replace rule that changes what is searched contributes one search: a copy of cs
// with the rule's CPE vendor and/or product, name, ecosystem and/or OS (see applyMatchedRule), marked with
// the rule's priority. cs itself is kept, first, unless a matching rule drops it, or a matching rule
// replaces it and no matching rule adds to it; a drop rule contributes no search, so a search every
// matching rule drops is rewritten to none. A search of several OS releases is ruled by its first: a rule matches it by that release's
// values, and one that replaces its OS searches that release under the rule's alone. Each search a rule
// that applies is logged.
func (n *ruleNode) rewrite(vp *vulnerabilityProvider, p pkg.Package, cs []vulnerability.Criteria) ([][]vulnerability.Criteria, bool) {
	sp := splitSearch(cs, p)
	sp.archAliases = vp.archAliases

	var matchedBuf [4]matchedRule
	matched := n.walk(&sp, nil, matchedBuf[:0])
	if len(matched) == 0 {
		return nil, false
	}
	return sp.applyMatchedRules(matched)
}

// add puts step among n's children, reusing the child that compares the same thing, and returns the node
// a search passing step goes on to. An exact step is a lookup of its one value: it goes on to the node
// the child lookup of its type finds for the value.
func (n *ruleNode) add(step *ruleNode) *ruleNode {
	i := slices.IndexFunc(n.children, step.sameTest)
	if i < 0 {
		n.children = append(n.children, step)
		i = len(n.children) - 1
	}
	c := n.children[i]
	if lookup, ok := c.value.(map[string]*ruleNode); ok {
		for v, found := range step.value.(map[string]*ruleNode) {
			if lookup[v] == nil {
				lookup[v] = found
			}
			return lookup[v]
		}
	}
	return c
}

// sameTest is true for a node of n's type comparing what n does: a lookup, the same pattern or the same
// architecture.
func (n *ruleNode) sameTest(o *ruleNode) bool {
	if n.nodeType != o.nodeType {
		return false
	}
	switch v := n.value.(type) {
	case map[string]*ruleNode:
		_, ok := o.value.(map[string]*ruleNode)
		return ok
	case *regexp.Regexp:
		re, ok := o.value.(*regexp.Regexp)
		return ok && re.String() == v.String()
	case string:
		return o.value == v
	}
	return false
}

// walk appends the rules sp matches below n, with what the named groups on the way captured. It recurses
// only into itself, so escape analysis keeps rewrite's matched buffer on the stack.
func (n *ruleNode) walk(sp *searchParts, captures []capture, out []matchedRule) []matchedRule {
	for _, c := range n.children {
		if lookup, ok := c.value.(map[string]*ruleNode); ok {
			// a lookup lowercases a value only to look it up
			sp.values(c.nodeType, func(v string) {
				if found := lookup[strings.ToLower(v)]; found != nil {
					out = found.appendRules(out, captures)
					out = found.walk(sp, captures, out)
				}
			})
			continue
		}
		if cs, ok := c.test(sp, captures); ok {
			out = c.appendRules(out, cs)
			out = c.walk(sp, cs, out)
		}
	}
	return out
}

func (n *ruleNode) appendRules(out []matchedRule, captures []capture) []matchedRule {
	for i := range n.rules {
		out = append(out, matchedRule{rule: &n.rules[i], captures: captures})
	}
	return out
}

// test reports whether sp passes a pattern or architecture node, and returns captures plus what the
// pattern's named groups captured of the first value it matched: a pattern passes a search with a value
// it matches, and an exclude one with none. A search by no architecture is by none.
func (n *ruleNode) test(sp *searchParts, captures []capture) ([]capture, bool) {
	exclude := n.isExclude()
	matched := false
	switch v := n.value.(type) {
	case *regexp.Regexp:
		groups := !exclude && slices.ContainsFunc(v.SubexpNames(), func(name string) bool { return name != "" })
		sp.values(n.nodeType, func(value string) {
			switch {
			case matched:
			case !groups:
				matched = v.MatchString(value)
			default:
				if m := v.FindStringSubmatch(value); m != nil {
					matched, captures = true, captureGroups(captures, v, m)
				}
			}
		})
	case string:
		sp.values(n.nodeType, func(value string) { matched = matched || architecture.Matches(value, v, sp.archAliases) })
	default:
		return captures, false
	}
	return captures, matched != exclude
}

// captureGroups returns captures plus re's named groups in m, a match of it; a name repeated across
// alternation branches binds the branch that matched. It copies captures, which sibling nodes share.
func captureGroups(captures []capture, re *regexp.Regexp, m []string) []capture {
	out := slices.Clip(captures)
	own := len(out)
	for i, name := range re.SubexpNames() {
		if name == "" {
			continue
		}
		k := slices.IndexFunc(out[own:], func(c capture) bool { return c.name == name })
		switch {
		case k < 0:
			out = append(out, capture{name: name, value: m[i]})
		case m[i] != "":
			out[own+k].value = m[i]
		}
	}
	return out
}
