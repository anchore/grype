package v6

import (
	"slices"
	"strings"

	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/search"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/grype/internal/log"
	"github.com/anchore/syft/syft/cpe"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// applyMatchedRules returns the searches the matched rules run in place of sp's (see rewrite), or false when
// none changes what is searched. sp's own search is kept when no rule drops it and one adds to it: when
// every rule replaces it, a replacement that applies drops it, and one that does not changes nothing.
func (sp *searchParts) applyMatchedRules(matched []matchedRule) ([][]vulnerability.Criteria, bool) {
	dropped, added, most := false, false, 0 // most is the most searches: sp's own and each rule's but a drop
	for _, rm := range matched {
		switch rm.rule.Action {
		case SearchRuleDrop:
			logRuledSearch(rm.rule, sp.all, nil, true)
			dropped = true
			continue
		case SearchRuleAdd:
			added = true
		}
		most++
	}

	keepBase := !dropped && added
	if keepBase {
		most++
	}
	var searches [][]vulnerability.Criteria

	for _, rm := range matched {
		rule := rm.rule
		if rule.Action == SearchRuleDrop {
			continue
		}
		next, ok := sp.applyMatchedRule(rm)
		if !ok {
			continue
		}
		if searches == nil {
			searches = make([][]vulnerability.Criteria, 0, most)
			if keepBase {
				searches = append(searches, sp.all)
			}
		}
		next = append(next, search.ByRule(rule.Priority))
		logRuledSearch(rule, sp.all, next, !keepBase)
		searches = append(searches, next)
	}
	if searches == nil && !dropped {
		return nil, false
	}
	return searches, true
}

// logRuledSearch logs what rule did to the search
func logRuledSearch(rule *SearchRule, base, next []vulnerability.Criteria, baseDropped bool) {
	switch {
	case rule.Action == SearchRuleDrop:
		log.WithFields("search", loggedCriteria(base), "rule", rule).Trace("search rule dropped search")
	case baseDropped && rule.Action == SearchRuleReplace:
		log.WithFields("search", loggedCriteria(base), "new", loggedCriteria(next), "rule", rule).Trace("search rule replaced search")
	default:
		log.WithFields("search", loggedCriteria(base), "new", loggedCriteria(next), "rule", rule).Trace("search rule added search")
	}
}

// searchParts is a search, all, with the values rules match it by, and the positions in all of its
// name, ecosystem, distro and CPE criteria (-1 for none), which a rule's search replaces. A value the
// search's criteria do not state is that of the package it is for: its search.WithPackage criteria's,
// else the one SearchRewrites is given. That is not always the cataloged package: matchers search under
// other names and versions (upstreams, resolver names, epoch-patched rpm versions).
type searchParts struct {
	all                                  []vulnerability.Criteria
	nameAt, ecosystemAt, distroAt, cpeAt int

	name      string           // the searched name
	version   string           // the package's version, which no criteria states
	ecosystem string           // the searched ecosystem (see ecosystemOf)
	language  syftPkg.Language // of the ecosystem criteria
	arch      string           // the searched architecture

	// the OS release rules match the search by and modify: the distro criteria's first (see releases),
	// else the package's, which the search reads no rows of until a rule modifies it; nil for none
	distro *distro.Distro
	exact  bool // the distro criteria searches without aliasing

	cpeVendor, cpeProduct string // of the searched CPE

	archAliases map[string]string // the DB's alias table architectures are compared through; nil for the defaults
}

// splitSearch splits cs, a search for p unless it has a search.WithPackage criteria. Of criteria of one
// kind, the first is read.
func splitSearch(cs []vulnerability.Criteria, p pkg.Package) (sp searchParts) {
	sp.all, sp.nameAt, sp.ecosystemAt, sp.distroAt, sp.cpeAt = cs, -1, -1, -1, -1
	searched := &p
	hasArch := false
	for i, c := range cs {
		switch c := c.(type) {
		case *search.PackageNameCriteria:
			if sp.nameAt < 0 {
				sp.nameAt, sp.name = i, c.PackageName
			}
		case *search.EcosystemCriteria:
			if sp.ecosystemAt < 0 {
				sp.ecosystemAt, sp.ecosystem, sp.language = i, ecosystemOf(c.PackageType, c.Language), c.Language
			}
		case *search.DistroCriteria:
			// one of no distros matches every OS, and so is searched as any other criteria
			if sp.distroAt < 0 && len(c.Distros) > 0 {
				sp.distroAt, sp.distro, sp.exact = i, &c.Distros[0], c.Exact
			}
		case *search.PackageCriteria:
			searched = &c.Package
		case *search.CPECriteria:
			if sp.cpeAt < 0 {
				sp.cpeAt, sp.cpeVendor, sp.cpeProduct = i, c.CPE.Attributes.Vendor, c.CPE.Attributes.Product
			}
		case *search.ArchitectureCriteria:
			if !hasArch {
				hasArch, sp.arch = true, c.Arch
			}
		}
	}
	sp.version = searched.Version
	if sp.nameAt < 0 {
		sp.name = searched.Name
	}
	if sp.ecosystemAt < 0 {
		sp.ecosystem = ecosystemOf(searched.Type, searched.Language)
	}
	if sp.arch == "" {
		sp.arch = searched.Arch
	}
	if sp.distroAt < 0 {
		sp.distro = searched.Distro
	}
	return sp
}

// releases are the OS releases of the distro criteria; none for a search without.
func (sp *searchParts) releases() []distro.Distro {
	if sp.distroAt < 0 {
		return nil
	}
	return sp.all[sp.distroAt].(*search.DistroCriteria).Distros
}

// ecosystemOf is the ecosystem of a package type and language, as searchQueryBuilder.handleEcosystem
// picks it: the type when it is known, else the language.
func ecosystemOf(t syftPkg.Type, l syftPkg.Language) string {
	switch {
	case t != "" && t != syftPkg.UnknownPkg:
		return string(t)
	case l != "":
		return string(l)
	}
	return ""
}

// applyMatchedRule returns the criteria the rule searches in place of sp's: a copy of them with each one the
// rule changes replaced, or added where sp has none of its kind, with room to append one more. It is
// false when the rule changes nothing.
func (sp *searchParts) applyMatchedRule(rm matchedRule) ([]vulnerability.Criteria, bool) {
	out := sp.copyCriteria()

	changed := false
	replaceAt := func(pos int, criteria vulnerability.Criteria) {
		changed = true
		if pos >= 0 {
			out[pos] = criteria
		} else {
			out = append(out, criteria)
		}
	}

	vendor, product := sp.cpeVendor, sp.cpeProduct
	if v := rm.expand(rm.rule.ReplacementCPEVendor, sp); v != "" {
		vendor = v
	}
	if p := rm.expand(rm.rule.ReplacementCPEProduct, sp); p != "" {
		product = p
	}
	if !strings.EqualFold(vendor, sp.cpeVendor) || !strings.EqualFold(product, sp.cpeProduct) {
		var c cpe.CPE
		if sp.cpeAt >= 0 {
			c = out[sp.cpeAt].(*search.CPECriteria).CPE
		}
		c.Attributes.Vendor, c.Attributes.Product = vendor, product
		replaceAt(sp.cpeAt, &search.CPECriteria{CPE: c})
	}

	if name := rm.expand(rm.rule.ReplacementPackageName, sp); name != "" && name != sp.name {
		replaceAt(sp.nameAt, &search.PackageNameCriteria{PackageName: name})
	}
	if eco := rm.expand(rm.rule.ReplacementEcosystem, sp); eco != "" && !strings.EqualFold(eco, sp.ecosystem) {
		// the store searches the package type when it has one (see searchQueryBuilder.handleEcosystem)
		replaceAt(sp.ecosystemAt, &search.EcosystemCriteria{Language: sp.language, PackageType: syftPkg.Type(eco)})
	}

	// last, as removing the distro criteria moves the criteria after it
	switch o, replacesOS, osLess := rm.osReplacement(sp); {
	case osLess && sp.distroAt >= 0:
		// a search with no distro criteria already reads the rows of no OS
		out = slices.Delete(out, sp.distroAt, sp.distroAt+1)
		changed = true
	case replacesOS:
		replaceAt(sp.distroAt, sp.ruledOS(&o))
	}
	return out, changed
}

// copyCriteria is a copy of sp's criteria with room for a rule to append an OS and its priority.
func (sp *searchParts) copyCriteria() []vulnerability.Criteria {
	return append(make([]vulnerability.Criteria, 0, len(sp.all)+2), sp.all...)
}

// ruledOS is the distro criteria searched in place of sp's under o: sp's OS release (its distro
// criteria's, else its package's) under o, or with neither, the OS o names alone.
func (sp *searchParts) ruledOS(o *osReplacement) *search.DistroCriteria {
	d := sp.distro
	if d == nil {
		d = &distro.Distro{}
	}
	c := newDistroCriteria(o.exact)
	c.Distros = append(c.Distros, o.overlay(d))
	return c
}

// distroSearch is a DistroCriteria with room for one distro, in one allocation.
type distroSearch struct {
	criteria search.DistroCriteria
	distros  [1]distro.Distro
}

func newDistroCriteria(exact bool) *search.DistroCriteria {
	ds := &distroSearch{}
	ds.criteria = search.DistroCriteria{Distros: ds.distros[:0], Exact: exact}
	return &ds.criteria
}

// String describes the rows the search reads, for logging: its name (at the searched version) or CPE,
// its ecosystem, its OS (name:version(label)+channels), and its architecture.
func (sp searchParts) String() string {
	var sb strings.Builder
	switch {
	case sp.cpeAt >= 0:
		sb.WriteString(sp.all[sp.cpeAt].(*search.CPECriteria).CPE.Attributes.BindToFmtString())
	case sp.nameAt >= 0:
		sb.WriteString(sp.name)
		if sp.version != "" {
			sb.WriteString("@" + sp.version)
		}
	}
	if sp.ecosystemAt >= 0 {
		sb.WriteString(" (" + sp.ecosystem + ")")
	}
	sb.WriteString(" in ")
	if sp.distroAt < 0 {
		sb.WriteString("no OS")
	}
	for i, d := range sp.releases() {
		if i > 0 {
			sb.WriteString(", ")
		}
		sb.WriteString(d.Name())
		if d.Version != "" {
			sb.WriteString(":" + d.Version)
		}
		if d.Codename != "" {
			sb.WriteString("(" + d.Codename + ")")
		}
		if len(d.Channels) > 0 {
			sb.WriteString("+" + strings.Join(d.Channels, ","))
		}
	}
	if sp.arch != "" {
		sb.WriteString(" [" + sp.arch + "]")
	}
	return sb.String()
}

// loggedCriteria is a search as a log entry since these are trace logged, for performance
type loggedCriteria []vulnerability.Criteria

func (s loggedCriteria) String() string {
	return splitSearch(s, pkg.Package{}).String()
}
