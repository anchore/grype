package internal

import (
	"errors"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/grype/internal/log"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// MatchPackageByEcosystemAndCPEs runs the ecosystem-by-name search (via
// MatchPackageByLanguage, which handles the multi-name fanout and cross-name
// NAK Remove internally) and, if enabled, the CPE search, then combines the
// results.
func hasLanguageEcosystem(p pkg.Package) bool {
	if p.Language != "" && p.Language != syftPkg.UnknownLanguage {
		return true
	}
	// Some packages carry a language package type without a language being set;
	// the type still places them in a language ecosystem.
	return p.Type != "" && syftPkg.LanguageByName(string(p.Type)) != syftPkg.UnknownLanguage
}

// skipLanguageSearch reports whether the ecosystem-by-name search should be
// skipped. This is only safe for CPE-only packages (for example grype cpes:
// input) that have no ecosystem, when a CPE search will actually run for them.
func skipLanguageSearch(p pkg.Package, includeCPEs bool) bool {
	return !hasLanguageEcosystem(p) && includeCPEs && len(p.CPEs) > 0
}

func MatchPackageByEcosystemAndCPEs(store vulnerability.Provider, p pkg.Package, matcher match.MatcherType, includeCPEs bool) ([]match.Match, []match.IgnoreFilter, error) {
	var matches []match.Match
	var ignored []match.IgnoreFilter

	// A CPE-only package (for example `grype cpes:` input) has a product
	// name but no language or ecosystem. Looking that name up in GHSA
	// language namespaces produces exact-direct-match findings against
	// unrelated packages that happen to share it (GNU tar vs npm tar).
	if !skipLanguageSearch(p, includeCPEs) {
		var err error
		matches, ignored, err = MatchPackageByLanguage(store, p, matcher)
		if err != nil {
			log.Debugf("could not match by package ecosystem (package=%+v): %v", p, err)
		}
	}

	if includeCPEs {
		cpeMatches, cpeIgnores, cpeErr := MatchPackageByCPEs(store, p, matcher)
		switch {
		case errors.Is(cpeErr, ErrEmptyCPEMatch):
			log.Debugf("attempted CPE search on %s, which has no CPEs. Consider re-running with --add-cpes-if-none", p.Name)
		case cpeErr != nil:
			log.Debugf("could not match by package CPE (package=%+v): %v", p, cpeErr)
		}
		matches = append(matches, cpeMatches...)
		ignored = append(ignored, cpeIgnores...)
	}

	return matches, ignored, nil
}
