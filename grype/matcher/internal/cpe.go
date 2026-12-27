package internal

import (
	"errors"
	"fmt"
	"strings"

	"github.com/facebookincubator/nvdtools/wfn"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/matcher/internal/cpeversion"
	"github.com/anchore/grype/grype/matcher/internal/result"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/search"
	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/grype/internal/log"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

var ErrEmptyCPEMatch = errors.New("attempted CPE match against package with no CPEs")

// MatchPackageByCPEs retrieves all vulnerabilities that match any of the provided package's CPEs,
// returned as a flat slice of matches. It is a thin wrapper over FindResultsByCPEs for callers that
// work in []match.Match rather than result.Set.
func MatchPackageByCPEs(vulnProvider vulnerability.Provider, p pkg.Package, upstreamMatcher match.MatcherType) ([]match.Match, []match.IgnoreFilter, error) {
	results, ignore, err := FindResultsByCPEs(vulnProvider, p, upstreamMatcher)
	if err != nil {
		return nil, nil, err
	}

	return results.ToMatches(p), ignore, nil
}

// FindResultsByCPEs retrieves all vulnerabilities that match any of the provided package's CPEs as a
// result.Set, so callers can reconcile them against other sources by vulnerability identity. Records
// the CPE search finds but whose version is not affected are returned as "CPE not vulnerable" ignores.
//
//nolint:funlen
func FindResultsByCPEs(vulnProvider vulnerability.Provider, p pkg.Package, upstreamMatcher match.MatcherType) (result.Set, []match.IgnoreFilter, error) {
	provider := result.NewProvider(vulnProvider, p, upstreamMatcher)

	affected := result.Set{}
	var ignores []match.IgnoreFilter
	// Warn the user if they are matching by CPE, but there are no CPEs available.
	if len(p.CPEs) == 0 {
		return nil, nil, ErrEmptyCPEMatch
	}

	for _, c := range p.CPEs {
		// prefer the CPE version, but if npt specified use the package version
		searchVersion := c.Attributes.Version

		if p.Type == syftPkg.ApkPkg {
			searchVersion = cpeversion.Alpine(searchVersion)
		}

		if searchVersion == wfn.NA || searchVersion == wfn.Any || isUnknownVersion(searchVersion) {
			searchVersion = p.Version
		}

		if isUnknownVersion(searchVersion) {
			log.WithFields("package", p.Name).Trace("skipping package with unknown version")
			continue
		}

		// we should always show the exact CPE we searched by, not just what's in the component analysis (since we
		// may alter the version based on above processing)
		c.Attributes.Version = searchVersion

		format := pkg.VersionFormat(p)

		// CPython's CPE versions use Python prerelease ordering regardless of
		// the packaging ecosystem. For example, 3.15.0 is newer than 3.15.0a6;
		// APK and generic letter-suffix comparison do not have that meaning.
		// An explicit CPE update can itself describe a prerelease. Until it is
		// normalized into the version, retain the existing conservative comparison.
		if (c.Attributes.Update == "" || c.Attributes.Update == wfn.Any || c.Attributes.Update == wfn.NA) &&
			strings.EqualFold(c.Attributes.Part, "a") && strings.EqualFold(c.Attributes.Product, "python") &&
			(strings.EqualFold(c.Attributes.Vendor, "python") || strings.EqualFold(c.Attributes.Vendor, "python_software_foundation")) {
			// A wildcard CPE may fall back to an ecosystem-specific package
			// version. Keep its normal comparison behavior if it is not PEP 440.
			if version.New(searchVersion, version.PythonFormat).Validate() == nil {
				format = version.PythonFormat
			}
		}

		if format == version.JVMFormat {
			searchVersion = cpeversion.JVM(searchVersion, c.Attributes.Update)
		}

		var verObj *version.Version
		if searchVersion != "" {
			verObj = version.New(searchVersion, format)
		}

		// the version the split compares against, so each result carries it (see SplitVulnerable)
		searched := p
		searched.Version = searchVersion

		// every record in the DB for this CPE, at any version
		applicable, err := provider.FindAll(
			search.ByCPE(c),
			OnlyVulnerableTargets(p),
			OnlyQualifiedPackages(p),
			search.ByArchitecture(p.Arch),
			OnlyNonWithdrawnVulnerabilities(),
			search.WithPackage(searched),
		)
		if err != nil {
			return nil, nil, fmt.Errorf("matcher failed to fetch by CPE pkg=%q: %w", p.Name, err)
		}

		vulns, notVulnerable := SplitVulnerable(applicable, verObj)

		// add affected vulns to the top level set; nothing is reconciled until the set becomes matches
		affected = affected.Merge(vulns)
		ignores = append(ignores, OwnershipIgnores(p, "CPE not vulnerable", notVulnerable.Vulnerabilities()...)...)
	}

	return affected, ignores, nil
}
