package internal

import (
	"github.com/anchore/grype/grype/search"
	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/grype/vulnerability"
)

// OnlyVulnerableVersions returns a criteria object that tests affected vulnerability ranges against the provided version
//
// Deprecated: use SplitVulnerable after selecting all vulnerability sets
func OnlyVulnerableVersions(v *version.Version) vulnerability.Criteria {
	return matchesVersionConstraints(v)
}

func matchesVersionConstraints(v *version.Version) vulnerability.Criteria {
	if v == nil || v.Raw == "" {
		// if no version is provided, match everything
		return search.ByFunc(func(_ vulnerability.Vulnerability) (bool, string, error) {
			return true, "", nil
		}) // since we return true the summary is not used
	}
	return search.ByVersion(*v)
}

// matchesUnaffectedVersionConstraints lets a NAK opt into a comparison format
// without changing how upstream disclosure ranges are evaluated. Echo NAKs
// need this because SemVer-based ecosystems normally ignore build metadata.
func matchesUnaffectedVersionConstraints(v *version.Version) vulnerability.Criteria {
	if v == nil || v.Raw == "" {
		return matchesVersionConstraints(v)
	}
	return search.ByConstraintFunc(func(constraint version.Constraint) (bool, error) {
		candidate := v
		if constraint.Format() == version.EchoFormat {
			candidate = version.NewWithConfig(v.Raw, version.EchoFormat, v.Config)
		}
		return constraint.Satisfied(candidate)
	})
}
