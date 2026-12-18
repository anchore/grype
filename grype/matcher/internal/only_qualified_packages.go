package internal

import (
	"fmt"

	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/pkg/qualifier/exactname"
	"github.com/anchore/grype/grype/search"
	"github.com/anchore/grype/grype/vulnerability"
)

// OnlyQualifiedPackages returns a criteria object that tests vulnerability qualifiers against the provided package
func OnlyQualifiedPackages(p pkg.Package) vulnerability.Criteria {
	return onlyQualifiedPackages(p, "")
}

// OnlyQualifiedPackagesForSearch evaluates exact-name qualifiers against the
// resolved database search name. Every other qualifier still receives the
// original cataloged package so aliases cannot change existing behavior.
func OnlyQualifiedPackagesForSearch(p pkg.Package, searchedName string) vulnerability.Criteria {
	return onlyQualifiedPackages(p, searchedName)
}

func onlyQualifiedPackages(p pkg.Package, searchedName string) vulnerability.Criteria {
	return search.ByFunc(func(vuln vulnerability.Vulnerability) (bool, string, error) {
		for _, qualifier := range vuln.PackageQualifiers {
			candidate := p
			if searchedName != "" && exactname.Is(qualifier) {
				candidate.Name = searchedName
			}
			satisfied, err := qualifier.Satisfied(candidate)
			if err != nil {
				return satisfied, fmt.Sprintf("unable to evaluate qualifier: %s", err.Error()), err
			}
			if !satisfied {
				// TODO: qualifiers don't have a good string representation
				return false, fmt.Sprintf("package does not satisfy qualifier: %#v", qualifier), nil
			}
		}
		return true, "", nil // all qualifiers passed
	})
}
