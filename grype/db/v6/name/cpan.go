package name

import (
	grypePkg "github.com/anchore/grype/grype/pkg"
)

// cpanResolver searches CPAN distributions by their own name and their PURL's bare name.
type cpanResolver struct {
	identityNormalize
}

// Names returns p's own name, then the name p's PURL gives it.
// CPAN records are keyed on the bare distribution name: the PURL namespace (the
// author) is not part of it.
func (r *cpanResolver) Names(p grypePkg.Package) []string {
	return dedupeIgnoringCase(p.Name, purlBareName(p))
}
