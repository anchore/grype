package name

import (
	grypePkg "github.com/anchore/grype/grype/pkg"
)

// hexResolver searches Hex packages by their own name and their PURL's bare name.
type hexResolver struct {
	identityNormalize
}

// Names returns p's own name, then the name p's PURL gives it.
// Hex advisories are keyed on the bare package name: the PURL namespace (an
// organization) is not part of it.
func (r *hexResolver) Names(p grypePkg.Package) []string {
	return dedupeIgnoringCase(p.Name, purlBareName(p))
}
