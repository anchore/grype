package name

import (
	grypePkg "github.com/anchore/grype/grype/pkg"
)

// conanResolver searches Conan packages by their own name and their PURL's bare name.
type conanResolver struct {
	identityNormalize
}

// Names returns p's own name, then the name p's PURL gives it.
// Conan: no records today; bare package name per the PURL spec ("zlib"). syft writes a recipe's
// user ("zlib/1.2.13@user/channel") as the PURL namespace, which is not part of the package name.
func (r *conanResolver) Names(p grypePkg.Package) []string {
	return dedupeIgnoringCase(p.Name, purlBareName(p))
}
