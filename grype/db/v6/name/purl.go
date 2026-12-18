package name

import (
	"slices"
	"strings"

	grypePkg "github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/internal/log"
	"github.com/anchore/packageurl-go"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// The helpers below form the name a package's PURL gives it, for PackageNames and the resolvers.
// Each returns "" when p has no PURL, the PURL does not parse, or the PURL is of another
// ecosystem's type (an npm package with a pkg:pypi PURL names a different package, so it is not
// searched as that name in npm).

// purlName returns "<namespace>/<name>", or the bare name when the PURL has no namespace: the name
// the DB stores for most language ecosystems. An npm scope is the namespace ("@babel/traverse",
// which an SBOM may name without its scope); a Go module path is namespace and name, and its
// subpath, a package within the module, is dropped ("github.com/ulikunitz/xz").
func purlName(p grypePkg.Package) string {
	purl, ok := parsePURL(p)
	if !ok {
		return ""
	}
	return joinNonEmpty(purl.Namespace, purl.Name)
}

// purlBareName returns the PURL name alone: the namespace (e.g. a hex organization, a cpan author)
// is not part of the name the DB stores.
func purlBareName(p grypePkg.Package) string {
	purl, ok := parsePURL(p)
	if !ok {
		return ""
	}
	return purl.Name
}

// purlWithSubpath returns "<namespace>/<name>[/<subpath>]" (github actions "owner/repo/path").
func purlWithSubpath(p grypePkg.Package) string {
	purl, ok := parsePURL(p)
	if !ok {
		return ""
	}
	return joinNonEmpty(purl.Namespace, purl.Name, purl.Subpath)
}

// parsePURL parses p's PURL, if it has one of p's own ecosystem's type.
func parsePURL(p grypePkg.Package) (packageurl.PackageURL, bool) {
	if p.PURL == "" {
		return packageurl.PackageURL{}, false
	}

	purl, err := packageurl.FromString(p.PURL)
	if err != nil {
		log.WithFields("purl", p.PURL, "error", err).Debug("unable to parse purl for package name search")
		return packageurl.PackageURL{}, false
	}

	// syft also decodes legacy PURL types to p.Type (pkg:dotnet to DotnetPkg, pkg:crate to RustPkg).
	// TypeFromPURL alone is not enough: it decodes pkg:github to UnknownPkg, not GithubActionPkg.
	if purl.Type != p.Type.PackageURLType() && syftPkg.TypeFromPURL(p.PURL) != p.Type {
		log.WithFields("purl", p.PURL, "type", p.Type).Debug("purl type does not match package type, not searching by purl name")
		return packageurl.PackageURL{}, false
	}

	return purl, true
}

func joinNonEmpty(parts ...string) string {
	var nonEmpty []string
	for _, p := range parts {
		if p != "" {
			nonEmpty = append(nonEmpty, p)
		}
	}
	return strings.Join(nonEmpty, "/")
}

// dedupeIgnoringCase keeps the first of names that are equal ignoring case, as the DB compares
// names without case, in their original order, and drops empty names.
func dedupeIgnoringCase(names ...string) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		if n == "" || slices.ContainsFunc(out, func(o string) bool { return strings.EqualFold(o, n) }) {
			continue
		}
		out = append(out, n)
	}
	return out
}

// identityNormalize is embedded by resolvers whose ecosystem's DB names are stored as given:
// FromType also drives Normalize, which the DB build calls when writing names, so it must stay the
// identity.
type identityNormalize struct{}

func (identityNormalize) Normalize(name string) string {
	return name
}
