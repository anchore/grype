package name

import (
	"regexp"

	grypePkg "github.com/anchore/grype/grype/pkg"
)

var pythonNormalizePattern = regexp.MustCompile(`[-_.]+`)

type PythonResolver struct {
}

func (r *PythonResolver) Normalize(name string) string {
	// Canonical naming of packages within python is defined by PEP 503 at
	// https://peps.python.org/pep-0503/#normalized-names, and this code is derived from
	// the official python implementation of canonical naming at
	// https://packaging.pypa.io/en/latest/_modules/packaging/utils.html#canonicalize_name

	return pythonNormalizePattern.ReplaceAllString(name, "-")
}

func (r *PythonResolver) Names(p grypePkg.Package) []string {
	// Canonical naming of packages within python is defined by PEP 503 at
	// https://peps.python.org/pep-0503/#normalized-names, and this code is derived from
	// the official python implementation of canonical naming at
	// https://packaging.pypa.io/en/latest/_modules/packaging/utils.html#canonicalize_name
	//
	// The PURL name is searched too: an SBOM may name a package by its distribution file
	// ("PyJWT/pyjwt-2.13.0-py3-none-any.whl") while its PURL names the project ("pkg:pypi/pyjwt").
	return dedupeIgnoringCase(r.Normalize(p.Name), r.Normalize(purlBareName(p)))
}
