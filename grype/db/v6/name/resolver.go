package name

import (
	grypePkg "github.com/anchore/grype/grype/pkg"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

type Resolver interface {
	Normalize(string) string
	Names(p grypePkg.Package) []string
}

func FromType(t syftPkg.Type) Resolver {
	switch t {
	case syftPkg.PythonPkg:
		return &PythonResolver{}
	case syftPkg.JavaPkg, syftPkg.JenkinsPluginPkg:
		return &JavaResolver{}
	case syftPkg.SwiftPkg:
		return &SwiftResolver{}
	}

	return nil
}

// PackageNames returns the list of names a matcher should search the DB by
// when looking up vulnerabilities for p: the per-ecosystem resolver's
// canonical forms (PEP 503 normalization, Maven group+artifact identifiers),
// else p's own name. Names a vendor's builds are also published under (e.g. a
// rebuild's upstream name) are searched by search rules, not listed here.
func PackageNames(p grypePkg.Package) []string {
	if r := FromType(p.Type); r != nil {
		if parts := r.Names(p); len(parts) > 0 {
			return parts
		}
	}
	return []string{p.Name}
}

func Normalize(name string, pkgType syftPkg.Type) string {
	r := FromType(pkgType)
	if r != nil {
		return r.Normalize(name)
	}
	return name
}
