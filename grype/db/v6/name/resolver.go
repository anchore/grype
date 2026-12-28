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
	case syftPkg.GithubActionPkg:
		return &githubActionResolver{}
	case syftPkg.GithubActionWorkflowPkg:
		return &githubActionWorkflowResolver{}
	case syftPkg.GoModulePkg:
		return &goModuleResolver{}
	case syftPkg.HexPkg:
		return &hexResolver{}
	case syftPkg.CpanPkg:
		return &cpanResolver{}
	case syftPkg.ConanPkg:
		return &conanResolver{}
	case syftPkg.LuaRocksPkg:
		return &luaRocksResolver{}
	}

	return nil
}

// purlNameTypes are the language ecosystems searched by the name their PURL gives a package as well
// as by the package's own name. Unless FromType has a resolver for the type, that is purlName: the
// DB names these packages as their PURL does, "<namespace>/<name>" or "<name>". Distro, binary and
// other types are named by their package database, never by their PURL.
var purlNameTypes = map[syftPkg.Type]bool{
	syftPkg.NpmPkg:                  true,
	syftPkg.GoModulePkg:             true,
	syftPkg.PhpComposerPkg:          true,
	syftPkg.GithubActionPkg:         true,
	syftPkg.GithubActionWorkflowPkg: true,
	syftPkg.GemPkg:                  true,
	syftPkg.RustPkg:                 true,
	syftPkg.DotnetPkg:               true,
	syftPkg.HexPkg:                  true,
	syftPkg.DartPubPkg:              true,
	syftPkg.CocoapodsPkg:            true,
	syftPkg.ConanPkg:                true,
	syftPkg.CpanPkg:                 true,
	syftPkg.HackagePkg:              true,
	syftPkg.LuaRocksPkg:             true,
	syftPkg.ErlangOTPPkg:            true,
	syftPkg.Rpkg:                    true,
}

// PackageNames returns the list of names a matcher should search the DB by
// when looking up vulnerabilities for p: the per-ecosystem resolver's names
// (e.g. PEP 503 for python; Maven group+artifact identifiers for java), else,
// for the purlNameTypes, p's own name then the name p's PURL gives it, else
// p's own name. Empty names are dropped, and names equal ignoring case are
// searched once, as the DB compares names without case; the Java and Swift
// resolvers are the exception, keeping their existing behaviour: they return
// their names in unspecified order, and may return names that differ only by
// case. Names a vendor's builds are also published under (e.g. a rebuild's
// upstream name) are searched by search rules, not listed here.
func PackageNames(p grypePkg.Package) []string {
	if r := FromType(p.Type); r != nil {
		if names := r.Names(p); len(names) > 0 {
			return names
		}
	} else if purlNameTypes[p.Type] {
		return dedupeIgnoringCase(p.Name, purlName(p))
	}
	return dedupeIgnoringCase(p.Name)
}

func Normalize(name string, pkgType syftPkg.Type) string {
	r := FromType(pkgType)
	if r != nil {
		return r.Normalize(name)
	}
	return name
}
