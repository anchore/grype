package name

import (
	grypePkg "github.com/anchore/grype/grype/pkg"
)

// goModuleResolver searches Go modules by their own name and their PURL's full module path.
type goModuleResolver struct {
	identityNormalize
}

// Names returns p's own name, then the name p's PURL gives it, keeping the PURL's subpath.
// syft before v1.39.0 wrote a module path of more than three segments as namespace, name and
// subpath: github.com/hashicorp/nomad/api became pkg:golang/github.com/hashicorp/nomad#api. Dropping
// the subpath would search the separate module github.com/hashicorp/nomad and report its advisories
// against the api client module. When a subpath is a package within the module rather than part of
// the module path, the joined name names no module, so it finds nothing rather than something wrong.
func (r *goModuleResolver) Names(p grypePkg.Package) []string {
	return dedupeIgnoringCase(p.Name, purlWithSubpath(p))
}
