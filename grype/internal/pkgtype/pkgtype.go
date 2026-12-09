package pkgtype

import syftPkg "github.com/anchore/syft/syft/pkg"

// IsOS reports whether t is a package type managed by an operating system's package manager.
func IsOS(t syftPkg.Type) bool {
	switch t {
	case syftPkg.DebPkg, syftPkg.RpmPkg, syftPkg.PortagePkg, syftPkg.AlpmPkg, syftPkg.ApkPkg, syftPkg.KbPkg:
		return true
	default:
		return false
	}
}
