package name

import (
	grypePkg "github.com/anchore/grype/grype/pkg"
)

// luaRocksResolver searches LuaRocks rocks by their own name and their PURL's bare name.
type luaRocksResolver struct {
	identityNormalize
}

// Names returns p's own name, then the name p's PURL gives it.
// LuaRocks: no records today; bare rock name. The PURL namespace (the user manifest the rock is
// registered under) is not part of it.
func (r *luaRocksResolver) Names(p grypePkg.Package) []string {
	return dedupeIgnoringCase(p.Name, purlBareName(p))
}
