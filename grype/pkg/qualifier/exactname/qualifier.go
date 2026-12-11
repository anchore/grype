// Package exactname provides a package qualifier for ecosystems whose package
// names are case-sensitive.
package exactname

import (
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/pkg/qualifier"
)

type exactName struct {
	name string
}

type marker interface {
	exactNameQualifier()
}

// New requires the searched package name to match name exactly.
func New(name string) qualifier.Qualifier {
	return exactName{name: name}
}

// Is reports whether q is an exact-name qualifier.
func Is(q qualifier.Qualifier) bool {
	_, ok := q.(marker)
	return ok
}

func (exactName) exactNameQualifier() {}

func (q exactName) Satisfied(p pkg.Package) (bool, error) {
	return p.Name == q.name, nil
}
