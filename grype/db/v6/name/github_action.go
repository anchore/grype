package name

import (
	grypePkg "github.com/anchore/grype/grype/pkg"
)

// githubActionResolver searches GitHub Actions by their own name and their PURL's owner/repo[/path].
type githubActionResolver struct {
	identityNormalize
}

// Names returns p's own name, then the name p's PURL gives it.
// GitHub Actions advisories are keyed on "owner/repo", plus the path of an action
// within the repository ("super-linter/super-linter/slim"), which the PURL carries as its subpath.
func (r *githubActionResolver) Names(p grypePkg.Package) []string {
	return dedupeIgnoringCase(p.Name, purlWithSubpath(p))
}

// githubActionWorkflowResolver searches reusable GitHub workflows by their own name and their PURL's owner/repo/path.
type githubActionWorkflowResolver struct {
	identityNormalize
}

// Names returns p's own name, then the name p's PURL gives it.
// A reusable workflow is named like an action: "owner/repo" plus the workflow's path
// within the repository, which the PURL carries as its subpath.
func (r *githubActionWorkflowResolver) Names(p grypePkg.Package) []string {
	return dedupeIgnoringCase(p.Name, purlWithSubpath(p))
}
