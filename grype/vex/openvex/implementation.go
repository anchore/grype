package openvex

import (
	"errors"
	"fmt"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	openvex "github.com/openvex/go-vex/pkg/vex"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	vexStatus "github.com/anchore/grype/grype/vex/status"
	"github.com/anchore/packageurl-go"
	"github.com/anchore/syft/syft/source"
)

type Processor struct{}

func New() *Processor {
	return &Processor{}
}

// Match captures the criteria that caused a vulnerability to match
type Match struct {
	Statement openvex.Statement
}

// SearchedBy captures the parameters used to search through the VEX data
type SearchedBy struct {
	Vulnerability string
	Product       string
	Subcomponents []string
}

// IsOpenVex checks if the provided document is a VEX document
func IsOpenVex(document string) bool {
	if _, err := openvex.Load(document); err == nil {
		return true
	}
	return false
}

// ReadVexDocuments reads and merges VEX documents
func (ovm *Processor) ReadVexDocuments(docs []string) (any, error) {
	// Combine all VEX documents into a single VEX document
	vexdata, err := openvex.MergeFiles(docs)
	if err != nil {
		return nil, fmt.Errorf("merging vex documents: %w", err)
	}

	return vexdata, nil
}

// productIdentifiersFromContext reads the package context and returns software
// identifiers identifying the scanned image.
func productIdentifiersFromContext(pkgContext *pkg.Context) []string {
	switch v := pkgContext.Source.Metadata.(type) {
	case source.ImageMetadata:
		tagIdentifiers := identifiersFromTags(v.Tags, pkgContext.Source.Name)
		digestIdentifiers := identifiersFromDigests(v.RepoDigests)
		identifiers := slices.Concat(tagIdentifiers, digestIdentifiers)
		return identifiers
	default:
		if pkgContext.Source.Name != "" && pkgContext.Source.Version != "" {
			return []string{"pkg:generic/" + strings.ToLower(pkgContext.Source.Name) + "@" + pkgContext.Source.Version}
		}
		// return an empty list so matching can be attempted using the
		// package's own identifiers as the product
		return []string{}
	}
}

const canonicalDockerHubRegistry = "index.docker.io"

func canonicalDockerHubHost(host string) string {
	switch strings.ToLower(host) {
	case "docker.io", canonicalDockerHubRegistry, "registry-1.docker.io":
		return canonicalDockerHubRegistry
	default:
		return host
	}
}

// tagSuffix extracts the tag component from a tag-qualified image reference
// (e.g. "10.2" from "registry.access.redhat.com/ubi10/podman:10.2"). A digest
// is not a tag, though a reference may carry both.
func tagSuffix(ref string) (tag string, ok bool) {
	if at := strings.Index(ref, "@"); at != -1 {
		ref = ref[:at]
	}

	idx := strings.LastIndex(ref, ":")
	if idx == -1 {
		return "", false
	}

	// a colon in a path segment belongs to a registry host:port, not to a tag
	tag = ref[idx+1:]
	if tag == "" || strings.Contains(tag, "/") {
		return "", false
	}

	return tag, true
}

// ociRepositoryIdentity returns the oci purl name (the last path segment of
// repo) and every repository_url qualifier value that names repo. go-vex
// compares qualifiers byte-for-byte and only requires the ones the document
// names, so a spelling we omit can lose a match while an extra one costs
// nothing; docker hub in particular is spelled both docker.io (as in the
// purl-spec oci examples) and index.docker.io.
func ociRepositoryIdentity(repo name.Repository) (baseName string, repoURLs []string) {
	// RepositoryStr already supplies the implicit "library/" namespace for
	// docker hub, and RegistryStr already resolves an empty or "docker.io"
	// registry to index.docker.io.
	repoPath := repo.RepositoryStr()
	baseName = path.Base(repoPath)

	host := canonicalDockerHubHost(repo.RegistryStr())
	if host != canonicalDockerHubRegistry {
		return baseName, []string{host + "/" + repoPath}
	}

	// go-containerregistry only supplies the implicit namespace when the
	// registry is spelled index.docker.io, so apply it for the other spellings
	// of docker hub as well.
	shortPath := repoPath
	if !strings.Contains(repoPath, "/") {
		repoPath = "library/" + repoPath
	} else {
		shortPath = strings.TrimPrefix(repoPath, "library/")
	}

	repoURLs = []string{
		canonicalDockerHubRegistry + "/" + repoPath,
		"docker.io/" + repoPath,
	}
	if shortPath != repoPath {
		repoURLs = append(repoURLs, "docker.io/"+shortPath)
	}

	return baseName, repoURLs
}

// repositoryQualifierSets returns one qualifier set per way the product can be
// spelled: first without a repository_url at all, then one per known spelling.
func repositoryQualifierSets(repoURLs []string) []map[string]string {
	sets := []map[string]string{{}}
	for _, u := range repoURLs {
		sets = append(sets, map[string]string{"repository_url": u})
	}
	return sets
}

// repositoryOf resolves the repository named by an image reference, falling
// back to the source name for references that don't parse.
func repositoryOf(ref, fallback string) (name.Repository, error) {
	if parsed, err := name.ParseReference(ref); err == nil {
		return parsed.Context(), nil
	}
	return name.NewRepository(fallback)
}

func identifiersFromTags(tags []string, repoName string) []string {
	identifiers := []string{}

	for _, tag := range tags {
		identifiers = append(identifiers, tag)

		tagValue, ok := tagSuffix(tag)
		if !ok {
			continue
		}

		// a tag is itself a full image reference, and the daemon's tag list can
		// span registries for a single local image, so the identity comes from
		// the tag rather than from the source name.
		baseName := path.Base(strings.TrimSuffix(tag, ":"+tagValue))
		var repoURLs []string

		if repo, err := repositoryOf(tag, repoName); err == nil {
			baseName, repoURLs = ociRepositoryIdentity(repo)
		}

		for _, qMap := range repositoryQualifierSets(repoURLs) {
			qMap["tag"] = tagValue
			identifiers = append(identifiers, packageurl.NewPackageURL(
				"oci", "", baseName, "", packageurl.QualifiersFromMap(qMap), "",
			).String())
		}
	}

	return identifiers
}

func identifiersFromDigests(digests []string) []string {
	identifiers := []string{}

	for _, d := range digests {
		// The first identifier is the original image reference:
		identifiers = append(identifiers, d)

		// Not an image reference, skip
		ref, err := name.ParseReference(d)
		if err != nil {
			continue
		}

		shaString := ref.Identifier()

		// If not a digest, we can't form a purl, so skip it
		if !strings.HasPrefix(shaString, "sha256:") {
			continue
		}

		// repository_url is the full registry+repository path, including the
		// trailing image name, matching the purl-spec oci examples (e.g.
		// repository_url=docker.io/library/debian).
		imgName, repoURLs := ociRepositoryIdentity(ref.Context())

		for _, qMap := range repositoryQualifierSets(repoURLs) {
			identifiers = append(identifiers, packageurl.NewPackageURL(
				"oci", "", imgName, shaString, packageurl.QualifiersFromMap(qMap), "",
			).String())
		}

		// Add a hash to the identifier list in case people want to vex
		// using the value of the image digest
		identifiers = append(identifiers, strings.TrimPrefix(shaString, "sha256:"))
	}
	return identifiers
}

// subcomponentIdentifiersFromMatch returns the list of identifiers from the
// package where grype did the match.
func subcomponentIdentifiersFromMatch(m *match.Match) []string {
	ret := []string{}
	if m.Package.PURL != "" {
		ret = append(ret, m.Package.PURL)
	}

	// TODO(puerco):Implement CPE matching in openvex/go-vex
	/*
		for _, c := range m.Package.CPEs {
			ret = append(ret, c.String())
		}
	*/
	return ret
}

// statementTime returns the effective timestamp of a statement: its own
// timestamp, or the document timestamp when the statement does not carry
// one. This mirrors how go-vex orders statements.
func statementTime(doc *openvex.VEX, stmt *openvex.Statement) time.Time {
	if stmt.Timestamp != nil && !stmt.Timestamp.IsZero() {
		return *stmt.Timestamp
	}
	if doc.Timestamp != nil {
		return *doc.Timestamp
	}
	return time.Time{}
}

// latestStatement returns the newest statement in stmts, or nil when stmts
// is empty. go-vex sorts matches by vulnerability name before timestamp,
// so when statements are filed under different names or aliases neither the
// first nor the last match is reliably the newest one; compare the
// effective timestamps instead. OpenVEX statements form a sequence where
// each overrides the previous ones, so the latest statement decides.
func latestStatement(doc *openvex.VEX, stmts []openvex.Statement) *openvex.Statement {
	var latest *openvex.Statement
	var latestTime time.Time
	for i := range stmts {
		if t := statementTime(doc, &stmts[i]); latest == nil || t.After(latestTime) {
			latest = &stmts[i]
			latestTime = t
		}
	}
	return latest
}

// findMatchingStatement searches a VEX document for a statement matching the
// given vulnerability. It performs a two-pass search:
//  1. Try SBOM/context product identifiers (handles image-as-product cases)
//  2. Try the match's own package identifiers as the product (handles
//     package-as-product cases, where the VEX product is a package PURL)
//
// Within each pass the newest matching statement wins, across all of the
// identifiers tried in that pass; ties keep the identifier that comes first
// in the existing search order.
func findMatchingStatement(doc *openvex.VEX, vulnID string, products []string, subcmp []string) (stmt *openvex.Statement, product string, subcomponents []string) {
	var best *openvex.Statement
	var bestProduct string
	for _, product := range products {
		candidate := latestStatement(doc, doc.Matches(vulnID, product, subcmp))
		if candidate != nil && (best == nil || statementTime(doc, candidate).After(statementTime(doc, best))) {
			best = candidate
			bestProduct = product
		}
	}
	if best != nil {
		return best, bestProduct, subcmp
	}

	for _, pkgID := range subcmp {
		candidate := latestStatement(doc, doc.Matches(vulnID, pkgID, nil))
		if candidate != nil && (best == nil || statementTime(doc, candidate).After(statementTime(doc, best))) {
			best = candidate
			bestProduct = pkgID
		}
	}
	if best != nil {
		return best, bestProduct, nil
	}

	return nil, "", nil
}

// FilterMatches takes a set of scanning results and moves any results marked in
// the VEX data as fixed or not_affected to the ignored list.
func (ovm *Processor) FilterMatches(
	docRaw any, ignoreRules []match.IgnoreRule, pkgContext *pkg.Context, matches *match.Matches, ignoredMatches []match.IgnoredMatch,
) (*match.Matches, []match.IgnoredMatch, error) {
	doc, ok := docRaw.(*openvex.VEX)
	if !ok {
		return nil, nil, errors.New("unable to cast vex document as openvex")
	}

	remainingMatches := match.NewMatches()

	products := productIdentifiersFromContext(pkgContext)

	// TODO(alex): should we apply the vex ignore rules to the already ignored matches?
	// that way the end user sees all of the reasons a match was ignored in case multiple apply

	// Now, let's go through grype's matches
	sorted := matches.Sorted()
	for i := range sorted {
		subcmp := subcomponentIdentifiersFromMatch(&sorted[i])
		statement, _, _ := findMatchingStatement(doc, sorted[i].Vulnerability.ID, products, subcmp)

		// No data about this match's component. Next.
		if statement == nil {
			remainingMatches.Add(sorted[i])
			continue
		}

		rule := matchingRule(ignoreRules, sorted[i], statement, vexStatus.IgnoreList())
		if rule == nil {
			remainingMatches.Add(sorted[i])
			continue
		}

		// Filtering only applies to not_affected and fixed statuses
		if statement.Status != openvex.StatusNotAffected && statement.Status != openvex.StatusFixed {
			remainingMatches.Add(sorted[i])
			continue
		}

		ignoredMatches = append(ignoredMatches, match.IgnoredMatch{
			Match:              sorted[i],
			AppliedIgnoreRules: []match.IgnoreRule{*rule},
		})
	}
	return &remainingMatches, ignoredMatches, nil
}

// matchingRule cycles through a set of ignore rules and returns the first
// one that matches the statement and the match. Returns nil if none match.
func matchingRule(ignoreRules []match.IgnoreRule, m match.Match, statement *openvex.Statement, allowedStatuses []vexStatus.Status) *match.IgnoreRule {
	// By default, if there are no ignore rules (which means the user didn't provide
	// any custom VEX rule), a matching rule should be returned if the statement
	// status is one of the allowed statuses.
	if len(ignoreRules) == 0 && slices.Contains(allowedStatuses, vexStatus.Status(statement.Status)) {
		return &match.IgnoreRule{
			Namespace:        "vex",
			Vulnerability:    statement.Vulnerability.ID,
			VexJustification: string(statement.Justification),
			VexStatus:        string(statement.Status),
		}
	}

	for _, rule := range ignoreRules {
		// If the rule has more conditions than just the VEX statement, check if
		// it applies to the current match.
		if rule.HasConditions() {
			r := rule
			r.VexStatus = ""
			if len(r.IgnoreMatch(m)) == 0 {
				continue
			}
		}

		// If the status in the statement is not the same in the rule
		// and the vex statement, it does not apply
		if string(statement.Status) != rule.VexStatus {
			continue
		}

		// If the rule has a statement other than the allowed ones, skip:
		if rule.VexStatus != "" && !slices.Contains(allowedStatuses, vexStatus.Status(rule.VexStatus)) {
			continue
		}

		// If the rule applies to a VEX justification it needs to match the
		// statement, note that justifications only apply to not_affected:
		if statement.Status == openvex.StatusNotAffected && rule.VexJustification != "" &&
			rule.VexJustification != string(statement.Justification) {
			continue
		}

		// If the vulnerability is blank in the rule it means we will honor
		// any status with any vulnerability.
		if rule.Vulnerability == "" {
			return &rule
		}

		// If the vulnerability is set, the rule applies if it is the same
		// in the statement and the rule.
		if statement.Vulnerability.Matches(rule.Vulnerability) {
			return &rule
		}
	}
	return nil
}

// AugmentMatches adds results to the match.Matches array when matching data
// about an affected VEX product is found on loaded VEX documents. Matches
// are moved from the ignore list or synthesized when no previous data is found.
func (ovm *Processor) AugmentMatches(
	docRaw any, ignoreRules []match.IgnoreRule, pkgContext *pkg.Context, remainingMatches *match.Matches, ignoredMatches []match.IgnoredMatch,
) (*match.Matches, []match.IgnoredMatch, error) {
	doc, ok := docRaw.(*openvex.VEX)
	if !ok {
		return nil, nil, errors.New("unable to cast vex document as openvex")
	}

	additionalIgnoredMatches := []match.IgnoredMatch{}

	products := productIdentifiersFromContext(pkgContext)

	// Now, let's go through grype's matches
	for i := range ignoredMatches {
		subcmp := subcomponentIdentifiersFromMatch(&ignoredMatches[i].Match)

		statement, matchedProduct, matchedSubcmp := findMatchingStatement(doc, ignoredMatches[i].Vulnerability.ID, products, subcmp)

		// Only augment for affected or under_investigation statuses
		if statement == nil || (statement.Status != openvex.StatusAffected && statement.Status != openvex.StatusUnderInvestigation) {
			additionalIgnoredMatches = append(additionalIgnoredMatches, ignoredMatches[i])
			continue
		}

		// Only match if rules to augment are configured
		rule := matchingRule(ignoreRules, ignoredMatches[i].Match, statement, vexStatus.AugmentList())
		if rule == nil {
			additionalIgnoredMatches = append(additionalIgnoredMatches, ignoredMatches[i])
			continue
		}

		newMatch := ignoredMatches[i].Match
		newMatch.Details = append(newMatch.Details, match.Detail{
			Type: match.ExactDirectMatch,
			SearchedBy: &SearchedBy{
				Vulnerability: ignoredMatches[i].Vulnerability.ID,
				Product:       matchedProduct,
				Subcomponents: matchedSubcmp,
			},
			Found: Match{
				Statement: *statement,
			},
			Matcher: match.OpenVexMatcher,
		})

		remainingMatches.Add(newMatch)
	}

	return remainingMatches, additionalIgnoredMatches, nil
}
