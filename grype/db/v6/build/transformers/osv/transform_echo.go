package osv

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/anchore/grype/grype/db/data"
	"github.com/anchore/grype/grype/db/internal/provider/unmarshal"
	"github.com/anchore/grype/grype/db/internal/provider/unmarshal/osvmodel"
	"github.com/anchore/grype/grype/db/provider"
	db "github.com/anchore/grype/grype/db/v6"
	"github.com/anchore/grype/grype/db/v6/build/transformers"
	"github.com/anchore/grype/grype/db/v6/build/transformers/internal"
	"github.com/anchore/grype/grype/db/v6/name"
	internalecho "github.com/anchore/grype/grype/internal/echo"
	grypePkg "github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/internal/log"
	"github.com/anchore/syft/syft/pkg"
)

// echoStrategy handles ECHO-* records from Echo's OSV feed for patched
// language packages (PyPI/npm/Maven/NuGet/Go) identified by "+echo.N" or
// "+echo.N.frntr.M". These records are *advisories* (NAK semantics): they
// describe the version range carrying Echo's fix so the upstream disclosure is
// suppressed on the patched build.
type echoStrategy struct{}

var numericVersionIdentifier = regexp.MustCompile(`[0-9]+`)

func (echoStrategy) Matches(id string) bool {
	return strings.HasPrefix(id, "ECHO-")
}

func (echoStrategy) Transform(vuln unmarshal.OSVVulnerability, state provider.State) ([]data.Entry, error) {
	severities, err := getSeverities(vuln)
	if err != nil {
		return nil, fmt.Errorf("unable to obtain severities: %w", err)
	}

	// Echo records may carry equivalent upstream IDs in `aliases` or `upstream`.
	// OSV `related` IDs are intentionally excluded: they can describe distinct
	// vulnerabilities and therefore must not let an Echo NAK suppress them.
	aliases := append([]string{}, vuln.Aliases...)
	aliases = append(aliases, vuln.Upstream...)
	aliases = dedupePreservingOrder(aliases)

	status := db.VulnerabilityActive
	var withdrawnDate *time.Time
	if !vuln.Withdrawn.IsZero() {
		status = db.VulnerabilityRejected
		withdrawnDate = &vuln.Withdrawn
	}

	in := []any{db.VulnerabilityHandle{
		Name:          vuln.ID,
		ProviderID:    state.Provider,
		Provider:      provider.Model(state),
		Status:        status,
		ModifiedDate:  &vuln.Modified,
		PublishedDate: &vuln.Published,
		WithdrawnDate: withdrawnDate,
		BlobValue: &db.VulnerabilityBlob{
			ID:          vuln.ID,
			Description: vuln.Details,
			References:  echoReferences(vuln),
			Aliases:     aliases,
			Severities:  severities,
		},
	}}
	if withdrawnDate != nil {
		return transformers.NewEntries(in...), nil
	}
	if !isEchoAdvisory(vuln) {
		// Treat an unmarked ECHO-* record as inert rather than guessing that its
		// affected ranges are safe. A malformed or drifted vulnerability record
		// must never suppress an upstream finding.
		log.WithFields("id", vuln.ID).
			Warn("echo record is missing the advisory marker; skipping unaffected packages")
		return transformers.NewEntries(in...), nil
	}

	for _, uph := range echoUnaffectedPackages(vuln, aliases) {
		in = append(in, uph)
	}
	return transformers.NewEntries(in...), nil
}

func isEchoAdvisory(vuln unmarshal.OSVVulnerability) bool {
	anchore, ok := vuln.DatabaseSpecific["anchore"].(map[string]any)
	if !ok {
		return false
	}
	recordType, ok := anchore["record_type"].(string)
	return ok && recordType == "advisory"
}

func echoReferences(vuln unmarshal.OSVVulnerability) []db.Reference {
	var refs []db.Reference
	for _, ref := range vuln.References {
		refID := ""
		if ref.Type == osvmodel.ReferenceAdvisory {
			refID = vuln.ID
		}
		refs = append(refs, db.Reference{
			ID:   refID,
			URL:  ref.URL,
			Tags: []string{string(ref.Type)},
		})
	}
	return refs
}

func dedupePreservingOrder(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		result = append(result, value)
	}
	return result
}

func echoUnaffectedPackages(vuln unmarshal.OSVVulnerability, aliases []string) []db.UnaffectedPackageHandle {
	if len(vuln.Affected) == 0 {
		return nil
	}
	var uphs []db.UnaffectedPackageHandle
	for _, group := range groupEchoAffectedPackages(vuln) {
		rangesByLine, ok := echoUnaffectedRangesByReleaseLine(group.affected, group.pkgType)
		if !ok {
			// An unbounded NAK with no fix would match every version, while
			// unsupported inclusive or open-ended boundaries could suppress
			// versions the feed still marks affected. Reject those shapes
			// instead of guessing.
			log.WithFields("id", vuln.ID, "ecosystem", group.affected.Package.Ecosystem, "package", group.affected.Package.Name).
				Warn("echo record uses an unsupported affected range; skipping package")
			continue
		}

		var qualifiers *db.PackageQualifiers
		if echoPackageNameIsCaseSensitive(group.pkgType) {
			exactName := group.pkg.Name
			qualifiers = &db.PackageQualifiers{ExactName: &exactName}
		}
		for _, line := range []echoReleaseLine{echoRegularLine, echoFrontierLine} {
			ranges := rangesByLine[line]
			if len(ranges) == 0 {
				continue
			}
			linePackage := *group.pkg
			if line == echoFrontierLine {
				linePackage.Ecosystem = internalecho.FrontierEcosystem(group.pkgType.String())
			}
			uphs = append(uphs, db.UnaffectedPackageHandle{
				Package: &linePackage,
				BlobValue: &db.PackageBlob{
					CVEs:       aliases,
					Qualifiers: qualifiers,
					Ranges:     ranges,
				},
			})
		}
	}
	sort.Sort(internal.ByUnaffectedPackage(uphs))
	return uphs
}

type echoAffectedPackageGroup struct {
	affected osvmodel.Affected
	pkg      *db.Package
	pkgType  pkg.Type
}

type echoReleaseLine uint8

const (
	echoRegularLine echoReleaseLine = iota
	echoFrontierLine
)

func groupEchoAffectedPackages(vuln unmarshal.OSVVulnerability) []echoAffectedPackageGroup {
	var groups []echoAffectedPackageGroup
	groupByKey := make(map[string]int)

	for _, affected := range vuln.Affected {
		ecosystem := affected.Package.Ecosystem
		pkgType := echoPackageType(affected.Package.Ecosystem)
		if pkgType == "" {
			// OS-level "Echo" entries (no language suffix) are owned by the
			// echo OS provider; any other ecosystem is upstream drift.
			log.WithFields("id", vuln.ID, "ecosystem", ecosystem, "package", affected.Package.Name).
				Trace("echo record uses a non-language ecosystem; skipping (handled by the echo OS provider, or add a case to echoPackageType)")
			continue
		}
		echoPkg := echoPackage(affected.Package, pkgType, echoRegularLine)
		if echoPkg == nil {
			log.WithFields("id", vuln.ID, "ecosystem", ecosystem, "package", affected.Package.Name).
				Warn("echo record uses an invalid package name; skipping package")
			continue
		}

		key := echoPackageKey(echoPkg, pkgType)
		if groupIndex, ok := groupByKey[key]; ok {
			groups[groupIndex].affected.Ranges = append(groups[groupIndex].affected.Ranges, affected.Ranges...)
			groups[groupIndex].affected.Versions = append(groups[groupIndex].affected.Versions, affected.Versions...)
			continue
		}
		groupByKey[key] = len(groups)
		groups = append(groups, echoAffectedPackageGroup{
			affected: affected,
			pkg:      echoPkg,
			pkgType:  pkgType,
		})
	}

	return groups
}

// splitEchoAffectedByReleaseLine separates regular Echo fixes from
// Frontier-only fixes. A single OSV range can contain several
// introduced/fixed windows, so each window is classified by its fixed
// boundary and copied into the appropriate private ecosystem.
func splitEchoAffectedByReleaseLine(affected osvmodel.Affected) (map[echoReleaseLine]osvmodel.Affected, bool) {
	if len(affected.Versions) != 0 || len(affected.Ranges) == 0 {
		return nil, false
	}

	byLine := map[echoReleaseLine][]osvmodel.Range{}
	for _, affectedRange := range affected.Ranges {
		if len(affectedRange.Events) == 0 || len(affectedRange.Events)%2 != 0 {
			return nil, false
		}
		for i := 0; i < len(affectedRange.Events); i += 2 {
			introduced := affectedRange.Events[i]
			fixed := affectedRange.Events[i+1]
			if introduced.Introduced == "" || introduced.Fixed != "" || introduced.LastAffected != "" || introduced.Limit != "" ||
				fixed.Fixed == "" || fixed.Introduced != "" || fixed.LastAffected != "" || fixed.Limit != "" {
				return nil, false
			}

			line := echoRegularLine
			if internalecho.IsFrontierBuild(fixed.Fixed) {
				line = echoFrontierLine
			}
			window := affectedRange
			window.Events = []osvmodel.Event{introduced, fixed}
			byLine[line] = append(byLine[line], window)
		}
	}

	lines := make(map[echoReleaseLine]osvmodel.Affected, len(byLine))
	for _, line := range []echoReleaseLine{echoRegularLine, echoFrontierLine} {
		ranges := byLine[line]
		if len(ranges) == 0 {
			continue
		}
		lineAffected := affected
		lineAffected.Ranges = ranges
		lines[line] = lineAffected
	}
	return lines, len(lines) > 0
}

func echoPackageKey(p *db.Package, pkgType pkg.Type) string {
	packageName := p.Name
	if !echoPackageNameIsCaseSensitive(pkgType) {
		packageName = strings.ToLower(packageName)
	}
	return strings.ToLower(p.Ecosystem) + "\x00" + packageName
}

func echoPackageNameIsCaseSensitive(pkgType pkg.Type) bool {
	// Maven coordinates and Go module paths are case-sensitive identities. Go
	// has had real case-distinct paths such as github.com/Sirupsen/logrus and
	// github.com/sirupsen/logrus, so a NAK for one must not suppress the other.
	return pkgType == pkg.JavaPkg || pkgType == pkg.GoModulePkg
}

func echoUnaffectedRangesByReleaseLine(
	affected osvmodel.Affected,
	pkgType pkg.Type,
) (map[echoReleaseLine][]db.Range, bool) {
	affectedByLine, ok := splitEchoAffectedByReleaseLine(affected)
	if !ok {
		return nil, false
	}

	rangesByLine := make(map[echoReleaseLine][]db.Range, 2)
	if regularAffected, exists := affectedByLine[echoRegularLine]; exists {
		regularRanges, ok := echoUnaffectedRanges(regularAffected, pkgType)
		if !ok {
			return nil, false
		}
		rangesByLine[echoRegularLine] = regularRanges
	}

	// Frontier gets a complete track, not an additional set of overrides.
	// Regular events affect both tracks; Frontier events can override the
	// Frontier state without leaking into regular Echo builds.
	frontierRanges, ok := echoFrontierUnaffectedRanges(affectedByLine, pkgType)
	if !ok {
		return nil, false
	}
	rangesByLine[echoFrontierLine] = frontierRanges
	return rangesByLine, true
}

func echoFrontierUnaffectedRanges(
	affectedByLine map[echoReleaseLine]osvmodel.Affected,
	pkgType pkg.Type,
) ([]db.Range, bool) {
	format, rangeType := echoVersionFormat(pkgType)
	fixAvailability := make(map[string]db.FixAvailability)
	var boundaries []echoTrackedRangeBoundary
	var initialRegular, initialFrontier int

	for _, line := range []echoReleaseLine{echoRegularLine, echoFrontierLine} {
		affected, exists := affectedByLine[line]
		if !exists {
			continue
		}
		lineBoundaries, initialAffected, availability, ok := echoBoundaries(affected.Ranges, pkgType)
		if !ok {
			return nil, false
		}
		for fixed, detail := range availability {
			fixAvailability[fixed] = detail
		}
		for _, boundary := range lineBoundaries {
			tracked := echoTrackedRangeBoundary{version: boundary.version}
			if line == echoRegularLine {
				tracked.regularStarts = boundary.starts
				tracked.regularEnds = boundary.ends
			} else {
				tracked.frontierStarts = boundary.starts
				tracked.frontierEnds = boundary.ends
			}
			boundaries = append(boundaries, tracked)
		}
		if line == echoRegularLine {
			initialRegular = initialAffected
		} else {
			initialFrontier = initialAffected
		}
	}

	if len(boundaries) == 0 || !sortEchoTrackedBoundaries(boundaries, format) {
		return nil, false
	}
	return echoFrontierComplementRanges(
		boundaries,
		initialRegular,
		initialFrontier,
		format,
		rangeType,
		fixAvailability,
	)
}

type echoTrackedRangeBoundary struct {
	version                      string
	regularStarts, regularEnds   int
	frontierStarts, frontierEnds int
}

func sortEchoTrackedBoundaries(boundaries []echoTrackedRangeBoundary, format version.Format) bool {
	valid := true
	sort.SliceStable(boundaries, func(i, j int) bool {
		comparison, err := version.New(boundaries[i].version, format).Compare(version.New(boundaries[j].version, format))
		if err != nil {
			valid = false
			return false
		}
		return comparison < 0
	})
	return valid
}

func echoFrontierComplementRanges(
	boundaries []echoTrackedRangeBoundary,
	initialRegular, initialFrontier int,
	format version.Format,
	rangeType string,
	fixAvailability map[string]db.FixAvailability,
) ([]db.Range, bool) {
	regularCount := initialRegular
	frontierCount := initialFrontier
	isAffected := regularCount > 0 || frontierCount > 0
	var ranges []db.Range
	var safeFrom string

	for i := 0; i < len(boundaries); {
		current := boundaries[i]
		j := i + 1
		for j < len(boundaries) && compareEchoVersions(current.version, boundaries[j].version, format) == 0 {
			current.regularStarts += boundaries[j].regularStarts
			current.regularEnds += boundaries[j].regularEnds
			current.frontierStarts += boundaries[j].frontierStarts
			current.frontierEnds += boundaries[j].frontierEnds
			j++
		}

		wasAffected := isAffected
		regularCount += current.regularStarts - current.regularEnds
		if regularCount < 0 {
			return nil, false
		}

		// A regular event applies to both release lines. Its fix therefore
		// makes Frontier safe even when the feed also carries a later
		// Frontier-specific fix; conversely, a new regular affected window
		// supersedes an earlier Frontier fix.
		switch {
		case current.regularStarts > 0:
			isAffected = regularCount > 0 || frontierCount > 0
		case current.regularEnds > 0 && regularCount == 0:
			isAffected = false
		}

		frontierCount += current.frontierStarts - current.frontierEnds
		if frontierCount < 0 {
			return nil, false
		}

		// Frontier events are more specific and therefore apply after regular
		// events at the same version. A Frontier fix can make the branch safe
		// while the corresponding regular Echo line remains affected.
		switch {
		case current.frontierStarts > 0:
			isAffected = frontierCount > 0
		case current.frontierEnds > 0 && frontierCount == 0:
			isAffected = false
		}

		if wasAffected && !isAffected {
			safeFrom = current.version
		} else if !wasAffected && isAffected && safeFrom != "" {
			ranges = append(ranges, echoSafeRange(safeFrom, current.version, rangeType, fixAvailability))
			safeFrom = ""
		}
		i = j
	}

	if regularCount != 0 || frontierCount != 0 || isAffected {
		return nil, false
	}
	if safeFrom != "" {
		ranges = append(ranges, echoSafeRange(safeFrom, "", rangeType, fixAvailability))
	}
	return ranges, len(ranges) > 0
}

func echoUnaffectedRanges(affected osvmodel.Affected, pkgType pkg.Type) ([]db.Range, bool) {
	if len(affected.Versions) != 0 {
		return nil, false
	}
	if len(affected.Ranges) == 0 {
		return nil, false
	}

	format, rangeType := echoVersionFormat(pkgType)
	boundaries, initialAffected, fixAvailability, ok := echoBoundaries(affected.Ranges, pkgType)
	if !ok {
		return nil, false
	}

	if len(boundaries) == 0 {
		return nil, false
	}
	if !sortEchoBoundaries(boundaries, format) {
		return nil, false
	}

	return echoComplementRanges(boundaries, initialAffected, format, rangeType, fixAvailability)
}

func echoBoundaries(
	ranges []osvmodel.Range,
	pkgType pkg.Type,
) ([]echoRangeBoundary, int, map[string]db.FixAvailability, bool) {
	var boundaries []echoRangeBoundary
	initialAffected := 0
	fixAvailability := make(map[string]db.FixAvailability)

	for _, affectedRange := range ranges {
		if affectedRange.Type != osvmodel.RangeEcosystem && affectedRange.Type != osvmodel.RangeSemVer {
			return nil, 0, nil, false
		}
		rangeBoundaries, rangeInitialAffected, ok := echoEventBoundaries(affectedRange.Events, pkgType)
		if !ok {
			return nil, 0, nil, false
		}
		boundaries = append(boundaries, rangeBoundaries...)
		initialAffected += rangeInitialAffected

		for fixed, availability := range extractFixAvailability(affectedRange) {
			fixAvailability[fixed] = availability
		}
	}

	return boundaries, initialAffected, fixAvailability, true
}

func echoEventBoundaries(events []osvmodel.Event, pkgType pkg.Type) ([]echoRangeBoundary, int, bool) {
	var boundaries []echoRangeBoundary
	initialAffected := 0
	open := false

	for _, event := range events {
		switch {
		case event.Introduced != "" && event.Fixed == "" && event.LastAffected == "" && event.Limit == "":
			if open {
				return nil, 0, false
			}
			open = true
			if event.Introduced == "0" {
				initialAffected++
				continue
			}
			if !validEchoRangeVersion(event.Introduced, pkgType) {
				return nil, 0, false
			}
			boundaries = append(boundaries, echoRangeBoundary{version: event.Introduced, starts: 1})
		case event.Fixed != "" && event.Introduced == "" && event.LastAffected == "" && event.Limit == "":
			if !open || !validEchoRangeVersion(event.Fixed, pkgType) {
				return nil, 0, false
			}
			open = false
			boundaries = append(boundaries, echoRangeBoundary{version: event.Fixed, ends: 1})
		default:
			// Explicit limits and last_affected events need inclusive-boundary
			// handling that this advisory representation does not provide.
			return nil, 0, false
		}
	}

	// A trailing introduced event has no known safe version.
	return boundaries, initialAffected, !open
}

func echoComplementRanges(
	boundaries []echoRangeBoundary,
	initialAffected int,
	format version.Format,
	rangeType string,
	fixAvailability map[string]db.FixAvailability,
) ([]db.Range, bool) {
	affectedCount := initialAffected
	var ranges []db.Range
	var safeFrom string
	for i := 0; i < len(boundaries); {
		current := boundaries[i]
		j := i + 1
		for j < len(boundaries) && compareEchoVersions(current.version, boundaries[j].version, format) == 0 {
			current.starts += boundaries[j].starts
			current.ends += boundaries[j].ends
			j++
		}

		wasAffected := affectedCount > 0
		affectedCount += current.starts - current.ends
		if affectedCount < 0 {
			return nil, false
		}
		isAffected := affectedCount > 0

		if wasAffected && !isAffected {
			safeFrom = current.version
		} else if !wasAffected && isAffected && safeFrom != "" {
			ranges = append(ranges, echoSafeRange(safeFrom, current.version, rangeType, fixAvailability))
			safeFrom = ""
		}
		i = j
	}
	if affectedCount != 0 {
		return nil, false
	}
	if safeFrom != "" {
		ranges = append(ranges, echoSafeRange(safeFrom, "", rangeType, fixAvailability))
	}
	return ranges, len(ranges) > 0
}

type echoRangeBoundary struct {
	version      string
	starts, ends int
}

func echoVersionFormat(pkgType pkg.Type) (version.Format, string) {
	// Build/local metadata ordering is ecosystem-specific. Python and Maven
	// retain their native comparators; semver-shaped npm, NuGet, and Go builds
	// use EchoFormat's node-semver build ordering.
	switch pkgType {
	case pkg.PythonPkg:
		return version.PythonFormat, pythonRangeType
	case pkg.JavaPkg:
		return version.MavenFormat, mavenRangeType
	default:
		return version.EchoFormat, "echo"
	}
}

func sortEchoBoundaries(boundaries []echoRangeBoundary, format version.Format) bool {
	valid := true
	sort.SliceStable(boundaries, func(i, j int) bool {
		comparison, err := version.New(boundaries[i].version, format).Compare(version.New(boundaries[j].version, format))
		if err != nil {
			valid = false
			return false
		}
		return comparison < 0
	})
	return valid
}

func compareEchoVersions(left, right string, format version.Format) int {
	comparison, err := version.New(left, format).Compare(version.New(right, format))
	if err != nil {
		return 0
	}
	return comparison
}

func echoSafeRange(from, to, rangeType string, fixAvailability map[string]db.FixAvailability) db.Range {
	constraint := ">= " + from
	if to != "" {
		constraint += ", < " + to
	}
	var detail *db.FixDetail
	if availability, ok := fixAvailability[from]; ok {
		detail = &db.FixDetail{Available: &availability}
	}
	return db.Range{
		Fix: normalizeFix(from, detail),
		Version: db.Version{
			Type:       rangeType,
			Constraint: normalizeConstraint(constraint, rangeType),
		},
	}
}

func validEchoRangeVersion(raw string, pkgType pkg.Type) bool {
	if strings.TrimSpace(raw) != raw ||
		strings.ContainsAny(raw, " \t\r\n<>=|,&()") {
		return false
	}
	// Any boundary that mentions Echo must use one of the exact reserved build
	// forms. Otherwise a typo such as "+echo1" could be parsed like the
	// upstream release and create an unsafe unaffected range.
	if strings.Contains(strings.ToLower(raw), "echo") && !internalecho.IsBuild(raw) {
		return false
	}
	if pkgType == pkg.JavaPkg {
		// go-mvn-version parses numeric identifiers with strconv.Atoi and
		// ignores its error, leaving an overflowing value clamped to the
		// platform integer limit. Reject such advisory boundaries so an invalid
		// comparison can only leave a false positive, never hide a real finding.
		for _, number := range numericVersionIdentifier.FindAllString(raw, -1) {
			if _, err := strconv.Atoi(number); err != nil {
				return false
			}
		}
	}

	format := grypePkg.VersionFormat(grypePkg.Package{Version: raw, Type: pkgType})
	if pkgType == pkg.NpmPkg || pkgType == pkg.DotnetPkg || pkgType == pkg.GoModulePkg {
		format = version.EchoFormat
	}
	return version.New(raw, format).Validate() == nil
}

// echoPackageType resolves the grype package type from the OSV ecosystem
// string. Every Echo language ecosystem is prefixed "Echo:":
//
//	"Echo:PyPI", "Echo:npm", "Echo:Maven", "Echo:NuGet", "Echo:Go"
//
// OS-level "Echo" entries (no language suffix) and any unrecognized ecosystem
// return "" and are skipped by the caller. The suffix match is
// case-insensitive, accepting canonical "PyPI" and legacy "PyPi".
func echoPackageType(ecosystem string) pkg.Type {
	rest, ok := strings.CutPrefix(ecosystem, "Echo:")
	if !ok || rest == "" {
		return ""
	}
	switch strings.ToLower(rest) {
	case "pypi", pythonRangeType, "pip":
		return pkg.PythonPkg
	case "npm":
		return pkg.NpmPkg
	case mavenRangeType, "java":
		return pkg.JavaPkg
	case "nuget", "dotnet":
		return pkg.DotnetPkg
	case "go", "golang":
		return pkg.GoModulePkg
	}
	return ""
}

// echoPackage builds a package in the private regular-Echo or Frontier
// ecosystem searched by the corresponding SearchRule. The upstream name is
// normalized per package type (e.g. PEP 503 for PythonPkg). Invalid names,
// including Maven names without the required group:artifact shape, return nil.
func echoPackage(p osvmodel.Package, pkgType pkg.Type, line echoReleaseLine) *db.Package {
	if p.Name == "" {
		return nil
	}
	if pkgType == pkg.JavaPkg {
		group, artifact, ok := strings.Cut(p.Name, ":")
		if !ok || group == "" || artifact == "" || strings.Contains(artifact, ":") {
			return nil
		}
	}

	normalized := name.Normalize(p.Name, pkgType)
	ecosystem := internalecho.Ecosystem(pkgType.String())
	if line == echoFrontierLine {
		ecosystem = internalecho.FrontierEcosystem(pkgType.String())
	}
	return &db.Package{
		Ecosystem: ecosystem,
		Name:      normalized,
	}
}
