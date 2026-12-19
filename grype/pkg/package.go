package pkg

import (
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/bmatcuk/doublestar/v4"

	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/internal/log"
	"github.com/anchore/grype/internal/stringutil"
	"github.com/anchore/packageurl-go"
	"github.com/anchore/syft/syft/artifact"
	"github.com/anchore/syft/syft/cpe"
	"github.com/anchore/syft/syft/file"
	syftPkg "github.com/anchore/syft/syft/pkg"
	cpes "github.com/anchore/syft/syft/pkg/cataloger/common/cpe"
)

// the source-rpm field has something akin to "util-linux-ng-2.17.2-12.28.el6_9.2.src.rpm"
// in which case the pattern will extract out the following values for the named capture groups:
//
//	name = "util-linux-ng"
//	version = "2.17.2" (or, if there's an epoch, we'd expect a value like "4:2.17.2")
//	release = "12.28.el6_9.2"
//	arch = "src"
var rpmPackageNamePattern = regexp.MustCompile(`^(?P<name>.*)-(?P<version>.*)-(?P<release>.*)\.(?P<arch>[a-zA-Z][^.]+)(\.rpm)$`)

// ID represents a unique value for each package added to a package collection.
type ID string

// Package represents an application or library that has been bundled into a distributable format.
type Package struct {
	ID        ID
	Name      string           // the package name
	Version   string           // the version of the package
	Locations file.LocationSet // the locations that lead to the discovery of this package (note: this is not necessarily the locations that make up this package)
	Language  syftPkg.Language // the language ecosystem this package belongs to (e.g. JavaScript, Python, etc)
	Distro    *distro.Distro   // a specific distro this package originated from
	Licenses  []string
	Type      syftPkg.Type // the package type (e.g. Npm, Yarn, Python, Rpm, Deb, etc)
	Arch      string       // the package architecture as spelled by its ecosystem (e.g. "x86_64", "amd64", "noarch", "src"), "" when unknown
	CPEs      []cpe.CPE    // all possible Common Platform Enumerators
	PURL      string       // the Package URL (see https://github.com/package-url/purl-spec)
	Upstreams []UpstreamPackage
	Metadata  any // This is NOT 1-for-1 the syft metadata! Only the select data needed for vulnerability matching

	// Annotations carries provider-supplied per-package metadata; values are slices to
	// retain multiple sources when the same package is contributed by more than one origin.
	Annotations map[string][]string

	// Related packages may be used for scanning
	RelatedPackages map[artifact.RelationshipType][]*Package
}

type Enhancer func(out *Package, purl packageurl.PackageURL, pkg syftPkg.Package)

func New(p syftPkg.Package, enhancers ...Enhancer) Package {
	metadata, upstreams := dataFromPkg(p)

	licenseObjs := p.Licenses.ToSlice()
	// note: this is used for presentation downstream and is a collection, thus should always be allocated
	licenses := make([]string, 0, len(licenseObjs))
	for _, l := range licenseObjs {
		licenses = append(licenses, l.Value)
	}
	if licenses == nil {
		licenses = []string{}
	}

	out := Package{
		ID:        grypeID(p),
		Name:      p.Name,
		Version:   p.Version,
		Locations: p.Locations,
		Licenses:  licenses,
		Language:  p.Language,
		Type:      p.Type,
		Arch:      archFromPkg(p),
		CPEs:      p.CPEs,
		PURL:      p.PURL,
		Upstreams: upstreams,
		Metadata:  metadata,
	}

	if len(enhancers) > 0 {
		purl, err := packageurl.FromString(p.PURL)
		if err != nil {
			log.WithFields("purl", purl, "error", err).Debug("unable to parse PURL")
		}
		for _, e := range enhancers {
			e(&out, purl, p)
		}
	}

	return out
}

func FromCollection(catalog *syftPkg.Collection, relationships []artifact.Relationship, config SynthesisConfig, enhancers ...Enhancer) []*Package {
	return FromPackages(catalog.Sorted(), relationships, config, enhancers...)
}

// FromPackages creates grype packages from syft packages, including relevant relationship mappings
//
//nolint:gocognit,funlen
func FromPackages(syftPkgs []syftPkg.Package, relationships []artifact.Relationship, config SynthesisConfig, enhancers ...Enhancer) []*Package {
	pkgs := make([]*Package, 0, len(syftPkgs))

	// if the user provided a distro explicitly, then use that over any distro that may be inferred from a package url
	enhancers = append([]Enhancer{applyDistroOverride(config.Distro.Override)}, enhancers...)

	pkgByID := make(map[ID]*Package)

	for _, p := range syftPkgs {
		if len(p.CPEs) == 0 {
			// for SPDX (or any format, really) we may have no CPEs
			if config.GenerateMissingCPEs {
				p.CPEs = cpes.Generate(p)
			} else {
				log.Debugf("no CPEs for package: %s", p)
			}
		}

		grypePkg := New(p, enhancers...)

		pkgByID[grypePkg.ID] = &grypePkg
		pkgs = append(pkgs, &grypePkg)
	}

	hasOverlapRelationships := false
	for _, r := range relationships {
		if !retainRelationshipType(r.Type) {
			continue
		}
		fromPkg, fromOK := pkgByID[grypeID(r.From)]
		toPkg, toOK := pkgByID[grypeID(r.To)]
		if !fromOK || !toOK {
			continue
		}

		if invertRelationship(r.Type) {
			fromPkg, toPkg = toPkg, fromPkg
		}

		if fromPkg.RelatedPackages == nil {
			fromPkg.RelatedPackages = map[artifact.RelationshipType][]*Package{}
		}

		// not all SBOMs include this relationship, we want to recreate this if it's missing
		if r.Type == artifact.OwnershipByFileOverlapRelationship {
			hasOverlapRelationships = true
			// overlap suppression applies only to non-OS packages; an OS package's findings come from its own distro record
			if isOSPackage(fromPkg) {
				continue
			}
		}
		fromPkg.RelatedPackages[r.Type] = append(fromPkg.RelatedPackages[r.Type], toPkg)
	}

	// recreate overlap-by-file-ownership based on owned files for SBOMs without these relationships
	if !hasOverlapRelationships {
		recreateOwnershipByFileOverlap(syftPkgs, pkgs)
	}

	return pkgs
}

// AddAnnotation appends value under key, keeping the slice sorted and de-duplicated.
func (p *Package) AddAnnotation(key, value string) {
	if p.Annotations == nil {
		p.Annotations = map[string][]string{}
	}
	existing := p.Annotations[key]
	if slices.Contains(existing, value) {
		return
	}
	existing = append(existing, value)
	sort.Strings(existing)
	p.Annotations[key] = existing
}

func (p Package) String() string {
	var d string
	if p.Distro != nil {
		d = fmt.Sprintf(", distro=%s", p.Distro.String())
	}
	var u string
	if len(p.Upstreams) > 0 {
		u = fmt.Sprintf(", upstreams=%d", len(p.Upstreams))
	}
	return fmt.Sprintf("Pkg(type=%s, name=%s, version=%s%s%s)", p.Type, p.Name, p.Version, u, d)
}

func removePackagesByOverlap(pkgs []*Package) []*Package {
	return slices.DeleteFunc(pkgs, func(p *Package) bool {
		if p.RelatedPackages == nil {
			return false // don't delete
		}
		overlapping := p.RelatedPackages[artifact.OwnershipByFileOverlapRelationship]
		if len(overlapping) == 0 {
			return false
		}
		for _, from := range overlapping {
			if excludePackage(p, from) {
				return true
			}
		}
		return false
	})
}

func excludePackage(p *Package, parent *Package) bool {
	if p == nil || parent == nil || parent.Distro == nil {
		return false
	}

	// NOTE: we are not checking the name because we have mismatches like:
	// python      3.9.2      binary
	// python3.9   3.9.2-1    deb

	comprehensiveDistroOwner := distroFeedIsComprehensive(parent.Distro) && isOSPackage(parent)

	// The Go standard library carries the toolchain's own version string
	// ("go1.22.5") rather than the distro package's ("1.22.5-1.azl3"), so the
	// version-similarity check below never recognizes the duplicate it is. The
	// distro's Go package is the authoritative representation of that standard
	// library and a comprehensive feed tracks it, so the module can go.
	//
	// The exclusion stops at the toolchain on purpose. Extending it to a
	// package's own main module - the containerd package owning
	// github.com/containerd/containerd - cannot be told apart from a
	// third-party package owning its own module, such as a vault package
	// owning github.com/hashicorp/vault, whose vulnerabilities the distro feed
	// does not track. Separating the two needs package-origin provenance,
	// which is not available here yet.
	if comprehensiveDistroOwner && p.Type == syftPkg.GoModulePkg && isDistroToolchainStdlib(p.Name, parent.Name) {
		return true
	}

	// If the version is not approximately the same, keep both
	if !strings.HasPrefix(parent.Version, p.Version) && !strings.HasPrefix(p.Version, parent.Version) {
		return false
	}

	// If the parent is an OS package and the child is not, exclude the child
	// for distros that have a comprehensive feed. That is, distros that list
	// vulnerabilities that aren't fixed. Otherwise, the child package might
	// be needed for matching.
	if comprehensiveDistroOwner && !isOSPackage(p) {
		return true
	}

	// filter out binary packages, even for non-comprehensive distros
	if p.Type != syftPkg.BinaryPkg {
		return false
	}

	return true
}

// distroFeedIsComprehensive returns true if the distro feed
// is comprehensive enough that we can drop packages owned by distro packages
// before matching.
func distroFeedIsComprehensive(dst *distro.Distro) bool {
	// TODO: this mechanism should be re-examined once https://github.com/anchore/grype/issues/1426
	// is addressed
	if dst == nil {
		return false
	}
	if dst.Type == distro.AmazonLinux {
		// AmazonLinux shows "like rhel" but is not an rhel clone
		// and does not have an exhaustive vulnerability feed.
		return false
	}
	if dst.Type == distro.DHI {
		// DHI shows "like debian" or "like alpine" for its package manager lineage, and its records
		// come from the DHI feed alone, never from the Debian feed that makes Debian comprehensive.
		return false
	}
	for _, d := range comprehensiveDistros {
		if strings.EqualFold(string(d), dst.Name()) {
			return true
		}
		for _, n := range dst.IDLike {
			if strings.EqualFold(string(d), n) {
				return true
			}
		}
	}
	return false
}

// computed by:
// sqlite3 vulnerability.db 'select distinct namespace from vulnerability where fix_state in ("wont-fix", "not-fixed") order by namespace;' | cut -d ':' -f 1 | sort | uniq
// then removing 'github'
var comprehensiveDistros = []distro.Type{
	distro.ArchLinux,
	distro.Azure,
	distro.Debian,
	distro.Mariner,
	distro.RedHat,
	distro.SLES,
	distro.Ubuntu,
}

// isDistroToolchainStdlib indicates whether a Go module found within an OS
// package's files is the standard library shipped by that distro's own Go
// toolchain package, which is the one case where the distro package is
// unambiguously the authoritative representation of the module.
func isDistroToolchainStdlib(modulePath, packageName string) bool {
	if modulePath != "stdlib" {
		return false
	}

	return strings.EqualFold(packageName, "go") || strings.EqualFold(packageName, "golang")
}

// altRpmDBGlob matches RPM DB locations introduced in Fedora 36+.
// Kept aligned with Syft's internal/relationship/by_file_ownership.go.
const altRpmDBGlob = "**/rpm/{Packages,Packages.db,rpmdb.sqlite}"

// globsForbiddenFromBeingOwned lists paths that must not establish file-ownership overlap
// relationships (OS package databases and shared Debian copyright docs).
// Based on Syft's internal/relationship/by_file_ownership.go, intentionally broader
// where noted to cover additional OS metadata paths in Grype's overlap synthesis.
var globsForbiddenFromBeingOwned = []string{
	syftPkg.AlpmDBGlob,
	syftPkg.ApkDBGlob,
	// Intentionally broader than syft v1.57.2's syftPkg.DpkgDBGlob ("**/var/lib/dpkg/{status,status.d/**}")
	// to also exclude /var/lib/dpkg/info/** metadata files.
	"**/var/lib/dpkg/**",
	syftPkg.RpmDBGlob,
	altRpmDBGlob,
	"**/usr/share/doc/**/copyright",
}

// ownedLocationsByPath maps each file path to the packages that own it, leaving out forbidden paths.
// syftPkgs and pkgs must be parallel: pkgs[i] is the grype package made from syftPkgs[i].
func ownedLocationsByPath(syftPkgs []syftPkg.Package, pkgs []*Package) map[string][]*Package {
	ownedLocations := map[string][]*Package{}
	for i, sp := range syftPkgs {
		owner, ok := sp.Metadata.(FileOwner)
		if !ok {
			continue
		}
		for _, loc := range owner.OwnedFiles() {
			if isForbiddenOwnershipPath(loc) {
				continue
			}
			ownedLocations[loc] = append(ownedLocations[loc], pkgs[i])
		}
	}
	return ownedLocations
}

// recreateOwnershipByFileOverlap links each non-OS package to the packages that own one of its locations.
// syftPkgs and pkgs must be parallel: pkgs[i] is the grype package made from syftPkgs[i].
func recreateOwnershipByFileOverlap(syftPkgs []syftPkg.Package, pkgs []*Package) {
	ownedLocations := ownedLocationsByPath(syftPkgs, pkgs)
	if len(ownedLocations) == 0 {
		return
	}

	for _, p := range pkgs {
		// overlap suppression applies only to non-OS packages owned by another package
		if isOSPackage(p) {
			continue
		}
		for _, loc := range p.Locations.ToUnorderedSlice() {
			if loc.RealPath == "" {
				continue
			}
			for _, ownerPackage := range ownedLocations[loc.RealPath] {
				if ownerPackage == p {
					continue
				}
				if p.RelatedPackages == nil {
					p.RelatedPackages = map[artifact.RelationshipType][]*Package{}
				}
				if !slices.Contains(p.RelatedPackages[artifact.OwnershipByFileOverlapRelationship], ownerPackage) {
					p.RelatedPackages[artifact.OwnershipByFileOverlapRelationship] = append(p.RelatedPackages[artifact.OwnershipByFileOverlapRelationship], ownerPackage)
				}
			}
		}
	}
}

func isForbiddenOwnershipPath(path string) bool {
	for _, glob := range globsForbiddenFromBeingOwned {
		matched, err := doublestar.Match(glob, path)
		if err != nil {
			log.WithFields("glob", glob, "path", path, "error", err).Trace("failed to match ownership exclusion glob")
			continue
		}
		if matched {
			return true
		}
	}
	return false
}

// isOSPackage reports whether p is an operating-system package managed by a distro package manager.
func isOSPackage(p *Package) bool {
	if p == nil {
		return false
	}
	switch p.Type {
	case syftPkg.DebPkg, syftPkg.RpmPkg, syftPkg.PortagePkg, syftPkg.AlpmPkg, syftPkg.ApkPkg:
		return true
	default:
		return false
	}
}

func dataFromPkg(p syftPkg.Package) (any, []UpstreamPackage) {
	var metadata any
	var upstreams []UpstreamPackage

	// use the metadata to determine the type of package
	switch p.Metadata.(type) {
	case syftPkg.GolangModuleEntry, syftPkg.GolangBinaryBuildinfoEntry, syftPkg.GolangSourceEntry:
		metadata = golangMetadataFromPkg(p)
	case syftPkg.DpkgDBEntry:
		upstreams = dpkgDataFromPkg(p)
	case syftPkg.DpkgArchiveEntry:
		upstreams = dpkgDataFromPkg(p)
	case syftPkg.RpmArchive, syftPkg.RpmDBEntry:
		m, u := rpmDataFromPkg(p)
		upstreams = u
		if m != nil {
			metadata = *m
		}
	case syftPkg.JavaArchive:
		if m := javaDataFromPkgMetadata(p); m != nil {
			metadata = *m
		}
	case syftPkg.ApkDBEntry:
		metadata = apkMetadataFromPkg(p)
		upstreams = apkDataFromPkg(p)
	case syftPkg.JavaVMInstallation:
		metadata = javaVMDataFromPkg(p)
	}

	// there are still cases where we could still fill the metadata from other info (such as the PURL)
	if metadata == nil {
		if p.Type == syftPkg.JavaPkg {
			metadata = javaDataFromPkgData(p)
		}
	}

	return metadata, upstreams
}

// archFromPkg returns the architecture recorded in the package metadata, falling back to the
// PURL "arch" qualifier (e.g. for SBOM inputs which carry a PURL but no metadata)
func archFromPkg(p syftPkg.Package) string {
	var arch string
	switch m := p.Metadata.(type) {
	case syftPkg.RpmDBEntry:
		arch = m.Arch
	case syftPkg.RpmArchive:
		arch = m.Arch
	case syftPkg.DpkgDBEntry:
		arch = m.Architecture
	case syftPkg.DpkgArchiveEntry:
		arch = m.Architecture
	case syftPkg.ApkDBEntry:
		arch = m.Architecture
	case syftPkg.AlpmDBEntry:
		arch = m.Architecture
	case syftPkg.GolangBinaryBuildinfoEntry:
		arch = m.Architecture
	case syftPkg.GolangSourceEntry:
		arch = m.Architecture
	case syftPkg.CondaMetaPackage:
		arch = m.Arch
	case syftPkg.BitnamiSBOMEntry:
		arch = m.Architecture
	case syftPkg.SnapEntry:
		arch = m.Architecture
	case syftPkg.ELFBinaryPackageNoteJSONPayload:
		arch = m.Architecture
	}
	if arch != "" || p.PURL == "" {
		return arch
	}

	purl, err := packageurl.FromString(p.PURL)
	if err != nil {
		return ""
	}
	return purl.Qualifiers.Map()["arch"]
}

func javaVMDataFromPkg(p syftPkg.Package) any {
	if value, ok := p.Metadata.(syftPkg.JavaVMInstallation); ok {
		return JavaVMInstallationMetadata{
			Release: JavaVMReleaseMetadata{
				JavaRuntimeVersion: value.Release.JavaRuntimeVersion,
				JavaVersion:        value.Release.JavaVersion,
				FullVersion:        value.Release.FullVersion,
				SemanticVersion:    value.Release.SemanticVersion,
			},
		}
	}

	return nil
}

func apkMetadataFromPkg(p syftPkg.Package) any {
	if m, ok := p.Metadata.(syftPkg.ApkDBEntry); ok {
		// Grype's APK Metadata only has files, so return early
		// and leave the field blank if there are no files.
		if len(m.Files) == 0 {
			return nil
		}

		fileRecords := make([]ApkFileRecord, 0, len(m.Files))
		for _, record := range m.Files {
			r := ApkFileRecord{Path: record.Path}
			fileRecords = append(fileRecords, r)
		}

		return ApkMetadata{
			Files: fileRecords,
		}
	}

	return nil
}

func golangMetadataFromPkg(p syftPkg.Package) any {
	switch value := p.Metadata.(type) {
	case syftPkg.GolangBinaryBuildinfoEntry:
		metadata := GolangBinMetadata{}
		if value.BuildSettings != nil {
			metadata.BuildSettings = value.BuildSettings
		}
		metadata.GoCompiledVersion = value.GoCompiledVersion
		metadata.Architecture = value.Architecture
		metadata.H1Digest = value.H1Digest
		metadata.MainModule = value.MainModule
		// normalize once here, on the provider path, so the gosymbols qualifier never re-normalizes
		// per candidate vulnerability during matching.
		metadata.Symbols = normalizeGoSymbols(value.Symbols)
		return metadata
	case syftPkg.GolangModuleEntry:
		metadata := GolangModMetadata{}
		metadata.H1Digest = value.H1Digest
		return metadata
	case syftPkg.GolangSourceEntry:
		metadata := GolangSourceMetadata{}
		metadata.H1Digest = value.H1Digest
		metadata.OperatingSystem = value.OperatingSystem
		metadata.Architecture = value.Architecture
		metadata.BuildTags = value.BuildTags
		metadata.CgoEnabled = value.CgoEnabled
		return metadata
	}
	return nil
}

func dpkgDataFromPkg(p syftPkg.Package) (upstreams []UpstreamPackage) {
	switch value := p.Metadata.(type) {
	case syftPkg.DpkgDBEntry:
		if value.Source != "" {
			upstreams = append(upstreams, UpstreamPackage{
				Name:    value.Source,
				Version: value.SourceVersion,
			})
		}
	case syftPkg.DpkgArchiveEntry:
		if value.Source != "" {
			upstreams = append(upstreams, UpstreamPackage{
				Name:    value.Source,
				Version: value.SourceVersion,
			})
		}
	default:
		log.Debugf("unable to extract DPKG metadata for %s", p)
	}

	return upstreams
}

func rpmDataFromPkg(p syftPkg.Package) (metadata *RpmMetadata, upstreams []UpstreamPackage) {
	switch m := p.Metadata.(type) {
	case syftPkg.RpmDBEntry:
		if m.SourceRpm != "" {
			upstreams = handleSourceRPM(m.SourceRpm)
		}

		if m.Epoch != nil || m.ModularityLabel != nil {
			metadata = &RpmMetadata{
				Epoch:           m.Epoch,
				ModularityLabel: m.ModularityLabel,
			}
		}
	case syftPkg.RpmArchive:
		if m.SourceRpm != "" {
			upstreams = handleSourceRPM(m.SourceRpm)
		}

		if m.Epoch != nil || m.ModularityLabel != nil {
			metadata = &RpmMetadata{
				Epoch:           m.Epoch,
				ModularityLabel: m.ModularityLabel,
			}
		}
	}
	return metadata, upstreams
}

// handleSourceRPM returns the source rpm as an upstream package. It is kept even when it shares the
// binary's name: the source is searched separately, tagged "src", from the binary and its own arch.
func handleSourceRPM(sourceRpm string) []UpstreamPackage {
	name, version := getNameAndELVersion(sourceRpm)
	if name == "" || version == "" {
		log.Debugf("unable to extract name and version from SourceRPM=%q", sourceRpm)
		return nil
	}
	return []UpstreamPackage{
		{
			Name:    name,
			Version: version,
		},
	}
}

func getNameAndELVersion(sourceRpm string) (string, string) {
	groupMatches := stringutil.MatchCaptureGroups(rpmPackageNamePattern, sourceRpm)
	version := groupMatches["version"] + "-" + groupMatches["release"]
	return groupMatches["name"], version
}

func javaDataFromPkgMetadata(p syftPkg.Package) (metadata *JavaMetadata) {
	if value, ok := p.Metadata.(syftPkg.JavaArchive); ok {
		var artifactID, groupID, name string
		if value.PomProperties != nil {
			artifactID = value.PomProperties.ArtifactID
			groupID = value.PomProperties.GroupID
		} else {
			// get the group ID / artifact ID from the PURL
			artifactID, groupID = javaGroupArtifactIDFromPurl(p.PURL)
		}

		if value.Manifest != nil {
			for _, kv := range value.Manifest.Main {
				if kv.Key == "Name" {
					name = kv.Value
				}
			}
		}

		var archiveDigests []Digest
		if len(value.ArchiveDigests) > 0 {
			for _, d := range value.ArchiveDigests {
				archiveDigests = append(archiveDigests, Digest{
					Algorithm: d.Algorithm,
					Value:     d.Value,
				})
			}
		}

		metadata = &JavaMetadata{
			VirtualPath:    value.VirtualPath,
			PomArtifactID:  artifactID,
			PomGroupID:     groupID,
			ManifestName:   name,
			ArchiveDigests: archiveDigests,
		}
	}
	return metadata
}

func javaDataFromPkgData(p syftPkg.Package) (metadata *JavaMetadata) {
	switch p.Type {
	case syftPkg.JavaPkg:
		artifactID, groupID := javaGroupArtifactIDFromPurl(p.PURL)
		if artifactID != "" && groupID != "" {
			metadata = &JavaMetadata{
				PomArtifactID: artifactID,
				PomGroupID:    groupID,
			}
		}
	default:
		log.Debugf("unable to extract metadata for %s", p)
	}

	return metadata
}

func javaGroupArtifactIDFromPurl(p string) (string, string) {
	purl, err := packageurl.FromString(p)
	if err != nil {
		log.WithFields("purl", purl, "error", err).Debug("unable to parse java PURL")
		return "", ""
	}
	return purl.Name, purl.Namespace
}

func apkDataFromPkg(p syftPkg.Package) (upstreams []UpstreamPackage) {
	if value, ok := p.Metadata.(syftPkg.ApkDBEntry); ok {
		if value.OriginPackage != "" {
			upstreams = append(upstreams, UpstreamPackage{
				Name: value.OriginPackage,
			})
		}
	} else {
		log.Debugf("unable to extract APK metadata for %s", p)
	}
	return upstreams
}

func ByID(id ID, pkgs []Package) *Package {
	for _, p := range pkgs {
		if p.ID == id {
			return &p
		}
	}
	return nil
}

func parseUpstream(value string, pkgType syftPkg.Type) []UpstreamPackage {
	if pkgType == syftPkg.RpmPkg {
		return handleSourceRPM(value)
	}
	return handleDefaultUpstream(value)
}

// handleDefaultUpstream parses a "name[@version]" upstream. As with source rpms, an upstream that
// shares the package's name is kept so it is searched as a source package too.
func handleDefaultUpstream(value string) []UpstreamPackage {
	fields := strings.Split(value, "@")
	switch len(fields) {
	case 2:
		return []UpstreamPackage{
			{
				Name:    fields[0],
				Version: fields[1],
			},
		}
	case 1:
		return []UpstreamPackage{
			{
				Name: fields[0],
			},
		}
	}
	return nil
}

func applyDistroOverride(override *distro.Distro) Enhancer {
	// the override here comes from either the --distro flag, which already has a channel indication applied
	return func(out *Package, _ packageurl.PackageURL, _ syftPkg.Package) {
		if override == nil {
			return
		}
		// allow downstream matchers to always consider the given user distro
		out.Distro = override
	}
}

func invertRelationship(relationshipType artifact.RelationshipType) bool {
	switch relationshipType {
	case artifact.ContainsRelationship,
		artifact.OwnershipByFileOverlapRelationship:
		return true
	default:
		return false
	}
}

func grypeID(identifiable artifact.Identifiable) ID {
	return ID(identifiable.ID())
}

func retainRelationshipType(relationshipType artifact.RelationshipType) bool {
	switch relationshipType {
	case artifact.ContainsRelationship,
		artifact.OwnershipByFileOverlapRelationship:
		return true
	default:
		return false
	}
}
