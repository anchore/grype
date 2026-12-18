package pkg

import (
	"io"
	"strconv"

	"github.com/CycloneDX/cyclonedx-go"

	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/internal/log"
	"github.com/anchore/packageurl-go"
	"github.com/anchore/syft/syft/format/cyclonedxjson"
	"github.com/anchore/syft/syft/format/cyclonedxxml"
	"github.com/anchore/syft/syft/format/syftjson"
	syftPkg "github.com/anchore/syft/syft/pkg"
	"github.com/anchore/syft/syft/sbom"
)

// Trivy writes the OS source package onto CycloneDX components as properties.
// The namespace is aquasecurity:trivy: and the fields are the split source
// name, version, release, and epoch (see trivy pkg/sbom/io and pkg/scan/utils).
const (
	trivyPropertyNamespace = "aquasecurity:trivy:"
	trivyPropSrcName       = trivyPropertyNamespace + "SrcName"
	trivyPropSrcVersion    = trivyPropertyNamespace + "SrcVersion"
	trivyPropSrcRelease    = trivyPropertyNamespace + "SrcRelease"
	trivyPropSrcEpoch      = trivyPropertyNamespace + "SrcEpoch"
)

// trivySource is the source package Trivy recorded for one component.
// Version, release, and epoch are the split fields, not a distro version string.
type trivySource struct {
	name    string
	version string
	release string
	epoch   string
}

// trivySources indexes source packages by component purl, and by name and
// version when the component has no purl.
type trivySources map[string]trivySource

// sbomPackageEnhancers returns the enhancers for an SBOM that is not syft-json.
// Syft JSON already carries the source package in package metadata. Other
// formats take it from the purl upstream qualifier, then from Trivy properties
// when that qualifier is absent.
func sbomPackageEnhancers(fmtID sbom.FormatID, sources trivySources, applyChannel func(*distro.Distro)) []Enhancer {
	if fmtID == syftjson.ID {
		return nil
	}
	enhancers := purlEnhancers(applyChannel)
	if len(sources) > 0 {
		enhancers = append(enhancers, setUpstreamsFromTrivy(sources))
	}
	return enhancers
}

// setUpstreamsFromTrivy fills the source package from Trivy properties when
// nothing else has. Syft metadata and a purl upstream qualifier are applied
// first and are left alone.
func setUpstreamsFromTrivy(sources trivySources) Enhancer {
	return func(out *Package, _ packageurl.PackageURL, p syftPkg.Package) {
		if len(out.Upstreams) > 0 {
			return
		}
		src, ok := sources.forPackage(p)
		if !ok {
			return
		}
		if upstreams := upstreamFromTrivySource(p.Type, src); len(upstreams) > 0 {
			out.Upstreams = upstreams
		}
	}
}

func upstreamFromTrivySource(pkgType syftPkg.Type, src trivySource) []UpstreamPackage {
	switch pkgType {
	case syftPkg.DebPkg, syftPkg.RpmPkg, syftPkg.ApkPkg:
	default:
		return nil
	}
	if src.name == "" {
		return nil
	}
	return []UpstreamPackage{{
		Name:    src.name,
		Version: trivySourceVersion(src),
	}}
}

// trivySourceVersion joins Trivy's split source fields into the version the
// distro uses. A release is appended as "-release". An epoch greater than
// zero is prefixed as "epoch:". Epoch 0 is omitted, which is how deb and rpm
// spell a package that has no epoch. This matches Trivy's FormatSrcVersion.
func trivySourceVersion(src trivySource) string {
	if src.version == "" && src.release == "" {
		return ""
	}
	version := src.version
	if src.release != "" {
		version += "-" + src.release
	}
	epoch, err := strconv.Atoi(src.epoch)
	if err != nil || epoch <= 0 {
		return version
	}
	return strconv.Itoa(epoch) + ":" + version
}

// trivySourcesFromReader reads Trivy source-package properties from a CycloneDX
// document. Syft's decoder drops every property that is not in the syft:
// namespace, so the properties are read from the document directly. A failure
// here leaves source packages unset rather than failing the scan.
func trivySourcesFromReader(r io.ReadSeeker, fmtID sbom.FormatID) trivySources {
	var format cyclonedx.BOMFileFormat
	switch fmtID {
	case cyclonedxjson.ID:
		format = cyclonedx.BOMFileFormatJSON
	case cyclonedxxml.ID:
		format = cyclonedx.BOMFileFormatXML
	default:
		return nil
	}
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		log.Debugf("unable to reread cyclonedx sbom for trivy source packages: %v", err)
		return nil
	}

	bom := &cyclonedx.BOM{}
	if err := cyclonedx.NewBOMDecoder(r, format).Decode(bom); err != nil {
		log.Debugf("unable to decode cyclonedx properties for trivy source packages: %v", err)
		return nil
	}
	return indexTrivySources(bom)
}

func indexTrivySources(bom *cyclonedx.BOM) trivySources {
	if bom == nil {
		return nil
	}
	sources := trivySources{}
	if bom.Metadata != nil {
		addTrivySource(sources, bom.Metadata.Component)
	}
	if bom.Components != nil {
		for i := range *bom.Components {
			addTrivySource(sources, &(*bom.Components)[i])
		}
	}
	if len(sources) == 0 {
		return nil
	}
	return sources
}

func addTrivySource(sources trivySources, component *cyclonedx.Component) {
	if component == nil {
		return
	}
	if src, ok := trivySourceFromProperties(component.Properties); ok {
		key := nameSourceKey(component.Name, component.Version)
		if component.PackageURL != "" {
			key = purlSourceKey(component.PackageURL)
		}
		if _, exists := sources[key]; !exists {
			sources[key] = src
		}
	}
	if component.Components != nil {
		for i := range *component.Components {
			addTrivySource(sources, &(*component.Components)[i])
		}
	}
}

func trivySourceFromProperties(properties *[]cyclonedx.Property) (trivySource, bool) {
	if properties == nil {
		return trivySource{}, false
	}
	var src trivySource
	for _, property := range *properties {
		switch property.Name {
		case trivyPropSrcName:
			src.name = property.Value
		case trivyPropSrcVersion:
			src.version = property.Value
		case trivyPropSrcRelease:
			src.release = property.Value
		case trivyPropSrcEpoch:
			src.epoch = property.Value
		}
	}
	if src.name == "" {
		return trivySource{}, false
	}
	return src, true
}

func (s trivySources) forPackage(p syftPkg.Package) (trivySource, bool) {
	if len(s) == 0 {
		return trivySource{}, false
	}
	if p.PURL != "" {
		src, ok := s[purlSourceKey(p.PURL)]
		return src, ok
	}
	src, ok := s[nameSourceKey(p.Name, p.Version)]
	return src, ok
}

func purlSourceKey(purl string) string {
	return "purl\x00" + purl
}

func nameSourceKey(name, version string) string {
	return "name\x00" + name + "\x00" + version
}
