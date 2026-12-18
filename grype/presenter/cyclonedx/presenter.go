package cyclonedx

import (
	"io"

	"github.com/CycloneDX/cyclonedx-go"

	"github.com/anchore/clio"
	"github.com/anchore/grype/grype/presenter/models"
	"github.com/anchore/syft/syft/format/common/cyclonedxhelpers"
	"github.com/anchore/syft/syft/sbom"
	"github.com/anchore/syft/syft/source"
)

// Presenter writes a CycloneDX report from the given Matches and Scope contents
type Presenter struct {
	id       clio.Identification
	document models.Document
	src      source.Description
	format   cyclonedx.BOMFileFormat
	sbom     *sbom.SBOM
}

// NewJSONPresenter is a *Presenter constructor
func NewJSONPresenter(pb models.PresenterConfig) *Presenter {
	return &Presenter{
		id:       pb.ID,
		document: pb.Document,
		src:      pb.SBOM.Source,
		sbom:     pb.SBOM,
		format:   cyclonedx.BOMFileFormatJSON,
	}
}

// NewXMLPresenter is a *Presenter constructor
func NewXMLPresenter(pb models.PresenterConfig) *Presenter {
	return &Presenter{
		id:       pb.ID,
		document: pb.Document,
		src:      pb.SBOM.Source,
		sbom:     pb.SBOM,
		format:   cyclonedx.BOMFileFormatXML,
	}
}

// Present creates a CycloneDX-based reporting
func (p *Presenter) Present(output io.Writer) error {
	// note: this uses the syft cyclondx helpers to create
	// a consistent cyclondx BOM across syft and grype
	cyclonedxBOM := cyclonedxhelpers.ToFormatModel(*p.sbom)

	// preserve the tools recorded in the source SBOM (e.g. syft) and append
	// grype to the list rather than replacing it
	grypeTool := cyclonedx.Component{
		Type:    cyclonedx.ComponentTypeApplication,
		Author:  "anchore",
		Name:    p.id.Name,
		Version: p.id.Version,
	}
	tools := make([]cyclonedx.Component, 0)
	if cyclonedxBOM.Metadata.Tools != nil && cyclonedxBOM.Metadata.Tools.Components != nil {
		for _, tool := range *cyclonedxBOM.Metadata.Tools.Components {
			// skip the placeholder produced when the SBOM has no descriptor
			// information and avoid recording grype more than once
			if tool.Name == "" || tool.Name == grypeTool.Name {
				continue
			}
			tools = append(tools, tool)
		}
	}
	tools = append(tools, grypeTool)
	cyclonedxBOM.Metadata.Tools = &cyclonedx.ToolsChoice{Components: &tools}

	vulns := make([]cyclonedx.Vulnerability, 0)
	for _, m := range p.document.Matches {
		v, err := NewVulnerability(m)
		if err != nil {
			continue
		}
		vulns = append(vulns, v)
	}
	cyclonedxBOM.Vulnerabilities = &vulns
	enc := cyclonedx.NewBOMEncoder(output, p.format)
	enc.SetPretty(true)
	enc.SetEscapeHTML(false)

	return enc.EncodeVersion(cyclonedxBOM, cyclonedxBOM.SpecVersion)
}
