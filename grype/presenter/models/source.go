package models

import (
	"fmt"

	"github.com/anchore/grype/grype/pkg"
	syftSource "github.com/anchore/syft/syft/source"
)

type source struct {
	Type    string `json:"type"`
	Name    string `json:"name,omitempty"`
	Version string `json:"version,omitempty"`
	Target  any    `json:"target"`
}

// newSource creates a new source object to be represented into JSON.
func newSource(src syftSource.Description) (source, error) {
	var result source
	switch m := src.Metadata.(type) {
	case pkg.SBOMFileMetadata:
		result = source{
			Type:   "sbom-file",
			Target: m.Path,
		}
	case pkg.PURLLiteralMetadata:
		result = source{
			Type:   "purl",
			Target: m.PURL,
		}
	case pkg.CPELiteralMetadata:
		result = source{
			Type:   "cpe",
			Target: m.CPE,
		}
	case pkg.ZarfPackageMetadata:
		result = source{
			Type:   "zarf-package",
			Target: m.Path,
		}
	case syftSource.ImageMetadata:
		// ensure that empty collections are not shown as null
		if m.RepoDigests == nil {
			m.RepoDigests = []string{}
		}
		if m.Tags == nil {
			m.Tags = []string{}
		}

		result = source{
			Type:   "image",
			Target: m,
		}
	case syftSource.OCIModelMetadata:
		// ensure that empty collections are not shown as null
		if m.RepoDigests == nil {
			m.RepoDigests = []string{}
		}
		if m.Tags == nil {
			m.Tags = []string{}
		}

		result = source{
			Type:   "oci-model",
			Target: m,
		}
	case syftSource.DirectoryMetadata:
		result = source{
			Type:   "directory",
			Target: m.Path,
		}
	case syftSource.FileMetadata:
		result = source{
			Type:   "file",
			Target: m.Path,
		}
	case syftSource.SnapMetadata:
		result = source{
			Type:   "snap",
			Target: fmt.Sprintf("%s@%s", src.Name, src.Version),
		}
	case nil:
		// we may be showing results from a input source that does not support source information
		result = source{
			Type:   unknownValue,
			Target: unknownValue,
		}
	default:
		return source{}, fmt.Errorf("unsupported source: %T", src.Metadata)
	}

	// surface the source name/version (e.g. set via --source-name/--source-version)
	// so they reach the report instead of being dropped
	result.Name = src.Name
	result.Version = src.Version

	return result, nil
}
