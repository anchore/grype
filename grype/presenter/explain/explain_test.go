package explain_test

import (
	"bytes"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/presenter/explain"
	"github.com/anchore/grype/grype/presenter/models"
	syftFile "github.com/anchore/syft/syft/file"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

const (
	testNVDNamespace = "nvd:cpe"
	testHighSeverity = "High"
)

func TestExplainAll(t *testing.T) {
	doc := &models.Document{
		Matches: []models.Match{
			{
				Vulnerability: models.Vulnerability{
					VulnerabilityMetadata: models.VulnerabilityMetadata{
						ID:          "CVE-2024-0002",
						DataSource:  "https://nvd.nist.gov/vuln/detail/CVE-2024-0002",
						Namespace:   testNVDNamespace,
						Severity:    testHighSeverity,
						Description: "Second vulnerability description.",
					},
				},
				Artifact: models.Package{
					ID:      "pkg-2",
					Name:    "beta",
					Version: "2.0.0",
					Type:    syftPkg.GoModulePkg,
					Locations: []syftFile.Location{
						{LocationData: syftFile.LocationData{Coordinates: syftFile.Coordinates{RealPath: "/app/beta"}}},
					},
				},
				MatchDetails: []models.MatchDetails{
					{Type: string(match.ExactDirectMatch)},
				},
			},
			{
				Vulnerability: models.Vulnerability{
					VulnerabilityMetadata: models.VulnerabilityMetadata{
						ID:          "CVE-2024-0001",
						DataSource:  "https://nvd.nist.gov/vuln/detail/CVE-2024-0001",
						Namespace:   testNVDNamespace,
						Severity:    "Critical",
						Description: "First vulnerability description.",
					},
				},
				Artifact: models.Package{
					ID:      "pkg-1",
					Name:    "alpha",
					Version: "1.0.0",
					Type:    syftPkg.GoModulePkg,
					Locations: []syftFile.Location{
						{LocationData: syftFile.LocationData{Coordinates: syftFile.Coordinates{RealPath: "/app/alpha"}}},
					},
				},
				MatchDetails: []models.MatchDetails{
					{Type: string(match.ExactDirectMatch)},
				},
			},
		},
	}

	var buf bytes.Buffer
	explainer := explain.NewVulnerabilityExplainer(&buf, doc)
	require.NoError(t, explainer.ExplainAll())

	out := buf.String()
	idx1 := strings.Index(out, "CVE-2024-0001 from nvd:cpe (Critical)")
	idx2 := strings.Index(out, "CVE-2024-0002 from nvd:cpe (High)")
	assert.NotEqual(t, -1, idx1, "expected CVE-2024-0001 in output, got:\n%s", out)
	assert.NotEqual(t, -1, idx2, "expected CVE-2024-0002 in output, got:\n%s", out)
	assert.Less(t, idx1, idx2, "expected sorted deterministic vulnerability order")
	assert.Contains(t, out, "First vulnerability description.")
	assert.Contains(t, out, "Second vulnerability description.")
}

func TestExplain_CPEMatchDetailNotAtIndexZero(t *testing.T) {
	const cpeStr = "cpe:2.3:a:example:demo:1.0.0:*:*:*:*:*:*:*"
	doc := &models.Document{
		Matches: []models.Match{
			{
				Vulnerability: models.Vulnerability{
					VulnerabilityMetadata: models.VulnerabilityMetadata{
						ID:          "CVE-2024-5555",
						DataSource:  "https://nvd.nist.gov/vuln/detail/CVE-2024-5555",
						Namespace:   testNVDNamespace,
						Severity:    "Medium",
						Description: "Test CPE detail indexing.",
					},
				},
				Artifact: models.Package{
					ID:      "pkg-demo",
					Name:    "demo",
					Version: "1.0.0",
					Type:    syftPkg.JavaPkg,
				},
				MatchDetails: []models.MatchDetails{
					{
						Type:       string(match.ExactDirectMatch),
						SearchedBy: map[string]any{"ecosystem": "java"},
					},
					{
						Type:       string(match.CPEMatch),
						SearchedBy: map[string]any{"cpes": []any{cpeStr}},
					},
				},
			},
		},
	}

	var buf bytes.Buffer
	explainer := explain.NewVulnerabilityExplainer(&buf, doc)
	require.NoError(t, explainer.ExplainByID([]string{"CVE-2024-5555"}))

	out := buf.String()
	assert.Contains(t, out, "Direct match (package name, version, and ecosystem) against demo (version 1.0.0).")
	assert.Contains(t, out, "CPE match on `"+cpeStr+"`.")
}

func TestExplain_MergesDirectExplanationIntoExistingArtifact(t *testing.T) {
	const (
		ghsaID = "GHSA-aaaa-bbbb-cccc"
		cveID  = "CVE-2024-9999"
		cpeStr = "cpe:2.3:a:example:widget:1.2.3:*:*:*:*:*:*:*"
	)

	artifact := models.Package{
		ID:      "shared-artifact-id",
		Name:    "widget",
		Version: "1.2.3",
		Type:    syftPkg.GoModulePkg,
	}

	cveMeta := models.VulnerabilityMetadata{
		ID:          cveID,
		DataSource:  "https://nvd.nist.gov/vuln/detail/" + cveID,
		Namespace:   testNVDNamespace,
		Severity:    testHighSeverity,
		Description: "Widget issue.",
	}
	ghsaMeta := models.VulnerabilityMetadata{
		ID:          ghsaID,
		DataSource:  "https://github.com/advisories/" + ghsaID,
		Namespace:   "github:language:go",
		Severity:    testHighSeverity,
		Description: "Widget GHSA.",
	}

	doc := &models.Document{
		Matches: []models.Match{
			{
				Vulnerability:          models.Vulnerability{VulnerabilityMetadata: cveMeta},
				RelatedVulnerabilities: []models.VulnerabilityMetadata{ghsaMeta},
				Artifact:               artifact,
				MatchDetails: []models.MatchDetails{
					{
						Type:       string(match.CPEMatch),
						SearchedBy: map[string]any{"cpes": []any{cpeStr}},
					},
				},
			},
			{
				Vulnerability:          models.Vulnerability{VulnerabilityMetadata: ghsaMeta},
				RelatedVulnerabilities: []models.VulnerabilityMetadata{cveMeta},
				Artifact:               artifact,
				MatchDetails: []models.MatchDetails{
					{Type: string(match.ExactDirectMatch)},
				},
			},
		},
	}

	var buf bytes.Buffer
	explainer := explain.NewVulnerabilityExplainer(&buf, doc)
	require.NoError(t, explainer.ExplainByID([]string{ghsaID}))

	out := buf.String()
	assert.Contains(t, out, "CPE match on `"+cpeStr+"`.")
	assert.Contains(t, out, "Direct match (package name, version, and ecosystem) against widget (version 1.2.3).")
}
