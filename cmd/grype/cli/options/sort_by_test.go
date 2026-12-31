package options

import (
	"testing"

	"github.com/anchore/grype/grype/presenter/models"
)

func TestSortByUppercasePackage(t *testing.T) {
	opts := defaultSortBy()
	opts.Criteria = "PACKAGE"
	if err := opts.PostLoad(); err != nil {
		t.Fatal(err)
	}

	matches := []models.Match{
		{Artifact: models.Package{Name: "zlib"}, Vulnerability: models.Vulnerability{Risk: 90}},
		{Artifact: models.Package{Name: "bash"}, Vulnerability: models.Vulnerability{Risk: 10}},
	}
	models.SortMatches(matches, models.SortStrategy(opts.Criteria))
	if got := matches[0].Artifact.Name; got != "bash" {
		t.Errorf("--sort-by PACKAGE put %q first, want %q", got, "bash")
	}
}
