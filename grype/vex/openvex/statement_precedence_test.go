package openvex

import (
	"testing"
	"time"

	openvex "github.com/openvex/go-vex/pkg/vex"
	"github.com/stretchr/testify/assert"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
)

// OpenVEX describes a document as "a sequence of statements, each overriding, but also
// enriching the previous ones with new information". When a document holds an older
// statement and a newer one for the same vulnerability and product, the newer one is the
// one that applies.
func TestFindMatchingStatement_NewerStatementWins(t *testing.T) {
	older := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	newer := older.Add(24 * time.Hour)

	const product = "pkg:npm/test@1.0.0"

	doc := &openvex.VEX{
		Statements: []openvex.Statement{
			{
				Vulnerability: openvex.Vulnerability{Name: "CVE-2026-1234"},
				Products:      []openvex.Product{{Component: openvex.Component{ID: product}}},
				Status:        openvex.StatusNotAffected,
				Justification: "vulnerable_code_not_in_execute_path",
				Timestamp:     &older,
			},
			{
				Vulnerability: openvex.Vulnerability{Name: "CVE-2026-1234"},
				Products:      []openvex.Product{{Component: openvex.Component{ID: product}}},
				Status:        openvex.StatusAffected,
				Timestamp:     &newer,
			},
		},
	}

	m := match.Match{
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{ID: "CVE-2026-1234"},
		},
		Package: pkg.Package{PURL: product, Name: "test", Version: "1.0.0"},
	}

	stmt, _, _ := findMatchingStatement(doc, "CVE-2026-1234", nil, subcomponentIdentifiersFromMatch(&m))
	if assert.NotNil(t, stmt) {
		assert.Equal(t, openvex.StatusAffected, stmt.Status,
			"the newer affected statement should override the older not_affected one")
	}
}
