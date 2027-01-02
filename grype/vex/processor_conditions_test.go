package vex

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/match"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vex/status"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/syft/syft/source"
)

// Exercise the public processor with the existing demo documents, changing only
// the statement status. Each negative case breaks one part of a combined rule.
func TestProcessor_VEXConditionTransitions(t *testing.T) {
	ctx := &pkg.Context{Source: &source.Description{
		Name: "alpine", Version: "3.17",
		Metadata: source.ImageMetadata{RepoDigests: []string{
			"alpine@sha256:124c7d2707904eea7431fffe91522a01e5a861a624ee31d03372cc1d138a3126",
		}},
	}}
	m := match.Match{
		Vulnerability: vulnerability.Vulnerability{
			Reference: vulnerability.Reference{ID: "CVE-2023-1255", Namespace: "alpine:distro:alpine:3.17"},
			Fix:       vulnerability.Fix{Versions: []string{"3.0.8-r4"}, State: vulnerability.FixStateFixed},
		},
		Package: pkg.Package{
			ID: "cc8f90662d91481d", Name: "libcrypto3", Version: "3.0.8-r3", Type: "apk",
			PURL: "pkg:apk/alpine/libcrypto3@3.0.8-r3?arch=x86_64&upstream=openssl&distro=alpine-3.17.3",
		},
		Details: match.Details{{Type: match.ExactDirectMatch, Matcher: match.ApkMatcher}},
	}
	for _, format := range []string{"openvex", "csaf"} {
		for _, state := range []struct {
			vex     status.Status
			csaf    string
			restore bool
		}{
			{status.Fixed, "fixed", false},
			{status.NotAffected, "known_not_affected", false},
			{status.Affected, "known_affected", true},
			{status.UnderInvestigation, "under_investigation", true},
		} {
			t.Run(format+"/"+string(state.vex), func(t *testing.T) {
				data, err := os.ReadFile("testdata/vex-docs/" + format + "-demo1.json")
				require.NoError(t, err)
				var doc map[string]any
				require.NoError(t, json.Unmarshal(data, &doc))
				if format == "openvex" {
					statement := doc["statements"].([]any)[0].(map[string]any)
					statement["status"] = string(state.vex)
					if state.vex == status.NotAffected {
						statement["justification"] = "component_not_present"
					}
					if state.vex == status.Affected {
						statement["action_statement"] = "Upgrade the package."
					}
				} else {
					vuln := doc["vulnerabilities"].([]any)[0].(map[string]any)
					vuln["product_status"] = map[string]any{state.csaf: []string{"SPB-00260"}}
				}
				data, err = json.Marshal(doc)
				require.NoError(t, err)
				filename := filepath.Join(t.TempDir(), "vex.json")
				require.NoError(t, os.WriteFile(filename, data, 0600))

				for _, tc := range []struct {
					name           string
					change         func(*match.IgnoreRule)
					wantTransition bool
				}{
					{"all_conditions_match", func(*match.IgnoreRule) {}, true},
					{"different_package", func(r *match.IgnoreRule) { r.Package.Name = "libssl3" }, false},
					{"different_fix_state", func(r *match.IgnoreRule) { r.FixState = string(vulnerability.FixStateNotFixed) }, false},
					{"different_match_type", func(r *match.IgnoreRule) { r.MatchType = match.ExactIndirectMatch }, false},
					{"different_vulnerability", func(r *match.IgnoreRule) { r.Vulnerability = "CVE-2023-2975" }, false},
				} {
					t.Run(tc.name, func(t *testing.T) {
						rule := match.IgnoreRule{
							VexStatus: string(state.vex), Vulnerability: m.Vulnerability.ID,
							Package:  match.IgnoreRulePackage{Name: m.Package.Name},
							FixState: string(vulnerability.FixStateFixed), MatchType: match.ExactDirectMatch,
						}
						tc.change(&rule)
						p, err := NewProcessor(ProcessorOptions{Documents: []string{filename}, IgnoreRules: []match.IgnoreRule{rule}})
						require.NoError(t, err)
						active := match.NewMatches(m)
						var ignored []match.IgnoredMatch
						if state.restore {
							active, ignored = match.ApplyIgnoreRules(active, []match.IgnoreRule{{Vulnerability: m.Vulnerability.ID, Reason: "test exclusion"}})
							require.Empty(t, active.Sorted())
							require.Len(t, ignored, 1)
						}
						remaining, suppressed, err := p.ApplyVEX(ctx, &active, ignored)
						require.NoError(t, err)
						wantActive := tc.wantTransition == state.restore
						if wantActive {
							require.Len(t, remaining.Sorted(), 1)
							assert.Equal(t, m.Package, remaining.Sorted()[0].Package)
							assert.Equal(t, m.Vulnerability, remaining.Sorted()[0].Vulnerability)
							assert.Empty(t, suppressed)
						} else {
							assert.Empty(t, remaining.Sorted())
							require.Len(t, suppressed, 1)
							assert.Equal(t, m.Package, suppressed[0].Package)
							if state.restore {
								assert.Equal(t, ignored, suppressed)
							} else {
								expectedRule := rule
								expectedRule.Namespace = "vex"
								assert.Equal(t, []match.IgnoreRule{expectedRule}, suppressed[0].AppliedIgnoreRules)
							}
						}
						assert.Equal(t, rule, p.Options.IgnoreRules[0], "caller-supplied rule must remain intact")
					})
				}
			})
		}
	}
}
