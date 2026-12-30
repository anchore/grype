package v6

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/search"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/anchore/grype/internal/log"
	"github.com/anchore/syft/syft/cpe"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

func TestSearchRule_Validate(t *testing.T) { //nolint:funlen // one case per validation rule
	tests := []struct {
		name    string
		row     SearchRule
		wantErr string
	}{
		{
			name:    "no pattern at all",
			row:     SearchRule{Action: SearchRuleAdd, ReplacementDistroName: ptr("echo")},
			wantErr: "must have an exact (non-regex) package name, distro name, ecosystem, CPE vendor or CPE product",
		},
		{
			name:    "replacement package name without a name pattern",
			row:     SearchRule{Action: SearchRuleAdd, MatchEcosystem: "rpm", ReplacementPackageName: "x", MatchPackageVersion: `.*\.rf.*`},
			wantErr: "must have a package name pattern",
		},
		{
			name:    "replacement ecosystem without an ecosystem pattern",
			row:     SearchRule{Action: SearchRuleAdd, MatchPackageName: "requests", MatchPackageVersion: `.*\+asdf\.\d+`, ReplacementEcosystem: "python-asdf"},
			wantErr: "must have an ecosystem pattern",
		},
		{
			name: "replacement ecosystem with an ecosystem pattern",
			row:  SearchRule{Action: SearchRuleAdd, MatchEcosystem: "python", MatchPackageVersion: `.*\+asdf\.\d+`, ReplacementEcosystem: "${ecosystem}-asdf"},
		},
		{
			name: "replacement ecosystem with a package name and OS substitution",
			row: SearchRule{Action: SearchRuleReplace, MatchEcosystem: "python", MatchPackageName: `asdf-(?P<base>.+)`,
				ReplacementPackageName: "${base}", ReplacementEcosystem: "python-asdf", ReplacementDistroName: ptr("asdf")},
		},
		{
			name:    "replacement ecosystem referencing an unknown group",
			row:     SearchRule{Action: SearchRuleAdd, MatchEcosystem: "python", ReplacementEcosystem: "${vendor}-asdf"},
			wantErr: `replacement ecosystem "${vendor}-asdf"`,
		},
		{
			name:    "a drop rule with a replacement ecosystem",
			row:     SearchRule{Action: SearchRuleDrop, MatchEcosystem: "python", ReplacementEcosystem: "python-asdf"},
			wantErr: "cannot have a replacement",
		},
		{
			name:    "channel substitution without a distro name",
			row:     SearchRule{Action: SearchRuleAdd, MatchEcosystem: "rpm", MatchPackageVersion: `.*\.rf.*`, ReplacementChannel: ptr("rf")},
			wantErr: "must have an exact distro name",
		},
		{
			name:    "only regex patterns cannot be indexed",
			row:     SearchRule{Action: SearchRuleAdd, MatchPackageName: `rf-.*`, MatchPackageVersion: `.*\.rf.*`, ReplacementPackageName: "${package_name}"},
			wantErr: "must have an exact (non-regex) package name, distro name, ecosystem, CPE vendor or CPE product",
		},
		{
			name:    "distro version substitution without a distro name",
			row:     SearchRule{Action: SearchRuleAdd, MatchEcosystem: "deb", MatchPackageVersion: `.*\.rf.*`, ReplacementDistroVersion: ptr("")},
			wantErr: "must have a distro name substitution or an exact distro name",
		},
		{
			name:    "distro version substitution on a search of no OS",
			row:     SearchRule{Action: SearchRuleAdd, MatchDistroName: "debian", MatchEcosystem: "deb", ReplacementDistroName: ptr(""), ReplacementDistroVersion: ptr("12")},
			wantErr: "searching no OS cannot have a distro version substitution",
		},
		{
			name: "distro version substitution with a distro name substitution",
			row:  SearchRule{Action: SearchRuleAdd, MatchEcosystem: "deb", MatchPackageVersion: `.*\.echo.*`, ReplacementDistroName: ptr("echo"), ReplacementDistroVersion: ptr("")},
		},
		{
			name:    "distro label version substitution without a distro name",
			row:     SearchRule{Action: SearchRuleAdd, MatchEcosystem: "apk", MatchPackageVersion: `.*_alpha.*`, ReplacementDistroLabelVersion: ptr("edge")},
			wantErr: "must have a distro name substitution or an exact distro name",
		},
		{
			name:    "distro label version substitution on a search of no OS",
			row:     SearchRule{Action: SearchRuleAdd, MatchDistroName: "alpine", MatchEcosystem: "apk", ReplacementDistroName: ptr(""), ReplacementDistroLabelVersion: ptr("edge")},
			wantErr: "searching no OS cannot have a distro label version substitution",
		},
		{
			name: "distro label version substitution alone is a replacement",
			row:  SearchRule{Action: SearchRuleReplace, MatchDistroName: "alpine", MatchEcosystem: "apk", ReplacementDistroLabelVersion: ptr("edge")},
		},
		{
			name:    "distro label version substitution referencing an unknown group",
			row:     SearchRule{Action: SearchRuleAdd, MatchDistroName: "alpine", MatchEcosystem: "apk", ReplacementDistroLabelVersion: ptr("${nope}")},
			wantErr: "replacement distro label version",
		},
		{
			name:    "a channel substitution with a regex distro name",
			row:     SearchRule{Action: SearchRuleAdd, MatchDistroName: `rapidfort-.*`, MatchEcosystem: "rpm", ReplacementChannel: ptr("rf")},
			wantErr: "must have an exact distro name",
		},
		{
			name: "an escaped pattern is exact, and so indexable",
			row:  SearchRule{Action: SearchRuleAdd, MatchPackageName: `libstdc\+\+`, ReplacementPackageName: "gcc"},
		},
		{
			name: "an exact pattern's value is its field",
			row:  SearchRule{Action: SearchRuleAdd, MatchPackageName: "busybox", ReplacementPackageName: "rf-${package_name}"},
		},
		{
			name:    "positional references are not supported",
			row:     SearchRule{Action: SearchRuleAdd, MatchPackageName: "busybox", ReplacementPackageName: "$0"},
			wantErr: "use a named group",
		},
		{
			name: "a regex distro name",
			row:  SearchRule{Action: SearchRuleAdd, MatchDistroName: `rapidfort-(?P<base>.*)`, MatchEcosystem: "deb", ReplacementDistroName: ptr("${base}")},
		},
		{
			name:    "no replacement",
			row:     SearchRule{Action: SearchRuleAdd, MatchDistroName: "rapidfort-alpine", MatchEcosystem: "apk"},
			wantErr: "must have a replacement",
		},
		{
			name:    "a replace rule needs a replacement",
			row:     SearchRule{Action: SearchRuleReplace, MatchDistroName: "rapidfort-alpine", MatchEcosystem: "apk"},
			wantErr: "must have a replacement",
		},
		{
			name:    "no action",
			row:     SearchRule{MatchDistroName: "rapidfort-redhat", MatchEcosystem: "rpm", ReplacementChannel: ptr("rf")},
			wantErr: "must have an action",
		},
		{
			name: "a drop rule needs no replacement",
			row:  SearchRule{Action: SearchRuleDrop, MatchDistroName: "rapidfort-alpine", MatchEcosystem: "apk", MatchCPEProduct: `.*`},
		},
		{
			name:    "a drop rule cannot have a replacement",
			row:     SearchRule{Action: SearchRuleDrop, MatchDistroName: "rapidfort-alpine", MatchEcosystem: "apk", ReplacementChannel: ptr("rf")},
			wantErr: "cannot have a replacement",
		},
		{
			name:    "an unknown action",
			row:     SearchRule{Action: "merge", MatchDistroName: "rapidfort-alpine", MatchEcosystem: "apk", ReplacementChannel: ptr("rf")},
			wantErr: "unknown action",
		},
		{
			name:    "substitution without an ecosystem or package pattern",
			row:     SearchRule{Action: SearchRuleAdd, MatchDistroName: "debian", ReplacementChannel: ptr("rf")},
			wantErr: "must match an ecosystem, package name, package version or CPE",
		},
		{
			name:    "a channel of no OS",
			row:     SearchRule{Action: SearchRuleAdd, MatchDistroName: "debian", MatchEcosystem: "deb", ReplacementDistroName: ptr(""), ReplacementChannel: ptr("rf")},
			wantErr: "cannot have a channel substitution",
		},
		{
			name:    "invalid pattern",
			row:     SearchRule{Action: SearchRuleAdd, MatchDistroName: "debian", MatchPackageVersion: `(`, ReplacementChannel: ptr("rf")},
			wantErr: "invalid pattern",
		},
		{
			name:    "a reference to a group no pattern names",
			row:     SearchRule{Action: SearchRuleAdd, MatchDistroName: "d", MatchPackageVersion: `.*\.fc(?P<release>\d+)`, ReplacementChannel: ptr("fc${fedora}")},
			wantErr: "names no group",
		},
		{
			// Go's template rules: `$vx` is the group named "vx", not group "v" then "x"
			name:    "an unbraced reference runs to the end of the name",
			row:     SearchRule{Action: SearchRuleAdd, MatchDistroName: "d", MatchPackageVersion: `.*\.fc(?P<v>\d+)`, ReplacementChannel: ptr("$vx")},
			wantErr: "names no group",
		},
		{
			name:    "an exclude pattern's groups are not referenceable",
			row:     SearchRule{Action: SearchRuleAdd, MatchDistroName: "d", MatchPackageName: `.*`, ExcludePackageVersion: `.*\.(?P<tag>el)\d+`, ReplacementChannel: ptr("${tag}")},
			wantErr: "names no group",
		},
		{
			name:    "a group named by two patterns is ambiguous",
			row:     SearchRule{Action: SearchRuleAdd, MatchDistroName: "d", MatchPackageName: `(?P<x>.*)`, MatchPackageVersion: `(?P<x>.*)`, ReplacementChannel: ptr("${x}")},
			wantErr: "more than one pattern",
		},
		{
			name:    "a group may not shadow a field",
			row:     SearchRule{Action: SearchRuleAdd, MatchDistroName: "d", MatchPackageName: `(?P<package_name>.*)-rf`, ReplacementPackageName: "${package_name}"},
			wantErr: "shadows the field",
		},
		{
			name:    "a field the rule does not match is not referenceable",
			row:     SearchRule{Action: SearchRuleAdd, MatchDistroName: "d", MatchPackageVersion: `.*\.rf`, ReplacementChannel: ptr("${package_name}")},
			wantErr: "names no group",
		},
		{
			name: "a matched field is referenceable",
			row:  SearchRule{Action: SearchRuleAdd, MatchDistroName: "d", MatchEcosystem: "rpm", ReplacementDistroName: ptr("rf-${distro_name}-${ecosystem}")},
		},
		{
			name: "a name repeated across alternation branches of one pattern",
			row:  SearchRule{Action: SearchRuleAdd, MatchDistroName: "d", MatchPackageVersion: `.*\.fc(?P<v>\d+)|.*\.f(?P<v>\d+)`, ReplacementChannel: ptr("fc${v}")},
		},
		{
			name: "named references resolve across patterns",
			row:  SearchRule{Action: SearchRuleAdd, MatchDistroName: "d", MatchDistroVersion: `(?P<major>\d+).*`, MatchPackageName: `(?P<base>.*)-rf`, ReplacementChannel: ptr("el${major}"), ReplacementPackageName: "${base}"},
		},
		{
			name: "a named distro name reference",
			row:  SearchRule{Action: SearchRuleAdd, MatchEcosystem: "deb", MatchPackageVersion: `.*\+(?P<vendor>echo)\d*`, ReplacementDistroName: ptr("${vendor}")},
		},
		{
			name: "an ecosystem is enough to scope a substitution (rapidfort-alpine shape)",
			row:  SearchRule{Action: SearchRuleAdd, MatchDistroName: "rapidfort-alpine", MatchEcosystem: "apk", ReplacementDistroName: ptr("rapidfort-alpine")},
		},
		{
			name: "a rule may search no OS",
			row:  SearchRule{Action: SearchRuleAdd, MatchDistroName: "rapidfort-alpine", MatchEcosystem: "apk", ReplacementDistroName: ptr("")},
		},
		{
			name: "distro name substitution without a distro pattern is legal (echo shape)",
			row:  SearchRule{Action: SearchRuleAdd, MatchEcosystem: "deb", MatchPackageVersion: `.*[.-]echo.*`, ReplacementDistroName: ptr("echo")},
		},
		{
			name: "an upstream search",
			row:  SearchRule{Action: SearchRuleAdd, MatchDistroName: "debian", MatchEcosystem: "deb", MatchArchitecture: "src", ReplacementChannel: ptr("rf")},
		},
		{
			name: "a CPE substitution",
			row:  SearchRule{Action: SearchRuleAdd, MatchEcosystem: "apk", MatchCPEProduct: `(?P<base>.+)-libs`, ReplacementCPEVendor: "haxx", ReplacementCPEProduct: "${base}"},
		},
		{
			name:    "a CPE substitution without a CPE pattern",
			row:     SearchRule{Action: SearchRuleAdd, MatchEcosystem: "apk", MatchPackageName: "curl", ReplacementCPEVendor: "haxx"},
			wantErr: "must have a CPE vendor or product pattern",
		},
		{
			name: "a CPE substitution with an OS substitution is valid",
			row:  SearchRule{Action: SearchRuleAdd, MatchDistroName: "alpine", MatchCPEProduct: "curl", ReplacementCPEVendor: "haxx", ReplacementDistroName: ptr("")},
		},
		{
			name: "a CPE substitution with a package name substitution is valid",
			row:  SearchRule{Action: SearchRuleAdd, MatchPackageName: "curl", MatchCPEProduct: "curl", ReplacementCPEProduct: "libcurl", ReplacementPackageName: "libcurl"},
		},
		{
			name: "a CPE substitution with an ecosystem substitution is valid",
			row:  SearchRule{Action: SearchRuleAdd, MatchEcosystem: "python", MatchCPEProduct: "requests", ReplacementCPEVendor: "psf", ReplacementEcosystem: "python-asdf"},
		},
		{
			name:    "a CPE exclude pattern's groups are not referenceable",
			row:     SearchRule{Action: SearchRuleAdd, MatchCPEProduct: "curl", ExcludeCPEVendor: `(?P<v>.+)-old`, ReplacementCPEVendor: "${v}"},
			wantErr: "names no group",
		},
		{
			name:    "an architecture alone does not scope a substitution",
			row:     SearchRule{Action: SearchRuleAdd, MatchDistroName: "debian", MatchArchitecture: "src", ReplacementChannel: ptr("rf")},
			wantErr: "must match an ecosystem, package name, package version or CPE",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.row.Validate()
			if tt.wantErr == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tt.wantErr)
		})
	}
}

func TestParseTemplate(t *testing.T) {
	named := map[string]string{"name": "N", "ax": "A-X", "a": "A"}
	tests := []struct {
		template string
		want     string
	}{
		{template: "", want: ""},
		{template: "rf", want: "rf"},
		{template: "fc$a", want: "fcA"},
		{template: "${a}x", want: "Ax"},
		{template: "$ax", want: "A-X"},
		{template: "$name-$a", want: "N-A"},
		{template: "${name}s", want: "Ns"},
		{template: "$$a", want: "$a"},
		{template: "a$", want: "a$"},
		{template: "a$-b", want: "a$-b"},
		{template: "${name", want: "${name"},
		{template: "${missing}", want: ""},
	}
	for _, tt := range tests {
		t.Run(tt.template, func(t *testing.T) {
			assert.Equal(t, tt.want, expandTemplate(tt.template, func(n string) string { return named[n] }))
		})
	}
}

// requireAllValid fails when a fixture rule would be skipped.
func requireAllValid(t *testing.T, rows []SearchRule) {
	t.Helper()
	for _, r := range rows {
		require.NoError(t, r.Validate())
	}
}

func TestKnownSearchRules_AllValid(t *testing.T) {
	requireAllValid(t, KnownSearchRules())
}

// searchOf states the package a search is for: a name, a version, its OS and/or ecosystem.
func searchOf(name, ver string, where ...any) pkg.Package {
	p := pkg.Package{Name: name, Version: ver}
	for _, w := range where {
		switch w := w.(type) {
		case distro.Distro:
			p.Distro = &w
		case syftPkg.Type:
			p.Type = w
		case syftPkg.Language:
			p.Language = w
		}
	}
	return p
}

// nameSearch is a search by p's name: in p's OS, else in its ecosystem.
func nameSearch(p pkg.Package) []vulnerability.Criteria {
	cs := []vulnerability.Criteria{search.ByPackageName(p.Name)}
	if p.Distro != nil {
		cs = append(cs, search.ByDistro(*p.Distro))
	} else {
		cs = append(cs, search.ByEcosystem(p.Language, p.Type))
	}
	return append(cs, search.WithPackage(p))
}

// cpeSearch is a search by a CPE for p, which reads the rows of no OS.
func cpeSearch(p pkg.Package) []vulnerability.Criteria {
	return []vulnerability.Criteria{search.ByCPE(cpe.Must("cpe:2.3:a:vendor:"+p.Name+":*:*:*:*:*:*:*:*", "")), search.WithPackage(p)}
}

// searched describes one search a rewrite returns.
type searched struct {
	// OS is name@version+channels, or name@version(label)+channels with a label version; empty for the
	// rows of no OS
	OS string
	// Ecosystem is the searched ecosystem; empty for a search with no ecosystem criteria
	Ecosystem string
	// Name is the searched name, else "cpe:<vendor>:<product>" for a CPE search
	Name     string
	Ruled    bool
	Priority int
}

func base(os, name string) searched {
	return searched{OS: os, Name: name}
}

func ruled(os, name string, priority int) searched {
	return searched{OS: os, Name: name, Ruled: true, Priority: priority}
}

// eco is s of the ecosystem
func (s searched) eco(ecosystem string) searched {
	s.Ecosystem = ecosystem
	return s
}

func searchesOf(searches [][]vulnerability.Criteria) []searched {
	var out []searched
	for _, cs := range searches {
		sp := splitSearch(cs, pkg.Package{})
		var s searched
		if rs := sp.releases(); len(rs) > 0 {
			d := rs[0]
			s.OS = d.Name() + "@" + d.Version
			if d.Codename != "" {
				s.OS += "(" + d.Codename + ")"
			}
			s.OS += "+" + strings.Join(d.Channels, ",")
		}
		if sp.ecosystemAt >= 0 {
			s.Ecosystem = sp.ecosystem
		}
		switch {
		case sp.nameAt >= 0:
			s.Name = sp.name
		case sp.cpeAt >= 0:
			s.Name = "cpe:" + sp.cpeVendor + ":" + sp.cpeProduct
		}
		if i := slices.IndexFunc(cs, isRuleCriteria); i >= 0 {
			s.Ruled, s.Priority = true, cs[i].(*search.RuleCriteria).Priority
		}
		out = append(out, s)
	}
	return out
}

// rewrites returns the searches to run in place of cs, which is cs itself when no rule applies.
func rewrites(vp vulnerabilityProvider, cs []vulnerability.Criteria) [][]vulnerability.Criteria {
	searches, rewritten := vp.SearchRewrites(pkg.Package{}, cs)
	if !rewritten {
		return [][]vulnerability.Criteria{cs}
	}
	return searches
}

// rewritten describes the searches to run in place of cs (see rewrites).
func rewritten(vp vulnerabilityProvider, cs []vulnerability.Criteria) []searched {
	return searchesOf(rewrites(vp, cs))
}

func notRewritten(t *testing.T, vp vulnerabilityProvider, cs []vulnerability.Criteria) {
	t.Helper()
	searches, rewritten := vp.SearchRewrites(pkg.Package{}, cs)
	assert.False(t, rewritten)
	assert.Nil(t, searches)
}

// rulesProvider fails the test on an invalid rule, which the index would otherwise skip with only a debug
// log.
func rulesProvider(t *testing.T, rows ...SearchRule) vulnerabilityProvider {
	t.Helper()
	requireAllValid(t, rows)
	return vulnerabilityProvider{searchRules: newSearchIndex(rows)}
}

// rewriteCase is a search and the searches its rules run in place of it.
type rewriteCase struct {
	name   string
	rules  []SearchRule
	search []vulnerability.Criteria
	want   []searched
}

// runRewrites runs each case under its rules after shared.
func runRewrites(t *testing.T, cases []rewriteCase, shared ...SearchRule) {
	t.Helper()
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			vp := rulesProvider(t, slices.Concat(shared, tt.rules)...)
			assert.ElementsMatch(t, tt.want, rewritten(vp, tt.search))
		})
	}
}

func TestVulnerabilityProvider_SearchRewrites_KnownRules(t *testing.T) { //nolint:funlen // one case per built-in rule
	rfRedhat := *distro.New(distro.RapidFortRedHat, "9", "")
	rfUbuntu := *distro.New(distro.RapidFortUbuntu, "22.04", "")
	rfDebian := *distro.New(distro.RapidFortDebian, "12", "")
	rfAlpine := *distro.New(distro.RapidFortAlpine, "3.23", "")
	rfRocky := *distro.New(distro.RapidFortRockyLinux, "9", "")
	rfAmazon := *distro.New(distro.RapidFortAmazonLinux, "2023", "")
	apk, deb, rpm := syftPkg.ApkPkg, syftPkg.DebPkg, syftPkg.RpmPkg

	const (
		rh    = "rapidfort-redhat@9+"
		ubu   = "rapidfort-ubuntu@22.04+"
		rocky = "rapidfort-rockylinux@9+"
		amzn  = "rapidfort-amazonlinux@2023+"
	)

	tests := []rewriteCase{
		{
			name:   "rapidfort-redhat rf rebuild marker",
			search: nameSearch(searchOf("curl", "7.76.1-29.el9.rf.1", rfRedhat, rpm)),
			want:   []searched{ruled(rh+"rf", "curl", 30)},
		},
		{
			name:   "rapidfort-redhat fedora dist tag binds the first tag",
			search: nameSearch(searchOf("curl", "7.78.0-3.fc31.fc43", rfRedhat, rpm)),
			want:   []searched{ruled(rh+"fc31", "curl", 20)},
		},
		{
			name:   "a rebuild of a fedora build is in the rf stream alone",
			search: nameSearch(searchOf("curl", "7.78.0-3.fc43.rf.1", rfRedhat, rpm)),
			want:   []searched{ruled(rh+"rf", "curl", 30)},
		},
		{
			name:   "the rebuild marker after the dist tag",
			search: nameSearch(searchOf("rf-pcre2", "10.47-12.rf.fc43", rfRedhat, rpm)),
			want:   []searched{ruled(rh+"rf", "rf-pcre2", 30)},
		},
		{
			name:   "rf- name fallback",
			search: nameSearch(searchOf("rf-scanner", "1.0-1", rfRedhat, rpm)),
			want:   []searched{ruled(rh+"rf", "rf-scanner", 10)},
		},
		{
			// the el9 channel has no rows on release 9: its own el9 builds are channel-less
			name:   "rf- name with a native el version is channel-less",
			search: nameSearch(searchOf("rf-scanner", "1.0-1.el9", rfRedhat, rpm)),
			want:   []searched{base(rh, "rf-scanner"), ruled(rh+"el9", "rf-scanner", 20)},
		},
		{
			name:   "rf- name with another release's el version adds that release's channel",
			search: nameSearch(searchOf("rf-tar", "2:1.35-7.el10_0.2", rfRedhat, rpm)),
			want:   []searched{base(rh, "rf-tar"), ruled(rh+"el10", "rf-tar", 20)},
		},
		{
			name:   "rf- name with a fedora dist tag is in the fedora stream alone",
			search: nameSearch(searchOf("rf-scanner", "1.0-1.fc43", rfRedhat, rpm)),
			want:   []searched{ruled(rh+"fc43", "rf-scanner", 20)},
		},
		{
			name:   "rapidfort-redhat upstream search is dropped",
			search: append(nameSearch(searchOf("krb5", "1.22.2-3.fc43", rfRedhat, rpm)), search.ByArchitecture("src")),
			want:   []searched{},
		},
		{
			name:   "rapidfort-redhat upstream search of a native build is dropped",
			search: append(nameSearch(searchOf("acl", "2.3.1-4.el9", rfRedhat, rpm)), search.ByArchitecture("src")),
			want:   []searched{},
		},
		{
			name:   "rapidfort-redhat upstream search of a point release is dropped",
			search: append(nameSearch(searchOf("acl", "2.3.1-4.el9", *distro.New(distro.RapidFortRedHat, "9.6", ""), rpm)), search.ByArchitecture("src")),
			want:   []searched{},
		},
		{
			name:   "rapidfort-redhat upstream search of an unpublished release is kept: it falls back to rhel",
			search: append(nameSearch(searchOf("acl", "2.2.53-3.el8", *distro.New(distro.RapidFortRedHat, "8", ""), rpm)), search.ByArchitecture("src")),
			want:   []searched{base("rapidfort-redhat@8+", "acl")},
		},
		{
			name:   "rapidfort-redhat upstream search of release 90 is kept: release 9 is not its prefix",
			search: append(nameSearch(searchOf("acl", "2.2.53-3.el8", *distro.New(distro.RapidFortRedHat, "90", ""), rpm)), search.ByArchitecture("src")),
			want:   []searched{base("rapidfort-redhat@90+", "acl")},
		},
		{
			name:   "rapidfort-redhat binary search is routed",
			search: append(nameSearch(searchOf("krb5-libs", "1.22.2-3.fc43", rfRedhat, rpm)), search.ByArchitecture("x86_64")),
			want:   []searched{ruled(rh+"fc43", "krb5-libs", 20)},
		},
		{
			name:   "rapidfort-redhat noarch binary search is routed",
			search: append(nameSearch(searchOf("tzdata", "2026a-1.el9", rfRedhat, rpm)), search.ByArchitecture("noarch")),
			want:   []searched{base(rh, "tzdata"), ruled(rh+"el9", "tzdata", 20)},
		},
		{
			name:   "rapidfort-ubuntu upstream search is kept: its data is keyed by source package",
			search: append(nameSearch(searchOf("curl", "7.81.0-1ubuntu1.15rfubu1", rfUbuntu, deb)), search.ByArchitecture("src")),
			want:   []searched{ruled(ubu+"rf", "curl", 30)},
		},
		{
			name:   "native el version",
			search: nameSearch(searchOf("curl", "7.76.1-29.el9", rfRedhat, rpm)),
			want:   []searched{base(rh, "curl"), ruled(rh+"el9", "curl", 20)},
		},
		{
			name:   "modular el build names no release",
			search: nameSearch(searchOf("nodejs", "1:20.19.5-1.module+el9.7.0+23457+f6a3e1b2", rfRedhat, rpm)),
			want:   []searched{base(rh, "nodejs")},
		},
		{
			name:   "rapidfort-rockylinux rebuild",
			search: nameSearch(searchOf("rf-avahi-autoipd", "0.9~rc2-11.rf", rfRocky, rpm)),
			want:   []searched{ruled(rocky+"rf", "rf-avahi-autoipd", 30)},
		},
		{
			name:   "rapidfort-rockylinux fedora build",
			search: nameSearch(searchOf("curl", "0:8.15.0-5.fc43", rfRocky, rpm)),
			want:   []searched{ruled(rocky+"fc43", "curl", 20)},
		},
		{
			name:   "rapidfort-rockylinux build for another release",
			search: nameSearch(searchOf("rf-tar", "1.35-7.el10_0.2", rfRocky, rpm)),
			want:   []searched{base(rocky, "rf-tar"), ruled(rocky+"el10", "rf-tar", 20)},
		},
		{
			name:   "rapidfort-amazonlinux native build",
			search: nameSearch(searchOf("7zip", "26.01-14.amzn2023.0.1", rfAmazon, rpm)),
			want:   []searched{base(amzn, "7zip"), ruled(amzn+"amzn2023", "7zip", 20)},
		},
		{
			name:   "rapidfort-amazonlinux rf- name with a native version is not in the rf stream",
			search: nameSearch(searchOf("rf-acl", "0:2.4.0-1.amzn2023.0.1", rfAmazon, rpm)),
			want:   []searched{base(amzn, "rf-acl"), ruled(amzn+"amzn2023", "rf-acl", 20)},
		},
		{
			name:   "rapidfort-amazonlinux rf- name fallback",
			search: nameSearch(searchOf("rf-acl", "0:2.4.0-1", rfAmazon, rpm)),
			want:   []searched{ruled(amzn+"rf", "rf-acl", 10)},
		},
		{
			name:   "rapidfort-redhat rules speak only for rpm packages",
			search: nameSearch(searchOf("curl", "7.76.1-29.el9.rf.1", rfRedhat, syftPkg.PythonPkg)),
			want:   []searched{base(rh, "curl")},
		},
		{
			name:   "rapidfort-ubuntu rebuild",
			search: nameSearch(searchOf("curl", "7.81.0-1ubuntu1.15rfubu1", rfUbuntu, deb)),
			want:   []searched{ruled(ubu+"rf", "curl", 30)},
		},
		{
			name:   "rapidfort-ubuntu pre-release rebuild marker",
			search: nameSearch(searchOf("curl", "7.81.0-1rfubuntu1.15~rf.1", rfUbuntu, deb)),
			want:   []searched{ruled(ubu+"rf", "curl", 30)},
		},
		{
			name:   "rapidfort-debian rebuild",
			search: nameSearch(searchOf("curl", "7.88.1-10+rf.1", rfDebian, deb)),
			want:   []searched{ruled("rapidfort-debian@12+rf", "curl", 30)},
		},
		{
			name:   "rapidfort-debian stock build",
			search: nameSearch(searchOf("curl", "7.88.1-10+deb12u5", rfDebian, deb)),
			want:   []searched{base("rapidfort-debian@12+", "curl")},
		},
		{
			name:   "rapidfort-ubuntu stock build",
			search: nameSearch(searchOf("rf-curl", "7.81.0-1ubuntu1.15", rfUbuntu, deb)),
			want:   []searched{base(ubu, "rf-curl")},
		},
		{
			name:   "rapidfort-alpine name search is kept",
			search: nameSearch(searchOf("curl", "8.5.0-r0", rfAlpine, apk)),
			want:   []searched{base("rapidfort-alpine@3.23+", "curl")},
		},
		{
			name:   "rapidfort-alpine CPE search is dropped",
			search: cpeSearch(searchOf("curl", "8.5.0-r0", rfAlpine, apk)),
			want:   []searched{},
		},
		{
			name:   "rapidfort-alpine CPE search of an unpublished release is kept: it falls back to alpine",
			search: cpeSearch(searchOf("curl", "8.5.0-r0", *distro.New(distro.RapidFortAlpine, "3.18", ""), apk)),
			want:   []searched{base("", "cpe:vendor:curl")},
		},
		{
			name:   "rapidfort-alpine rule speaks only for apk packages",
			search: cpeSearch(searchOf("curl", "8.5.0-r0", rfAlpine, syftPkg.NpmPkg)),
			want:   []searched{base("", "cpe:vendor:curl")},
		},
		{
			name:   "stock alpine CPE search reads NVD",
			search: cpeSearch(searchOf("curl", "8.5.0-r0", *distro.New(distro.Alpine, "3.18", ""), apk)),
			want:   []searched{base("", "cpe:vendor:curl")},
		},
	}
	runRewrites(t, tests, KnownSearchRules()...)
}

func TestVulnerabilityProvider_SearchRewrites_KnownRootIORules(t *testing.T) { //nolint:funlen // one case per naming shape
	ubuntu := *distro.New(distro.Ubuntu, "22.04", "")
	alpine := *distro.New(distro.Alpine, "3.18", "")
	apk, deb := syftPkg.ApkPkg, syftPkg.DebPkg
	py, npm, java := syftPkg.PythonPkg, syftPkg.NpmPkg, syftPkg.JavaPkg

	const (
		ubu = "ubuntu@22.04+"
		alp = "alpine@3.18+"
	)

	// cpeOf is a search by the CPE vendor:product for p
	cpeOf := func(vendor, product string, p pkg.Package) []vulnerability.Criteria {
		return []vulnerability.Criteria{search.ByCPE(cpe.Must("cpe:2.3:a:"+vendor+":"+product+":*:*:*:*:*:*:*:*", "")), search.WithPackage(p)}
	}

	tests := []rewriteCase{
		// OS packages: replaced by the upstream name
		{
			name:   "prefixed deb searches its upstream name",
			search: nameSearch(searchOf("rootio-gnupg2", "2.2.27-3ubuntu2.4.root.io.1", ubuntu, deb)),
			want:   []searched{ruled(ubu, "gnupg2", 0)},
		},
		{
			name:   "prefixed apk searches its upstream name",
			search: nameSearch(searchOf("rootio-libuv", "1.44.2-r20071", alpine, apk)),
			want:   []searched{ruled(alp, "libuv", 0)},
		},

		// language packages: upstream name added
		{
			name:   "prefixed python searches its upstream name",
			search: nameSearch(searchOf("rootio-requests", "2.31.0+root.io.1", py)),
			want:   []searched{base("", "rootio-requests").eco("python"), ruled("", "requests", 0).eco("python")},
		},
		{
			name:   "prefixed python with an underscore searches its upstream name",
			search: nameSearch(searchOf("rootio_requests", "2.31.0+root.io.1", py)),
			want:   []searched{base("", "rootio_requests").eco("python"), ruled("", "requests", 0).eco("python")},
		},
		{
			name:   "prefixed npm searches its upstream name",
			search: nameSearch(searchOf("@rootio/semver", "5.7.1-root.io.1", npm)),
			want:   []searched{base("", "@rootio/semver").eco("npm"), ruled("", "semver", 0).eco("npm")},
		},
		{
			name:   "prefixed scoped npm searches its upstream scoped name",
			search: nameSearch(searchOf("@rootio/babel__core", "7.0.0-root.io.1", npm)),
			want:   []searched{base("", "@rootio/babel__core").eco("npm"), ruled("", "@babel/core", 0).eco("npm")},
		},
		{
			name:   "prefixed unscoped npm searches its upstream name",
			search: nameSearch(searchOf("rootio-semver", "5.7.1-root.io.1", npm)),
			want:   []searched{base("", "rootio-semver").eco("npm"), ruled("", "semver", 0).eco("npm")},
		},
		{
			name:   "prefixed java groupID searches its upstream group",
			search: nameSearch(searchOf("io.root.org.springframework:spring-core", "5.3.40-root.io.1", java)),
			want: []searched{base("", "io.root.org.springframework:spring-core").eco("java-archive"),
				ruled("", "org.springframework:spring-core", 0).eco("java-archive")},
		},

		// upstream-named builds: unchanged
		{
			name:   "upstream-named deb",
			search: nameSearch(searchOf("gnupg2", "2.2.27-3ubuntu2.4.root.io.1", ubuntu, deb)),
			want:   []searched{base(ubu, "gnupg2")},
		},
		{
			name:   "upstream-named python",
			search: nameSearch(searchOf("requests", "2.31.0+root.io.1", py)),
			want:   []searched{base("", "requests").eco("python")},
		},

		// CPE searches
		{
			name:   "prefixed apk CPE searches the upstream CPE",
			search: cpeOf("rootio-openssh", "rootio_openssh", searchOf("rootio-openssh", "9.3_p2-r20074", alpine, apk)),
			want:   []searched{base("", "cpe:rootio-openssh:rootio_openssh"), ruled("", "cpe:openssh:openssh", 0)},
		},
		{
			name:   "a CPE prefixed in the product alone is not rewritten",
			search: cpeOf("rootio", "rootio-openssh", searchOf("rootio-openssh", "9.3_p2-r20074", alpine, apk)),
			want:   []searched{base("", "cpe:rootio:rootio-openssh")},
		},
		{
			name:   "a prefixed python package's CPE search is not given a name",
			search: cpeOf("rootio-requests", "rootio-requests", searchOf("rootio-requests", "2.31.0+root.io.1", py)),
			want:   []searched{base("", "cpe:rootio-requests:rootio-requests")},
		},
	}
	runRewrites(t, tests, KnownSearchRules()...)
}

func TestVulnerabilityProvider_SearchRewrites_KnownSealRules(t *testing.T) { //nolint:funlen // one case per naming shape
	py, npm, java, golang, gem := syftPkg.PythonPkg, syftPkg.NpmPkg, syftPkg.JavaPkg, syftPkg.GoModulePkg, syftPkg.GemPkg
	php := syftPkg.PhpComposerPkg

	// sealed is a search of Seal's records alone, by the searched name
	sealed := func(name, ecosystem string) []searched {
		return []searched{ruled("", name, 0).eco(ecosystem)}
	}

	tests := []rewriteCase{
		// renamed packages
		{
			name:   "renamed python",
			search: nameSearch(searchOf("seal-django", "4.2.8+sp1", py)),
			want:   sealed("seal-django", "python-seal"),
		},
		{
			name:   "renamed java",
			search: nameSearch(searchOf("seal.sp1.org.apache.logging.log4j:log4j-core", "2.14.1", java)),
			want:   sealed("seal.sp1.org.apache.logging.log4j:log4j-core", "java-archive-seal"),
		},
		{
			name:   "renamed java of a private sealed patch",
			search: nameSearch(searchOf("seal.sp1p1.struts:struts", "1.1", java)),
			want:   sealed("seal.sp1p1.struts:struts", "java-archive-seal"),
		},
		{
			name:   "renamed npm",
			search: nameSearch(searchOf("@seal-security/ejs", "3.1.8-sp1", npm)),
			want:   sealed("@seal-security/ejs", "npm-seal"),
		},
		{
			name:   "renamed go",
			search: nameSearch(searchOf("sealsecurity.io/golang.org/x/net", "v0.26.0-sp1", golang)),
			want:   sealed("sealsecurity.io/golang.org/x/net", "go-module-seal"),
		},
		{
			name:   "renamed gem",
			search: nameSearch(searchOf("seal-rack", "2.0.7.0.1.sp1", gem)),
			want:   sealed("seal-rack", "gem-seal"),
		},

		// upstream-named packages with a sealed version
		{
			name:   "python with a sealed version",
			search: nameSearch(searchOf("django", "4.2.8+sp1", py)),
			want:   sealed("django", "python-seal"),
		},
		{
			name:   "python with a private sealed version",
			search: nameSearch(searchOf("django", "4.2.8+sp1p1", py)),
			want:   sealed("django", "python-seal"),
		},
		{
			name:   "packagist with a sealed version",
			search: nameSearch(searchOf("phpseclib/phpseclib", "3.0.23+sp1", php)),
			want:   sealed("phpseclib/phpseclib", "php-composer-seal"),
		},
		{
			name:   "java with a sealed version",
			search: nameSearch(searchOf("org.eclipse.jetty:jetty-http", "9.4.48+sp1", java)),
			want:   sealed("org.eclipse.jetty:jetty-http", "java-archive-seal"),
		},

		// upstream-named npm, go and gem packages with a sealed version: unchanged, as Seal's records of
		// them are stored with the upstream records
		{
			name:   "npm with a sealed version",
			search: nameSearch(searchOf("ejs", "3.1.8-sp1", npm)),
			want:   []searched{base("", "ejs").eco("npm")},
		},
		{
			name:   "go with a sealed version",
			search: nameSearch(searchOf("golang.org/x/crypto", "v0.26.0-sp1", golang)),
			want:   []searched{base("", "golang.org/x/crypto").eco("go-module")},
		},
		{
			name:   "gem with a sealed version",
			search: nameSearch(searchOf("rack", "2.0.7.0.1.sp1", gem)),
			want:   []searched{base("", "rack").eco("gem")},
		},
		{
			name:   "CPE search of an npm package with a sealed version",
			search: cpeSearch(searchOf("ejs", "3.1.8-sp1", npm)),
			want:   []searched{base("", "cpe:vendor:ejs")},
		},

		// upstream builds: unchanged
		{
			name:   "upstream python",
			search: nameSearch(searchOf("django", "4.2.8", py)),
			want:   []searched{base("", "django").eco("python")},
		},
		{
			name:   "upstream packagist",
			search: nameSearch(searchOf("phpseclib/phpseclib", "3.0.23", php)),
			want:   []searched{base("", "phpseclib/phpseclib").eco("php-composer")},
		},
		{
			name:   "CPE search of a packagist package with a sealed version",
			search: cpeSearch(searchOf("phpseclib/phpseclib", "3.0.23+sp1", php)),
			want:   []searched{},
		},
		{
			name:   "python with another local version",
			search: nameSearch(searchOf("torch", "2.3.0+cpu", py)),
			want:   []searched{base("", "torch").eco("python")},
		},
		{
			name:   "a seal- prefixed npm package is not Seal's",
			search: nameSearch(searchOf("seal-utils", "1.0.0", npm)),
			want:   []searched{base("", "seal-utils").eco("npm")},
		},
		{
			name:   "a java group starting seal. without a sealed patch is not Seal's",
			search: nameSearch(searchOf("seal.example:lib", "1.0.0", java)),
			want:   []searched{base("", "seal.example:lib").eco("java-archive")},
		},

		// CPE searches of sealed packages are dropped
		{
			name:   "CPE search of a python package with a sealed version",
			search: cpeSearch(searchOf("django", "4.2.8+sp1", py)),
			want:   []searched{},
		},
		{
			name:   "CPE search of a renamed npm package",
			search: cpeSearch(searchOf("@seal-security/ejs", "3.1.8-sp1", npm)),
			want:   []searched{},
		},
		{
			name:   "CPE search of an upstream python package",
			search: cpeSearch(searchOf("django", "4.2.8", py)),
			want:   []searched{base("", "cpe:vendor:django")},
		},
	}
	runRewrites(t, tests, KnownSearchRules()...)
}

// One case per replacement a rule can make, each reached by the searched package alone.
func TestVulnerabilityProvider_SearchRewrites_NamedOSIsExact(t *testing.T) {
	alma := *distro.New(distro.AlmaLinux, "9", "")
	vp := rulesProvider(t,
		SearchRule{Action: SearchRuleAdd, MatchDistroName: "almalinux", MatchEcosystem: "rpm", ReplacementDistroName: ptr("almalinux"), Priority: 10},
		SearchRule{Action: SearchRuleAdd, MatchDistroName: "almalinux", MatchEcosystem: "rpm", ReplacementChannel: ptr("x"), Priority: 5},
	)
	searches := rewrites(vp, nameSearch(searchOf("curl", "1.0-1.el9", alma, syftPkg.RpmPkg)))

	// by the priority each search carries, 0 for the base search
	exact := map[int]bool{}
	for _, set := range searches {
		priority, isExact := 0, false
		for _, c := range set {
			switch c := c.(type) {
			case *search.DistroCriteria:
				isExact = c.Exact
			case *search.RuleCriteria:
				priority = c.Priority
			}
		}
		exact[priority] = isExact
	}
	// the OS a rule names is searched as named, not under its alias (rhel), so it is a search of its
	// own rather than the searched one; a channel of the searched OS keeps its aliasing
	assert.Equal(t, map[int]bool{0: false, 10: true, 5: false}, exact)
}

func TestVulnerabilityProvider_SearchRewrites_Replacements(t *testing.T) { //nolint:funlen // one case per replacement type
	rfRedhat := *distro.New(distro.RapidFortRedHat, "9.4", "")
	deb := *distro.New(distro.Debian, "12", "")
	deb.Channels = []string{"x"}
	debBookworm := *distro.New(distro.Debian, "12", "bookworm")
	alp := *distro.New(distro.Alpine, "3.21", "")
	debEco := syftPkg.DebPkg

	const (
		rh    = "rapidfort-redhat@9.4+"
		debX  = "debian@12+x"
		debNo = "debian@12+"
	)

	tests := []rewriteCase{
		{
			name:   "channel: literal, the searched OS version kept",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchDistroName: "rapidfort-redhat", MatchPackageVersion: `.*\.rf`, ReplacementChannel: ptr("rf")}},
			search: nameSearch(searchOf("curl", "1.0-1.rf", rfRedhat)),
			want:   []searched{base(rh, "curl"), ruled(rh+"rf", "curl", 0)},
		},
		{
			name:   "channel: matched by the searched OS's channel",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchDistroName: "debian", MatchDistroChannel: "x", MatchEcosystem: "deb", ReplacementChannel: ptr(""), Priority: -10}},
			search: nameSearch(searchOf("curl", "1.0-1", deb, debEco)),
			want:   []searched{base(debX, "curl"), ruled(debNo, "curl", -10)},
		},
		{
			name:   "channel: a channel the searched OS lacks does not match",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchDistroName: "debian", MatchDistroChannel: "y", MatchEcosystem: "deb", ReplacementChannel: ptr("")}},
			search: nameSearch(searchOf("curl", "1.0-1", deb, debEco)),
			want:   []searched{base(debX, "curl")},
		},
		{
			name:   "channel: the first match of a lazy named group",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchDistroName: "rapidfort-redhat", MatchPackageVersion: `.*?\.fc(?P<v>\d+).*`, ReplacementChannel: ptr("fc${v}")}},
			search: nameSearch(searchOf("curl", "1.0-1.fc31.fc43", rfRedhat)),
			want:   []searched{base(rh, "curl"), ruled(rh+"fc31", "curl", 0)},
		},
		{
			name:   "channel: named group of the distro version pattern",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchDistroName: "rapidfort-redhat", MatchDistroVersion: `(?P<major>\d+)(?:\..*)?`, MatchPackageName: `rf-.*`, ReplacementChannel: ptr("el${major}")}},
			search: nameSearch(searchOf("rf-curl", "1.0-1", rfRedhat)),
			want:   []searched{base(rh, "rf-curl"), ruled(rh+"el9", "rf-curl", 0)},
		},
		{
			name:   "channel: named group of the name pattern",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchDistroName: "rapidfort-redhat", MatchPackageName: `(?P<stream>rf|fips)-.*`, ReplacementChannel: ptr("${stream}")}},
			search: nameSearch(searchOf("fips-openssl", "3.0-1", rfRedhat)),
			want:   []searched{base(rh, "fips-openssl"), ruled(rh+"fips", "fips-openssl", 0)},
		},
		{
			name:   "channel: an empty expansion selects the channel-less rows",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchDistroName: "debian", MatchPackageVersion: `.*?(?:\+(?P<ch>rf))?`, ReplacementChannel: ptr("${ch}")}},
			search: nameSearch(searchOf("curl", "1.0-1", deb)),
			want:   []searched{base(debX, "curl"), ruled(debNo, "curl", 0)},
		},
		{
			name:   "package name: a field the index matched",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchDistroName: "rapidfort-redhat", MatchPackageName: "curl", ReplacementPackageName: "rf-${package_name}"}},
			search: nameSearch(searchOf("curl", "1.0-1", rfRedhat)),
			want:   []searched{base(rh, "curl"), ruled(rh, "rf-curl", 0)},
		},
		{
			name:   "channel: a field matched by a regex",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchDistroName: "rapidfort-redhat", MatchDistroVersion: `9\..*`, MatchPackageName: `rf-.*`, ReplacementChannel: ptr("el${distro_version}")}},
			search: nameSearch(searchOf("rf-curl", "1.0-1", rfRedhat)),
			want:   []searched{base(rh, "rf-curl"), ruled(rh+"el9.4", "rf-curl", 0)},
		},
		{
			name:   "distro name: literal, on an OS search; the OS version kept, channels dropped",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchEcosystem: "deb", MatchPackageVersion: `.*[.-]echo.*`, ReplacementDistroName: ptr("echo")}},
			search: nameSearch(searchOf("curl", "7.88.1-10+deb12u5.echo1", deb, debEco)),
			want:   []searched{base(debX, "curl"), ruled("echo@12+", "curl", 0)},
		},
		{
			name:   "distro name: literal, on an ecosystem search, which it adds to",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchEcosystem: "deb", MatchPackageVersion: `.*[.-]echo.*`, ReplacementDistroName: ptr("echo")}},
			search: nameSearch(searchOf("curl", "7.88.1-10+deb12u5.echo1", debEco)),
			want:   []searched{base("", "curl").eco("deb"), ruled("echo@+", "curl", 0).eco("deb")},
		},
		{
			name:   "distro name: named group",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchEcosystem: "deb", MatchPackageVersion: `.*[.+-](?P<vendor>echo|minimus)\d*`, ReplacementDistroName: ptr("${vendor}")}},
			search: nameSearch(searchOf("curl", "7.88.1-10+deb12u5.echo1", deb, debEco)),
			want:   []searched{base(debX, "curl"), ruled("echo@12+", "curl", 0)},
		},
		{
			name:   "distro version: empty, on an OS search, searches the version-less rows",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchEcosystem: "deb", MatchPackageVersion: `.*[.-]echo.*`, ReplacementDistroName: ptr("echo"), ReplacementDistroVersion: ptr("")}},
			search: nameSearch(searchOf("curl", "7.88.1-10+deb12u5.echo1", deb, debEco)),
			want:   []searched{base(debX, "curl"), ruled("echo@+", "curl", 0)},
		},
		{
			name:   "distro version: on an ecosystem search",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchEcosystem: "deb", MatchPackageVersion: `.*[.-]echo.*`, ReplacementDistroName: ptr("echo"), ReplacementDistroVersion: ptr("1")}},
			search: nameSearch(searchOf("curl", "7.88.1-10+deb12u5.echo1", debEco)),
			want:   []searched{base("", "curl").eco("deb"), ruled("echo@1+", "curl", 0).eco("deb")},
		},
		{
			name:   "distro version: named group, of the searched OS",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchDistroName: "debian", MatchPackageVersion: `.*\+deb(?P<v>\d+)u\d+`, ReplacementDistroVersion: ptr("${v}")}},
			search: nameSearch(searchOf("curl", "7.88.1-10+deb11u5", deb)),
			want:   []searched{base(debX, "curl"), ruled("debian@11+", "curl", 0)},
		},
		{
			name:   "distro label version: literal, the searched OS version kept",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchDistroName: "debian", MatchEcosystem: "deb", ReplacementDistroLabelVersion: ptr("bookworm")}},
			search: nameSearch(searchOf("curl", "1.0-1", deb, debEco)),
			want:   []searched{base(debX, "curl"), ruled("debian@12(bookworm)+", "curl", 0)},
		},
		{
			name:   "distro label version: with an empty version, searches the label alone",
			rules:  []SearchRule{{Action: SearchRuleReplace, MatchDistroName: "alpine", MatchPackageVersion: `.*_alpha.*`, ReplacementDistroVersion: ptr(""), ReplacementDistroLabelVersion: ptr("edge")}},
			search: nameSearch(searchOf("busybox", "1.37.0_alpha1-r0", alp)),
			want:   []searched{ruled("alpine@(edge)+", "busybox", 0)},
		},
		{
			name:   "distro label version: with a distro name, on an ecosystem search",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchEcosystem: "apk", MatchPackageVersion: `.*_alpha.*`, ReplacementDistroName: ptr("alpine"), ReplacementDistroLabelVersion: ptr("edge")}},
			search: nameSearch(searchOf("busybox", "1.37.0_alpha1-r0", syftPkg.ApkPkg)),
			want:   []searched{base("", "busybox").eco("apk"), ruled("alpine@(edge)+", "busybox", 0).eco("apk")},
		},
		{
			name:   "distro label version: named group",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchDistroName: "debian", MatchPackageVersion: `.*~(?P<label>[a-z]+)\d*`, ReplacementDistroVersion: ptr(""), ReplacementDistroLabelVersion: ptr("${label}")}},
			search: nameSearch(searchOf("curl", "1.0-1~bookworm1", deb)),
			want:   []searched{base(debX, "curl"), ruled("debian@(bookworm)+", "curl", 0)},
		},
		{
			name:   "distro label version: empty, drops the searched label",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchDistroName: "debian", MatchEcosystem: "deb", ReplacementDistroLabelVersion: ptr("")}},
			search: nameSearch(searchOf("curl", "1.0-1", debBookworm, debEco)),
			want:   []searched{base("debian@12(bookworm)+", "curl"), ruled(debNo, "curl", 0)},
		},
		{
			name:   "distro name and channel together",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchDistroName: "debian", MatchPackageVersion: `.*\+(?P<vendor>echo)(?P<n>\d+)`, ReplacementDistroName: ptr("${vendor}"), ReplacementChannel: ptr("v${n}")}},
			search: nameSearch(searchOf("curl", "1.0-1+echo2", deb)),
			want:   []searched{base(debX, "curl"), ruled("echo@12+v2", "curl", 0)},
		},
		{
			name:   "no OS: a name search of the rows of no OS",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchDistroName: "debian", MatchPackageName: `curl`, ReplacementDistroName: ptr("")}},
			search: nameSearch(searchOf("curl", "1.0-1", deb)),
			want:   []searched{base(debX, "curl"), ruled("", "curl", 0)},
		},
		{
			name:   "no OS: on a CPE search, which already reads no OS, a no-op",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchDistroName: "debian", MatchEcosystem: "deb", ReplacementDistroName: ptr("")}},
			search: cpeSearch(searchOf("curl", "1.0-1", deb, debEco)),
			want:   []searched{base("", "cpe:vendor:curl")},
		},
		{
			name: "a CPE search: an OS rule modifies the package's OS",
			rules: []SearchRule{
				{Action: SearchRuleReplace, MatchDistroName: "debian", MatchPackageVersion: `.*\+rf.*`, ReplacementChannel: ptr("rf"), Priority: 30},
				{Action: SearchRuleAdd, MatchDistroName: "debian", MatchEcosystem: "deb", ReplacementDistroName: ptr(""), Priority: 5},
			},
			search: cpeSearch(searchOf("curl", "1.0-1+rf1", deb, debEco)),
			want:   []searched{base("", "cpe:vendor:curl"), ruled("debian@12+rf", "cpe:vendor:curl", 30)},
		},
		{
			name:   "a CPE search: a drop rule drops it",
			rules:  []SearchRule{{Action: SearchRuleDrop, MatchDistroName: "debian", MatchCPEProduct: "curl"}},
			search: cpeSearch(searchOf("curl", "1.0-1+rf1", deb, debEco)),
			want:   []searched{},
		},
		{
			name: "replace and add: the add rule keeps the searched OS",
			rules: []SearchRule{
				{Action: SearchRuleReplace, MatchDistroName: "debian", MatchPackageName: "curl", ReplacementChannel: ptr("rf"), Priority: 30},
				{Action: SearchRuleAdd, MatchDistroName: "debian", MatchPackageName: "curl", ReplacementChannel: ptr("y"), Priority: 5},
			},
			search: nameSearch(searchOf("curl", "1.0-1", deb)),
			want:   []searched{base(debX, "curl"), ruled("debian@12+rf", "curl", 30), ruled("debian@12+y", "curl", 5)},
		},
		{
			name: "replace and add: the searched OS kept once by several add rules",
			rules: []SearchRule{
				{Action: SearchRuleReplace, MatchDistroName: "debian", MatchPackageName: "curl", ReplacementChannel: ptr("rf"), Priority: 30},
				{Action: SearchRuleAdd, MatchDistroName: "debian", MatchPackageName: "curl", ReplacementChannel: ptr("y"), Priority: 5},
				{Action: SearchRuleAdd, MatchDistroName: "debian", MatchPackageName: "curl", ReplacementChannel: ptr("z"), Priority: 5},
			},
			search: nameSearch(searchOf("curl", "1.0-1", deb)),
			want:   []searched{base(debX, "curl"), ruled("debian@12+rf", "curl", 30), ruled("debian@12+y", "curl", 5), ruled("debian@12+z", "curl", 5)},
		},
		{
			name: "drop and add: the drop rule drops the searched OS",
			rules: []SearchRule{
				{Action: SearchRuleDrop, MatchDistroName: "debian", MatchPackageName: "curl"},
				{Action: SearchRuleAdd, MatchDistroName: "debian", MatchPackageName: "curl", ReplacementChannel: ptr("y"), Priority: 5},
			},
			search: nameSearch(searchOf("curl", "1.0-1", deb)),
			want:   []searched{ruled("debian@12+y", "curl", 5)},
		},
		{
			name:   "package name: named group of a regex name pattern",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchDistroName: "debian", MatchPackageName: `rf-(?P<base>.+)`, ReplacementPackageName: "${base}"}},
			search: nameSearch(searchOf("rf-curl", "1.0-1", deb)),
			want:   []searched{base(debX, "rf-curl"), ruled(debX, "curl", 0)},
		},
		{
			name:   "package name: named group, on an ecosystem search",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchEcosystem: "python", MatchPackageName: `vendor[-_](?P<upstream>.+)`, ReplacementPackageName: "${upstream}"}},
			search: nameSearch(searchOf("vendor-requests", "2.31.0", syftPkg.PythonPkg)),
			want:   []searched{base("", "vendor-requests").eco("python"), ruled("", "requests", 0).eco("python")},
		},
		{
			name:   "package name: named group of the version pattern",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchEcosystem: "java-archive", MatchPackageName: `.*`, MatchPackageVersion: `.*\.(?P<flavor>jre\d+)`, ReplacementPackageName: "${package_name}-${flavor}"}},
			search: nameSearch(searchOf("guava", "32.1.3.jre8", syftPkg.JavaPkg)),
			want:   []searched{base("", "guava").eco("java-archive"), ruled("", "guava-jre8", 0).eco("java-archive")},
		},
		{
			name:   "package name: added to a CPE search, which has none",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchEcosystem: "python", MatchPackageName: `vendor[-_](?P<upstream>.+)`, ReplacementPackageName: "${upstream}"}},
			search: cpeSearch(searchOf("vendor-requests", "2.31.0", syftPkg.PythonPkg)),
			want:   []searched{base("", "cpe:vendor:vendor-requests"), ruled("", "requests", 0)},
		},
		{
			name: "package name: the searched name is not added",
			rules: []SearchRule{
				{Action: SearchRuleAdd, MatchDistroName: "debian", MatchPackageName: `(?P<head>cu)rl`, ReplacementPackageName: "rf-${head}"},
				{Action: SearchRuleAdd, MatchDistroName: "debian", MatchPackageName: `cu(?P<rest>rl)`, ReplacementPackageName: "cu${rest}"},
			},
			search: nameSearch(searchOf("curl", "1.0-1", deb)),
			want:   []searched{base(debX, "curl"), ruled(debX, "rf-cu", 0)},
		},
	}
	runRewrites(t, tests)
}

func TestVulnerabilityProvider_SearchRewrites_Ecosystem(t *testing.T) { //nolint:funlen // one case per rule shape
	deb := *distro.New(distro.Debian, "12", "")
	py := syftPkg.PythonPkg
	const asdfVersion = `.*\+asdf\.\d+`

	tests := []rewriteCase{
		{
			name:   "literal, on an ecosystem search, which it adds to",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchEcosystem: "python", MatchPackageVersion: asdfVersion, ReplacementEcosystem: "python-asdf"}},
			search: nameSearch(searchOf("requests", "2.31.0+asdf.1", py)),
			want:   []searched{base("", "requests").eco("python"), ruled("", "requests", 0).eco("python-asdf")},
		},
		{
			name:   "a reference to the matched ecosystem",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchEcosystem: "python", MatchPackageVersion: asdfVersion, ReplacementEcosystem: "${ecosystem}-asdf"}},
			search: nameSearch(searchOf("requests", "2.31.0+asdf.1", py)),
			want:   []searched{base("", "requests").eco("python"), ruled("", "requests", 0).eco("python-asdf")},
		},
		{
			name:   "a named group of the version pattern",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchEcosystem: "python", MatchPackageVersion: `.*\+(?P<vendor>asdf|qwer)\.\d+`, ReplacementEcosystem: "${ecosystem}-${vendor}"}},
			search: nameSearch(searchOf("requests", "2.31.0+qwer.3", py)),
			want:   []searched{base("", "requests").eco("python"), ruled("", "requests", 0).eco("python-qwer")},
		},
		{
			name: "with a package name substitution, as one search",
			rules: []SearchRule{{Action: SearchRuleAdd, MatchEcosystem: "python", MatchPackageName: `asdf-(?P<base>.+)`,
				ReplacementPackageName: "${base}", ReplacementEcosystem: "python-asdf"}},
			search: nameSearch(searchOf("asdf-requests", "2.31.0", py)),
			want:   []searched{base("", "asdf-requests").eco("python"), ruled("", "requests", 0).eco("python-asdf")},
		},
		{
			name:   "replace: the rule's ecosystem alone is searched",
			rules:  []SearchRule{{Action: SearchRuleReplace, MatchEcosystem: "python", MatchPackageVersion: asdfVersion, ReplacementEcosystem: "python-asdf", Priority: 10}},
			search: nameSearch(searchOf("requests", "2.31.0+asdf.1", py)),
			want:   []searched{ruled("", "requests", 10).eco("python-asdf")},
		},
		{
			name:   "the searched ecosystem changes nothing",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchEcosystem: "python", MatchPackageVersion: asdfVersion, ReplacementEcosystem: "PYTHON"}},
			search: nameSearch(searchOf("requests", "2.31.0+asdf.1", py)),
			want:   []searched{base("", "requests").eco("python")},
		},
		{
			name:   "an upstream build's version does not match",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchEcosystem: "python", MatchPackageVersion: asdfVersion, ReplacementEcosystem: "python-asdf"}},
			search: nameSearch(searchOf("requests", "2.31.0", py)),
			want:   []searched{base("", "requests").eco("python")},
		},
		{
			name:   "added to a distro search, which has none",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchEcosystem: "deb", MatchPackageVersion: `.*\.asdf\d+`, ReplacementEcosystem: "deb-asdf"}},
			search: nameSearch(searchOf("curl", "7.88.1-10.asdf1", deb, syftPkg.DebPkg)),
			want:   []searched{base("debian@12+", "curl"), ruled("debian@12+", "curl", 0).eco("deb-asdf")},
		},
		{
			name: "on a distro search, the rule's OS and ecosystem are both applied",
			rules: []SearchRule{{Action: SearchRuleAdd, MatchEcosystem: "deb", MatchPackageVersion: `.*\.asdf\d+`,
				ReplacementEcosystem: "deb-asdf", ReplacementDistroName: ptr("asdf")}},
			search: nameSearch(searchOf("curl", "7.88.1-10.asdf1", deb, syftPkg.DebPkg)),
			want:   []searched{base("debian@12+", "curl"), ruled("asdf@12+", "curl", 0).eco("deb-asdf")},
		},
		{
			name:   "added to a CPE search, which has none",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchEcosystem: "python", MatchPackageVersion: asdfVersion, ReplacementEcosystem: "python-asdf"}},
			search: cpeSearch(searchOf("requests", "2.31.0+asdf.1", py)),
			want:   []searched{base("", "cpe:vendor:requests"), ruled("", "cpe:vendor:requests", 0).eco("python-asdf")},
		},
	}
	runRewrites(t, tests)
}

func TestVulnerabilityProvider_SearchRewrites_EcosystemKeepsLanguage(t *testing.T) {
	vp := rulesProvider(t, SearchRule{Action: SearchRuleReplace, MatchEcosystem: "python", ReplacementEcosystem: "python-asdf"})
	p := pkg.Package{Name: "requests", Version: "2.31.0", Type: syftPkg.PythonPkg, Language: syftPkg.Python}
	cs := []vulnerability.Criteria{search.ByEcosystem(p.Language, p.Type), search.ByPackageName(p.Name), search.WithPackage(p)}

	searches := rewrites(vp, cs)
	require.Len(t, searches, 1)
	sp := splitSearch(searches[0], pkg.Package{})
	require.GreaterOrEqual(t, sp.ecosystemAt, 0)
	eco := sp.all[sp.ecosystemAt].(*search.EcosystemCriteria)
	assert.Equal(t, syftPkg.Python, eco.Language)
	assert.Equal(t, syftPkg.Type("python-asdf"), eco.PackageType)
}

// A rule stored in the DB can send a language package's search to another ecosystem: rows stored under
// it are found by the rule's search alone, never by the base search.
func TestVulnerabilityProvider_SearchRules_LanguagePackageUnderReplacementEcosystem(t *testing.T) {
	const (
		pkgName = "com.fasterxml.woodstox:woodstox-core"
		nakID   = "ASDF-2026-0001"
	)
	dir := t.TempDir()
	w, err := NewWriter(Config{DBDirPath: dir})
	require.NoError(t, err)

	now := time.Now()
	provider := &Provider{ID: "asdf", Version: "1", Processor: "test", DateCaptured: &now}
	vuln := &VulnerabilityHandle{
		Name:       nakID,
		ProviderID: provider.ID,
		Provider:   provider,
		BlobValue:  &VulnerabilityBlob{ID: nakID, Aliases: []string{"GHSA-3f7h-mf4q-vrm4"}},
	}
	require.NoError(t, w.AddVulnerabilities(vuln))
	require.NoError(t, w.AddUnaffectedPackages(&UnaffectedPackageHandle{
		Vulnerability: vuln,
		Package:       &Package{Ecosystem: "java-archive-asdf", Name: pkgName},
		BlobValue: &PackageBlob{
			CVEs:   []string{"GHSA-3f7h-mf4q-vrm4"},
			Ranges: []Range{{Version: Version{Type: "maven", Constraint: ">= 6.0.3.asdf-00001"}}},
		},
	}))
	// the rule is read back from the DB, so ReplacementEcosystem must persist
	require.NoError(t, w.(*store).db.Create(&SearchRule{
		Action: SearchRuleAdd, MatchEcosystem: string(syftPkg.JavaPkg), MatchPackageVersion: `.*[.-]asdf-\d+`,
		ReplacementEcosystem: "${ecosystem}-asdf",
	}).Error)
	log.CloseAndLogError(w, dir)

	vp, ok := NewVulnerabilityProvider(setupReadOnlyTestStore(t, dir)).(*vulnerabilityProvider)
	require.True(t, ok)

	// the IDs each search the rules run for a language package at version finds
	found := func(t *testing.T, version string) [][]string {
		t.Helper()
		p := pkg.Package{Name: pkgName, Version: version, Type: syftPkg.JavaPkg, Language: syftPkg.Java}
		cs := []vulnerability.Criteria{
			search.ByEcosystem(p.Language, p.Type), search.ByPackageName(pkgName), search.WithPackage(p), search.ForUnaffected(),
		}
		var out [][]string
		for _, s := range rewrites(*vp, cs) {
			vulns, err := vp.FindVulnerabilities(s...)
			require.NoError(t, err)
			ids := []string{}
			for _, v := range vulns {
				ids = append(ids, v.ID)
			}
			out = append(out, ids)
		}
		return out
	}

	t.Run("a downstream build: the rule's search finds the row, the base search does not", func(t *testing.T) {
		require.ElementsMatch(t, [][]string{{nakID}, {}}, found(t, "6.0.3.asdf-00001"))
	})

	t.Run("an upstream build: no rule applies and the row is not found", func(t *testing.T) {
		require.Equal(t, [][]string{{}}, found(t, "6.0.3"))
	})
}

func TestVulnerabilityProvider_SearchRewrites_Package(t *testing.T) { //nolint:funlen // one case per package shape
	rfRedhat := *distro.New(distro.RapidFortRedHat, "9", "")
	const rh = "rapidfort-redhat@9+"
	vp := rulesProvider(t, SearchRule{Action: SearchRuleAdd, MatchDistroName: "rapidfort-redhat", MatchPackageName: `curl`, MatchPackageVersion: `.*\.rf`, ReplacementChannel: ptr("rf")})

	t.Run("no rule applies: cs is searched as is", func(t *testing.T) {
		cs := nameSearch(searchOf("curl", "1.0-1", rfRedhat))
		notRewritten(t, vp, cs)
	})

	t.Run("a pattern on a value the search does not state does not match", func(t *testing.T) {
		for _, cs := range [][]vulnerability.Criteria{
			nameSearch(searchOf("curl", "", rfRedhat)),
			nameSearch(searchOf("", "1.0-1.rf", rfRedhat)),
			nameSearch(searchOf("curl", "1.0-1.rf")),
		} {
			notRewritten(t, vp, cs)
		}
	})

	t.Run("an ecosystem search gains the package's OS under the rule's", func(t *testing.T) {
		p := searchOf("curl", "1.0-1.rf", rfRedhat)
		cs := []vulnerability.Criteria{search.ByPackageName("curl"), search.ByEcosystem("", syftPkg.RpmPkg), search.WithPackage(p)}
		assert.ElementsMatch(t, []searched{base("", "curl").eco("rpm"), ruled(rh+"rf", "curl", 0).eco("rpm")}, rewritten(vp, cs))
	})

	t.Run("with no OS on the search or its package, the OS the rule names is searched", func(t *testing.T) {
		vp := rulesProvider(t, SearchRule{Action: SearchRuleAdd, MatchEcosystem: "rpm", MatchPackageName: `curl`,
			ReplacementDistroName: ptr("rapidfort-redhat"), ReplacementDistroVersion: ptr("9")})
		p := searchOf("curl", "1.0-1.rf", syftPkg.RpmPkg)
		cs := []vulnerability.Criteria{search.ByPackageName("curl"), search.ByEcosystem("", syftPkg.RpmPkg), search.WithPackage(p)}
		assert.ElementsMatch(t, []searched{base("", "curl").eco("rpm"), ruled(rh, "curl", 0).eco("rpm")}, rewritten(vp, cs))
	})

	t.Run("the package falls back to the one given when the search states none", func(t *testing.T) {
		p := searchOf("curl", "1.0-1.rf", rfRedhat)
		cs := []vulnerability.Criteria{search.ByPackageName("curl"), search.ByDistro(rfRedhat)}
		searches, ok := vp.SearchRewrites(p, cs)
		require.True(t, ok)
		assert.ElementsMatch(t, []searched{base(rh, "curl"), ruled(rh+"rf", "curl", 0)}, searchesOf(searches))
	})

	t.Run("the ecosystem falls back to the language", func(t *testing.T) {
		vp := rulesProvider(t, SearchRule{Action: SearchRuleAdd, MatchEcosystem: "python", MatchPackageName: `vendor-(?P<upstream>.+)`, ReplacementPackageName: "${upstream}"})
		got := rewritten(vp, nameSearch(searchOf("vendor-requests", "", syftPkg.Python)))
		assert.ElementsMatch(t, []searched{base("", "vendor-requests").eco("python"), ruled("", "requests", 0).eco("python")}, got)
	})

	t.Run("exclude patterns reject only a present subject", func(t *testing.T) {
		vp := rulesProvider(t, SearchRule{Action: SearchRuleAdd, MatchDistroName: "rapidfort-redhat", MatchPackageName: `rf-.*`, ExcludePackageName: `rf-skip`, ExcludePackageVersion: `.*\.el\d+`, ReplacementChannel: ptr("rf")})
		assert.Len(t, rewritten(vp, nameSearch(searchOf("rf-curl", "1.0-1", rfRedhat))), 2)
		assert.Len(t, rewritten(vp, nameSearch(searchOf("rf-curl", "", rfRedhat))), 2, "no version to exclude")
		assert.Len(t, rewritten(vp, nameSearch(searchOf("rf-curl", "1.0-1.el9", rfRedhat))), 1)
		assert.Len(t, rewritten(vp, nameSearch(searchOf("rf-skip", "1.0-1", rfRedhat))), 1)
	})

	t.Run("the distro version matches the release, then the label", func(t *testing.T) {
		vp := rulesProvider(t, SearchRule{Action: SearchRuleAdd, MatchDistroName: "ubuntu", MatchDistroVersion: `(?P<code>jammy)`, MatchPackageName: `.*`, ReplacementChannel: ptr("${code}-rf")})
		ubuntu := *distro.New(distro.Ubuntu, "22.04", "jammy")
		got := rewritten(vp, nameSearch(searchOf("curl", "", ubuntu)))
		assert.Contains(t, got, ruled("ubuntu@22.04(jammy)+jammy-rf", "curl", 0))
	})

	t.Run("a match type reference resolves to the search's first value of it", func(t *testing.T) {
		vp := rulesProvider(t, SearchRule{Action: SearchRuleAdd, MatchDistroName: "ubuntu", MatchDistroVersion: `jammy`, MatchPackageName: `.*`, ReplacementChannel: ptr("${distro_version}-rf")})
		jammy := *distro.New(distro.Ubuntu, "22.04", "jammy")
		assert.Contains(t, rewritten(vp, nameSearch(searchOf("curl", "", jammy))), ruled("ubuntu@22.04(jammy)+22.04-rf", "curl", 0),
			"the release, though only the label matched: a named group captures the label")
	})

	t.Run("every matching rule applies, at its priority", func(t *testing.T) {
		vp := rulesProvider(t,
			SearchRule{Action: SearchRuleAdd, MatchDistroName: "rapidfort-redhat", MatchPackageName: `curl`, ReplacementChannel: ptr("a"), Priority: 2},
			SearchRule{Action: SearchRuleAdd, MatchDistroName: "rapidfort-redhat", MatchPackageName: `curl`, ReplacementChannel: ptr("b"), Priority: 1},
		)
		got := rewritten(vp, nameSearch(searchOf("curl", "", rfRedhat)))
		assert.ElementsMatch(t, []searched{base(rh, "curl"), ruled(rh+"a", "curl", 2), ruled(rh+"b", "curl", 1)}, got)
	})

	t.Run("a rule's OS and name are one search", func(t *testing.T) {
		vp := rulesProvider(t,
			SearchRule{Action: SearchRuleAdd, MatchDistroName: "rapidfort-redhat", MatchPackageName: `(?P<head>cu)rl`, ReplacementChannel: ptr("a"), ReplacementPackageName: "rf-${head}", Priority: 2},
			SearchRule{Action: SearchRuleAdd, MatchDistroName: "rapidfort-redhat", MatchPackageName: `curl`, ReplacementChannel: ptr("c"), Priority: 1},
		)
		got := rewritten(vp, nameSearch(searchOf("curl", "", rfRedhat)))
		assert.ElementsMatch(t, []searched{base(rh, "curl"), ruled(rh+"a", "rf-cu", 2), ruled(rh+"c", "curl", 1)}, got)
	})
}

func TestVulnerabilityProvider_SearchRewrites_KeepsArchitecture(t *testing.T) {
	deb := *distro.New(distro.Debian, "12", "")
	vp := rulesProvider(t, SearchRule{Action: SearchRuleAdd, MatchDistroName: "debian", MatchPackageName: `rf-(?P<base>.+)`, ReplacementPackageName: "${base}"})
	cs := []vulnerability.Criteria{search.ByPackageName("rf-curl"), search.ByArchitecture("src"), search.ByDistro(deb), search.WithPackage(searchOf("rf-curl", "1.0", deb))}

	searches := rewrites(vp, cs)
	assert.ElementsMatch(t, []searched{base("debian@12+", "rf-curl"), ruled("debian@12+", "curl", 0)}, searchesOf(searches))
	for _, set := range searches {
		assert.Contains(t, set, search.ByArchitecture("src"), "every search is still for a source package")
	}
}

func TestVulnerabilityProvider_SearchRewrites_CPE(t *testing.T) { //nolint:funlen // one case per CPE rule shape
	deb := *distro.New(distro.Debian, "12", "")
	debEco := syftPkg.DebPkg
	curl := cpeSearch(searchOf("curl", "1.0-1", deb, debEco))

	runRewrites(t, []rewriteCase{
		{
			name:   "vendor: added beside the searched CPE",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchCPEProduct: "curl", ReplacementCPEVendor: "haxx", Priority: 5}},
			search: curl,
			want:   []searched{base("", "cpe:vendor:curl"), ruled("", "cpe:haxx:curl", 5)},
		},
		{
			name:   "vendor and product: in place of the searched CPE",
			rules:  []SearchRule{{Action: SearchRuleReplace, MatchCPEVendor: "vendor", MatchCPEProduct: "curl", ReplacementCPEVendor: "haxx", ReplacementCPEProduct: "libcurl"}},
			search: curl,
			want:   []searched{ruled("", "cpe:haxx:libcurl", 0)},
		},
		{
			name:   "product: named group of the product pattern, matched field of the vendor",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchEcosystem: "deb", MatchCPEVendor: `.*`, MatchCPEProduct: `rf-(?P<base>.+)`, ReplacementCPEVendor: "${cpe_vendor}-${base}", ReplacementCPEProduct: "${base}"}},
			search: cpeSearch(searchOf("rf-curl", "1.0-1", deb, debEco)),
			want:   []searched{base("", "cpe:vendor:rf-curl"), ruled("", "cpe:vendor-curl:curl", 0)},
		},
		{
			name:   "exclude vendor: rejects a matching vendor",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchCPEProduct: "curl", ExcludeCPEVendor: "vend.*", ReplacementCPEVendor: "haxx"}},
			search: curl,
			want:   []searched{base("", "cpe:vendor:curl")},
		},
		{
			name:   "exclude product: passes another product",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchCPEVendor: "vendor", ExcludeCPEProduct: "wget", ReplacementCPEVendor: "haxx"}},
			search: curl,
			want:   []searched{base("", "cpe:vendor:curl"), ruled("", "cpe:haxx:curl", 0)},
		},
		{
			name:   "exclude product: rejects a matching product",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchCPEVendor: "vendor", ExcludeCPEProduct: "curl", ReplacementCPEVendor: "haxx"}},
			search: curl,
			want:   []searched{base("", "cpe:vendor:curl")},
		},
		{
			name:   "the searched CPE is not added again",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchCPEProduct: "curl", ReplacementCPEVendor: "VENDOR", ReplacementCPEProduct: "Curl"}},
			search: curl,
			want:   []searched{base("", "cpe:vendor:curl")},
		},
		{
			name:   "a CPE rule does not apply to a name search",
			rules:  []SearchRule{{Action: SearchRuleAdd, MatchEcosystem: "deb", MatchCPEProduct: `.*`, ReplacementCPEVendor: "haxx"}},
			search: nameSearch(searchOf("curl", "1.0-1", deb, debEco)),
			want:   []searched{base("debian@12+", "curl")},
		},
	})

	t.Run("the rest of the search and of its CPE is kept", func(t *testing.T) {
		vp := rulesProvider(t, SearchRule{Action: SearchRuleReplace, MatchCPEProduct: "curl", ReplacementCPEVendor: "haxx"})
		p := searchOf("curl", "8.5.0", deb, debEco)
		cs := []vulnerability.Criteria{search.ByCPE(cpe.Must("cpe:2.3:a:vendor:curl:8.5.0:*:*:*:*:*:*:*", "")), search.ByArchitecture("src"), search.WithPackage(p)}

		searches := rewrites(vp, cs)
		require.Len(t, searches, 1)
		var got []string
		for _, c := range searches[0] {
			if cc, ok := c.(*search.CPECriteria); ok {
				got = append(got, cc.CPE.Attributes.String())
			}
		}
		assert.Equal(t, []string{"cpe:2.3:a:haxx:curl:8.5.0:*:*:*:*:*:*:*"}, got)
		assert.Contains(t, searches[0], search.ByArchitecture("src"))
		assert.Contains(t, searches[0], search.WithPackage(p))
		assert.Equal(t, "cpe:2.3:a:vendor:curl:8.5.0:*:*:*:*:*:*:*", cs[0].(*search.CPECriteria).CPE.Attributes.String(), "the searched CPE is not changed")
	})

	// a matching rule that changes nothing leaves the search as is, rather than replacing it with none
	for _, action := range []SearchRuleAction{SearchRuleReplace, SearchRuleAdd} {
		t.Run(string(action)+" changing nothing is not a rewrite", func(t *testing.T) {
			vp := rulesProvider(t, SearchRule{Action: action, MatchCPEProduct: "curl", ReplacementCPEVendor: "VENDOR"})
			notRewritten(t, vp, curl)
		})
	}
}

func TestVulnerabilityProvider_SearchRewrites_Architecture(t *testing.T) { //nolint:funlen // one case per architecture rule shape
	deb := *distro.New(distro.Debian, "12", "")
	const debNo = "debian@12+"
	p := searchOf("curl", "1.0", deb)
	bin := p
	bin.Arch = "amd64"
	searches := map[string][]vulnerability.Criteria{
		"binary":       append(nameSearch(p), search.ByArchitecture("amd64")),
		"upstream":     append(nameSearch(p), search.ByArchitecture("src")),
		"no arch":      nameSearch(p),
		"package arch": nameSearch(bin), // a search by no architecture is by the package's
	}

	t.Run("a match rule's search keeps the searched architecture", func(t *testing.T) {
		vp := rulesProvider(t, SearchRule{Action: SearchRuleAdd, MatchDistroName: "debian", MatchPackageName: "curl", MatchArchitecture: "src", ReplacementChannel: ptr("rf")})
		assert.ElementsMatch(t, []searched{base(debNo, "curl"), ruled(debNo+"rf", "curl", 0)}, rewritten(vp, searches["upstream"]))
	})

	drop := func(name, match, exclude string) SearchRule {
		return SearchRule{Action: SearchRuleDrop, MatchDistroName: "debian", MatchPackageName: name, MatchArchitecture: match, ExcludeArchitecture: exclude}
	}
	tests := []struct {
		name    string
		rule    SearchRule
		aliases map[string]string
		dropped []string // the searches the rule drops; it rewrites no other
	}{
		{
			name:    "match matches only a search by that architecture",
			rule:    drop("curl", "src", ""),
			dropped: []string{"upstream"},
		},
		{
			name:    "exclude matches a search by another architecture, or by none",
			rule:    drop("curl", "", "src"),
			dropped: []string{"binary", "no arch", "package arch"},
		},
		{
			name:    "unset matches any",
			rule:    drop("curl", "", ""),
			dropped: []string{"binary", "upstream", "no arch", "package arch"},
		},
		{
			name:    "a regex rule is limited too",
			rule:    drop("cu.*", "src", ""),
			dropped: []string{"upstream"},
		},
		{
			name:    "architectures are compared through the aliases",
			rule:    drop("curl", "x86_64", ""),
			dropped: []string{"binary", "package arch"},
		},
		{
			name:    "architectures are compared through the DB's aliases",
			rule:    drop("curl", "sauce", ""),
			aliases: map[string]string{"sauce": "src"},
			dropped: []string{"upstream"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vp := rulesProvider(t, tt.rule)
			vp.archAliases = tt.aliases
			for name, cs := range searches {
				got, ok := vp.SearchRewrites(pkg.Package{}, cs)
				if slices.Contains(tt.dropped, name) {
					assert.True(t, ok, name)
					assert.Empty(t, got, name)
				} else {
					assert.False(t, ok, name)
				}
			}
		})
	}
}

func TestApplicableSearchRules_ClientSchema(t *testing.T) {
	var rows []searchRuleRow
	for _, r := range []SearchRule{
		{Action: SearchRuleAdd, MatchDistroName: "a", MatchPackageName: "x", ReplacementChannel: ptr("c")},
		{Action: SearchRuleAdd, MatchDistroName: "b", MatchPackageName: "x", ReplacementChannel: ptr("c"), ApplicableClientDBSchemas: "< 6.0.0"},
		{Action: SearchRuleAdd, MatchDistroName: "c", MatchPackageName: "x", ReplacementChannel: ptr("c"), ApplicableClientDBSchemas: ">= 6.0.0"},
		// an unparsable constraint is skipped, not applied
		{Action: SearchRuleAdd, MatchDistroName: "d", MatchPackageName: "x", ReplacementChannel: ptr("c"), ApplicableClientDBSchemas: "not-a-constraint"},
	} {
		rows = append(rows, searchRuleRow{SearchRule: r})
	}

	var names []string
	for _, r := range applicableSearchRules(rows, nil) {
		names = append(names, r.MatchDistroName)
	}
	assert.Equal(t, []string{"a", "c"}, names)
}

// Rules match the OS releases a search reads, which need not be its package's (e.g. an AlmaLinux
// package's search of RHEL rows); a search of several releases is ruled by its first.
func TestVulnerabilityProvider_SearchRewrites_SearchedDistros(t *testing.T) {
	p := searchOf("curl", "7.76.1-14.el9", *distro.New(distro.AlmaLinux, "9", ""), syftPkg.RpmPkg)

	t.Run("a rule matches the searched OS, not the package's", func(t *testing.T) {
		cs := []vulnerability.Criteria{search.ByPackageName("curl"), search.ByDistro(*distro.New(distro.RedHat, "9", "")), search.WithPackage(p)}
		notRewritten(t, rulesProvider(t, SearchRule{Action: SearchRuleDrop, MatchDistroName: "almalinux", MatchPackageName: "curl"}), cs)
		assert.Empty(t, rewrites(rulesProvider(t, SearchRule{Action: SearchRuleDrop, MatchDistroName: "redhat", MatchPackageName: "curl"}), cs))
	})

	t.Run("a search with no distro criteria is matched by its package's OS", func(t *testing.T) {
		cs := []vulnerability.Criteria{search.ByPackageName("curl"), search.WithPackage(p)}
		assert.Empty(t, rewrites(rulesProvider(t, SearchRule{Action: SearchRuleDrop, MatchDistroName: "almalinux", MatchPackageName: "curl"}), cs))
	})

	t.Run("a search of several OSs is ruled by its first", func(t *testing.T) {
		eus := *distro.New(distro.RedHat, "9.4", "")
		eus.Channels = []string{"eus"}
		cs := []vulnerability.Criteria{search.ByPackageName("curl"), search.ByDistro(*distro.New(distro.RedHat, "9", ""), eus), search.WithPackage(p)}
		searched := func(vp vulnerabilityProvider) []string {
			var out []string
			for _, s := range rewrites(vp, cs) {
				out = append(out, fmt.Sprintf("%s ruled=%v", splitSearch(s, pkg.Package{}), slices.ContainsFunc(s, isRuleCriteria)))
			}
			return out
		}

		// a later release's values match no rule
		notRewritten(t, rulesProvider(t, SearchRule{Action: SearchRuleReplace, MatchDistroName: "redhat", MatchDistroChannel: "eus",
			MatchPackageName: "curl", ReplacementChannel: ptr("rf"), Priority: 10}), cs)

		// a rule replacing the OS searches the first release under the rule's alone
		assert.Equal(t, []string{"curl@7.76.1-14.el9 in redhat:9+rf ruled=true"},
			searched(rulesProvider(t, SearchRule{Action: SearchRuleReplace, MatchDistroName: "redhat", MatchPackageName: "curl",
				ReplacementChannel: ptr("rf"), Priority: 10})))

		// a rule that does not replace the OS keeps the search's releases
		assert.Equal(t, []string{"rf-curl@7.76.1-14.el9 in redhat:9, redhat:9.4+eus ruled=true"},
			searched(rulesProvider(t, SearchRule{Action: SearchRuleReplace, MatchDistroName: "redhat", MatchPackageName: "curl",
				ReplacementPackageName: "rf-curl", Priority: 10})))
	})
}
