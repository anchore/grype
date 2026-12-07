package v6

import (
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/anchore/grype/grype/distro"
	"github.com/anchore/grype/grype/internal/architecture"
	"github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/search"
	"github.com/anchore/grype/grype/version"
	"github.com/anchore/grype/grype/vulnerability"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// The rules must never be built in: a client on a DB without Chainguard OSV rows (today's secdb-only DB,
// or one with no search_rules table) falls back to KnownSearchRules and must search chainguard and wolfi
// as it does today.
func TestChainguardOSV_NotBuiltIn(t *testing.T) {
	for _, r := range KnownSearchRules() {
		for _, src := range chainguardOSVDistros {
			assert.False(t, strings.EqualFold(r.MatchDistroName, src), "built-in rule matches %s: %+v", src, r)
		}
	}
	vp := rulesProvider(t, KnownSearchRules()...)
	for _, d := range []distro.Distro{*distro.New(distro.Chainguard, "20230214", ""), *distro.New(distro.Wolfi, "", "")} {
		notRewritten(t, vp, nameSearch(searchOf("openssl", "3.0.0-r0", d, syftPkg.ApkPkg)))
	}
}

func TestChainguardOSV_Sources(t *testing.T) {
	for _, tc := range []struct {
		os   *OperatingSystem
		want string
	}{
		{&OperatingSystem{Name: "chainguard", LabelVersion: "cga"}, "chainguard"},
		{&OperatingSystem{Name: "Wolfi", LabelVersion: "CGA"}, "wolfi"},
		{&OperatingSystem{Name: "chainguard", LabelVersion: "rolling"}, ""},
		{&OperatingSystem{Name: "alpine", LabelVersion: "cga"}, ""},
		{nil, ""},
	} {
		got, ok := IsChainguardOSVOS(tc.os)
		assert.Equal(t, tc.want != "", ok, "%+v", tc.os)
		assert.Equal(t, tc.want, got, "%+v", tc.os)
	}
}

// The override for each distro, as data.go writes it: exactly one row, ungated, rolling and pinned to
// label "rolling". One row means no client depends on row order: no released client orders the override
// query, and clients before v0.97.0 ignore applicable_client_db_schemas.
func TestChainguardOSV_Overrides(t *testing.T) {
	for _, src := range chainguardOSVDistros {
		var rows []OperatingSystemSpecifierOverride
		for _, o := range KnownOperatingSystemSpecifierOverrides() {
			if strings.EqualFold(o.Alias, src) {
				rows = append(rows, o)
			}
		}
		require.Len(t, rows, 1, "%s: more than one row makes clients depend on row order", src)

		o := rows[0]
		assert.Empty(t, o.ApplicableClientDBSchemas, src)
		assert.True(t, o.Rolling, src)
		require.NotNil(t, o.ReplacementLabelVersion, src)
		assert.Equal(t, "rolling", *o.ReplacementLabelVersion, src)
		assert.Nil(t, o.ReplacementName, src)
		assert.Empty(t, o.Version+o.VersionPattern+o.Codename, "the row applies to every version")
	}
}

// Every client, whatever its schema, is pinned to "rolling" by the override.
func TestChainguardOSV_OverrideByClient(t *testing.T) {
	at := func(v string) *version.Version { return version.New(v, version.SemanticFormat) }
	current := at(fmt.Sprintf("%d.%d.%d", ModelVersion, Revision, Addition))
	for _, client := range []*version.Version{at("6.1.10"), at("6.1.11"), current, nil} {
		for _, in := range []OSSpecifier{{Name: "chainguard"}, {Name: "wolfi", MajorVersion: "20230201"}} {
			var rows []OperatingSystemSpecifierOverride
			for _, o := range KnownOperatingSystemSpecifierOverrides() {
				if strings.EqualFold(o.Alias, in.Name) {
					rows = append(rows, o)
				}
			}
			d := in
			require.NoError(t, applyOSSpecifierOverrides(&d, rows, client))
			assert.Equal(t, OSSpecifier{Name: in.Name, LabelVersion: "rolling"}, d, "client %v", client)
		}
	}
}

func TestChainguardOSV_RulesAreValid(t *testing.T) {
	rules := ChainguardOSVSearchRules()
	require.Len(t, rules, 2)
	for src, pair := range rules {
		require.Len(t, pair, 2, src)
		for _, r := range pair {
			require.NoError(t, r.Validate(), src)
			assert.Equal(t, src, r.MatchDistroName)
			assert.Equal(t, "apk", r.MatchEcosystem, "a rule must match an ecosystem, package or CPE, or clients skip it")
			assert.Equal(t, ">= 6.1.12", r.ApplicableClientDBSchemas, "only clients with the apk matcher fixes follow them")
			assert.Nil(t, r.ReplacementChannel)
			assert.Equal(t, ".+", r.ExcludeCPEProduct, "a CPE search states the package's distro; neither rule may change it")
		}

		replace, drop := pair[0], pair[1]
		assert.Equal(t, SearchRuleReplace, replace.Action)
		assert.Equal(t, architecture.ArchSource, replace.ExcludeArchitecture, "the redirect is for searches of the package itself, not its origin")
		assert.Empty(t, replace.MatchArchitecture)
		require.NotNil(t, replace.ReplacementDistroName)
		assert.Equal(t, src, *replace.ReplacementDistroName, "naming the distro makes the search exact, which skips the pin")
		require.NotNil(t, replace.ReplacementDistroVersion)
		assert.Empty(t, *replace.ReplacementDistroVersion, "the cga rows have no version")
		require.NotNil(t, replace.ReplacementDistroLabelVersion)
		assert.Equal(t, CGALabelVersion, *replace.ReplacementDistroLabelVersion)

		assert.Equal(t, SearchRuleDrop, drop.Action)
		assert.Equal(t, architecture.ArchSource, drop.MatchArchitecture, "the drop is for searches of the origin, by the source architecture")
		assert.Empty(t, drop.ExcludeArchitecture)
		assert.Nil(t, drop.ReplacementDistroName)
		assert.Nil(t, drop.ReplacementDistroVersion)
	}
}

func TestChainguardOSV_SearchRewrites(t *testing.T) { //nolint:funlen // one case per search shape
	vp := rulesProvider(t, append(KnownSearchRules(), chainguardOSVRules()...)...)
	cg := *distro.New(distro.Chainguard, "20230214", "")
	wolfi := *distro.New(distro.Wolfi, "", "")
	alpine := *distro.New(distro.Alpine, "3.18", "")
	apk := syftPkg.ApkPkg

	tests := []struct {
		name   string
		search []vulnerability.Criteria
		want   []searched
	}{
		{
			name:   "chainguard apk search is replaced by a search of chainguard at label cga",
			search: nameSearch(searchOf("openssl", "3.0.0-r0", cg, apk)),
			want:   []searched{ruled("chainguard@(cga)+", "openssl", 0)},
		},
		{
			name:   "a chainguard apk search by a binary architecture is replaced",
			search: append(nameSearch(searchOf("openssl", "3.0.0-r0", cg, apk)), search.ByArchitecture("x86_64")),
			want:   []searched{ruled("chainguard@(cga)+", "openssl", 0)},
		},
		{
			name:   "wolfi apk search is replaced by a search of wolfi at label cga",
			search: nameSearch(searchOf("openssl", "3.0.0-r0", wolfi, apk)),
			want:   []searched{ruled("wolfi@(cga)+", "openssl", 0)},
		},
		{
			// the drop rule: an origin's records do not apply to its subpackages, so it is not searched
			name:   "a chainguard origin (upstream) search is dropped",
			search: append(nameSearch(searchOf("openssl", "3.0.0-r0", cg, apk)), search.ByArchitecture(architecture.ArchSource)),
			want:   nil,
		},
		{
			name:   "a wolfi origin (upstream) search is dropped",
			search: append(nameSearch(searchOf("openssl", "3.0.0-r0", wolfi, apk)), search.ByArchitecture(architecture.ArchSource)),
			want:   nil,
		},
		{
			name:   "an alpine origin search is not dropped",
			search: append(nameSearch(searchOf("openssl", "3.0.0-r0", alpine, apk)), search.ByArchitecture(architecture.ArchSource)),
			want:   []searched{base("alpine@3.18+", "openssl")},
		},
		{
			// a CPE search states the package's distro, and a drop rule applies to a CPE search; the
			// drop excludes every CPE product, so NVD is still searched by the origin's CPEs
			name:   "an origin CPE search is not dropped",
			search: append(cpeSearch(searchOf("openssl", "3.0.0-r0", cg, apk)), search.ByArchitecture(architecture.ArchSource)),
			want:   []searched{base("", "cpe:vendor:openssl")},
		},
		{
			name:   "alpine is not redirected",
			search: nameSearch(searchOf("openssl", "3.0.0-r0", alpine, apk)),
			want:   []searched{base("alpine@3.18+", "openssl")},
		},
		{
			name:   "a non-apk package on chainguard is not redirected",
			search: nameSearch(searchOf("requests", "2.0.0", cg, syftPkg.PythonPkg)),
			want:   []searched{base("chainguard@20230214+", "requests")},
		},
		{
			name:   "a CPE search reads NVD's rows and is not redirected",
			search: cpeSearch(searchOf("openssl", "3.0.0-r0", cg, apk)),
			want:   []searched{base("", "cpe:vendor:openssl")},
		},
		{
			// the replace rule matches by the package's distro, which a CPE search states; without the
			// CPE exclusion it would confine the NVD search to the chainguard rows at label cga
			name:   "a CPE search by a binary architecture is not redirected",
			search: append(cpeSearch(searchOf("openssl", "3.0.0-r0", cg, apk)), search.ByArchitecture("x86_64")),
			want:   []searched{base("", "cpe:vendor:openssl")},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, rewritten(vp, tt.search))
		})
	}
}

// The rule names the distro, so the search is exact: OS overrides (the pin to "rolling") do not apply
// to it, and the "cga" label reaches the OS lookup.
func TestChainguardOSV_SearchIsExact(t *testing.T) {
	vp := rulesProvider(t, chainguardOSVRules()...)
	searches := rewrites(vp, nameSearch(searchOf("openssl", "3.0.0-r0", *distro.New(distro.Chainguard, "20230214", ""), syftPkg.ApkPkg)))
	require.Len(t, searches, 1)
	var d *search.DistroCriteria
	for _, c := range searches[0] {
		if dc, ok := c.(*search.DistroCriteria); ok {
			d = dc
		}
	}
	require.NotNil(t, d)
	assert.True(t, d.Exact)
	require.Len(t, d.Distros, 1)
	assert.Equal(t, "chainguard", d.Distros[0].Name())
	assert.Empty(t, d.Distros[0].Version)
	assert.Equal(t, "cga", d.Distros[0].Codename)
}

// The rules are gated to 6.1.12: a 6.1.11 client reads search rules but lacks the apk matcher fixes the
// OSV rows need (an open entry keeps its findings over a NAK under a shared alias; records of one
// vulnerability resolve to one fix state), so it must ignore them, as a 6.1.10 client (which reads no
// search rules) does.
func TestChainguardOSV_ClientGate(t *testing.T) {
	current := fmt.Sprintf("%d.%d.%d", ModelVersion, Revision, Addition)
	for _, tc := range []struct {
		client string
		want   int
	}{
		{"6.1.10", 0},
		{"6.1.11", 0},
		{"6.1.12", 4}, // a replace and a drop rule per distro
		{"6.2.0", 4},
		{current, 4},
	} {
		var rows []searchRuleRow
		for _, r := range chainguardOSVRules() {
			rows = append(rows, searchRuleRow{SearchRule: r})
		}
		got := applicableSearchRules(rows, nil, version.New(tc.client, version.SemanticFormat))
		assert.Len(t, got, tc.want, "client %s", tc.client)
	}
}

func TestChainguardOSV_Namespace(t *testing.T) {
	vuln := &VulnerabilityHandle{Provider: &Provider{ID: "chainguard"}}
	for _, tc := range []struct{ name, label, want string }{
		{"chainguard", "cga", "chainguard:distro:chainguard:rolling"},
		// Wolfi's secdb rows come from the wolfi provider, so its OSV rows report that prefix too
		{"wolfi", "cga", "wolfi:distro:wolfi:rolling"},
		{"chainguard", "rolling", "chainguard:distro:chainguard:rolling"},
		{"alpine", "cga", "chainguard:distro:alpine:cga"},
	} {
		got := MimicV5Namespace(vuln, &AffectedPackageHandle{
			Package:         &Package{Name: "openssl", Ecosystem: "apk"},
			OperatingSystem: &OperatingSystem{Name: tc.name, ReleaseID: tc.name, LabelVersion: tc.label},
		})
		assert.Equal(t, tc.want, got, tc.name+"@"+tc.label)
	}
}

// The routing end to end on one DB holding both row sets: today's secdb rows at chainguard@rolling and
// the OSV rows at chainguard@cga.
func TestChainguardOSV_DB(t *testing.T) { //nolint:funlen // one case per client and DB shape
	const (
		secdbCVE = "CVE-2026-1001"
		osvCVE   = "CVE-2026-1002"
	)
	cg := *distro.New(distro.Chainguard, "20230214", "")
	p := searchOf("openssl", "3.0.0-r0", cg, syftPkg.ApkPkg)

	build := func(t *testing.T, withOSV, withRule bool) string {
		dir := t.TempDir()
		s := setupTestStore(t, dir)
		addApkRow(t, s, secdbCVE, "chainguard", "rolling")
		if withOSV {
			addApkRow(t, s, osvCVE, "chainguard", CGALabelVersion)
		}
		if withRule {
			for _, r := range ChainguardOSVSearchRules()["chainguard"] {
				require.NoError(t, s.AddSearchRules(&r))
			}
		}
		require.NoError(t, s.Close())
		return dir
	}

	// found runs the searches the provider's rules make of p's own search, as a matcher does
	found := func(t *testing.T, vp vulnerability.Provider) map[string]string {
		cs := nameSearch(p)
		searches := [][]vulnerability.Criteria{cs}
		if rewritten, ok := vp.(vulnerability.SearchRuleProvider).SearchRewrites(p, cs); ok {
			searches = rewritten
		}
		out := map[string]string{}
		for _, s := range searches {
			vulns, err := vp.FindVulnerabilities(s...)
			require.NoError(t, err)
			for _, v := range vulns {
				out[v.ID] = v.Namespace
			}
		}
		return out
	}

	secdbOnly := map[string]string{secdbCVE: "chainguard:distro:chainguard:rolling"}

	tests := []struct {
		name          string
		withOSV, rule bool
		want          map[string]string
	}{
		{
			name:    "DB with OSV rows and the rules: OSV rows only, secdb namespace",
			withOSV: true, rule: true,
			want: map[string]string{osvCVE: "chainguard:distro:chainguard:rolling"},
		},
		{
			name:    "DB with OSV rows but no rules: the pin keeps it on the secdb rows",
			withOSV: true,
			want:    secdbOnly,
		},
		{
			name: "today's secdb-only DB: secdb rows",
			want: secdbOnly,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := build(t, tt.withOSV, tt.rule)
			vp := NewVulnerabilityProvider(setupReadOnlyTestStore(t, dir))
			assert.Equal(t, tt.want, found(t, vp))
		})
	}

	// a 6.1.11 client reads search rules but not these (they are gated to 6.1.12): on a DB holding both row
	// sets and the rules, it stays pinned to the secdb rows, while a current client gets the OSV rows
	t.Run("a 6.1.11 client ignores the gated rules", func(t *testing.T) {
		dir := build(t, true, true)
		oldStore := setupReadOnlyTestStore(t, dir)
		oldStore.searchRuleStore.clientVersion = version.New("6.1.11", version.SemanticFormat)
		old := NewVulnerabilityProvider(oldStore)
		assert.Equal(t, secdbOnly, found(t, old), "6.1.11 client")
		cur := NewVulnerabilityProvider(setupReadOnlyTestStore(t, dir))
		assert.Equal(t, map[string]string{osvCVE: "chainguard:distro:chainguard:rolling"}, found(t, cur), "current client")
	})

	// clients before v0.97.0 ignore applicable_client_db_schemas and apply the first override row for the
	// alias, unordered; with one row per alias there is no choice to make
	t.Run("released clients see one row per alias, pinned", func(t *testing.T) {
		s := setupReadOnlyTestStore(t, build(t, true, true))
		for _, src := range chainguardOSVDistros {
			var rows []OperatingSystemSpecifierOverride
			require.NoError(t, s.db.Where("alias = ? collate nocase", src).Find(&rows).Error)
			require.Len(t, rows, 1, src)
			require.NotNil(t, rows[0].ReplacementLabelVersion, src)
			assert.Equal(t, "rolling", *rows[0].ReplacementLabelVersion, src)
		}

		var oss []OperatingSystem
		require.NoError(t, s.db.Where("(name = ? collate nocase OR release_id = ? collate nocase) AND label_version = ? collate nocase", "chainguard", "chainguard", "rolling").Find(&oss).Error)
		require.Len(t, oss, 1, "the pinned lookup reaches the secdb OS only")
	})

	// a label alone hides nothing: the unpinned lookup reaches both labels, which is why the pin exists
	t.Run("an unpinned lookup reaches both labels", func(t *testing.T) {
		s := setupReadOnlyTestStore(t, build(t, true, true))
		var n int64
		require.NoError(t, s.db.Model(&OperatingSystem{}).Where("name = ? collate nocase OR release_id = ? collate nocase", "chainguard", "chainguard").Count(&n).Error)
		assert.EqualValues(t, 2, n)
	})
}

// What the drop rule is for, on main's architecture scoping: an origin is searched by the source
// architecture, and the replace rule excludes that architecture, so without the drop the origin search is
// not redirected but pinned to "rolling", where the secdb rows (which carry no architecture) match it. The
// subpackage would get its origin's secdb records beside its own OSV records. Architecture scoping keeps
// the origin's per-arch OSV rows off the subpackage, but not the secdb rows.
func TestChainguardOSV_OriginSearchWithoutDropRule(t *testing.T) {
	const (
		secdbCVE = "CVE-2026-1001"
		osvCVE   = "CVE-2026-1002"
	)
	cg := *distro.New(distro.Chainguard, "20230214", "")
	origin := append(nameSearch(searchOf("openssl", "3.0.0-r0", cg, syftPkg.ApkPkg)), search.ByArchitecture(architecture.ArchSource))

	found := func(t *testing.T, rules ...SearchRule) []string {
		dir := t.TempDir()
		s := setupTestStore(t, dir)
		addApkRow(t, s, secdbCVE, "chainguard", "rolling")
		addApkRow(t, s, osvCVE, "chainguard", CGALabelVersion)
		for i := range rules {
			require.NoError(t, s.AddSearchRules(&rules[i]))
		}
		require.NoError(t, s.Close())

		vp := NewVulnerabilityProvider(setupReadOnlyTestStore(t, dir))
		searches := [][]vulnerability.Criteria{origin}
		if rewritten, ok := vp.(vulnerability.SearchRuleProvider).SearchRewrites(pkg.Package{}, origin); ok {
			searches = rewritten
		}
		var ids []string
		for _, cs := range searches {
			vulns, err := vp.FindVulnerabilities(cs...)
			require.NoError(t, err)
			for _, v := range vulns {
				ids = append(ids, v.ID)
			}
		}
		return ids
	}

	pair := ChainguardOSVSearchRules()["chainguard"]
	replace, drop := pair[0], pair[1]
	require.Equal(t, SearchRuleReplace, replace.Action)
	require.Equal(t, SearchRuleDrop, drop.Action)

	assert.Empty(t, found(t, replace, drop), "with the drop rule the origin is not searched")
	assert.Equal(t, []string{secdbCVE}, found(t, replace), "without it the origin search reads the secdb rows")
}

func chainguardOSVRules() []SearchRule {
	var out []SearchRule
	for _, pair := range ChainguardOSVSearchRules() {
		out = append(out, pair...)
	}
	return out
}

// addApkRow writes an open apk record for openssl < 3.0.1-r0 under the named OS at the given label.
func addApkRow(t *testing.T, s *store, cve, osName, label string) {
	t.Helper()
	vuln := &VulnerabilityHandle{
		Name:      cve,
		Provider:  &Provider{ID: "chainguard"},
		BlobValue: &VulnerabilityBlob{ID: cve},
	}
	require.NoError(t, s.AddVulnerabilities(vuln))
	require.NoError(t, s.AddAffectedPackages(&AffectedPackageHandle{
		VulnerabilityID: vuln.ID,
		Package:         &Package{Name: "openssl", Ecosystem: "apk"},
		OperatingSystem: &OperatingSystem{Name: osName, ReleaseID: osName, LabelVersion: label},
		BlobValue: &PackageBlob{
			CVEs:   []string{cve},
			Ranges: []Range{{Version: Version{Type: "apk", Constraint: "< 3.0.1-r0"}}},
		},
	}))
}
