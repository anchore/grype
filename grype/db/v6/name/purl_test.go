package name

import (
	"testing"

	"github.com/stretchr/testify/assert"

	grypePkg "github.com/anchore/grype/grype/pkg"
	syftPkg "github.com/anchore/syft/syft/pkg"
)

// For the ecosystems with records in a v6 grype DB built 2026-12-16 (npm, go, composer, github
// actions, gem, cargo, nuget, hex, pub, cpan, pypi), the PURL names expected are the forms that DB
// stores; cocoapods, conan, hackage, luarocks, erlang/otp and cran have no records today, so their
// bare names follow the PURL spec. Each resolver searches the package's own name first and the
// PURL name second. Order is pinned so output is deterministic (every name that finds a record adds
// a match detail), so it is asserted exactly, except for the Swift and Java resolvers.
func TestPackageNames(t *testing.T) {
	tests := []struct {
		name     string
		pkg      grypePkg.Package
		expected []string
		// the Swift and Java resolvers return names in no fixed order, and order does not change what is found
		anyOrder bool
	}{
		// npm: syft joins a CycloneDX group and name with "/"
		{
			name:     "npm: cyclonedx group @babel + name traverse decodes to the scoped name",
			pkg:      grypePkg.Package{Type: syftPkg.NpmPkg, Name: "@babel/traverse", PURL: "pkg:npm/%40babel/traverse@7.23.0"},
			expected: []string{"@babel/traverse"},
		},
		{
			name:     "npm: cyclonedx group babel (no @) decodes to babel/traverse",
			pkg:      grypePkg.Package{Type: syftPkg.NpmPkg, Name: "babel/traverse", PURL: "pkg:npm/%40babel/traverse@7.23.0"},
			expected: []string{"babel/traverse", "@babel/traverse"},
		},
		{
			name:     "npm: name without scope, scope is part of the purl name",
			pkg:      grypePkg.Package{Type: syftPkg.NpmPkg, Name: "traverse", PURL: "pkg:npm/%40babel/traverse@7.23.0"},
			expected: []string{"traverse", "@babel/traverse"},
		},
		{
			name:     "npm: unescaped scope parses the same",
			pkg:      grypePkg.Package{Type: syftPkg.NpmPkg, Name: "traverse", PURL: "pkg:npm/@babel/traverse@7.23.0"},
			expected: []string{"traverse", "@babel/traverse"},
		},
		{
			name:     "npm: mend-style file name",
			pkg:      grypePkg.Package{Type: syftPkg.NpmPkg, Name: "@babel/traverse-7.23.0.tgz", PURL: "pkg:npm/%40babel/traverse@7.23.0"},
			expected: []string{"@babel/traverse-7.23.0.tgz", "@babel/traverse"},
		},
		{
			name:     "npm: unscoped name and purl agree, searched once",
			pkg:      grypePkg.Package{Type: syftPkg.NpmPkg, Name: "lodash", PURL: "pkg:npm/lodash@4.17.20"},
			expected: []string{"lodash"},
		},
		{
			name:     "npm: purl lowercased by packageurl-go is not searched again",
			pkg:      grypePkg.Package{Type: syftPkg.NpmPkg, Name: "JSONStream", PURL: "pkg:npm/JSONStream@1.3.5"},
			expected: []string{"JSONStream"},
		},
		{
			name:     "npm: empty name falls back to the purl name",
			pkg:      grypePkg.Package{Type: syftPkg.NpmPkg, PURL: "pkg:npm/%40babel/traverse@7.23.0"},
			expected: []string{"@babel/traverse"},
		},
		{
			name:     "go: last path element, module purl",
			pkg:      grypePkg.Package{Type: syftPkg.GoModulePkg, Name: "xz", PURL: "pkg:golang/github.com/ulikunitz/xz@v0.5.7"},
			expected: []string{"xz", "github.com/ulikunitz/xz"},
		},
		{
			name: "go: major version suffix stays in the module path",
			pkg:  grypePkg.Package{Type: syftPkg.GoModulePkg, Name: "wasmvm", PURL: "pkg:golang/github.com/CosmWasm/wasmvm/v2@v2.0.0"},
			// packageurl-go lowercases golang namespaces and names; the DB compares names without case
			expected: []string{"wasmvm", "github.com/cosmwasm/wasmvm/v2"},
		},
		{
			// syft before v1.39.0 wrote github.com/hashicorp/nomad/api this way; nomad's advisories
			// are for the separate github.com/hashicorp/nomad module and must not be searched
			name:     "go: old syft module purl keeps the subpath as part of the module path",
			pkg:      grypePkg.Package{Type: syftPkg.GoModulePkg, Name: "github.com/hashicorp/nomad/api", PURL: "pkg:golang/github.com/hashicorp/nomad@v0.0.0-20220707195938-75f4c2237b28#api"},
			expected: []string{"github.com/hashicorp/nomad/api"},
		},
		{
			// syft before v1.39.0 wrote the major version suffix of github.com/mattermost/mattermost-server/v6 as the subpath
			name:     "go: old syft major version suffix subpath is not dropped",
			pkg:      grypePkg.Package{Type: syftPkg.GoModulePkg, Name: "github.com/mattermost/mattermost-server/v6", PURL: "pkg:golang/github.com/mattermost/mattermost-server@v7.4.0#v6"},
			expected: []string{"github.com/mattermost/mattermost-server/v6"},
		},
		{
			// the subpath could be a package within google.golang.org/genproto or the separate module
			// google.golang.org/genproto/googleapis/api; the joined name never searches the wrong module
			name:     "go: subpath is joined, never dropped",
			pkg:      grypePkg.Package{Type: syftPkg.GoModulePkg, Name: "genproto", PURL: "pkg:golang/google.golang.org/genproto@v0.0.0-20200513103714-09dca8ec2884#googleapis/api/annotations"},
			expected: []string{"genproto", "google.golang.org/genproto/googleapis/api/annotations"},
		},
		{
			name:     "composer: vendor/name",
			pkg:      grypePkg.Package{Type: syftPkg.PhpComposerPkg, Name: "http-kernel", PURL: "pkg:composer/symfony/http-kernel@7.4.0"},
			expected: []string{"http-kernel", "symfony/http-kernel"},
		},
		{
			name:     "github action: with a subpath",
			pkg:      grypePkg.Package{Type: syftPkg.GithubActionPkg, Name: "slim", PURL: "pkg:github/super-linter/super-linter@v7.0.0#slim"},
			expected: []string{"slim", "super-linter/super-linter/slim"},
		},
		{
			name:     "github action: without a subpath",
			pkg:      grypePkg.Package{Type: syftPkg.GithubActionPkg, Name: "changed-files", PURL: "pkg:github/tj-actions/changed-files@v40"},
			expected: []string{"changed-files", "tj-actions/changed-files"},
		},
		{
			name:     "github action workflow: keeps the subpath",
			pkg:      grypePkg.Package{Type: syftPkg.GithubActionWorkflowPkg, Name: "x", PURL: "pkg:github/octo-org/repo@v1#.github/workflows/w.yml"},
			expected: []string{"x", "octo-org/repo/.github/workflows/w.yml"},
		},
		{
			name:     "python: mend shape from grype#3757, purl name as packageurl-go normalizes it",
			pkg:      grypePkg.Package{Type: syftPkg.PythonPkg, Name: "PyJWT/pyjwt-2.13.0-py3-none-any.whl", PURL: "pkg:pypi/PyJWT@2.13.0"},
			expected: []string{"PyJWT/pyjwt-2-13-0-py3-none-any-whl", "pyjwt"},
		},
		{
			name:     "python: name differs from purl only by case and separators, searched once",
			pkg:      grypePkg.Package{Type: syftPkg.PythonPkg, Name: "Oslo_Utils", PURL: "pkg:pypi/oslo.utils@0.1.0"},
			expected: []string{"Oslo-Utils"},
		},
		{
			name:     "gem: bare name",
			pkg:      grypePkg.Package{Type: syftPkg.GemPkg, Name: "rack-2.2.3.gem", PURL: "pkg:gem/rack@2.2.3"},
			expected: []string{"rack-2.2.3.gem", "rack"},
		},
		{
			name:     "cargo: bare name",
			pkg:      grypePkg.Package{Type: syftPkg.RustPkg, Name: "smallvec-1.6.0.crate", PURL: "pkg:cargo/smallvec@1.6.0"},
			expected: []string{"smallvec-1.6.0.crate", "smallvec"},
		},
		{
			// syft decodes the legacy pkg:crate type to RustPkg (syftPkg.TypeFromPURL)
			name:     "cargo: legacy crate purl type",
			pkg:      grypePkg.Package{Type: syftPkg.RustPkg, Name: "smallvec-1.6.0.crate", PURL: "pkg:crate/smallvec@1.6.0"},
			expected: []string{"smallvec-1.6.0.crate", "smallvec"},
		},
		{
			name:     "nuget: bare name keeps its case",
			pkg:      grypePkg.Package{Type: syftPkg.DotnetPkg, Name: "newtonsoft.json.12.0.3.nupkg", PURL: "pkg:nuget/Newtonsoft.Json@12.0.3"},
			expected: []string{"newtonsoft.json.12.0.3.nupkg", "Newtonsoft.Json"},
		},
		{
			// syft decodes the legacy pkg:dotnet type to DotnetPkg (syftPkg.TypeFromPURL)
			name:     "nuget: legacy dotnet purl type",
			pkg:      grypePkg.Package{Type: syftPkg.DotnetPkg, Name: "newtonsoft.json.12.0.3.nupkg", PURL: "pkg:dotnet/Newtonsoft.Json@12.0.3"},
			expected: []string{"newtonsoft.json.12.0.3.nupkg", "Newtonsoft.Json"},
		},
		{
			name:     "hex: namespace (organization) is not part of the name",
			pkg:      grypePkg.Package{Type: syftPkg.HexPkg, Name: "plug", PURL: "pkg:hex/acme/plug@1.3.0"},
			expected: []string{"plug"},
		},
		{
			name:     "hex: package with an otp purl is not searched by it",
			pkg:      grypePkg.Package{Type: syftPkg.HexPkg, Name: "x", PURL: "pkg:otp/ssl@10.0"},
			expected: []string{"x"},
		},
		{
			name:     "pub: bare name",
			pkg:      grypePkg.Package{Type: syftPkg.DartPubPkg, Name: "http-0.13.2.tar.gz", PURL: "pkg:pub/http@0.13.2"},
			expected: []string{"http-0.13.2.tar.gz", "http"},
		},
		{
			name:     "cpan: drops the author namespace",
			pkg:      grypePkg.Package{Type: syftPkg.CpanPkg, Name: "x", PURL: "pkg:cpan/OALDERS/URI@5.21"},
			expected: []string{"x", "URI"},
		},
		{
			name:     "erlang otp",
			pkg:      grypePkg.Package{Type: syftPkg.ErlangOTPPkg, Name: "x", PURL: "pkg:otp/ssl@10.0"},
			expected: []string{"x", "ssl"},
		},
		{
			name:     "cran",
			pkg:      grypePkg.Package{Type: syftPkg.Rpkg, Name: "x", PURL: "pkg:cran/jsonlite@1.8.0"},
			expected: []string{"x", "jsonlite"},
		},
		{
			name:     "cocoapods",
			pkg:      grypePkg.Package{Type: syftPkg.CocoapodsPkg, Name: "x", PURL: "pkg:cocoapods/AFNetworking@4.0.1"},
			expected: []string{"x", "AFNetworking"},
		},
		{
			name:     "conan",
			pkg:      grypePkg.Package{Type: syftPkg.ConanPkg, Name: "x", PURL: "pkg:conan/zlib@1.2.13"},
			expected: []string{"x", "zlib"},
		},
		{
			name:     "conan: the recipe user (namespace) is not part of the name",
			pkg:      grypePkg.Package{Type: syftPkg.ConanPkg, Name: "x", PURL: "pkg:conan/my_user/mfast@1.2.2?channel=my_channel"},
			expected: []string{"x", "mfast"},
		},
		{
			name:     "hex: namespace dropped, other name kept",
			pkg:      grypePkg.Package{Type: syftPkg.HexPkg, Name: "x", PURL: "pkg:hex/acme/plug@1.3.0"},
			expected: []string{"x", "plug"},
		},
		{
			// the PURL spec gives luarocks an optional namespace, the user manifest; it is not part of the rock's name
			name:     "luarocks: user manifest namespace dropped",
			pkg:      grypePkg.Package{Type: syftPkg.LuaRocksPkg, Name: "x", PURL: "pkg:luarocks/hisham/luafilesystem@1.8.0-1"},
			expected: []string{"x", "luafilesystem"},
		},
		{
			name:     "composer: vendor/name searched once when the name already has the vendor",
			pkg:      grypePkg.Package{Type: syftPkg.PhpComposerPkg, Name: "symfony/http-kernel", PURL: "pkg:composer/symfony/http-kernel@7.4.0"},
			expected: []string{"symfony/http-kernel"},
		},
		{
			name:     "hackage",
			pkg:      grypePkg.Package{Type: syftPkg.HackagePkg, Name: "x", PURL: "pkg:hackage/aeson@2.1.0.0"},
			expected: []string{"x", "aeson"},
		},
		{
			name:     "luarocks",
			pkg:      grypePkg.Package{Type: syftPkg.LuaRocksPkg, Name: "x", PURL: "pkg:luarocks/luasocket@3.1.0-1"},
			expected: []string{"x", "luasocket"},
		},
		// SwiftResolver already adds the purl path
		{
			name:     "swift: identity and repository path",
			pkg:      grypePkg.Package{Type: syftPkg.SwiftPkg, Name: "vapor", PURL: "pkg:swift/github.com/vapor/vapor@4.40.0"},
			expected: []string{"vapor", "github.com/vapor/vapor"},
			anyOrder: true,
		},
		{
			name:     "java: group:artifact from the purl, as before",
			pkg:      grypePkg.Package{Type: syftPkg.JavaPkg, Name: "log4j-core", PURL: "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"},
			expected: []string{"org.apache.logging.log4j:log4j-core"},
			anyOrder: true,
		},
		{
			name:     "deb: named by its package database, never by its purl",
			pkg:      grypePkg.Package{Type: syftPkg.DebPkg, Name: "libssl1.1", PURL: "pkg:deb/debian/openssl@1.1.1n-0%2Bdeb11u3?distro=debian-11"},
			expected: []string{"libssl1.1"},
		},
		{
			name:     "rpm: named by its package database, never by its purl",
			pkg:      grypePkg.Package{Type: syftPkg.RpmPkg, Name: "openssl-libs", PURL: "pkg:rpm/redhat/openssl@3.0.7-27.el9?distro=rhel-9"},
			expected: []string{"openssl-libs"},
		},
		{
			name:     "apk: named by its package database, never by its purl",
			pkg:      grypePkg.Package{Type: syftPkg.ApkPkg, Name: "libcrypto3", PURL: "pkg:apk/alpine/openssl@3.1.4-r0?distro=alpine-3.19"},
			expected: []string{"libcrypto3"},
		},
		{
			// a name unlike the PURL's, so searching the PURL name would show
			name:     "purl type not the package's ecosystem",
			pkg:      grypePkg.Package{Type: syftPkg.NpmPkg, Name: "traverse", PURL: "pkg:pypi/pyjwt@2.13.0"},
			expected: []string{"traverse"},
		},
		{
			name:     "no purl",
			pkg:      grypePkg.Package{Type: syftPkg.NpmPkg, Name: "traverse"},
			expected: []string{"traverse"},
		},
		{
			name:     "malformed purl",
			pkg:      grypePkg.Package{Type: syftPkg.NpmPkg, Name: "traverse", PURL: "not-a-purl"},
			expected: []string{"traverse"},
		},
		{
			name:     "no name and no purl: nothing to search",
			pkg:      grypePkg.Package{Type: syftPkg.NpmPkg},
			expected: []string{},
		},
		{
			name:     "no purl, unknown type: the package's own name",
			pkg:      grypePkg.Package{Type: syftPkg.UnknownPkg, Name: "thing"},
			expected: []string{"thing"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := PackageNames(tt.pkg)
			if tt.anyOrder {
				assert.ElementsMatch(t, tt.expected, got)
				return
			}
			assert.Equal(t, tt.expected, got)
		})
	}
}

// JavaResolver builds its names in a map (stringutil.StringSet), so the order of its names may
// vary, as it does on main, but the set of names searched must not: when two names differ only by
// case, both are searched every time.
func TestPackageNames_JavaCaseVariantsAreStable(t *testing.T) {
	p := grypePkg.Package{
		Type: syftPkg.JavaPkg,
		Name: "bar",
		PURL: "pkg:maven/org.Foo/bar@1",
		Metadata: grypePkg.JavaMetadata{
			PomGroupID:    "org.foo",
			PomArtifactID: "bar",
		},
	}

	first := PackageNames(p)
	for i := 0; i < 200; i++ {
		got := PackageNames(p)
		if !assert.ElementsMatch(t, first, got, "run %d searched a different set of names", i) {
			return
		}
	}
}

// FromType also drives Normalize, which the grype DB build calls when writing names, so searching
// by PURL name must not change how names are normalized: Normalize is the identity for every
// package type except Python's (PEP 503). Every type in purlNameTypes, whether it has a resolver or
// not, searches the package's own name first, then its PURL name; every other type without a
// resolver (distro, binary, unknown) searches its own name only.
func TestResolvers_NormalizeAndPURLName(t *testing.T) {
	const name = "Some_Odd.Name--With/Separators@1.0"

	for _, typ := range syftPkg.AllPkgs {
		t.Run(string(typ), func(t *testing.T) {
			if typ != syftPkg.PythonPkg {
				assert.Equal(t, name, Normalize(name, typ), "Normalize must be the identity")
			}

			p := grypePkg.Package{Type: typ, Name: name, PURL: "pkg:" + typ.PackageURLType() + "/other@1.0"}
			names := PackageNames(p)

			if !purlNameTypes[typ] {
				if FromType(typ) == nil {
					assert.Equal(t, []string{name}, names, "only the package's own name must be searched")
				}
				return
			}

			if assert.NotEmpty(t, names) {
				assert.Equal(t, name, names[0], "the package's own name must be searched first")
			}
			assert.Contains(t, names, "other", "the PURL name must be searched")
		})
	}
}
